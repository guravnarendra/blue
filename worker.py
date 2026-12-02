"""Durable SQLite scheduler and background publisher for BlueHour.

The host application supplies ``connect`` and ``get_config``.  Publishing and
caption integrations are imported from the sibling ``integrations`` module.
"""
from __future__ import annotations

import hashlib
import random
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
import uuid
from contextlib import contextmanager
from datetime import date, datetime, time as dt_time, timedelta, timezone
from difflib import SequenceMatcher
from typing import Any, Callable, Iterator, Mapping
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    from integrations import (  # type: ignore
        ServiceError,
        bsky_find,
        bsky_login,
        bsky_publish,
        format_caption,
        generate_caption,
    )
except ImportError:  # Permit the host to inject/monkeypatch integrations in tests.
    class ServiceError(Exception):
        def __init__(self, message: str, transient: bool = False):
            super().__init__(message)
            self.transient = transient

    def _missing_integration(*args: Any, **kwargs: Any) -> Any:
        raise ServiceError("BlueHour integration is unavailable", transient=False)

    generate_caption = _missing_integration
    format_caption = _missing_integration
    bsky_login = _missing_integration
    bsky_find = _missing_integration
    bsky_publish = _missing_integration


POLL_SECONDS = 8
LEASE_SECONDS = 300
SCHEDULE_CATCHUP_SECONDS = 60 * 60
MAX_CAPTION_GENERATIONS = 3
SIMILARITY_THRESHOLD = 0.86
MAX_RETRY_DELAY = 6 * 60 * 60
_TID_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz"
_TID_LOCK = threading.Lock()
_TID_CLOCK_ID = secrets.randbelow(1024)
_TID_LAST_US = 0


class _LeaseLost(Exception):
    """This worker no longer owns the claimed job."""


class _BadJob(Exception):
    """An expected, non-transient job validation failure."""


def _now_epoch() -> int:
    return int(time.time())


def _tid_encode(value: int) -> str:
    chars = ["2"] * 13
    for i in range(12, -1, -1):
        chars[i] = _TID_ALPHABET[value & 31]
        value >>= 5
    return "".join(chars)


def make_rkey() -> str:
    """Return a Bluesky TID record key with a sortable microsecond timestamp."""
    global _TID_LAST_US
    with _TID_LOCK:
        current = time.time_ns() // 1000
        # Keep generated keys increasing within this process even if the wall
        # clock repeats or moves backwards; the 10-bit clock id disambiguates
        # writers, as in the AT Protocol TID format.
        current = max(current, _TID_LAST_US + 1)
        _TID_LAST_US = current
        return _tid_encode((current << 10) | _TID_CLOCK_ID)


def _parse_time(value: Any) -> dt_time | None:
    if not isinstance(value, str) or not re.fullmatch(r"\d{2}:\d{2}", value):
        return None
    try:
        return dt_time(int(value[:2]), int(value[3:]))
    except ValueError:
        return None


def _local_candidate(day: date, at: dt_time, tz: ZoneInfo) -> datetime | None:
    """Resolve a civil time; skip spring gaps and use the first fall fold.

    A nonexistent spring-forward time is explicitly skipped. An ambiguous
    fall-back time uses fold=0 (the first occurrence), so each civil slot runs
    at most once.
    """
    naive = datetime.combine(day, at)
    candidate = naive.replace(tzinfo=tz, fold=0)
    round_trip = candidate.astimezone(timezone.utc).astimezone(tz).replace(tzinfo=None)
    if round_trip != naive:
        return None
    return candidate


def next_occurrence(automation: Mapping[str, Any], now: int) -> int | None:
    """Return the next scheduled epoch strictly after ``now``; otherwise None."""
    try:
        tz = ZoneInfo(str(automation.get("timezone") or "UTC"))
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        return None
    schedule = automation.get("times") or []
    parsed = sorted(t for t in (_parse_time(v) for v in schedule) if t is not None)
    if not parsed:
        return None
    try:
        local_day = datetime.fromtimestamp(int(now), timezone.utc).astimezone(tz).date()
    except (ValueError, OverflowError, OSError):
        return None
    for offset in range(0, 370):
        day = local_day + timedelta(days=offset)
        for at in parsed:
            candidate = _local_candidate(day, at, tz)
            if candidate is None:
                continue
            epoch = int(candidate.timestamp())
            if epoch > int(now):
                return epoch
    return None


def _active_image(db: sqlite3.Connection, image_id: str) -> sqlite3.Row | None:
    return db.execute(
        "SELECT * FROM images WHERE id=? AND COALESCE(enabled,0)=1 "
        "AND COALESCE(deleted,0)=0",
        (image_id,),
    ).fetchone()


def choose_image(
    db: sqlite3.Connection,
    automation: Mapping[str, Any] | None,
    image_id: str | None = None,
) -> sqlite3.Row:
    """Choose an enabled image, honoring automation reuse rules.

    An explicitly selected active image is allowed even if it was used before.
    Automatic selection excludes recent images and, when reuse is disabled,
    every previously successful image.
    """
    automation = automation or {}
    if image_id:
        row = _active_image(db, str(image_id))
        if row is None:
            raise ServiceError("Selected image is unavailable or disabled", transient=False)
        return row

    rows = db.execute(
        "SELECT * FROM images WHERE COALESCE(enabled,0)=1 AND COALESCE(deleted,0)=0 "
        "ORDER BY CASE WHEN last_used IS NULL THEN 0 ELSE 1 END, last_used, "
        "COALESCE(use_count,0), created_at, id"
    ).fetchall()
    if not rows:
        raise ServiceError("No enabled images are available", transient=False)

    try:
        avoid_recent = max(0, min(int(automation.get("avoid_recent", 0) or 0), 500))
    except (TypeError, ValueError):
        avoid_recent = 0
    recent_ids: set[str] = set()
    if avoid_recent:
        recent_ids = {
            str(row[0]) for row in db.execute(
                "SELECT image_id FROM jobs WHERE status='succeeded' AND image_id IS NOT NULL "
                "ORDER BY published_at DESC, created_at DESC LIMIT ?",
                (avoid_recent,),
            ).fetchall()
        }

    reuse = bool(automation.get("reuse", True))
    reserved: set[str] = set()
    if not reuse:
        reserved = {
            str(row[0]) for row in db.execute(
                "SELECT image_id FROM jobs WHERE image_id IS NOT NULL "
                "AND status IN ('queued','running','retry')"
            ).fetchall()
        }
    eligible = [row for row in rows if str(row["id"]) not in recent_ids and str(row["id"]) not in reserved]
    if not reuse:
        eligible = [row for row in eligible if int(row["use_count"] or 0) == 0]
    if not eligible:
        message = "No unused images are available" if not reuse else "No image remains outside the recent-use window"
        raise ServiceError(message, transient=False)
    return eligible[0]


@contextmanager
def _transaction(db: sqlite3.Connection) -> Iterator[None]:
    """Run one explicit write transaction, as required by the DB contract."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def _audit(db: sqlite3.Connection, now: int, level: str, message: str) -> None:
    db.execute("INSERT INTO audit(time,level,message) VALUES(?,?,?)", (int(now), level, message[:1000]))


def _runtime_set(db: sqlite3.Connection, key: str, value: str) -> None:
    db.execute(
        "INSERT INTO runtime(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def _get_prepared_marker(db: sqlite3.Connection, job_id: str) -> str | None:
    row = db.execute("SELECT value FROM runtime WHERE key=?", (f"prepared_caption:{job_id}",)).fetchone()
    return None if row is None else str(row[0])


def _caption_digest(caption: str) -> str:
    return hashlib.sha256(caption.encode("utf-8")).hexdigest()


def _normalized_caption(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold()
    return " ".join(re.findall(r"\w+", text, flags=re.UNICODE))


def _too_similar(candidate: str, recent: list[str]) -> bool:
    normalized = _normalized_caption(candidate)
    if len(normalized) < 12:
        return False
    for prior in recent:
        previous = _normalized_caption(prior)
        if previous and (normalized == previous or SequenceMatcher(None, normalized, previous, autojunk=False).ratio() >= SIMILARITY_THRESHOLD):
            return True
    return False


def _collect_secret_strings(value: Any, key: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, Mapping):
        for child_key, child in value.items():
            key_text = str(child_key).casefold()
            if any(word in key_text for word in ("secret", "password", "api_key", "token", "jwt")) and isinstance(child, str) and child:
                found.append(child)
            found.extend(_collect_secret_strings(child, str(child_key)))
    elif isinstance(value, (list, tuple)):
        for child in value:
            found.extend(_collect_secret_strings(child, key))
    return found


def _safe_error(exc: BaseException, configs: Mapping[str, Any] | None = None) -> str:
    if isinstance(exc, ServiceError):
        message = str(getattr(exc, "message", "") or str(exc))
    elif isinstance(exc, sqlite3.Error):
        message = f"Database operation failed ({type(exc).__name__})"
    else:
        # Unexpected exception details can contain credentials or request data.
        message = f"Operation failed ({type(exc).__name__})"
    for secret in sorted(set(_collect_secret_strings(configs or {})), key=len, reverse=True):
        if len(secret) >= 4:
            message = message.replace(secret, "[redacted]")
    message = re.sub(r"(?i)(accessjwt|app_password|api_key|password|token)\s*[:=]\s*\S+", r"\1=[redacted]", message)
    return message[:500] or "Operation failed"


def _is_transient(exc: BaseException) -> bool:
    if isinstance(exc, ServiceError):
        return bool(getattr(exc, "transient", False))
    return isinstance(exc, (TimeoutError, ConnectionError, OSError, sqlite3.OperationalError))


def _safe_iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _job_row(db: sqlite3.Connection, job_id: str) -> sqlite3.Row | None:
    return db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()


class Runner:
    """Polling worker that schedules, leases, and publishes one job per tick."""

    def __init__(self, connect: Callable[[], sqlite3.Connection], get_config: Callable[..., dict[str, Any]]):
        self.connect = connect
        self.get_config = get_config
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lifecycle_lock = threading.Lock()

    def start(self) -> None:
        """Start a daemon polling thread; repeated calls are harmless."""
        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run, name="bluehour-runner", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Stop polling and wait briefly for an in-flight tick to finish."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=LEASE_SECONDS + 5)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:
                # Keep the worker alive. Never log a raw traceback/exception.
                try:
                    db = self.connect()
                    try:
                        now = _now_epoch()
                        with _transaction(db):
                            _audit(db, now, "error", _safe_error(exc))
                            _runtime_set(db, "worker_seen", str(now))
                    finally:
                        db.close()
                except Exception:
                    pass
            self._stop_event.wait(POLL_SECONDS)

    def tick(self, now: int | None = None, times: list[str] | tuple[str, ...] | None = None) -> str | None:
        """Run one deterministic scheduler/claim/process cycle.

        ``times`` optionally overrides configured civil schedule times for tests.
        A scheduled item is created only within a 60-minute catch-up window.
        """
        tick_now = _now_epoch() if now is None else int(now)
        db = self.connect()
        try:
            with _transaction(db):
                _runtime_set(db, "worker_seen", str(tick_now))
            config = self.get_config(db, include_secrets=False) or {}
            automation = dict(config.get("automation") or {})
            if times is not None:
                automation["times"] = list(times)
            with _transaction(db):
                self._expire_old_scheduled(db, tick_now)
                self._prune(db)
                if bool(automation.get("enabled", False)):
                    self._enqueue_due_slots(db, automation, tick_now)
                job = self._claim_one(db, automation, tick_now)
        finally:
            db.close()
        if job is None:
            return None
        self._process(job, tick_now)
        return str(job["id"])

    def _expire_old_scheduled(self, db: sqlite3.Connection, now: int) -> None:
        cutoff = now - SCHEDULE_CATCHUP_SECONDS
        stale = db.execute(
            "SELECT id FROM jobs WHERE kind='scheduled' AND scheduled_at IS NOT NULL "
            "AND scheduled_at<? AND status='queued' AND COALESCE(attempts,0)=0",
            (cutoff,),
        ).fetchall()
        for row in stale:
            changed = db.execute(
                "UPDATE jobs SET status='failed',error=?,lease_until=NULL,lease_token=NULL "
                "WHERE id=? AND kind='scheduled' AND scheduled_at<? "
                "AND status='queued' AND COALESCE(attempts,0)=0",
                ("Scheduled slot expired after the 60-minute catch-up window", row["id"], cutoff),
            ).rowcount
            if changed:
                _audit(db, now, "warning", f"Expired stale scheduled job {row['id']}")

    def _prune(self, db: sqlite3.Connection) -> None:
        """Keep audit logs and finished-job caption markers bounded."""
        db.execute("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 500)")
        db.execute(
            "DELETE FROM runtime WHERE key LIKE 'prepared_caption:%' "
            "AND substr(key, 18) IN (SELECT id FROM jobs WHERE status IN ('succeeded','failed'))"
        )

    def _enqueue_due_slots(self, db: sqlite3.Connection, automation: Mapping[str, Any], now: int) -> None:
        try:
            tz_name = str(automation.get("timezone") or "UTC")
            tz = ZoneInfo(tz_name)
        except (ZoneInfoNotFoundError, ValueError, TypeError):
            _audit(db, now, "warning", "Invalid automation timezone; schedule was not enqueued")
            return
        enabled_since_raw = automation.get("enabled_since", 0)
        try:
            enabled_since = int(enabled_since_raw or 0)
        except (TypeError, ValueError):
            enabled_since = 0
        try:
            configured_times = automation.get("times") or []
            parsed = sorted(t for t in (_parse_time(v) for v in configured_times) if t is not None)
        except TypeError:
            parsed = []
        if not parsed:
            return
        local_day = datetime.fromtimestamp(now, timezone.utc).astimezone(tz).date()
        # A UTC-local date boundary can shift by a day; check two prior civil days.
        for offset in (2, 1, 0):
            day = local_day - timedelta(days=offset)
            for at in parsed:
                candidate = _local_candidate(day, at, tz)
                if candidate is None:  # DST spring gap: explicitly skip this slot.
                    continue
                scheduled_at = int(candidate.timestamp())
                age = now - scheduled_at
                if age < 0 or age > SCHEDULE_CATCHUP_SECONDS or scheduled_at < enabled_since:
                    continue
                slot = f"{tz_name}:{day.isoformat()}T{at.strftime('%H:%M')}"
                job_id = str(uuid.uuid4())
                rkey = make_rkey()
                inserted = db.execute(
                    "INSERT OR IGNORE INTO jobs(id,kind,slot,rkey,status,created_at,scheduled_at,next_attempt) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (job_id, "scheduled", slot, rkey, "queued", now, scheduled_at, scheduled_at),
                ).rowcount
                if inserted:
                    _audit(db, now, "info", f"Queued scheduled slot {slot}")

    def _claim_one(self, db: sqlite3.Connection, automation: Mapping[str, Any], now: int) -> sqlite3.Row | None:
        candidates = db.execute(
            "SELECT * FROM jobs WHERE ((status IN ('queued','retry') AND COALESCE(next_attempt,0)<=?) "
            "OR (status='running' AND COALESCE(lease_until,0)<=?)) "
            "ORDER BY CASE WHEN kind='scheduled' THEN 1 ELSE 0 END, "
            "COALESCE(scheduled_at,created_at),created_at,id LIMIT 200",
            (now, now),
        ).fetchall()
        for candidate in candidates:
            if candidate["kind"] == "scheduled" and not bool(automation.get("enabled", False)):
                continue
            token = str(uuid.uuid4())
            changed = db.execute(
                "UPDATE jobs SET status='running',attempts=COALESCE(attempts,0)+1,lease_until=?,lease_token=? "
                "WHERE id=? AND ((status IN ('queued','retry') AND COALESCE(next_attempt,0)<=?) "
                "OR (status='running' AND COALESCE(lease_until,0)<=?))",
                (now + LEASE_SECONDS, token, candidate["id"], now, now),
            ).rowcount
            if not changed:
                continue
            _audit(db, now, "info", f"Claimed job {candidate['id']} (attempt {int(candidate['attempts'] or 0) + 1})")
            return db.execute("SELECT * FROM jobs WHERE id=?", (candidate["id"],)).fetchone()
        return None

    def _load_configs(self) -> dict[str, Any]:
        db = self.connect()
        try:
            return self.get_config(db, include_secrets=True) or {}
        finally:
            db.close()

    def _renew(self, job_id: str, token: str, now: int | None = None) -> None:
        renew_now = _now_epoch() if now is None else int(now)
        db = self.connect()
        try:
            with _transaction(db):
                changed = db.execute(
                    "UPDATE jobs SET lease_until=? WHERE id=? AND status='running' AND lease_token=?",
                    (renew_now + LEASE_SECONDS, job_id, token),
                ).rowcount
                if not changed:
                    raise _LeaseLost()
        finally:
            db.close()

    def _job_and_image(self, job_id: str, token: str, automation: Mapping[str, Any], now: int) -> tuple[sqlite3.Row, bytes, str, int, int, str | None]:
        db = self.connect()
        try:
            with _transaction(db):
                job = _job_row(db, job_id)
                if job is None or job["status"] != "running" or job["lease_token"] != token:
                    raise _LeaseLost()
                image_id = job["image_id"]
                if not image_id:
                    image = choose_image(db, automation)
                    image_id = str(image["id"])
                    changed = db.execute(
                        "UPDATE jobs SET image_id=? WHERE id=? AND status='running' AND lease_token=?",
                        (image_id, job_id, token),
                    ).rowcount
                    if not changed:
                        raise _LeaseLost()
                    job = _job_row(db, job_id)
                image = db.execute("SELECT * FROM images WHERE id=?", (image_id,)).fetchone()
                if image is None or image["data"] is None:
                    raise _BadJob("Selected image data is missing")
                rkey = job["rkey"]
                if not rkey:
                    rkey = make_rkey()
                    changed = db.execute(
                        "UPDATE jobs SET rkey=? WHERE id=? AND status='running' AND lease_token=? AND rkey IS NULL",
                        (rkey, job_id, token),
                    ).rowcount
                    if not changed:
                        raise _LeaseLost()
                    job = _job_row(db, job_id)
                marker = _get_prepared_marker(db, job_id)
                data = bytes(image["data"])
                return job, data, str(image_id), int(image["width"] or 0), int(image["height"] or 0), marker
        finally:
            db.close()

    def _recent_captions(self, automation: Mapping[str, Any]) -> list[str]:
        try:
            count = max(0, min(int(automation.get("avoid_recent", 0) or 0), 500))
        except (TypeError, ValueError):
            count = 0
        if count == 0:
            return []
        db = self.connect()
        try:
            rows = db.execute(
                "SELECT caption FROM jobs WHERE status='succeeded' AND caption IS NOT NULL "
                "ORDER BY published_at DESC,created_at DESC LIMIT ?", (count,),
            ).fetchall()
            return [str(row[0]) for row in rows if row[0]]
        finally:
            db.close()

    def _save_caption(self, job_id: str, token: str, caption: str, alt: str, now: int) -> None:
        digest = _caption_digest(caption)
        db = self.connect()
        try:
            with _transaction(db):
                changed = db.execute(
                    "UPDATE jobs SET caption=?,alt=? WHERE id=? AND status='running' AND lease_token=?",
                    (caption, alt, job_id, token),
                ).rowcount
                if not changed:
                    raise _LeaseLost()
                _runtime_set(db, f"prepared_caption:{job_id}", digest)
                _audit(db, now, "info", f"Saved stable caption for job {job_id}")
        finally:
            db.close()

    def _save_did(self, job_id: str, token: str, did: str, now: int) -> None:
        db = self.connect()
        try:
            with _transaction(db):
                row = _job_row(db, job_id)
                if row is None or row["status"] != "running" or row["lease_token"] != token:
                    raise _LeaseLost()
                existing = row["did"]
                if existing and existing != did:
                    raise _BadJob("Bluesky account changed; refusing to reuse this record key")
                db.execute("UPDATE jobs SET did=? WHERE id=? AND status='running' AND lease_token=?", (did, job_id, token))
                _audit(db, now, "info", f"Saved Bluesky identity for job {job_id}")
        finally:
            db.close()

    def _finish_success(self, job_id: str, token: str, result: Mapping[str, Any], post_url: str, now: int) -> bool:
        db = self.connect()
        try:
            with _transaction(db):
                row = _job_row(db, job_id)
                if row is None or row["status"] != "running" or row["lease_token"] != token:
                    return False
                changed = db.execute(
                    "UPDATE jobs SET status='succeeded',uri=?,cid=?,post_url=?,published_at=?,error=NULL,"
                    "lease_until=NULL,lease_token=NULL WHERE id=? AND status='running' AND lease_token=?",
                    (result.get("uri"), result.get("cid"), post_url, now, job_id, token),
                ).rowcount
                if not changed:
                    return False
                if row["image_id"]:
                    db.execute(
                        "UPDATE images SET use_count=COALESCE(use_count,0)+1,last_used=? WHERE id=?",
                        (now, row["image_id"]),
                    )
                _audit(db, now, "info", f"Published job {job_id}")
                return True
        finally:
            db.close()

    def _mark_failure(self, job_id: str, token: str, exc: BaseException, configs: Mapping[str, Any], now: int) -> None:
        message = _safe_error(exc, configs)
        transient = _is_transient(exc)
        db = self.connect()
        try:
            with _transaction(db):
                row = _job_row(db, job_id)
                if row is None or row["status"] != "running" or row["lease_token"] != token:
                    return
                attempts = max(1, int(row["attempts"] or 1))
                if transient:
                    delay = min(MAX_RETRY_DELAY, 30 * (2 ** min(max(attempts - 1, 0), 10)))
                    status = "retry"
                    next_attempt = now + delay
                    error = f"Transient: {message}"
                    level = "warning"
                else:
                    status = "failed"
                    next_attempt = now
                    error = message
                    level = "error"
                changed = db.execute(
                    "UPDATE jobs SET status=?,next_attempt=?,error=?,lease_until=NULL,lease_token=NULL "
                    "WHERE id=? AND status='running' AND lease_token=?",
                    (status, next_attempt, error[:500], job_id, token),
                ).rowcount
                if changed:
                    _audit(db, now, level, f"Job {job_id} {status}: {message}")
        finally:
            db.close()

    def _process(self, claimed: sqlite3.Row, claimed_at: int) -> None:
        job_id = str(claimed["id"])
        token = str(claimed["lease_token"])
        configs: dict[str, Any] = {}
        try:
            configs = self._load_configs()
            automation = configs.get("automation") or {}
            job, image_bytes, image_id, width, height, marker = self._job_and_image(
                job_id, token, automation, claimed_at
            )
            self._renew(job_id, token)

            raw_caption = job["caption"]
            alt = str(job["alt"] or "")
            caption_is_prepared = bool(raw_caption) and marker == _caption_digest(str(raw_caption))
            if not caption_is_prepared:
                blogger = configs.get("blogger") or {}
                if not raw_caption:
                    recent = self._recent_captions(automation)
                    ai = configs.get("ai") or {}
                    chosen_caption: str | None = None
                    chosen_alt = ""
                    for _ in range(MAX_CAPTION_GENERATIONS):
                        self._renew(job_id, token)
                        generated = generate_caption(ai, image_bytes, recent)
                        if not isinstance(generated, (tuple, list)) or len(generated) < 2:
                            raise _BadJob("Caption integration returned an invalid draft")
                        draft, generated_alt = generated[0], generated[1]
                        if not isinstance(draft, str) or not draft.strip():
                            raise _BadJob("Caption integration returned an empty caption")
                        formatted = format_caption(draft, blogger)
                        if not isinstance(formatted, str) or not formatted.strip():
                            raise _BadJob("Caption formatter returned an empty caption")
                        chosen_caption = formatted
                        chosen_alt = str(generated_alt or "")
                        if not _too_similar(formatted, recent):
                            break
                    else:
                        raise _BadJob("Generated caption remained too similar to a recent post")
                    raw_caption = chosen_caption
                    alt = chosen_alt
                else:
                    formatted = format_caption(str(raw_caption), blogger)
                    if not isinstance(formatted, str) or not formatted.strip():
                        raise _BadJob("Caption formatter returned an empty caption")
                    raw_caption = formatted
                self._save_caption(job_id, token, str(raw_caption), alt, _now_epoch())

            # The immutable caption, image selection and rkey are persisted
            # before login/publish. The DID is persisted before any remote write.
            bsky = configs.get("bluesky") or configs.get("bsky") or {}
            self._renew(job_id, token)
            session = bsky_login(bsky)
            if not isinstance(session, Mapping) or not session.get("did"):
                raise _BadJob("Bluesky login returned no DID")
            did = str(session["did"])
            if job["did"] and str(job["did"]) != did:
                raise _BadJob("Bluesky account changed; refusing to reuse this record key")
            self._save_did(job_id, token, did, _now_epoch())
            self._renew(job_id, token)

            # Retry first checks the same repo/key to recover a prior ambiguous
            # remote success. Never create a second post under another DID.
            if int(job["attempts"] or 1) > 1:
                existing = bsky_find(session, str(job["rkey"]))
                if existing:
                    result = existing
                    handle = str(session.get("handle") or "")
                    post_url = str(existing.get("url") or self._post_url(handle, str(job["rkey"])))
                    self._finish_success(job_id, token, result, post_url, _now_epoch())
                    return

            self._renew(job_id, token)
            result = bsky_publish(
                session,
                str(job["rkey"]),
                image_bytes,
                str(raw_caption),
                alt,
                width,
                height,
                _safe_iso(_now_epoch()),
            )
            if not isinstance(result, Mapping) or not result.get("uri") or not result.get("cid"):
                raise ServiceError("Bluesky publish returned an incomplete result", transient=True)
            handle = str(session.get("handle") or "")
            post_url = str(result.get("url") or self._post_url(handle, str(job["rkey"])))
            self._finish_success(job_id, token, result, post_url, _now_epoch())
        except _LeaseLost:
            # A newer owner holds the fencing token; do not mutate its state.
            return
        except Exception as exc:
            try:
                self._mark_failure(job_id, token, exc, configs, _now_epoch())
            except Exception:
                # The lease may have expired or the database may be temporarily down.
                return

    @staticmethod
    def _post_url(handle: str, rkey: str) -> str:
        if not handle:
            return ""
        return f"https://bsky.app/profile/{quote(handle, safe='.-_')}/post/{quote(rkey, safe='.-_')}"

    def queue_manual(
        self,
        image_id: str | None = None,
        caption: str | None = None,
        alt: str | None = None,
        now: int | None = None,
    ) -> str:
        """Queue a manual post, preserving its edited caption and record key."""
        created = _now_epoch() if now is None else int(now)
        job_id = str(uuid.uuid4())
        rkey = make_rkey()
        db = self.connect()
        try:
            config = self.get_config(db, include_secrets=False) or {}
            automation = config.get("automation") or {}
            with _transaction(db):
                if image_id:
                    choose_image(db, automation, image_id=str(image_id))
                db.execute(
                    "INSERT INTO jobs(id,kind,slot,rkey,status,created_at,next_attempt,image_id,caption,alt) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (job_id, "manual", None, rkey, "queued", created, created, image_id,
                     caption if caption and caption.strip() else None, alt),
                )
                _audit(db, created, "info", f"Queued manual job {job_id}")
        finally:
            db.close()
        return job_id

    def retry(self, job_id: str, now: int | None = None) -> bool:
        """Explicitly retry a failed job without changing its rkey or draft."""
        retry_now = _now_epoch() if now is None else int(now)
        db = self.connect()
        try:
            with _transaction(db):
                row = _job_row(db, str(job_id))
                if row is None or row["status"] != "failed":
                    return False
                # Keep the original kind and unique civil slot. A retry is the
                # same job/rkey; its fresh next_attempt makes it eligible again.
                changed = db.execute(
                    "UPDATE jobs SET status='retry',next_attempt=?,error=NULL,lease_until=NULL,lease_token=NULL "
                    "WHERE id=? AND status='failed'",
                    (retry_now, str(job_id)),
                ).rowcount
                if changed:
                    _audit(db, retry_now, "info", f"Explicitly retried job {job_id} with its existing rkey")
                return bool(changed)
        finally:
            db.close()
