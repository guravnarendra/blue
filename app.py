"""BlueHour admin API. Run `python app.py` for local development."""
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import wraps
from hashlib import sha256
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
import time
import uuid

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, jsonify, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

import integrations as ext
from integrations import ServiceError
from worker import Runner, choose_image, make_rkey, next_occurrence

VERSION = '1.0.0'
HERE = Path(__file__).resolve().parent
UPLOAD_LIMIT = 50 * 1024 * 1024
SESSION_TTL = 12 * 3600
PAGE = 36
US_CI = re.compile(r'[A-Za-z0-9._@-]{2,64}')
HANDLE = re.compile(r'(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$')
APP_PASSWORD = re.compile(r'[a-zA-Z0-9]{4}(?:-[a-zA-Z0-9]{4}){3}')
TIME = re.compile(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]')
DEFAULTS = {
    'ai': dict(provider='openai', endpoint='https://api.openai.com/v1', model='gpt-4.1-mini',
               prompt='Write like a thoughtful human sharing a photograph. Start with a concrete visual detail. Be concise, curious, and warm. Avoid inventing context or clichés.',
               temperature=0.8, emojis=False, hashtags=False, verified_at=None),
    'bluesky': dict(handle='', did=None, display_name=None, verified_at=None),
    'blogger': dict(url='', enabled=False, placement='end'),
    'automation': dict(enabled=False, timezone='Asia/Kolkata', times=['09:00'], reuse=False, avoid_recent=5, enabled_since=0),
}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS admin (id INTEGER PRIMARY KEY CHECK (id=1), username TEXT NOT NULL, pw_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_limits (name TEXT PRIMARY KEY, count INTEGER NOT NULL, first INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runtime (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS images (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, width INTEGER NOT NULL, height INTEGER NOT NULL, data BLOB,
 thumbnail BLOB, sha256 TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, deleted INTEGER NOT NULL DEFAULT 0,
 use_count INTEGER NOT NULL DEFAULT 0, last_used INTEGER, created_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS active_image_hash ON images(sha256) WHERE deleted=0;
CREATE INDEX IF NOT EXISTS image_listing ON images(deleted, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, slot TEXT UNIQUE, rkey TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
 created_at INTEGER NOT NULL, scheduled_at INTEGER, next_attempt INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
 lease_until INTEGER, lease_token TEXT, image_id TEXT REFERENCES images(id), caption TEXT, alt TEXT, error TEXT,
 did TEXT, uri TEXT, cid TEXT, post_url TEXT, published_at INTEGER);
CREATE INDEX IF NOT EXISTS due_jobs ON jobs(status, next_attempt, lease_until);
CREATE INDEX IF NOT EXISTS history_order ON jobs(created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, level TEXT NOT NULL, message TEXT NOT NULL);
'''
JOB_FIELDS = '''j.id,j.kind,j.status,j.created_at,j.scheduled_at,j.next_attempt,j.attempts,j.image_id,
 i.name AS image_name,j.caption,j.alt,j.error,j.post_url,j.published_at'''


class InputError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def now():
    return int(time.time())


def clean_text(data, key, default='', limit=1000):
    value = data.get(key, default)
    if not isinstance(value, str) or len(value) > limit or '\x00' in value:
        raise InputError(f'Enter a valid value for {key.replace("_", " ")} (at most {limit} characters).')
    return value.strip()


def flag(data, key, default):
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise InputError(f'{key.replace("_", " ").capitalize()} must be on or off.')
    return value


def dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def audit(db, message, level='info'):
    db.execute('INSERT INTO audit(time,level,message) VALUES (?,?,?)', (now(), level, message))


@contextmanager
def transaction(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield db
    except BaseException:
        db.rollback()
        raise
    else:
        db.commit()


def persistent_key(path):
    # Atomic publication avoids two overlapping starts generating different keys.
    if not path.exists():
        tmp = path.with_name(f'.{path.name}.{secrets.token_hex(8)}')
        try:
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
                f.write(Fernet.generate_key())
                f.flush(); os.fsync(f.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass
        finally:
            tmp.unlink(missing_ok=True)
    return path.read_bytes().strip()


def create_app(data_dir=None, *, admin_username=None, admin_password=None, secure_cookie=None):
    os.umask(0o077)
    railway = bool(os.getenv('RAILWAY_ENVIRONMENT_ID') or os.getenv('RAILWAY_PROJECT_ID'))
    mount = os.getenv('RAILWAY_VOLUME_MOUNT_PATH')
    if railway and data_dir is None and not mount:
        raise RuntimeError('Railway persistent storage is required. Attach a volume at /data before deploying.')
    root = Path(data_dir or os.getenv('DATA_DIR') or mount or (HERE / 'data')).resolve()
    if railway and data_dir is None and (not Path(mount).is_mount() or not root.is_relative_to(Path(mount).resolve())):
        raise RuntimeError('DATA_DIR must be on the attached Railway volume.')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    db_path = root / 'bluehour.sqlite3'
    keyfile = root / 'bluehour.key'
    if db_path.exists() and not keyfile.exists():
        raise RuntimeError('The installation key is missing. Restore bluehour.key with the database; a new key cannot decrypt settings.')
    key = persistent_key(keyfile)
    cipher = Fernet(key)
    bytes_budget = int(os.getenv('IMAGE_STORAGE_LIMIT_BYTES', '1073741824'))
    started = now()

    app = Flask(__name__, static_folder=str(HERE / 'static'))
    app.config.update(SECRET_KEY=sha256(b'bluehour-session-v1:' + key).digest(),
                      MAX_CONTENT_LENGTH=UPLOAD_LIMIT, MAX_FORM_MEMORY_SIZE=512 * 1024,
                      MAX_FORM_PARTS=104, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE='Strict',
                      SESSION_COOKIE_SECURE=((railway or os.getenv('COOKIE_SECURE') == '1') if secure_cookie is None else secure_cookie),
                      PERMANENT_SESSION_LIFETIME=SESSION_TTL, SESSION_REFRESH_EACH_REQUEST=False)

    def connect():
        db = sqlite3.connect(db_path, isolation_level=None, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=10000')
        return db

    @contextmanager
    def db_conn():
        db = connect()
        try:
            yield db
        finally:
            db.close()

    def get_config(db, include_secrets=False):
        cfg = {r['key']: json.loads(r['value']) for r in db.execute('SELECT key,value FROM settings')}
        for section, field in [('ai', 'api_key'), ('bluesky', 'app_password')]:
            token = cfg[section].pop(field + '_enc', None)
            if include_secrets and token:
                try:
                    cfg[section][field] = cipher.decrypt(token.encode()).decode()
                except (InvalidToken, ValueError):
                    raise ServiceError('Stored credentials could not be decrypted. Restore the installation key.') from None
            elif not include_secrets:
                cfg[section][field + '_configured'] = bool(token)
        return cfg

    def save_conf(db, section, value):
        db.execute('UPDATE settings SET value=? WHERE key=?', (dump(value), section))

    with db_conn() as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript(SCHEMA)
        with transaction(db):
            if not db.execute('SELECT 1 FROM admin').fetchone():
                user = admin_username if admin_username is not None else os.getenv('ADMIN_USERNAME', 'admin')
                password = admin_password if admin_password is not None else os.getenv('ADMIN_PASSWORD', '')
                if not US_CI.fullmatch(user) or not 12 <= len(password) <= 128:
                    raise RuntimeError('Set ADMIN_USERNAME (2–64 letters, digits, or ._@-) and ADMIN_PASSWORD (12–128 characters) for the first launch.')
                db.execute('INSERT INTO admin VALUES (1,?,?)', (user, generate_password_hash(password, method='scrypt')))
                audit(db, 'BlueHour was initialized. Automation is paused.')
            for name, value in DEFAULTS.items():
                db.execute('INSERT OR IGNORE INTO settings(key,value) VALUES (?,?)', (name, dump(value)))
    dummy_hash = generate_password_hash(secrets.token_urlsafe(24), method='scrypt')
    runner = Runner(connect, get_config)
    app.extensions.update(bluehour_runner=runner, bluehour_db=connect, bluehour_config=get_config)

    @app.after_request
    def headers(response):
        response.headers['Content-Security-Policy'] = ("default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        if app.config['SESSION_COOKIE_SECURE']:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        if request.path == '/' or request.path.startswith('/api/'):
            response.headers['Cache-Control'] = 'no-store'
        return response

    @app.errorhandler(InputError)
    def bad_input(error):
        return jsonify(error=str(error)), error.status

    @app.errorhandler(ServiceError)
    def service_error(error):
        return jsonify(error=str(error)), (503 if error.transient else 422)

    @app.errorhandler(HTTPException)
    def http_error(error):
        messages = {404:'This resource was not found.', 405:'This action is not supported.', 413:'This upload exceeds the 50 MB or file-count limit.', 400:'The request could not be read.', 415:'The request must send JSON.'}
        return jsonify(error=messages.get(error.code, 'The request could not be completed.')), error.code

    @app.errorhandler(Exception)
    def internal_error(error):
        # Do not log exception payloads from third-party clients or request bodies.
        app.logger.error('Request failed: %s', type(error).__name__)
        return jsonify(error='BlueHour hit an internal error. Check the deployment logs.'), 500

    def payload():
        if not request.is_json:
            raise InputError('Send a JSON request.', 415)
        data = request.get_json()
        if not isinstance(data, dict):
            raise InputError('Send a JSON object.')
        return data

    def digest_session(raw):
        return sha256(raw.encode()).hexdigest()

    def username(db):
        raw = session.get('sid')
        if not raw:
            return None
        row = db.execute('SELECT a.username FROM admin a JOIN sessions s ON s.digest=? AND s.expires>? WHERE a.id=1',
                         (digest_session(raw), now())).fetchone()
        return row['username'] if row else None

    def session_reply(name=None):
        if 'csrf' not in session:
            session['csrf'] = secrets.token_urlsafe(24)
        return jsonify(authenticated=bool(name), csrf=session['csrf'], **({'username': name} if name else {}))

    def new_session(db):
        sid = secrets.token_urlsafe(32)
        db.execute('DELETE FROM sessions WHERE expires<=?', (now(),))
        db.execute('INSERT INTO sessions VALUES (?,?)', (digest_session(sid), now() + SESSION_TTL))
        session.clear()
        session.permanent = True
        session['sid'] = sid

    def guard(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            with db_conn() as db:
                if not username(db):
                    raise InputError('Sign in to continue.', 401)
            return fn(*args, **kwargs)
        return wrapped

    @app.before_request
    def csrf_check():
        if request.method in ('GET', 'HEAD', 'OPTIONS') or not request.path.startswith('/api/'):
            return None
        got = request.headers.get('X-CSRF-Token', '')
        expected = session.get('csrf', '')
        if not got or not got.isascii() or not expected or not hmac.compare_digest(got, expected):
            raise InputError('Your session changed. Refresh and try again.', 403)
        if request.endpoint != 'upload' and (request.content_length or 0) > 64 * 1024:
            raise InputError('This request is too large.', 413)
        return None

    @app.get('/')
    def index():
        return send_file(HERE / 'static' / 'index.html', max_age=0)

    def heartbeat(db, t=None):
        row = db.execute("SELECT value FROM runtime WHERE key='worker_seen'").fetchone()
        seen = int(row['value']) if row else None
        return bool(seen and (t or now()) - seen < 240), seen

    @app.get('/healthz')
    def health():
        with db_conn() as db:
            alive, _ = heartbeat(db)
        return jsonify(status='ready' if alive else 'starting'), (200 if alive else 503)

    @app.get('/api/session')
    def get_session():
        with db_conn() as db:
            return session_reply(username(db))

    @app.post('/api/login')
    def login():
        data = payload()
        ident = clean_text(data, 'username', limit=64)
        password = data.get('password')
        if not isinstance(password, str) or len(password) > 128:
            raise InputError('Check the username and password.', 401)
        # One persistent aggregate limit: client headers never influence throttling.
        with db_conn() as db:
            with transaction(db):
                t = now()
                row = db.execute("SELECT count,first FROM login_limits WHERE name='admin'").fetchone()
                if row and row['count'] >= 14 and t - row['first'] < 300:
                    raise InputError('Too many sign-in attempts. Wait five minutes and try again.', 429)
                if row and t - row['first'] < 300:
                    db.execute("UPDATE login_limits SET count=count+1 WHERE name='admin'")
                else:
                    db.execute("INSERT OR REPLACE INTO login_limits VALUES ('admin',1,?)", (t,))
            user = db.execute('SELECT * FROM admin').fetchone()
            if not check_password_hash(user['pw_hash'] if ident == user['username'] else dummy_hash, password) or ident != user['username']:
                raise InputError('Check the username and password.', 401)
            with transaction(db):
                # Do not create a session with a password that changed during verification.
                if db.execute('SELECT pw_hash FROM admin').fetchone()[0] != user['pw_hash']:
                    raise InputError('Please sign in again.', 401)
                old_sid = session.get('sid')
                if old_sid:
                    db.execute('DELETE FROM sessions WHERE digest=?', (digest_session(old_sid),))
                db.execute("DELETE FROM login_limits WHERE name='admin'")
                new_session(db)
                audit(db, 'Admin signed in.')
            return session_reply(user['username'])

    @app.post('/api/logout')
    @guard
    def logout():
        with db_conn() as db:
            db.execute('DELETE FROM sessions WHERE digest=?', (digest_session(session['sid']),))
        session.clear()
        return session_reply()

    @app.post('/api/password')
    @guard
    def password_change():
        data = payload()
        old, new = data.get('current_password'), data.get('new_password')
        if not isinstance(new, str) or not 12 <= len(new) <= 128 or not isinstance(old, str) or len(old) > 128 or old == new:
            raise InputError('Use a different new password with 12–128 characters.')
        with db_conn() as db:
            row = db.execute('SELECT * FROM admin').fetchone()
            if not check_password_hash(row['pw_hash'], old):
                raise InputError('The current password is incorrect.')
            hashed = generate_password_hash(new, method='scrypt')
            with transaction(db):
                if db.execute('UPDATE admin SET pw_hash=? WHERE id=1 AND pw_hash=?', (hashed, row['pw_hash'])).rowcount != 1:
                    raise InputError('The password changed already. Sign in again.', 409)
                db.execute('DELETE FROM sessions')
                new_session(db)
                audit(db, 'Admin password changed; other sessions revoked.')
            return session_reply(row['username'])

    def job(db, jid):
        row = db.execute(f'SELECT {JOB_FIELDS} FROM jobs j LEFT JOIN images i ON j.image_id=i.id WHERE j.id=?', (jid,)).fetchone()
        if not row:
            raise InputError('That post was not found.', 404)
        return dict(row)

    def media_stats(db, automation):
        row = db.execute('''SELECT count(*) images,
          coalesce(sum(enabled=1 AND (? OR use_count=0)),0) available,
          coalesce(sum(use_count>0),0) used,coalesce(sum(enabled=0),0) disabled
          FROM images WHERE deleted=0''', (int(automation['reuse']),)).fetchone()
        return dict(row)

    def logs(db, limit):
        return [dict(r) for r in db.execute('SELECT time,level,message FROM audit ORDER BY id DESC LIMIT ?', (limit,))]

    @app.get('/api/overview')
    @guard
    def overview():
        t = now()
        with db_conn() as db:
            settings = get_config(db)
            a = settings['automation']
            zone = ZoneInfo(a['timezone'])
            start = datetime.fromtimestamp(t, zone).replace(hour=0, minute=0, second=0, microsecond=0)
            end = start + timedelta(days=1)
            counts = dict(db.execute("""SELECT count(*) published,coalesce(sum(published_at>=? AND published_at<?),0) today,
                                       max(published_at) last FROM jobs WHERE status='succeeded'""", (int(start.timestamp()), int(end.timestamp()))).fetchone())
            last = counts.pop('last')
            media = media_stats(db, a)
            counts.update(images=media['images'], available=media['available'])
            recent = [dict(r) for r in db.execute(f'SELECT {JOB_FIELDS} FROM jobs j LEFT JOIN images i ON i.id=j.image_id ORDER BY j.created_at DESC,j.id DESC LIMIT 5')]
            return jsonify(stats=counts, settings=settings, next_run=next_occurrence(a, t), last_success=last,
                           recent=recent, activity=logs(db, 8), worker_alive=heartbeat(db)[0])

    @app.get('/api/config')
    @guard
    def config():
        with db_conn() as db:
            return jsonify(get_config(db))

    @app.put('/api/config/<section>')
    @guard
    def set_config(section):
        if section not in DEFAULTS:
            raise InputError('Unknown settings section.', 404)
        data = payload()
        with db_conn() as db, transaction(db):
            settings = get_config(db)
            old = json.loads(db.execute('SELECT value FROM settings WHERE key=?', (section,)).fetchone()[0])
            val = old.copy()
            if section == 'ai':
                val['provider'] = clean_text(data, 'provider', old['provider'], 20)
                if val['provider'] not in ('openai','openrouter','compatible'):
                    raise InputError('Choose a supported OpenAI-compatible provider.')
                val['endpoint'] = ext.validate_ai_endpoint(clean_text(data, 'endpoint', old['endpoint'], 500))
                val['model'] = clean_text(data, 'model', old['model'], 160)
                if not val['model']:
                    raise InputError('Enter a vision-capable model name.')
                val['prompt'] = clean_text(data, 'prompt', old['prompt'], 6000)
                temp = data.get('temperature', old['temperature'])
                if type(temp) not in (int,float) or not 0 <= temp <= 2:
                    raise InputError('Temperature must be between 0 and 2.')
                val['temperature'] = temp
                val['emojis'] = flag(data,'emojis',old['emojis'])
                val['hashtags'] = flag(data,'hashtags',old['hashtags'])
                secret = clean_text(data,'api_key',limit=2048)
                if secret:
                    if not secret.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in secret):
                        raise InputError('Enter a valid API key without spaces.')
                    val['api_key_enc'] = cipher.encrypt(secret.encode()).decode()
                elif val['endpoint'] != old['endpoint'] or flag(data, 'disconnect', False):
                    val.pop('api_key_enc', None)
                if secret or flag(data, 'disconnect', False) or any(val[k] != old[k] for k in ('provider','endpoint','model','temperature')):
                    val['verified_at'] = None
            elif section == 'bluesky':
                val['handle'] = clean_text(data,'handle',old['handle'],253).removeprefix('@').lower()
                if val['handle'] and not HANDLE.fullmatch(val['handle']):
                    raise InputError('Enter your Bluesky handle, such as you.bsky.social.')
                secret = clean_text(data,'app_password',limit=100)
                if flag(data,'disconnect',False):
                    val.update(handle='', verified_at=None, did=None, display_name=None)
                    val.pop('app_password_enc', None)
                elif secret or val['handle'] != old['handle']:
                    if secret:
                        if not val['handle'] or not APP_PASSWORD.fullmatch(secret):
                            raise InputError('Enter a Bluesky App Password (xxxx-xxxx-xxxx-xxxx), not your account password.')
                        val['app_password_enc'] = cipher.encrypt(secret.encode()).decode()
                    else:
                        val.pop('app_password_enc', None)
                    val.update(verified_at=None, did=None, display_name=None)
            elif section == 'blogger':
                url = clean_text(data,'url',old['url'],2000)
                val['url'] = ext.normalize_blogger_url(url) if url else ''
                val['enabled'] = flag(data,'enabled',old['enabled'])
                if val['enabled'] and not val['url']:
                    raise InputError('Add an HTTPS article URL before enabling link attachment.')
                # Also ensure a link fits in one Bluesky post.
                if val['url']:
                    ext.format_caption('', {**val, 'enabled': True})
                val['placement'] = clean_text(data,'placement',old['placement'],10)
                if val['placement'] not in ('start','end'):
                    raise InputError('Choose Start or End for link placement.')
            else:
                val['enabled'] = flag(data,'enabled',old['enabled'])
                val['reuse'] = flag(data,'reuse',old['reuse'])
                val['timezone'] = clean_text(data,'timezone',old['timezone'],100)
                try:
                    if val['timezone'] not in zones:
                        raise ZoneInfoNotFoundError(val['timezone'])
                    ZoneInfo(val['timezone'])
                except (ZoneInfoNotFoundError, ValueError):
                    raise InputError('Choose an IANA timezone.') from None
                times = data.get('times', old['times'])
                if not isinstance(times,list) or not 1 <= len(times) <= 12 or not all(isinstance(x,str) and TIME.fullmatch(x) for x in times) or len(set(times)) != len(times):
                    raise InputError('Enter 1–12 different daily times in HH:MM format.')
                val['times'] = sorted(times)
                avoid = data.get('avoid_recent', old['avoid_recent'])
                if type(avoid) is not int or not 0 <= avoid <= 100:
                    raise InputError('Recently used image count must be between 0 and 100.')
                val['avoid_recent'] = avoid
                if val['enabled'] and not old['enabled']:
                    verify_ready(settings, ai_needed=True)
                    choose_image(db, val)
                if val['enabled'] != old['enabled'] or val['timezone'] != old['timezone'] or val['times'] != old['times']:
                    val['enabled_since'] = now()
                    db.execute("UPDATE jobs SET status='failed',error='This slot was canceled by a schedule change.',next_attempt=NULL WHERE kind='scheduled' AND status='queued' AND attempts=0")
            save_conf(db, section, val)
            if section in ('ai','bluesky') and not val.get('verified_at') and settings['automation']['enabled']:
                a = settings['automation']
                a.update(enabled=False, enabled_since=now())
                save_conf(db, 'automation', a)
                audit(db, 'Automation paused because an integration needs verification.', 'warning')
            audit(db, {'ai':'AI settings updated.','bluesky':'Bluesky connection settings updated.','blogger':'Article link settings updated.','automation': 'Automation schedule saved.' if val.get('enabled') else 'Automation paused; settings saved.'}[section])
            return jsonify(get_config(db)[section])

    def verify_ready(cfg, ai_needed):
        if not cfg['bluesky'].get('verified_at') or not cfg['bluesky'].get('did'):
            raise InputError('Save and verify your Bluesky connection first.', 409)
        if ai_needed and not cfg['ai'].get('verified_at'):
            raise InputError('Save and test your vision model first.', 409)

    def record_cooldown(key, seconds):
        with db_conn() as db, transaction(db):
            row = db.execute('SELECT value FROM runtime WHERE key=?', (key,)).fetchone()
            if row and now() - int(row['value']) < seconds:
                raise InputError('Please wait a few seconds before trying again.', 429)
            db.execute('INSERT OR REPLACE INTO runtime VALUES (?,?)', (key, str(now())))

    @app.post('/api/test/<section>')
    @guard
    def test(section):
        payload()
        if section not in ('ai','bluesky'):
            raise InputError('Unknown integration.',404)
        record_cooldown('connection_test_' + section, 4)
        with db_conn() as db:
            settings = get_config(db, True)
            chain = db.execute('SELECT value FROM settings WHERE key=?', (section,)).fetchone()[0]
        if section == 'ai' and not settings['ai'].get('api_key'):
            raise InputError('Save the API key before testing.')
        if section == 'bluesky' and not settings['bluesky'].get('app_password'):
            raise InputError('Save your handle and App Password before testing.')
        try:
            if section == 'ai':
                ext.test_ai(settings['ai'])
                updates = {}
                message = 'Vision model verified using a sample image.'
            else:
                conn = ext.bsky_login(settings['bluesky'])
                updates = {k:conn.get(k) for k in ('did','display_name','handle')}
                message = 'Bluesky is connected.'
        except ServiceError as error:
            with db_conn() as db:
                audit(db, f'{"AI" if section == "ai" else "Bluesky"} connection test failed.', 'warning')
            raise error
        with db_conn() as db, transaction(db):
            val = json.loads(chain)
            val.update(updates, verified_at=now())
            if db.execute('UPDATE settings SET value=? WHERE key=? AND value=?', (dump(val),section,chain)).rowcount != 1:
                raise InputError('These settings changed during the test. Test again.',409)
            audit(db,message)
        return jsonify(message=message)

    zones = sorted(available_timezones() | {'UTC'})

    @app.get('/api/timezones')
    @guard
    def timezones():
        return jsonify(items=zones)

    def offset():
        value = request.args.get('offset', '0')
        if not re.fullmatch(r'[0-9]{1,8}', value):
            raise InputError('Invalid results page.')
        return int(value)

    @app.get('/api/images')
    @guard
    def images():
        at = offset()
        with db_conn() as db:
            rows = [dict(r) for r in db.execute('''SELECT id,name,width,height,length(data) bytes,enabled,use_count,last_used,created_at
                   FROM images WHERE deleted=0 ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?''',(PAGE+1,at))]
            for row in rows:
                row['enabled'] = bool(row['enabled'])
            return jsonify(items=rows[:PAGE], next_offset=at+PAGE if len(rows)>PAGE else None,
                           stats=media_stats(db,get_config(db)['automation']))

    @app.post('/api/images')
    @guard
    def upload():
        files = request.files.getlist('files')
        if not files or len(files)>100:
            raise InputError('Select between 1 and 100 files.')
        added=0; skipped=0; warnings=[]; seen=0; expanded=0
        truncated = False
        for uploaded in files:
            if truncated:
                break
            try:
                entries = ext.expand_upload(uploaded.filename or 'Image', uploaded.stream.read(UPLOAD_LIMIT + 1))
                for label, raw in entries:
                    seen += 1; expanded += len(raw)
                    if seen > 250 or expanded > 200 * 1024 * 1024:
                        warnings.append('Batch limit reached. Upload remaining images in another request.')
                        truncated = True
                        break
                    try:
                        img = ext.normalize_upload(raw)
                    except ServiceError as error:
                        warnings.append(f'{label}: {error}'); skipped += 1
                        continue
                    with db_conn() as db, transaction(db):
                        if db.execute('SELECT 1 FROM images WHERE sha256=? AND deleted=0', (img['sha256'],)).fetchone():
                            skipped += 1
                            warnings.append(f'{label}: already in the library.')
                            continue
                        used = db.execute('SELECT coalesce(sum(length(data)+length(thumbnail)),0) FROM images WHERE data IS NOT NULL').fetchone()[0]
                        if used + len(img['data']) + len(img['thumbnail']) > bytes_budget:
                            skipped += 1; truncated = True
                            warnings.append('The image storage quota has been reached.')
                            break
                        db.execute('INSERT INTO images(id,name,width,height,data,thumbnail,sha256,created_at) VALUES (?,?,?,?,?,?,?,?)',
                                   (uuid.uuid4().hex,label,img['width'],img['height'],img['data'],img['thumbnail'],img['sha256'],now()))
                        added += 1
            except ServiceError as error:
                warnings.append(str(error)); skipped += 1
        if added:
            with db_conn() as db:
                audit(db, f'Added {added} image{"s" if added != 1 else ""} to the library.')
        return jsonify(added=added, skipped=skipped, warnings=warnings[:20])

    @app.get('/api/images/<iid>/<size>')
    @guard
    def image_file(iid, size):
        if size not in ('file','thumb'):
            raise InputError('That image was not found.',404)
        col = 'thumbnail' if size == 'thumb' else 'data'
        with db_conn() as db:
            row = db.execute(f'SELECT {col} FROM images WHERE id=? AND deleted=0', (iid,)).fetchone()
        if not row or row[0] is None:
            raise InputError('That image was not found.',404)
        return send_file(io.BytesIO(row[0]), mimetype='image/jpeg', max_age=0, download_name='bluehour-image.jpg')

    @app.patch('/api/images/<iid>')
    @guard
    def image_toggle(iid):
        data = payload()
        if 'enabled' not in data:
            raise InputError('Send enabled or disabled.')
        enabled = flag(data, 'enabled', True)
        with db_conn() as db, transaction(db):
            if not db.execute('UPDATE images SET enabled=? WHERE id=? AND deleted=0', (int(enabled), iid)).rowcount:
                raise InputError('That image was not found.',404)
            audit(db, 'Image enabled.' if enabled else 'Image disabled.')
        return jsonify(enabled=enabled)

    @app.delete('/api/images/<iid>')
    @guard
    def image_delete(iid):
        with db_conn() as db, transaction(db):
            if db.execute("SELECT 1 FROM jobs WHERE image_id=? AND status IN ('queued','running','retry')", (iid,)).fetchone():
                raise InputError('This image is attached to a pending post. Wait for the post to finish before deleting it.',409)
            if not db.execute('UPDATE images SET enabled=0,deleted=1,data=NULL,thumbnail=NULL WHERE id=? AND deleted=0', (iid,)).rowcount:
                raise InputError('That image was not found.',404)
            audit(db,'Image deleted from the library.')
        return jsonify(ok=True)

    @app.post('/api/preview')
    @guard
    def preview():
        data = payload()
        iid = clean_text(data,'image_id',limit=64) or None
        record_cooldown('preview_cooldown', 3)
        with db_conn() as db:
            cfg = get_config(db,True)
            if not cfg['ai'].get('verified_at'):
                raise InputError('Save and test your vision model first.',409)
            selected = choose_image(db,cfg['automation'],iid)
            recent = [r[0] for r in db.execute("SELECT caption FROM jobs WHERE status='succeeded' AND caption IS NOT NULL ORDER BY published_at DESC LIMIT 8")]
        text,alt = ext.generate_caption(cfg['ai'],selected['data'],recent)
        return jsonify(image_id=selected['id'],caption=ext.format_caption(text,cfg['blogger']),alt=alt)

    @app.post('/api/publish')
    @guard
    def publish():
        data = payload()
        try:
            jid = uuid.UUID(clean_text(data,'request_id',limit=38)).hex
        except ValueError:
            raise InputError('A valid publish request ID is required.') from None
        iid = clean_text(data,'image_id',limit=64) or None
        caption = clean_text(data,'caption',limit=3500) or None
        alt = clean_text(data,'alt',limit=1000)
        if caption and not iid:
            raise InputError('Choose an image for the edited caption.')
        with db_conn() as db, transaction(db):
            if db.execute('SELECT 1 FROM jobs WHERE id=?',(jid,)).fetchone():
                return jsonify(job=job(db,jid)),202
            cfg = get_config(db)
            verify_ready(cfg,ai_needed=not caption)
            choose_image(db,cfg['automation'],iid)
            if db.execute("SELECT count(*) FROM jobs WHERE kind='manual' AND status IN ('queued','running','retry')").fetchone()[0] >= 5:
                raise InputError('Five manual posts are already pending. Check Post History.',409)
            caption = ext.format_caption(caption,cfg['blogger']) if caption else None
            if caption and db.execute("SELECT 1 FROM jobs WHERE caption=? AND image_id=? AND status!='failed' AND created_at>=?", (caption,iid,now()-86400)).fetchone():
                raise InputError('An identical post with this image was already queued in the last 24 hours.',409)
            t = now()
            db.execute('''INSERT INTO jobs(id,kind,rkey,status,created_at,next_attempt,image_id,caption,alt,did)
                          VALUES (?,'manual',?,'queued',?,?,?,?,?,?)''', (jid,make_rkey(),t,t,iid,caption,alt if caption else None,cfg['bluesky']['did']))
            audit(db,'Manual post queued.')
            return jsonify(job=job(db,jid)),202

    @app.get('/api/history')
    @guard
    def history():
        at,status = offset(),request.args.get('status','')
        if status == 'all':
            status=''
        if status and status not in ('queued','running','retry','succeeded','failed'):
            raise InputError('Unknown post status.')
        with db_conn() as db:
            rows = [dict(r) for r in db.execute(f'''SELECT {JOB_FIELDS} FROM jobs j LEFT JOIN images i ON i.id=j.image_id
                  WHERE (?='' OR j.status=?) ORDER BY j.created_at DESC,j.id DESC LIMIT ? OFFSET ?''',(status,status,PAGE+1,at))]
            return jsonify(items=rows[:PAGE],next_offset=at+PAGE if len(rows)>PAGE else None)

    @app.post('/api/history/<jid>/retry')
    @guard
    def retry(jid):
        payload()
        with db_conn() as db, transaction(db):
            row = db.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone()
            if not row:
                raise InputError('That post was not found.',404)
            if row['status'] != 'failed':
                raise InputError('Only failed posts can be retried.',409)
            cfg = get_config(db)
            verify_ready(cfg, ai_needed=not row['caption'])
            if row['did'] and row['did'] != cfg['bluesky']['did']:
                raise InputError('Reconnect the original Bluesky account to retry this post.',409)
            if row['image_id'] and not db.execute('SELECT 1 FROM images WHERE id=? AND deleted=0',(row['image_id'],)).fetchone():
                raise InputError('The original image has been deleted. Create a new post instead.',409)
            if row['kind'] == 'scheduled' and not cfg['automation']['enabled']:
                raise InputError('Resume automation to retry a scheduled post.',409)
            db.execute("UPDATE jobs SET status='retry',attempts=0,next_attempt=?,error=NULL,lease_token=NULL,lease_until=NULL WHERE id=?",(now(),jid))
            audit(db,'A failed post was requeued with its original record ID.')
            return jsonify(job=job(db,jid)),202

    @app.get('/api/system')
    @guard
    def system():
        with db_conn() as db:
            alive,seen = heartbeat(db)
            return jsonify(version=VERSION,worker_alive=alive,worker_seen=seen,uptime=now()-started,
                           db_bytes=sum(p.stat().st_size for p in root.glob('bluehour.sqlite3*') if p.is_file()), logs=logs(db,50))

    return app


if __name__ == '__main__':
    application = create_app()
    application.extensions['bluehour_runner'].start()
    try:
        application.run(host=os.getenv('HOST','127.0.0.1'),port=int(os.getenv('PORT','8000')),threaded=True,use_reloader=False)
    finally:
        application.extensions['bluehour_runner'].stop()
