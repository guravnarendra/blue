"""Secure image ingestion, captioning, and Bluesky publishing helpers for BlueHour.

Network errors never include upstream response bodies, credentials, or request URLs.
ServiceError.transient is intended for worker retry/reconciliation decisions.
The AI transport deliberately bypasses proxies, pins a validated public DNS result,
and verifies TLS against the original hostname.  It does not follow redirects.
"""
from __future__ import annotations

import base64
import datetime as _datetime
import hashlib
import http.client
import ipaddress
import io
import json
import math
import re
import socket
import ssl
import struct
import warnings
import zipfile
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from PIL import Image, ImageCms, ImageOps, UnidentifiedImageError

try:  # BlueHour pins regex; the fallback exists for minimal local/test installs.
    import regex as _regex
except ImportError:  # pragma: no cover - production installs the pinned package
    _regex = None


class ServiceError(Exception):
    """Safe, user-facing integration error. transient indicates retry is plausible."""
    def __init__(self, message: str, transient: bool = False):
        super().__init__(message)
        self.transient = bool(transient)


MAX_INPUT_IMAGE_BYTES = 32 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000
MAX_BSKY_IMAGE_BYTES = 950_000
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 1000
MAX_ARCHIVE_OUTPUT_FILES = 100
MAX_ARCHIVE_ENTRY_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_RATIO = 150
MAX_HTTP_RESPONSE_BYTES = 1_000_000
HTTP_TIMEOUT_SECONDS = 12


def _clusters(text: str) -> list[str]:
    """Return Unicode extended grapheme clusters (regex \X in production)."""
    if _regex is not None:
        return _regex.findall(r"\X", text)
    # Fallback covers combining marks, variation selectors, emoji modifiers,
    # ZWJ sequences, keycaps, and paired regional indicators. Production uses
    # the app-pinned `regex` package for complete UAX #29 segmentation.
    out: list[str] = []
    i = 0
    while i < len(text):
        start = i
        cp = ord(text[i]); i += 1
        if cp == 13 and i < len(text) and ord(text[i]) == 10:
            i += 1
        regional = 0x1F1E6 <= cp <= 0x1F1FF
        while i < len(text):
            ch = text[i]; n = ord(ch)
            cat = __import__('unicodedata').category(ch)
            extend = (cat in ('Mn', 'Mc', 'Me') or 0xFE00 <= n <= 0xFE0F
                      or 0xE0100 <= n <= 0xE01EF or 0x1F3FB <= n <= 0x1F3FF
                      or 0xE0020 <= n <= 0xE007F or n == 0x20E3)
            if extend:
                i += 1
                continue
            if n == 0x200D and i + 1 < len(text):
                i += 2  # ZWJ plus following pictograph/base
                continue
            if regional and 0x1F1E6 <= n <= 0x1F1FF:
                i += 1
            break
        out.append(text[start:i])
    return out


def _safe_name(name: str) -> str:
    """Make a display-only filename; never use it as a filesystem path."""
    if not isinstance(name, str):
        name = "upload"
    value = name.replace('\\', '/')
    # Strip drive prefixes and all parent/path components. A basename is enough
    # for display and prevents platform-specific traversal from being retained.
    value = value.rsplit('/', 1)[-1]
    value = re.sub(r'[\x00-\x1f\x7f]', '', value)
    value = value.strip().strip('.')
    if not value or value in ('.', '..'):
        value = 'upload'
    return value[:200]


def _looks_like_zip(data: bytes) -> bool:
    return data.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'))


def expand_upload(name: str, data: bytes):
    """Yield safe (display_name, bytes) items from a file or bounded ZIP.

    Archives are read in memory only: no archive member is ever extracted.
    """
    if not isinstance(data, bytes):
        raise ServiceError('Upload must be bytes')
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ServiceError('Upload is too large')
    if not _looks_like_zip(data):
        yield (_safe_name(name), data)
        return
    try:
        with zipfile.ZipFile(io.BytesIO(data), 'r') as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ServiceError('Archive contains too many entries')
            outputs = 0
            total = 0
            for info in infos:
                raw = info.filename.replace('\\', '/')
                parts = [part for part in raw.split('/') if part not in ('', '.', '..')]
                base = parts[-1] if parts else ''
                low_parts = [part.lower() for part in parts]
                if (not base or '__macosx' in low_parts or base.lower() in
                        ('.ds_store', 'thumbs.db', 'desktop.ini') or base.startswith('._')):
                    continue
                if info.is_dir():
                    continue
                # Unix symlink/device members are not regular files.
                mode = (info.external_attr >> 16) & 0xFFFF
                kind = mode & 0o170000
                if kind not in (0, 0o100000):
                    raise ServiceError('Archive contains an unsupported entry')
                if info.flag_bits & 0x1:
                    raise ServiceError('Encrypted archive entries are not supported')
                if info.file_size < 0 or info.file_size > MAX_ARCHIVE_ENTRY_BYTES:
                    raise ServiceError('Archive entry is too large')
                if info.file_size and (info.compress_size <= 0 or
                        info.file_size / max(info.compress_size, 1) > MAX_ARCHIVE_RATIO):
                    raise ServiceError('Archive compression ratio is too high')
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ServiceError('Archive compression method is not supported')
                if outputs >= MAX_ARCHIVE_OUTPUT_FILES:
                    raise ServiceError('Archive contains too many files')
                total += info.file_size
                if total > MAX_ARCHIVE_TOTAL_BYTES:
                    raise ServiceError('Archive expands beyond the allowed size')
                chunks = []
                got = 0
                try:
                    with archive.open(info, 'r') as member:
                        while True:
                            chunk = member.read(min(64 * 1024, MAX_ARCHIVE_ENTRY_BYTES + 1 - got))
                            if not chunk:
                                break
                            got += len(chunk)
                            if got > MAX_ARCHIVE_ENTRY_BYTES or got > info.file_size:
                                raise ServiceError('Archive entry exceeds its declared size')
                            chunks.append(chunk)
                except ServiceError:
                    raise
                except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    raise ServiceError('Archive is damaged or unsupported') from exc
                if got != info.file_size:
                    raise ServiceError('Archive entry size did not match its directory')
                payload = b''.join(chunks)
                if base.lower().endswith('.zip') or _looks_like_zip(payload):
                    raise ServiceError('Nested ZIP archives are not supported')
                outputs += 1
                yield (_safe_name(base), payload)
    except ServiceError:
        raise
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ServiceError('Archive is damaged or unsupported') from exc


def _encode_jpeg(image: Image.Image, quality: int) -> bytes:
    stream = io.BytesIO()
    image.save(stream, format='JPEG', quality=quality, optimize=True,
               progressive=False, subsampling=2)
    return stream.getvalue()


def _to_srgb(image: Image.Image, icc_profile: bytes | None) -> Image.Image:
    # Separate alpha before profile conversion: many ICC profiles describe RGB
    # only. A malformed embedded profile is rejected rather than trusted/used.
    alpha = None
    if 'A' in image.getbands() or 'transparency' in image.info:
        rgba = image.convert('RGBA')
        alpha = rgba.getchannel('A')
        rgb = rgba.convert('RGB')
    else:
        rgb = image.convert('RGB')
    if icc_profile:
        try:
            source = ImageCms.ImageCmsProfile(io.BytesIO(icc_profile))
            target = ImageCms.createProfile('sRGB')
            rgb = ImageCms.profileToProfile(rgb, source, target, outputMode='RGB')
        except Exception as exc:
            raise ServiceError('Image has an invalid color profile') from exc
    if alpha is not None:
        white = Image.new('RGB', rgb.size, (255, 255, 255))
        white.paste(rgb, mask=alpha)
        rgb = white
    # New image carries no EXIF/ICC/text metadata into the JPEG output.
    return Image.frombytes('RGB', rgb.size, rgb.tobytes())


def normalize_upload(data: bytes) -> dict:
    """Verify/decode JPEG, PNG or WebP and produce a bounded sRGB JPEG."""
    if not isinstance(data, bytes) or not data:
        raise ServiceError('Image upload is empty or invalid')
    if len(data) > MAX_INPUT_IMAGE_BYTES:
        raise ServiceError('Image upload is too large')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            probe = Image.open(io.BytesIO(data))
            fmt = probe.format
            if fmt not in ('JPEG', 'PNG', 'WEBP'):
                raise ServiceError('Only JPEG, PNG, and WebP images are supported')
            w, h = probe.size
            if w <= 0 or h <= 0 or w * h > MAX_IMAGE_PIXELS:
                raise ServiceError('Image dimensions exceed the allowed limit')
            probe.verify()
            image = Image.open(io.BytesIO(data))
            if image.format != fmt:
                raise ServiceError('Image format changed during verification')
            w, h = image.size
            if w <= 0 or h <= 0 or w * h > MAX_IMAGE_PIXELS:
                raise ServiceError('Image dimensions exceed the allowed limit')
            image.load()
            profile = image.info.get('icc_profile')
            image = ImageOps.exif_transpose(image)
            rgb = _to_srgb(image, profile)
            width, height = rgb.size
            # Scale/quality loop keeps the original aspect ratio and makes a
            # hard guarantee that the eventual upload respects Bluesky's cap.
            working = rgb
            best = b''
            for _ in range(12):
                for quality in (88, 82, 76, 70, 64, 58, 52, 46):
                    candidate = _encode_jpeg(working, quality)
                    if not best or len(candidate) < len(best):
                        best = candidate
                    if len(candidate) <= MAX_BSKY_IMAGE_BYTES:
                        best = candidate
                        break
                if len(best) <= MAX_BSKY_IMAGE_BYTES:
                    break
                factor = min(0.88, math.sqrt(MAX_BSKY_IMAGE_BYTES / len(best)) * 0.9)
                new_size = (max(1, int(working.width * factor)),
                            max(1, int(working.height * factor)))
                if new_size == working.size:
                    break
                working = working.resize(new_size, Image.Resampling.LANCZOS)
            if not best or len(best) > MAX_BSKY_IMAGE_BYTES:
                raise ServiceError('Image could not be compressed within Bluesky limits')
            width, height = working.size
            full_bytes = best
            thumb = working.copy()
            thumb.thumbnail((512, 512), Image.Resampling.LANCZOS)
            thumbnail = _encode_jpeg(thumb, 78)
            return {'data': full_bytes, 'thumbnail': thumbnail,
                    'width': int(width), 'height': int(height),
                    'sha256': hashlib.sha256(full_bytes).hexdigest()}
    except ServiceError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ServiceError('Image dimensions exceed the allowed limit') from exc
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
        raise ServiceError('Image is damaged or unsupported') from exc


_NONPUBLIC_SUFFIXES = ('.localhost', '.local', '.internal', '.lan', '.home',
                       '.test', '.invalid', '.example')


def _public_host(host: str) -> str:
    if not host or '%' in host or any(ch.isspace() for ch in host):
        raise ServiceError('URL host is invalid')
    try:
        ip = ipaddress.ip_address(host.strip('[]'))
        if not ip.is_global:
            raise ServiceError('URL must use a public host')
        return ip.compressed
    except ValueError:
        pass
    try:
        ascii_host = host.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise ServiceError('URL host is invalid') from exc
    if (len(ascii_host) > 253 or '.' not in ascii_host or
            ascii_host.endswith(_NONPUBLIC_SUFFIXES)):
        raise ServiceError('URL must use a public host')
    labels = ascii_host.split('.')
    if any(not label or len(label) > 63 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label)
           for label in labels):
        raise ServiceError('URL host is invalid')
    return ascii_host


def normalize_blogger_url(url: str) -> str:
    """Validate a public-looking HTTPS URL syntactically; this never fetches it.

    DNS ownership/public reachability cannot be proven without a fetch; local
    names and non-global IP literals are rejected, and the string is not fetched.
    """
    if not isinstance(url, str) or not url or url != url.strip() or any(ord(c) < 32 for c in url):
        raise ServiceError('Blogger URL is invalid')
    if '?' in url or '#' in url:
        # Query and fragment are valid URL syntax, but refusing them keeps exact
        # deduplication and published link facets unambiguous for this setting.
        raise ServiceError('Blogger URL must not include a query or fragment')
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ServiceError('Blogger URL is invalid') from exc
    if parts.scheme.lower() != 'https' or not parts.netloc or parts.username is not None or parts.password is not None:
        raise ServiceError('Blogger URL must be public HTTPS without credentials')
    host = _public_host(parts.hostname or '')
    if port is not None and not (1 <= port <= 65535):
        raise ServiceError('Blogger URL port is invalid')
    # Preserve path spelling (and optional explicit port) for the displayed URL.
    return urlunsplit(('https', parts.netloc, parts.path, '', ''))


def _blogger_value(blogger: dict, key: str, aliases: tuple[str, ...] = ()) -> str:
    for name in (key, *aliases):
        value = blogger.get(name)
        if isinstance(value, str) and value:
            return value.strip()
    return ''


def format_caption(caption: str, blogger: dict) -> str:
    """Apply blogger prefix/link/suffix and fit Bluesky's text limits safely.

    The link is only added when the blogger setting is enabled (a missing
    'enabled' key means enabled, for direct callers/tests) and it honours
    placement='start' (link first) or 'end' (link last, the default).
    """
    if not isinstance(caption, str) or not isinstance(blogger, dict):
        raise ServiceError('Caption configuration is invalid')
    enabled = blogger.get('enabled', True)
    url_raw = _blogger_value(blogger, 'url', ('blogger_url', 'link'))
    url = normalize_blogger_url(url_raw) if (url_raw and enabled) else ''
    placement = _blogger_value(blogger, 'placement', ()) or 'end'
    if placement not in ('start', 'end'):
        placement = 'end'
    start = _blogger_value(blogger, 'start', ('start_text', 'prefix'))
    end = _blogger_value(blogger, 'end', ('end_text', 'suffix'))
    body = caption.strip()
    if url:
        # Remove only literal occurrences of this configured URL; ordinary words
        # (even words resembling part of the URL) are left untouched.
        body = body.replace(url, '')
        body = re.sub(r'\n[ \t]*\n+', '\n\n', body).strip()

    def compose(core: str) -> str:
        if placement == 'start':
            return '\n'.join(part for part in (start, url, core, end) if part)
        return '\n'.join(part for part in (start, core, url, end) if part)

    result = compose(body)
    if len(_clusters(result)) <= 300 and len(result.encode('utf-8')) <= 3000:
        return result
    clusters = _clusters(body)
    lo, hi = 0, len(clusters)
    # Prefix-only truncation is monotonic; fixed URL, prefix and suffix are never
    # truncated. Newline separators isolate grapheme boundaries between fields.
    while lo < hi:
        mid = (lo + hi + 1) // 2
        candidate = compose(''.join(clusters[:mid]).rstrip())
        if len(_clusters(candidate)) <= 300 and len(candidate.encode('utf-8')) <= 3000:
            lo = mid
        else:
            hi = mid - 1
    result = compose(''.join(clusters[:lo]).rstrip())
    if len(_clusters(result)) > 300 or len(result.encode('utf-8')) > 3000:
        raise ServiceError('Blogger prefix, suffix, and URL exceed Bluesky text limits')
    return result


def _url_match_ok(candidate: str) -> bool:
    try:
        p = urlsplit(candidate)
        return (p.scheme.lower() in ('http', 'https') and bool(p.hostname)
                and p.username is None and p.password is None)
    except ValueError:
        return False


def facets_for(text: str) -> list:
    """Build non-overlapping ATProto rich-text facets with UTF-8 byte indices."""
    if not isinstance(text, str):
        return []
    candidates: list[tuple[int, int, str, str]] = []
    # Scan URL candidates without whitespace/quotes/brackets, then trim sentence
    # punctuation and unmatched closing delimiters before generating byte ranges.
    url_re = re.compile(r'(?i)https?://[^\s<>"\']+')
    for m in url_re.finditer(text):
        value = m.group(0)
        while value and value[-1] in '.,!?;:':
            value = value[:-1]
        pairs = [(')', '('), (']', '['), ('}', '{')]
        changed = True
        while value and changed:
            changed = False
            for close, opn in pairs:
                if value.endswith(close) and value.count(close) > value.count(opn):
                    value = value[:-1]; changed = True
        if not value or not _url_match_ok(value):
            continue
        end_char = m.start() + len(value)
        b0 = len(text[:m.start()].encode('utf-8'))
        b1 = len(text[:end_char].encode('utf-8'))
        candidates.append((b0, b1, 'link', value))
    # Hashtags are useful on Bluesky and are optional facets. Do not overlap a
    # link. regex Unicode properties are used when available.
    if _regex is not None:
        tag_re = _regex.compile(r'(?<![\p{L}\p{N}_])#([\p{L}\p{N}_]{1,64})')
    else:
        tag_re = re.compile(r'(?<!\w)#(\w{1,64})', re.UNICODE)
    links = [(a, b) for a, b, k, _ in candidates if k == 'link']
    for m in tag_re.finditer(text):
        a_char, b_char = m.start(), m.end()
        a = len(text[:a_char].encode('utf-8')); b = len(text[:b_char].encode('utf-8'))
        if any(a < e and b > s for s, e in links):
            continue
        tag = m.group(1)
        candidates.append((a, b, 'tag', tag))
    # Links take priority over any accidental overlap; ranges always target the
    # original UTF-8 encoding of `text` as ATProto requires.
    candidates.sort(key=lambda x: (x[0], 0 if x[2] == 'link' else 1, x[1]))
    result = []
    occupied: list[tuple[int, int]] = []
    byte_length = len(text.encode('utf-8'))
    for start, end, kind, value in candidates:
        if not (0 <= start < end <= byte_length):
            continue
        if any(start < old_end and end > old_start for old_start, old_end in occupied):
            continue
        feature = ({'$type': 'app.bsky.richtext.facet#link', 'uri': value}
                   if kind == 'link' else
                   {'$type': 'app.bsky.richtext.facet#tag', 'tag': value})
        result.append({'index': {'byteStart': start, 'byteEnd': end}, 'features': [feature]})
        occupied.append((start, end))
    return result


def validate_ai_endpoint(url: str) -> str:
    """Validate AI base URL syntax; DNS is resolved only immediately before I/O."""
    if not isinstance(url, str) or not url or url != url.strip() or any(ord(c) < 32 for c in url):
        raise ServiceError('AI endpoint is invalid')
    if '?' in url or '#' in url:
        raise ServiceError('AI endpoint must not include a query or fragment')
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ServiceError('AI endpoint is invalid') from exc
    if (parts.scheme.lower() != 'https' or not parts.netloc or
            parts.username is not None or parts.password is not None):
        raise ServiceError('AI endpoint must use HTTPS without credentials')
    host = _public_host(parts.hostname or '')
    if port is not None and not (1 <= port <= 65535):
        raise ServiceError('AI endpoint port is invalid')
    path = parts.path.rstrip('/')
    if '\\' in path or any(ord(c) < 32 for c in path) or any(seg == '..' for seg in path.split('/')):
        raise ServiceError('AI endpoint path is invalid')
    # Strip a trailing dot from host to make SNI/Host and DNS checks consistent.
    netloc = host + (f':{port}' if port is not None else '')
    return urlunsplit(('https', netloc, path, '', ''))


def _resolve_public(host: str, port: int) -> list[str]:
    """Resolve once and reject the host if any answer is not globally routable."""
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ServiceError('Could not resolve the configured HTTPS service', transient=True) from exc
    addresses: list[str] = []
    for row in rows:
        raw = row[4][0]
        try:
            addr = ipaddress.ip_address(raw.split('%', 1)[0])
        except ValueError as exc:
            raise ServiceError('HTTPS service resolved to an invalid address') from exc
        if not addr.is_global:
            raise ServiceError('HTTPS service resolved to a non-public address')
        value = addr.compressed
        if value not in addresses:
            addresses.append(value)
    if not addresses:
        raise ServiceError('HTTPS service has no public addresses', transient=True)
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a vetted IP with SNI/certificate checks for DNS host."""
    def __init__(self, host: str, port: int, address: str, timeout: int):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_address = address

    def connect(self):
        # No proxy handler/environment variables are consulted. The validated
        # numeric IP is used for TCP while TLS still verifies the intended host.
        sock = socket.create_connection((self._pinned_address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


def _request_https(url: str, method: str, body: bytes | None = None,
                   headers: dict | None = None, timeout: int = HTTP_TIMEOUT_SECONDS,
                   max_response: int = MAX_HTTP_RESPONSE_BYTES) -> tuple[int, bytes]:
    """One bounded HTTPS request, pinned to public DNS; redirects are not followed."""
    try:
        p = urlsplit(url)
        host = _public_host(p.hostname or '')
        port = p.port or 443
        path = p.path or '/'
        if p.query:
            path += '?' + p.query
    except (ValueError, ServiceError) as exc:
        if isinstance(exc, ServiceError):
            raise
        raise ServiceError('HTTPS request URL is invalid') from exc
    addresses = _resolve_public(host, port)
    last_network_error = None
    for address in addresses:
        conn = _PinnedHTTPSConnection(host, port, address, timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            payload = response.read(max_response + 1)
            if len(payload) > max_response:
                raise ServiceError('HTTPS service response was too large')
            # Do not follow even same-host redirects: redirect targets are an
            # untrusted source of SSRF and could leak Authorization headers.
            return response.status, payload
        except ServiceError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            last_network_error = exc
        finally:
            conn.close()
    raise ServiceError('HTTPS service request failed', transient=True) from last_network_error


def _json_bytes(value) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError) as exc:
        raise ServiceError('Request data is invalid') from exc


def _response_json(payload: bytes) -> dict:
    try:
        value = json.loads(payload.decode('utf-8'))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ServiceError('HTTPS service returned an invalid response') from exc
    if not isinstance(value, dict):
        raise ServiceError('HTTPS service returned an invalid response')
    return value


def _status_error(status: int, payload: bytes, service: str) -> ServiceError:
    transient = status in (408, 409, 425, 429) or status >= 500
    # Intentionally omit upstream response content: it may contain secrets,
    # prompts, account identifiers, or request fragments.
    if status in (401, 403):
        msg = f'{service} credentials were rejected'
    elif status == 429:
        msg = f'{service} rate limit reached'
    elif status >= 500:
        msg = f'{service} is temporarily unavailable'
    else:
        msg = f'{service} request was rejected (HTTP {status})'
    return ServiceError(msg, transient=transient)


def _ai_chat_url(endpoint: str) -> str:
    base = validate_ai_endpoint(endpoint)
    parts = urlsplit(base)
    path = parts.path
    if path.endswith('/chat/completions'):
        final_path = path
    else:
        final_path = path.rstrip('/') + '/chat/completions'
    return urlunsplit(('https', parts.netloc, final_path, '', ''))


def _extract_ai_text(response: dict) -> str:
    try:
        choices = response.get('choices')
        if not isinstance(choices, list) or not choices:
            raise ValueError
        msg = choices[0].get('message')
        if not isinstance(msg, dict):
            raise ValueError
        content = msg.get('content')
        if isinstance(content, str):
            return content.strip()
        if isinstance(content, list):
            return ''.join(part.get('text', '') for part in content if isinstance(part, dict)).strip()
        if isinstance(content, dict):
            return json.dumps(content, ensure_ascii=False)
    except (IndexError, KeyError, TypeError, ValueError):
        pass
    raise ServiceError('AI service returned no caption content')


def _parse_caption_result(text: str) -> tuple[str, str]:
    value = None
    candidate = text.strip()
    # Providers sometimes wrap a JSON object in a Markdown code fence.
    if candidate.startswith('```'):
        candidate = re.sub(r'^```(?:json)?\s*|\s*```$', '', candidate, flags=re.I).strip()
    try:
        value = json.loads(candidate)
    except json.JSONDecodeError:
        # Be tolerant of short prose before/after one JSON object, while not
        # attempting to eval or execute model output.
        left, right = candidate.find('{'), candidate.rfind('}')
        if left >= 0 and right > left:
            try:
                value = json.loads(candidate[left:right + 1])
            except json.JSONDecodeError:
                value = None
    if isinstance(value, dict):
        cap = value.get('caption', value.get('post', value.get('text', '')))
        alt = value.get('alt', value.get('alt_text', value.get('altText', value.get('description', ''))))
        if isinstance(cap, str) and isinstance(alt, str):
            return cap.strip(), alt.strip()
    # Text-only fallback for providers that ignore JSON mode. Avoid returning
    # JSON fragments as a caption if parsing failed.
    return candidate[:5000].strip(), ''


def _prepare_ai(ai: dict) -> tuple[str, str, str, str, float, str]:
    if not isinstance(ai, dict):
        raise ServiceError('AI configuration is invalid')
    provider = ai.get('provider')
    if provider not in ('openai', 'openrouter', 'compatible'):
        raise ServiceError('AI provider is not supported')
    endpoint = validate_ai_endpoint(ai.get('endpoint', ''))
    model = ai.get('model')
    key = ai.get('api_key')
    prompt = ai.get('prompt', '')
    if not isinstance(model, str) or not model.strip() or len(model) > 300:
        raise ServiceError('AI model is missing or invalid')
    if not isinstance(key, str) or not key.strip():
        raise ServiceError('AI API key is missing')
    if not isinstance(prompt, str):
        raise ServiceError('AI prompt is invalid')
    try:
        temperature = float(ai.get('temperature', 0.7))
    except (TypeError, ValueError) as exc:
        raise ServiceError('AI temperature is invalid') from exc
    if not math.isfinite(temperature) or temperature < 0 or temperature > 2:
        raise ServiceError('AI temperature is invalid')
    return provider, endpoint, model.strip(), key.strip(), temperature, prompt[:8000]


def generate_caption(ai: dict, image: bytes, recent: list[str]) -> tuple[str, str]:
    """Call a multimodal OpenAI-compatible chat completion (never publishes)."""
    provider, endpoint, model, key, temperature, prompt = _prepare_ai(ai)
    if not isinstance(image, bytes) or not image or len(image) > MAX_BSKY_IMAGE_BYTES:
        raise ServiceError('AI image must be a normalized JPEG within upload limits')
    # Verify it is a fully decodable JPEG before encoding into a data URL.
    try:
        with Image.open(io.BytesIO(image)) as im:
            if im.format != 'JPEG' or im.width * im.height > MAX_IMAGE_PIXELS:
                raise ServiceError('AI input must be a JPEG image')
            im.verify()
    except ServiceError:
        raise
    except Exception as exc:
        raise ServiceError('AI input image is damaged or unsupported') from exc
    if not isinstance(recent, list):
        recent = []
    recent_text = '\n'.join(str(item)[:500] for item in recent[-10:])
    instructions = prompt.strip() or 'Write a concise social-media caption and accurate alt text for this image.'
    instructions += '\nReturn a JSON object with string fields "caption" and "alt". Do not invent visual details.'
    if ai.get('emojis') is False:
        instructions += '\nDo not use emojis.'
    if ai.get('hashtags') is False:
        instructions += '\nDo not use hashtags.'
    if recent_text:
        instructions += '\nAvoid repeating these recent captions:\n' + recent_text
    b64 = base64.b64encode(image).decode('ascii')
    payload = {'model': model, 'temperature': temperature,
               'messages': [{'role': 'user', 'content': [
                   {'type': 'text', 'text': instructions},
                   {'type': 'image_url', 'image_url': {'url': 'data:image/jpeg;base64,' + b64}}
               ]}],
               'response_format': {'type': 'json_object'}}
    headers = {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
               'Accept': 'application/json'}
    if provider == 'openrouter':
        headers['HTTP-Referer'] = 'https://bluehour.app'
        headers['X-Title'] = 'BlueHour'
    url = _ai_chat_url(endpoint)
    status, body = _request_https(url, 'POST', _json_bytes(payload), headers)
    if status in (400, 422):
        # Some OpenAI-compatible servers reject `response_format`. Retry only
        # if the provider explicitly appears to object to that feature.
        lower = body[:MAX_HTTP_RESPONSE_BYTES].decode('utf-8', 'ignore').lower()
        if 'response_format' in lower or 'json_object' in lower:
            payload.pop('response_format', None)
            status, body = _request_https(url, 'POST', _json_bytes(payload), headers)
    if status < 200 or status >= 300:
        raise _status_error(status, body, 'AI service')
    reply = _response_json(body)
    if 'error' in reply:
        raise ServiceError('AI service returned an error')
    content = _extract_ai_text(reply)
    caption, alt = _parse_caption_result(content)
    if len(caption) > 5000 or len(alt) > 2000:
        raise ServiceError('AI response exceeded the allowed text size')
    return caption, alt


def test_ai(ai: dict) -> tuple[str, str]:
    """Make a real multimodal AI test call using a tiny generated sample image.

    The request only generates a caption/alt pair; it does not touch Bluesky or
    publish anything. Returns the same (caption, alt) pair as generate_caption.
    """
    sample = Image.new('RGB', (8, 8), (40, 120, 200))
    image = _encode_jpeg(sample, 75)
    return generate_caption(ai, image, [])


def _official_bsky_service(value) -> str:
    if value in (None, ''):
        return 'https://bsky.social'
    if not isinstance(value, str):
        raise ServiceError('Only Bluesky-hosted accounts are supported')
    try:
        p = urlsplit(value)
        port = p.port
    except ValueError as exc:
        raise ServiceError('Only Bluesky-hosted accounts are supported') from exc
    if (p.scheme.lower() != 'https' or p.hostname is None or
            p.hostname.lower().rstrip('.') != 'bsky.social' or p.username is not None or
            p.password is not None or port not in (None, 443) or
            p.path not in ('', '/') or p.query or p.fragment):
        raise ServiceError('Only Bluesky-hosted accounts are supported')
    return 'https://bsky.social'


def _rpc_url(service: str, method: str, query: dict | None = None) -> str:
    path = '/xrpc/' + quote(method, safe='.')
    if query:
        path += '?' + urlencode(query)
    return service + path


def _bsky_request(url: str, method: str, body: bytes | None = None,
                  jwt: str | None = None, content_type: str = 'application/json') -> tuple[int, bytes]:
    headers = {'Accept': 'application/json'}
    if body is not None:
        headers['Content-Type'] = content_type
    if jwt:
        headers['Authorization'] = 'Bearer ' + jwt
    return _request_https(url, method, body, headers)


def _bsky_error(status: int, body: bytes) -> ServiceError:
    return _status_error(status, body, 'Bluesky')


def bsky_login(bsky: dict) -> dict:
    """Login with an app password to the official Bluesky service only."""
    if not isinstance(bsky, dict):
        raise ServiceError('Bluesky configuration is invalid')
    service = _official_bsky_service(bsky.get('service'))
    identifier = bsky.get('identifier', bsky.get('handle', ''))
    password = bsky.get('password', bsky.get('app_password', ''))
    if not isinstance(identifier, str) or not identifier.strip() or not isinstance(password, str) or not password:
        raise ServiceError('Bluesky handle and app password are required')
    status, raw = _bsky_request(_rpc_url(service, 'com.atproto.server.createSession'),
                                'POST', _json_bytes({'identifier': identifier.strip(), 'password': password}))
    if status < 200 or status >= 300:
        raise _bsky_error(status, raw)
    value = _response_json(raw)
    did, handle, token = value.get('did'), value.get('handle'), value.get('accessJwt')
    if not all(isinstance(v, str) and v for v in (did, handle, token)):
        raise ServiceError('Bluesky returned an incomplete session')
    return {'did': did, 'handle': handle,
            'display_name': str(value.get('displayName') or value.get('display_name') or handle)[:200],
            'accessJwt': token, 'service': service}


def _session_parts(session: dict) -> tuple[str, str, str]:
    if not isinstance(session, dict):
        raise ServiceError('Bluesky session is invalid')
    did, jwt = session.get('did'), session.get('accessJwt')
    service = _official_bsky_service(session.get('service'))
    if not isinstance(did, str) or not did.startswith('did:') or not isinstance(jwt, str) or not jwt:
        raise ServiceError('Bluesky session is incomplete')
    return did, jwt, service


def _record_key(rkey: str) -> str:
    if not isinstance(rkey, str) or not re.fullmatch(r'[A-Za-z0-9._~:-]{1,512}', rkey):
        raise ServiceError('Bluesky record key is invalid')
    return rkey


def _explicit_record_not_found(status: int, raw: bytes) -> bool:
    if status not in (400, 404):
        return False
    try:
        value = json.loads(raw.decode('utf-8'))
    except Exception:
        return False
    if not isinstance(value, dict):
        return False
    error = value.get('error')
    return isinstance(error, str) and error.lower() in ('recordnotfound', 'record_not_found')


def bsky_find(session: dict, rkey: str) -> dict | None:
    """Find the caller's own post by its stable rkey; None means explicit 404."""
    did, jwt, service = _session_parts(session)
    rkey = _record_key(rkey)
    url = _rpc_url(service, 'com.atproto.repo.getRecord',
                   {'repo': did, 'collection': 'app.bsky.feed.post', 'rkey': rkey})
    status, raw = _bsky_request(url, 'GET', jwt=jwt)
    if _explicit_record_not_found(status, raw):
        return None
    if status < 200 or status >= 300:
        raise _bsky_error(status, raw)
    value = _response_json(raw)
    uri, cid = value.get('uri'), value.get('cid')
    if not isinstance(uri, str) or not isinstance(cid, str):
        raise ServiceError('Bluesky returned an incomplete record')
    return {'uri': uri, 'cid': cid}


def _validate_created_at(value: str) -> str:
    if not isinstance(value, str) or len(value) > 80:
        raise ServiceError('Post timestamp is invalid')
    try:
        parsed = _datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ServiceError('Post timestamp is invalid') from exc
    if parsed.tzinfo is None:
        raise ServiceError('Post timestamp must include a timezone')
    return value


def bsky_publish(session: dict, rkey: str, image: bytes, text: str, alt: str,
                 width: int, height: int, created_at: str) -> dict:
    """Upload normalized JPEG and create a post at the caller's stable rkey.

    Workers should first call bsky_find and reconcile transient createRecord
    failures against this same rkey before deciding to retry publication.
    """
    did, jwt, service = _session_parts(session)
    rkey = _record_key(rkey)
    created_at = _validate_created_at(created_at)
    if not isinstance(image, bytes) or not image or len(image) > MAX_BSKY_IMAGE_BYTES:
        raise ServiceError('Bluesky image must be a normalized JPEG within upload limits')
    if not isinstance(text, str) or not isinstance(alt, str):
        raise ServiceError('Post text and alt text are required')
    if len(text.encode('utf-8')) > 3000 or len(_clusters(text)) > 300:
        raise ServiceError('Post text exceeds Bluesky limits')
    if len(alt) > 1000 or not isinstance(width, int) or not isinstance(height, int) or width <= 0 or height <= 0:
        raise ServiceError('Post image metadata is invalid')
    try:
        with Image.open(io.BytesIO(image)) as im:
            if im.format != 'JPEG' or im.size != (width, height):
                raise ServiceError('Post image data and dimensions do not match')
            im.verify()
    except ServiceError:
        raise
    except Exception as exc:
        raise ServiceError('Post image is damaged or unsupported') from exc
    status, raw = _bsky_request(_rpc_url(service, 'com.atproto.repo.uploadBlob'),
                                'POST', image, jwt=jwt, content_type='image/jpeg')
    if status < 200 or status >= 300:
        raise _bsky_error(status, raw)
    uploaded = _response_json(raw)
    blob = uploaded.get('blob')
    if not isinstance(blob, dict) or not isinstance(blob.get('ref'), dict):
        raise ServiceError('Bluesky returned an incomplete image upload')
    record = {'$type': 'app.bsky.feed.post', 'text': text, 'createdAt': created_at,
              'embed': {'$type': 'app.bsky.embed.images', 'images': [{
                  'alt': alt, 'image': blob,
                  'aspectRatio': {'width': width, 'height': height}}]}}
    facets = facets_for(text)
    if facets:
        record['facets'] = facets
    payload = {'repo': did, 'collection': 'app.bsky.feed.post', 'rkey': rkey, 'record': record}
    status, raw = _bsky_request(_rpc_url(service, 'com.atproto.repo.createRecord'),
                                'POST', _json_bytes(payload), jwt=jwt)
    if status < 200 or status >= 300:
        raise _bsky_error(status, raw)
    result = _response_json(raw)
    uri, cid = result.get('uri'), result.get('cid')
    if not isinstance(uri, str) or not isinstance(cid, str):
        raise ServiceError('Bluesky returned an incomplete published record', transient=True)
    return {'uri': uri, 'cid': cid}
