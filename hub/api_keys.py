"""Bearer API keys for scripts and monitoring — hashed at rest, role-scoped.

Key string: ``shk_`` + 32 random bytes (urlsafe base64), shown exactly once in
the create response.  At rest only the SHA-256 digest is kept: the plaintext is
43 chars of CSPRNG output, so a plain digest already puts recovery beyond
reach and — unlike a password — needs no KDF stretching.  The store is
``data/api-keys.json``, written 0600-at-creation through :mod:`hub.secure_io`
(same arrangement as notify-credentials.json).

Every key carries one of the two existing roles (``admin`` / ``member``) and
authorisation reuses the exact same code paths as the matching session role in
:func:`hub.auth.require_auth`; this module never grows its own permission
model.  Keys deliberately do **not** satisfy the stricter browser-session
guards (``require_admin_browser`` and friends) or the WebSocket endpoints —
those verify the session cookie itself, which a bearer header cannot produce.

``last_used`` is tracked but persisted at most once per
:data:`LAST_USED_PERSIST_SECONDS` per key, so a monitoring loop polling every
few seconds does not turn each request into a disk write; the in-memory value
stays fresh for the management listing either way.
"""
from __future__ import annotations
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import time

from hub import secure_io
from hub.paths import DATA_DIR
from hub.util import read_text_capped, safe_json_loads

#: Module-level so tests can point it at a scratch directory.
STORE_FILE = DATA_DIR / "api-keys.json"
#: Multi-MB store can otherwise OOM every Bearer-authenticated request.
_STORE_CAP = 256 * 1024
_lock = threading.Lock()
_store_cache_lock = threading.Lock()
#: (path, st_mtime_ns, st_size, st_ino, keys) — skips flock+JSON parse on poll hits.
_store_cache: tuple[str, int, int, int, list[dict]] | None = None


def _invalidate_store_cache() -> None:
    global _store_cache
    with _store_cache_lock:
        _store_cache = None


def _cached_keys() -> tuple[list[dict], bool] | None:
    """Return (copied keys list, True) if stat matches cached snapshot, else None."""
    key = str(STORE_FILE)
    try:
        st = os.lstat(STORE_FILE)
    except OSError:
        _invalidate_store_cache()
        return None
    if not stat.S_ISREG(st.st_mode):
        _invalidate_store_cache()
        return None
    sig = (key, st.st_mtime_ns, st.st_size, st.st_ino)
    with _store_cache_lock:
        hit = _store_cache
    if hit is not None and hit[:4] == sig:
        return hit[4], True
    return None


def _remember_keys(keys: list[dict]) -> None:
    global _store_cache
    try:
        st = os.lstat(STORE_FILE)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode):
        return
    with _store_cache_lock:
        _store_cache = (str(STORE_FILE), st.st_mtime_ns, st.st_size, st.st_ino, keys)


_drop_leftover_nonfile = secure_io.drop_leftover_nonfile


def _file_lock():
    """Exclusive cross-process lock around read-modify-write of STORE_FILE."""
    return secure_io.file_lock(STORE_FILE)

PREFIX = "shk_"
#: Roles a key may carry; values must stay equal to hub.auth.ROLES.  A literal
#: tuple rather than an import: hub.auth imports this module for require_auth,
#: so importing hub.auth back at module level would be circular.
VALID_ROLES = ("admin", "member")
#: Hard cap on stored keys.  There is no legitimate reason for hundreds; a
#: bound keeps the file (read on the request path) small.
MAX_KEYS = 50
MAX_NAME_LENGTH = 64
#: Floor between two persisted ``last_used`` stamps for one key.
LAST_USED_PERSIST_SECONDS = 3600

#: Process-local freshness for the management listing between throttled disk
#: writes.  {key id: epoch seconds}.
_last_seen: dict[str, int] = {}


def _digest(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8", "surrogatepass")).hexdigest()


_utf8_text = _safe.as_text


_json_safe = _safe.jsonable


def _persistable_record(record: dict) -> dict:
    """Finite stamps only — ``Infinity`` in JSON is not JSON, and a later ``_load``
    of it can otherwise drop the whole store (every key 401).
    """
    row = dict(record)
    for field in ("created", "last_used"):
        if field in row and row[field] is not None:
            row[field] = _as_epoch(row[field], default=None)
    if row.get("expires") is not None:
        # Junk / inf must persist as expired, never as "no expiry".
        exp = _as_epoch(row["expires"], default=None)
        row["expires"] = 0 if exp is None else exp
    cleaned = _json_safe(row)
    return cleaned if isinstance(cleaned, dict) else {}


def _store_rows(raw) -> list:
    """Accept malformed list-or-dict shapes; a non-iterable ``keys`` can otherwise
    trigger HTTP 500.
    """
    if isinstance(raw, list):
        return raw
    if not isinstance(raw, dict):
        return []
    keys = raw.get("keys")
    if isinstance(keys, list):
        return keys
    if isinstance(keys, dict):
        return [v for v in keys.values() if isinstance(v, dict)]
    return []


_parse_capped_int = _safe.capped_json_int_inf


def _load() -> list[dict]:
    try:
        raw = safe_json_loads(
            read_text_capped(STORE_FILE, _STORE_CAP, encoding="utf-8"),
            parse_int=_parse_capped_int,
        )
    except (OSError, ValueError, RecursionError):
        # ValueError covers json.JSONDecodeError *and* UnicodeDecodeError: a
        # torn write leaving non-UTF-8 bytes can otherwise raise past this
        # guard, and this loader runs on every Bearer-authenticated request.
        # RecursionError: a deeply-nested document is not ValueError.
        return []
    return [_persistable_record(k) for k in _store_rows(raw) if isinstance(k, dict)]


def _save(keys: list[dict]) -> None:
    cleaned = [_persistable_record(k) for k in keys if isinstance(k, dict)]
    try:
        payload = json.dumps({"keys": cleaned}, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except (TypeError, ValueError, OverflowError, RecursionError):
        # RecursionError: malformed nested api-keys.json after
        # _persistable_record is not ValueError; create / revoke / Bearer can
        # otherwise trigger HTTP 500.
        return
    _drop_leftover_nonfile(STORE_FILE)
    try:
        secure_io.replace_secret_text(STORE_FILE, payload)
    except OSError:
        # Stale directory / EIO must not 500 create, revoke, or Bearer auth.
        pass


def looks_like_key(token: str | None) -> bool:
    """Cheap shape test so require_auth only pays for real candidates."""
    return bool(token) and str(token).startswith(PREFIX)


def _as_epoch(raw, default: int | None = 0) -> int | None:
    """Parse a last_used/created/expires stamp.  Bool, inf, and junk must not 500."""
    if raw is None or raw is False:
        return default
    if isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        try:
            str(raw)
        except ValueError:
            # An already-int malformed past the digit cap cannot be JSON-
            # encoded; passing it through can otherwise trigger HTTP 500 GET
            # /api/api-keys at Starlette's encoder (public_view
            # created/expires/last_used).
            return default
        return raw
    if isinstance(raw, float):
        if raw != raw or raw in (float("inf"), float("-inf")):
            return default
        try:
            return int(raw)
        except (OverflowError, ValueError):
            return default
    if isinstance(raw, (bytes, bytearray)):
        try:
            return _as_epoch(raw.decode("utf-8", "replace"), default)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return default
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return default
        try:
            return int(text)
        except ValueError:
            try:
                return _as_epoch(float(text), default)
            except ValueError:
                return default
    return default


def _digest_eq(stored, supplied: str) -> bool:
    """compare_digest raises on length mismatch — one bad row 500s every Bearer."""
    text = stored if isinstance(stored, str) else ""
    if not text or not text.isascii() or len(text) != len(supplied):
        return False
    return hmac.compare_digest(text, supplied)


def public_view(record: dict) -> dict:
    """Listing entry: everything except the digest."""
    kid = _utf8_text(record.get("id") or "")
    stored = record.get("last_used")
    seen = _last_seen.get(kid)
    last_used = max(_as_epoch(stored) or 0, _as_epoch(seen) or 0) or None
    created = record.get("created")
    expires = record.get("expires")
    return {
        "id": kid,
        "name": _utf8_text(record.get("name") or ""),
        "role": _utf8_text(record.get("role") or "member"),
        # Starlette encodes with allow_nan=False; JSON 1e309 becomes inf and
        # can otherwise trigger HTTP 500 GET /api/api-keys. last_used already
        # went through this.
        "created": None if created is None else _as_epoch(created, default=None),
        "expires": None if expires is None else _as_epoch(expires, default=None),
        "last_used": last_used,
    }


def list_public() -> list[dict]:
    with _lock:
        return [public_view(k) for k in _load()]


def create(name: str, role: str, *, expires_days: int | None = None) -> tuple[dict, str]:
    """Mint a key.  Returns (public record, plaintext) — the only plaintext ever.

    Raises ValueError with a short reason code; the router maps those onto
    the stable API error codes.
    """
    cleaned = _utf8_text(name or "").strip()
    if not cleaned or len(cleaned) > MAX_NAME_LENGTH:
        raise ValueError("bad_name")
    if role not in VALID_ROLES:
        raise ValueError("bad_role")
    expires: int | None = None
    if expires_days is not None:
        try:
            days = int(expires_days)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("bad_expiry")
        if not 1 <= days <= 3650:
            raise ValueError("bad_expiry")
        now = _as_epoch(time.time(), default=0) or 0
        expires = now + days * 86400
    token = PREFIX + secrets.token_urlsafe(32)
    record = {
        "id": "ak_" + secrets.token_hex(6),
        "name": cleaned,
        "role": role,
        "digest": _digest(token),
        "created": _as_epoch(time.time(), default=0) or 0,
        "expires": expires,
        "last_used": None,
    }
    with _lock, _file_lock():
        keys = _load()
        if len(keys) >= MAX_KEYS:
            raise ValueError("too_many")
        keys.append(record)
        _save(keys)
        _invalidate_store_cache()
    return public_view(record), token


def revoke(key_id: str) -> dict | None:
    """Remove one key; returns its public view, or None when unknown."""
    with _lock, _file_lock():
        keys = _load()
        for index, record in enumerate(keys):
            if str(record.get("id")) == str(key_id):
                del keys[index]
                _save(keys)
                _invalidate_store_cache()
                _last_seen.pop(str(key_id), None)
                return public_view(record)
    return None


def _match_record(keys: list[dict], supplied: bytes, now: int) -> dict | None:
    hit: dict | None = None
    for record in keys:
        if _digest_eq(record.get("digest"), supplied):
            hit = record
    if hit is None:
        return None
    expires = hit.get("expires")
    if expires is not None:
        if isinstance(expires, bool):
            return None
        exp = _as_epoch(expires, default=None)
        if exp is None or now >= exp:
            return None
    return hit


def verify(token: str | None) -> dict | None:
    """Resolve a presented bearer token to its key record, or None.

    Constant-time digest comparison against *every* stored key (no early
    exit), expiry enforced here so callers cannot forget it.  A hit updates
    ``last_used`` in memory always, on disk at most once per
    :data:`LAST_USED_PERSIST_SECONDS`.
    """
    if not looks_like_key(token):
        return None
    supplied = _digest(str(token))
    now = _as_epoch(time.time(), default=0) or 0
    cached = _cached_keys()
    if cached is not None:
        keys_snap = cached[0]
        hit = _match_record(keys_snap, supplied, now)
        if hit is None:
            return None
        kid = str(hit.get("id") or "")
        stored = _as_epoch(hit.get("last_used"))
        if now - stored < LAST_USED_PERSIST_SECONDS:
            _last_seen[kid] = now
            return public_view(hit)

    # Lock on cache miss or hourly last_used bump: reloads from disk so a
    # concurrently revoked key is never resurrected by a stale cache write.
    with _lock, _file_lock():
        keys = _load()
        _remember_keys(keys)
        hit = _match_record(keys, supplied, now)
        if hit is None:
            return None
        kid = str(hit.get("id") or "")
        _last_seen[kid] = now
        stored = _as_epoch(hit.get("last_used"))
        if now - stored >= LAST_USED_PERSIST_SECONDS:
            hit["last_used"] = now
            try:
                _save(keys)
            except OSError:
                # A full disk must not fail authentication that already passed.
                _invalidate_store_cache()
            else:
                _invalidate_store_cache()
                _remember_keys(_load())
        return public_view(hit)
