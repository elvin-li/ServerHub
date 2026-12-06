"""Per-account TOTP two-factor state: enrollment, verification, recovery codes.

Storage model (mirrors hub/notify_channels.py):

* nothing 2FA-related goes into services.yaml — the shared TOTP secret must be
  readable back (it is the input of every future code), so it lives with the
  other reversible secrets in a mode-0600 file under ``data/``:
  ``data/twofa.json``, written through :mod:`hub.secure_io`.
* recovery codes are random and high-entropy, so they are stored as plain
  SHA-256 digests (a KDF hardens low-entropy human passwords; 50-bit random
  material gains nothing from scrypt) and removed on first use.

Replay defence: the last accepted TOTP counter is persisted per account and a
code only verifies when its counter is *strictly greater*.  Reusing the same
code inside its 30s window therefore fails, as does any code from an earlier
window once a newer one has been accepted.

Nothing in this module reads the request or decides authorisation; the routers
own "who may call this", the audit trail lives with the callers.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from pathlib import Path

from hub import secure_io, totp
from hub.paths import DATA_DIR
from hub.util import read_text_capped, safe_json_loads
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Module-level so tests can point it at a scratch directory, same pattern as
#: notify_channels.SECRETS_FILE.
STORE_FILE = DATA_DIR / "twofa.json"
#: Multi-MB store can otherwise OOM login / TOTP verify.
_STORE_CAP = 256 * 1024
_lock = threading.Lock()


_isinst = _safe.safe_isinstance


_truthy = _safe.safe_truthy


_mapping_get = _safe.mapping_get


def _plain_dict(value) -> dict:
    return _safe.plain_dict(value, copy_exact=True, empty_on_invalid=True)


_drop_leftover_nonfile = secure_io.drop_leftover_nonfile


def _file_lock():
    """Exclusive cross-process lock around read-modify-write of STORE_FILE."""
    return secure_io.file_lock(STORE_FILE)

#: Recovery code shape: two groups of five from an alphabet without the
#: look-alikes (0/O, 1/I/L), ~50 bits — plenty for a code that is single-use,
#: rate-limited and revoked wholesale on regeneration.
RECOVERY_CODES = 10
_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
_RECOVERY_GROUP = 5


_parse_capped_int = _safe.capped_json_int


def _as_int(raw, default: int | None = 0) -> int | None:
    """Parse last_counter / confirmed_at.  JSON ``1e309`` is inf and must not 500."""
    # _isinst, not a bare isinstance: a malformed ``__class__``-property bomb
    # as confirmed_at / last_counter can otherwise detonate the type gates
    # here and 500 GET /api/auth/totp (status) out of the reader.
    if raw is None or _isinst(raw, bool):
        return default
    if _isinst(raw, int):
        try:
            # Coerce a subclass to an *exact* int first, then guard the
            # digit-cap probe with a broad catch: a malformed int-subclass
            # whose ``__str__`` raises a *non*-ValueError (RuntimeError) rode
            # past the ValueError-only catch and would otherwise trigger HTTP
            # 500 on status; ``int()`` reads the real value underneath the
            # override.
            value = int(raw)
            str(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # An already-int malformed past the digit cap (plist/YAML hex
            # loads uncapped) cannot be JSON-encoded; passing it through can
            # otherwise ValueError json.dumps — GET /api/auth/totp would
            # otherwise trigger HTTP 500 on on confirmed_at and _save silently
            # dropped the whole write on last_counter.
            return default
        return value
    if _isinst(raw, float):
        try:
            if raw != raw or raw in (float("inf"), float("-inf")):
                return default
            return int(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A float-subclass ``__eq__`` / ``__int__`` bomb must not escape
            # the NaN/inf probe — the modules5 rule for the float rank.
            return default
    try:
        return int(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Broad, not (TypeError, ValueError, OverflowError): a malformed
        # ``__int__`` / ``__index__`` / ``__class__`` bomb here can otherwise
        # trigger HTTP 500 status; ordinary junk still reads as the default.
        return default


_utf8_text = _safe.as_text


_json_safe = _safe.jsonable


def _persistable_entry(entry: dict) -> dict:
    row = _json_safe(dict(entry))
    if "last_counter" in row:
        row["last_counter"] = _as_int(row.get("last_counter"))
    if "confirmed_at" in row:
        row["confirmed_at"] = _as_int(row.get("confirmed_at"), default=None)
    return row


def _load() -> dict[str, dict]:
    try:
        raw = safe_json_loads(
            read_text_capped(Path(os.fspath(STORE_FILE)), _STORE_CAP, encoding="utf-8"),
            parse_int=_parse_capped_int,
        )
    except (OSError, ValueError, RecursionError):
        # ValueError covers json.JSONDecodeError *and* UnicodeDecodeError
        # (torn write leaving non-UTF-8 bytes); the login path reads this.
        return {}
    if not isinstance(raw, dict):
        return {}
    out = {}
    for name, entry in raw.items():
        if isinstance(entry, dict):
            out[_utf8_text(name)] = _persistable_entry(entry)
    return out


def _user_entry(data: dict, username: str) -> dict:
    """One account's 2FA row. A list/string malformed must not 500 login."""
    raw = _mapping_get(data, str(username))
    return _plain_dict(raw)


def _save(data: dict[str, dict]) -> None:
    clean = {
        _utf8_text(name): _persistable_entry(entry)
        for name, entry in data.items()
        if isinstance(entry, dict)
    }
    try:
        payload = json.dumps(clean, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except (TypeError, ValueError, OverflowError, RecursionError):
        # RecursionError: circular twofa.json after _json_safe is not
        # ValueError; enroll / TOTP verify can otherwise trigger HTTP 500
        # before the OSError guard.
        return
    _drop_leftover_nonfile(STORE_FILE)
    try:
        secure_io.replace_secret_text(STORE_FILE, payload)
    except OSError:
        # Stale directory / EIO must not 500 enroll or TOTP verify.
        pass


def _hash_recovery(code: str) -> str:
    normalized = str(code or "").replace("-", "").replace(" ", "").upper()
    return hashlib.sha256(normalized.encode("utf-8", "surrogatepass")).hexdigest()


def _as_secret(raw) -> str:
    """TOTP secret must be a string. A list stale stringifies to junk."""
    return raw.strip() if isinstance(raw, str) else ""


def _digest_eq(stored: str, supplied: str) -> bool:
    """compare_digest raises on length/non-ASCII mismatch — that 500s login."""
    if not isinstance(stored, str) or not isinstance(supplied, str):
        return False
    if not stored.isascii() or not supplied.isascii():
        return False
    if len(stored) != len(supplied):
        return False
    return hmac.compare_digest(stored, supplied)


def _new_recovery_codes() -> list[str]:
    out = []
    for _ in range(RECOVERY_CODES):
        chars = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(_RECOVERY_GROUP * 2))
        out.append(f"{chars[:_RECOVERY_GROUP]}-{chars[_RECOVERY_GROUP:]}")
    return out


def _stored_recovery(rec) -> list[str]:
    """The digest rows a recovery spend can actually compare against.

    One filter shared by :func:`status` and :func:`use_recovery_code`: a
    malformed non-string row (a huge JSON int literal degraded to ``None`` by
    the digit-cap hook, a number, a nested object) can never satisfy
    ``_digest_eq``, so counting it in ``recovery_remaining`` overstated the
    codes the operator still holds — the count is their cue to regenerate
    before running out, and junk rows silently inflated it.
    """
    if not _isinst(rec, list):
        return []
    try:
        rows = list(list.__iter__(rec))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    return [h for h in rows if isinstance(h, str)]


def status(username: str) -> dict:
    """API-safe view: never contains the secret or any code material."""
    with _lock:
        entry = _user_entry(_load(), username)
    # _truthy, not bare bool(): a malformed ``enabled`` / ``pending_secret``
    # whose ``__bool__`` bombs can otherwise trigger HTTP 500 GET
    # /api/auth/totp out of these truth tests. ``entry`` is already a plain
    # dict (_user_entry), so .get is safe; only the value's own truthiness is
    # hostile.
    return {
        "enabled": _truthy(entry.get("enabled")),
        "pending": _truthy(entry.get("pending_secret")) and not _truthy(entry.get("enabled")),
        "recovery_remaining": len(_stored_recovery(entry.get("recovery"))),
        "confirmed_at": _as_int(entry.get("confirmed_at"), default=None),
    }


def enabled(username: str) -> bool:
    with _lock:
        entry = _user_entry(_load(), username)
    # _truthy: an ``enabled`` value whose ``__bool__`` bombs can otherwise
    # trigger HTTP 500 GET /api/auth/accounts, which reads this per listed
    # account.
    return _truthy(entry.get("enabled"))


def begin_enrollment(username: str) -> dict:
    """Generate (or replace) a pending secret; nothing is enforced yet.

    The account keeps signing in with just the password until a valid code
    confirms the pairing — that ordering is what keeps an operator from
    locking themselves out with a mistyped import.
    """
    username = str(username)
    secret = totp.generate_secret()
    with _lock, _file_lock():
        data = _load()
        entry = _user_entry(data, username)
        if entry.get("enabled"):
            raise AlreadyEnabled(username)
        entry["pending_secret"] = secret
        data[username] = entry
        _save(data)
    return {
        "secret": secret,
        "otpauth_uri": totp.otpauth_uri(secret, username),
        "manual_entry": totp.manual_entry_groups(secret),
    }


def confirm_enrollment(username: str, code: str, *, timestamp: float | None = None) -> list[str] | None:
    """Turn the pending secret into the active one once *code* proves pairing.

    Returns the freshly generated recovery codes (the only time their
    plaintext exists) or None when the code does not verify.
    """
    username = str(username)
    with _lock, _file_lock():
        data = _load()
        entry = _user_entry(data, username)
        pending = _as_secret(entry.get("pending_secret"))
        if entry.get("enabled") or not pending:
            raise NotPending(username)
        matched = totp.verify(pending, code, timestamp=timestamp)
        if matched is None:
            return None
        codes = _new_recovery_codes()
        data[username] = {
            "secret": pending,
            "enabled": True,
            "confirmed_at": _as_int(time.time(), default=0),
            "recovery": [_hash_recovery(c) for c in codes],
            "last_counter": matched,
        }
        _save(data)
    return codes


def verify_totp_code(username: str, code: str, *, timestamp: float | None = None) -> bool:
    """One TOTP verification with drift tolerance and replay rejection."""
    username = str(username)
    with _lock, _file_lock():
        data = _load()
        entry = _user_entry(data, username)
        secret = _as_secret(entry.get("secret"))
        if not entry.get("enabled") or not secret:
            return False
        matched = totp.verify(secret, code, timestamp=timestamp)
        if matched is None:
            return False
        last = _as_int(entry.get("last_counter")) or 0
        # Strictly greater: the same window (= the same code) can be spent once.
        if matched <= last:
            return False
        entry["last_counter"] = matched
        data[username] = entry
        _save(data)
    return True


def use_recovery_code(username: str, code: str) -> bool:
    """Spend one recovery code.  Consumed immediately on success."""
    username = str(username)
    supplied = _hash_recovery(code)
    with _lock, _file_lock():
        data = _load()
        entry = _user_entry(data, username)
        if not entry.get("enabled"):
            return False
        stored = _stored_recovery(entry.get("recovery"))
        # Compare against every stored digest so the duration does not say
        # which position (if any) matched.
        matched_index = -1
        for index, digest in enumerate(stored):
            if _digest_eq(digest, supplied):
                matched_index = index
        if matched_index < 0:
            return False
        del stored[matched_index]
        entry["recovery"] = stored
        data[username] = entry
        _save(data)
    return True


def verify_second_factor(username: str, code: str, *, timestamp: float | None = None) -> str | None:
    """Accept either factor: returns "totp", "recovery", or None.

    TOTP is tried first (the common case); anything that fails as a TOTP code
    is then tried as a recovery code, so the login form needs only one field.
    """
    if verify_totp_code(username, code, timestamp=timestamp):
        return "totp"
    if use_recovery_code(username, code):
        return "recovery"
    return None


def regenerate_recovery(username: str) -> list[str]:
    """Replace every outstanding recovery code.  Caller must re-verify first."""
    username = str(username)
    codes = _new_recovery_codes()
    with _lock, _file_lock():
        data = _load()
        entry = _user_entry(data, username)
        if not entry.get("enabled"):
            raise NotEnabled(username)
        entry["recovery"] = [_hash_recovery(c) for c in codes]
        data[username] = entry
        _save(data)
    return codes


def disable(username: str) -> bool:
    """Drop the account's 2FA state entirely (secret, recovery, counters).

    Returns whether anything was actually enabled.  Verification of "may this
    caller disable it" (own valid code, or an administrator rescuing a locked
    -out family member) belongs to the route, not here.
    """
    username = str(username)
    with _lock, _file_lock():
        data = _load()
        entry = _user_entry(data, username)
        was_enabled = bool(entry.get("enabled"))
        if username in data:
            del data[username]
            _save(data)
    return was_enabled


class AlreadyEnabled(Exception):
    """Enrollment attempted while 2FA is already active for the account."""


class NotPending(Exception):
    """Confirmation attempted with no enrollment in progress."""


class NotEnabled(Exception):
    """Operation requires active 2FA on the account."""
