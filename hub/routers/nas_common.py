"""Shared guards for the NAS feature routers.

Every endpoint that runs a privileged macOS command needs the same three things:
a real browser session belonging to an administrator, a translation from
:mod:`hub.macos_admin`'s result dict to an API error, and the caller's address for
the audit trail.  ``hub/routers/shares.py`` grew its own copies first; these are
the shared versions so the newer feature routers do not each reinvent them and
drift apart on, say, whether a dismissed authorization sheet is a 409 or a 500.

Why a browser session specifically: a privileged action needs the operator's
macOS administrator password, which the SPA collects in its own dialog and
hands to the backend per request.  A token-authenticated script or the menu-bar
client cannot present that dialog, so allowing them to trigger a privileged
operation just strands a request that can never be authorized.
"""
from __future__ import annotations


from fastapi import Request

from hub import auth
from hub.errors import api_error
from hub import _safe

#: Real control flow must keep propagating even through the bomb guards (the
#: nas13 / maint14 convention the three NAS services already carry):
#: swallowing a Ctrl-C or an interpreter shutdown to save one payload field
#: would turn the sanitizer into a hang. Everything else BaseException-shaped
#: that a malformed raises out of its own hooks is a bomb like any other —
#: nas13 sealed the svc modules but this router file's guards all stopped at
#: ``except Exception``, so one such malformed nested in any payload sailed
#: past every catch here at once and would otherwise trigger HTTP 500 on the
#: funnels and ``_rendered``.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


_isa = _safe.safe_isinstance








_truthy = _safe.safe_truthy


def _plain_result(result) -> dict | None:
    """*result* as a plain ``dict``, or None."""
    if type(result) is dict:
        return result
    # _isa, not a bare isinstance: a malformed whose ``__class__`` is a
    # raising property would fail on the gate itself and would otherwise
    # trigger HTTP 500 on the audit line (result_ok) and both funnels ahead of
    # the coded admin.failed.
    if _isa(result, dict):
        try:
            return dict(result)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    return None


#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never NAS data.  Applied to
#: the *coercion* arms only: real str storage is data (an /etc/exports line
#: or a stderr tail quoting a Python repr serves verbatim).


_utf8_text = _safe.as_text
_decode_bytes = _safe.decode_bytes_or_none


_key_text = _safe.key_text


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, impostor="none")

def result_ok(result) -> bool:
    """Safe ``bool(result.get("ok"))`` for the routes' audit fields."""
    plain = _plain_result(result)
    if plain is None:
        return False
    return _truthy(plain.get("ok"))


#: run_admin() error string → API error code.
_ADMIN_ERRORS = {
    "cancelled": "admin.cancelled",
    "unavailable": "admin.unavailable",
    "invalid_command": "admin.failed",
    "failed": "admin.failed",
    #: The SPA answers these two with its in-browser password dialog and a retry.
    "password_required": "admin.password_required",
    "password_incorrect": "admin.password_incorrect",
}


def require_admin_browser(request: Request) -> str:
    """Return the signed-in administrator's username, or raise."""
    if not auth.browser_authenticated(request):
        raise api_error("admin.browser_session_required")
    username = auth.request_username(request)
    if not auth.is_admin(username):
        raise api_error("admin.admin_required")
    return username


def client_host(request: Request) -> str:
    return auth.request_client_id(request)


def raise_for_admin_result(result: dict) -> dict:
    """Pass a successful privileged result through; convert a failure to an error.

    The service layer returns ``{"ok": False, "error": ...}`` rather than raising,
    because the same helpers are called from background threads where an
    HTTPException would be meaningless.  Translation happens here instead.
    """
    # Malformed None / inf from a privileged helper AttributeError'd GET/POST
    # NAS routes; malformed inf / ``\\ud800`` in an ok payload would otherwise
    # trigger HTTP 500 on the encoder. _plain_result, not a bare isinstance: a
    # dict-*subclass* result whose ``.get`` raised can otherwise trigger HTTP
    # 500 the funnel one line later, and a ``__bool__``-bomb ``ok`` value blew
    # the truthiness read itself.
    result = _plain_result(result)
    if result is None:
        raise api_error("admin.failed")
    if _truthy(result.get("ok")):
        cleaned = _jsonable(result)
        return cleaned if _isa(cleaned, dict) else {"ok": True}
    # _utf8_text, not str(): a malformed *already-int* error field past
    # CPython's int->str digit cap (YAML/plist hex loads uncapped through
    # ``int(x, 16)``) made the bare str() raise the digit-cap ValueError out
    # of the route — an unhandled 500 in place of the coded admin.failed.
    # _truthy before the ``or``: a ``__bool__``-bomb error value can otherwise
    # raise out of the fallback chain itself.
    raw_error = result.get("error")
    error = _utf8_text(raw_error) if _truthy(raw_error) else ""
    code = _ADMIN_ERRORS.get(error or "failed", "admin.failed")
    # The command's stderr tail (e.g. wg-quick's own failure line) rides along as
    # ``detail``: the SPA appends it to the translated message, and the generic
    # "operation failed" text stops hiding the actual cause.
    raw_message = result.get("message")
    detail = (_utf8_text(raw_message) if _truthy(raw_message) else "").strip()[:300]
    if detail:
        raise api_error(code, detail=detail)
    raise api_error(code)


def raise_service_error(result: dict, mapping: dict[str, str]) -> dict:
    """Like :func:`raise_for_admin_result` but with feature-specific codes first.

    *mapping* covers validation failures the service reports as ``error`` strings
    (``bad_action``, ``bad_device``, …).  Anything not listed falls back to the
    shared authorization codes.
    """
    # Same laundering as raise_for_admin_result: a dict-subclass result whose
    # ``.get`` / ``items()`` raised — or a ``__bool__``-bomb ``ok`` value —
    # can otherwise trigger HTTP 500 the funnel in place of the coded refusal.
    result = _plain_result(result)
    if result is None:
        raise api_error("admin.failed")
    if _truthy(result.get("ok")):
        cleaned = _jsonable(result)
        return cleaned if _isa(cleaned, dict) else {"ok": True}
    # Same str() probe as raise_for_admin_result: an over-cap already-int
    # error field must earn the coded fallback, not the digit-cap ValueError.
    raw_error = result.get("error")
    error = (_utf8_text(raw_error) if _truthy(raw_error) else "") or "failed"
    code = mapping.get(error)
    if code:
        # Per-field laundering before api_error: the old comprehension probed
        # ``k not in ("ok", "error")`` *first*, so a malformed subclass key
        # whose ``__eq__`` raises blew the coded refusal while it was being
        # built — and a str-subclass value whose bound ``encode`` raises (or
        # an int subclass whose ``__str__`` raises a non-ValueError) rode the
        # isinstance gate into errors._jsonable_param's bound calls and would
        # otherwise trigger HTTP 500 on the same coded body one layer down.
        # _utf8_text / _jsonable answer exact types, so the encoder walk
        # downstream cannot detonate.
        params = {}
        for k, v in dict.items(result):
            # _isa on both reads: a malformed ``__class__``-bomb key or value
            # riding a coded failure can otherwise detonate the gate itself
            # and 500 the refusal while it was being built.
            if not _isa(k, str) or not _isa(v, (str, int, float)):
                continue
            key = _utf8_text(k)
            if key in ("ok", "error"):
                continue
            cleaned = _jsonable(v)
            if _isa(cleaned, (str, int, float)):
                params[key] = cleaned
        raise api_error(code, **params)
    return raise_for_admin_result(result)
