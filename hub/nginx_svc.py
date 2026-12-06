"""System nginx reverse proxy management."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import HTTPException

from hub.adaptive import nginx_sites
from hub.errors import api_error
from hub.launchd_cache import invalidate_launchd, listing as launchd_listing
from hub.msg_i18n import text_keys
from hub.paths import NGINX as NGINX_BIN
from hub.paths import user_home
from hub.status import invalidate_status
from hub.util import launchctl_timeout_text, sh
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


def _user_home() -> Path | None:
    """Guard the ``user_home`` provider seam so a malformed cannot 500 the import."""
    try:
        home = user_home()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    # Local isinstance, not ``_isinst``: this runs while the module is still
    # importing, before ``_isinst`` exists.  Calling it NameError'd, the
    # handler below turned every real home into None, and NGINX_ROOT froze
    # on the /var/empty sentinel — health then reported nginx.conf missing.
    try:
        if isinstance(home, Path):
            return home
        if isinstance(home, (str, bytes)):
            return Path(os.fsdecode(home))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    return None


def _default_root() -> Path:
    """Nginx tree under ``~/Services/nginx``. A malformed ``user_home`` provider must
    not 500 the import (see :func:`_user_home`); junk takes the sentinel.
    """
    home = _user_home()
    return (home / "Services" / "nginx") if home is not None else Path("/var/empty/serverhub-nginx")


NGINX_ROOT = _default_root()
NGINX_CONF = NGINX_ROOT / "nginx.conf"
CONF_D = NGINX_ROOT / "conf.d"
LABEL = "local.system-nginx"


_isinst = _safe.safe_isinstance




_as_text = _safe.as_text


def _sh_message(err, out, fallback: str = "") -> str:
    return (_as_text(err) or _as_text(out) or fallback).strip()


def _rc_int(rc) -> int:
    return _safe.rc_int(rc, strict=True)


_sh3 = _safe.sh_triple


def _sh_triple(cmd, timeout: int) -> tuple:
    return _safe.safe_sh_call(sh, cmd, timeout, coerce_rc=True, strict_rc=True, error_rc=-1)


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, use_isoformat=False, impostor="text")


def _pid_text(value) -> str | None:
    """Pid shapes that dodge ``Listing``'s coercion must not poison the payload.

    ``overview()`` does not own the listing object, so a patched or odd one
    (the same class ``_sh_message`` guards for ``sh``) can answer shapes the
    production ``Listing`` never does:
    """
    # ``type(x) is bool`` (the bool-liar rule _jsonable applies): a lying
    # ``__class__`` claiming bool falls to the int arm, where the unbound
    # coercion drops it; a real True can never render as "pid 1".
    if value is None or type(value) is bool:
        return None
    if _isinst(value, int):
        if type(value) is not int:
            try:
                # Base coercion first (the modules5 unbound convention): an
                # int subclass whose ``__str__`` raises non-ValueError can
                # otherwise escape into overview()'s guard and flip
                # ``running`` to a false "stopped" while nginx held a real
                # pid.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
        try:
            value = str(value)
        except ValueError:
            return None
    text = _as_text(value).strip()
    if not text.isascii() or not text.isdigit():
        return None
    try:
        n = int(text)
    except ValueError:
        return None
    if n < 1 or n > 2**31 - 1:
        return None
    return text


def _nginx_present() -> bool:
    """``os.path.isfile`` re-raises EIO/ESTALE; that must not 500 Test/Reload."""
    try:
        return os.path.isfile(NGINX_BIN)
    except OSError:
        return False
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return True


def _conf_present() -> bool:
    """Strict-bool ``NGINX_CONF.is_file()`` that junk cannot 500 through."""
    try:
        return bool(NGINX_CONF.is_file())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _conf_arg() -> str:
    """The ``-c`` argv text; a conf whose ``str()`` bombs must not 500 the spawn.

    ``str(NGINX_CONF)`` ran bare inside the argv literal — *before*
    ``_sh_triple``'s guard could see it — so a patched or odd conf object
    whose ``__str__`` raises blew POST /api/nginx/test and both spawn ranks
    of /reload out of the handler as a raw 500.  ``_as_text`` degrades it to
    ""; nginx then fails the run honestly and the coded failure shape holds.
    """
    return _as_text(NGINX_CONF)


def _invalidate_quietly(*invalidators) -> None:
    """Cache invalidation after a reload/kickstart must not 500 the answer."""
    for invalidate in invalidators:
        try:
            invalidate()
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass


def _probe_answer(probe) -> tuple[bool, str]:
    """Exact ``(ok, message)`` from a possibly-poisoned config-probe answer.

    Junk never consents: an unreadable ``ok`` reads False, so a poisoned
    probe keeps the "Invalid configuration; not reloaded" branch instead of
    reloading on evidence that cannot be read.  An honest exact answer is
    untouched.
    
    """
    if not _isinst(probe, dict):
        return False, _as_text(probe) if probe is not None else ""
    try:
        ok = dict.get(probe, "ok")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        ok = False
    try:
        ok = bool(ok)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        ok = False
    try:
        message = dict.get(probe, "message")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        message = None
    return ok, _as_text(message)


def _raise_if_cli_vanished(rc: int, message: str) -> None:
    """Classify the ``sh`` spawn sentinel as the coded 503, disk-confirmed."""
    if rc == -1 and message == "not found" and not _nginx_present():
        raise api_error("nginx.not_found")


def overview() -> dict:
    # GET /api/nginx can otherwise trigger HTTP 500 when one unreadable
    # ``*.conf`` raised inside ``nginx_sites`` (MemoryError / ValueError are
    # not OSError).
    try:
        sites = nginx_sites()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        sites = []
    # _isinst, not a bare isinstance: a sites *return* whose ``__class__`` is
    # a raising property blew this gate outside the try above and would
    # otherwise trigger HTTP 500 on GET /api/nginx before a single row was
    # read.
    if not _isinst(sites, list):
        sites = []
    # Field-level scrub of rows overview() does not own (see _jsonable):
    # surrogate keys/values and already-int over-cap numbers can otherwise
    # trigger HTTP 500 the encode. Non-dict rows are dropped before site_count
    # counts them — the SPA keys the table on ``s.file``. Materialize before
    # scrubbing: ``isinstance(sites, list)`` passes for a list *subclass*, and
    # one whose ``__iter__`` raises can otherwise blow up the comprehension
    # outside the try above and 500 GET /api/nginx. Row-level isolation after
    # that: a row whose scrub collapses (a mapping that refuses ``items()``)
    # drops alone — unguarded it took every sane sibling site down with the
    # 500.
    try:
        rows = list(sites)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = []
    sites = []
    for row in rows:
        # _isinst at row rank: a malformed row whose ``__class__`` is a
        # raising property can otherwise blow this gate out of the loop and
        # 500 the route, taking every sane sibling site down with it.
        if not _isinst(row, dict):
            continue
        scrubbed = _jsonable(row)
        if _isinst(scrubbed, dict):
            sites.append(scrubbed)
    # The shared listing (hub/launchd_cache.py) rather than this module's own
    # `launchctl list`: the health page calls this *and* two other readers of
    # the same listing, so the bundle can otherwise spawn three of them. Exact
    # label match now, where this scanned for `LABEL in line` -- a substring
    # test that would have matched a different job whose label merely contains
    # `local.system-nginx`.
    try:
        pid = _pid_text(launchd_listing().pid_for(LABEL))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pid = None
    running = pid is not None
    # ``str(path)`` verbatim can otherwise trigger HTTP 500 the encode: these
    # two derive from ``Path.home()``, and a HOME whose on-disk name is
    # undecodable arrives through os.environ's surrogateescape as a str
    # carrying a lone ``\udcff`` — every sibling field here is scrubbed, the
    # conf paths were not.
    return {
        "label": LABEL,
        "conf": _as_text(NGINX_CONF),
        "conf_d": _as_text(CONF_D),
        "running": running,
        "pid": pid,
        "sites": sites,
        "site_count": len(sites),
        "hint": "New site: drop a *.conf into conf.d/ and click \"Reload\"",
    }


def test_config() -> dict:
    # Dying mount EIO / a NUL stale can otherwise trigger HTTP 500 Settings →
    # Test/Reload; _conf_present also strict-bools the answer and holds the
    # wider guard (a patched or odd conf object raising past
    # OSError/ValueError, or an is_file() answering a __bool__ bomb, each can
    # otherwise trigger HTTP 500 the same way).
    if not _conf_present():
        raise api_error("nginx.conf_missing")
    # ``sh`` swallows FileNotFoundError / TimeoutExpired; a missing binary can
    # otherwise trigger HTTP 500 Settings → Reload instead of returning a
    # coded failure.
    rc, out, err = _sh_triple([NGINX_BIN, "-t", "-c", _conf_arg()], timeout=15)
    # bytes/None from a patched or odd `sh` can otherwise TypeError when
    # Reload concatenated the probe text onto a str prefix.
    message = _sh_message(err, out)
    _raise_if_cli_vanished(rc, message)
    return {"ok": rc == 0, "message": message}


def reload_nginx() -> dict:
    # The probe read via the module global is a seam (tests and tooling patch
    # it).
    try:
        probe_ok, probe_msg = _probe_answer(test_config())
    except HTTPException:
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException as exc:
        probe_ok, probe_msg = False, _as_text(exc)
    if not probe_ok:
        return {
            "ok": False,
            "message": "Invalid configuration; not reloaded\n" + probe_msg,
            **text_keys("nginx_invalid_not_reloaded", output=probe_msg),
        }
    rc, out, err = _sh_triple(
        [NGINX_BIN, "-c", _conf_arg(), "-s", "reload"], timeout=15,
    )
    if rc != 0:
        # nginx vanished between ``-t`` and ``-s reload``: a coded 503,
        # not a launchd kickstart aimed at a binary that is gone.
        _raise_if_cli_vanished(rc, _sh_message(err, out))
        uid = os.getuid()
        rc2, out2, err2 = _sh_triple(
            ["/bin/launchctl", "kickstart", "-k", f"gui/{uid}/{LABEL}"],
            timeout=30,
        )
        _invalidate_quietly(invalidate_launchd, invalidate_status)
        return {
            "ok": rc2 == 0,
            "message": launchctl_timeout_text(rc2, err2, "kickstart", 30)
            or _sh_message(err2, out2, probe_msg or "kickstart"),
        }
    _invalidate_quietly(invalidate_status)
    return {"ok": True, "message": "Reloaded\n" + probe_msg,
            **text_keys("nginx_reloaded", output=probe_msg)}
