"""OrbStack Docker-compatible CLI helpers."""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from hub.paths import DOCKER
from hub.util import safe_json_loads, sh
from hub import _safe

SENSITIVE = re.compile(r"(PASSWORD|SECRET|TOKEN|API_KEY|KEY|PASS|CREDENTIAL)", re.I)
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_INF = float("inf")
#: ``str(n)`` cannot reach the digit cap for |n| below this.
_SMALL_INT = 10**15


_isa = _safe.safe_isinstance




_utf8_text = _safe.as_text


_as_text = _safe.as_text


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, dict_mode="copy", base_iter=False)


_rc_int = _safe.rc_int


def docker(*args, timeout=30) -> tuple[int, str, str]:
    # Guarded unwrap of the whole ``sh`` answer, not just its three slots:
    # this module does not own ``sh`` (tests and tooling patch it), and a
    # malformed riding the *shape* of the return — a 2-tuple, a scalar, a
    # sequence subclass whose ``__iter__`` raises, a ``__class__``-property
    # bomb — can otherwise detonate the bare ``rc, out, err = …`` unpack
    # itself and 500 essentially every docker route at once (the listings,
    # inspect, /api/docker/df|sizes and the action/exec/prune mutations), one
    # step ahead of the per-slot launders below. A junk shape carries no exit
    # status and no output: it reads as the same ``-255`` failure `_rc_int`
    # assigns junk rc values — never the ``-1`` timeout / not-found sentinel,
    # never success — so the routes degrade to their coded answers.
    try:
        rc, out, err = sh([DOCKER, *args], timeout=timeout)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rc, out, err = -255, "", ""
    return _rc_int(rc), _as_text(out), _as_text(err)


#: What the docker CLI / compose plugin print when the daemon is unreachable.
#: One definition for every engine-down classifier (compose validate, the
#: Apps-page compose wrapper, catalog install/uninstall, the stack jobs), so
#: a new phrasing only ever needs adding here.
ENGINE_DOWN_RE = re.compile(
    r"cannot connect to the docker daemon"
    r"|is the docker daemon running"
    r"|error during connect"
    r"|docker daemon is not running",
    re.I,
)


def looks_engine_down(text) -> bool:
    """True when CLI output *text* reads like the daemon socket is gone.

    Purely a message-pattern gate: callers must still confirm with a forced
    ``engine_up`` probe before classifying, so output that merely quotes these
    strings (a container's own log, say) cannot flip a real failure into
    ``container.engine_down``.
    """
    return bool(ENGINE_DOWN_RE.search(_as_text(text)))


def looks_cli_vanished(text) -> bool:
    """True when *text* is ``run_capped``/``sh``'s FileNotFoundError sentinel.

    Both helpers report a binary that could not be spawned as the exact
    two-word sentinel ``"not found"`` (with rc -1) — never a real CLI exit.
    A docker CLI that vanished between an up-front presence gate and the
    spawn (OrbStack uninstalled mid-request, a dying mount) is the same
    operator-facing state as a stopped engine — docker is unreachable — so
    the classifiers that already map daemon-socket failures to
    ``container.engine_down`` treat the two alike (the hub/backups.py
    ``_docker_vanished`` convention).

    Purely a message-pattern gate like :func:`looks_engine_down`: callers
    must still confirm with a forced ``engine_up`` probe — which cannot
    answer "up" while the CLI is gone — so a genuine CLI exit whose output
    merely reads "not found" while the engine is up keeps its original
    failure mapping.
    """
    return _as_text(text).strip() == "not found"


def cli_on_disk() -> bool:
    """True when the DOCKER binary is still present on disk.

    ``run_capped``/``sh`` collapse *every* FileNotFoundError spawn into the
    same ``(-1, "not found")`` sentinel — a cwd that vanished between the
    caller's own mkdir/exists gate and the spawn (a stack directory deleted
    mid-request) raises exactly like a vanished binary.  Classifiers that
    map the sentinel to ``container.engine_down`` must therefore confirm
    the CLI actually left the disk first: with the binary still present and
    the engine merely off, the 503 told the operator to start the engine
    when the real problem was the missing directory.  A stat that raises
    (EIO/ESTALE under a dying mount holding the binary) counts as gone —
    the CLI is unreachable either way.
    """
    try:
        return Path(DOCKER).exists()
    except (OSError, ValueError):
        return False


def parse_int_capped(digits: str):
    """``json.loads`` *parse_int* hook that survives >4300-digit literals.

    CPython's int(str) digit cap makes the decoder itself raise ValueError —
    not JSONDecodeError — on a huge number, so callers that catch "corrupt
    JSON" dropped the *whole* document: one poisoned entry in
    docker-update-status.json wiped every sibling image's state on the next
    save, and one huge number anywhere in ``docker inspect`` output turned an
    existing container into a coded 404. A number past the cap cannot be
    rendered by any JSON encoder anyway, so it loads as None — the same drop
    ``_jsonable`` applies to an already-malformed int.
    """
    try:
        return int(digits)
    except ValueError:
        return None


#: What the docker CLI / compose plugin print when the daemon is unreachable.
#: One definition for every engine-down classifier (compose validate, the
#: Apps-page compose wrapper, catalog install/uninstall, the stack jobs), so
#: a new phrasing only ever needs adding here.
def inspect_object(out: str) -> dict | None:
    """First object from ``docker inspect`` JSON, or None if unusable.

    ``docker inspect`` prints a list.  A torn/empty/non-object payload used
    to raise ``IndexError``/``AttributeError`` on ``json.loads(out)[0]``
    and 500 the inspect and recreate routes.
    """
    try:
        parsed = safe_json_loads(out, parse_int=parse_int_capped)
    except (TypeError, ValueError, RecursionError):
        return None
    if _isa(parsed, list):
        parsed = parsed[0] if parsed else None
    if not _isa(parsed, dict):
        return None
    cleaned = _jsonable(parsed)
    return cleaned if _isa(cleaned, dict) else None


def docker_json(args: list[str], timeout=30) -> Any:
    rc, out, err = docker(*args, timeout=timeout)
    out, err = _as_text(out), _as_text(err)
    if rc != 0:
        return None, rc, err or out
    if not out.strip():
        argv = args if _isa(args, (list, tuple)) else ()
        return [] if "--format" in " ".join(str(a) for a in argv) else None, 0, ""
    try:
        # docker --format '{{json .}}' produces NDJSON
        lines = [ln for ln in out.splitlines() if ln.strip()]
        if len(lines) > 1 or (lines and lines[0].startswith("{") and "\n" not in out.strip()):
            # multi-line NDJSON or single object
            if all(ln.lstrip().startswith("{") or ln.lstrip().startswith("[") for ln in lines):
                objs: list[dict] = []
                for ln in lines:
                    try:
                        parsed = safe_json_loads(ln, parse_int=parse_int_capped)
                    except (TypeError, ValueError, RecursionError):
                        # RecursionError: malformed nested NDJSON row is not
                        # ValueError; skip it so siblings still list.
                        continue
                    if _isa(parsed, list):
                        objs.extend(
                            _jsonable(x) for x in parsed if _isa(x, dict)
                        )
                    elif _isa(parsed, dict):
                        objs.append(_jsonable(parsed))
                return [x for x in objs if _isa(x, dict)], 0, ""
        parsed = safe_json_loads(out, parse_int=parse_int_capped)
        if _isa(parsed, list):
            return [
                x for x in (_jsonable(row) for row in parsed if _isa(row, dict))
                if _isa(x, dict)
            ], 0, ""
        if _isa(parsed, dict):
            cleaned = _jsonable(parsed)
            return cleaned if _isa(cleaned, dict) else {}, 0, ""
        return [], 0, ""
    except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
        return [], 0, ""


#: Liveness of the Docker engine, memoised.
#:
#: `engine_up()` has around twenty call sites across a dozen modules and each one
#: ran a full `docker info` purely to read its exit status -- measured at 160ms to
#: 1.1s per call against the daemon.  Building one page payload probed the engine
#: two or three times (health checks 2, autostart 2, network 3), all within
#: milliseconds of each other and all necessarily agreeing.
#:
#: The TTL is short on purpose: this value decides whether the UI says Docker is
#: running, so a stale "up" after the engine dies would be misleading.  Five
#: seconds collapses every duplicate inside a request while still reflecting a
#: start or stop within one poll cycle.
_ENGINE_TTL = 5.0
_engine_cache: dict = {"t": 0.0, "v": None}
#: A single lock rather than per-key: there is only one engine, so a second caller
#: arriving mid-probe should wait for that answer instead of launching its own.
_engine_lock = threading.Lock()

#: How many *consecutive* probe timeouts may re-serve the last real observation
#: before the engine is reported down anyway.  A stopped engine fails fast
#: ("Cannot connect to the Docker daemon"), it does not time out; a timeout
#: means the host was too loaded to answer inside the budget, and reporting
#: that as "engine down" flapped every Docker indicator during load storms.
#: The cap keeps a genuinely wedged daemon visible.
_TIMEOUT_TOLERANCE = 3
#: Consecutive timeout count.  Only touched under `_engine_lock`.
_engine_timeouts = 0


def invalidate_engine_state() -> None:
    """Force the next :func:`engine_up` to re-probe.

    For callers that just started or stopped the engine and must not report the
    previous state for the rest of the TTL.
    """
    global _engine_timeouts
    with _engine_lock:
        _engine_cache.update(t=0.0, v=None)
        _engine_timeouts = 0


def note_engine_up() -> None:
    """Record that the daemon just answered a ``docker ps``.

    That is the evidence :func:`engine_up` takes from ``docker info``, so it is
    stored the same way and ages out on the same TTL.  The container listing
    behind ``/api/status`` runs every few seconds while the dashboard is open,
    and recording its success spares the separate ``docker info`` (~130 ms of
    CPU) that health checks and the containers page would otherwise spawn in
    the same five seconds.  Only success is recorded: a failed listing may be
    a timeout, so the next :func:`engine_up` probes as before.  A probe
    already holding the lock stores its own answer, so this never waits.
    """
    global _engine_timeouts
    if not _engine_lock.acquire(blocking=False):
        return
    try:
        _engine_cache.update(t=time.time(), v=True)
        _engine_timeouts = 0
    finally:
        _engine_lock.release()


def _cache_view() -> tuple[bool | None, bool]:
    """The engine memo's ``(value, is-fresh)`` with stale junk read as unknown.

    ``type(v) is bool``, not isinstance/_isa: bool cannot be subclassed, so
    the exact check is complete, and a bool-liar (``__class__`` answers bool,
    the object is not one) or any other impostor reads as "never probed" —
    junk is not evidence of engine state, so the caller re-probes.  A junk
    ``t`` reads as stale for the same reason.
    
    """
    v = _engine_cache.get("v")
    if type(v) is not bool:
        v = None
    try:
        # bool() inside the try: a poisoned ``t`` whose reflected subtraction
        # or comparison answers junk must not hand a ``__bool__`` bomb out.
        fresh = bool(time.time() - _engine_cache.get("t") < _ENGINE_TTL)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        fresh = False
    return v, fresh


def _timeouts_int(value) -> int:
    """Exact consecutive-timeout count; junk reads as the tolerance spent."""
    if type(value) is int:
        return value
    try:
        if not _isa(value, bool) and _isa(value, int):
            return int.__index__(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    return _TIMEOUT_TOLERANCE


def _api_engine_up() -> bool | None:
    """What the engine socket says about the daemon, or None when it cannot say."""
    try:
        from hub import docker_api

        return docker_api.ping()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def engine_up(force: bool = False) -> bool:
    if not force:
        cached, fresh = _cache_view()
        if cached is not None and fresh:
            return cached

    global _engine_timeouts
    with _engine_lock:
        # Re-check under the lock: another caller may have finished the same probe
        # while this one waited, which is what makes this single-flight.
        cached, fresh = _cache_view()
        if not force and cached is not None and fresh:
            return cached
        # The engine's own socket answers this without a spawn, where
        # `docker info` costs 32-34 ms of child CPU for one bit of news.  It
        # answers None when it cannot tell, and the spawn below decides.
        probe = _api_engine_up()
        if probe is not None:
            _engine_timeouts = 0
            _engine_cache.update(t=time.time(), v=probe)
            return probe
        rc, _, err = docker("info", timeout=8)
        if rc == -1 and err == "timeout":
            # No evidence either way: keep the last real observation alive for
            # a bounded number of slow probes instead of flipping to "down".
            _engine_timeouts = _timeouts_int(_engine_timeouts) + 1
            if _engine_timeouts < _TIMEOUT_TOLERANCE and cached is not None:
                _engine_cache.update(t=time.time(), v=cached)
                return cached
        else:
            _engine_timeouts = 0
        up = rc == 0
        _engine_cache.update(t=time.time(), v=up)
        return up


def peek_engine() -> bool | None:
    """Last observed engine state, or None if nothing has probed yet.

    Does not spawn ``docker info``. Host identity in low mode only needs a
    badge; the 5s probe TTL is for callers that must reflect a restart.
    ``_cache_view`` rather than the raw slot: a malformed planted in the memo
    (a ``__bool__`` bomb, a bool-liar) must read as "never probed", not ride
    out to the badge renderers.
    """
    return _cache_view()[0]


def redact_env(env_list: list[str] | None) -> list[str]:
    out = []
    for e in env_list if _isa(env_list, list) else []:
        if not _isa(e, str):
            continue
        if "=" in e:
            k, v = e.split("=", 1)
            if SENSITIVE.search(k):
                out.append(f"{k}=***")
            else:
                out.append(e)
        else:
            out.append(e)
    return out
