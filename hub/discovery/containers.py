"""OrbStack / docker container discovery."""
from __future__ import annotations

import os
import threading
import time
from types import MappingProxyType

from hub import docker_api
from hub import config as hub_config
from hub.config import override
from hub.docker_cli import note_engine_up
from hub.group_rules import configured_group_rules, resolve_group
from hub.host_address import resolve_value
from hub.paths import DOCKER
from hub.service_signatures import configured_signatures, identify, image_basename
from hub.util import sh
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

_isinst = _safe.safe_isinstance
_ORIG_OVERRIDE = override


_TTL = 4.0
_cache: dict = {"t": 0.0, "v": None}
_lock = threading.Lock()
#: Serialises the refresh itself.  Without it, every poller that arrives while
#: the cache is cold spawns its own `docker ps -a`; the dashboard, bookmarks and
#: containers page routinely land in the same tick.
_refresh_lock = threading.Lock()

#: How many *consecutive* probe timeouts may re-serve the last real observation
#: before the engine is reported down anyway.  A stopped engine is not affected:
#: `docker ps` against a dead daemon fails fast ("Cannot connect to the Docker
#: daemon"), it does not time out.  A timeout means the host was too loaded to
#: answer inside the budget -- one overnight load storm turned that into fifteen
#: "OrbStack engine not running" alerts while the engine had two days of uptime.
#: The cap keeps a genuinely wedged daemon visible: when every probe times out,
#: the tolerance runs out and the report flips to down.
_TIMEOUT_TOLERANCE = 3
#: Consecutive timeout count.  Only touched under `_refresh_lock`, apart from
#: the reset in `invalidate_containers`, which is a whole-word int store.
_timeouts = 0
#: Bumped by `invalidate_containers`.  Starting, stopping or removing a
#: container ends there, and the dashboard polls the whole time, so a
#: `docker ps -a` launched a moment before the click is the ordinary case
#: rather than a narrow one -- and it saw the container in its old state.
#: Publishing that answer afterwards stamps it fresh, and the row the operator
#: just acted on stays wrong for another TTL. Superseded refreshes are dropped.
_generation = 0


def _aligned_container_name(name: str, image: str, sig: dict) -> bool:
    """True when the container id is just the image/slug, so renaming is safe.

    ``grafana`` or ``redis-1`` can become "Grafana" / "Redis".  A custom name
    like ``cache`` keeps its name and only gets the signature chip.
    """
    n = (name or "").lower().replace("_", "-")
    if not n:
        return False
    base = image_basename(image)
    slug = str(sig.get("slug") or "").lower()
    if base and n == base:
        return True
    if slug and (n == slug or n.startswith(f"{slug}-") or n.endswith(f"-{slug}")):
        return True
    return False


#: ``{name: (State, Status)}`` of every container in the listing behind
#: `_cache`, hidden ones included; None when that listing found no engine.
#: Published together with `_cache` under `_lock`, so the two always describe
#: the same `docker ps -a`.
_states: dict = {"v": None}


def invalidate_containers():
    global _timeouts, _generation
    with _lock:
        _generation += 1
        _cache["t"] = 0
        _cache["v"] = None
        _states["v"] = None
    _timeouts = 0


def _cached(force: bool):
    """Return the cached value when it is still fresh, else None."""
    if force:
        return None
    with _lock:
        if _cache["v"] is not None and time.time() - _cache["t"] < _TTL:
            items, engine_up = _cache["v"]
            return list(items), engine_up
    return None


def container_states(force: bool = False):
    """``{name: (State, Status)}`` of every container, from the shared listing.

    Immich's health checks asked a filtered ``docker ps -a --filter name=^X$``
    for each of two containers.  This answers both from the one ``docker ps -a``
    the status build, bookmarks and the container page already share: the cached
    listing when it is within :data:`_TTL`, else one refresh that those readers
    then reuse.  Hidden containers are included: the override only hides them
    from the panel's list.

    None when the listing found the engine down or holds no states, and under
    ``SERVERHUB_NO_SHARED_CONTAINER_STATES``, which the test bootstrap sets so
    stubbed per-container answers still reach their callers.
    """
    if os.environ.get("SERVERHUB_NO_SHARED_CONTAINER_STATES"):
        return None
    try:
        _items, up = discover_containers(force=force)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    if up is not True:
        return None
    with _lock:
        return _states["v"]


def discover_containers(force: bool = False):
    """Return (items, engine_up). Uses Docker-compatible CLI from OrbStack.

    Short TTL cache avoids redundant `docker ps -a` when status, bookmarks,
    and container pages hit within the same few seconds.
    """
    hit = _cached(force)
    if hit is not None:
        return hit

    with _refresh_lock:
        # Re-check on freshness alone, not on `force`.  Whoever held the lock has
        # just refreshed, so a caller that asked to bypass a *stale* cache is
        # still served correctly — and a burst of manual refreshes collapses into
        # one `docker ps -a` instead of one per click.
        hit = _cached(force=False)
        if hit is not None:
            return hit
        return _refresh()


#: What the CLI is asked to print, and the shape hub/docker_api.py reproduces.
_PS_FORMAT = ('{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'
              '\t{{.Label "com.docker.compose.project"}}')


def _listing() -> tuple:
    """``(rc, text, err)`` of ``docker ps -a``, from the engine socket if it can.

    The socket answers in 10-13 ms and spawns nothing, where the CLI costs
    28 ms of child CPU and 42-47 ms of wall time on this host.  Its rows are
    laid out as the CLI's own lines and parsed by the one parser below, so the
    two paths cannot drift apart; anything the socket cannot answer for
    certain (hub/docker_api.py) falls through to the spawn.
    """
    try:
        rows = docker_api.container_rows(timeout=8)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = None
    if rows is not None:
        return 0, "\n".join("\t".join(row) for row in rows), ""
    return sh([DOCKER, "ps", "-a", "--format", _PS_FORMAT], timeout=8)


def _refresh():
    global _timeouts
    with _lock:
        began = _generation
    rc, out, err = _listing()
    if rc == 0:
        # The daemon answered: the same evidence `docker info` gives
        # engine_up(), which then skips its own probe for its TTL.
        note_engine_up()
    if rc == -1 and err == "timeout":
        # No evidence either way -- do not turn "the probe was slow" into
        # "the engine is down" (and every container gone) while a previous
        # real observation exists and the tolerance is not exhausted.
        _timeouts += 1
        if _timeouts < _TIMEOUT_TOLERANCE:
            with _lock:
                prev = _cache["v"]
                if prev is not None and _generation == began:
                    _cache["t"] = time.time()
                    prev_items, prev_engine_up = prev
                    return list(prev_items), prev_engine_up
    else:
        _timeouts = 0
    items, engine_up = [], rc == 0
    states: dict[str, tuple[str, str]] = {}
    extras = configured_signatures() if rc == 0 else []
    rules = configured_group_rules() if rc == 0 else []
    if rc == 0:
        use_cached_ov = override is _ORIG_OVERRIDE and hub_config.override is _ORIG_OVERRIDE
        ov_all = hub_config.overrides_map() if use_cached_ov else None
        for line in out.splitlines():
            # maxsplit=4: the last field is a Docker *label*, which is an
            # arbitrary string.  A plain split() turned a label containing a tab
            # into extra fields, and the unpack below then raised ValueError --
            # uncaught, straight out of discover_containers() and into
            # /api/status, so one crafted `docker run --label` broke the
            # dashboard for everyone.  Capping the split keeps any extra tabs
            # inside the project field where they are harmless.
            p = line.split("\t", 4)
            if len(p) < 5:
                continue
            name, st, status, image, project = p
            # Before the hide check: hiding a container from the list does not
            # make it absent for a health check that asks about it by name.
            # `{{.Names}}` joins a container's names with commas.
            for alias in name.split(","):
                states[alias] = (st, status)
            raw_ov = hub_config.override_from(ov_all, name) if use_cached_ov else override(name)
            ov = resolve_value(raw_ov)
            if not _isinst(ov, dict):
                ov = {}
            if ov.get("hide"):
                continue
            # ok=运行 / warn=不健康 / stopped=主动退出(灰) / down=异常
            if st == "running" and "unhealthy" in status:
                state = "warn"
            elif st == "running":
                state = "ok"
            elif st in ("exited", "created", "paused"):
                state = "stopped"
            else:
                state = "down"
            if st == "running":
                acts = ["restart", "stop", "pause", "logs"]
            elif st == "paused":
                acts = ["unpause", "stop", "logs"]
            else:
                acts = ["start", "logs"]
            if ov.get("url"):
                acts = list(acts) + ["open"]
            sig = identify(image=image, extras=extras)
            if sig and sig.get("confidence") != "high":
                sig = None
            display = ov.get("name") or name
            if sig and not ov.get("name") and _aligned_container_name(name, image, sig):
                display = sig["name"]
            group = ov.get("group")
            if not group:
                if project:
                    fallback = f"Containers · {project}"
                elif sig:
                    fallback = sig["category"]
                else:
                    fallback = "Containers · other"
                group = resolve_group(
                    {
                        "id": name,
                        "compose_project": project,
                        "image": image,
                    },
                    fallback=fallback,
                    rules=rules,
                )
            item = {
                "id": name,
                "kind": "container",
                "name": display,
                "state": state,
                "detail": status,
                "url": ov.get("url"),
                "group": group,
                "actions": acts,
                "compose_project": project or None,
                "image": image or None,
            }
            if sig:
                item["signature"] = sig
                item.setdefault("meta", {})["signature"] = sig
            items.append(item)
    with _lock:
        if _generation == began:
            _cache.update(t=time.time(), v=(items, engine_up))
            _states["v"] = MappingProxyType(states) if engine_up else None
    return list(items), engine_up
