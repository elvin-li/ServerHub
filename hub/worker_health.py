"""Liveness registry for the panel's long-lived worker threads.

Every core background subsystem here is a daemon thread running a loop —
metrics sampler, alert engine, cron scheduler, SMART test scheduler.  A
daemon thread that dies is the worst failure mode this process has: nothing
restarts it, nothing logs it after the fact, and the panel keeps answering
requests while alerts silently stop firing or metrics silently stop
recording.  The loops themselves guard their bodies, but "the loop is
guarded" is an invariant only tests enforce; this registry makes the runtime
state observable so the health page can report a dead or wedged worker.

Usage, from inside the worker thread:

    worker_health.register("alert-engine", interval)   # loop start
    worker_health.beat("alert-engine")                 # once per iteration

and from the matching ``stop_*`` function:

    worker_health.unregister("alert-engine")           # a stopped worker is
                                                       # not a dead worker

The health check (hub/health_svc.py) calls :func:`problems`, which reports a
worker whose thread is no longer alive, or whose last beat is older than
``interval * STALE_AFTER`` — a loop that is alive but wedged (e.g. blocked
forever on something that escaped every timeout) stops beating and turns
stale.  Deliberately dependency-free: dict + monotonic-ish wall clock, no
subprocesses, no locks held while doing anything slow, so a health probe can
never be the thing that hurts the workers it watches.
"""
from __future__ import annotations

import threading
import time
from hub import _safe

#: A worker is reported stale when its last beat is older than this many
#: multiples of its own loop interval.  3x tolerates one slow tick and one
#: missed tick before alarming, which keeps the check quiet on a loaded host.
STALE_AFTER = 3.0
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

_lock = threading.Lock()
_workers: dict[str, dict] = {}


_isa = _safe.safe_isinstance


_utf8_text = _safe.as_text


_truthy = _safe.safe_truthy


_mapping_get = _safe.mapping_get


def _evict_unusable_keys() -> None:
    """Drop registry keys that cannot survive a hash-probe compare."""
    salvaged = [(k, v) for k, v in _workers.items() if type(k) is str]
    _workers.clear()
    for k, v in salvaged:
        _workers[k] = v


def _coerce_interval(interval) -> float:
    """A positive finite loop interval, even when a hand-edit passed ``90s``."""
    # _isa: a ``__class__``-property bomb interval would fail on this very
    # gate out of register() on the worker's own thread.
    if _isa(interval, bool) or interval is None:
        return 60.0
    try:
        # Base coercions before ``float()`` (the smart_test_svc._schedule_epoch
        # rule): a numeric-subclass ``__float__``/``__index__`` bomb raised
        # RuntimeError past the old arithmetic trio — out of register() on the
        # worker's own thread, and out of snapshot() where it silently wiped
        # the workers row from GET /api/health/checks.
        if _isa(interval, int):
            interval = int.__index__(interval)
        elif _isa(interval, float):
            interval = float.__float__(interval)
        n = float(interval)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        n = 60.0
    if n != n or n in (float("inf"), float("-inf")) or n <= 0:
        n = 60.0
    n = max(1.0, n)
    prod = n * STALE_AFTER
    if prod != prod or prod in (float("inf"), float("-inf")):
        n = 60.0
    return n


def loop_interval(raw, default: int = 90, *, minimum: int = 30, maximum: int = 86400) -> int:
    """Positive seconds for ``Event.wait`` / ``int(interval)`` on the start path."""
    # _isa: a ``__class__``-property bomb raw would fail on the gate itself on
    # the sampler/alerter/scheduler start path instead of answering default.
    if _isa(raw, bool) or raw is None:
        return default
    try:
        # Base coercions first (the _coerce_interval rule): a float-subclass
        # ``__eq__`` bomb can otherwise blow the NaN probe below, and an
        # int-subclass ``__int__`` bomb blew ``int(raw)`` — both raised on the
        # sampler/alerter/scheduler start path instead of answering the
        # default interval.
        if _isa(raw, int):
            raw = int.__index__(raw)
        elif _isa(raw, float):
            raw = float.__float__(raw)
        if _isa(raw, float) and (raw != raw or raw in (float("inf"), float("-inf"))):
            return default
        n = int(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return default
    if n <= 0 or n > maximum:
        return default
    return n if n >= minimum else minimum


def _wall_now() -> float:
    """Finite wall clock. Malformed ``time.time() = inf`` can otherwise poison health
    age math.
    """
    try:
        n = float(time.time())
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if n != n or n in (float("inf"), float("-inf")) or abs(n) > 1e18:
        return 0.0
    return n


def _finite_beat(raw) -> float:
    """Finite beat timestamp from an entry this walk may not own."""
    # _isa: a ``__class__``-property bomb beat would fail on this gate out of
    # snapshot() — the same wipe, one probe earlier.
    if _isa(raw, bool) or raw is None:
        return 0.0
    try:
        if _isa(raw, int):
            raw = int.__index__(raw)
        elif _isa(raw, float):
            raw = float.__float__(raw)
        beat = float(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return 0.0
    if beat != beat or beat in (float("inf"), float("-inf")):
        return 0.0
    return beat


def _coerce_now(now) -> float:
    """Wall clock for age math; garbage / overflow must not 500 the health page."""
    if now is None:
        return _wall_now()
    try:
        # Base coercions before ``float()`` (the _finite_beat rule): snapshot()
        # is also called in-process with an explicit *now*, and a
        # float-subclass ``__float__`` bomb raised RuntimeError past the old
        # arithmetic trio — out of snapshot()/problems() where it silently
        # wiped the workers row from GET /api/health/checks.
        if type(now) is int:
            now = int.__index__(now)
        elif _isa(now, float):
            now = float.__float__(now)
        n = float(now)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return _wall_now()
    if n != n or n in (float("inf"), float("-inf")) or abs(n) > 1e18:
        return _wall_now()
    return n


def _name_key(name) -> str:
    """The registry key for *name*; a ``__str__`` bomb keys by its type."""
    try:
        text = str(name)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        try:
            text = type(name).__name__
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return "?"
    if type(text) is str:
        return text
    try:
        return str.encode(text, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return "?"


def register(name: str, interval: float, thread: threading.Thread | None = None) -> None:
    """(Re-)register a worker; records an initial beat.

    *thread* defaults to the calling thread, which is the normal case: the
    worker loop registers itself as its first act.  Passing an explicit
    thread exists for tests, which register fakes.
    """
    entry = {
        "thread": thread if thread is not None else threading.current_thread(),
        "interval": _coerce_interval(interval),
        "beat": _wall_now(),
    }
    with _lock:
        # Guarded insert: a planted hash-shadowing junk key (same hash as this
        # worker's name, raising ``__eq__``) can otherwise raise out of the
        # C-level compare on the worker's own thread — killing the
        # sampler/alerter/scheduler loop at its very first act. Evict the
        # poison and retry so the honest registration still lands.
        try:
            _workers[_name_key(name)] = entry
        except _CONTROL_FLOW:
            raise
        except BaseException:
            try:
                _evict_unusable_keys()
                _workers[_name_key(name)] = entry
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass


def beat(name: str) -> None:
    """Record one loop iteration.  A beat for an unregistered name is a no-op
    (the worker may have been unregistered by a concurrent ``stop_*``)."""
    with _lock:
        # Guarded lookup (the register() rule): a planted hash-shadowing junk
        # key can otherwise raise out of the C-level compare inside
        # ``_workers.get`` on the worker's own thread — the same loop kill,
        # one call later. An unreadable slot reads as unregistered.
        try:
            entry = _workers.get(_name_key(name))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            entry = None
        # _isa + unbound ``dict.__setitem__``: a planted entry whose
        # ``__class__`` is a raising property (or a dict subclass with a
        # ``__setitem__`` bomb) can otherwise raise out of beat() on the
        # worker's own thread — killing the loop this registry exists to
        # watch.
        if _isa(entry, dict):
            try:
                dict.__setitem__(entry, "beat", _wall_now())
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass


def unregister(name: str) -> None:
    with _lock:
        # Guarded pop (the register() rule): the C-level lookup compare of a
        # planted hash-shadowing junk key raised out of the ``stop_*``
        # teardown path.  Evict the poison and retry so a genuinely stopped
        # worker cannot linger as a false "thread died" health row.
        try:
            _workers.pop(_name_key(name), None)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            try:
                _evict_unusable_keys()
                _workers.pop(_name_key(name), None)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass


def snapshot(now: float | None = None) -> list[dict]:
    """State of every registered worker, sorted by name."""
    now_f = _coerce_now(now)
    with _lock:
        items = []
        for name, entry in _workers.items():
            # _isa: a planted ``__class__``-property-bomb entry would fail on
            # this gate and silently wiped the workers row from GET
            # /api/health/checks; the poisoned entry drops alone instead.
            if _isa(entry, dict):
                # Copy in a try: a dict-subclass ``keys``/``__iter__`` bomb
                # (or colliding junk keys raising out of the C-level insert
                # compare) can otherwise raise out of the copy itself — the
                # same silent wipe, one call earlier. The unreadable entry
                # drops alone; its siblings keep their rows.
                try:
                    items.append((name, dict(entry)))
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
    out = []
    # _name_key, not bare str(): a planted name key that is an over-cap int
    # (YAML/plist hex loads uncapped) would otherwise raise ValueError on the
    # sort key itself, and a subclass ``__str__`` bomb raised the same way —
    # snapshot() would fail on and the workers row silently vanished from GET
    # /api/health/checks. Guarded sort: _name_key now answers exact strs
    # (whose compares cannot run user hooks), but the sort stays fail-open to
    # insertion order so no future key shape can re-detonate the same wipe.
    try:
        ordered = sorted(items, key=lambda kv: _name_key(kv[0]))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        ordered = items
    for name, entry in ordered:
        # _mapping_get, not bound ``.get``: a hash-shadowing junk key riding
        # the copied entry (same hash as ``thread``/``beat``/``interval``,
        # raising ``__eq__``) can otherwise detonate the plain-dict lookup
        # here and silently wipe the workers row; the shadowed field now
        # degrades alone and the worker still renders.
        thread = _mapping_get(entry, "thread")
        try:
            alive = bool(thread is not None and thread.is_alive())
        except _CONTROL_FLOW:
            raise
        except BaseException:
            alive = False
        beat = _finite_beat(_mapping_get(entry, "beat"))
        interval = _coerce_interval(_mapping_get(entry, "interval"))
        age = max(0.0, now_f - beat)
        if age != age or age in (float("inf"), float("-inf")):
            age = 0.0
        age_sec = round(age, 1)
        if age_sec != age_sec or age_sec in (float("inf"), float("-inf")):
            age_sec = 0.0
        try:
            stale = age > interval * STALE_AFTER
        except (OverflowError, TypeError, ValueError):
            stale = True
        out.append({
            "name": _utf8_text(name),
            "alive": alive,
            "interval": interval,
            "age_sec": age_sec,
            "stale": stale,
        })
    return out


def _pull_guarded(rows) -> list:
    """Materialize *rows* one element at a time, absorbing a mid-walk raise."""
    try:
        it = iter(rows)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    collected = []
    while True:
        try:
            collected.append(next(it))
        except StopIteration:
            break
        except _CONTROL_FLOW:
            raise
        except BaseException:
            break
    return collected


def problem_text(item: dict) -> str:
    """The English line for one :func:`problem_items` entry."""
    if item["kind"] == "died":
        return f"{item['name']}: thread died"
    return f"{item['name']}: last tick {item['age']}s ago (interval {item['interval']}s)"


def problems(now: float | None = None, rows: list[dict] | None = None) -> list[str]:
    """Human-readable descriptions of dead or stale workers (empty = healthy).

    *rows* reuses a :func:`snapshot` already taken by the caller so health
    cannot report ``N worker threads ticking`` from one read and a dead-thread
    line from a second read that raced with unregister.
    """
    return [problem_text(item) for item in problem_items(now, rows)]


def problem_items(now: float | None = None, rows: list[dict] | None = None) -> list[dict]:
    """The same dead / stale workers as :func:`problems`, one dict each.

    ``{"name", "kind": "died" | "stale", "age", "interval"}``; ``age`` and
    ``interval`` are whole seconds and only meaningful for ``stale``.  Lets a
    caller put its own wording (a dictionary key and parameters) on each
    problem; :func:`problem_text` renders the English line.
    """
    if rows is None:
        rows = snapshot(now)
    elif _isa(rows, list):
        # Unbound base walk (the health_svc._as_checks rule): this function
        # does not own *rows*, and a list-subclass ``__iter__`` bomb can
        # otherwise raise here and silently wipe the workers row from the
        # health page. _isa on the gate itself: a ``__class__``-property-bomb
        # rows object would fail on the old bare isinstance the same way. The
        # unbound descriptor runs in a try: a lying-``__class__`` impostor
        # (the docker10/json9 shape — ``isinstance`` says list, the real
        # object is not one) passed the gate but made ``list.__iter__`` raise
        # ``TypeError``; it falls through to the generic guarded pull loop.
        try:
            rows = list.__iter__(rows)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            rows = _pull_guarded(rows)
    else:
        # Materialize with a guarded pull loop: a generic iterable that
        # *answers* iter() but raises mid-iteration can otherwise blow the for
        # loop below past the per-row guard — the rows already yielded
        # survive, the bomb costs only its own tail.
        rows = _pull_guarded(rows)
    out = []
    for w in rows:
        # _isa: a ``__class__``-property-bomb row would fail on the gate
        # itself, outside the per-row try, and wiped the workers row.
        if not _isa(w, dict):
            continue
        try:
            # _mapping_get, not unbound ``dict.get``, and one Exception net
            # per row: a dict-subclass row drops alone rather than costing
            # every sibling's dead/stale report — but the old bare
            # ``dict.get`` still ran the *stored keys'* own ``__eq__`` during
            # the hash probe, so a hash-shadowing junk key riding a row (same
            # hash as ``name``/``alive``/``stale``/``age_sec``, raising
            # ``__eq__``) raised through this try and silently dropped that
            # worker's report — a dead worker passed as healthy, the exact
            # fail-open direction the ``alive`` launder below exists to
            # prevent. Only the shadowed field degrades to its default; a
            # shadowed ``alive`` reads absent -> falsy -> the "thread died"
            # report. _utf8_text *before* the ``or`` (its answer is an exact
            # str, so the truth test is safe) and _truthy on the flag fields:
            # a ``__bool__``-bomb name/alive/ stale can otherwise raise
            # through this try and silently drop the dead-worker line — a
            # bombed ``alive`` now reads as the "thread died" report instead
            # of vanishing.
            raw_name = _mapping_get(w, "name")
            name = (_utf8_text(raw_name) if raw_name is not None else "") or "?"
            if not _truthy(_mapping_get(w, "alive")):
                out.append({"name": name, "kind": "died", "age": 0, "interval": 0})
            elif _truthy(_mapping_get(w, "stale")):
                age = int(_finite_beat(_mapping_get(w, "age_sec")))
                interval = int(_finite_beat(_mapping_get(w, "interval")))
                out.append({"name": name, "kind": "stale", "age": age, "interval": interval})
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return out
