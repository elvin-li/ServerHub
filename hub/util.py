"""Shared subprocess / network helpers."""
from __future__ import annotations

import collections
import errno
import functools
import inspect
import json
import logging
import os
import re
import selectors
import socket
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import Executor, Future
from pathlib import Path
from typing import Any, Callable, TypeVar

from hub.cli_args import as_argv
from hub.proc_names import process_named

log = logging.getLogger("serverhub.util")

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ORIG_SUBPROCESS_RUN = subprocess.run
_PIPE_READ_CHUNK = 65536

def _isinst(value, types) -> bool:
    """``isinstance`` that a leftover ``__class__`` bomb cannot 500 through.

    Fail-closed: a raising ``__class__`` property cannot 500 a JSON route.
    """
    try:
        return isinstance(value, types)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False

_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")

T = TypeVar("T")


#: Below this a sweep would walk more entries than it could ever free, and the
#: memos that take no arguments -- most of them -- never reach it at all.
_MEMO_SWEEP_AT = 32


def ttl_memo(ttl: float) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Cache a read for *ttl* seconds, and let only one caller compute it.

    The TTL half of this is obvious.  The single-flight half is the part that keeps
    getting written wrong: a plain "check the cache, else compute, else store" is
    correct only while callers arrive one at a time.  Once several branches of a
    fan-out reach the same read simultaneously they all miss the cold cache, all
    run the command, and the cache never gets a chance to help — one request ran
    `networksetup -listallhardwareports` five times that way, and a per-device
    smartctl transport probe twice per disk.

    This has now been hand-written five times across hub/ (correctly in
    brew_cache.py, incorrectly in three other places), which is reason enough for
    it to exist once.

    The wrapper exposes:
        fn.invalidate()   drop the cache, for use after an action changes the state
                          the read reports
        fn.cache_clear()  alias, matching functools.lru_cache's name

    Arguments are part of the cache key, so a per-device or per-service read works
    without a separate memo per caller.  Keys must be hashable.  Entries past
    their TTL are swept on a miss, so keying on something that varies is safe:
    the memo holds roughly the keys seen within one TTL rather than every key
    seen since the process started.
    """
    def decorate(fn: Callable[..., T]) -> Callable[..., T]:
        cache: dict[Any, tuple[float, T]] = {}
        guard = threading.Lock()
        #: key -> [lock, waiters].  Ref-counted rather than kept forever: the
        #: lock for a key nobody is refreshing has no reader to protect, and
        #: leaving it behind grows this dict for the life of the process
        #: alongside the cache it guards.
        refresh_locks: dict[Any, list] = {}
        #: Bumped by invalidate().  A refresh already running at that moment has
        #: read the pre-action state, so publishing its result afterwards would
        #: quietly undo the invalidate and pin the stale answer for a full TTL.
        #: The dashboard polls while the operator acts, so the losing refresh is
        #: the common case, not the rare one: stop a container and the list keeps
        #: it running until the TTL lapses, which for smart_devices is ten
        #: minutes.  A refresh that started in an older epoch is dropped instead.
        epoch = 0

        def key_for(args: tuple, kwargs: dict) -> Any:
            return (args, tuple(sorted(kwargs.items()))) if kwargs else args

        def drop_expired(now: float) -> None:
            """Forget entries past their TTL.  Call with `guard` held.

            An expired entry can never be served, so dropping it is invisible
            to callers -- but without this the cache only ever shrank on
            invalidate(), and a memo keyed on something that keeps changing
            grew one dead entry per distinct key for the life of the process.
            Callers had to work around that by not keying on anything varied,
            which is a constraint the helper should not impose.  Swept on a
            miss and only past the threshold, so the single-key memos that
            make up most callers never walk anything.
            """
            for key, (stamp, _) in list(cache.items()):
                if now - stamp >= ttl:
                    del cache[key]

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            key = key_for(args, kwargs)
            now = time.time()
            with guard:
                hit = cache.get(key)
                if hit is not None and now - hit[0] < ttl:
                    return hit[1]
                if len(cache) > _MEMO_SWEEP_AT:
                    drop_expired(now)
                # Per key, not global: two different devices must still be read
                # concurrently — serialising them would defeat the fan-out that
                # made this helper necessary.
                entry = refresh_locks.get(key)
                if entry is None:
                    entry = refresh_locks[key] = [threading.Lock(), 0]
                entry[1] += 1
                lock = entry[0]

            try:
                with lock:
                    with guard:
                        hit = cache.get(key)
                        if hit is not None and time.time() - hit[0] < ttl:
                            return hit[1]
                        began = epoch
                    value = fn(*args, **kwargs)
                    with guard:
                        if epoch == began:
                            cache[key] = (time.time(), value)
                    # Returned either way: this caller asked before the
                    # invalidate, and re-running the probe on its behalf buys
                    # nothing.
                    return value
            finally:
                with guard:
                    entry[1] -= 1
                    # Nobody else holds or waits on it, so this key is not
                    # being refreshed and the lock has nothing left to guard.
                    if entry[1] <= 0:
                        refresh_locks.pop(key, None)

        def invalidate() -> None:
            nonlocal epoch
            with guard:
                epoch += 1
                cache.clear()

        wrapper.invalidate = invalidate       # type: ignore[attr-defined]
        wrapper._cache = cache                # type: ignore[attr-defined]
        wrapper._refresh_locks = refresh_locks  # type: ignore[attr-defined]
        wrapper.cache_clear = invalidate      # type: ignore[attr-defined]
        return wrapper

    return decorate


#: Ceiling on probe concurrency.  These pools exist to hide latency, not to use
#: the CPU: every task in them is blocked on a subprocess or a socket, so the
#: useful width is bounded by how many of those the machine will service at once
#: rather than by core count.
MAX_PROBE_WORKERS = 8

#: Seconds a pool worker waits for more work before its thread exits.  The
#: dashboard polls that feed these pools repeat every 10-15 s, so an open tab
#: keeps its workers and pays no thread churn; a hidden or closed tab gives the
#: threads back.  ``ThreadPoolExecutor`` never retires a worker, which is how an
#: idle panel came to hold ~80 parked threads: one full set per page ever visited.
POOL_IDLE_S = 30.0


class _Slot:
    """One parked worker: a private wake-up lock and the item handed to it."""

    __slots__ = ("wake", "item")

    def __init__(self) -> None:
        self.wake = threading.Lock()
        self.wake.acquire()
        self.item = None


class IdleThreadPool(Executor):
    """Thread pool whose workers exit after *idle* seconds without work.

    The parts of the ``ThreadPoolExecutor`` contract :class:`LazyPool` relies
    on: ``submit``, ``shutdown``, RuntimeError from ``submit`` after shutdown,
    and never more than *max_workers* live workers, each started only when no
    parked worker is free.  A retiring worker leaves that count just before
    its thread exits, so the OS can briefly see one more thread than that.
    Workers are daemon threads,
    like every other background thread in the panel, so a parked worker never
    holds up interpreter exit.

    Book-keeping, all under ``_lock``:

    * ``_parked``: idle workers, most recently parked last.  ``submit`` pops one
      and hands it the item directly, then releases that worker's own lock;
    * ``_backlog``: items no worker has taken (all busy, pool full), drained by
      each worker before it parks.

    A parked worker waits on its private lock, so its idle timer is never
    shared.  Workers used to park in a timed ``SimpleQueue.get`` on one queue;
    on CPython 3.12 that call blocks forever when the put that woke it is taken
    by another getter after its deadline has passed (the remaining timeout turns
    negative, which the lock reads as "no timeout"), and the worker never
    retired.  A worker retires only by taking itself off ``_parked`` in the same
    critical section that drops ``_live``; if ``submit`` popped it first, the
    item is already in its slot and its lock already released, so nothing is
    lost and no slot is counted twice.
    """

    def __init__(self, max_workers: int, name: str, idle: float = POOL_IDLE_S):
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        self._max = max_workers
        self._name = name
        self._idle_s = idle
        self._lock = threading.Lock()
        self._parked: list[_Slot] = []
        self._backlog: collections.deque = collections.deque()
        self._live = 0
        self._seq = 0
        self._threads: set[threading.Thread] = set()
        self._closed = False

    @property
    def _idle(self) -> int:
        """Parked workers waiting for an item."""
        return len(self._parked)

    @property
    def _owed(self) -> int:
        """Submitted items no worker has taken yet."""
        return len(self._backlog)

    def submit(self, fn, /, *args, **kwargs):
        fut: Future = Future()
        item = (fut, fn, args, kwargs)
        with self._lock:
            if self._closed:
                raise RuntimeError("cannot schedule new futures after shutdown")
            if self._parked:
                slot = self._parked.pop()
                slot.item = item
                slot.wake.release()
            elif self._live < self._max:
                self._seq += 1
                worker = threading.Thread(
                    target=self._work, args=(item,),
                    name=f"{self._name}_{self._seq}", daemon=True,
                )
                # Out of threads raises RuntimeError before anything is queued
                # or counted; LazyPool then runs the call inline.
                worker.start()
                self._live += 1
                self._threads.add(worker)
            else:
                self._backlog.append(item)
        return fut

    def _work(self, item) -> None:
        lock, idle_s = self._lock, self._idle_s
        me = threading.current_thread()
        slot = _Slot()
        while True:
            fut, fn, args, kwargs = item
            item = None
            if fut.set_running_or_notify_cancel():
                try:
                    result = fn(*args, **kwargs)
                except BaseException as exc:
                    fut.set_exception(exc)
                else:
                    fut.set_result(result)
                    result = None
            # Parked workers must not pin the last task's arguments or result.
            fut = fn = args = kwargs = None
            with lock:
                if self._backlog:
                    item = self._backlog.popleft()
                    continue
                if self._closed:
                    # Shutdown: the backlog has drained.
                    self._live -= 1
                    self._threads.discard(me)
                    return
                self._parked.append(slot)
            if not slot.wake.acquire(timeout=idle_s):
                with lock:
                    if slot in self._parked:
                        self._parked.remove(slot)
                        self._live -= 1
                        self._threads.discard(me)
                        return
                # ``submit`` or ``shutdown`` took this slot as the timer ran
                # out; it released the lock before letting go of ``_lock``.
                slot.wake.acquire()
            item, slot.item = slot.item, None
            if item is None:
                # Woken by shutdown with nothing to run.
                with lock:
                    self._live -= 1
                    self._threads.discard(me)
                return

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                if cancel_futures:
                    while self._backlog:
                        self._backlog.popleft()[0].cancel()
                # Busy workers drain the backlog, then see ``_closed``; parked
                # ones have nothing queued for them and leave now.
                for slot in self._parked:
                    slot.item = None
                    slot.wake.release()
                self._parked.clear()
            threads = list(self._threads)
        if wait:
            me = threading.current_thread()
            for worker in threads:
                if worker is not me:
                    worker.join()


class LazyPool:
    """Process-lifetime thread pool, created on first use.

    Dashboard polls used to construct and join a pool on every tick.  The
    probes still dominate latency, but the thread churn was paid on every
    ``/api/status`` and ``/api/sensors`` request — the same tax, five modules.
    ``shutdown`` drops the executor so a reload or test can start a fresh one.
    The executor is an :class:`IdleThreadPool`: the pool object lives as long
    as the process, its threads only while there is work.
    """

    def __init__(self, max_workers: int, name: str):
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        self.max_workers = max_workers
        self.name = name
        self._ex: IdleThreadPool | None = None
        self._guard = threading.Lock()

    def _executor(self) -> IdleThreadPool:
        with self._guard:
            if self._ex is None:
                self._ex = IdleThreadPool(self.max_workers, self.name)
            return self._ex

    def submit(self, fn, /, *args, **kwargs):
        try:
            return self._executor().submit(fn, *args, **kwargs)
        except RuntimeError:
            # Executor shut down between lookup and submit (reload / lifespan).
            # Inline so GET /api/status cannot 500 while workers drain.
            fut = Future()
            try:
                fut.set_result(fn(*args, **kwargs))
            except _CONTROL_FLOW:
                raise
            except BaseException as exc:
                fut.set_exception(exc)
            return fut

    def map(self, fn, items):
        # Submit through this wrapper one item at a time.  Calling the inner
        # executor's map directly could submit part of a batch, then race a
        # shutdown and rerun the whole input inline, duplicating those probes.
        futures = [self.submit(fn, item) for item in items]

        def results():
            try:
                for future in futures:
                    yield future.result()
            finally:
                # Executor.map's contract: a raise, or an iterator the caller
                # abandons, cancels the items that have not started yet.
                for future in futures:
                    future.cancel()

        return results()

    def shutdown(self, wait: bool = False) -> None:
        with self._guard:
            ex = self._ex
            self._ex = None
        if ex is not None:
            ex.shutdown(wait=wait)


_FANOUT_POOL = LazyPool(MAX_PROBE_WORKERS, "hub-fanout")
#: Nested ``fan_out`` (hardware profile → four system_profiler reports;
#: health → port sweep) must not ``map`` on :data:`_FANOUT_POOL`: the
#: caller occupies a worker of that pool while waiting for more work on
#: it, which deadlocks once the outer batch is wide enough.  A second
#: pool keeps the inner batch overlapping.  A third level runs inline.
_FANOUT_NESTED_POOL = LazyPool(MAX_PROBE_WORKERS, "hub-fanout-nested")
_FANOUT_DEPTH = threading.local()


def shutdown_pools() -> None:
    """Drop the shared fan-out pools (app lifespan / tests)."""
    _FANOUT_POOL.shutdown()
    _FANOUT_NESTED_POOL.shutdown()


def fan_out(probe, items, *, max_workers=MAX_PROBE_WORKERS):
    """Map *probe* over *items* concurrently, preserving input order.

    One definition for a pattern that otherwise gets rewritten per module, with
    the three details that are easy to get wrong each time:

    * ``ex.map``, not ``as_completed``.  Callers render these lists in
      enumeration order -- configured order, or the order a CLI reported -- and
      completion order would reshuffle a table between refreshes.
    * an empty ``items`` returns immediately, because ``max_workers=0`` is a
      ValueError rather than an empty pool.
    * a single item runs inline, since a pool cannot overlap one task and only
      adds a thread handoff.
    * a nested call from a worker uses a second pool so the inner batch still
      overlaps, without scheduling onto the caller's executor.  A third level
      runs inline.  Callers that need two overlapping widths on the *same*
      pool (overview + per-disk SMART) keep a dedicated :class:`LazyPool`
      for the outer composer.

    *probe* must not raise -- ``ex.map`` re-raises on iteration, which would cost
    the whole batch rather than one entry -- and must not depend on the
    request-scoped administrator password, which does not cross into a worker.
    See tests/test_privileged_calls_stay_on_the_request_thread.py.

    *max_workers* is kept for call-site compatibility.  The shared process
    pool is sized to :data:`MAX_PROBE_WORKERS`; a smaller request still
    shares that pool rather than constructing a throwaway executor.
    """
    items = list(items)
    if not items:
        return []
    if len(items) == 1:
        return [probe(items[0])]
    depth = getattr(_FANOUT_DEPTH, "n", 0)
    if depth >= 2:
        return [probe(item) for item in items]
    pool = _FANOUT_NESTED_POOL if depth else _FANOUT_POOL

    def _run(item):
        _FANOUT_DEPTH.n = depth + 1
        try:
            return probe(item)
        finally:
            _FANOUT_DEPTH.n = depth

    return list(pool.map(_run, items))


def cached_snapshot(ttl: float) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """A whole-payload read: TTL cache, single-flight refresh, ``force`` bypass.

    :func:`ttl_memo` covers per-key sub-reads.  This covers the other cache in every
    service module -- the one holding an endpoint's entire payload behind a ``force``
    flag -- which had been hand-written eight times, and every copy had the same two
    defects:

    * **No lock at all.**  ``_cache.update(t=..., v=...)`` is two key writes, not one
      atomic publish, so a concurrent reader could observe the new timestamp beside
      the previous payload and serve a stale answer as fresh for a whole TTL.
    * **No single-flight.**  The TTL was tested and the build then ran outside any
      lock, so overlapping callers all missed and all rebuilt.  That is worst exactly
      where it matters: when a rebuild takes longer than the poll interval, every
      poll arriving during a rebuild starts another one.

    The builder may take a ``force`` parameter if it means something to it beyond the
    cache -- ``apps_manage_svc.inventory`` re-probes brew for just-installed natives
    -- and is called with no arguments otherwise.  Arity is resolved once, at
    decoration time.

    The cached object is returned as-is rather than copied, matching what every
    hand-written version did; callers must not mutate it.

    Exposes ``invalidate()`` / ``cache_clear()``, like :func:`ttl_memo`.
    """
    def decorate(build: Callable[..., T]) -> Callable[..., T]:
        takes_force = bool(inspect.signature(build).parameters)
        cache: dict[str, Any] = {"t": 0.0, "v": None}
        access = threading.Lock()
        refresh = threading.Lock()
        #: See ttl_memo: an invalidate that lands mid-build must win over the
        #: build, or the payload the action was supposed to refresh comes back.
        epoch = 0

        def fresh() -> Any:
            with access:
                value = cache["v"]
                if value is not None and time.time() - cache["t"] < ttl:
                    return value
            return None

        @functools.wraps(build)
        def wrapper(force: bool = False) -> T:
            if not force:
                hit = fresh()
                if hit is not None:
                    return hit
            with refresh:
                # Re-check: the caller holding the lock published while this one
                # queued behind it, and rebuilding would defeat the point of waiting.
                if not force:
                    hit = fresh()
                    if hit is not None:
                        return hit
                with access:
                    began = epoch
                value = build(force) if takes_force else build()
                with access:
                    if epoch == began:
                        cache.update(t=time.time(), v=value)
                return value

        def invalidate() -> None:
            nonlocal epoch
            with access:
                epoch += 1
                cache.update(t=0.0, v=None)

        wrapper.invalidate = invalidate  # type: ignore[attr-defined]
        wrapper.cache_clear = invalidate  # type: ignore[attr-defined]
        return wrapper

    return decorate


def iter_capped_lines(stream, cap):
    """Yield lines from a text stream, each capped at *cap* characters.

    ``for line in stream`` buffers a whole line before the caller can trim it,
    so one line with no newline in it — a dumped blob, a progress bar written
    with ``\\r`` — balloons memory no matter how the caller caps its log.
    ``readline(cap)`` bounds every read; the remainder of an over-long line is
    read and *discarded* in cap-sized chunks, and the kept prefix is marked.
    Trailing whitespace is stripped, matching what the log loops did inline.

    Iterators without ``readline`` (test fakes, already-split lists) still
    get a per-line cap so callers can share one helper.
    """
    readline = getattr(stream, "readline", None)
    if readline is None:
        for line in stream:
            text = line.rstrip() if _isinst(line, str) else str(line).rstrip()
            if len(text) >= cap:
                yield text[:cap] + " …[line truncated]"
            elif text:
                yield text
        return
    while True:
        line = readline(cap)
        if line == "":
            return
        if len(line) >= cap and not line.endswith("\n"):
            while True:
                rest = readline(cap)
                if rest == "" or rest.endswith("\n"):
                    break
            yield line.rstrip() + " …[line truncated]"
            continue
        yield line.rstrip()


def tail_file_lines(path, n: int, *, max_bytes: int = 256 * 1024) -> list[str]:
    """Last *n* lines of *path*, reading at most *max_bytes* from the end.

    Callers that used ``Path.read_text().splitlines()[-n:]`` loaded the whole
    file — a PhotosHub backup log or a LaunchAgent stdout that grew for months
    — just to show a 40-line tail.  A prefix byte is dropped so a mid-line
    seek does not return a torn first row.

    ``open(path, "rb")`` followed a last-component symlink, so a log path
    swapped between the denylist check and the read would leak whatever it
    pointed at.  Resolve first (so a legitimate rotation link still works),
    then ``O_NOFOLLOW`` so a swap of the resolved name cannot be followed.

    ``O_NONBLOCK`` + the regular-file check: a leftover FIFO occupying a
    journal (data/metrics.jsonl was the found case) used to park ``os.open``
    until a writer appeared — hanging GET /api/metrics forever instead of
    raising the OSError every caller already handles.
    """
    n = max(1, int(n))
    cap = max(1, int(max_bytes))
    try:
        target = os.path.realpath(path)
    except OSError:
        target = path
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(target))
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            fh.seek(0, 2)
            size = fh.tell()
            take = min(size, cap)
            if take <= 0:
                return []
            fh.seek(size - take)
            data = fh.read(take)
    finally:
        if fd >= 0:
            os.close(fd)
    text = data.decode("utf-8", errors="replace")
    if take < size:
        nl = text.find("\n")
        if nl != -1:
            text = text[nl + 1 :]
    return text.splitlines()[-n:]


def read_text_capped(
    path, max_bytes: int, *, encoding: str = "utf-8", errors: str = "strict"
) -> str:
    """Read *path*, refusing leftover multi-MB junk that used to OOM handlers.

    ``Path.read_text()`` loads the whole file.  A leftover pidfile, key, conf,
    or JSON store that grew to megabytes used to OOM the request that opened
    it.  Raises ``OSError`` (including ``FileNotFoundError``) like
    ``Path.read_text``, plus ``OSError(EFBIG)`` when the file exceeds
    *max_bytes* so callers reuse their existing OSError fallback, plus
    ``OSError(EINVAL)`` for a leftover FIFO/device occupying the path —
    ``open()`` of a FIFO used to park the caller until a writer appeared
    (a FIFO at data/metrics-rollup-state.json wedged the metrics sampler).
    """
    cap = max(1, int(max_bytes))
    try:
        p = path if _isinst(path, Path) else Path(path)
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except UnicodeEncodeError as exc:
        # Leftover ``\\ud800`` in the name is not OSError; open() used to
        # 500 callers that only catch OSError.
        raise OSError(errno.EINVAL, str(exc), str(path)) from exc
    except ValueError as exc:
        if _isinst(exc, UnicodeError):
            raise
        # Leftover NUL in the name.
        raise OSError(errno.EINVAL, str(exc), str(path)) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(p))
        with os.fdopen(fd, encoding=encoding, errors=errors) as fh:
            fd = -1
            data = fh.read(cap + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > cap:
        raise OSError(errno.EFBIG, "file exceeds read cap", str(p))
    return data


#: Depth at which leftover JSON is treated as corrupt.  Python 3.14's
#: ``json.loads`` is iterative and will build a 12k-deep tree; 3.12
#: RecursionError'd around the C recursion limit (~1000).  256 is below
#: that and far above any store this panel writes.
JSON_MAX_DEPTH = 256

_STR_QUOTE = '"'
_STR_SLASH = "\\"
_STR_OPEN = frozenset("{[")
_STR_CLOSE = frozenset("}]")
_BYTE_QUOTE = 0x22
_BYTE_SLASH = 0x5C
_BYTE_OPEN = frozenset((0x7B, 0x5B))
_BYTE_CLOSE = frozenset((0x7D, 0x5D))


def json_nesting_exceeds(raw, max_depth: int = JSON_MAX_DEPTH) -> bool:
    """True when *raw* has more unquoted ``{`` / ``[`` than *max_depth*."""
    try:
        limit = int(max_depth)
    except (TypeError, ValueError, OverflowError):
        limit = JSON_MAX_DEPTH
    if limit < 1:
        return True
    if _isinst(raw, (bytes, bytearray, memoryview)):
        data = raw if not _isinst(raw, memoryview) else raw.tobytes()
        quote, slash, openers, closers = (
            _BYTE_QUOTE, _BYTE_SLASH, _BYTE_OPEN, _BYTE_CLOSE,
        )
    elif _isinst(raw, str):
        data = raw
        quote, slash, openers, closers = (
            _STR_QUOTE, _STR_SLASH, _STR_OPEN, _STR_CLOSE,
        )
    else:
        return False
    # Depth never exceeds the number of opening brackets, quoted or not, so a
    # document with no more than *limit* of them cannot nest too deep.  Two C
    # scans replace the per-character loop for every ordinary row.  Unbound
    # base ``count`` (a subclass override or a lying ``__class__`` falls
    # through to the full scan below, which behaves as before).
    try:
        if quote == _STR_QUOTE:
            total = str.count(data, "{") + str.count(data, "[")
        else:
            total = bytes.count(data, b"{") + bytes.count(data, b"[")
        if total <= limit:
            return False
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    depth = 0
    in_str = False
    escape = False
    for ch in data:
        if in_str:
            if escape:
                escape = False
            elif ch == slash:
                escape = True
            elif ch == quote:
                in_str = False
            continue
        if ch == quote:
            in_str = True
        elif ch in openers:
            depth += 1
            if depth > limit:
                return True
        elif ch in closers and depth:
            depth -= 1
    return False


def safe_json_loads(s, *, loads=None, max_depth: int = JSON_MAX_DEPTH, **kwargs):
    """``json.loads`` that RecursionError's leftover deeply-nested documents.

    Python 3.12's decoder RecursionError's around the C recursion limit.
    Python 3.14's is iterative and returns the nest, so call sites that
    catch RecursionError and return ``{}`` / skip would accept a huge
    nested object.  Scan first; RecursionError stays the corrupt-document
    signal on both versions.

    *loads* is the decoder (default ``json.loads``) so tests that patch
    ``module.json.loads`` still apply when the caller passes that name.
    """
    if json_nesting_exceeds(s, max_depth):
        raise RecursionError("JSON nesting exceeds limit")
    decoder = json.loads if loads is None else loads
    return decoder(s, **kwargs)


def read_bytes_capped(path, max_bytes: int) -> bytes:
    """Read *path* as bytes, refusing leftover multi-MB junk that used to OOM.

    ``Path.read_bytes()`` / ``open(..., "rb").read()`` loads the whole file.
    A leftover LaunchAgent plist that grew to megabytes used to OOM the
    request that parsed it.  Raises ``OSError`` (including
    ``FileNotFoundError``) like ``Path.read_bytes``, plus ``OSError(EFBIG)``
    when the file exceeds *max_bytes* so callers reuse their existing
    OSError fallback, plus ``OSError(EINVAL)`` for a leftover FIFO/device
    occupying the path (a plain open of a FIFO parks until a writer appears).
    """
    cap = max(1, int(max_bytes))
    try:
        p = path if _isinst(path, Path) else Path(path)
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except UnicodeEncodeError as exc:
        raise OSError(errno.EINVAL, str(exc), str(path)) from exc
    except ValueError as exc:
        if _isinst(exc, UnicodeError):
            raise
        raise OSError(errno.EINVAL, str(exc), str(path)) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(p))
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(cap + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > cap:
        raise OSError(errno.EFBIG, "file exceeds read cap", str(p))
    return data


#: Same argv timing out on every dashboard tick used to reprint the warning
#: into ~/Library/Logs/serverhub.err.log.  `brew outdated` and
#: `brew services list --json` each hung past their timeout for hours on this
#: host; the panel already returns a fallback, so one line per gap is enough
#: to see that brew is stuck without growing the launchd log.
_TIMEOUT_LOG_GAP = 300.0
_noisy_log_lock = threading.Lock()
_noisy_log_at: dict[tuple[str, tuple[str, ...]], float] = {}
#: Sweep the gap table once it holds more argvs than this.  A healthy host
#: keeps a handful of entries -- one per command that is actually broken --
#: so passing this means argv is carrying identifiers rather than repeating.
_NOISY_SWEEP_AT = 256


def _cmd_key(cmd) -> tuple[str, ...]:
    if _isinst(cmd, (list, tuple)):
        return tuple(str(part) for part in cmd)
    return (str(cmd),)


def _log_once(kind: str, cmd, message: str) -> None:
    key = (kind, _cmd_key(cmd))
    now = time.time()
    with _noisy_log_lock:
        last = _noisy_log_at.get(key, 0.0)
        if now - last < _TIMEOUT_LOG_GAP:
            return
        # The whole argv is the key, and argv carries identifiers: container
        # IDs, device paths, tunnel names.  Every one that ever failed used
        # to stay here for the life of the process.  An entry past the gap
        # is already spent -- the next failure logs regardless -- so
        # forgetting it costs nothing and bounds the table.
        if len(_noisy_log_at) > _NOISY_SWEEP_AT:
            for spent, at in list(_noisy_log_at.items()):
                if now - at >= _TIMEOUT_LOG_GAP:
                    del _noisy_log_at[spent]
        _noisy_log_at[key] = now
    log.warning(message, cmd)


#: Absolute executables already reported missing.  A host without Docker used
#: to spawn ``/usr/local/bin/docker`` on every poll (info, ps, volume ls ...):
#: each spawn failed with ENOENT and each distinct argv logged its own line
#: every few minutes.  An absolute path is checked with one ``stat`` before the
#: spawn; the absence is reported once, and again only after the file has
#: appeared and gone.  Nothing is cached across calls, so installing the tool
#: takes effect on the next call.
_missing_exe_lock = threading.Lock()
_missing_exe_reported: set[str] = set()


def _exe_missing(cmd, shell: bool = False) -> bool:
    """True when *cmd* names an absolute executable that does not exist.

    Relative names (``brew``) resolve through PATH inside the spawn and are
    left to it.  The first miss per path logs one warning; later misses are
    silent until the path exists again.
    """
    if shell or not _isinst(cmd, (list, tuple)) or not cmd:
        return False
    exe = cmd[0]
    if not _isinst(exe, str) or not os.path.isabs(exe):
        return False
    try:
        present = os.path.exists(exe)
    except (OSError, ValueError):
        return False
    if present:
        if _missing_exe_reported:
            with _missing_exe_lock:
                _missing_exe_reported.discard(exe)
        return False
    with _missing_exe_lock:
        first = exe not in _missing_exe_reported
        if first:
            if len(_missing_exe_reported) >= 512:
                _missing_exe_reported.clear()
            _missing_exe_reported.add(exe)
    if first:
        log.warning("command not found: %s (further calls are skipped silently "
                    "until it exists)", cmd)
    return True


#: Read probes that only time out when the host is stalled (``ps``, ``diskutil
#: info``, ``top``, ``ifconfig`` ...).  After a timeout the same argv is not
#: spawned again for a growing hold, so a wedged host is not hammered by every
#: poll: serverhub.err.log showed ``ps aux`` x23, ``diskutil info`` x20 and
#: ``top -l`` x7 timeouts.  Answered as a timeout, exactly what the spawn would
#: have returned.  Reads only; actions (launchctl, docker ...) are never held.
_PROBE_HOLD_FIRST = 20.0
_PROBE_HOLD_MAX = 300.0
_PROBE_HOLD_SWEEP_AT = 256
_probe_clock = time.monotonic
_probe_lock = threading.Lock()
_probe_hold: dict[tuple[str, ...], tuple[float, int]] = {}
_PROBE_ANY = frozenset({"ps", "top", "ifconfig"})
_PROBE_VERB = {
    "diskutil": ("info",),
    "ipconfig": ("getifaddr",),
    "utmctl": ("list",),
    "orbctl": ("list",),
    "orb": ("list",),
    "networksetup": ("-listallhardwareports", "-listnetworkserviceorder",
                     "-getairportpower"),
}


def _probe_key(cmd) -> tuple[str, ...] | None:
    if not _isinst(cmd, (list, tuple)) or not cmd:
        return None
    if not all(_isinst(part, str) for part in cmd):
        return None
    base = os.path.basename(cmd[0])
    if base in _PROBE_ANY:
        return tuple(cmd)
    if base == "brew":
        return tuple(cmd) if tuple(cmd[1:3]) == ("services", "list") else None
    if base == "cloudflared":
        return tuple(cmd) if tuple(cmd[1:3]) == ("tunnel", "list") else None
    verbs = _PROBE_VERB.get(base)
    if verbs and len(cmd) > 1 and cmd[1] in verbs:
        return tuple(cmd)
    return None


def _probe_held(cmd) -> bool:
    """True while *cmd* is a read probe that timed out recently."""
    if not _probe_hold:
        return False
    key = _probe_key(cmd)
    if key is None:
        return False
    with _probe_lock:
        entry = _probe_hold.get(key)
        return entry is not None and _probe_clock() < entry[0]


def _probe_timed_out(cmd) -> None:
    key = _probe_key(cmd)
    if key is None:
        return
    now = _probe_clock()
    with _probe_lock:
        entry = _probe_hold.get(key)
        streak = (entry[1] if entry else 0) + 1
        hold = min(_PROBE_HOLD_FIRST * (2 ** (streak - 1)), _PROBE_HOLD_MAX)
        if len(_probe_hold) > _PROBE_HOLD_SWEEP_AT:
            for spent, (until, _n) in list(_probe_hold.items()):
                if until <= now - _PROBE_HOLD_MAX:
                    del _probe_hold[spent]
        _probe_hold[key] = (now + hold, streak)


def _probe_ok(cmd) -> None:
    if not _probe_hold:
        return
    key = _probe_key(cmd)
    if key is None:
        return
    with _probe_lock:
        _probe_hold.pop(key, None)


def _exc_text(exc, cap: int = 200) -> str:
    """Exception text that cannot RecursionError leftover ``str(e)`` or UTF-8 500."""
    if exc is None:
        text = "error"
    else:
        for base in (bytes, bytearray):
            try:
                text = base.decode(exc, "utf-8", "replace")
                break
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        else:
            try:
                text = str.encode(str.__str__(exc), "utf-8", "replace").decode("utf-8")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                text = None
            if text is None:
                try:
                    cls = type(exc)
                    if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
                        text = "error"
                    else:
                        text = None
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    text = "error"
            if text is None:
                try:
                    text = str(exc)
                except RecursionError:
                    try:
                        text = type(exc).__name__
                    except _CONTROL_FLOW:
                        raise
                    except BaseException:
                        text = "error"
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    text = "error"
    if not _isinst(text, str):
        text = "error"
    try:
        text = str.encode(text, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        text = "error"
    if _ADDR_REPR_RE.search(text):
        text = "error"
    try:
        cap_n = int(cap)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        cap_n = 200
    return text[: max(0, cap_n)]


#: smartctl exit-status bits meaning the device could not be read at all
#: (bit 0: command line did not parse, bit 1: device open failed).  Every
#: other bit is a finding about a disk that *was* read: bit 2 some SMART
#: command failed, bit 3 "SMART status check returned DISK FAILING", bits
#: 4-7 threshold / error-log / self-test-log findings (smartctl(8)).
SMARTCTL_UNREADABLE_BITS = 0b11
SMARTCTL_DISK_FAILING_BIT = 0b1000


def smartctl_readable(rc) -> bool:
    """True when a smartctl exit status means the disk was read.

    The status is a bit mask, so ``rc in (0, 4)`` is wrong: a drive whose
    firmware reports FAILING exits 8 (usually 8|16|64), and one whose error
    or self-test log holds entries exits 64/128 -- exactly the disks the
    SMART pages and alerts exist for.  Negative (spawn sentinels, a junk rc
    coerced to -255) and non-int values are unreadable.
    """
    if type(rc) is not int:
        return False
    return rc >= 0 and not rc & SMARTCTL_UNREADABLE_BITS


def strftime_now(fmt: str, default: str = "") -> str:
    """``time.strftime`` of the current clock.

    Leftover ``time.time() = inf`` OverflowError'd ``localtime`` and 500'd
    GET /api/status, /api/sensors, /api/health, and Settings.
    """
    try:
        return time.strftime(fmt)
    except (OverflowError, OSError, ValueError, TypeError):
        return default


def utf8_env(env=None) -> dict[str, str]:
    """Env mapping ``subprocess`` can encode.

    Leftover ``\\ud800`` / NUL in a key or value UnicodeEncodeError'd
    ``subprocess.run`` / ``Popen`` (not OSError) and 500'd compose
    validate, brew, catalog install, and any other request that passed
    ``os.environ``.
    """
    source = os.environ if env is None else env
    try:
        items = source.items()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    out: dict[str, str] = {}
    for key, value in items:
        if _isinst(key, (bytes, bytearray)):
            try:
                key = key.decode("utf-8")
            except UnicodeDecodeError:
                continue
        if _isinst(value, (bytes, bytearray)):
            try:
                value = value.decode("utf-8")
            except UnicodeDecodeError:
                continue
        if not _isinst(key, str) or not _isinst(value, str):
            continue
        if "\x00" in key or "\x00" in value:
            continue
        try:
            key.encode("utf-8")
            value.encode("utf-8")
        except UnicodeEncodeError:
            continue
        out[key] = value
    return out


#: Tumbling window for :class:`SpawnCounts`.  Peek and record both reset when
#: the window elapses so a sitting dashboard does not accumulate forever.
_SPAWN_WINDOW_S = 60
_SPAWN_KEY_CAP = 64
_SPAWN_SUBCOMMAND = frozenset({"docker", "brew", "launchctl"})
_SPAWN_TOKEN_MAX = 64


def _spawn_tokens(cmd, *, shell: bool = False) -> list[str]:
    """Executable + args as str tokens.  Never returns leftover non-str argv."""
    if shell and _isinst(cmd, str):
        parts = cmd.split()
        return parts[:2] if parts else []
    if not _isinst(cmd, (list, tuple)):
        return []
    out: list[str] = []
    for part in cmd:
        if not _isinst(part, str):
            return []
        out.append(part)
        if len(out) >= 8:
            break
    return out


def spawn_key(cmd, *, shell: bool = False) -> str:
    """Counter key: basename, or '{basename} {first_subcommand}' for a few CLIs.

    First subcommand only for docker/brew/launchctl — never the rest of argv
    (tokens, paths).  Unknown / empty subcommand → basename only.
    """
    tokens = _spawn_tokens(cmd, shell=shell)
    if not tokens:
        return ""
    base = os.path.basename(tokens[0])
    if not base or len(base) > _SPAWN_TOKEN_MAX:
        return ""
    if base not in _SPAWN_SUBCOMMAND:
        return base
    for tok in tokens[1:]:
        if not tok or tok.startswith("-"):
            continue
        if len(tok) > _SPAWN_TOKEN_MAX:
            return base
        return f"{base} {tok}"
    return base


class SpawnCounts:
    """Process-local subprocess spawn counters (``sh`` / ``run_capped``)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started = 0.0
        self._total = 0
        self._overflow = 0
        self._by_key: dict[str, int] = {}
        self.reset()

    def reset(self) -> None:
        """Drop the window.  Tests call this in setUp/tearDown."""
        with self._lock:
            self._reset_unlocked()

    def _reset_unlocked(self) -> None:
        self._started = time.monotonic()
        self._total = 0
        self._overflow = 0
        self._by_key = {}

    def _tumble_unlocked(self) -> None:
        try:
            age = time.monotonic() - self._started
        except (TypeError, OverflowError):
            self._reset_unlocked()
            return
        if age != age or age in (float("inf"), float("-inf")) or age >= _SPAWN_WINDOW_S:
            self._reset_unlocked()

    def record(self, cmd, *, shell: bool = False) -> None:
        try:
            key = spawn_key(cmd, shell=shell)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return
        if not key:
            return
        with self._lock:
            self._tumble_unlocked()
            self._total += 1
            n = self._by_key.get(key)
            if n is not None:
                self._by_key[key] = n + 1
            elif len(self._by_key) < _SPAWN_KEY_CAP:
                self._by_key[key] = 1
            else:
                self._overflow += 1

    def snapshot(self) -> dict:
        with self._lock:
            self._tumble_unlocked()
            try:
                age = time.monotonic() - self._started
            except (TypeError, OverflowError):
                age = 0.0
            if age != age or age in (float("inf"), float("-inf")) or age < 0:
                age = 0.0
            try:
                age_s = round(age, 3)
            except (TypeError, OverflowError):
                age_s = 0.0
            return {
                "window_s": _SPAWN_WINDOW_S,
                "age_s": age_s,
                "total": self._total,
                "overflow": self._overflow,
                "by_key": dict(self._by_key),
            }


spawn_counts = SpawnCounts()


class discard_on_exit:
    """Context manager that empties *files* on exit, before they are closed.

    The capture helpers below send a child's stdout and stderr into
    ``tempfile.TemporaryFile`` rather than a pipe, so a chatty command cannot
    grow the panel's memory.  On APFS, closing an unlinked temp file that a
    child wrote into still pushes its dirty pages to the disk: 4 KiB per
    command with output, charged to this process (``ri_diskio_byteswritten``),
    and the dashboard runs about 17 commands a minute.  Truncating first leaves
    nothing to write.  Errors are ignored: the answer has been read by then.
    """

    __slots__ = ("_files",)

    def __init__(self, *files):
        self._files = files

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        for fh in self._files:
            try:
                os.ftruncate(fh.fileno(), 0)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
        return False


def _run_pipe_bounded(
    cmd,
    *,
    timeout,
    env=None,
    cwd=None,
    shell: bool = False,
    merge_stderr: bool = False,
    mode: str = "head",
    cap: int = 2048,
    detect_truncation: bool = False,
) -> tuple[int, bytes, bytes, bool]:
    """Run *cmd* over kernel pipes with O(*cap*) memory and zero temp-file IO.

    Drains stdout/stderr continuously via ``selectors`` so a chatty child can
    never block on a full pipe buffer or grow panel RSS past *cap*, while
    avoiding the APFS inode/directory metadata writes of ``TemporaryFile`` on
    every spawn.
    """
    cap = max(1, int(cap))
    deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
    stderr_target = subprocess.STDOUT if merge_stderr else subprocess.PIPE
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=stderr_target,
        shell=shell,
        env=env,
        cwd=cwd,
    )
    bufs = {"out": bytearray(), "err": bytearray()}
    truncated = False
    sel = None
    try:
        sel = selectors.DefaultSelector()
        if proc.stdout is not None:
            sel.register(proc.stdout, selectors.EVENT_READ, "out")
        if not merge_stderr and proc.stderr is not None:
            sel.register(proc.stderr, selectors.EVENT_READ, "err")
        while sel.get_map():
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    partial = bytes(bufs["out"][-cap:] if mode == "tail" else bufs["out"])
                    raise subprocess.TimeoutExpired(cmd, timeout, output=partial)
            else:
                rem = None
            events = sel.select(timeout=rem)
            if not events:
                if deadline is not None and time.monotonic() >= deadline:
                    partial = bytes(bufs["out"][-cap:] if mode == "tail" else bufs["out"])
                    raise subprocess.TimeoutExpired(cmd, timeout, output=partial)
                continue
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, _PIPE_READ_CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(key.fileobj)
                    try:
                        key.fileobj.close()
                    except OSError:
                        pass
                    continue
                tag = key.data
                buf = bufs[tag]
                if mode == "head":
                    if len(buf) < cap:
                        take = cap - len(buf)
                        buf.extend(chunk[:take])
                        if detect_truncation and tag == "out" and len(chunk) > take:
                            truncated = True
                    elif detect_truncation and tag == "out":
                        truncated = True
                else:
                    if len(chunk) >= cap:
                        buf[:] = chunk[-cap:]
                    else:
                        buf.extend(chunk)
                        if len(buf) > cap * 2:
                            del buf[:-cap]
        if deadline is not None:
            rem = max(0.0, deadline - time.monotonic())
            rc = proc.wait(timeout=rem)
        else:
            rc = proc.wait()
        if mode == "tail" and len(bufs["out"]) > cap:
            del bufs["out"][:-cap]
        return rc, bytes(bufs["out"]), bytes(bufs["err"]), truncated
    except BaseException:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1)
        except BaseException:
            pass
        raise
    finally:
        if sel is not None:
            for key in list(sel.get_map().values()):
                try:
                    sel.unregister(key.fileobj)
                except BaseException:
                    pass
                try:
                    key.fileobj.close()
                except OSError:
                    pass
            sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def reap_async(proc) -> None:
    """Reap a detached background ``Popen`` on a daemon thread.

    Prevents ``ResourceWarning: subprocess ... is still running`` at GC time
    and keeps exited fire-and-forget helpers from lingering as ``<defunct>``
    zombies.  Skipped for unit-test doubles whose ``pid`` is not a real ``int``.
    """
    pid = getattr(proc, "pid", None)
    wait = getattr(proc, "wait", None)
    if type(pid) is not int or pid <= 0 or not callable(wait):
        return

    def _reap() -> None:
        try:
            wait()
        except BaseException:
            pass

    try:
        threading.Thread(target=_reap, daemon=True, name=f"reap-{pid}").start()
    except BaseException:
        pass


def run_capped(cmd, timeout=10, env=None, cwd=None, cap=2048):
    """Run *cmd* and keep at most *cap* trailing bytes of combined output.

    ``subprocess.run(capture_output=True)`` buffers the whole pipe until
    exit.  A chatty ``docker compose up`` or ``pg_dump`` on a request
    thread can RSS-bomb the panel for the length of *timeout*.
    """
    cap = max(1, int(cap))
    argv = as_argv(cmd)
    if argv is None:
        return -1, "invalid argv"
    if subprocess.run is _ORIG_SUBPROCESS_RUN and _exe_missing(argv):
        return -1, "not found"
    try:
        spawn_counts.record(argv)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        try:
            rc, out_b, _, _ = _run_pipe_bounded(
                argv, timeout=timeout, env=utf8_env(env), cwd=cwd,
                merge_stderr=True, mode="tail", cap=cap,
            )
            return rc, out_b.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as exc:
            out_b = exc.output if isinstance(exc.output, (bytes, bytearray)) else b""
            return -1, out_b.decode("utf-8", "replace")
        except FileNotFoundError:
            return -1, "not found"
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            return -1, _exc_text(exc, cap)
    with tempfile.TemporaryFile() as out, discard_on_exit(out):
        try:
            p = subprocess.run(
                argv, stdout=out, stderr=subprocess.STDOUT,
                timeout=timeout, env=utf8_env(env), cwd=cwd, check=False,
            )
            rc = p.returncode
        except subprocess.TimeoutExpired:
            rc = -1
        except FileNotFoundError:
            return -1, "not found"
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            # ValueError: leftover ``\\ud800`` cwd (UnicodeEncodeError).
            # RecursionError: leftover ``str(e)`` on a nested exception is not ValueError.
            return -1, _exc_text(exc, cap)
        try:
            size = out.seek(0, 2)
            out.seek(max(0, size - cap))
            text = out.read().decode("utf-8", "replace")
        except OSError:
            text = ""
    return rc, text


#: Per-stream ceiling for :func:`run_bytes`.  Binary plists (``diskutil
#: -plist``) must stay intact; a torn prefix is never a valid plist.  The
#: cap still bounds a runaway child so a request thread cannot RSS-bomb
#: the panel.
_BYTES_CAP = 4 * 1024 * 1024


def run_bytes(cmd, timeout=10, cap=_BYTES_CAP, runner=None):
    """Run *cmd* and keep at most *cap* leading bytes of stdout (binary).

    ``capture_output=True`` buffers the whole pipe in RAM.  Callers that
    parse ``diskutil -plist`` need raw bytes (UTF-8 :func:`sh` would
    corrupt a binary plist), but they do not need an unbounded buffer.

    *runner* defaults to :func:`subprocess.run`.  Disk modules pass their
    own ``subprocess.run`` so existing tests can stub it.
    """
    cap = max(1, int(cap))
    argv = as_argv(cmd)
    if argv is None:
        return -1, b"", b"invalid argv"
    if runner is None and subprocess.run is _ORIG_SUBPROCESS_RUN:
        if _exe_missing(argv):
            return -1, b"", b"not found"
        if _probe_held(argv):
            return -1, b"", b"timeout"
        try:
            rc, out_b, _, truncated = _run_pipe_bounded(
                argv, timeout=timeout, env=utf8_env(),
                merge_stderr=False, mode="head", cap=cap, detect_truncation=True,
            )
            _probe_ok(argv)
            if truncated:
                return -1, b"", b"truncated"
            return rc, out_b, b""
        except subprocess.TimeoutExpired:
            _probe_timed_out(argv)
            _log_once("timeout", cmd, "command timed out: %s")
            return -1, b"", b"timeout"
        except FileNotFoundError:
            _log_once("missing", cmd, "command not found: %s")
            return -1, b"", b"not found"
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            _log_once("error", cmd, "command failed: %s")
            return -1, b"", _exc_text(exc).encode("utf-8", "replace")[:200]
    run = runner or subprocess.run
    try:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, \
                discard_on_exit(out, err):
            try:
                r = run(
                    argv, stdout=out, stderr=err, timeout=timeout, check=False,
                    env=utf8_env(),
                )
                rc = r.returncode if getattr(r, "returncode", None) is not None else 0
            except subprocess.TimeoutExpired:
                _log_once("timeout", cmd, "command timed out: %s")
                return -1, b"", b"timeout"
            except FileNotFoundError:
                _log_once("missing", cmd, "command not found: %s")
                return -1, b"", b"not found"
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                # Leftover ``\\ud800`` env UnicodeEncodeError is ValueError.
                # RecursionError: leftover ``str(e)`` on a nested exception is not ValueError.
                _log_once("error", cmd, "command failed: %s")
                return -1, b"", _exc_text(exc).encode("utf-8", "replace")[:200]

            # Tests (and any caller that stubs ``subprocess.run``) return a
            # CompletedProcess with captured bytes.  A real run redirected
            # the pipes into *out*/*err*, so ``r.stdout`` is None.
            captured = getattr(r, "stdout", None)
            if captured is not None:
                if _isinst(captured, str):
                    captured = captured.encode("utf-8", "replace")
                elif not _isinst(captured, (bytes, bytearray)):
                    captured = bytes(captured)
                return rc, bytes(captured)[:cap], b""

            try:
                size = out.seek(0, 2)
                if size > cap:
                    return -1, b"", b"truncated"
                out.seek(0)
                stdout = out.read(cap)
            except OSError:
                stdout = b""
            return rc, stdout, b""
    except (OSError, RecursionError) as exc:
        return -1, b"", _exc_text(exc).encode("utf-8", "replace")[:200]


#: Per-stream ceiling for :func:`sh`.  ``capture_output=True`` used to keep
#: the whole pipe in RAM until exit; a chatty ``docker inspect`` / ``find``
#: on a request thread could RSS-bomb the panel for the length of *timeout*.
_SH_CAP = 1024 * 1024


def _utm_app_running() -> bool:
    """True when the UTM GUI is already open.

    ``utmctl list`` talks to the app over Apple Events.  Launch Services
    starts UTM.app when nothing is listening, so a status poll would pull
    the window back up after the user quit it.

    Read from the process table in-process (hub/proc_names.py); ``pgrep``
    runs only when that read cannot answer.
    """
    native = process_named("UTM")
    if native is not None:
        return native
    try:
        proc = subprocess.run(
            ["/usr/bin/pgrep", "-x", "UTM"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _utmctl_verb(cmd) -> str:
    """The utmctl subcommand, or "" when *cmd* is not utmctl."""
    if not isinstance(cmd, (list, tuple)) or len(cmd) < 2:
        return ""
    exe = str(cmd[0])
    if exe != "utmctl" and not exe.endswith("/utmctl"):
        return ""
    return str(cmd[1])


# ``start`` is the only verb that should bring the GUI up.  list/status/ip
# are what the panel polls, and each of them otherwise relaunches UTM.app.
_UTM_MAY_LAUNCH = frozenset({"start"})


#: Reads whose answer cannot change while this process lives.  Boot time and
#: hardware facts change only across a reboot, and a reboot restarts the
#: panel.  ``/api/status``, the sensors tick and diagnostics each spawned
#: ``sysctl -n kern.boottime`` on every poll.
_SH_FOREVER = frozenset({
    ("/usr/sbin/sysctl", "-n", "kern.boottime"),
    ("/usr/sbin/sysctl", "-n", "hw.memsize"),
    ("/usr/sbin/sysctl", "-n", "hw.ncpu"),
    ("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"),
    ("/usr/sbin/sysctl", "-n", "hw.model"),
})

#: Live reads that several handlers make in the same dashboard tick.  The
#: status poll, the light sensors tick and the metrics sampler each ran
#: ``memory_pressure -Q`` within the same second.  A few seconds of sharing
#: is far below every poll interval that shows the value.
_SH_SHARED = {
    ("/usr/bin/memory_pressure", "-Q"): 4.0,
}

_sh_memo: dict[tuple, tuple[float, tuple]] = {}
_sh_memo_lock = threading.Lock()


class _ShFlight:
    """One running spawn of a memoised command, shared with its waiters."""

    __slots__ = ("done", "result")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: tuple = (-1, "", "interrupted")


#: Per-command single-flight.  The status build, the light sensors tick and the
#: metrics sampler ask for ``memory_pressure`` within the same second, and a
#: plain cache check let every one of them miss and spawn the same command.
_sh_memo_flights: dict[tuple, _ShFlight] = {}
_sh_now = time.monotonic


def _sh_memo_ttl(cmd, shell, env) -> float | None:
    """Memo lifetime for *cmd*, or None when it must always spawn."""
    if shell or env is not None or not isinstance(cmd, list):
        return None
    if os.environ.get("SERVERHUB_NO_SH_MEMO"):
        return None
    try:
        key = tuple(cmd)
    except TypeError:
        return None
    if key in _SH_FOREVER:
        return float("inf")
    return _SH_SHARED.get(key)


def sh_memo_clear() -> None:
    """Forget memoised :func:`sh` answers (tests that stub subprocess)."""
    with _sh_memo_lock:
        _sh_memo.clear()


def sh(cmd, timeout=10, shell=False, env=None):
    """Run *cmd*; see :func:`_sh_spawn`.  Constant and shared reads are memoised.

    Only a clean answer (rc 0, some stdout) is kept, so a failed or timed-out
    read is retried on the next call exactly as before.  A caller that arrives
    while the same memoised command is already running waits for that spawn
    and shares its answer, failed or not.  Queueing a spawn of its own behind
    it would turn one hung ``memory_pressure`` into one hang per caller.
    """
    ttl = _sh_memo_ttl(as_argv(cmd) if not shell else cmd, shell, env)
    if ttl is None:
        return _sh_spawn(cmd, timeout, shell, env)
    key = tuple(as_argv(cmd))
    with _sh_memo_lock:
        hit = _sh_memo.get(key)
        if hit is not None and _sh_now() - hit[0] < ttl:
            return hit[1]
        flight = _sh_memo_flights.get(key)
        owner = flight is None
        if owner:
            flight = _sh_memo_flights[key] = _ShFlight()
    if not owner:
        flight.done.wait()
        return flight.result
    try:
        result = _sh_spawn(cmd, timeout, shell, env)
        flight.result = result
        try:
            ok = result[0] == 0 and bool(result[1])
        except _CONTROL_FLOW:
            raise
        except BaseException:
            ok = False
        if ok:
            with _sh_memo_lock:
                _sh_memo[key] = (_sh_now(), result)
        return result
    finally:
        # Retire the flight before waking its waiters: a caller arriving after
        # this reads the cache, or starts the next spawn itself.
        with _sh_memo_lock:
            if _sh_memo_flights.get(key) is flight:
                del _sh_memo_flights[key]
        flight.done.set()


def launchctl_timeout_text(rc, err, verb: str, timeout) -> str:
    """``launchctl kickstart timed out after 10s`` when :func:`sh` gave up, else ``""``.

    ``sh`` collapses a timeout into ``(-1, "", "timeout")``, a bare word that
    names neither the command nor the wait.  Callers that show the result to a
    person use this for the same sentence ``hub.actions`` prints.  Exact
    ``int`` / ``str`` only: a leftover subclass must not get to run its own
    ``__eq__`` on the way to a message.
    """
    if type(rc) is int and rc == -1 and type(err) is str and err == "timeout":
        return f"launchctl {verb} timed out after {timeout}s"
    return ""


def _sh_spawn(cmd, timeout=10, shell=False, env=None):
    """Run *cmd* and keep at most :data:`_SH_CAP` leading bytes of each stream.

    Head, not tail: callers parse JSON / plists from stdout.  A torn prefix
    still fails those parsers (they already treat garbage as empty), but a
    tail of a huge object is never valid JSON either and wastes the cap.
    """
    if not shell:
        argv = as_argv(cmd)
        if argv is None:
            return -1, "", "invalid argv"
        cmd = argv
        # A closed UTM has no virtual machines to ask about.  Skipping the
        # spawn is what keeps the panel's poll from relaunching UTM.app.
        verb = _utmctl_verb(cmd)
        if verb and verb not in _UTM_MAY_LAUNCH and not _utm_app_running():
            if verb == "list":
                return 0, "UUID                                 Status   Name", ""
            return 1, "", "UTM is not running"
    if subprocess.run is _ORIG_SUBPROCESS_RUN and not shell:
        if _exe_missing(cmd, shell):
            return -1, "", "not found"
        if _probe_held(cmd):
            return -1, "", "timeout"
    try:
        spawn_counts.record(cmd, shell=shell)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        try:
            rc, out_b, err_b, _ = _run_pipe_bounded(
                cmd, timeout=timeout, shell=shell, env=utf8_env(env),
                merge_stderr=False, mode="head", cap=_SH_CAP,
            )
            if not shell:
                _probe_ok(cmd)
            return (
                rc,
                out_b.decode("utf-8", "replace").strip(),
                err_b.decode("utf-8", "replace").strip(),
            )
        except subprocess.TimeoutExpired:
            if not shell:
                _probe_timed_out(cmd)
            _log_once("timeout", cmd, "command timed out: %s")
            return -1, "", "timeout"
        except FileNotFoundError:
            _log_once("missing", cmd, "command not found: %s")
            return -1, "", "not found"
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            _log_once("error", cmd, "command failed: %s")
            return -1, "", _exc_text(exc)
    try:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, \
                discard_on_exit(out, err):
            try:
                r = subprocess.run(
                    cmd, stdout=out, stderr=err,
                    timeout=timeout, shell=shell, env=utf8_env(env),
                )
                rc = r.returncode
            except subprocess.TimeoutExpired:
                _log_once("timeout", cmd, "command timed out: %s")
                return -1, "", "timeout"
            except FileNotFoundError:
                _log_once("missing", cmd, "command not found: %s")
                return -1, "", "not found"
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                # RecursionError: leftover ``str(e)`` on a nested exception is not ValueError.
                _log_once("error", cmd, "command failed: %s")
                return -1, "", _exc_text(exc)

            def _head(fh) -> str:
                try:
                    fh.seek(0)
                    return fh.read(_SH_CAP).decode("utf-8", "replace").strip()
                except OSError:
                    return ""

            return rc, _head(out), _head(err)
    except (OSError, RecursionError) as exc:
        return -1, "", _exc_text(exc)


def port_open(port, host="localhost", timeout=0.6):
    if not port:
        return None
    # YAML leftover ``port: .inf`` / ``.nan`` used to OverflowError /
    # ValueError past the OSError guard.  ``fan_out`` re-raises, so one
    # leftover took the whole /api/status batch with it.
    try:
        port_n = int(port)
    except (TypeError, ValueError, OverflowError):
        return False
    if not 0 < port_n <= 65535:
        # ``int()`` does not catch an *already-int* over-cap value: a YAML
        # hex/octal leftover (``port: 0xfff…`` dodges the int(str) digit cap)
        # reached ``create_connection``, whose digit-capped str conversion
        # raised ValueError past the OSError guard below.  Out of range is
        # simply "not open".
        return False
    try:
        with socket.create_connection((host, port_n), timeout=timeout):
            return True
    except OSError:
        return False
