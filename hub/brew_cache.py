"""Single source for `brew services list --json`.

That command costs ~1.25s.  Four modules needed it (brew_svc, autostart_svc,
health_svc, native_catalog) and each shelled out on its own, so one
`/api/apps/managed` request paid for it eight times — 10 of the endpoint's 12
seconds.  This caches the parsed result behind a short TTL and collapses
concurrent callers into a single invocation.
"""
from __future__ import annotations
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

import glob
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from hub.paths import AGENTS_DIR, BREW, DATA_DIR
from hub.secure_io import replace_bytes
from hub.util import brew_env as _brew_env_impl, read_text_capped, safe_json_loads, sh, utf8_env

#: Service state changes only on user action, and every caller in a single
#: request wants the same snapshot.
#:
#: Deliberately longer than the caches that consume it. At 6s this expired before
#: `apps_manage_svc._INV_TTL` (then 8s) did, so every inventory rebuild re-ran
#: `brew services list --json` -- measured at 0.7-1.2s, which was a quarter of the
#: whole Apps page payload. A dependency cache with a shorter lifetime than its
#: consumer guarantees a miss on every consumer refresh, which is the opposite of
#: what a cache is for.
#:
#: Raising it costs nothing in truthfulness because every path that changes service
#: state calls invalidate_brew_services(): brew_svc.service_action, autostart_svc,
#: and the native install/uninstall flows. The only staleness left is a start or
#: stop performed outside the panel, which is bounded by this window.
_TTL = 30.0

_cache: dict[str, Any] = {"t": 0.0, "v": None}
_lock = threading.Lock()
#: Serialises the refresh so N concurrent cold callers run one subprocess.
_refresh_lock = threading.Lock()
#: After invalidate(), disk must not answer a *hit* until a fresh `_load`
#: rewrites it.  Failure paths may still read the file as last-good.
_disk_ok = True
#: Bumped on every invalidate so an in-flight `_load` cannot republish the
#: pre-action snapshot on top of a start/stop that finished while it ran.
_generation = 0
_bg_lock = threading.Lock()
_bg_running = False
_DISK = DATA_DIR / "brew-services.cache.json"
#: Multi-MB cache can otherwise OOM GET /api/brew/services.
_DISK_CAP = 256 * 1024
#: Launchd label prefixes Homebrew gives services: ``sh.brew.<name>`` now and
#: ``homebrew.mxcl.<name>`` for ones registered by older releases.
_LABEL_PREFIXES = ("sh.brew.", "homebrew.")
#: Root services' plists (`sudo brew services`).  Its mtime is fingerprinted, so
#: adding or removing one counts as a change (see :func:`_inputs_fingerprint`).
_ROOT_AGENTS_DIR = "/Library/LaunchDaemons"
#: Longest a snapshot is reused while the inputs `brew services list` reads stay
#: unchanged: a backstop for an input the fingerprint does not cover.
_REUSE_MAX = 600.0
#: ``(fingerprint, time.monotonic())`` of the brew run behind the cached
#: snapshot, or None.  Cleared by :func:`invalidate_brew_services`.
_reuse: tuple | None = None


_isinstance = _safe.safe_isinstance


_mapping_get = _safe.mapping_get


def _cache_store(**fields) -> None:
    """Write cache slots through a hostile *key* already in the table."""
    try:
        _cache.update(**fields)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        try:
            _cache.clear()
            _cache.update(**fields)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass


def _sh_answer(value) -> tuple:
    """Exact ``(rc, out, err)`` storage from a possibly-poisoned ``sh`` answer.

    The docker11/health11 answer-shape rule: this module does not own
    ``sh`` (tests and tooling patch it), and the bare ``rc, out, _ = sh(…)``
    unpack in :func:`_load` dispatched into the answer's *own* iteration — a
    tuple/list subclass whose ``__iter__`` raises, or a lying-``__class__``
    impostor over no real sequence storage.  Only ``TypeError`` /
    ``ValueError`` were caught, so a ``RuntimeError`` bomb raised out of
    ``_load`` and discarded the last-good snapshot: every brew row vanished
    from GET /api/brew/services where the keep-last-good tail should have
    answered.  Unbound base reads keep an honest answer inside a subclass
    wrapper intact; junk degrades to ``(None, None, None)``, which
    :func:`_plain_rc` reads as failure — never ``0``, and never the ``-1``
    vanished-spawn sentinel.
    """
    if type(value) is tuple:
        items = value
    elif _isinstance(value, tuple):
        try:
            items = tuple(tuple.__iter__(value))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return (None, None, None)
    elif _isinstance(value, list):
        try:
            items = tuple(list.__iter__(value))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return (None, None, None)
    else:
        return (None, None, None)
    if len(items) != 3:
        return (None, None, None)
    return items


_as_text = _safe.as_text


def _json_safe(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, max_depth=16, unknown="none", bool_coerce=True)


def _plain_rc(value):
    """Exact-type spawn rc for :func:`_load`'s success gate."""
    if _isinstance(value, bool):
        try:
            return int(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    if _isinstance(value, int):
        try:
            return int.__index__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    if _isinstance(value, float):
        try:
            return float.__float__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    return None


_capped_json_int = _safe.capped_json_int


def _copy_items(items) -> list[dict]:
    if not _isinstance(items, list):
        return []
    cleaned = []
    # Unbound base iteration: a primed list-subclass ``__iter__`` bomb cannot
    # cost the snapshot its real rows.
    try:
        rows = list.__iter__(items)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    for x in rows:
        if not _isinstance(x, dict):
            continue
        row = _json_safe(x)
        if _isinstance(row, dict):
            cleaned.append(row)
    return cleaned


class RealEmpty(list):
    """An empty answer that brew actually gave (no formula has a service)."""

    __slots__ = ()


def _real(items: list) -> list:
    """*items*, or :class:`RealEmpty` when brew's own answer is empty."""
    return items if items else RealEmpty()


def invalidate_brew_services() -> None:
    """Drop the snapshot after a start/stop so the next read is truthful."""
    global _disk_ok, _generation, _reuse
    with _lock:
        _generation += 1
        # _cache_store, not the bare ``_cache["t"] = 0.0`` assignments: a
        # malformed hash-shadowing str-subclass key planted in the module
        # cache raised out of the C-level insert compare and would otherwise
        # trigger HTTP 500 on POST /api/brew/services/{name}/action *after*
        # the start/stop had already run — this call sits outside its spawn
        # try.
        _cache_store(t=0.0, v=None)
        _disk_ok = False
        # The next read runs brew: launchd may not show the action's effect
        # yet, and a fingerprint taken then would match the old answer.
        _reuse = None


def _fresh() -> list[dict] | None:
    with _lock:
        # _mapping_get, not the bare subscripts: a hash-shadowing junk key in
        # the module cache can otherwise raise here and wipe every brew row
        # (the raise escaped into list_services' broad except). An unreadable
        # slot reads as "no snapshot" and re-loads instead.
        raw = _mapping_get(_cache, "v")
        stamp = _mapping_get(_cache, "t", 0.0)
        if raw is not None and _isinstance(stamp, (int, float)):
            try:
                stamp = float(stamp)
                # Finite check first: a malformed ``.inf`` stamp makes ``now -
                # stamp`` ``-inf``, which reads as *infinitely fresh* and
                # freezes the brew rows the panel shows for the life of the
                # process. ``float()`` of an over-cap int OverflowErrors, and
                # a non-numeric stamp TypeError'd the subtraction outright.
                # ``0 <=``: a wall clock stepped back after the publish made
                # the age negative, which read as fresh until it caught up.
                fresh = stamp == stamp and abs(stamp) != float("inf") and (
                    0 <= time.time() - stamp < _TTL
                )
            except _CONTROL_FLOW:
                raise
            except BaseException:
                fresh = False
            if fresh:
                # Copy: callers annotate the dicts they get back.  Only a
                # successful run publishes, so an empty hit is brew's answer.
                return _real(_copy_items(raw))
    return None


def _stale_memory() -> list[dict] | None:
    with _lock:
        raw = _mapping_get(_cache, "v")
        if raw is None:
            return None
        return _copy_items(raw)


def _read_disk_file() -> list[dict] | None:
    """On-disk snapshot, ignoring the post-invalidate gate."""
    try:
        parsed = safe_json_loads(
            read_text_capped(_DISK, _DISK_CAP), parse_int=_capped_json_int,
        )
    except (OSError, ValueError, RecursionError):
        # RecursionError: deeply-nested cache is not ValueError.
        return None
    if not _isinstance(parsed, list):
        return None
    items = [x for x in parsed if _isinstance(x, dict)]
    return items or None


def _read_disk() -> list[dict] | None:
    if not _disk_ok:
        return None
    items = _read_disk_file()
    return _copy_items(items) if items else None


def _write_disk(items: list[dict]) -> None:
    try:
        payload = json.dumps(
            items, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        try:
            if _DISK.exists() and _DISK.stat().st_size == len(payload):
                if _DISK.read_bytes() == payload:
                    return
        except OSError:
            pass
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        # Atomic: a crash mid-write can otherwise leave a half JSON that
        # _read_disk treated as "no cache", forcing every brew page to wait on
        # a live list.
        replace_bytes(_DISK, payload, fsync=False)
    except (OSError, TypeError, ValueError, RecursionError):
        # RecursionError: circular brew cache after parse is not ValueError;
        # GET /api/brew/services can otherwise trigger HTTP 500 the disk
        # write.
        pass


def _brew_env() -> dict[str, str]:
    return _brew_env_impl(ensure_path=False)


def _keep_last_good() -> list[dict] | None:
    """Last parsed snapshot, preferring memory then the on-disk copy.

    Disk is consulted even after invalidate(): a miss on the live command
    must not look like "zero services".  Happy-path SWR still uses
    `_read_disk()`, which honours `_disk_ok`.
    
    """
    stale = _stale_memory()
    if stale:
        return stale
    return _read_disk_file()


def _publish(items: list[dict], *, write_disk: bool, gen: int | None = None) -> list[dict]:
    global _disk_ok
    items = _copy_items(items)
    with _lock:
        if gen is not None and gen != _generation:
            # A start/stop invalidated while this load ran; publishing would
            # put the pre-action snapshot back and give it a fresh TTL.
            return items
        # Guarded write: a hash-shadowing junk key raised out of this
        # insert compare at the very end of a successful load, discarding
        # rows the spawn had already produced.
        _cache_store(t=time.time(), v=items)
        _disk_ok = True
    if write_disk:
        _write_disk(items)
    # Every publish is brew's answer or a non-empty last-good copy.
    return _real([dict(x) for x in items])


def _services_from_output(out) -> list[dict] | None:
    """Parsed brew-services JSON, or None when this is not a successful list."""
    if _isinstance(out, list):
        parsed = out
    else:
        text = _as_text(out).strip()
        if not text:
            return None
        try:
            parsed = safe_json_loads(text, parse_int=_capped_json_int)
        except (ValueError, RecursionError):
            return None
    if not _isinstance(parsed, list):
        return None
    # Unbound base iteration, like _copy_items: a stub that returned a
    # list-*subclass* whose ``__iter__`` raises can otherwise raise out of
    # _load and cost the whole fresh snapshot instead of nothing. In a try: a
    # list-liar stdout the descriptor refuses can otherwise TypeError out of
    # _load the same way; it reads as "not a successful list" so the last-good
    # snapshot survives.
    try:
        return [x for x in list.__iter__(parsed) if _isinstance(x, dict)]
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _brew_argv_patterns() -> tuple[str, str]:
    """pgrep -f regexes that match a live brew, not a mention of its path.

    Homebrew's wrapper execs ruby ``Library/Homebrew/brew.rb``, so a
    substring match on ``BREW`` both misses the lock holder and matches
    ``vim /opt/homebrew/bin/brew`` / ``cat …/brew``.
    """
    brew = re.escape(str(BREW))
    return (
        rf"^{brew}($| )",
        r"(^|/)ruby[0-9.]* .*Library/Homebrew/brew\.rb($| )",
    )


#: pgrep prints PIDs; a wedged child must not RSS-bomb the request thread.
_PGREP_CAP = 4096


def _brew_busy() -> bool:
    """True when another Homebrew process already holds the lock.

    `brew outdated` and `brew services list --json` then sit on flock
    until they hit our timeout, which is how the err log filled up.
    """
    for pattern in _brew_argv_patterns():
        try:
            proc = subprocess.run(
                ["/usr/bin/pgrep", "-f", pattern],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
                env=utf8_env(),
            )
            captured = getattr(proc, "stdout", None)
            if _isinstance(captured, (bytes, bytearray)):
                try:
                    # bytes() dispatches a subclass ``__bytes__`` bomb —
                    # RuntimeError from one escaped the except tuple
                    # below and raised out of _load via _brew_busy.
                    text = bytes(memoryview(captured))[:_PGREP_CAP]
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    text = b""
            elif _isinstance(captured, str):
                # Unbound base encode: a str-subclass ``.encode`` bomb
                # cannot fire.
                text = str.encode(captured, "utf-8", "replace")[:_PGREP_CAP]
            else:
                text = b""
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # Malformed ``\\ud800`` pattern UnicodeEncodeError is ValueError,
            # not OSError.
            continue
        # _plain_rc, not the bare ``proc.returncode == 0`` compare: the answer
        # object is not ours either, so an rc *subclass* whose ``__eq__``
        # raises (or a returncode attribute that raises at all) would fail on
        # this probe *outside* the spawn try above — a raw 500 on POST
        # /api/tools/updates/brew. Junk reads as "not busy" so the panel still
        # tries the command and reports brew's own answer.
        try:
            rc = _plain_rc(proc.returncode)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        if rc == 0 and bool(text.strip()):
            return True
    return False


def _stat_key(path) -> tuple | None:
    """``(mtime_ns, size, inode)`` of *path*, or None when it does not exist."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _dir_keys(path, keep=None) -> tuple:
    """``(name, stat key)`` of the entries in *path* (those *keep* accepts)."""
    try:
        with os.scandir(path) as entries:
            names = sorted(e.name for e in entries if keep is None or keep(e.name))
    except FileNotFoundError:
        return ()
    return tuple((name, _stat_key(os.path.join(path, name))) for name in names)


def _service_labels(items) -> frozenset[str] | None:
    """The launchd label in each item's plist path, or None if one has none."""
    labels = set()
    for item in items:
        path = dict.get(item, "file") if type(item) is dict else None
        if type(path) is not str or not path.endswith(".plist"):
            return None
        labels.add(os.path.basename(path)[: -len(".plist")])
    return frozenset(labels)


def _inputs_fingerprint(labels: frozenset[str]) -> tuple | None:
    """What `brew services list --json` reads, or None when that cannot be told.

    brew lists every installed formula with a service (``Cellar``/``opt``
    change on each install, upgrade and uninstall; the definitions come from
    the JSON API cache and from taps, which `brew update` refreshes), looks up
    each one's launchd job by label (pid, last exit status) and reads its
    plists in ~/Library/LaunchAgents and /Library/LaunchDaemons.  *labels* are
    the ones in the previous answer; every ``sh.brew.*``/``homebrew.*`` job and
    plist is watched as well.  The launchd rows come from a fresh `launchctl
    list`, so a reused answer is as current as a brew run would have been.
    Reading all of it costs one `launchctl list` and about 0.7 ms; brew costs
    about 1.7 s of CPU.  A failed or empty listing gives None, and so does
    ``SERVERHUB_NO_BREW_REUSE``.
    """
    if os.environ.get("SERVERHUB_NO_BREW_REUSE"):
        return None
    try:
        prefix = Path(BREW).parent.parent
        repo = Path(os.path.realpath(BREW)).parent.parent
        api = os.path.join(
            os.environ.get("HOMEBREW_CACHE")
            or os.path.expanduser("~/Library/Caches/Homebrew"),
            "api",
        )
        agents = str(AGENTS_DIR)
        names = {label + ".plist" for label in labels}
        files = (
            _stat_key(prefix / "Cellar"),
            _stat_key(prefix / "opt"),
            _stat_key(repo / ".git" / "FETCH_HEAD"),
            _stat_key(repo / ".git" / "HEAD"),
            tuple(
                (path, _stat_key(path))
                for path in sorted(glob.glob(
                    str(repo / "Library" / "Taps" / "*" / "*" / ".git" / "FETCH_HEAD"),
                ))
            ),
            _dir_keys(api),
            _dir_keys(os.path.join(api, "internal")),
            _stat_key(agents),
            _dir_keys(
                agents,
                lambda name: name in names or name.startswith(_LABEL_PREFIXES),
            ),
            _stat_key(_ROOT_AGENTS_DIR),
        )
        from hub.launchd_cache import listing

        jobs = listing(force=True).jobs
        if not jobs:
            return None
        rows = tuple(sorted(
            (label, pid, status)
            for label, (pid, status) in jobs.items()
            if label in labels or label.startswith(_LABEL_PREFIXES)
        ))
        return (str(prefix), files, rows)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _answer_agrees(items, rows) -> bool:
    """True when a brew answer may be reused while *rows* stay the same.

    brew finds jobs in the ``gui/`` and the ``user/`` launchd domains, but this
    process's `launchctl list` shows only its own.  So every service must look
    the same in both: listed when brew says it is loaded (any status but
    ``none``), with a pid when brew says ``started``.  At least one must be
    loaded, as proof the listing sees brew's domain.  Comparing against rows
    taken before the run also catches a change while brew ran, and a loaded
    service under a custom label nobody watched yet.
    """
    try:
        pids = {label: pid for label, pid, _status in rows}
        any_loaded = False
        for item in items:
            name = dict.get(item, "name")
            status = dict.get(item, "status")
            path = dict.get(item, "file")
            if type(name) is not str or type(status) is not str:
                return False
            if type(path) is not str or not path.endswith(".plist"):
                return False
            label = os.path.basename(path)[: -len(".plist")]
            found = [
                pids[c] for c in {label, "sh.brew." + name, "homebrew.mxcl." + name}
                if c in pids
            ]
            loaded = status != "none"
            if loaded != bool(found):
                return False
            if (status == "started") != any(pid.isdigit() for pid in found):
                return False
            any_loaded = any_loaded or loaded
        return any_loaded
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _load(*, reuse: bool = True) -> list[dict]:
    global _reuse
    with _lock:
        gen = _generation
        token = _reuse
    held = _stale_memory()
    try:
        labels = _service_labels(held or ())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        labels = None
    fingerprint = None if labels is None else _inputs_fingerprint(labels)
    if (
        reuse
        and held
        and fingerprint is not None
        and token is not None
        and token[0] == fingerprint
        and time.monotonic() - token[1] < _REUSE_MAX
    ):
        # Nothing brew reads has changed since it produced this snapshot, so
        # it is still brew's answer: skip the run and its two lock probes.
        # The disk copy already holds these items.
        return _publish(held, write_disk=False, gen=gen)
    if _brew_busy():
        kept = _keep_last_good()
        if kept is not None:
            return _publish(kept, write_disk=False, gen=gen)
        # Do not cache emptiness: that made every brew row vanish for `_TTL`
        # after invalidate + a still-held Homebrew lock.
        return []
    try:
        answer = sh(
            [BREW, "services", "list", "--json"], timeout=20, env=_brew_env(),
        )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A malformed spawn result (wrong-arity/non-iterable stub tuple) can
        # otherwise raise out of the unpack and wipe the last-good snapshot;
        # it must degrade to the keep-last-good tail like any other failure.
        answer = None
    # _sh_answer, not a bare unpack in a two-exception try: a tuple-subclass
    # ``__iter__`` bomb raises RuntimeError, which escaped the old
    # (TypeError, ValueError) tuple and discarded the last-good snapshot —
    # every brew row vanished from GET /api/brew/services.  The unbound
    # read also keeps an *honest* answer riding inside such a wrapper.
    rc, out, _err = _sh_answer(answer)
    if _plain_rc(rc) == 0:
        items = _services_from_output(out)
        if items is not None:
            published = _publish(items, write_disk=True, gen=gen)
            fresh = None
            if fingerprint is not None and _answer_agrees(items, fingerprint[-1]):
                # Taken before the run: a change while brew ran makes the next
                # fingerprint differ, so the next load runs brew again.
                fresh = (fingerprint, time.monotonic())
            with _lock:
                if gen == _generation:
                    _reuse = fresh
            return published
    # Timeout, brew crash, or unparseable JSON: keep the last good
    # snapshot and refresh its TTL so stale-while-revalidate does not
    # immediately re-enter `_load` and reprint the same timeout.
    kept = _keep_last_good()
    if kept is not None:
        return _publish(kept, write_disk=True, gen=gen)
    return []


def _kick_refresh() -> None:
    """One background reload; overlapping callers share it."""
    global _bg_running
    with _bg_lock:
        if _bg_running:
            return
        _bg_running = True

    def run() -> None:
        global _bg_running
        try:
            with _refresh_lock:
                if _fresh() is None:
                    _load()
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
        finally:
            with _bg_lock:
                _bg_running = False

    try:
        threading.Thread(target=run, daemon=True, name="brew-services-swr").start()
    except RuntimeError:
        with _bg_lock:
            _bg_running = False


def brew_services(force: bool = False) -> list[dict]:
    """Parsed `brew services list --json`, cached for a few seconds."""
    if not force:
        hit = _fresh()
        if hit is not None:
            return hit
        stale = _stale_memory()
        if stale is not None:
            _kick_refresh()
            # Memory is only ever set by a publish, so an empty one is brew's.
            return _real(stale)
        disk = _read_disk()
        if disk is not None:
            with _lock:
                _cache_store(t=0.0, v=disk)
            _kick_refresh()
            return [dict(x) for x in disk]

    with _refresh_lock:
        # A concurrent caller may have refreshed while this one waited; reuse
        # that result rather than paying for a second subprocess.
        if not force:
            hit = _fresh()
            if hit is not None:
                return hit
        # force means a brew run, even when its inputs look unchanged.
        return _load(reuse=not force)


#: Callers (brew_svc, autostart_svc, health_svc) import this name.  Keep both
#: spellings exported so neither side of the rename can break the panel: a
#: missing symbol here is an ImportError at module load, which takes down every
#: route, not just the one that wanted brew state.
brew_services_list = brew_services
