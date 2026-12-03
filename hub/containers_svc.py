"""Container / image / volume / network / compose management."""
from __future__ import annotations

import json
import math
import os
import re
import signal
import subprocess
import threading
import time
from pathlib import Path

from fastapi import HTTPException

from hub import cli_args, docker_api
from hub.config import cfg, maintenance_env, override
from hub.errors import api_error, soft_fail
from hub.docker_cli import (
    _as_text, _isa, _jsonable, cli_on_disk, docker, docker_json, engine_up,
    inspect_object, looks_cli_vanished, looks_engine_down, parse_int_capped,
    redact_env,
)
from hub.paths import DATA_DIR, DOCKER, user_home
from hub.host_address import resolve_value
from hub.secure_io import replace_bytes
from hub.status import invalidate_status
from hub.util import iter_capped_lines, read_text_capped, run_capped, safe_json_loads, strftime_now, ttl_memo, utf8_env

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

# long-running compose / pull jobs (reuse pattern of maintenance)
_cjobs: dict = {}
_cjobs_lock = threading.Lock()

#: Ceiling for a single compose/pull command.  Jobs hold a global mutex (only one
#: container job runs at a time), so a command that never returns would lock the
#: whole subsystem until the panel restarts.
JOB_CMD_TIMEOUT = 1800
#: Cap the retained log so a chatty pull cannot grow a job dict without bound.
JOB_LOG_MAX_LINES = 1000
JOB_LOG_TRIM_LINES = 200
#: Byte-denominated caps beside the line trim above: one enormous line (or a
#: thousand near-cap ones) must not balloon the job dict either.  Same shape
#: as hub/jobs.LOG_LINE_CAP / LOG_TOTAL_CAP.
JOB_LOG_LINE_CAP = 4096
JOB_LOG_TOTAL_CAP = 512 * 1024
#: Cap the number of retained jobs.  Job ids embed a timestamp
#: (``stack-<id>-<action>-<epoch>``), so every run used to add a permanent entry
#: holding up to JOB_LOG_MAX_LINES lines; a panel left running for weeks grew
#: until restart.  The UI only ever shows recent jobs, so old ones are dropped.
JOB_HISTORY_MAX = 40


def _job_epoch() -> int:
    """Finite unix timestamp. Leftover ``time.time() = inf`` OverflowError'd job ids."""
    try:
        return int(time.time())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return 0


def _isinst(value, types) -> bool:
    """``isinstance`` that a leftover ``__class__`` bomb cannot 500 through.

    Alias of docker_cli._isa so compose9 unit pins and docker9 listing
    gates share one fail-closed helper.
    """
    return _isa(value, types)


def _job_scalar(value):
    """A job-row scalar (``rc`` / ``started`` / ``finished``) scrubbed for JSON.

    These fields are echoed to clients through ``_jsonable``, whose entry
    ``_isinst(value, bool)`` reads a leftover value's ``__class__`` on the
    real-type miss — so a poisoned scalar whose ``__class__`` is a raising
    property 500'd GET /api/stacks (via ``job_public``) and
    GET /api/stacks/jobs/{id}.  Laundering each field on its own degrades the
    one bomb to ``None`` (the field drops) while its sibling fields survive.
    """
    try:
        _isinst(value, str)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    try:
        cleaned = _jsonable(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    # ClassBomb (raising ``__class__``) jsonable-falls to ``''``; a job
    # scalar that is not an exact str must drop to None so GET /api/stacks
    # drops one field instead of echoing a leftover empty string.
    if cleaned == "" and type(value) is not str:
        return None
    return cleaned


def _log_text(value) -> str:
    """One job-log line as JSON-safe text; a ``__class__`` bomb drops to ''.

    ``_as_text``'s entry ``_isinst(value, (bytes, bytearray))`` reads the
    operand's ``__class__`` on the real-type miss, so a leftover log line whose
    ``__class__`` is a raising property 500'd the log join on
    GET /api/stacks/jobs/{id}.
    """
    try:
        _isinst(value, str)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    try:
        return _as_text(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


def _plain_job(value) -> dict | None:
    """A ``_cjobs`` / config-stack row as a plain ``dict``, or None.

    Rows this module writes are already plain (the AST test pins the two
    writers), but the store outlives requests and a leftover dict-*subclass*
    row (passes the isinstance gate, then ``.get()`` raises) used to 500
    GET /api/stacks and GET /api/stacks/jobs/{id} — and raise inside the
    single-runner mutex scan — until the panel restarted.  ``dict()`` copies
    through the C-level storage, so an overridden method cannot fire; a
    subclass whose copy itself raises is junk and drops.  Same guard as
    hub.jobs._plain_dict.

    The KEYS are laundered too, not just the mapping type: one str-*subclass*
    key anywhere in the row makes every later ``row.get("field")`` fall off
    CPython's exact-str fast path onto generic comparison, and when the
    poisoned key's hash collides with the looked-up field name the reflected
    operand hands the subclass ``__eq__`` priority — a ``__eq__`` bomb riding
    a ``stacks:`` row's key used to raise out of ``_stack_paths``'s
    ``s.get("id")`` / ``s.get("path")`` and 500 GET /api/stacks, GET/PUT
    /api/compose/{id}, POST /api/compose/{id}/validate and every stack-job
    start (the docker7 unbound-``dict.get`` guard covered the cfg *root*,
    not a key inside a row).  ``str.__str__`` copies through the C storage,
    so laundering cannot itself detonate; non-str keys drop — no reader
    ever looks a row up by one.

    The entry gate is ``_isa``, not a bare isinstance: ``isinstance``
    consults ``value.__class__`` when the exact-type check misses, so a
    leftover row whose ``__class__`` is a *raising property* used to
    detonate the gate itself and 500 GET /api/stacks,
    GET /api/stacks/jobs/{id} and — through the single-runner mutex scan —
    POST /api/stacks/{id}/run (the nas8 / catalog10 rule).
    """
    if not _isa(value, dict):
        return None
    if type(value) is not dict:
        try:
            value = dict(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    # Iterating a plain dict's keys never dispatches into a subclass, so
    # this probe cannot raise; the common all-exact-str row returns as-is.
    if all(type(k) is str for k in value):
        return value
    out = {}
    for k, v in value.items():
        if type(k) is str:
            out[k] = v
        elif _isa(k, str):
            # _isa: a ``__class__``-property-bomb KEY blew the bare gate.
            # str.__str__ TypeErrors on a lying-``__class__`` impostor and
            # the junk key drops like any other non-str.
            try:
                out[str.__str__(k)] = v
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
    return out


def _truthy(value) -> bool:
    """``bool(value)`` that survives a leftover ``__bool__`` bomb.

    Fails closed to False: a bomb row is junk, not a live job, so treating
    it as "running" would wedge the single-runner mutex forever (the
    hub.jobs._truthy rule).
    """
    try:
        return bool(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _plain_text(value) -> str | None:
    """A ``_cjobs`` string field as an *exact* ``str``, or None.

    The isinstance gates on the job scans stop non-str junk, but a leftover
    str-*subclass* field in a poisoned row passes them and detonates on the
    first operator that consults the subclass: ``==`` used to raise out of
    the ``stack_job_log`` fallback scan (the reflected operand gives the
    subclass ``__eq__`` priority even when the plain str is on the left),
    ``bool()`` (``__len__``) out of the ``latest_stack_jobs`` truthiness
    check, and ``hash()`` out of its ``by[sid]`` insert — each one a 500 on
    GET /api/stacks or GET /api/stacks/jobs/{id} until the panel restarted.
    ``str.__str__`` copies through the C-level storage, so an override
    cannot fire (the docker_cli._jsonable unbound convention).

    ``_isa`` on the subclass gate: a leftover field whose ``__class__`` is
    a raising property used to detonate the bare isinstance and 500 the
    job scans this helper exists to protect (the nas8 rule).  A lying
    ``__class__`` impostor TypeErrors the unbound copy and drops to None.
    """
    if type(value) is str:
        return value
    if _isa(value, str):
        try:
            return str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    return None


def _row_running(value) -> bool:
    """Whether a (possibly junk) ``_cjobs`` row counts as a live job."""
    row = _plain_job(value)
    if row is None:
        return False
    return _truthy(row.get("running"))


def _evict_old_jobs() -> None:
    """Drop the oldest finished jobs until the store fits JOB_HISTORY_MAX.

    Running jobs are never evicted: their ``run()`` thread holds a reference to
    the dict and still writes into it, and callers poll them by id.  Insertion
    order is creation order (dicts preserve it), so the oldest finished job is
    simply the first non-running key.

    Caller must hold ``_cjobs_lock``.
    """
    if len(_cjobs) <= JOB_HISTORY_MAX:
        return
    for key in [k for k, v in _cjobs.items() if not _row_running(v)]:
        if len(_cjobs) <= JOB_HISTORY_MAX:
            break
        _cjobs.pop(key, None)


def _register_job(tid: str, *, stack_id: str, action: str) -> dict:
    """The one way to add a job.  Enforces the mutex and the history cap.

    Every call site used to inline ``_cjobs[tid] = {...}`` under the lock, which
    meant a new call site could silently reopen the leak.  An AST test forbids
    subscript writes to ``_cjobs`` outside this module's two helpers.

    Returns the live job dict (the ``run()`` thread mutates it in place).
    """
    tid = tid if _isinst(tid, str) else str(tid)
    stack_id = stack_id if _isinst(stack_id, str) else ""
    action = action if _isinst(action, str) else str(action or "")
    with _cjobs_lock:
        # _row_running, not a bare ``j.get("running")``: a leftover
        # dict-subclass row (or a __bool__-bomb value) used to 500 every
        # job-starting route through this mutex scan.
        if any(_row_running(j) for j in _cjobs.values()):
            raise api_error("container.job_running")
        _cjobs[tid] = {
            "running": True,
            "rc": None,
            "log": [],
            "started": strftime_now("%H:%M:%S"),
            "finished": None,
            "stack_id": stack_id,
            "action": action,
        }
        _evict_old_jobs()
        return _cjobs[tid]


def _stream_job_command(cmd: list[str], j: dict, *, cwd=None, env=None,
                        timeout: int = JOB_CMD_TIMEOUT) -> int:
    """Run *cmd*, stream its output into ``j["log"]``, and always reap it.

    ``for line in p.stdout`` blocks until the child writes or closes the
    pipe, so an in-loop deadline check alone only fires while output keeps
    flowing — a child that hangs *silently* (a wedged daemon socket, a pull
    stalled before its first byte) blocked the read loop forever, and with it
    the one-job-at-a-time mutex for the whole subsystem.  The deadline is
    therefore enforced by an independent watchdog timer that kills the
    process group (same executor shape as hub/jobs.run_watchdog), which
    closes the pipe and releases the reader.  The child is started in its own
    session so a stuck ``docker compose`` takes its descendants down with it.

    Output is bounded three ways: the existing line-count trim, a per-line
    character cap (``iter_capped_lines`` — one giant line would otherwise be
    buffered whole before the trim could see it), and a total-characters cap.

    Returns the exit status, or 124 when the deadline was hit.
    """
    timed_out = threading.Event()
    argv = cli_args.as_argv(cmd)
    if argv is None:
        j["log"].append("!! invalid argv")
        return -1
    try:
        p = subprocess.Popen(
            argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            # errors="replace": binary junk in CLI output must not kill the read.
            text=True, errors="replace", env=utf8_env(env), start_new_session=True,
        )
    except FileNotFoundError as exc:
        # The command's own binary is gone — vanished between the job's entry
        # gate and this spawn.  Flag the job dict (internal only: job_public /
        # stack_job_log never surface it) so _classify_job_failure can map the
        # failure to the coded engine-down state instead of leaving only the
        # raw locale-dependent strerror in the log.  The filename check keeps
        # a vanished *cwd* — also ENOENT — out of the flag: that is a missing
        # stack directory, not a missing docker CLI.
        j["log"].append(f"!! error: {_as_text(exc)}")
        if getattr(exc, "filename", None) == argv[0]:
            j["cli_missing"] = True
        return -1
    except (OSError, ValueError, TypeError) as exc:
        # Leftover ``\\ud800`` env/cwd UnicodeEncodeError is ValueError, not OSError.
        j["log"].append(f"!! error: {_as_text(exc)}")
        return -1

    with p:
        def _reap():
            # Signal the process group: killing only the docker CLI would
            # leave its children holding the pipe open.
            for sig, grace in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
                if p.poll() is not None:
                    return
                try:
                    os.killpg(os.getpgid(p.pid), sig)
                except (ProcessLookupError, PermissionError):
                    return
                try:
                    p.wait(timeout=grace)
                    return
                except subprocess.TimeoutExpired:
                    continue

        def _on_deadline():
            if p.poll() is None:
                timed_out.set()
                j["log"].append(f"!! timeout after {timeout}s - terminating")
                _reap()

        watchdog = threading.Timer(timeout, _on_deadline)
        watchdog.daemon = True
        watchdog.start()
        try:
            assert p.stdout is not None
            total = sum(len(x) for x in j["log"])
            for line in iter_capped_lines(p.stdout, JOB_LOG_LINE_CAP):
                j["log"].append(line)
                total += len(line)
                if len(j["log"]) > JOB_LOG_MAX_LINES:
                    del j["log"][:JOB_LOG_TRIM_LINES]
                    total = sum(len(x) for x in j["log"])
                while total > JOB_LOG_TOTAL_CAP and len(j["log"]) > 1:
                    total -= len(j["log"].pop(0))
        finally:
            watchdog.cancel()
            # stdout EOF usually means the child is done, but it may not have
            # been reaped yet. Killing the group immediately is a SIGTERM race
            # (rc -15) against a just-finished ``echo`` — leftover flake in
            # test_leftover_surrogate_env_is_not_500 on loaded CI. Wait first;
            # only reap if it is actually still running.
            if p.poll() is None:
                try:
                    p.wait(timeout=2)
                    # After stdout EOF the child is usually exiting; this wait
                    # is the reap, not a second blocking read of the pipe.
                except subprocess.TimeoutExpired:
                    _reap()
        return 124 if timed_out.is_set() else (p.returncode if p.returncode is not None else -1)


#: How much of a failed job's log tail the engine-down classifier reads.
#: The daemon-unreachable line is what the CLI printed last before exiting,
#: so a short window is enough -- and a container's own (attacker-writable)
#: log lines scrolled hundreds of entries earlier cannot reach the matcher.
_JOB_CLASSIFY_TAIL = 20


def _classify_job_failure(j: dict) -> None:
    """Stamp a failed compose/pull job with the coded reason it failed.

    A stack up/down/pull job that failed because the daemon socket was gone
    used to finish as a bare non-zero ``rc`` with the raw untranslated CLI
    error buried in the log -- the SPA rendered "!! failed exit 1" plus daemon
    stderr and pointed away from the real remedy (start the engine).  The job
    dict gains ``code: container.engine_down`` (surfaced by ``stack_job_log``
    and ``job_public``) plus one coded log line, on the same two conditions as
    every other classifier in this sweep: the failure output must *look* like
    the daemon is unreachable, and a forced ``engine_up`` probe must confirm
    it.  The probe is forced because the memoised answer has a 5s TTL, and
    the seconds right after the engine stops are exactly when a stale "up"
    would misclassify this.  Healthy jobs never reach here, so the success
    path stays probe-free.
    """
    raw_log = j.get("log") if _isinst(j.get("log"), list) else []
    tail = "\n".join(_as_text(x) for x in raw_log[-_JOB_CLASSIFY_TAIL:])
    # ``cli_missing``: the docker CLI itself could not be spawned (vanished
    # mid-job — see _stream_job_command).  Same operator-facing state as the
    # dead socket, and the forced probe below still rules: it cannot answer
    # "up" while the CLI is gone, so a job whose output merely reads like
    # either pattern with a healthy engine keeps its raw failure.
    if not (looks_engine_down(tail) or j.get("cli_missing")):
        return
    if engine_up(force=True):
        return
    fail = soft_fail("container.engine_down")
    j["code"] = fail["code"]
    if _isinst(j.get("log"), list):
        j["log"].append(f"!! {fail['message']} ({fail['code']})")


UPDATE_STATUS_PATH = DATA_DIR / "docker-update-status.json"
#: Leftover multi-MB docker-update-status.json used to OOM GET /api/containers.
_UPDATE_STATUS_CAP = 256 * 1024

# docker stats --no-stream is ~2s; cache aggressively for snappy UI.
# Containers page polls every 20s. A 5s list / 15s stats window missed on
# every sit tick (list ~470ms, stats ~2.1s). 22s / 25s lets the poll hit.
_LIST_TTL = 22.0
_STATS_TTL = 25.0


#: Both reads go through ``ttl_memo`` rather than a hand-rolled TTL dict.
#:
#: The dicts these replace checked the cache, released the lock, and only then ran
#: the command -- which is correct only while callers arrive one at a time.  They do
#: not: the panel polls, the menu-bar client polls, and a browser refresh adds a
#: third reader, all landing within milliseconds.  Measured with four concurrent
#: readers on a cold cache: four `docker ps`, four `docker inspect` and four
#: `docker stats`, where one of each would have served all of them -- and
#: `docker stats --no-stream` is the ~2s call, so that is four of those queued on the
#: daemon at once.  ``ttl_memo`` holds the refresh lock across the computation, so
#: the readers that arrive second join the first one's result.
@ttl_memo(_LIST_TTL)
def _container_list_cached() -> tuple[bool, list]:
    return _build_container_list()


@ttl_memo(_STATS_TTL)
def _stats_cached() -> dict:
    """Stats for whatever is currently running.

    Deliberately zero-argument.  Keying this by the running-name tuple would look
    tidier but would buy nothing: every caller wants the current set, so a second
    key can only ever be a set that is already out of date.  One entry on a 15s
    TTL is also exactly what the dict this replaces did.
    """
    # The laundered view, not the raw memo: a leftover planted in the list
    # store used to detonate this unpack (and the ``i["id"]`` subscript on a
    # poisoned row) inside the stats refresh itself — a raw 500 on
    # GET /api/containers one seam past the listing's own guard.
    engine_ok, items = _cached_list_view()
    if not engine_ok:
        return {}
    return _fetch_stats([i.get("id") for i in items if i.get("raw_state") == "running"])


def invalidate_container_lists():
    _container_list_cached.invalidate()
    _stats_cached.invalidate()


def _listing_pair(pair) -> tuple[bool, list] | None:
    """The listing memo's ``(engine-up, rows)`` as plain data, or None if junk.

    ``type(pair) is tuple`` / ``type(flag) is bool`` exact checks, the
    ``_cache_view`` convention: a tuple *subclass* whose ``__getitem__`` /
    ``__iter__`` raises, and a ``__bool__``-bomb flag, are junk — not
    evidence of engine state or of containers.  Rows are re-founded through
    ``_plain_job`` (C-level dict copy, laundered keys) and ``_jsonable``
    (JSON-safe values), so a poisoned row costs itself, not the listing.
    """
    if type(pair) is not tuple or len(pair) != 2:
        return None
    flag, rows = pair
    if type(flag) is not bool:
        return None
    if type(rows) is not list:
        if not _isa(rows, list):
            return None
        try:
            # list() through the C storage: a list-subclass ``__iter__``
            # bomb cannot fire past the gate.
            rows = list(rows)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    out = []
    for row in rows:
        row = _plain_job(row)
        if row is None:
            continue
        cleaned = _jsonable(row)
        if _isa(cleaned, dict):
            out.append(cleaned)
    return flag, out


def _cached_list_view() -> tuple[bool, list]:
    """``_container_list_cached()`` with a leftover in the memo store defused.

    ``ttl_memo``'s cache dict is a module-lifetime store that outlives every
    request (the docker11 ``_engine_cache`` class), and its answer went out
    to a bare ``flag, rows = …`` unpack plus per-row ``dict(x)`` copies: a
    leftover planted in the store — a junk stamp that detonates the
    freshness probe, a non-tuple hit, a 2-tuple whose value is a scalar, a
    ``__class__``-property-bomb row, a ``__bool__``-bomb flag — used to 500
    GET /api/containers and GET /api/stacks until the TTL lapsed.  Junk is
    evicted (``invalidate`` never compares keys, the health11 rule) and the
    probe re-runs once; junk that survives eviction reads as engine-unknown
    — the same coded ``engine_up: False`` answer as a stopped engine, never
    a raw 500.
    """
    for attempt in (0, 1):
        try:
            pair = _container_list_cached()
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A poisoned KEY detonates inside the memo's own cache.get on
            # hash collision; the raise carries no listing.
            pair = None
        view = _listing_pair(pair)
        if view is not None:
            return view
        if attempt == 0:
            try:
                _container_list_cached.invalidate()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return False, []
    return False, []


def _cached_stats_view() -> dict:
    """``_stats_cached()`` with a leftover in the memo store defused.

    Same store class and same eviction as :func:`_cached_list_view`; junk
    that survives eviction reads as "no stats" — rows list without their
    cpu/mem columns instead of a raw 500 on GET /api/containers.
    """
    for attempt in (0, 1):
        try:
            raw = _stats_cached()
        except _CONTROL_FLOW:
            raise
        except BaseException:
            raw = None
        row = _plain_job(raw)
        if row is not None:
            cleaned = _jsonable(row)
            if _isa(cleaned, dict):
                return cleaned
        if attempt == 0:
            try:
                _stats_cached.invalidate()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return {}
    return {}


def _load_update_status() -> dict:
    try:
        # Path.exists() re-raises EIO/ESTALE; that used to 500 GET /api/containers.
        if not UPDATE_STATUS_PATH.exists():
            return {}
        # parse_int_capped: a leftover >4300-digit number made ``json.loads``
        # itself raise ValueError (not JSONDecodeError), so this whole read
        # fell to {} and the next _save_update_status silently wiped every
        # other image's journal entry.  The hook loads the huge literal as
        # None and the siblings survive.
        data = safe_json_loads(
            read_text_capped(UPDATE_STATUS_PATH, _UPDATE_STATUS_CAP),
            parse_int=parse_int_capped,
        )
        if not _isinst(data, dict):
            return {}
        cleaned = _jsonable(data)
        return cleaned if _isinst(cleaned, dict) else {}
    except (OSError, TypeError, ValueError, RecursionError):
        # RecursionError: leftover deeply-nested update status is not ValueError.
        return {}


def _save_update_status(data: dict) -> None:
    payload = _jsonable(data) if _isinst(data, dict) else {}
    if not _isinst(payload, dict):
        payload = {}
    try:
        encoded = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
        try:
            if UPDATE_STATUS_PATH.is_file() and UPDATE_STATUS_PATH.read_bytes() == encoded:
                return
        except OSError:
            pass
        UPDATE_STATUS_PATH.parent.mkdir(exist_ok=True)
        replace_bytes(UPDATE_STATUS_PATH, encoded, fsync=False)
    except (OSError, TypeError, ValueError, OverflowError, RecursionError):
        # RecursionError: leftover nested update status after _jsonable is not
        # OSError; a leftover file occupying the parent used to 500 docker check.
        pass


def _field_text(value, fallback: str = "") -> str:
    """JSON-safe display string for a leftover YAML field.

    ``name: .inf``, ``group: 2026-08-19``, ``!!binary`` and a ``!!set`` each
    used to leak into GET /api/containers and /api/stacks.

    Every rank gate is ``_isa``, not a bare isinstance: a leftover stack
    field whose ``__class__`` is a raising property used to detonate the
    first gate below and 500 GET /api/stacks and POST /api/stacks/{id}/run
    ahead of every scrub in this funnel (the nas8 rule).
    """
    if value is None or type(value) is bool:
        return fallback
    if _isa(value, float):
        if type(value) is not float:
            try:
                # Base coercion to an exact float: a leftover float-subclass
                # ``__eq__``/``__ne__``/``__float__`` bomb in a stack id/name/group
                # used to blow the NaN/inf probes below and 500 GET /api/stacks
                # and GET /api/compose/{id} (the docker_cli._jsonable convention).
                value = float.__float__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return fallback
        if value != value or value in (float("inf"), float("-inf")):
            return fallback
        return str(value)
    if _isa(value, int):
        if type(value) is not int:
            try:
                # Base coercion to an exact int: an int-subclass ``__str__``
                # / ``__index__`` bomb used to blow the digit-cap probe below
                # (only ValueError was caught) and 500 the same routes.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return fallback
        try:
            return str(value)
        except ValueError:
            # Past CPython's int->str digit cap ``str()`` is itself the
            # conversion that fails.  YAML hex/octal ints load *uncapped*
            # (``int(x, 16)`` is a power-of-two base), so a leftover
            # ``name: 0xfff…`` in services.yaml stacks/overrides used to
            # raise here and 500 GET /api/stacks, GET /api/containers and
            # GET /api/compose/{id}.
            return fallback
    if _isa(value, str):
        text = value
    elif _isa(value, (bytes, bytearray)):
        try:
            # Unbound base decode: a leftover bytes-subclass ``.decode`` bomb
            # in a stack/override field used to 500 GET /api/stacks here.
            # The try is for a *lying* ``__class__`` (claims bytes, is not):
            # the unbound call TypeErrors and the impostor falls back.
            base = bytes if _isa(value, bytes) else bytearray
            text = base.decode(value, "utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return fallback
    elif _isa(value, (dict, list, tuple, set, frozenset)):
        return fallback
    else:
        try:
            text = str(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return fallback
    # Exact-str copy through the C storage: ``str()`` of a subclass whose
    # ``__str__`` returns self keeps the subclass (and the str branch above
    # never converted at all), so a bound ``.encode`` / ``__len__`` bomb in
    #     a leftover stack id/name used to detonate on the two lines below and
    # 500 GET /api/stacks (the docker6 _plain_text convention).  The try is
    # for a lying-``__class__`` str impostor: the unbound copy TypeErrors
    # on a value that only *claims* to be a str, which used to 500 the same
    # routes one line past the gate it lied to.
    try:
        text = str.__str__(text)
        if not text:
            return fallback
        return text.encode("utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return fallback


def _optional_text(value) -> str | None:
    text = _field_text(value, "")
    return text or None


def _str_list(raw) -> list[str]:
    """Stack ``containers:`` as strings.  ``.inf`` / a scalar leftover must not 500.

    ``_isa`` gates: a ``containers:`` value (or item) whose ``__class__`` is
    a raising property used to detonate the bare isinstance and 500
    GET /api/stacks (the nas8 rule).
    """
    if not _isa(raw, list):
        return []
    try:
        # list() through the C storage: a leftover list-subclass whose
        # ``__iter__`` raises used to 500 GET /api/stacks past the gate.
        rows = list(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    out = []
    for n in rows:
        if not _isa(n, str):
            continue
        # _field_text, not a raw ``not n`` truthiness probe: a str-subclass
        # item whose ``__len__`` raised used to 500 the same routes.
        text = _field_text(n)
        if text:
            out.append(text)
    return out


def _parse_k8s_name(name: str) -> dict | None:
    """Kubernetes/dockershim container name → readable parts.

    Format: k8s_<container>_<pod>_<namespace>_<pod-uid>_<restart>
    The `k8s_POD_...` variant is the pause/sandbox container for a pod.
    """
    if not name.startswith("k8s_"):
        return None
    parts = name.split("_")
    if len(parts) < 6:
        return None
    container, pod, namespace, restart = parts[1], parts[2], parts[3], parts[-1]
    sandbox = container == "POD"
    return {
        "container": container,
        "pod": pod,
        "namespace": namespace,
        "restart": restart,
        "sandbox": sandbox,
        # app role = pod name without the replicaset/pod hash suffixes
        "app": re.sub(r"-[0-9a-f]{6,10}(-[0-9a-z]{5})?$", "", pod) or pod,
    }


def _friendly_container(name: str, ov: dict) -> dict:
    """Compute display_name / subtitle / grouping for a raw container name."""
    display = _field_text(ov.get("name"))
    if display:
        return {"display_name": display, "subtitle": None, "k8s": None,
                "system": False, "sandbox": False}
    k = _parse_k8s_name(name)
    if not k:
        return {"display_name": name, "subtitle": None, "k8s": None,
                "system": False, "sandbox": False}
    if k["sandbox"]:
        display = f"{k['app']} (pause)"
    else:
        display = k["container"]
    return {
        "display_name": display,
        "subtitle": f"{k['pod']} · {k['namespace']}",
        "k8s": k,
        "system": True,
        "sandbox": k["sandbox"],
    }


def _inspect(names: list[str]) -> tuple[int, str, str]:
    """``(rc, text, err)`` of ``docker inspect <names>``, from the socket if it can.

    ``docker inspect`` prints exactly the documents the engine API hands over,
    so hub/docker_api.py reads them directly: no spawn, where the CLI costs
    about 33 ms of child CPU and 35 ms of wall time for four containers.  The
    answer is handed back as the CLI's own JSON text so the guarded decode
    below -- the digit cap, the shape checks -- stays the only one.  Anything
    the socket cannot answer falls through to the spawn.
    """
    try:
        docs = docker_api.inspect_containers(names, timeout=15)
        if docs is not None:
            return 0, json.dumps(docs, allow_nan=False), ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    return docker("inspect", *names, timeout=15)


def _build_container_list() -> tuple[bool, list]:
    """ps + inspect (no stats). ~50–100ms typical."""
    if not engine_up():
        return False, []
    rc, out, err = docker(
        "ps", "-a",
        "--format",
        "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t"
        '{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.service"}}\t{{.Size}}',
        timeout=12,
    )
    items = []
    if rc != 0:
        return True, items
    for line in _as_text(out).splitlines():
        p = line.split("\t")
        if len(p) < 6:
            continue
        cid, name, image, state, status = p[0], p[1], p[2], p[3], p[4]
        ports = p[5] if len(p) > 5 else ""
        project = p[6] if len(p) > 6 else ""
        service = p[7] if len(p) > 7 else ""
        size = p[8] if len(p) > 8 else ""
        try:
            # Guarded: a leftover str-subclass override KEY whose ``__eq__``
            # raises detonates inside ``dict.get`` when its hash collides
            # with this container's name, and a dict-subclass ``items()`` /
            # list-subclass ``__iter__`` bomb nested in an override value
            # raises out of ``resolve_value``'s walk — each one used to 500
            # GET /api/containers and GET /api/stacks until services.yaml
            # was hand-edited.  A bombed override is junk; the row lists
            # without it.
            ov = resolve_value(override(name))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            ov = {}
        if not _isinst(ov, dict):
            ov = {}
        # _truthy, not a bare truth test: a ``__bool__``-bomb ``hide`` used
        # to 500 the same listings.  Fails open to "show" — junk is not a
        # hide instruction.
        if _truthy(ov.get("hide")):
            continue
        if state == "running" and "unhealthy" in status:
            st = "warn"
        elif state == "running":
            st = "ok"
        elif state in ("exited", "created"):
            st = "stopped"
        elif state == "paused":
            st = "warn"
        else:
            st = "down"
        paused = state == "paused"
        fr = _friendly_container(name, ov)
        # k8s containers have no compose project — bucket them by namespace so
        # they cluster together (and out of the way) under group-by-project.
        eff_project = project or (
            f"k8s/{fr['k8s']['namespace']}" if fr.get("k8s") else None
        )
        items.append({
            "id": name,
            "cid": cid[:12],
            "name": fr["display_name"],
            "raw_name": name,
            "subtitle": fr["subtitle"],
            "k8s": fr["k8s"],
            "system": fr["system"],
            "sandbox": fr["sandbox"],
            "image": image,
            "state": st,
            "raw_state": state,
            "paused": paused,
            "status": status,
            "ports": ports,
            "project": eff_project,
            "service": service or None,
            "size": size,
            "url": _optional_text(ov.get("url")),
            "group": _field_text(ov.get("group")) or (
                f"Containers · {project}" if project else "Containers · other"
            ),
            "network": None,
            "ip": None,
            "restart_policy": None,
            "mounts": [],
            "autostart": False,
            "update": None,
            "shell": "/bin/sh",
            "actions": (
                ["restart", "stop", "pause", "logs", "inspect", "update"]
                if state == "running"
                else (["unpause", "stop", "logs", "inspect"] if paused
                      else ["start", "remove", "logs", "inspect"])
            ),
        })
    # enrich: inspect is cheap (~30ms); keep
    upd = _load_update_status()
    names = [i["id"] for i in items]
    if names:
        rc2, jout, _ = _inspect(names)
        # ``docker inspect a b`` with ``b`` removed since the ``ps`` above
        # exits 1 but still prints the list of the ones it found; dropping
        # it on rc blanked every other row's network/mounts/autostart.
        if rc2 == 0 or _as_text(jout).lstrip().startswith("["):
            try:
                # parse_int_capped: one leftover >4300-digit number anywhere
                # in the batch inspect used to ValueError the decode and drop
                # every row's enrichment (network/mounts/autostart) at once.
                arr = safe_json_loads(jout, parse_int=parse_int_capped)
            except (TypeError, ValueError, RecursionError):
                # RecursionError: leftover deeply-nested inspect JSON is not ValueError.
                arr = []
            if _isinst(arr, dict):
                arr = [arr]
            if not _isinst(arr, list):
                arr = []
            by = {}
            for a in arr:
                if not _isinst(a, dict):
                    continue
                a = _jsonable(a)
                if not _isinst(a, dict):
                    continue
                raw_name = a.get("Name")
                if not _isinst(raw_name, str):
                    continue
                key = raw_name.lstrip("/")
                if key:
                    by[key] = a
            for it in items:
                a = by.get(it["id"])
                if not a:
                    continue
                try:
                    host = a.get("HostConfig") if _isinst(a.get("HostConfig"), dict) else {}
                    ns = a.get("NetworkSettings") if _isinst(a.get("NetworkSettings"), dict) else {}
                    nets = ns.get("Networks") if _isinst(ns.get("Networks"), dict) else {}
                    nmode = host.get("NetworkMode")
                    it["network"] = (
                        nmode if _isinst(nmode, str) and nmode
                        else (",".join(str(k) for k in nets.keys()) or "bridge")
                    )
                    ips = []
                    for _nname, nd in nets.items():
                        if not _isinst(nd, dict):
                            continue
                        ip = nd.get("IPAddress")
                        if _isinst(ip, str) and ip:
                            ips.append(ip)
                    it["ip"] = ", ".join(ips) if ips else None
                    rp_obj = host.get("RestartPolicy") if _isinst(host.get("RestartPolicy"), dict) else {}
                    rp = rp_obj.get("Name")
                    rp = rp if _isinst(rp, str) and rp else "no"
                    it["restart_policy"] = rp
                    it["autostart"] = rp in ("always", "unless-stopped", "on-failure")
                    mounts = []
                    for m in a.get("Mounts") if _isinst(a.get("Mounts"), list) else []:
                        if not _isinst(m, dict):
                            continue
                        mounts.append({
                            "src": m.get("Source") or m.get("Name") or "",
                            "dst": m.get("Destination") or "",
                            "type": m.get("Type") or "",
                        })
                    it["mounts"] = mounts
                    created = a.get("Created")
                    created = created if _isinst(created, str) else (
                        "" if created is None else str(created)
                    )
                    it["created"] = created[:19].replace("T", " ")
                    img = it["image"] if _isinst(it.get("image"), str) else ""
                    cfg_obj = a.get("Config") if _isinst(a.get("Config"), dict) else {}
                    cfg_img = cfg_obj.get("Image")
                    if not _isinst(cfg_img, str) or not cfg_img:
                        cfg_img = img
                    it["image"] = cfg_img
                    st_u = None
                    if _isinst(upd, dict):
                        if cfg_img:
                            st_u = upd.get(cfg_img)
                        if not _isinst(st_u, dict) and img:
                            st_u = upd.get(img)
                    if not _isinst(st_u, dict):
                        st_u = None
                    if st_u and st_u.get("status") in ("true", "false", True, False):
                        it["update"] = st_u.get("status") in (True, "true", "update")
                    elif st_u and st_u.get("status") == "undef":
                        it["update"] = None
                    else:
                        it["update"] = st_u.get("update") if st_u else None
                    it["shell"] = "/bin/sh"
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
    return True, items


def _fetch_stats(running_names: list[str]) -> dict:
    """docker stats is ~2s; only call for running containers."""
    running_names = [n for n in running_names if _isinst(n, str) and n]
    if not running_names:
        return {}
    # Named args slightly faster than scanning all when few containers
    rc, sout, _ = docker(
        "stats", "--no-stream", "--format",
        "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.BlockIO}}",
        *running_names,
        timeout=12,
    )
    stats = {}
    if rc == 0:
        for line in _as_text(sout).splitlines():
            sp = line.split("\t")
            if len(sp) >= 6:
                stats[sp[0]] = {
                    "cpu": sp[1], "mem": sp[2], "mem_pct": sp[3],
                    "net": sp[4], "block": sp[5],
                }
    return stats


def _fmt_bytes_mib(value) -> str:
    try:
        n = float(value)
    except (TypeError, ValueError, OverflowError):
        return ""
    if n < 0 or not math.isfinite(n):
        return ""
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f}GiB"
    return f"{n / (1024 ** 2):.1f}MiB"


def _list_apple_containers(with_stats: bool) -> dict:
    from hub import apple_container
    inv = apple_container.inventory("containers")
    if inv is None:
        return {"engine_up": False, "containers": [], "stats": {}, "projects": []}
    items = []
    for row in inv:
        if not _isinst(row, dict):
            continue
        name = _as_text(row.get("name")).strip()
        if not name:
            continue
        ov = override(name)
        if _isinst(ov, dict) and ov.get("hide"):
            continue
        raw_st = _as_text(row.get("state") or "stopped").lower()
        state = "ok" if raw_st == "running" else ("stopped" if raw_st in ("stopped", "created") else "down")
        url = resolve_value(ov.get("url")) if _isinst(ov, dict) and ov.get("url") else None
        items.append({
            "id": name,
            "name": _as_text(ov.get("name")) if _isinst(ov, dict) and ov.get("name") else name,
            "image": _as_text(row.get("image") or ""),
            "state": state,
            "raw_state": raw_st,
            "status": "Up" if raw_st == "running" else raw_st.capitalize(),
            "url": _as_text(url) if url else None,
            "project": "apple",
        })
    stats = {}
    if with_stats and any(it.get("raw_state") == "running" for it in items):
        raw_stats = apple_container.read("stats", "--no-stream")
        if _isinst(raw_stats, list):
            for srow in raw_stats:
                if not _isinst(srow, dict):
                    continue
                sid = _as_text(srow.get("id")).strip()
                if not sid:
                    continue
                cpu_u = srow.get("cpuUtilization")
                used = srow.get("memoryUsageBytes")
                limit = srow.get("memoryLimitBytes")
                try:
                    cpu_str = f"{float(cpu_u) * 100:.1f}%" if cpu_u is not None else "0.0%"
                except (TypeError, ValueError, OverflowError):
                    cpu_str = "—"
                mem_used = _fmt_bytes_mib(used)
                mem_lim = _fmt_bytes_mib(limit)
                mem_str = f"{mem_used} / {mem_lim}" if mem_used and mem_lim else (mem_used or "—")
                try:
                    mem_pct = f"{float(used) / float(limit) * 100:.1f}%" if used is not None and limit else ""
                except (TypeError, ValueError, ZeroDivisionError, OverflowError):
                    mem_pct = ""
                stats[sid] = {"cpu": cpu_str, "mem": mem_str, "mem_pct": mem_pct}
    running_n = sum(1 for it in items if it.get("raw_state") == "running")
    projects = [{"name": "apple", "count": len(items), "running": running_n}] if items else []
    return {
        "engine_up": True,
        "containers": items,
        "stats": stats,
        "projects": projects,
    }


def list_containers(with_stats: bool = True) -> dict:
    try:
        raw_settings = cfg().get("settings")
        if _isinst(raw_settings, dict) and dict.get(raw_settings, "container_engine") == "apple":
            return _list_apple_containers(with_stats)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    # The laundered views rebuild fresh scrubbed rows per call, so a caller
    # that edits a row -- or a serialiser that adds to it -- still cannot
    # reach into the shared cache, and a leftover planted in either memo
    # store degrades to the coded engine-down / no-stats answers instead of
    # a raw 500 (the old per-item ``dict(x)`` copy was itself the detonator
    # for a ``__class__``-property-bomb row).
    engine_up_flag, items = _cached_list_view()

    if not engine_up_flag:
        return {"engine_up": False, "containers": [], "stats": {}, "projects": []}

    stats = {}
    if with_stats:
        stats = _cached_stats_view()

    projects = {}
    for it in items:
        key = it.get("project")
        # Exact-str probe, not a bare ``or``: a junk row's cleaned project
        # can be a list/dict — unhashable as a dict key one line down.
        if type(key) is not str or not key:
            key = "_ungrouped"
        projects.setdefault(key, {"name": key if key != "_ungrouped" else "other", "count": 0, "running": 0})
        projects[key]["count"] += 1
        # .get: a junk row that survived the scrub may lack the column; a
        # bare subscript KeyError'd the whole listing for one planted row.
        if it.get("raw_state") == "running":
            projects[key]["running"] += 1

    return {
        "engine_up": True,
        "containers": items,
        "stats": stats,
        "projects": list(projects.values()),
        "update_checked_at": (_load_update_status() or {}).get("_checked_at"),
    }


def container_action(name: str, action: str) -> dict:
    allowed = {"start", "stop", "restart", "remove", "kill", "pause", "unpause"}
    if action not in allowed:
        raise api_error("container.bad_action", action=action)
    # Without this, POST /api/containers/batch with {"names": ["--all"]} became
    # `docker stop --all` and stopped every container on the host.  The name is a
    # bare positional, so an option-like value is read by docker as a flag.
    name = cli_args.require_positional(name, label="container name")
    cmd = "rm" if action == "remove" else action
    args = [cmd, "-f", "--", name] if action == "remove" else [cmd, "--", name]
    rc, out, err = docker(*args, timeout=90)
    invalidate_container_lists()
    invalidate_status()
    ok = rc == 0
    if not ok:
        _raise_if_engine_down(err, out)
    return {"ok": ok, "message": out if ok else (err or out or f"exit {rc}")}


def batch_action(names: list[str], action: str) -> dict:
    if not names:
        raise api_error("container.empty_names")
    results = []
    ok_n = 0
    for n in names:
        # _as_text: a JSON ``"\ud800"`` name echoed back as ``id`` used to
        # 500 POST /api/containers/batch on Starlette's UTF-8 encode.
        try:
            r = container_action(n, action)
            results.append({"id": _as_text(n), **r})
            if r.get("ok"):
                ok_n += 1
        except HTTPException as e:
            # Carry the code (container.engine_down and friends) so the SPA
            # can translate per-row failures instead of rendering a dict repr.
            detail = e.detail if _isinst(e.detail, dict) else {}
            entry = {
                "id": _as_text(n),
                "ok": False,
                "message": _as_text(detail.get("message") or e.detail),
            }
            if detail.get("code"):
                entry["code"] = _as_text(detail["code"])
            results.append(entry)
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            results.append({"id": _as_text(n), "ok": False, "message": _as_text(e)})
    return {"ok": ok_n == len(names), "done": ok_n, "total": len(names), "results": results}


def _container_rows(payload) -> list:
    """``list_containers()`` rows, or [] when the payload is the wrong shape.

    ``containers: 5`` (or a bare list leftover) used to raise on ``.get`` /
    ``for c in 5`` and 500 Start All / stack listing.
    """
    rows = payload.get("containers") if _isinst(payload, dict) else []
    return rows if _isinst(rows, list) else []


def action_all(action: str) -> dict:
    """Start/stop/pause/unpause all containers (Unraid Start All / Stop All)."""
    names = []
    for c in _container_rows(list_containers(with_stats=False)):
        if not _isinst(c, dict):
            continue
        ident = c.get("id")
        if not _isinst(ident, str) or not ident:
            continue
        rs = c.get("raw_state")
        if action == "start" and rs not in ("running", "paused"):
            names.append(ident)
        elif action == "stop" and rs in ("running", "paused"):
            names.append(ident)
        elif action == "pause" and rs == "running":
            names.append(ident)
        elif action == "unpause" and rs == "paused":
            names.append(ident)
        elif action == "restart" and rs in ("running", "paused"):
            names.append(ident)
    if not names:
        return {"ok": True, "done": 0, "total": 0, "message": "nothing to do", "results": []}
    return batch_action(names, action)


def _local_image_digest(image: str) -> str | None:
    rc, out, _ = docker(
        "image", "inspect", image,
        "--format", "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}",
        timeout=15,
    )
    if rc != 0 or not out.strip():
        # fallback image id
        rc, out, _ = docker("image", "inspect", image, "--format", "{{.Id}}", timeout=15)
        return out.strip() if rc == 0 and out.strip() else None
    dig = out.strip()
    if "@" in dig:
        return dig.split("@", 1)[1]
    return dig


def check_image_update(image: str) -> dict:
    """Pull image and compare id — Unraid-style update check (actually pulls layers if newer)."""
    local_before = _local_image_digest(image)
    rc, out, err = docker("pull", image, timeout=600)
    local_after = _local_image_digest(image)
    combined = (out or "") + "\n" + (err or "")
    up_to_date = "Image is up to date" in combined or (
        local_before and local_after and local_before == local_after and rc == 0
    )
    newer = ("Downloaded newer image" in combined) or (
        local_before and local_after and local_before != local_after
    )
    status = "false" if up_to_date and not newer else ("true" if newer else ("undef" if rc != 0 else "false"))
    return {
        "image": image,
        "status": status,  # true=update available was pulled, false=current, undef=error
        "update": status == "true",
        "local": local_after or local_before,
        "message": combined[-400:] if combined.strip() else f"exit {rc}",
        "ok": rc == 0,
    }


def start_check_updates_job(images: list[str] | None = None) -> dict:
    """Background: check updates for all (or given) images used by containers."""
    if not engine_up():
        raise api_error("container.engine_down")
    if not images:
        images = sorted({
            str(c["image"])
            for c in _container_rows(list_containers(with_stats=False))
            if _isinst(c, dict) and _isinst(c.get("image"), str) and c.get("image")
        })
    tid = f"docker-check-{_job_epoch()}"
    j0 = _register_job(tid, stack_id="_docker_update", action="check")

    def run():
        j = j0
        status = _load_update_status()
        try:
            j["log"].append(f"Checking {len(images)} images for updates…")
            for img in images:
                j["log"].append(f"→ {img}")
                try:
                    r = check_image_update(img)
                    status[img] = {
                        "status": r["status"],
                        "update": r["update"],
                        "local": r.get("local"),
                        "checked_at": strftime_now("%Y-%m-%d %H:%M:%S"),
                    }
                    flag = "update available" if r["update"] else ("up to date" if r["status"] == "false" else "unknown")
                    j["log"].append(f"  {flag}")
                except _CONTROL_FLOW:
                    raise
                except BaseException as e:
                    j["log"].append(f"  !! {_as_text(e)}")
                    status[img] = {"status": "undef", "update": None, "error": _as_text(e)}
            status["_checked_at"] = strftime_now("%Y-%m-%d %H:%M:%S")
            _save_update_status(status)
            j["rc"] = 0
            j["log"].append("== check complete ==")
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            j["log"].append(f"!! {_as_text(e)}")
            j["rc"] = -1
        finally:
            j["running"] = False
            j["finished"] = strftime_now("%H:%M:%S")
            invalidate_status()

    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "job_id": tid, "message": f"Checking {len(images)} images", "images": images}


def _recreate_simple(name: str, image: str, j: dict, env: dict) -> bool:
    """Best-effort recreate without compose: dump run args from inspect via docker CLI."""
    # Strategy: docker stop; docker rm; docker run with network/ports/volumes from inspect JSON
    rc, out, err = docker("inspect", name, timeout=15)
    if rc != 0:
        # might already be renamed
        j["log"].append(err or "inspect failed")
        return False
    data = inspect_object(out)
    if data is None:
        j["log"].append("inspect returned unusable JSON")
        return False
    host = data.get("HostConfig")
    host = host if _isinst(host, dict) else {}
    cfg_ = data.get("Config")
    cfg_ = cfg_ if _isinst(cfg_, dict) else {}
    args = [DOCKER, "run", "-d", "--name", name]
    # restart policy
    rp_obj = host.get("RestartPolicy")
    rp = str((rp_obj.get("Name") or "") if _isinst(rp_obj, dict) else "")
    if rp and rp != "no":
        args += ["--restart", rp]
    # network
    nmode = str(host.get("NetworkMode") or "bridge")
    if nmode and nmode not in ("default",):
        if nmode == "host":
            args += ["--network", "host"]
        elif not nmode.startswith("container:"):
            args += ["--network", nmode]
    # privileged
    if host.get("Privileged"):
        args.append("--privileged")
    # binds
    binds = host.get("Binds")
    for b in binds if _isinst(binds, list) else []:
        if _isinst(b, str) and b:
            args += ["-v", b]
    # ports (skip if host network)
    if nmode != "host":
        pb = host.get("PortBindings") or {}
        if not _isinst(pb, dict):
            pb = {}
        for cport, binds in pb.items():
            if not binds:
                continue
            if not _isinst(binds, list):
                continue
            cport_s = str(cport or "")
            if not cport_s:
                continue
            for b in binds:
                if not _isinst(b, dict):
                    continue
                hp = str(b.get("HostPort") or "")
                hip = str(b.get("HostIp") or "")
                left = f"{hip+':' if hip else ''}{hp}" if hp else ""
                # cport like 4000/tcp
                cp = cport_s.split("/")[0]
                proto = cport_s.split("/")[1] if "/" in cport_s else "tcp"
                if left:
                    args += ["-p", f"{left}:{cp}/{proto}" if proto != "tcp" else f"{left}:{cp}"]
                else:
                    args += ["-p", cport_s]
    # env (skip PATH noise partially)
    env_list = cfg_.get("Env")
    for e in env_list if _isinst(env_list, list) else []:
        if not _isinst(e, str):
            continue
        if e.startswith("PATH="):
            continue
        args += ["-e", e]
    if not _isinst(image, str) or not image.strip():
        j["log"].append("image name is unusable")
        return False
    args.append(image)
    # cmd
    cmd = cfg_.get("Cmd")
    if _isinst(cmd, (list, tuple)):
        args += [str(part) for part in cmd if part is not None]
    elif _isinst(cmd, str) and cmd:
        args.append(cmd)

    j["log"].append("$ docker stop " + name)
    rc_stop, stop_text = run_capped([DOCKER, "stop", name], timeout=120, env=env, cap=2000)
    stop_text = _as_text(stop_text)
    if rc_stop not in (0,):
        j["log"].append(stop_text or f"stop exit {rc_stop}")
    # Rename aside instead of ``docker rm``: the run below can fail (a port
    # taken meanwhile, a new image that will not start), and removing first
    # left the operator with no container at all.
    backup = f"{name}-serverhub-old-{_job_epoch()}"
    j["log"].append(f"$ docker rename {name} {backup}")
    rc_mv, mv_text = run_capped([DOCKER, "rename", name, backup], timeout=60, env=env, cap=2000)
    if rc_mv != 0:
        j["log"].append(_as_text(mv_text) or f"rename exit {rc_mv}")
        j["log"].append("!! could not set the old container aside; restarting it unchanged")
        run_capped([DOCKER, "start", name], timeout=120, env=env, cap=2000)
        return False
    j["log"].append("$ " + " ".join(args[:12]) + " …")
    rc, text = run_capped(args, timeout=120, env=env, cap=2000)
    text = _as_text(text)
    if rc != 0:
        j["log"].append(text or f"exit {rc}")
        # ``run -d`` may have created the container before failing to start it.
        run_capped([DOCKER, "rm", "-f", name], timeout=60, env=env, cap=2000)
        rc_back, back_text = run_capped(
            [DOCKER, "rename", backup, name], timeout=60, env=env, cap=2000,
        )
        if rc_back == 0:
            run_capped([DOCKER, "start", name], timeout=120, env=env, cap=2000)
            j["log"].append(f"rolled back: restored the original {name}")
        else:
            j["log"].append(
                f"!! rollback failed, the original container is kept as {backup}: "
                + (_as_text(back_text) or f"exit {rc_back}")
            )
        return False
    j["log"].append((text or "").strip() or "recreated")
    j["log"].append(f"$ docker rm {backup}")
    rc_rm, rm_text = run_capped([DOCKER, "rm", backup], timeout=60, env=env, cap=2000)
    if rc_rm != 0:
        j["log"].append(_as_text(rm_text) or f"rm exit {rc_rm}")
    return True


def _raise_if_engine_down(*chunks) -> None:
    """Fail a docker CLI mutation as coded 503 when the daemon socket is gone.

    Every mutation in this module (action/exec/prune/rm/pull/rename/run/
    create) used to hand the raw untranslated daemon stderr back as an
    uncoded ``ok: false``, pointing away from the real remedy (start the
    engine).  Called only on failure paths, so the healthy path never spawns
    a ``docker info``.  The message-pattern gate runs first — a genuine
    failure whose output does not read engine-down never probes at all — and
    the probe is *forced* because the memoised ``engine_up`` answer has a 5s
    TTL, and the seconds right after the engine stops are exactly when a
    stale "up" would misclassify the failure.  Output that merely looks
    engine-down while the engine answers "up" keeps its original mapping.

    The docker CLI *itself* vanishing mid-request (OrbStack uninstalled, a
    dying mount) is the same operator-facing state, but ``sh`` reports it as
    the two-word sentinel ``"not found"`` — which ``looks_engine_down``
    never matches, so every mutation here used to hand that raw sentinel
    back as an uncoded ``ok: false``.  Classified on the same two-gate shape
    as the compose/actions/tools twins: the sentinel must match AND a fresh
    on-disk probe must confirm the binary is actually gone (``cli_on_disk``
    — the sentinel alone is any FileNotFoundError spawn).  Both probes run
    only on this failure path; timeouts (``"timeout"``) and real CLI exits
    keep their original shape.
    """
    texts = [_as_text(c) for c in chunks if c]
    vanished = any(looks_cli_vanished(t) for t in texts) and not cli_on_disk()
    if not (looks_engine_down("\n".join(texts)) or vanished):
        return
    if not engine_up(force=True):
        raise api_error("container.engine_down")


def _raise_inspect_failure():
    """Fail a per-container ``docker inspect`` as 503 when the engine is off.

    ``inspect_container`` and ``start_update_container_job`` mapped *any*
    non-zero exit to ``container.not_found`` (404), so with the engine
    stopped the panel claimed a container that exists had vanished, and the
    SPA offered no path to the real remedy (start the engine).  Same
    classification as ``_raise_list_failure``: the probe is *forced* because
    the memoised ``engine_up`` answer has a 5s TTL, and the seconds right
    after the engine stops are exactly when the stale "up" would misreport
    the failure as a missing container.
    """
    if not engine_up(force=True):
        raise api_error("container.engine_down")
    raise api_error("container.not_found")


def start_update_container_job(name: str) -> dict:
    """Pull image and recreate container (docker compose style recreate via force)."""
    name = cli_args.require_positional(name, label="container name")
    rc, out, err = docker("inspect", "--", name, timeout=15)
    if rc != 0:
        _raise_inspect_failure()
    data = inspect_object(out)
    if data is None:
        raise api_error("container.not_found")
    cfg_upd = data.get("Config") if _isinst(data.get("Config"), dict) else {}
    image = cfg_upd.get("Image")
    image = image if _isinst(image, str) else ""
    # Prefer compose project update if labeled
    labels = cfg_upd.get("Labels") if _isinst(cfg_upd.get("Labels"), dict) else {}
    project = labels.get("com.docker.compose.project")
    project = project if _isinst(project, str) else ""
    workdir = labels.get("com.docker.compose.project.working_dir")
    workdir = workdir if _isinst(workdir, str) else ""
    compose_files = labels.get("com.docker.compose.project.config_files")
    compose_files = compose_files if _isinst(compose_files, str) else ""

    tid = f"docker-update-{name}-{_job_epoch()}"
    j0 = _register_job(tid, stack_id=project or name, action="update_container")

    def run():
        j = j0
        env = dict(os.environ)
        env.update(maintenance_env())
        try:
            if workdir and compose_files:
                cf = compose_files.split(",")[0]
                svc_name = labels.get("com.docker.compose.service")
                svc_name = svc_name if _isinst(svc_name, str) else ""
                cmds = [
                    # The service, not the container name: compose addresses
                    # services, and ``media-web-1`` is service ``web``.
                    [DOCKER, "compose", "-f", cf, "pull", svc_name],
                    [DOCKER, "compose", "-f", cf, "up", "-d", "--force-recreate",
                     svc_name or name],
                ]
                # clean empty args
                cmds = [[a for a in c if _isinst(a, str) and a] for c in cmds]
                for cmd in cmds:
                    j["log"].append("$ " + " ".join(cmd))
                    rc = _stream_job_command(cmd, j, cwd=workdir, env=env)
                    if rc != 0:
                        j["rc"] = rc
                        j["log"].append(f"!! exit {rc}")
                        break
                else:
                    j["rc"] = 0
            else:
                # Try match services.yaml stacks by container name / directory
                stack_hit = None
                for s in _stack_paths():
                    if s.get("compose_path") and (
                        name in (s.get("containers") or [])
                        or s.get("id") == name
                        or (s.get("path") and Path(s["path"]).name == name)
                    ):
                        stack_hit = s
                        break
                if stack_hit:
                    # os-level text for the spawn (see start_stack_job).
                    wd, cf = _stack_io_paths(stack_hit)
                    for cmd in (
                        [DOCKER, "compose", "-f", cf, "pull"],
                        [DOCKER, "compose", "-f", cf, "up", "-d", "--force-recreate"],
                    ):
                        j["log"].append("$ " + " ".join(cmd))
                        rc = _stream_job_command(cmd, j, cwd=wd, env=env)
                        if rc != 0:
                            j["rc"] = rc
                            j["log"].append(f"!! exit {rc}")
                            break
                    else:
                        j["rc"] = 0
                else:
                    if not image:
                        j["log"].append("!! no image name on inspect")
                        j["rc"] = 1
                    else:
                        j["log"].append(f"$ docker pull {image}")
                        rc = _stream_job_command([DOCKER, "pull", image], j, env=env)
                        if rc != 0:
                            j["rc"] = rc
                            j["log"].append("!! pull failed")
                        else:
                            # pull alone does not switch running container; try force recreate
                            # via stop/rm/create using docker's --force recreate if available
                            j["log"].append("Image pulled. No compose metadata; recreating via stop→rm→create…")
                            ok_re = _recreate_simple(name, image, j, env)
                            j["rc"] = 0 if ok_re else 1
            if j.get("rc") is None:
                j["rc"] = 0
            # mark image current -- only when the update went through: a
            # failed pull used to clear the badge while the old image ran on.
            if image and j.get("rc") == 0:
                st = _load_update_status()
                st[image] = {
                    "status": "false", "update": False,
                    "checked_at": strftime_now("%Y-%m-%d %H:%M:%S"),
                }
                _save_update_status(st)
            j["log"].append("== done ==")
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            j["log"].append(f"!! {_as_text(e)}")
            j["rc"] = -1
        finally:
            if j.get("rc") not in (0, None):
                _classify_job_failure(j)
            j["running"] = False
            j["finished"] = strftime_now("%H:%M:%S")
            invalidate_status()

    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "job_id": tid, "message": f"Updating {name}"}


_ALLOWED_EXEC_SHELLS = frozenset({
    "/bin/sh", "/bin/bash", "/bin/ash", "/bin/zsh", "sh", "bash",
})


def exec_in_container(name: str, command: str, shell: str = "/bin/sh") -> dict:
    """One-shot exec (Unraid console simplified)."""
    if not command or not command.strip():
        raise api_error("container.empty_command")
    # A bare positional: an option-shaped container name (`-e…`, `--privileged`)
    # would otherwise be read by docker as a flag, not a container. Same guard
    # the action/restart paths already apply.
    name = cli_args.require_positional(name, label="container name")
    sh = (shell or "/bin/sh").strip() or "/bin/sh"
    if sh not in _ALLOWED_EXEC_SHELLS:
        raise api_error("container.bad_shell")
    rc, out, err = docker(
        "exec", "--", name, sh, "-c", command,
        timeout=60,
    )
    out, err = _as_text(out), _as_text(err)
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {
        "ok": rc == 0,
        "rc": rc,
        "output": out + (("\n" + err) if err else ""),
    }


def set_restart_policy(name: str, policy: str = "unless-stopped") -> dict:
    """Toggle Unraid-style Autostart via restart policy."""
    allowed = {"no", "always", "unless-stopped", "on-failure"}
    if policy not in allowed:
        raise api_error("container.bad_policy", policy=policy)
    # `name` is a bare positional, so an option-shaped value would be read by
    # docker as a flag instead of as a container. The autostart route derives it
    # from a caller-supplied "docker-ctr:<name>" id, so it needs the same guard
    # the brew autostart path already uses.
    name = cli_args.require_positional(name, label="container name")
    rc, out, err = docker("update", f"--restart={policy}", "--", name, timeout=30)
    invalidate_status()
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out), "policy": policy}


def inspect_container(name: str) -> dict:
    name = cli_args.require_positional(name, label="container name")
    rc, out, err = docker("inspect", "--", name, timeout=15)
    if rc != 0:
        _raise_inspect_failure()
    data = inspect_object(out)
    if data is None:
        raise api_error("container.not_found")
    # redact env
    cfg_raw = data.get("Config")
    if _isinst(cfg_raw, dict) and "Env" in cfg_raw:
        data["Config"]["Env"] = redact_env(cfg_raw.get("Env"))
    # slim response for UI
    cfg_ = cfg_raw if _isinst(cfg_raw, dict) else {}
    host = data.get("HostConfig") if _isinst(data.get("HostConfig"), dict) else {}
    state = data.get("State") if _isinst(data.get("State"), dict) else {}
    health = state.get("Health") if _isinst(state.get("Health"), dict) else {}
    ns = data.get("NetworkSettings") if _isinst(data.get("NetworkSettings"), dict) else {}
    nets = ns.get("Networks") if _isinst(ns.get("Networks"), dict) else {}
    mounts = data.get("Mounts") if _isinst(data.get("Mounts"), list) else []
    labels = cfg_.get("Labels") if _isinst(cfg_.get("Labels"), dict) else {}
    env = [
        e for e in (cfg_.get("Env") if _isinst(cfg_.get("Env"), list) else [])
        if _isinst(e, str)
    ]
    ident = data.get("Id")
    ident = str(ident) if ident is not None else ""
    raw_name = data.get("Name")
    raw_name = str(raw_name) if raw_name is not None else ""
    return {
        "Id": ident[:12],
        "Name": raw_name.lstrip("/"),
        "Image": cfg_.get("Image"),
        "Created": data.get("Created"),
        "State": {
            "Status": state.get("Status"),
            "Running": state.get("Running"),
            "Paused": state.get("Paused"),
            "Restarting": state.get("Restarting"),
            "ExitCode": state.get("ExitCode"),
            "StartedAt": state.get("StartedAt"),
            "FinishedAt": state.get("FinishedAt"),
            "Health": health.get("Status"),
        },
        "Env": env,
        "Cmd": cfg_.get("Cmd"),
        "Entrypoint": cfg_.get("Entrypoint"),
        "Labels": labels,
        "Binds": [
            b for b in (host.get("Binds") if _isinst(host.get("Binds"), list) else [])
            if _isinst(b, str)
        ],
        "PortBindings": host.get("PortBindings") if _isinst(host.get("PortBindings"), dict) else {},
        "RestartPolicy": host.get("RestartPolicy"),
        "NetworkMode": host.get("NetworkMode"),
        "Networks": list(nets.keys()),
        "Mounts": [
            {"Source": m.get("Source"), "Destination": m.get("Destination"),
             "Type": m.get("Type"), "RW": m.get("RW")}
            for m in mounts if _isinst(m, dict)
        ],
        "raw": data,
    }


def _raise_list_failure(kind: str):
    """Fail an inventory read as 503 when the engine is simply not running.

    A stopped container engine is an ordinary state this panel models
    everywhere else -- ``engine_up`` rides along on /api/status, the
    Containers page renders "engine is down", and every other
    engine-dependent entry point raises ``container.engine_down`` (503).
    The three inventory reads instead mapped *any* non-zero exit to
    ``container.list_failed`` (500), so with OrbStack stopped the Images,
    Volumes and Networks tabs reported a panel fault rather than a
    dependency that is off.

    ``engine_up`` is consulted only after a failure, so the healthy path
    does not pay for an extra ``docker info``.  The probe is *forced*:
    the memoised value has a 5s TTL, so for the first seconds after the
    engine stops the cache still says "up" and the failure this function
    exists to classify would be misreported as ``container.list_failed``
    (500).  A fresh probe on the failure path is cheap -- failures are
    rare -- and is the one moment the cached answer must not be trusted.
    """
    if not engine_up(force=True):
        raise api_error("container.engine_down")
    raise api_error("container.list_failed", kind=kind)


def list_images() -> list:
    data, rc, err = docker_json(
        ["images", "--format", "{{json .}}"], timeout=15)
    if rc != 0:
        _raise_list_failure("images")
    if _isinst(data, dict):
        data = [data]
    elif not _isinst(data, list):
        data = []
    return [row for row in data if _isinst(row, dict)]


def list_volumes() -> list:
    rc, out, err = docker("volume", "ls", "--format", "{{.Name}}\t{{.Driver}}\t{{.Mountpoint}}", timeout=12)
    if rc != 0:
        _raise_list_failure("volumes")
    items = []
    for line in _as_text(out).splitlines():
        p = line.split("\t")
        if len(p) >= 2:
            items.append({"Name": p[0], "Driver": p[1], "Mountpoint": p[2] if len(p) > 2 else ""})
    return items


def list_networks() -> list:
    rc, out, err = docker("network", "ls", "--format", "{{.ID}}\t{{.Name}}\t{{.Driver}}\t{{.Scope}}", timeout=12)
    if rc != 0:
        _raise_list_failure("networks")
    items = []
    for line in _as_text(out).splitlines():
        p = line.split("\t")
        if len(p) >= 4:
            items.append({"Id": p[0][:12], "Name": p[1], "Driver": p[2], "Scope": p[3]})
    return items


def prune(kind: str = "system") -> dict:
    if kind == "images":
        rc, out, err = docker("image", "prune", "-af", timeout=300)
    elif kind == "volumes":
        rc, out, err = docker("volume", "prune", "-f", timeout=120)
    elif kind == "networks":
        rc, out, err = docker("network", "prune", "-f", timeout=60)
    elif kind == "containers":
        rc, out, err = docker("container", "prune", "-f", timeout=120)
    elif kind == "system":
        rc, out, err = docker("system", "prune", "-af", timeout=300)
    else:
        raise api_error("container.bad_action", action=kind)
    invalidate_status()
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out or err}


def remove_image(image: str, force: bool = False) -> dict:
    if not image or not re_match_image(image):
        raise api_error("container.image_ref_required" if not image else "container.bad_image_name")
    args = ["rmi"]
    if force:
        args.append("-f")
    args += ["--", image]
    rc, out, err = docker(*args, timeout=120)
    invalidate_status()
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def remove_volume(name: str, force: bool = False) -> dict:
    if not name:
        raise api_error("container.volume_name_required")
    name = cli_args.require_positional(name, label="volume name")
    args = ["volume", "rm"]
    if force:
        args.append("-f")
    args += ["--", name]
    rc, out, err = docker(*args, timeout=60)
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def remove_network(name: str) -> dict:
    if not name:
        raise api_error("container.network_name_required")
    name = cli_args.require_positional(name, label="network name")
    if name in ("bridge", "host", "none"):
        raise api_error("container.builtin_network")
    rc, out, err = docker("network", "rm", "--", name, timeout=30)
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def pull_image(image: str) -> dict:
    if not image or not re_match_image(image):
        raise api_error("container.bad_image_name")
    rc, out, err = docker("pull", image, timeout=600)
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": (_as_text(out) or _as_text(err) or "")[-2000:]}


def re_match_image(image: str) -> bool:
    import re
    return bool(re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,200}$", image or ""))


def rename_container(name: str, new_name: str) -> dict:
    name = cli_args.require_positional(name, label="container name")
    if not new_name or not re_match_image(new_name.replace("/", "x")):
        # name only [a-zA-Z0-9][a-zA-Z0-9_.-]*
        import re
        if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$", new_name or ""):
            raise api_error("container.bad_new_name")
    rc, out, err = docker("rename", "--", name, new_name, timeout=30)
    invalidate_status()
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def build_run_args(body: dict) -> tuple[list, str, str]:
    """Validate *body* and build the ``docker run`` argv.  No side effects.

    Factored out of :func:`create_run_container` so recreate flows can run
    every gate *before* their destructive stop/rm.  ``docker_update_ports``
    used to stop and remove the container first and only then reach these
    checks — a container name past the panel's 64-char form cap (legal for
    docker, routine for compose-generated names) or a digest-pinned image
    past the 201-char image cap turned "edit ports" into "destroy the
    container": the coded 400 arrived after ``docker rm`` and nothing was
    ever recreated.

    Returns ``(argv-after-"docker", image, name)``.
    """
    import re
    # leftover RecursionError on ``str(env-item)`` / leftover ``\\ud800``
    # used to 500 POST /api/containers/run.
    image = _as_text(body.get("image") or "").strip()
    name = _as_text(body.get("name") or "").strip()
    if not image or not re_match_image(image):
        raise api_error("container.image_required")
    if name and not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$", name):
        raise api_error("container.bad_container_name")

    args = ["run", "-d"]
    if name:
        args += ["--name", name]
    restart = _as_text(body.get("restart") or "unless-stopped").strip()
    allowed_restart = {"no", "always", "unless-stopped", "on-failure"}
    if restart not in allowed_restart:
        raise api_error("container.bad_policy", policy=restart)
    if restart != "no":
        args += ["--restart", restart]
    if body.get("privileged"):
        args.append("--privileged")
    network = _as_text(body.get("network") or "").strip()
    if network:
        # Same class of bug as ``docker stop --all``: an option-shaped value
        # in the ``--network`` slot is read as another flag.
        network = cli_args.require_positional(network, label="network name")
        args += ["--network", network]
    # ports: ["8080:80", "443:443"]
    for p in body.get("ports") if _isinst(body.get("ports"), list) else []:
        p = _as_text(p).strip()
        if p and re.match(r"^[0-9.:\-/tcpudp]+$", p):
            args += ["-p", p]
    # volumes: ["/host:/container", "vol:/data"]
    for v in body.get("volumes") if _isinst(body.get("volumes"), list) else []:
        v = _as_text(v).strip()
        if v and ":" in v:
            args += ["-v", v]
    # env: ["KEY=val"]
    for e in body.get("env") if _isinst(body.get("env"), list) else []:
        e = _as_text(e).strip()
        if e and "=" in e:
            args += ["-e", e]
    # extra args carefully not allowed for safety
    # `--` so a later command token cannot be read as a docker-run option.
    args.append("--")
    args.append(image)
    cmd = body.get("command")
    if _isinst(cmd, str) and cmd.strip():
        # simple shell form — split
        args += _as_text(cmd).strip().split()
    elif _isinst(cmd, list):
        args += [_as_text(x) for x in cmd if _as_text(x)]
    return args, image, name


def create_run_container(body: dict) -> dict:
    """docker run -d with common options from panel form."""
    if not engine_up():
        raise api_error("container.engine_down")
    args, image, name = build_run_args(body)
    rc, out, err = docker(*args, timeout=180)
    invalidate_status()
    out, err = _as_text(out), _as_text(err)
    if rc != 0:
        # The engine_up() gate at entry trusts a 5s memo, so an engine that
        # dies inside the TTL still reaches the docker run.
        _raise_if_engine_down(err, out)
    return {
        "ok": rc == 0,
        "message": out.strip() if rc == 0 else (err or out),
        "name": name or None,
        "image": image,
    }


def create_volume(name: str, driver: str = "local") -> dict:
    import re
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$", name or ""):
        raise api_error("container.bad_volume_name")
    name = cli_args.require_positional(name, label="volume name")
    args = ["volume", "create"]
    driver = (driver or "local").strip()
    if driver != "local":
        driver = cli_args.require_positional(driver, label="volume driver")
        args += ["--driver", driver]
    args.append(name)
    rc, out, err = docker(*args, timeout=30)
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def create_network(name: str, driver: str = "bridge") -> dict:
    import re
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$", name or ""):
        raise api_error("container.bad_network_name")
    name = cli_args.require_positional(name, label="network name")
    allowed_drivers = {"bridge", "host", "overlay", "macvlan", "ipvlan", "none"}
    driver = (driver or "bridge").strip()
    if driver not in allowed_drivers:
        raise api_error("container.bad_network_name")
    args = ["network", "create"]
    if driver != "bridge":
        args += ["--driver", driver]
    args.append(name)
    rc, out, err = docker(*args, timeout=30)
    if rc != 0:
        _raise_if_engine_down(err, out)
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def _stack_paths() -> list[dict]:
    """Resolve compose stacks from config + auto-scan Services/*."""
    stacks = []
    seen = set()
    # dict.get through the C storage, with both the snapshot provider and
    # the lookup guarded: a leftover cfg() root that is a dict *subclass*
    # with a bombing ``.get`` (or a str-subclass key whose ``__eq__`` raises
    # on hash collision with "stacks") used to 500 GET /api/stacks,
    # GET /api/compose/{id} and POST /api/stacks/{id}/run.
    try:
        data = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        data = None
    try:
        raw = dict.get(data, "stacks") if _isinst(data, dict) else None
    except _CONTROL_FLOW:
        raise
    except BaseException:
        raw = None
    # _isa, not a bare isinstance: a ``stacks:`` value whose ``__class__``
    # is a raising property used to detonate this gate itself and 500
    # GET /api/stacks and POST /api/stacks/{id}/run (the nas8 rule).
    if _isa(raw, list):
        try:
            # list() through the C storage: a leftover list-subclass whose
            # ``__iter__`` raises used to 500 GET /api/stacks and every
            # stack-job start.
            rows = list(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            rows = []
    else:
        rows = []
    for s in rows:
        # _plain_job's C-level dict copy, not a bare isinstance gate: a
        # leftover dict-subclass row whose ``.get()`` raised used to 500
        # GET /api/stacks and POST /api/stacks/{id}/run one line later.
        s = _plain_job(s)
        if s is None:
            continue
        path = s.get("path")
        # _isa + a guarded copy: a ``path`` whose ``__class__`` is a raising
        # property used to detonate the bare isinstance, and a lying
        # ``__class__`` impostor used to TypeError the unbound copy — each
        # one a 500 on GET /api/stacks and POST /api/stacks/{id}/run.
        if _isa(path, str):
            # Exact-str copy: a str-subclass path whose ``__len__`` raised
            # used to detonate the truthiness probe below.
            try:
                path = str.__str__(path)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                path = None
        else:
            path = None
        if type(path) is str and path:
            try:
                p = Path(path)
                # No bare ``or`` over the raw value: a leftover
                # ``__bool__``-bomb ``compose_file`` used to 500 here.
                compose_name = s.get("compose_file")
                if _isa(compose_name, str):
                    try:
                        compose_name = str.__str__(compose_name)
                    except _CONTROL_FLOW:
                        raise
                    except BaseException:
                        compose_name = None
                if type(compose_name) is not str or not compose_name:
                    compose_name = "docker-compose.yml"
                compose = p / compose_name
            except (OSError, ValueError, TypeError):
                continue
            try:
                present = compose.exists()
            except (OSError, ValueError):
                present = False
            if not present:
                for alt in ("compose.yml", "docker-compose.yaml", "compose.yaml"):
                    try:
                        if (p / alt).exists():
                            compose = p / alt
                            present = True
                            break
                    except (OSError, ValueError):
                        continue
            # _field_text probe, not an _isinst(str) gate: YAML ``id: 42``
            # loads as an int, and the gate silently renamed the stack to its
            # directory name — POST /api/stacks/42/run then 404'd a stack the
            # operator could see.  A huge hex int past the digit cap still
            # falls back (the probe eats its str() ValueError).
            sid = _field_text(s.get("id")) or p.name
            stacks.append({
                "id": _field_text(sid) or "stack",
                "name": _field_text(s.get("name")) or _field_text(p.name) or "stack",
                "path": _field_text(str(p)),
                "compose_file": _field_text(compose.name) if present else None,
                "compose_path": _field_text(str(compose)) if present else None,
                # The os-level text that actually names the file.  The
                # published ``path``/``compose_path`` fields are scrubbed for
                # Starlette's UTF-8 encode, so a surrogateescape name (one
                # non-UTF-8 byte in a directory name) published text that
                # named nothing on disk — same class as the logs tail miss.
                # ``list_stacks`` strips these before rows are published.
                "os_path": str(p),
                "os_compose_path": str(compose) if present else None,
                "containers": _str_list(s.get("containers")),
                "source": "config",
            })
            try:
                seen.add(str(p.resolve()))
            except (OSError, ValueError, RuntimeError):
                # Path.resolve() raises RuntimeError on a leftover symlink loop.
                seen.add(str(p))
        elif _truthy(s.get("containers")):
            # _truthy: a ``__bool__``-bomb ``containers`` value is junk, not
            # a stack — it used to 500 the listing instead of dropping.
            # One _field_text probe does both jobs: it scrubs the lone
            # surrogate a YAML ``id: "\ud800"`` loads as (its raw form used
            # to 500 GET /api/stacks on Starlette's UTF-8 encode), and it
            # renders a numeric YAML ``id: 42`` — the _isinst(str) gate
            # that stood here silently dropped that stack from the listing.
            # Only genuinely unrenderable ids (huge hex ints past the digit
            # cap, mappings) still skip the entry.
            sid = _field_text(s.get("id"))
            if not sid:
                continue
            # Same _field_text pass as the path branch above: YAML double
            # quotes load ``id: "\ud800"`` as a *lone surrogate* str, which
            # this branch used to hand to Starlette raw — its UTF-8 encode
            # then 500'd GET /api/stacks for every stack.
            sid = _field_text(sid)
            if not sid:
                continue
            stacks.append({
                "id": sid,
                "name": _field_text(s.get("name")) or sid,
                "path": None,
                "compose_file": None,
                "compose_path": None,
                "os_path": None,
                "os_compose_path": None,
                "containers": _str_list(s.get("containers")),
                "source": "config",
            })

    home = user_home()
    services_root = (home / "Services") if home is not None else None
    try:
        scanned = (
            sorted(services_root.glob("*/docker-compose.y*ml"))
            + sorted(services_root.glob("*/compose.y*ml"))
            if services_root is not None and services_root.is_dir()
            else []
        )
    except OSError:
        scanned = []
    for comp in scanned:
        try:
            root = str(comp.parent.resolve())
        except (OSError, RuntimeError, ValueError):
            continue
        if root in seen:
            continue
        seen.add(root)
        stacks.append({
            "id": _field_text(comp.parent.name) or "stack",
            "name": _field_text(comp.parent.name) or "stack",
            "path": _field_text(str(comp.parent)),
            "compose_file": _field_text(comp.name),
            "compose_path": _field_text(str(comp)),
            # Scan names come straight off the filesystem, so this is the
            # branch where the os text and the scrubbed text actually differ:
            # glob returns surrogateescape strs for non-UTF-8 bytes, and the
            # scrubbed twin (``?`` replacement) named a file that does not
            # exist — GET /api/compose/{id} answered ``no_compose_file`` for
            # a compose the scan had just found, and a stack run could act on
            # a *sibling* directory whose name really contains the ``?``.
            "os_path": str(comp.parent),
            "os_compose_path": str(comp),
            "containers": [],
            "source": "scan",
        })
    return stacks


def _stack_io_paths(stack: dict) -> tuple[str | None, str | None]:
    """(workdir, compose file) os-level text for I/O against *stack*.

    Falls back to the published scrubbed fields so callers that build stack
    dicts by hand (tests, tooling) keep their historical behavior.
    """
    workdir = stack.get("os_path")
    if not _isinst(workdir, str) or not workdir:
        workdir = stack.get("path")
    compose = stack.get("os_compose_path")
    if not _isinst(compose, str) or not compose:
        compose = stack.get("compose_path")
    return workdir, compose


def list_stacks() -> list:
    stacks = _stack_paths()
    by_project: dict[str, list] = {}
    by_name: dict[str, dict] = {}
    for c in _container_rows(list_containers(with_stats=False)):
        if not _isinst(c, dict):
            continue
        cid = c.get("id")
        if not _isinst(cid, str) or not cid:
            continue
        by_name[cid] = c
        proj = c.get("project")
        if _isinst(proj, str) and proj:
            by_project.setdefault(proj, []).append(cid)
    for s in stacks:
        if not _isinst(s, dict):
            continue
        found: list[str] = []
        sid = s.get("id") if _isinst(s.get("id"), str) else None
        if s.get("path"):
            proj = Path(s["path"]).name
            found = list(by_project.get(proj) or (by_project.get(sid) if sid else None) or [])
        names = s.get("containers")
        if _isinst(names, list):
            for name in names:
                if _isinst(name, str) and name in by_name and name not in found:
                    found.append(name)
        # compose project often equals directory name; also match container_name == stack id
        if sid and sid in by_name and sid not in found:
            found.append(sid)
        # music-assistant style: container name equals stack id even without compose labels
        s["running_containers"] = found
        running_ok = any(by_name.get(n, {}).get("raw_state") == "running" for n in found)
        s["status"] = "ok" if running_ok else ("exists" if found else "idle")
        # The os-level twins may carry lone surrogates (that is their whole
        # point) and would 500 Starlette's UTF-8 encode of GET /api/stacks;
        # rows publish only the scrubbed path fields.
        s.pop("os_path", None)
        s.pop("os_compose_path", None)
    return stacks


#: The four compose verbs POST /api/stacks/{id}/run accepts.
_STACK_ACTIONS = frozenset({"update", "up", "down", "pull"})


def start_stack_job(stack_id: str, action: str = "update") -> dict:
    """action: update (pull+up), up, down, pull"""
    if action not in _STACK_ACTIONS:
        # The body ``action`` used to be embedded raw in the job id
        # (``stack-<id>-<action>-<epoch>``) and the job dict: anything unknown
        # silently fell to the update branch, and a leftover lone-surrogate
        # action 500'd the run response on Starlette's UTF-8 encode — and,
        # because the poisoned job dict outlives the request, every later
        # GET /api/stacks and GET /api/stacks/jobs/{id} until the panel
        # restarted.  Same allowed-set gate as container_action / prune.
        raise api_error("container.bad_action", action=action)
    stacks = {s["id"]: s for s in _stack_paths()}
    stack = stacks.get(stack_id)
    if not stack:
        raise api_error("container.unknown_stack", stack=stack_id)
    if not stack.get("compose_path"):
        raise api_error("container.no_compose_file")

    tid = f"stack-{stack_id}-{action}-{_job_epoch()}"
    j0 = _register_job(tid, stack_id=stack_id, action=action)

    # I/O runs against the os-level path text, not the published scrubbed
    # twin: for a surrogateescape directory name the scrubbed text names a
    # different (usually nonexistent, possibly *sibling*) file.  ``as_argv``
    # still refuses argv it cannot encode, so a genuinely unspawnable name
    # fails closed in the job log instead of acting on the wrong compose.
    workdir, compose_path = _stack_io_paths(stack)

    def run():
        j = j0
        env = dict(os.environ)
        env.update(maintenance_env())
        cmds = []
        if action == "pull":
            cmds = [[DOCKER, "compose", "-f", compose_path, "pull"]]
        elif action == "up":
            cmds = [[DOCKER, "compose", "-f", compose_path, "up", "-d", "--remove-orphans"]]
        elif action == "down":
            cmds = [[DOCKER, "compose", "-f", compose_path, "down"]]
        else:  # update
            cmds = [
                [DOCKER, "compose", "-f", compose_path, "pull"],
                [DOCKER, "compose", "-f", compose_path, "up", "-d", "--remove-orphans"],
                [DOCKER, "image", "prune", "-f"],
            ]
        try:
            for cmd in cmds:
                j["log"].append(f"$ {' '.join(cmd)}")
                rc = _stream_job_command(cmd, j, cwd=workdir, env=env)
                if rc != 0:
                    j["rc"] = rc
                    j["log"].append(f"!! failed exit {rc}")
                    break
            else:
                j["rc"] = 0
                j["log"].append("== done ==")
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            j["log"].append(f"!! {_as_text(e)}")
            j["rc"] = -1
        finally:
            if j.get("rc") not in (0, None):
                _classify_job_failure(j)
            j["running"] = False
            j["finished"] = strftime_now("%H:%M:%S")
            invalidate_status()

    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "job_id": tid, "message": "job started"}


def _job_field(value) -> str | None:
    """A job-dict string echoed to clients, surrogate-scrubbed.

    Job dicts outlive the request that created them, so one poisoned field
    (a leftover lone surrogate, a non-str shape) used to 500 every later
    GET /api/stacks render until the panel restarted.  The entry gates now
    keep such values out of new jobs; this funnel keeps a dict poisoned any
    other way from taking the listing routes down with it.

    ``_isa``: a field whose ``__class__`` is a raising property used to
    detonate the bare gate and 500 the same renders (the nas8 rule).
    """
    return _as_text(value) if _isa(value, str) else None


def _job_log_lines(raw) -> list:
    """The iterable items of a job-row ``log`` field.  Never raises.

    ``list()`` through the C storage: a leftover list-subclass whose
    ``__iter__`` raises used to 500 the log route past the isinstance gate
    (the hub.jobs._log_lines rule).  ``_isa``: a ``log`` value whose
    ``__class__`` is a raising property used to detonate the gate itself.
    """
    if not _isa(raw, list):
        return []
    try:
        return list(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []


def stack_job_log(job_id: str) -> dict:
    missing = {"running": False, "rc": None, "log": "(not started yet)", "job_id": ""}
    if not _isinst(job_id, str):
        return missing
    # _plain_job: a dict-subclass row whose .get() raised used to 500 here.
    try:
        j = _plain_job(_cjobs.get(job_id))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # The lookup itself can detonate: a leftover str-subclass KEY whose
        # ``__eq__`` raises is compared against the queried id when their
        # hashes collide (same string content), and the bomb raised out of
        # ``dict.get`` — a raw 500 on the one poll that named the poisoned
        # job.  The fallback scan below re-finds it through _plain_text.
        j = None
    if j is None:
        # also allow latest job for stack
        for k, v in reversed(list(_cjobs.items())):
            row = _plain_job(v)
            if row is None:
                continue
            # _plain_text, not bare isinstance gates: a str-*subclass*
            # ``__eq__``-bomb stack_id (or key) in ANY row passed the gate
            # and still raised out of this scan — the reflected operand
            # gives the subclass priority even with the plain str on the
            # left — and 500'd the poll for every other job.
            sid = _plain_text(row.get("stack_id"))
            key = _plain_text(k)
            if sid == job_id or (key is not None and key == job_id):
                j = row
                if key is not None:
                    job_id = key
                break
    if j is None:
        return {"running": False, "rc": None, "log": "(not started yet)",
                "job_id": _as_text(job_id)}
    payload = {
        # _truthy / _job_scalar: a __bool__-bomb ``running``, an over-cap-digit
        # ``rc`` and a lone-surrogate ``started`` in a poisoned row all used
        # to 500 Starlette's encoder; the log join already scrubbed items but
        # the scalar fields were echoed raw.  _job_scalar also seals the
        # ``__class__``-property bomb that blew ``_jsonable``'s own entry gate.
        "running": _truthy(j.get("running")), "rc": _job_scalar(j.get("rc")),
        "started": _job_scalar(j.get("started")),
        "finished": _job_scalar(j.get("finished")),
        "log": "\n".join(_log_text(x) for x in _job_log_lines(j.get("log")))
               or "(waiting for output…)",
        "job_id": _as_text(job_id),
        "stack_id": _job_field(j.get("stack_id")),
        "action": _job_field(j.get("action")),
        # machine-readable failure class (container.engine_down) so the
        # SPA can translate instead of rendering raw daemon stderr
        "code": _job_field(j.get("code"))}
    cleaned = _jsonable(payload)
    return cleaned if _isinst(cleaned, dict) else missing


def latest_stack_jobs() -> list:
    # return recent unique by stack
    by = {}
    for k, v in _cjobs.items():
        row = _plain_job(v)
        if row is None:
            continue
        # _plain_text: a str-subclass stack_id in a poisoned row used to
        # detonate the truthiness check (``__len__`` bomb) or the ``by[sid]``
        # insert (``__hash__`` bomb) and 500 GET /api/stacks.
        sid = _plain_text(row.get("stack_id"))
        if sid:
            by[sid] = {**job_public(k, row)}
    return list(by.values())


def job_public(jid, j):
    j = _plain_job(j)
    if j is None:
        j = {}
    payload = {"job_id": _as_text(jid),
               "stack_id": _job_field(j.get("stack_id")),
               "action": _job_field(j.get("action")),
               "running": _truthy(j.get("running")),
               "rc": _job_scalar(j.get("rc")),
               "finished": _job_scalar(j.get("finished")),
               "code": _job_field(j.get("code"))}
    cleaned = _jsonable(payload)
    return cleaned if _isinst(cleaned, dict) else {"job_id": _as_text(jid)}
