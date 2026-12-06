"""Background maintenance job runner."""
from __future__ import annotations

import os
import signal
import subprocess
import threading

from hub import cli_args
from hub.config import cfg, maintenance_env
from hub.errors import api_error
from hub.status import invalidate_status
from hub.util import iter_capped_lines, strftime_now, utf8_env
from hub import _safe

_jobs = {}
_jobs_lock = threading.Lock()
JOB_HISTORY_MAX = 64

#: Per-line character cap for captured output.
LOG_LINE_CAP = 4096
#: Total characters retained across the log window.  The 800-line trim alone
#: still admits 800 × LOG_LINE_CAP ≈ 3 MB per job of pathological output;
#: past this cap the oldest lines are dropped first, same direction as the
#: line trim.
LOG_TOTAL_CAP = 512 * 1024

#: Default / ceiling for ``threading.Timer`` on the watchdog thread.
JOB_TIMEOUT_DEFAULT = 600
JOB_TIMEOUT_MAX = 24 * 3600

# Real control flow must keep propagating even through the bomb guards (the
# nas13/modules12/logs12/json13 convention): swallowing a Ctrl-C or an
# interpreter shutdown to save one JSON field would turn the sanitizer into a
# hang. Everything else BaseException-shaped that a malformed raises out of
# its own hooks is a bomb like any other — every guard below can otherwise
# stop at ``except Exception``, so a malformed whose hooks raise a
# *BaseException* subclass sailed past all three Maintenance routes' nets at
# once.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


_isinst = _safe.safe_isinstance


_real = _safe.safe_real


def _clamp_timeout(raw, default: int = JOB_TIMEOUT_DEFAULT) -> int:
    """Positive seconds for ``threading.Timer`` / ``Event.wait``."""
    # ``type(raw) is bool``, not isinstance: bool cannot be subclassed, and
    # the exact check never reads a malformed value's bombing ``__class__``.
    if type(raw) is bool or raw is None:
        return default
    if _isinst(raw, (bytes, bytearray)):
        return default
    if _isinst(raw, float):
        if type(raw) is not float:
            try:
                # Base coercion first: a float-subclass timeout whose
                # ``__eq__``/``__ne__`` raised can otherwise blow the NaN
                # probe below straight out of run_watchdog's pre-try clamp.
                raw = float.__float__(raw)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return default
        if raw != raw or raw in (float("inf"), float("-inf")):
            return default
    try:
        n = int(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Broad on purpose: an int-subclass ``__int__``/``__index__`` bomb
        # (or a ``__class__`` bomb with no numeric protocol at all) raised
        # RuntimeError here, past the old (TypeError, ValueError,
        # OverflowError) net — and a BaseException-shaped bomb rode past
        # even the broad Exception net into the watchdog thread.
        return default
    if n < 1:
        return default
    if n > JOB_TIMEOUT_MAX:
        return JOB_TIMEOUT_MAX
    return n


def run_watchdog(argv, *, timeout, log, env=None, cwd=None):
    """Run *argv* under a kill-the-group watchdog, streaming output into *log*.

    Extracted from :func:`start_job` so the scheduler engine
    (hub/scheduler_svc.py) reuses the exact same executor semantics instead of
    growing a second, subtly different one:

    * ``for line in p.stdout`` blocks until the child writes or closes the
      pipe, so the deadline cannot be enforced from inside the read loop: a
      silent command (no output at all) never iterates once.  A watchdog timer
      runs independently and kills the process group, which closes the pipe
      and releases the reader.  ``start_new_session`` lets killpg take the
      child's descendants down with it.
    * *log* is a caller-owned list; it is trimmed in place so a chatty command
      cannot grow memory without bound.  The caller keeps whatever reference it
      handed in, so live tailing keeps working.
    * Output is additionally byte-capped, per line and in total
      (:data:`LOG_LINE_CAP` / :data:`LOG_TOTAL_CAP`): the line trim alone
      cannot defend against one enormous line, which ``for line in stdout``
      would buffer whole before the trim ever saw it.

    Returns the exit code: 124 on timeout (matching GNU timeout), the child's
    own code otherwise, and -1 when the process could not be run at all.
    """
    timed_out = threading.Event()
    argv = cli_args.as_argv(argv)
    if argv is None:
        log.append("!! invalid argv")
        return -1
    timeout = _clamp_timeout(timeout)
    try:
        with subprocess.Popen(
            argv,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            # errors="replace": a stray non-UTF-8 byte in job output must
            # degrade to a replacement character, not kill the read loop.
            text=True, errors="replace", env=utf8_env(env), cwd=cwd, start_new_session=True,
        ) as p:
            def _reap():
                """Signal the whole group; SIGTERM first, then SIGKILL."""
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
                    log.append(f"!! timeout after {timeout}s - terminating")
                    _reap()

            watchdog = threading.Timer(timeout, _on_deadline)
            watchdog.daemon = True
            watchdog.start()
            try:
                # Cheap running total; recomputed after every line trim so
                # the two caps cannot drift apart.  Seeded from the caller's
                # pre-existing lines (the "$ command" header and friends).
                total = sum(len(x) for x in log)
                for line in iter_capped_lines(p.stdout, LOG_LINE_CAP):
                    log.append(line)
                    total += len(line)
                    if len(log) > 800:
                        del log[:200]
                        total = sum(len(x) for x in log)
                    while total > LOG_TOTAL_CAP and len(log) > 1:
                        total -= len(log.pop(0))
            finally:
                watchdog.cancel()
                # stdout EOF usually means the child is done, but it may not
                # have been reaped yet.
                if p.poll() is None:
                    try:
                        p.wait(timeout=2)
                        # After stdout EOF the child is normally exiting; this
                        # wait is the reap, not a second blocking pipe read.
                    except subprocess.TimeoutExpired:
                        _reap()
        if timed_out.is_set():
            return 124
        return p.returncode if p.returncode is not None else -1
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        # BaseException too: a malformed Popen stub (tests and tooling patch
        # it) raising a BaseException subclass can otherwise sail past the old
        # ``except Exception`` and kill the job/scheduler thread with the row
        # parked "running" — the run was never journalled.
        log.append(f"!! error: {_error_text(e)}")
        return -1


_plain_dict = _safe.plain_dict


_mapping_get = _safe.mapping_get


_truthy = _safe.safe_truthy


_str_text = _safe.str_text




_decode_bytes = _safe.decode_bytes_or_str


#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never Maintenance data.
#: Applied to the *coercion* arms only: real str storage is data (a job's
#: own log line quoting a Python repr serves verbatim).


_utf8_text = _safe.as_text


_key_text = _safe.key_text


def _error_text(exc) -> str:
    """``!! error:`` detail that cannot carry a heap address into a log tail.

    An exception's ``str()`` renders its *message objects*, so a malformed
    Popen stub / env seam raising with a junk arg answered the default
    ``object.__repr__`` — ``<X object at 0x7f...>``, a raw heap address —
    which the job log carried verbatim onto GET /api/maintenance/{tid}/log
    (real str storage is data to ``_log_lines``, so the walk scrub never saw
    it; the belt belongs at the seam where the exception is coerced).
    ``_utf8_text`` scrubs the address shape to ``""``; the type name keeps the
    diagnosis a failure line exists to give.
    """
    text = _utf8_text(exc)
    if text:
        return text
    try:
        return type(exc).__name__
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return "error"


_jsonable = _safe.jsonable


def _task_id(raw) -> str:
    """Configured task identity as text; ``""`` drops the entry.

    YAML hex/octal (``id: 0x2A5F``) loads *already-int* — uncapped, because
    ``int(x, 16)`` is exempt from CPython's 4300-digit conversion limit — and
    the strict ``isinstance(str)`` gate silently hid the whole task from GET
    /api/maintenance (the logs_svc._config_text rule). A renderable int
    coerces through the ``str()`` probe; an over-malformed cap — whose
    ``str()`` raises the same digit-cap ValueError ``json.dumps`` would —
    drops only its entry. bool passes ``isinstance(int)`` and must not become
    ``"True"``.

    The result is surrogate-scrubbed *before* it becomes the mapping key:
    ``_jsonable`` already scrubbed the row's ``id`` value, so a malformed
    ``\\ud800`` id was listed with the scrubbed ``?`` form while the key kept
    the raw surrogate — POST /api/maintenance/{tid}/run could never match the
    id the list showed, and the mapping itself was not UTF-8 encodable.

    Newlines get the same treatment: Starlette's ``{tid:path}`` convertor is
    ``.*`` compiled without DOTALL, and ``.`` matches every decoded path
    character *except* ``\n`` — so a YAML literal-block / ``"a\nb"`` id was
    listed with a Run button whose percent-encoded ``%0A`` request could
    never match the run or log route (the maint4 slash-id class again; every
    other control character routes fine).  The id is only ever a mapping
    key, so folding the newline to a space keeps the task runnable.
    
    """
    if _isinst(raw, str):
        # _str_text returns an exact str for real str storage, so a bombing
        # subclass cannot reach the bound calls below.
        text = _str_text(raw)
        if text is not None:
            return text.replace("\r\n", "\n").replace("\n", " ").strip()
    if type(raw) is bool or not _isinst(raw, int):
        return ""
    if type(raw) is not int:
        try:
            # Base coercion first: an int-subclass id whose ``__str__`` raised
            # anything but the digit-cap ValueError can otherwise trigger HTTP
            # 500 GET /api/maintenance for every task.
            raw = int.__index__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    try:
        return str(raw)
    except ValueError:
        return ""


def maintenance_tasks():
    out = {}
    # Guarded snapshot + unbound ``dict.get`` (the config.settings_section
    # convention): a malformed cfg() root that is a dict *subclass* with a
    # bombing ``.get`` — or a snapshot provider that raises outright — can
    # otherwise trigger HTTP 500 GET /api/maintenance AND POST
    # /api/maintenance/{tid}/run (which walks this list before matching the
    # id), while the log route stayed up over the very same poisoned state.
    # The unbound builtin reads the C-level storage underneath the override.
    try:
        data = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A snapshot provider raising a BaseException subclass (the nas13
        # watchdog shape) can otherwise sail past the old ``except Exception``
        # and 500 GET /api/maintenance and the run route's task walk.
        data = None
    if _isinst(data, dict):
        try:
            raw = dict.get(data, "maintenance")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # The unbound builtin is a descriptor bound to the real dict
            # layout: a liar whose ``__class__`` merely *answers* dict (the
            # modules9 impostor class — real type is no dict at all) passes
            # _isinst above and then TypeErrors right here, which can
            # otherwise trigger HTTP 500 GET /api/maintenance AND POST
            # /api/maintenance/{tid}/run from outside every net. A raise means
            # "not really a dict": the impostor root degrades to the empty
            # listing.
            raw = None
    else:
        raw = None
    if _isinst(raw, list):
        # Unbound base iteration, real layout first-come (the maint14 recovery
        # of the jobs13/nas13 rule at sequence rank): a malformed
        # list-subclass whose __iter__ raises can otherwise trigger HTTP 500
        # GET /api/maintenance — one raising a BaseException subclass kept
        # doing so past the old ``except Exception`` — and the guarded bound
        # ``list()`` that sealed it still dispatched the override, vaporising
        # perfectly walkable real rows to the empty listing. ``list.__iter__``
        # / ``tuple.__iter__`` read the C-level storage underneath the bomb; a
        # total impostor claiming list (every descriptor refuses it) keeps
        # degrading to the empty listing, and only genuine control flow keeps
        # propagating.
        rows = None
        for base in (list, tuple):
            try:
                rows = list(base.__iter__(raw))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
            break
        if rows is None:
            rows = []
    else:
        rows = []
    for t in rows:
        # _plain_dict, not a bare isinstance: a malformed dict-subclass row
        # whose .get() raised can otherwise trigger HTTP 500 the list route
        # one line later.
        row = _plain_dict(t)
        if row is None:
            continue
        # _mapping_get, not row.get: a malformed hash-shadowing key whose
        # ``__eq__`` bombs can otherwise trigger HTTP 500 the list route AND
        # the run route (which walks this listing) straight out of the
        # plain-dict probe.
        tid = _task_id(_mapping_get(row, "id"))
        if not tid:
            continue
        cleaned = _jsonable(row)
        if _isinst(cleaned, dict):
            # The id is written onto the *cleaned* copy, whose keys are all
            # laundered exact strs — assigning through the poisoned source row
            # can otherwise dispatch a shadowing bomb key's ``__eq__`` on the
            # insert probe. tid is already scrubbed, so this key equals
            # cleaned["id"] — the id the list serves is the id the run/log
            # routes can find.
            cleaned["id"] = tid
            out[tid] = cleaned
    return out


def lookup_maintenance_task(tid):
    """One configured task for POST /api/maintenance/{tid}/run.  Never raises."""
    if not _isinst(tid, str):
        return None
    try:
        tasks = maintenance_tasks()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    row = _plain_dict(_mapping_get(tasks, tid))
    return row if row else None


def _jobs_row(tid: str):
    """``_jobs.get(tid)`` that survives a malformed bomb *key* — or a malformed bomb
    *table*.
    """
    try:
        return dict.get(_jobs, tid)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A stored bomb key whose ``__eq__`` raises a BaseException subclass
        # can otherwise escape the old ``except Exception`` and 500 the
        # listing before the rescue scan below ever ran.
        pass
    try:
        items = list(dict.items(_jobs))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Not really a dict (the modules9 impostor class): there is no
        # C-level storage to read, so there is no row to find.
        return None
    for k, v in items:
        if not _isinst(k, str):
            continue
        try:
            same = str.__eq__(k, tid)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A liar whose ``__class__`` *answers* str (the modules9 impostor
            # class — real type is no str at all) passes the _isinst gate
            # above, and the unbound descriptor then refuses it with TypeError
            # — out of the rescue scan itself, which can otherwise trigger
            # HTTP 500 the list and log routes the scan exists to save. A
            # raise means "not really a str": the impostor key is junk and
            # cannot be the probed tid.
            continue
        if same is True:
            return v
    return None


def job_state(tid):
    empty = {"running": False, "rc": None, "finished": None}
    if not _isinst(tid, str):
        return empty
    # _plain_dict + _truthy: a malformed dict-subclass row (or a __bool__-bomb
    # ``running`` value) can otherwise trigger HTTP 500 GET /api/maintenance
    # for every task.
    j = _plain_dict(_jobs_row(tid))
    if j is None:
        return empty
    # _mapping_get: the plain-dict copy keeps a malformed hash-shadowing bomb
    # key, whose ``__eq__`` can otherwise detonate these probes and 500 the
    # list route; only the shadowed field degrades.
    cleaned = _jsonable({
        "running": _truthy(_mapping_get(j, "running")),
        "rc": _mapping_get(j, "rc"),
        "finished": _mapping_get(j, "finished"),
    })
    return cleaned if _isinst(cleaned, dict) else empty


def get_job(tid):
    if not _isinst(tid, str):
        return None
    # The plain-dict copy also neutralises a subclass .get() bomb for the
    # only caller (job_log); rows this module writes are already plain.
    return _plain_dict(_jobs_row(tid))


def _log_lines(raw) -> list[str]:
    """String lines from a malformed job-row ``log`` field. Never raises."""
    if _isinst(raw, str):
        # Laundered before the truth test: a str-subclass ``__bool__``/
        # ``__len__`` bomb can otherwise blow ``if raw`` right here.
        text = _str_text(raw)
        if text is not None:
            return [text] if text else []
    if not _isinst(raw, (list, tuple)) and not _real(raw, (list, tuple)):
        return []
    items = None
    for base in (list, tuple):
        try:
            # Unbound: a malformed list-subclass whose __iter__ raises can
            # otherwise trigger HTTP 500 the log route past the isinstance
            # gate — and, once guarded, still vaporised its perfectly walkable
            # real lines.
            items = list(base.__iter__(raw))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        break
    if items is None:
        return []
    out: list[str] = []
    for item in items:
        if _isinst(item, str):
            # _str_text launders a str-subclass line to an exact str: a
            # malformed whose bound methods bomb cannot reach str.join or the
            # encoder downstream. Empty laundered junk is dropped, and a
            # lying-str claim over real bytes storage decodes below.
            text = _str_text(item)
            if text:
                out.append(text)
            if text is not None:
                continue
        if _isinst(item, (bytes, bytearray)):
            # Unbound base decode: a bytes-subclass ``decode`` bomb in a
            # malformed log list can otherwise trigger HTTP 500 GET
            # /api/maintenance/{tid}/log.
            out.append(_decode_bytes(item))
    return out


def job_log(tid):
    """Live tail payload for GET /api/maintenance/{tid}/log.  Never raises."""
    missing = {"running": False, "rc": None, "log": "(not run yet)"}
    if not _isinst(tid, str):
        return missing
    j = get_job(tid)
    if j is None:
        return missing
    # _mapping_get throughout: a malformed hash-shadowing bomb key in the row
    # can otherwise trigger HTTP 500 this route from any of the five field
    # probes.
    text = "\n".join(_log_lines(_mapping_get(j, "log")))
    cleaned = _jsonable({
        "running": _truthy(_mapping_get(j, "running")),
        "rc": _mapping_get(j, "rc"),
        "started": _mapping_get(j, "started"),
        "finished": _mapping_get(j, "finished"),
        "log": text or "(waiting for output…)",
    })
    return cleaned if _isinst(cleaned, dict) else missing


def maintenance_view() -> list:
    """Fully-laundered list rows for GET /api/maintenance.  Never raises.

    Owning the shape here keeps the union guards in one place: ``_plain_dict``
    absorbs a subclass row, ``_mapping_get`` degrades a shadowed field to its
    default, ``_truthy`` fails a ``__bool__``-bomb closed, and ``_jsonable``
    launders the whole entry before it reaches Starlette's encoder.  A row
    that cannot answer anything but its id still lists under that id.

    maint13: every guard along this pipe stopped at ``except Exception``, so a
    malformed whose hook raises a *BaseException* subclass (the
    nas13/modules12 watchdog shape) sailed past all of them at once — a
    ``__class__`` bomb blew ``_isinst`` (the gate every arm stands on), an
    ``__eq__`` bomb blew ``_mapping_get`` / ``_jobs_row``, ``__bool__`` blew
    ``_truthy`` under job_state's merge, ``__str__`` / ``__iter__`` blew
    ``_utf8_text`` / ``_jsonable`` / the row materialisers, and a raising
    cfg() blew ``maintenance_tasks`` — each a raw 500 on GET /api/maintenance.
    Every guard now re-raises genuine control flow (KeyboardInterrupt,
    SystemExit) and launders everything else BaseException-shaped exactly like
    its Exception twin.
    """
    out: list = []
    try:
        tasks = maintenance_tasks()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return out
    try:
        items = list(dict.items(tasks)) if _isinst(tasks, dict) else []
    except _CONTROL_FLOW:
        raise
    except BaseException:
        items = []
    for tid, task in items:
        if not _isinst(tid, str):
            continue
        row = _plain_dict(task)
        if row is None:
            row = {}
        # ``name or id`` through the fail-closed truthy guard: a malformed
        # ``name`` whose ``__bool__`` bombs can otherwise blow the route's
        # ``or``.
        name = _mapping_get(row, "name")
        if not _truthy(name):
            name = tid
        entry = {
            "id": tid,
            "name": name,
            "desc": _mapping_get(row, "desc", ""),
            # ``bool(...)`` at the route dispatched a malformed ``confirm``'s
            # ``__bool__`` bomb; ``_truthy`` fails it closed instead.
            "confirm": _truthy(_mapping_get(row, "confirm")),
        }
        state = job_state(tid)
        if _isinst(state, dict):
            for field in ("running", "rc", "finished"):
                entry[field] = _mapping_get(state, field)
        cleaned = _jsonable(entry)
        out.append(cleaned if _isinst(cleaned, dict) else {"id": tid})
    return out


def _jobs_values() -> list:
    """Snapshot of the table's rows through the unbound builtin."""
    try:
        return list(dict.values(_jobs))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []


def _store_job_row(tid: str, row: dict) -> None:
    """Insert *row* under the exact-str *tid*; never raises."""
    global _jobs
    try:
        if tid not in _jobs and len(_jobs) >= JOB_HISTORY_MAX:
            for k in [k for k, v in list(dict.items(_jobs)) if not _row_running(v)]:
                if len(_jobs) < JOB_HISTORY_MAX:
                    break
                dict.pop(_jobs, k, None)
        dict.__setitem__(_jobs, tid, row)
        return
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    try:
        items = list(dict.items(_jobs))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        items = []
    table: dict = {}
    for k, v in items:
        key = _utf8_text(k)
        if key:
            table[key] = v
    table[tid] = row
    _jobs = table


def _row_running(j) -> bool:
    """Whether a (possibly junk) ``_jobs`` row counts as a live job.

    ``isinstance(j, dict) and j.get("running")`` let a malformed dict-subclass
    row raise from ``.get()`` — or a ``__bool__``-bomb value raise inside
    ``any()`` — and 500 POST /api/maintenance/{tid}/run for every task.
    ``_mapping_get``, not ``row.get``: a hash-shadowing bomb *key* in an
    otherwise-plain row took the same route down through the copy.
    """
    row = _plain_dict(j)
    if row is None:
        return False
    return _truthy(_mapping_get(row, "running"))


def start_job(task):
    task = _plain_dict(task)
    # _mapping_get: a malformed hash-shadowing bomb key beside "id" (tools_svc
    # hands start_job its own dicts) can otherwise detonate this probe
    # straight into the calling route.
    tid = _mapping_get(task, "id")
    # _isinst: a malformed id whose ``__class__`` is a raising property
    # (tools_svc hands start_job its own dicts) can otherwise detonate this
    # gate straight into the calling route.
    if not _isinst(tid, str):
        return None
    # Exact-str copy before the emptiness probe and the ``_jobs`` insert: a
    # malformed str-*subclass* id (tools_svc hands start_job its own dicts)
    # whose ``__bool__`` / ``__hash__`` raised can otherwise blow ``not tid``
    # or the mapping insert straight into the calling route.
    tid = _utf8_text(tid)
    if not tid:
        return None
    row = {"running": True, "rc": None, "log": [],
           "started": strftime_now("%H:%M:%S"), "finished": None}
    with _jobs_lock:
        # _jobs_values / _store_job_row, not bound calls: a malformed table
        # that is itself a dict-subclass (or a ``__class__`` liar) can
        # otherwise trigger HTTP 500 this route from its own ``.values()`` /
        # insert overrides.
        if any(_row_running(j) for j in _jobs_values()):
            raise api_error("jobs.already_running")
        _store_job_row(tid, row)

    def run():
        # The captured row, not a ``_jobs[tid]`` re-lookup: a malformed bomb
        # key sharing tid's hash can otherwise blow the lookup inside the job
        # thread — before the try block below — leaving the row parked
        # "running" forever and the single-runner mutex wedged.
        j = row
        try:
            env = dict(os.environ)
            env.update(maintenance_env())
            # _mapping_get: a shadowing bomb key beside "timeout"/"command"
            # is caught by the except below either way, but degrading field-
            # level keeps the "!! invalid command" diagnosis instead of an
            # opaque "!! error" for the whole job.
            timeout = _clamp_timeout(_mapping_get(task, "timeout"))
            command = _str_text(_mapping_get(task, "command")) or ""
            if not command.strip():
                # A task with no usable command (missing from services.yaml,
                # or a junk stale _jsonable dropped to None) can otherwise
                # finish rc -1 with an EMPTY log: the modal showed "(waiting
                # for output…)" under a failure badge with nothing to say why.
                j["log"].append("!! invalid command")
                j["rc"] = -1
                return
            j["rc"] = run_watchdog(
                ["/bin/bash", "-c", command],
                timeout=timeout, log=j["log"], env=env,
            )
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            # Same silent loss one layer up: a failure before run_watchdog (a
            # poisoned maintenance_env read, a junk row) left rc -1 with no
            # explanation at all. BaseException too: a bomb riding the
            # env/field seams can otherwise kill the job thread past the old
            # ``except Exception`` with the log empty.
            try:
                j["log"].append(f"!! error: {_error_text(e)}")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
            j["rc"] = -1
        finally:
            j["running"] = False
            j["finished"] = strftime_now("%H:%M:%S")
            invalidate_status()
    threading.Thread(target=run, daemon=True).start()
