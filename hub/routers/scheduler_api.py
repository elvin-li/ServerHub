"""Panel scheduler API: CRUD, enable/disable, run-now, run history.

Complements the existing read-only launchd view (``GET /api/scheduler`` in
unraid_parity/system_extra): those list what *macOS* schedules; these manage
what *the panel* schedules (hub/scheduler_svc.py).

Everything here is admin-only by construction: hub/auth.py routes member
sessions through a small read-only whitelist that does not include any
``/api/scheduler/jobs`` or ``/api/backups/rsync`` path, so a non-admin session
gets ``auth.admin_required`` before any handler below runs.  Every mutation is
audited with the operator's name; for shell jobs the command text itself is
part of the audit record.
"""
from __future__ import annotations

import re
from typing import Any, Optional

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from hub import audit, rsync_svc, scheduler_svc
from hub.auth import request_client_id, request_username
from hub.errors import api_error

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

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


router = APIRouter(tags=["scheduler"])

_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_STACK_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,40}\Z")

_MAX_COMMAND_LEN = 4000


class JobBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Optional[str] = None
    name: str = Field(..., max_length=80)
    type: str
    cron: str
    enabled: bool = True
    timeout: Optional[int] = None
    params: dict[str, Any] = Field(default_factory=dict)


class EnableBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


def _validated_params(job_type: str, params: dict) -> dict:
    """Per-type parameter validation; returns exactly what will be stored."""
    params = params or {}
    if job_type == "command":
        command = scheduler_svc._command_text(params.get("command"))
        if not command or len(command) > _MAX_COMMAND_LEN:
            raise api_error("scheduler.bad_params", field="command")
        return {"command": command}
    if job_type == "rsync":
        # rsync_svc owns the grammar (paths, remotes, excludes) and raises its
        # own rsync.* codes; storing its normalised output means the runner
        # executes exactly what was validated.
        return rsync_svc.validated(params)
    if job_type == "stack_backup":
        stack_id = str(params.get("stack_id") or "").strip()
        if not _STACK_ID_RE.match(stack_id):
            raise api_error("scheduler.bad_params", field="stack_id")
        out: dict[str, Any] = {"stack_id": stack_id}
        retain = params.get("retain")
        if retain not in (None, ""):
            # ``retain`` is how many backups survive pruning, so a value
            # ``int()`` merely coerces must not reach it: JSON ``true`` became
            # 1 (prune every backup but the newest) and ``7.9`` became 7.
            if type(retain) is bool or (
                _isinst(retain, float) and not float(retain).is_integer()
            ):
                raise api_error("scheduler.bad_params", field="retain")
            try:
                retain = int(retain)
            except (TypeError, ValueError, OverflowError):
                raise api_error("scheduler.bad_params", field="retain")
            if not 1 <= retain <= 365:
                raise api_error("scheduler.bad_params", field="retain")
            out["retain"] = retain
        return out
    if job_type == "snapshot":
        return {}
    raise api_error("scheduler.bad_type", type=job_type)


def _validated_record(body: JobBody, jid: str) -> dict:
    name = body.name.strip()
    if not name:
        raise api_error("scheduler.bad_name")
    if body.type not in scheduler_svc.JOB_TYPES:
        raise api_error("scheduler.bad_type", type=body.type)
    cron = body.cron.strip()
    if not scheduler_svc.valid_cron(cron):
        raise api_error("scheduler.bad_cron", cron=cron[:80])
    record: dict[str, Any] = {
        "id": jid,
        "name": name,
        "type": body.type,
        "cron": cron,
        "enabled": bool(body.enabled),
        "params": _validated_params(body.type, body.params),
    }
    if body.timeout is not None:
        try:
            timeout = int(body.timeout)
        except (TypeError, ValueError, OverflowError):
            raise api_error("scheduler.bad_params", field="timeout")
        if not 1 <= timeout <= scheduler_svc.MAX_TIMEOUT:
            raise api_error("scheduler.bad_params", field="timeout")
        record["timeout"] = timeout
    return record


#: Distinguishes "caller did not preload the last run" from "job never ran".
_LAST_UNSET = object()


def _public_job(job: dict, last=_LAST_UNSET) -> dict:
    """One job as the UI sees it: definition plus live scheduling state.

    *last* lets the list endpoint pass a preloaded record (one journal read
    for all jobs) instead of re-reading the whole run journal per row.

    The copy is laundered through ``_jsonable`` *before* the state fields
    are written onto it, not after: the old ``dict(job)`` copy kept the
    row's keys intact, and each ``out[...] =`` insert hash-probes the dict —
    comparing the interned field name against every stored key whose hash
    collides, which dispatches into that key's own ``__eq__``.  A leftover
    hash-shadowing bomb key with "id"/"next_run"/"running"/"last"'s text
    used to detonate the insert and 500 GET /api/scheduler/jobs (and the
    create/update/enable echoes) before the trailing launder ever ran.
    ``_jsonable`` rebuilds every key as an exact str, so the inserts below
    only ever touch plain keys, and the values written are exact
    primitives / already-laundered records — the result stays encodable.
    """
    cleaned = scheduler_svc._jsonable(job)
    out = cleaned if _isinst(cleaned, dict) else {}
    jid = scheduler_svc._job_id(job)
    if jid:
        # Serve the identity the mutation routes match: a numeric YAML id
        # is fired (and journalled) as its str() form, so the row must carry
        # that same string or the UI's enable/delete/run URLs 404.
        out["id"] = jid
    # _mapping_get, not ``job.get``: a leftover hash-shadowing bomb key
    # with "cron"'s text used to detonate the bare probe and 500 the list
    # route for every job.
    out["next_run"] = (
        scheduler_svc.next_run_ts(scheduler_svc._mapping_get(job, "cron"))
        if scheduler_svc.job_enabled(job) else None
    )
    out["running"] = scheduler_svc.is_running(jid)
    if last is _LAST_UNSET:
        last = scheduler_svc.last_run(jid)
    # *last* is a _jsonable product (the journal readers launder every
    # record), so its keys are exact strs and the bound ``.get`` is safe.
    out["last"] = (
        {k: last.get(k) for k in ("ts", "end", "status", "rc", "duration", "trigger")}
        if _isinst(last, dict) else None
    )
    return out


def _audit_fields(record: dict) -> dict:
    """What a job mutation writes to the audit trail.

    The shell command is deliberately included: an audit line that says "a job
    changed" without saying what it now executes answers nothing.
    """
    # _mapping_get throughout, not bound ``record.get``: the delete/enable/
    # run-now routes pass the *stored* row (get_job's plain-dict copy keeps
    # the row's keys intact), and a leftover hash-shadowing bomb key with
    # any of these field names' text used to detonate the bare probe and
    # 500 the audited mutation after validation had already passed.
    fields = {
        "job_id": scheduler_svc._mapping_get(record, "id"),
        "job_name": scheduler_svc._mapping_get(record, "name"),
        "job_type": scheduler_svc._mapping_get(record, "type"),
        "cron": scheduler_svc._mapping_get(record, "cron"),
        "enabled": scheduler_svc._mapping_get(record, "enabled"),
    }
    # Guarded equality, the _matches_id shape: ``==`` reflects into the
    # stored value's own ``__eq__``, and a leftover eq-bomb ``type`` on a
    # journalled job used to raise here and 500 the audited mutation
    # (delete / enable / run-now) after validation had already passed.
    # BaseException too (the scheduler_svc._CONTROL_FLOW convention): a
    # bomb raising a BaseException subclass sailed past the old
    # ``except Exception`` out of the same routes.
    try:
        is_command = fields["job_type"] == "command"
    except scheduler_svc._CONTROL_FLOW:
        raise
    except BaseException:
        is_command = False
    if is_command:
        # _plain_dict, not a bare isinstance: a leftover dict-subclass
        # ``params`` whose ``.get()`` raised used to 500 the audited
        # mutation (delete / enable / run-now) after validation had
        # already passed.  _mapping_get on the copy too: the plain-dict
        # copy keeps a hash-shadowing bomb key beside "command".
        params = scheduler_svc._plain_dict(
            scheduler_svc._mapping_get(record, "params"))
        fields["command"] = (
            scheduler_svc._mapping_get(params, "command") if params else None
        )
    return fields


def _bridged_smart_schedule() -> dict | None:
    """The SMART self-test schedule, shown read-only among panel jobs.

    Deliberately *not* absorbed into the cron engine: smart_test_svc's own
    scheduler is interval-based and intentionally catches up after sleep (a
    Mac that slept through the deadline still gets its weekly disk test on
    wake), whereas this engine's cron semantics drop missed triggers.
    Converting it would silently change disk-test cadence on sleep-prone
    machines, so the existing thread keeps running unchanged and this entry
    only *shows* it, pointing at the SMART page for edits.
    """
    try:
        from hub import smart_test_svc
        schedule = smart_test_svc.get_schedule()
        if not _isinst(schedule, dict):
            return None
        interval = schedule.get("interval") or "off"
        if not _isinst(interval, str):
            interval = "off"
        period = smart_test_svc.SCHEDULE_INTERVALS.get(interval, 0)
        try:
            last = float(schedule.get("last_run") or 0)
        except scheduler_svc._CONTROL_FLOW:
            raise
        except BaseException:
            # The old net named only (TypeError, ValueError, OverflowError):
            # a leftover ``last_run`` whose ``__float__``/``__bool__`` raised
            # RuntimeError — let alone a BaseException subclass — fell to the
            # blanket catch below and silently dropped the whole bridged row
            # instead of degrading this one field (the nas13 percent-probe
            # rule).
            last = 0.0
        if last != last or last in (float("inf"), float("-inf")):
            last = 0.0
        try:
            last_i = int(last)
        except (OverflowError, ValueError):
            last_i = 0
        next_run = None
        if period:
            try:
                next_run = int(last + period)
            except (OverflowError, ValueError):
                next_run = None
        devices = schedule.get("devices") or []
        if not _isinst(devices, list):
            devices = []
        row = {
            "id": "smart-selftest",
            "name": "SMART self-test",
            "type": "smart_test",
            "readonly": True,
            "enabled": interval != "off" and bool(devices),
            "interval": interval,
            "kind": schedule.get("kind"),
            "devices": devices,
            "last_run": last_i,
            "next_run": next_run,
        }
        # YAML ``kind: .inf`` / a date / ``!!set`` devices / leftover
        # ``[Infinity]`` used to 500 GET /api/scheduler/jobs under
        # Starlette's allow_nan=False encoder.
        cleaned = scheduler_svc._jsonable(row)
        return cleaned if _isinst(cleaned, dict) else None
    except scheduler_svc._CONTROL_FLOW:
        raise
    except BaseException:
        # A leftover smart_test_svc schedule provider (or a bomb field the
        # probes above dispatch into) raising a BaseException subclass used
        # to sail past the old ``except Exception`` and 500
        # GET /api/scheduler/jobs; the read-only bridge row just drops.
        return None


@router.get("/api/scheduler/jobs")
def list_jobs():
    last_by_job = scheduler_svc.last_runs_by_job()
    return {
        "jobs": [
            _public_job(j, last=last_by_job.get(scheduler_svc._job_id(j)))
            for j in scheduler_svc.list_jobs()
        ],
        "system": [b for b in (_bridged_smart_schedule(),) if b],
        "types": list(scheduler_svc.JOB_TYPES),
    }


@router.post("/api/scheduler/jobs")
def create_job(body: JobBody, request: Request):
    jid = (body.id or scheduler_svc.new_job_id()).strip()
    if not _ID_RE.match(jid):
        raise api_error("scheduler.bad_id")
    record = _validated_record(body, jid)
    # Insert-only under the write lock: a pre-check with get_job() raced a
    # concurrent create of the same id, and the loser silently overwrote
    # the winner's job instead of getting this 409.
    if not scheduler_svc.save_job(record, mode="create"):
        raise api_error("scheduler.exists", id=jid)
    audit.record(audit.SCHEDULE_JOB_CREATED,
                 username=request_username(request),
                 client=request_client_id(request), **_audit_fields(record))
    return {"ok": True, "job": _public_job(record)}


@router.put("/api/scheduler/jobs/{jid}")
def update_job(jid: str, body: JobBody, request: Request):
    if not _ID_RE.match(jid):
        raise api_error("scheduler.bad_id")
    record = _validated_record(body, jid)
    # Replace-only under the write lock: the pre-check + unconditional save
    # let an update racing a delete re-create the job it had just removed.
    if not scheduler_svc.save_job(record, mode="update"):
        raise api_error("scheduler.not_found", id=jid)
    audit.record(audit.SCHEDULE_JOB_UPDATED,
                 username=request_username(request),
                 client=request_client_id(request), **_audit_fields(record))
    return {"ok": True, "job": _public_job(record)}


@router.delete("/api/scheduler/jobs/{jid}")
def delete_job(jid: str, request: Request):
    if not _ID_RE.match(jid):
        raise api_error("scheduler.bad_id")
    job = scheduler_svc.get_job(jid)
    if job is None or not scheduler_svc.delete_job(jid):
        raise api_error("scheduler.not_found", id=jid)
    audit.record(audit.SCHEDULE_JOB_DELETED,
                 username=request_username(request),
                 client=request_client_id(request), **_audit_fields(job))
    return {"ok": True}


@router.post("/api/scheduler/jobs/{jid}/enable")
def enable_job(jid: str, body: EnableBody, request: Request):
    if not _ID_RE.match(jid):
        raise api_error("scheduler.bad_id")
    job = scheduler_svc.set_enabled(jid, body.enabled)
    if job is None:
        raise api_error("scheduler.not_found", id=jid)
    audit.record(audit.SCHEDULE_JOB_UPDATED,
                 username=request_username(request),
                 client=request_client_id(request), **_audit_fields(job))
    return {"ok": True, "job": _public_job(job)}


@router.post("/api/scheduler/jobs/{jid}/run-now")
def run_job_now(jid: str, request: Request):
    if not _ID_RE.match(jid):
        raise api_error("scheduler.bad_id")
    job = scheduler_svc.get_job(jid)
    if job is None:
        raise api_error("scheduler.not_found", id=jid)
    if scheduler_svc.is_running(jid):
        raise api_error("scheduler.running")
    audit.record(audit.SCHEDULE_JOB_RUN,
                 username=request_username(request),
                 client=request_client_id(request), **_audit_fields(job))
    return scheduler_svc.run_job_now(jid)


@router.get("/api/scheduler/jobs/{jid}/runs")
def job_runs(jid: str, limit: int = 20):
    if not _ID_RE.match(jid):
        raise api_error("scheduler.bad_id")
    try:
        cap = max(1, min(int(limit), 200))
    except (TypeError, ValueError, OverflowError):
        cap = 20
    return {"runs": scheduler_svc.runs(jid, limit=cap)}


@router.get("/api/scheduler/runs")
def all_runs(limit: int = 50):
    try:
        cap = max(1, min(int(limit), 200))
    except (TypeError, ValueError, OverflowError):
        cap = 50
    return {"runs": scheduler_svc.runs(limit=cap)}


# ── rsync helpers for the Backups page ───────────────────────────────────────

@router.get("/api/backups/rsync/binary")
def rsync_binary():
    return rsync_svc.binary_info()


@router.post("/api/backups/rsync/preview")
def rsync_preview(body: dict):
    """Dry-run: what a real run would create/change/delete.  Nothing is copied."""
    return rsync_svc.preview(body or {})
