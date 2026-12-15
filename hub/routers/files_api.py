"""File manager APIs — lazy, no background worker."""
from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel
from starlette.datastructures import UploadFile as StarletteUploadFile

from hub import audit, auth, files_svc
from hub.errors import api_error

router = APIRouter(tags=["files"])


def _audit_write(request: Request | None, action: str, **fields) -> None:
    """One line per file-manager write.  Deletes and renames are destructive
    and uploads plant arbitrary content; the listing/download reads are not
    recorded.  FastAPI always injects `request`; the None guard only keeps
    direct in-process calls (tests, tooling) working."""
    audit.record(
        audit.FILES_CHANGED,
        username=auth.request_username(request) if request is not None else "",
        client=auth.request_client_id(request),
        action=action,
        **fields,
    )


class PathBody(BaseModel):
    path: str
    root_id: Optional[str] = None


class MkdirBody(BaseModel):
    path: str
    name: str
    root_id: Optional[str] = None


class RenameBody(BaseModel):
    path: str
    new_name: str
    root_id: Optional[str] = None


class OndemandBody(BaseModel):
    enabled: bool = True


@router.get("/api/files")
def files_overview():
    return files_svc.overview()


@router.get("/api/files/list")
def files_list(path: Optional[str] = None, root_id: Optional[str] = None):
    return files_svc.list_dir(path=path, root_id=root_id)


@router.post("/api/files/mkdir")
def files_mkdir(body: MkdirBody, request: Request = None):
    result = files_svc.mkdir(body.path, body.name, root_id=body.root_id)
    _audit_write(request, "mkdir", path=body.path, name=body.name)
    return result


@router.post("/api/files/delete")
def files_delete(body: PathBody, request: Request = None):
    result = files_svc.delete_path(body.path, root_id=body.root_id)
    _audit_write(request, "delete", path=body.path)
    return result


@router.post("/api/files/rename")
def files_rename(body: RenameBody, request: Request = None):
    result = files_svc.rename_path(body.path, body.new_name, root_id=body.root_id)
    _audit_write(request, "rename", path=body.path, new_name=body.new_name)
    return result


@router.get("/api/files/download")
def files_download(path: str, root_id: Optional[str] = None):
    return files_svc.download(path, root_id=root_id)


def _form_missing(field: str) -> RequestValidationError:
    return RequestValidationError([{
        "type": "missing", "loc": ("body", field), "msg": "Field required", "input": None,
    }])


class _BodyOverCap(Exception):
    """Raised from the counting ``receive``; the form parser closes its spools."""


def _capped_request(request: Request, cap: int) -> Request:
    """*request* re-wrapped so reading more than *cap* body bytes raises."""
    upstream = request.receive
    seen = 0

    async def receive():
        nonlocal seen
        message = await upstream()
        if message.get("type") == "http.request":
            seen += len(message.get("body") or b"")
            if seen > cap:
                raise _BodyOverCap()
        return message

    return Request(request.scope, receive)


#: Wall bound on draining an over-cap body (RSEC2 T5).
_DRAIN_SECONDS = 30.0


async def _discard_rest(receive, budget: int) -> None:
    """Read up to *budget* more body bytes and drop them: nothing is kept.

    Answering before the client has sent its body makes the server close the
    socket with unread data, which resets the connection: the browser then
    reports a network failure instead of the coded "too large" message.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _DRAIN_SECONDS
    while budget >= 0:
        left = deadline - loop.time()
        if left <= 0:
            return
        try:
            message = await asyncio.wait_for(receive(), left)
        except asyncio.TimeoutError:
            return
        if message.get("type") != "http.request" or not message.get("more_body"):
            return
        budget -= len(message.get("body") or b"")


def _declared_length(request: Request) -> int | None:
    raw = request.headers.get("content-length")
    if raw is None or not raw.isdigit() or len(raw) > 20:
        return None
    return int(raw)


@router.post("/api/files/upload")
async def files_upload(request: Request):
    """Multipart ``path`` + optional ``root_id`` + ``file``.

    The form is parsed here, not through ``Form``/``File`` parameters: FastAPI
    reads declared body parameters *before* it runs the router's
    ``require_auth`` dependency, so an anonymous client could have the whole
    upload spooled to the temp disk and only then get its 401.
    """
    max_mb, cap = await run_in_threadpool(files_svc.upload_body_cap)
    declared = _declared_length(request)
    if declared is not None and declared > cap:
        # A body that cannot be drained within 2 x cap is not drained at all.
        if declared <= 2 * cap:
            await _discard_rest(request.receive, declared)
        raise api_error("files.upload_too_large", max_mb=max_mb)
    try:
        form = await _capped_request(request, cap).form(max_files=1, max_fields=8)
    except _BodyOverCap:
        # *cap* bytes already read: drain at most as much again.
        await _discard_rest(request.receive, cap)
        raise api_error("files.upload_too_large", max_mb=max_mb) from None
    except Exception as exc:
        # A junk multipart raises python-multipart's own error, not
        # Starlette's: a coded 400, as FastAPI answered 400 before.
        raise api_error("files.bad_upload_form") from exc
    try:
        path = form.get("path")
        root_id = form.get("root_id")
        file = form.get("file")
        # FastAPI's Form(...) counted an empty value as missing too.
        if not isinstance(path, str) or not path:
            raise _form_missing("path")
        if root_id is not None and not isinstance(root_id, str):
            raise _form_missing("root_id")
        if not isinstance(file, StarletteUploadFile):
            raise _form_missing("file")
        result = await files_svc.upload(path, file, root_id=root_id or None, max_mb=max_mb)
        # audit.record takes a file lock and appends to disk: worker thread, so a
        # contended trail cannot stall the event loop.
        await run_in_threadpool(
            _audit_write, request, "upload", path=path, name=file.filename or ""
        )
        return result
    finally:
        await form.close()


@router.get("/api/files/filebrowser")
def fb_status():
    return files_svc.filebrowser_status()


@router.post("/api/files/filebrowser/ensure")
def fb_ensure(request: Request = None):
    result = files_svc.ensure_filebrowser()
    _audit_write(request, "filebrowser_start")
    return result


@router.post("/api/files/filebrowser/stop")
def fb_stop(request: Request = None):
    result = files_svc.stop_filebrowser()
    _audit_write(request, "filebrowser_stop")
    return result


@router.post("/api/files/filebrowser/ondemand")
def fb_ondemand(body: OndemandBody, request: Request = None):
    result = files_svc.set_filebrowser_ondemand(body.enabled)
    _audit_write(request, "filebrowser_ondemand", enabled=bool(body.enabled))
    return result
