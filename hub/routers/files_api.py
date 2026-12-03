"""File manager APIs — lazy, no background worker."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel
from starlette.datastructures import UploadFile as StarletteUploadFile

from hub import audit, auth, files_svc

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


@router.post("/api/files/upload")
async def files_upload(request: Request):
    """Multipart ``path`` + optional ``root_id`` + ``file``.

    The form is parsed here, not through ``Form``/``File`` parameters: FastAPI
    reads declared body parameters *before* it runs the router's
    ``require_auth`` dependency, so an anonymous client could have the whole
    upload spooled to the temp disk and only then get its 401.
    """
    try:
        form = await request.form(max_files=1, max_fields=8)
    except HTTPException:
        raise
    except Exception as exc:
        # Same answer FastAPI gave for a body it could not parse (a junk
        # multipart raises python-multipart's own error, not Starlette's).
        raise HTTPException(400, "There was an error parsing the body") from exc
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
        result = await files_svc.upload(path, file, root_id=root_id or None)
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
