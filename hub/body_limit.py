"""Cap HTTP request bodies before any route (or auth check) reads them.

FastAPI reads a route's JSON or form body *before* it solves the route's
dependencies, ``require_auth`` included, and neither uvicorn nor FastAPI caps
the size.  Without this an anonymous client could make the panel buffer an
arbitrarily large body in memory and only then get its 401.

* A declared ``Content-Length`` over the cap is answered 413
  ``request.too_large`` before the app sees the request.
* A body without a length (chunked) is counted as it is received; past the cap
  the read raises :class:`BodyTooLarge`, an ``HTTPException`` that FastAPI's
  body reader re-raises and its handler renders as the same 413.

``/api/files/upload`` is exempt: it authenticates before it reads the body and
enforces the operator's ``files.max_upload_mb`` while streaming.
"""
from __future__ import annotations

import json

from fastapi import HTTPException

from hub.errors import error_payload

#: Far above any JSON body the SPA sends (compose files and settings are KBs).
MAX_BODY_BYTES = 16 * 1024 * 1024

#: Routes that read their own body after authentication, with their own cap.
EXEMPT_PATHS = frozenset({"/api/files/upload"})


class BodyTooLarge(HTTPException):
    def __init__(self) -> None:
        status, body = error_payload("request.too_large")
        super().__init__(status, body["detail"])


def _declared_length(headers) -> int | None:
    for name, value in headers:
        if name.lower() == b"content-length":
            try:
                text = value.decode("latin-1").strip()
            except (AttributeError, UnicodeDecodeError):
                return None
            # h11 already refuses a malformed length; digits only here so a
            # huge value cannot cost an int() parse.
            if text.isdigit() and len(text) <= 19:
                return int(text)
            return None
    return None


class BodyLimitMiddleware:
    """Pure ASGI middleware (no buffering, streaming responses untouched)."""

    def __init__(self, app, max_bytes: int = MAX_BODY_BYTES, exempt=EXEMPT_PATHS):
        self.app = app
        self.max_bytes = int(max_bytes)
        self.exempt = frozenset(exempt)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path") in self.exempt:
            await self.app(scope, receive, send)
            return
        declared = _declared_length(scope.get("headers") or ())
        if declared is not None and declared > self.max_bytes:
            status, body = error_payload("request.too_large")
            payload = json.dumps(body).encode()
            await send({
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode()),
                    (b"connection", b"close"),
                ],
            })
            await send({"type": "http.response.body", "body": payload})
            return
        received = 0
        cap = self.max_bytes

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body") or b"")
                if received > cap:
                    raise BodyTooLarge()
            return message

        await self.app(scope, limited_receive, send)
