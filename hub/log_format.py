"""One compact local timestamp on every panel log line.

``serverhub.err.log`` lines carried no time, so a warning could not be placed
against an event.  uvicorn's own loggers and the ``serverhub.*`` handler share
the same prefix, ``2026-12-01 08:19:14``, in the machine's local time.
"""
from __future__ import annotations

import copy

DATEFMT = "%Y-%m-%d %H:%M:%S"
#: ``serverhub.*`` lines keep the request-id field and their level prefix.
APP_FORMAT = "%(asctime)s %(levelname)s:    %(name)s: [%(request_id)s] %(message)s"


def uvicorn_log_config() -> dict:
    """uvicorn's default logging config with the timestamp added.

    Same handlers, levels and ``levelprefix`` text as stock uvicorn; only the
    ``asctime`` field and ``datefmt`` are new.  The access formatter is changed
    too, so enabling ``access_log`` later stays consistent.
    """
    from uvicorn.config import LOGGING_CONFIG

    config = copy.deepcopy(LOGGING_CONFIG)
    for name in ("default", "access"):
        fmt = config.get("formatters", {}).get(name)
        if fmt and "fmt" in fmt and "%(asctime)s" not in fmt["fmt"]:
            fmt["fmt"] = "%(asctime)s " + fmt["fmt"]
            fmt["datefmt"] = DATEFMT
    return config
