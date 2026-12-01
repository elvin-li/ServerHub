#!/usr/bin/env python3
"""ServerHub entrypoint — LaunchAgent compatible.

Host and port come from the environment so the LaunchAgent written by
install.sh can pin them without editing code:

    SERVERHUB_HOST   bind address (default 127.0.0.1 — this Mac only)
    SERVERHUB_PORT   TCP port     (default 8086)
"""
import os

from hub.app_factory import create_app

app = create_app()


def _port() -> int:
    raw = os.environ.get("SERVERHUB_PORT", "").strip()
    if not raw:
        return 8086
    try:
        port = int(raw)
    except ValueError:
        return 8086
    return port if 1 <= port <= 65535 else 8086


def _log_config():
    try:
        from hub.log_format import uvicorn_log_config

        return uvicorn_log_config()
    except Exception:  # noqa: BLE001 - never block startup over a log prefix
        from uvicorn.config import LOGGING_CONFIG

        return LOGGING_CONFIG


if __name__ == "__main__":
    # uvicorn.run with a one-second main-loop tick (hub/quiet_server.py): the
    # stock tenth-of-a-second tick was most of the idle panel's CPU.  If that
    # module cannot load, plain uvicorn.run still starts the panel.
    try:
        from hub.quiet_server import run
    except Exception as exc:  # noqa: BLE001
        import logging

        logging.getLogger("serverhub").warning(
            "quiet uvicorn tick unavailable (%s); using uvicorn.run", exc)
        from uvicorn import run

    # Loopback by default. The panel is reached from this Mac, or through a
    # tunnel / reverse proxy that hops to 127.0.0.1. Binding 0.0.0.0 puts
    # every privileged API on the LAN; that is opt-in via SERVERHUB_HOST.
    run(
        app,
        host=os.environ.get("SERVERHUB_HOST") or "127.0.0.1",
        port=_port(),
        access_log=False,
        # launchd captures stderr into serverhub.err.log.  INFO is just
        # "Started server process" on every kickstart; warnings and our
        # own serverhub.* handler still land.
        log_level="warning",
        # A compact local timestamp on every uvicorn line, as on serverhub.*.
        log_config=_log_config(),
    )
