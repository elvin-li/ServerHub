"""uvicorn with a one-second main-loop tick instead of uvicorn's tenth of a second.

``uvicorn.Server.main_loop`` wakes every 0.1 s to run ``on_tick``.  The tick
does two things the panel relies on: it refreshes the ``Date`` header once a
second (every tenth tick) and it notices ``should_exit`` after a signal.
Waking ten times a second for that is most of an idle panel's CPU: bare
uvicorn 0.51 with uvloop, 60 s idle, used 58.9 ms of CPU a minute with the
stock tick and 8.6 ms with a one-second tick, and the live panel's event-loop
thread used 96 ms a minute while nothing was connected.

:class:`QuietServer` waits a full second per tick and advances the tick
counter by ten, so every tick refreshes the Date header on uvicorn's own
schedule.  A signal does not wait for the tick: ``handle_exit`` wakes the loop
at once, so SIGTERM and Ctrl-C stop the panel as quickly as before.  Only what
the panel never uses is noticed later, within a second instead of a tenth of
one: ``should_exit`` set by anything but a signal, and ``limit_max_requests``.

:func:`run` is :func:`uvicorn.run` for what ``app.py`` needs: an app object on
one host and port, no reload, no workers.  Anything else, or a uvicorn whose
``Server`` no longer has the methods this relies on, goes to :func:`uvicorn.run`
unchanged.
"""
from __future__ import annotations

import asyncio
import inspect
import sys

import uvicorn

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Seconds between ticks.
_TICK_S = 1.0
#: ``on_tick`` counts in uvicorn's 0.1 s ticks and refreshes the Date header
#: when ``counter % 10 == 0``: one quiet tick is ten of those.
_STEP = 10
#: uvicorn's exit status when the server did not start (``uvicorn.main``).
_STARTUP_FAILURE = 3


def _resolve(fut) -> None:
    if not fut.done():
        fut.set_result(None)


def compatible() -> bool:
    """Whether the installed uvicorn's ``Server`` has the shape this relies on."""
    server = getattr(uvicorn, "Server", None)
    try:
        return bool(
            inspect.iscoroutinefunction(getattr(server, "main_loop", None))
            and inspect.iscoroutinefunction(getattr(server, "on_tick", None))
            and callable(getattr(server, "handle_exit", None))
            and callable(getattr(server, "run", None))
        )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


class QuietServer(uvicorn.Server):
    """``uvicorn.Server`` whose main loop ticks once a second."""

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tick_loop = None
        self._tick_wake = None

    async def main_loop(self) -> None:
        loop = asyncio.get_running_loop()
        self._tick_loop = loop
        counter = 0
        try:
            should_exit = await self.on_tick(counter)
            while not should_exit:
                counter = (counter + _STEP) % 864000
                wake = loop.create_future()
                self._tick_wake = wake
                # A signal that landed after on_tick looked has set should_exit
                # while there was nothing to wake yet.
                if not self.should_exit:
                    timer = loop.call_later(_TICK_S, _resolve, wake)
                    try:
                        await wake
                    finally:
                        timer.cancel()
                self._tick_wake = None
                should_exit = await self.on_tick(counter)
        finally:
            self._tick_wake = None
            self._tick_loop = None

    def handle_exit(self, sig, frame) -> None:
        super().handle_exit(sig, frame)
        loop, wake = self._tick_loop, self._tick_wake
        if loop is None or wake is None:
            return
        try:
            # Thread-safe, and safe from a signal handler: asyncio's own signal
            # support schedules its callbacks the same way.
            loop.call_soon_threadsafe(_resolve, wake)
        except RuntimeError:
            # The loop has closed, so there is no tick left to wake.
            pass


def run(app, **kwargs) -> None:
    """Serve *app* as :func:`uvicorn.run` would, with :class:`QuietServer`."""
    if isinstance(app, str) or not compatible():
        uvicorn.run(app, **kwargs)
        return
    try:
        config = uvicorn.Config(app, **kwargs)
    except TypeError:
        # An option only uvicorn.run understands (app_dir): it handles them all.
        uvicorn.run(app, **kwargs)
        return
    if config.reload or config.workers > 1 or config.uds or config.fd is not None:
        uvicorn.run(app, **kwargs)
        return
    server = QuietServer(config)
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    if not server.started:
        sys.exit(_STARTUP_FAILURE)
