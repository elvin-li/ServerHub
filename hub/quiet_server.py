"""uvicorn with a one-minute main-loop tick instead of uvicorn's tenth of a second.

``uvicorn.Server.main_loop`` wakes every 0.1 s to run ``on_tick``.  The tick
does two things the panel relies on: it refreshes the ``Date`` header once a
second (every tenth tick) and it notices ``should_exit`` after a signal.
Waking ten times a second for that is most of an idle panel's CPU: bare
uvicorn 0.51 with uvloop, 60 s idle, used 58.9 ms of CPU a minute with the
stock tick and 8.6 ms with a one-second tick, and the live panel's event-loop
thread used 96 ms a minute while nothing was connected.  With a one-second
tick the live panel's loop thread still used about 10 ms a minute at rest.

The Date header is taken off the tick: :class:`_FreshDateState` dates each
response when it starts, formatting the Date once per second.  A signal does
not wait for the tick either: ``handle_exit`` wakes the loop at once, so
SIGTERM and Ctrl-C stop the panel as quickly as before.  That leaves the tick
with work the panel never uses, which is noticed within a minute instead of a
tenth of a second: ``should_exit`` set by anything but a signal, and
``limit_max_requests``.  :class:`QuietServer` still advances uvicorn's tick
counter by ten per tick, so each tick runs ``on_tick``'s once-a-second branch.

:func:`run` is :func:`uvicorn.run` for what ``app.py`` needs: an app object on
one host and port, no reload, no workers.  Anything else, or a uvicorn whose
``Server`` no longer has the methods this relies on, goes to :func:`uvicorn.run`
unchanged.
"""
from __future__ import annotations

import asyncio
import inspect
import sys
import time
from email.utils import formatdate

import uvicorn
from uvicorn.server import ServerState

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Seconds between ticks.  The Date header no longer depends on the tick
#: (:class:`_FreshDateState`), and a signal wakes the loop at once, so the
#: tick is left with work the panel does not use.
_TICK_S = 60.0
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


class _FreshDateState(ServerState):
    """``ServerState`` whose ``default_headers`` carry the current second's Date.

    uvicorn's protocols read ``server_state.default_headers`` when a request
    (or a WebSocket handshake) starts, and stock uvicorn rewrites that list
    from its tick.  Here the read itself supplies the Date, formatted once per
    second, so a response is dated correctly however long the tick is.
    ``on_tick`` still assigns the list: the Date it holds is dropped, and the
    other headers it holds (``server``, configured ones) are kept and served
    as before.  ``config.date_header`` off still means no Date header.
    """

    def __init__(self, config) -> None:
        self._config = config
        self._others: list = []
        self._second = None
        self._date = b""
        super().__init__()

    @property
    def default_headers(self) -> list:
        if not getattr(self._config, "date_header", True):
            return list(self._others)
        now = time.time()
        second = int(now)
        if second != self._second:
            self._date = formatdate(now, usegmt=True).encode()
            self._second = second
        return [(b"date", self._date), *self._others]

    @default_headers.setter
    def default_headers(self, headers) -> None:
        self._others = [
            pair for pair in headers
            if not (isinstance(pair[0], bytes) and pair[0].lower() == b"date")
        ]


class QuietServer(uvicorn.Server):
    """``uvicorn.Server`` whose main loop ticks once a minute."""

    def __init__(self, config) -> None:
        super().__init__(config)
        self.server_state = _FreshDateState(config)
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
