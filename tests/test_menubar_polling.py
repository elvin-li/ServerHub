"""Idle cost of the legacy rumps menu-bar client.

Every 30 s the timer used to read /api/status and /api/maintenance, and kept
doing so, at the same pace, for as long as the panel was down.  The tests drive
``ServerHubBar.tick`` against a stubbed panel (no rumps, no network, no real
menu-bar app) and count the calls.
"""
from __future__ import annotations

import importlib
import sys
import types
import unittest
from unittest import mock


def _load_menubar():
    try:
        import menubar
    except ModuleNotFoundError as exc:
        if exc.name != "rumps":
            raise
        menubar = None
    else:
        bar_cls = getattr(menubar, "ServerHubBar", None)
        tick = getattr(bar_cls, "tick", None) if isinstance(bar_cls, type) else None
        if callable(tick) and not isinstance(tick, mock.Mock):
            return menubar

    class _FakeApp:
        def __init__(self, *args, **kwargs):
            self.menu = {}
            self.title = ""

    fake = mock.MagicMock()
    fake.App = _FakeApp
    sys.modules["rumps"] = fake
    sys.modules["rumps.rumps"] = fake
    if "menubar" in sys.modules:
        del sys.modules["menubar"]
    return importlib.import_module("menubar")


mb = _load_menubar()
TIMER = object()  # what the rumps timer passes as ``sender``

STATUS = {
    "counts": {"ok": 1, "warn": 0, "down": 0},
    "system": {"load1": 0.5},
    "groups": [{"group": "Core", "services": [{
        "id": "panel", "name": "Panel", "state": "ok",
        "url": "http://127.0.0.1:8086", "actions": ["restart"], "links": [],
    }]}],
    "problems": [],
    "links": [],
}


class _Stub(types.SimpleNamespace):
    """Records every assignment to ``title`` (a native call on a real bar)."""

    def __setattr__(self, name, value):
        if name == "title":
            self.__dict__["title_writes"].append(value)
        super().__setattr__(name, value)


def _bar(rebuild=True):
    """A ServerHubBar stand-in: the real methods, no rumps/AppKit object."""
    cls = mb.ServerHubBar
    bar = _Stub(
        title="",
        title_writes=[],
        _menu_state=None,
        _summary_item=None,
        _locale="zh-CN",
        _failures=0,
        _skip_ticks=0,
        _tasks=[],
        _tasks_age=None,
    )

    def replace_menu(menu, state, summary_item=None):  # what the real one records
        bar._menu_state = state
        bar._summary_item = summary_item

    bar.replace_menu = mock.Mock(side_effect=replace_menu)
    names = ["tick", "_set_title", "_maintenance_tasks"]
    if rebuild:
        names += ["_rebuild_menu", "svc_item", "make_action", "make_maint", "docker_all"]
    for name in names:
        setattr(bar, name, types.MethodType(getattr(cls, name), bar))
    if not rebuild:
        bar._rebuild_menu = mock.Mock()
    return bar


class PanelStub:
    """Counts the HTTP reads the menu bar makes."""

    def __init__(self, up=True, tasks=None):
        self.up = up
        self.tasks = [] if tasks is None else tasks
        self.status_calls = 0
        self.maintenance_calls = 0

    def status(self):
        self.status_calls += 1
        if not self.up:
            raise OSError("connection refused")
        return STATUS

    def json(self, url, method="GET", data=None, timeout=10):
        if url.endswith("/api/maintenance"):
            self.maintenance_calls += 1
            return self.tasks
        if method == "POST":
            return {"ok": True}
        raise AssertionError(url)

    def __enter__(self):
        self._patches = [
            mock.patch.object(mb, "api_status", self.status),
            mock.patch.object(mb, "_json", self.json),
            mock.patch.object(mb, "rumps", mock.MagicMock()),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self._patches:
            p.stop()


class BackoffScheduleTests(unittest.TestCase):
    def test_gap_doubles_after_two_misses_up_to_five_minutes(self):
        skips = [mb._ticks_to_skip(n) for n in range(9)]
        self.assertEqual(skips, [0, 0, 0, 1, 3, 7, 9, 9, 9])
        gaps = [(s + 1) * mb.REFRESH_SECONDS for s in skips]
        self.assertEqual(gaps, [30, 30, 30, 60, 120, 240, 300, 300, 300])
        self.assertLessEqual(max(gaps), mb.MAX_BACKOFF_SECONDS)


class PanelDownTests(unittest.TestCase):
    def test_status_reads_in_one_hour_with_the_panel_down(self):
        bar = _bar(rebuild=False)
        with PanelStub(up=False) as panel:
            for _ in range(120):  # one hour of 30 s ticks
                bar.tick(TIMER)
        # 120 before the change; now ticks 1, 2, 3, 5, 9, 17, then every 10th.
        self.assertEqual(panel.status_calls, 16)
        self.assertEqual(panel.maintenance_calls, 0)
        self.assertEqual(bar.title, "🖥⚠️")
        bar.replace_menu.assert_called_once()  # offline menu built once

    def test_first_misses_keep_the_normal_pace(self):
        bar = _bar(rebuild=False)
        with PanelStub(up=False) as panel:
            for _ in range(3):
                bar.tick(TIMER)
        self.assertEqual(panel.status_calls, 3)

    def test_recovery_resets_the_pace(self):
        bar = _bar(rebuild=False)
        with PanelStub(up=False) as panel:
            for _ in range(10):
                bar.tick(TIMER)
            self.assertGreater(bar._skip_ticks, 0)
            panel.up = True
            while bar._skip_ticks:
                bar.tick(TIMER)
            bar.tick(TIMER)  # first tick after the gap sees the panel again
            before = panel.status_calls
            bar.tick(TIMER)
            bar.tick(TIMER)
        self.assertEqual(bar._failures, 0)
        self.assertEqual(panel.status_calls - before, 2)

    def test_user_action_refreshes_at_once_during_backoff(self):
        bar = _bar(rebuild=False)
        with PanelStub(up=False) as panel:
            for _ in range(10):
                bar.tick(TIMER)
            self.assertGreater(bar._skip_ticks, 0)
            calls = panel.status_calls
            bar.tick(None)  # e.g. a service action finished
        self.assertEqual(panel.status_calls, calls + 1)


class MaintenanceCadenceTests(unittest.TestCase):
    def test_idle_hour_reads_maintenance_every_fourth_tick(self):
        bar = _bar()
        with PanelStub(up=True, tasks=[{"id": "daily", "name": "Daily"}]) as panel:
            for _ in range(120):
                bar.tick(TIMER)
        self.assertEqual(panel.status_calls, 120)
        self.assertEqual(panel.maintenance_calls, 30)  # 120 before the change

    def test_running_task_is_followed_on_every_tick(self):
        bar = _bar()
        tasks = [{"id": "daily", "name": "Daily", "running": True}]
        with PanelStub(up=True, tasks=tasks) as panel:
            for _ in range(8):
                bar.tick(TIMER)
        self.assertEqual(panel.maintenance_calls, 8)

    def test_finished_task_is_noticed_and_the_spinner_goes(self):
        bar = _bar()
        with PanelStub(up=True, tasks=[{"id": "d", "name": "D", "running": True}]) as panel:
            bar.tick(TIMER)
            panel.tasks = [{"id": "d", "name": "D", "running": False}]
            bar.tick(TIMER)
            self.assertFalse(bar._tasks[0]["running"])
            calls = panel.maintenance_calls
            bar.tick(TIMER)
            bar.tick(TIMER)
        self.assertEqual(panel.maintenance_calls, calls)  # back to every 4th

    def test_manual_refresh_rereads_tasks(self):
        bar = _bar()
        with PanelStub(up=True, tasks=[{"id": "d", "name": "D"}]) as panel:
            bar.tick(TIMER)
            bar.tick(TIMER)
            self.assertEqual(panel.maintenance_calls, 1)
            bar.tick(None)
        self.assertEqual(panel.maintenance_calls, 2)

    def test_starting_a_task_rereads_the_list_on_the_next_tick(self):
        bar = _bar()
        task = {"id": "d", "name": "D"}
        with PanelStub(up=True, tasks=[task]) as panel:
            bar.tick(TIMER)
            bar.tick(TIMER)
            with mock.patch.object(mb.webbrowser, "open"):
                bar.make_maint(task)(None)
            panel.tasks = [dict(task, running=True)]
            before = panel.maintenance_calls
            bar.tick(TIMER)
        self.assertEqual(panel.maintenance_calls, before + 1)
        self.assertTrue(bar._tasks[0]["running"])

    def test_failed_maintenance_read_yields_an_empty_list(self):
        bar = _bar()
        with PanelStub(up=True) as panel:
            panel.json = mock.Mock(side_effect=OSError("boom"))
            with mock.patch.object(mb, "_json", panel.json):
                bar.tick(TIMER)
        self.assertEqual(bar._tasks, [])


class TitleTests(unittest.TestCase):
    def test_title_is_only_assigned_when_it_changes(self):
        bar = _bar()
        with PanelStub(up=True):
            for _ in range(5):
                bar.tick(TIMER)
        self.assertEqual(bar.title_writes, ["🖥"])


if __name__ == "__main__":
    unittest.main()
