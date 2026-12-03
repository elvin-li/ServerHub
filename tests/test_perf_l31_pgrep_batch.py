"""``collect_apps`` asks ``pgrep -x`` once for all configured apps, not once per app.

The per-app ``pgrep -x NAME`` was 57 % of the spawns a sitting dashboard causes.
``pgrep -x A B C`` prints the pid of every process matching any name (exit 1 when
none do).  The pid list says *which* name matched only once that process's
``argv[0]`` is read back, which works for this user's processes.  Everything it
cannot settle goes through the one-name ``pgrep -x`` as before, so the answer is
the one ``pgrep -x NAME`` gives for every name.

The equivalence is checked against the real tool on this Mac, with a process whose
``argv[0]`` differs from its executable (``p_comm``), one with a name longer than 15
characters, one this user cannot read (launchd), and names nothing runs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from tests import _host_guard  # noqa: E402

from hub import util  # noqa: E402
from hub.discovery import apps as discovery_apps  # noqa: E402

_ON_MAC = sys.platform == "darwin" and os.path.exists("/usr/bin/pgrep")


class FakeHost:
    """A process table and a ``pgrep -x`` that reads it the way pgrep does."""

    def __init__(self, procs, *, rc_override=None):
        #: pid -> (argv0 base name, readable by this user)
        self.procs = procs
        self.calls: list[list[str]] = []
        self.rc_override = rc_override

    def sh(self, cmd, timeout=10, **kw):
        self.calls.append(list(cmd))
        if cmd[:2] != ["/usr/bin/pgrep", "-x"]:
            return 1, "", ""
        if self.rc_override is not None:
            return self.rc_override
        pids = [str(pid) for pid, (name, _) in self.procs.items() if name in cmd[2:]]
        return (0, "\n".join(pids), "") if pids else (1, "", "")

    def argv(self, pid):
        name, readable = self.procs.get(pid, (None, False))
        return [f"/usr/bin/{name}", "-flag"] if readable else None


def _run(host, names):
    env = {k: v for k, v in os.environ.items() if k != "SERVERHUB_NO_NATIVE_PROCNAME"}
    with mock.patch.dict(os.environ, env, clear=True), \
            mock.patch.object(discovery_apps, "sh", host.sh), \
            mock.patch.object(discovery_apps, "process_argv", host.argv), \
            mock.patch.object(discovery_apps, "port_open", lambda p: None):
        batch = discovery_apps._running_batch(names)
        got = [discovery_apps._probe_app((n, None, batch.get(n)))[0] for n in names]
    return batch, got


def _legacy(host, names):
    with mock.patch.object(discovery_apps, "sh", host.sh), \
            mock.patch.object(discovery_apps, "port_open", lambda p: None):
        return [discovery_apps._probe_app((n, None))[0] for n in names]


class BatchedAnswersTests(unittest.TestCase):
    def test_none_running_is_one_spawn(self):
        host = FakeHost({1: ("launchd", False), 2: ("Dock", True)})
        names = [f"app{i}" for i in range(25)]
        batch, got = _run(host, names)
        self.assertEqual(got, [False] * 25)
        self.assertEqual(len(host.calls), 1)
        self.assertEqual(host.calls[0], ["/usr/bin/pgrep", "-x", *names])
        self.assertEqual(batch, dict.fromkeys(names, False))

    def test_running_readable_apps_are_one_spawn_and_same_answers(self):
        host = FakeHost({10: ("alpha", True), 11: ("Plex Media Server", True), 12: ("other", True)})
        names = ["alpha", "beta", "Plex Media Server", "gamma", "alpha"]
        batch, got = _run(host, names)
        self.assertEqual(got, _legacy(host, names))
        self.assertEqual(got, [True, False, True, False, True])
        self.assertEqual(len(host.calls) - len(names), 1)  # the legacy run adds one per name

    def test_one_unreadable_process_among_many_names_costs_log_spawns(self):
        host = FakeHost({10: ("alpha", True), 11: ("rootd", False)})
        names = ["alpha", "rootd"] + [f"idle{i}" for i in range(14)]
        batch, got = _run(host, names)
        self.assertEqual(got, [True, True] + [False] * 14)
        self.assertEqual(got, _legacy(host, names))
        self.assertLessEqual(len(host.calls) - len(names), len(names) // 2)  # 16 names: 8 spawns, not 16

    def test_a_pid_nobody_can_read_hands_the_rest_back_to_one_name_pgrep(self):
        host = FakeHost({10: ("alpha", True), 11: ("rootd", False)})
        names = ["alpha", "rootd", "beta"]
        batch, got = _run(host, names)
        self.assertEqual(got, _legacy(host, names))
        self.assertEqual(got, [True, True, False])
        self.assertNotIn("rootd", batch)  # unsettled: asked on its own

    def test_failed_or_odd_batch_falls_back_to_one_name_pgrep(self):
        names = ["alpha", "beta", "gamma"]
        for override in ((-1, "", "timeout"), (2, "", "syntax"), (3, "", ""), (0, "", ""), (0, "12\nxx", "")):
            with self.subTest(override=override):
                host = FakeHost({10: ("alpha", True)})
                host.rc_override = override
                batch, got = _run(host, names)
                self.assertEqual(batch, {})
                # every name asked on its own, like before
                self.assertEqual(host.calls[1:], [["/usr/bin/pgrep", "-x", n] for n in names])

    def test_names_that_are_not_plain_never_join_the_batch(self):
        host = FakeHost({10: ("alpha", True)})
        odd = ["a.b", "a|b", "a*", "(a)", "a+", "a\\b", "[a]", "a$", "^a", "-a", "é", "pgrep", "pkill", " a b"[1:] + "\n"]
        names = ["alpha", "beta"] + odd
        batch, got = _run(host, names)
        self.assertEqual(set(batch), {"alpha", "beta"})
        self.assertEqual(host.calls[0], ["/usr/bin/pgrep", "-x", "alpha", "beta"])

    def test_one_or_no_plain_name_is_not_batched(self):
        host = FakeHost({10: ("alpha", True)})
        self.assertEqual(_run(host, ["alpha"])[0], {})
        self.assertEqual(_run(host, [])[0], {})
        self.assertEqual(_run(host, ["alpha", "alpha"])[0], {})

    def test_switch_off_leaves_unreadable_names_to_the_old_path(self):
        # the suite's default (SERVERHUB_NO_NATIVE_PROCNAME): no argv read, so a match is unsettled
        host = FakeHost({10: ("alpha", True)})
        with mock.patch.object(discovery_apps, "sh", host.sh), \
                mock.patch.object(discovery_apps, "process_argv", host.argv), \
                mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_PROCNAME": "1"}):
            batch = discovery_apps._running_batch(["alpha", "beta"])
        self.assertEqual(batch, {})

    def test_collect_apps_rows_are_identical_to_the_one_by_one_probe(self):
        host = FakeHost({10: ("alpha", True), 11: ("GammaServer", True), 12: ("rootd", False)})
        cfg = {"apps": [
            {"id": "a", "name": "A", "process": "alpha", "port": 8001, "url": "http://x/a"},
            {"id": "b", "name": "B", "process": "beta"},
            {"id": "g", "name": "G", "process": "GammaServer", "group": "X"},
            {"id": "r", "name": "R", "process": "rootd"},
            {"id": "e", "container_engine": True},
            {"id": "bad", "process": "-x"},
            {"id": "rx", "process": "al.ha"},
        ]}
        env = {k: v for k, v in os.environ.items() if k != "SERVERHUB_NO_NATIVE_PROCNAME"}
        with mock.patch.object(discovery_apps, "cfg", lambda: cfg), \
                mock.patch.object(discovery_apps, "sh", host.sh), \
                mock.patch.object(discovery_apps, "process_argv", host.argv), \
                mock.patch.object(discovery_apps, "port_open", lambda p: True if p else None):
            with mock.patch.dict(os.environ, env, clear=True):
                new_calls0 = len(host.calls)
                new = discovery_apps.collect_apps(True)
                new_spawns = len(host.calls) - new_calls0
            with mock.patch.object(discovery_apps, "_running_batch", lambda names: {}):
                old_calls0 = len(host.calls)
                old = discovery_apps.collect_apps(True)
                old_spawns = len(host.calls) - old_calls0
        self.assertEqual(new, old)
        self.assertEqual([r["state"] for r in new if r["kind"] == "app"], ["ok", "down", "ok", "ok", "down"])
        self.assertEqual(old_spawns, 5)  # alpha, beta, GammaServer, rootd, al.ha
        self.assertLess(new_spawns, old_spawns)


@unittest.skipUnless(_ON_MAC, "needs macOS pgrep")
@_host_guard.allow_real("pgrep")
class SameAnswerAsPgrepTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SERVERHUB_NO_NATIVE_PROCNAME", None)
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        # argv[0] "ZzL31RenamedProcessName" (23 chars) on top of /bin/sleep: p_comm says "sleep"
        self.renamed = subprocess.Popen(["ZzL31RenamedProcessName", "30"], executable="/bin/sleep")
        self.addCleanup(self.renamed.wait)
        self.addCleanup(self.renamed.kill)
        # a copy under a long file name: p_comm is cut, argv[0] is whole
        long_name = os.path.join(self.tmp, "ZzL31AVeryLongExecutableName")
        shutil.copy("/bin/sleep", long_name)
        subprocess.run(["/usr/bin/codesign", "--force", "-s", "-", long_name], capture_output=True, timeout=60)
        self.longp = subprocess.Popen([long_name, "30"])
        self.addCleanup(self.longp.wait)
        self.addCleanup(self.longp.kill)
        time.sleep(0.3)

    @staticmethod
    def _real(name):
        return subprocess.run(["/usr/bin/pgrep", "-x", name], capture_output=True, timeout=10).returncode == 0

    def test_every_name_gets_the_answer_pgrep_x_gives(self):
        me = Path(sys.executable).name
        names = [
            "ZzL31RenamedProcessName", "sleep", "ZzL31AVeryLongExecutableName", "ZzL31AVeryLongExec",
            me, "launchd", "loginwindow", "WindowServer", "Finder", "Dock",
            "zz-no-such-process-1", "zz-no-such-process-2", "Zz L31 spaced", "ZZL31RENAMEDPROCESSNAME",
        ]
        for attempt in range(4):  # a process may come or go between the two reads
            with mock.patch.object(discovery_apps, "port_open", lambda p: None):
                batch = discovery_apps._running_batch(names)
                got = [discovery_apps._probe_app((n, None, batch.get(n)))[0] for n in names]
            want = [self._real(n) for n in names]
            if got == want:
                break
        self.assertEqual(dict(zip(names, got)), dict(zip(names, want)))
        self.assertTrue(batch, "the real pgrep must settle at least some names in one read")
        self.assertTrue(got[0], "renamed argv[0] runs")
        self.assertTrue(got[2], "name longer than p_comm")

    def test_the_names_of_the_processes_running_now(self):
        from hub import proc_names
        seen: dict[str, bool] = {}
        for pid in proc_names.live_pids() or []:
            base = (proc_names.process_argv(pid) or [""])[0].rsplit("/", 1)[-1]
            if base and discovery_apps._PLAIN_PROCESS.match(base) and base not in discovery_apps._NOT_BATCHED:
                seen[base] = True
        names = sorted(seen)[:40] + ["zz-not-running-a", "zz-not-running-b"]
        self.assertGreater(len(names), 4)
        for attempt in range(4):
            with mock.patch.object(discovery_apps, "port_open", lambda p: None):
                batch = discovery_apps._running_batch(names)
                got = [discovery_apps._probe_app((n, None, batch.get(n)))[0] for n in names]
            want = [self._real(n) for n in names]
            if got == want:
                break
        self.assertEqual(dict(zip(names, got)), dict(zip(names, want)))

    def test_all_names_not_running_is_one_real_spawn_and_all_false(self):
        names = [f"zz-no-such-process-{i}" for i in range(12)]
        spawned = []
        real_sh = util.sh

        def counting(cmd, *a, **k):
            spawned.append(list(cmd))
            return real_sh(cmd, *a, **k)
        with mock.patch.object(discovery_apps, "sh", counting), mock.patch.object(discovery_apps, "port_open", lambda p: None):
            batch = discovery_apps._running_batch(names)
            got = [discovery_apps._probe_app((n, None, batch.get(n)))[0] for n in names]
        self.assertEqual(got, [False] * 12)
        self.assertEqual(len(spawned), 1)


if __name__ == "__main__":
    unittest.main()
