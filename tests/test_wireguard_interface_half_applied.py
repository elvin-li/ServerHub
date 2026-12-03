"""A wg-quick step that fails or times out part-way must say what state it left.

``restart`` is ``down`` then ``up``.  When ``down`` worked and ``up`` failed or
hit the 180 s timeout, the answer was only the ``up`` reason ("timeout"): the
operator read "restart failed" as "nothing changed" while the tunnel was in
fact stopped.  A timed-out ``up`` can also leave the interface half configured
(utun created, routes partly set).  No wg-quick, sudo or route runs here: ``sh``
and the runtime probe are stubbed.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hub import wireguard_svc


class HalfAppliedInterfaceAction(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.conf = Path(tmp.name) / "wg0.conf"
        self.conf.write_text("[Interface]\nPrivateKey = x\n")
        for target, kwargs in (
            ("conf_path", {"return_value": self.conf}),
            ("runtime_state", {"return_value": {"stale": False, "live": False, "name_file": ""}}),
            ("run_admin_sequence", {"return_value": {"ok": True}}),
        ):
            p = patch.object(wireguard_svc, target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def _run(self, action, answers):
        answers = list(answers)
        issued = []

        def fake_sh(argv, **kwargs):
            issued.append([str(a) for a in argv])
            return answers.pop(0) if answers else (0, "", "")

        with patch.object(wireguard_svc, "sh", side_effect=fake_sh):
            return wireguard_svc.interface_action(action), issued

    def test_restart_whose_up_timed_out_says_the_tunnel_was_stopped(self):
        result, issued = self._run("restart", [(0, "", ""), (-1, "", "timeout")])
        self.assertFalse(result["ok"])
        self.assertEqual(len(issued), 2)
        message = result["message"]
        self.assertIn("stopped", message)
        self.assertIn("timed out after 180s", message)

    def test_restart_whose_up_failed_says_the_tunnel_was_stopped(self):
        result, _ = self._run("restart", [(0, "", ""), (1, "", "wg-quick: `Address' is invalid")])
        self.assertFalse(result["ok"])
        self.assertIn("stopped", result["message"])
        self.assertIn("Address", result["message"])

    def test_restart_whose_down_failed_does_not_claim_a_stop(self):
        result, issued = self._run("restart", [(1, "", "wg-quick: `wg0' is not a WireGuard interface")])
        self.assertFalse(result["ok"])
        self.assertEqual(len(issued), 1)
        self.assertNotIn("stopped", result["message"])

    def test_up_timeout_names_the_timeout_and_the_half_state(self):
        result, _ = self._run("up", [(-1, "", "timeout")])
        self.assertFalse(result["ok"])
        self.assertIn("timed out after 180s", result["message"])
        self.assertIn("half", result["message"])

    def test_route_carries_the_reason_as_detail(self):
        from fastapi import HTTPException
        from hub.routers import nas_common
        result, _ = self._run("restart", [(0, "", ""), (-1, "", "timeout")])
        with self.assertRaises(HTTPException) as ctx:
            nas_common.raise_for_admin_result(result)
        self.assertIn("stopped", str(ctx.exception.detail))


if __name__ == "__main__":
    unittest.main()
