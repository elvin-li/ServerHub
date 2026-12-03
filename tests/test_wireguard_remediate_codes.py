"""POST /api/wireguard/remediate must answer NAT refusals with their own codes.

``install_nat`` / ``remove_nat`` refuse with ``no_egress`` (no WAN interface
to NAT through), ``pf_conf_unreadable`` and ``pf_conf_invalid`` (the edited
pf.conf failed ``pfctl -n``; nothing was installed).  None was in the route's
mapping, so all three fell through to ``admin.failed`` -- a 500 "the
privileged macOS operation failed" -- though no privileged command ran at all
and the operator's fix is a setting or the pf.conf content.  No pfctl or
sudo runs: the service functions are stubbed.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import wireguard_net_svc
from tests.test_wg12_leftover_write_path_answer_shape_500s import _MountedRouteTests


class RemediateCodeTests(_MountedRouteTests, unittest.TestCase):
    def _post(self, target, enabled, answer):
        fn = {("nat", True): "install_nat", ("nat", False): "remove_nat"}[(target, enabled)]
        with mock.patch.object(wireguard_net_svc, fn, return_value=dict(answer)):
            return self.client.post("/api/wireguard/remediate",
                                    json={"target": target, "enabled": enabled})

    def test_no_egress_is_a_coded_409(self):
        resp = self._post("nat", True, {"ok": False, "error": "no_egress"})
        self.assertEqual(resp.status_code, 409, resp.text[:300])
        self.assertEqual(resp.json()["detail"]["code"], "wg.no_egress")

    def test_invalid_pf_conf_carries_pfctl_reason(self):
        for enabled in (True, False):
            resp = self._post("nat", enabled, {"ok": False, "error": "pf_conf_invalid",
                                               "message": "pf.conf:12: syntax error"})
            self.assertEqual(resp.status_code, 409, resp.text[:300])
            body = resp.json()["detail"]
            self.assertEqual(body["code"], "wg.pf_conf_invalid")
            self.assertIn("syntax error", body["message"])

    def test_unreadable_pf_conf_is_a_coded_503(self):
        resp = self._post("nat", False, {"ok": False, "error": "pf_conf_unreadable"})
        self.assertEqual(resp.status_code, 503, resp.text[:300])
        self.assertEqual(resp.json()["detail"]["code"], "wg.pf_conf_unreadable")

    def test_password_answers_still_reach_the_dialog(self):
        resp = self._post("nat", True, {"ok": False, "error": "password_required"})
        self.assertEqual(resp.json()["detail"]["code"], "admin.password_required")
