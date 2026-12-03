"""L26: the service override refuses a port outside 1-65535.

Before: ``update_override`` only checked that the port parsed as an integer, so
a typo such as 80800 (or 0, or -1) was stored.  Discovery then probed that port,
found nothing and turned a healthy running agent into "Process alive but port
:80800 not responding" (state warn).
"""
from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from hub import services_manage_svc as svc


class OverridePortRangeTests(unittest.TestCase):
    def _update(self, port):
        with mock.patch.object(svc, "set_override", side_effect=lambda sid, clean: dict(clean)) as store, \
                mock.patch.object(svc, "invalidate_status"):
            result = svc.update_override("com.example.app", {"port": port})
        return result, store

    def test_out_of_range_ports_are_refused_and_not_stored(self):
        for port in (0, -1, 65536, 80800, "70000"):
            with self.subTest(port=port):
                with mock.patch.object(svc, "set_override") as store:
                    with self.assertRaises(HTTPException) as caught:
                        svc.update_override("com.example.app", {"port": port})
                self.assertEqual(caught.exception.detail.get("code"), "services.bad_port")
                store.assert_not_called()

    def test_valid_ports_and_clearing_still_work(self):
        for port, stored in ((1, 1), (8080, 8080), ("443", 443), (65535, 65535), (None, None), ("", None)):
            with self.subTest(port=port):
                result, _ = self._update(port)
                self.assertEqual(result["override"]["port"], stored)


if __name__ == "__main__":
    unittest.main()
