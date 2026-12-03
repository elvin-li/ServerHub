"""Share failures carry the command's own message as ``detail``.

``routers/shares._raise_service_error`` mapped the service's ``error`` to a
code and dropped its ``message`` (sharing's or chmod's stderr tail), so every
share failure read only "the macOS sharing operation failed".  The NAS
routers' ``nas_common.raise_for_admin_result`` already sends it as the
``detail`` param, which the SPA appends to the translated text.
"""
from __future__ import annotations

import unittest

from fastapi import HTTPException

from hub.routers import shares as shares_router


def _raise(result, **kw):
    with unittest.TestCase().assertRaises(HTTPException) as ctx:
        shares_router._raise_service_error(result, **kw)
    return ctx.exception


class ShareErrorDetail(unittest.TestCase):
    def test_message_rides_along_as_detail(self):
        exc = _raise({"ok": False, "error": "failed",
                      "message": "sharing: path is already shared"})
        self.assertEqual(exc.detail["code"], "shares.authorization_failed")
        self.assertEqual(exc.detail["params"]["detail"], "sharing: path is already shared")

    def test_unmapped_error_keeps_its_message(self):
        exc = _raise({"ok": False, "error": "weird", "message": "  chmod: Invalid argument \n"})
        self.assertEqual(exc.detail["code"], "shares.operation_failed")
        self.assertEqual(exc.detail["params"]["detail"], "chmod: Invalid argument")

    def test_unknown_service_keeps_the_service_param(self):
        exc = _raise({"ok": False, "error": "unknown_service", "message": "nope"},
                     service="afp")
        self.assertEqual(exc.detail["params"], {"service": "afp", "detail": "nope"})

    def test_no_message_no_params(self):
        exc = _raise({"ok": False, "error": "failed"})
        self.assertNotIn("params", exc.detail)

    def test_detail_is_capped(self):
        exc = _raise({"ok": False, "error": "failed", "message": "x" * 1000})
        self.assertEqual(len(exc.detail["params"]["detail"]), 300)

    def test_empty_message_is_dropped(self):
        # Same text rule as nas_common.raise_for_admin_result (_utf8_text).
        for junk in (None, "", "   ", 0):
            with self.subTest(junk=junk):
                exc = _raise({"ok": False, "error": "failed", "message": junk})
                self.assertNotIn("detail", exc.detail.get("params", {}))


if __name__ == "__main__":
    unittest.main()
