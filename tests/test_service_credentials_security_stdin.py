"""``security -i`` reads one command per line: a newline in a value that is
written to its stdin must not start a second keychain command."""
from __future__ import annotations

import unittest
from unittest import mock

from hub import service_credentials as sc


class SecurityStdinInjectionTests(unittest.TestCase):
    def test_newline_in_account_or_label_never_reaches_security(self):
        for bad in ("bob\ndelete-keychain login.keychain", "bob\rdump-keychain", "a\x00b"):
            with self.subTest(bad=bad), mock.patch.object(
                sc, "_run_with_input", return_value=(0, "", "")
            ) as run:
                rc, _msg = sc._security(
                    ["add-generic-password", "-U", "-s", "svc", "-a", bad, "-w"],
                    password_input="password-123",
                )
                self.assertNotEqual(rc, 0)
                run.assert_not_called()

    def test_label_newline_is_refused_too(self):
        with mock.patch.object(sc, "_run_with_input", return_value=(0, "", "")) as run:
            rc, _ = sc._security(
                ["add-generic-password", "-s", "svc", "-a", "bob", "-l", "x\nlock-keychain", "-w"],
                password_input="password-123",
            )
        self.assertNotEqual(rc, 0)
        run.assert_not_called()

    def test_plain_values_still_go_through_one_line(self):
        with mock.patch.object(sc, "_run_with_input", return_value=(0, "", "")) as run:
            rc, _ = sc._security(
                ["add-generic-password", "-s", "svc", "-a", "bob smith", "-l", "ServerHub · Jelly", "-w"],
                password_input="password-123",
            )
        self.assertEqual(rc, 0)
        stdin = run.call_args.args[1]
        self.assertEqual(stdin.count("\n"), 1)
        self.assertTrue(stdin.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
