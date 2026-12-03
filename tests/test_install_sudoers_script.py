"""Behavioural runs of deploy/install-sudoers.sh against shimmed sudo/visudo.

The script writes /etc/sudoers.d, so these runs never reach the real thing:
PATH resolves ``sudo`` to a shim that only records its argument list, and
``visudo`` to a shim whose verdict the test chooses.  Nothing under /etc or
/usr/local is touched, and no command given to ``sudo`` is executed.

What they pin:

* an install path or account name with characters that change a sudoers rule's
  meaning (space, comma, ``&`` ...) is refused before anything is generated;
* the staged policy file does not outlive a failed run;
* when the combined policy fails validation after the file is in place, the
  previous state is put back instead of leaving the failed file installed.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DEPLOY = BASE / "deploy"

_SUDO_SHIM = """#!/bin/bash
printf 'sudo %s\\n' "$*" >> "$SHIM_LOG"
if [ -n "${FAKE_SUDO_FAIL_PREFIX:-}" ] && [[ "$*" == "$FAKE_SUDO_FAIL_PREFIX"* ]]; then
  exit 1
fi
if [ "$1" = visudo ]; then
  shift
  exec visudo "$@"
fi
exit 0
"""

_VISUDO_SHIM = """#!/bin/bash
printf 'visudo %s\\n' "$*" >> "$SHIM_LOG"
if [ "$1" = -cf ]; then
  exit "${FAKE_VISUDO_RC:-0}"
fi
exit "${FAKE_VISUDO_COMBINED_RC:-0}"
"""

_TOOL_SHIM = "#!/bin/bash\nexit 0\n"
_VERIFY_STUB = "#!/usr/bin/env python3\nprint('verify-stub-ran')\n"


class InstallSudoersRuns(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-sudoers-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.shims = self.root / "bin"
        self.shims.mkdir()
        self.shim_log = self.root / "shim.log"
        for name, body in (
            ("sudo", _SUDO_SHIM),
            ("visudo", _VISUDO_SHIM),
            ("smartctl", _TOOL_SHIM),
            ("wg", _TOOL_SHIM),
        ):
            shim = self.shims / name
            shim.write_text(body)
            shim.chmod(0o755)

    def checkout(self, name="serverhub"):
        """A copy of deploy/ under a chosen directory name (the state root)."""
        top = self.root / name
        (top / "deploy" / "sudoers.d").mkdir(parents=True)
        shutil.copy(DEPLOY / "install-sudoers.sh", top / "deploy")
        shutil.copy(DEPLOY / "sudoers.d" / "serverhub", top / "deploy" / "sudoers.d")
        stub = top / "deploy" / "verify-sudoers.py"
        stub.write_text(_VERIFY_STUB)
        return top

    def run_script(self, top, *args, path=None, **env_extra):
        env = {
            "PATH": path or f"{self.shims}:/usr/bin:/bin",
            "HOME": str(self.root / "home"),
            "TMPDIR": str(self.tmp),
            "SHIM_LOG": str(self.shim_log),
        }
        env.update({k: str(v) for k, v in env_extra.items()})
        return subprocess.run(
            ["/bin/bash", str(top / "deploy" / "install-sudoers.sh"), *args],
            env=env, capture_output=True, text=True, timeout=60,
        )

    def sudo_calls(self):
        if not self.shim_log.exists():
            return []
        return [
            line[len("sudo "):]
            for line in self.shim_log.read_text().splitlines()
            if line.startswith("sudo ")
        ]

    def staged_leftovers(self):
        return sorted(p.name for p in self.tmp.glob("serverhub-sudoers*"))

    # ── refusing unsafe values ───────────────────────────────────────────────

    def test_check_mode_validates_and_keeps_the_staged_file(self):
        proc = self.run_script(self.checkout(), "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("validated:", proc.stdout)
        self.assertEqual(self.sudo_calls(), [], "--check must not call sudo")
        self.assertEqual(len(self.staged_leftovers()), 1,
                         "--check promises to leave the generated file")

    def test_an_install_path_with_a_space_is_refused(self):
        proc = self.run_script(self.checkout("My Services"), "--check")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not safe in a sudoers rule", proc.stderr)
        self.assertEqual(self.staged_leftovers(), [])
        self.assertEqual(self.sudo_calls(), [])

    def test_an_install_path_with_sed_metacharacters_is_refused(self):
        for name in ("a&b", "a|b", "a,b", "a:b"):
            with self.subTest(name=name):
                proc = self.run_script(self.checkout(name), "--check")
                self.assertEqual(proc.returncode, 1, proc.stdout)
                self.assertIn("not safe in a sudoers rule", proc.stderr)
        self.assertEqual(self.staged_leftovers(), [])

    def test_an_account_name_with_unsafe_characters_is_refused(self):
        proc = self.run_script(self.checkout(), "--check", "--user", "bob smith")
        self.assertEqual(proc.returncode, 1)
        self.assertRegex(proc.stderr, "not safe in a sudoers rule|no such account")
        self.assertEqual(self.sudo_calls(), [])

    def test_an_invalid_staged_file_is_refused_and_removed(self):
        proc = self.run_script(self.checkout(), FAKE_VISUDO_RC=1)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("INVALID", proc.stderr)
        self.assertEqual(self.staged_leftovers(), [])
        self.assertEqual(self.sudo_calls(), [], "nothing may be installed")

    # ── cleanup and rollback ─────────────────────────────────────────────────

    def test_the_staged_file_does_not_outlive_a_failed_install(self):
        # No `wg` on PATH: the pin step exits 1 after the file was staged.
        (self.shims / "wg").unlink()
        proc = self.run_script(self.checkout())
        self.assertEqual(proc.returncode, 1)
        self.assertIn("wg: NOT FOUND", proc.stderr)
        self.assertEqual(self.staged_leftovers(), [])

    def test_a_failed_combined_policy_restores_the_previous_state(self):
        proc = self.run_script(self.checkout(), FAKE_VISUDO_COMBINED_RC=1)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("combined policy failed validation", proc.stderr)
        calls = self.sudo_calls()
        install_idx = max(
            i for i, c in enumerate(calls)
            if c.startswith("install -m 0440") and c.endswith("/etc/sudoers.d/serverhub")
        )
        after = calls[install_idx + 1:]
        # `visudo -c` is the last validation; the restore comes after it.
        self.assertEqual(after[0], "visudo -c")
        restore = after[1]
        self.assertTrue(
            restore == "rm -f /etc/sudoers.d/serverhub"
            or (restore.startswith("cp -p /etc/sudoers.d/serverhub.bak-")
                and restore.endswith(" /etc/sudoers.d/serverhub")),
            restore,
        )
        self.assertNotIn("verify-stub-ran", proc.stdout,
                         "the rule audit must not run on a rolled-back policy")

    # ── pinned binaries are replaced atomically ──────────────────────────────

    def test_pinned_binaries_are_copied_aside_then_renamed_into_place(self):
        proc = self.run_script(self.checkout())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        calls = self.sudo_calls()
        pinned = "/usr/local/libexec/serverhub"
        for tool in ("smartctl", "wg"):
            final = f"{pinned}/{tool}"
            for call in calls:
                if call.startswith(("cp ", "chown ", "chmod ")) or "/bin/cp" in call:
                    self.assertFalse(call.endswith(f" {final}"),
                                     f"{call!r} writes the final path in place")
            copies = [c for c in calls if "cp -L" in c and f"{pinned}/.{tool}.new." in c]
            self.assertEqual(len(copies), 1, calls)
            tmp = copies[0].split()[-1]
            moves = [i for i, c in enumerate(calls) if c.endswith(f"mv -f {tmp} {final}")]
            self.assertEqual(len(moves), 1, calls)
            prep = [i for i, c in enumerate(calls)
                    if c.endswith(f" {tmp}") and ("chown" in c or "chmod" in c)]
            self.assertEqual(len(prep), 2, "owner and mode are set before the rename")
            self.assertLess(max(prep), moves[0])
            self.assertLess(calls.index(copies[0]), min(prep))

    def test_a_failed_pinned_copy_removes_the_partial_file_and_stops(self):
        proc = self.run_script(self.checkout(), FAKE_SUDO_FAIL_PREFIX="/bin/cp -L")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("could not install the pinned copy", proc.stderr)
        calls = self.sudo_calls()
        self.assertTrue(any(c.startswith("/bin/rm -f /usr/local/libexec/serverhub/.")
                            for c in calls), calls)
        self.assertFalse(any(c.startswith("install -m 0440") for c in calls),
                         "the policy must not be installed after a failed pin")
        self.assertEqual(self.staged_leftovers(), [])


    def test_verify_reports_a_missing_sudo_instead_of_a_traceback(self):
        empty = self.root / "empty-path"
        empty.mkdir()
        proc = subprocess.run(
            [sys.executable, str(DEPLOY / "verify-sudoers.py")],
            env={"PATH": str(empty), "HOME": str(self.root)},
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cannot run `sudo -n -l`", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_a_valid_install_runs_the_audit_and_does_not_roll_back(self):
        proc = self.run_script(self.checkout())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("combined sudoers policy is valid", proc.stdout)
        self.assertIn("verify-stub-ran", proc.stdout)
        self.assertEqual(self.staged_leftovers(), [])
        for call in self.sudo_calls():
            self.assertFalse(call.startswith("rm -f /etc/sudoers.d"), call)


if __name__ == "__main__":
    unittest.main()
