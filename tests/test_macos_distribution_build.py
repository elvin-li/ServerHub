from __future__ import annotations

import os
import platform
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "macos" / "build_distribution.sh"
LOCK = ROOT / "macos" / "requirements-distribution.txt"


class MacOSDistributionBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = SCRIPT.read_text(encoding="utf-8")
        cls.lock = LOCK.read_text(encoding="utf-8")
        cls.packages = [
            line.strip()
            for line in cls.lock.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    def test_script_has_valid_bash_syntax(self):
        result = subprocess.run(
            ["/bin/bash", "-n", str(SCRIPT)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_python_runtime_is_immutable_and_checksum_pinned(self):
        self.assertIn('PYTHON_VERSION="3.12.13"', self.script)
        self.assertIn('PYTHON_RELEASE="20260728"', self.script)
        self.assertIn(
            'PYTHON_SHA256="2f18cdef4125ca1440dd1ba00ebcb267526efb532138c0860438f755ea4eebac"',
            self.script,
        )
        self.assertIn('ACTUAL_SHA256="$(archive_sha256 "$ARCHIVE_PATH")"', self.script)
        self.assertIn('if [[ "$ACTUAL_SHA256" != "$PYTHON_SHA256" ]]', self.script)

    def test_backend_lock_is_exact_and_excludes_menu_dependencies(self):
        self.assertGreaterEqual(len(self.packages), 16)
        self.assertTrue(all(re.fullmatch(r"[A-Za-z0-9_-]+==[^=<>~!]+", item) for item in self.packages))
        names = {item.split("==", 1)[0].lower().replace("_", "-") for item in self.packages}
        self.assertIn("fastapi", names)
        self.assertIn("uvicorn", names)
        self.assertIn("websockets", names)
        self.assertNotIn("rumps", names)
        self.assertNotIn("pyobjc-core", names)
        self.assertIn("--no-deps", self.script)
        self.assertIn("--only-binary=:all:", self.script)

    def test_generated_console_scripts_with_build_shebangs_are_removed(self):
        for command in ("fastapi", "idna", "uvicorn", "websockets"):
            self.assertIn(f'"$RUNTIME/python/bin/{command}"', self.script)
        self.assertIn("rm -f", self.script)

    def test_native_shell_is_built_before_runtime_is_injected(self):
        build = self.script.index('"$BUILD_APP" "$APP"')
        extract = self.script.index('"$TAR" -xzf "$ARCHIVE_PATH" -C "$RUNTIME"')
        self.assertLess(build, extract)
        self.assertIn('mkdir -p "$RUNTIME"', self.script[build:extract])

    def test_runtime_copy_uses_an_explicit_allowlist(self):
        self.assertIn(
            "for path in app.py hub static templates services.yaml.example; do",
            self.script,
        )
        self.assertNotIn('"$ROOT/services.yaml"', self.script)
        self.assertNotIn('"$ROOT/data"', self.script)
        for forbidden in (
            ".setup-token",
            ".local-client-token",
            ".session-secret",
            "services.yaml.bak.*",
            "node_modules",
        ):
            self.assertIn(forbidden, self.script)

    def test_runtime_state_is_smoke_tested_outside_bundle(self):
        self.assertNotIn('PYTHONPATH="$RUNTIME"', self.script)
        self.assertIn('PYTHONDONTWRITEBYTECODE=1', self.script)
        self.assertIn('"$PYTHON" -I -B - "$RUNTIME"', self.script)
        self.assertIn('sys.path.insert(0, sys.argv[1])', self.script)
        self.assertIn('SERVERHUB_RUNTIME_DIR="$RUNTIME"', self.script)
        self.assertIn('SERVERHUB_STATE_DIR="$STATE"', self.script)
        self.assertIn('[[ ! -e "$RUNTIME/services.yaml" && ! -e "$RUNTIME/data" ]]', self.script)
        self.assertIn('auth.local_client_token()', self.script)
        self.assertIn('auth.setup_token()', self.script)

    def test_distribution_checks_architecture_target_and_signature(self):
        self.assertIn('arches != ["arm64"]', self.script)
        self.assertIn('max(versions) > (13, 0)', self.script)
        self.assertIn('"$PYTHON" -I -B - "$RUNTIME"', self.script)
        self.assertEqual(
            self.script.count('PYTHONDONTWRITEBYTECODE=1 "$PYTHON" -I -B -'),
            2,
        )
        self.assertIn("-type d -name __pycache__", self.script)
        self.assertIn("-name '*.pyc'", self.script)
        cache_check = self.script.index("-type d -name __pycache__")
        signing = self.script.index('"$CODESIGN" --force --deep --sign -')
        self.assertLess(cache_check, signing)
        self.assertIn('CODESIGN" --force --deep --sign -', self.script)
        self.assertIn('CODESIGN" --verify --deep --strict', self.script)

    def test_test_dmg_contains_install_help_and_applications_link(self):
        self.assertIn('DMG_NAME="ServerHub-${VERSION}-arm64-test.dmg"', self.script)
        self.assertIn('ln -s /Applications "$DMG_ROOT/Applications"', self.script)
        self.assertIn('安装说明-INSTALL.txt', self.script)
        self.assertIn('"$SHASUM" -a 256 "$DMG_NAME"', self.script)
        self.assertIn('未经过 Apple 公证', self.script)

    def test_setup_token_is_not_added_to_a_url_or_log(self):
        self.assertNotRegex(self.script, r"https?[^\n]*setup-token")
        self.assertNotRegex(self.script, r"(printf|echo)[^\n]*setup_token")


    @unittest.skipUnless(
        sys.platform == "darwin" and platform.machine() == "arm64",
        "the distribution build only runs on Apple silicon macOS",
    )
    def test_sigterm_ends_the_build_instead_of_carrying_on_without_its_work_dir(self):
        """A trap that only removed the work directory let the script resume
        after SIGTERM (here: on to the checksum check, against a deleted tree)."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            marker = base / "curl.started"
            fake_curl = base / "curl"
            fake_curl.write_text(
                "#!/bin/sh\n"
                f": > '{marker}'\n"
                "sleep 1\n"
                'while [ "$#" -gt 0 ]; do\n'
                '  if [ "$1" = "--output" ]; then shift; printf x > "$1"; fi\n'
                "  shift\n"
                "done\n",
                encoding="utf-8",
            )
            fake_curl.chmod(0o755)
            env = os.environ.copy()
            env.update({
                "SERVERHUB_CURL": str(fake_curl),
                "SERVERHUB_DISTRIBUTION_CACHE": str(base / "cache"),
                "SERVERHUB_PYTHON_ARCHIVE": "",
            })
            process = subprocess.Popen(
                ["/bin/bash", str(SCRIPT), str(base / "out")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=env, start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 10
                while not marker.exists() and process.poll() is None:
                    if time.monotonic() >= deadline:
                        self.fail("the download step never started")
                    time.sleep(0.01)
                self.assertIsNone(process.poll())
                os.kill(process.pid, signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=15)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.communicate()
            self.assertEqual(process.returncode, 143, stdout + stderr)
            self.assertNotIn("SHA-256 mismatch", stderr)
            self.assertEqual(list((base / "out").glob(".serverhub-distribution.*")), [])


def _lift_publish_outputs() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(r"^publish_outputs\(\) \{.*?^\}", text, re.M | re.S)
    if not match:
        raise AssertionError("publish_outputs not found in build_distribution.sh")
    return match.group(0)


class PublishOutputsTests(unittest.TestCase):
    """The publish step, lifted out of the script and run on a scratch tree with
    shim tools.  Nothing here builds, signs or downloads anything."""

    DMG = "ServerHub-9.9.9-arm64-test.dmg"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.out = self.base / "out"
        self.work = self.out / ".serverhub-distribution.TEST"
        (self.work / "install" / "ServerHub.app" / "Contents").mkdir(parents=True)
        (self.work / "install" / "ServerHub.app" / "Contents" / "marker").write_text("new")
        (self.work / self.DMG).write_text("new-dmg")
        (self.work / "INSTALL.txt").write_text("new-install")
        self.shims = self.base / "shims"
        self.shims.mkdir()
        self._shim("ditto", 'while [ "${1#--}" != "$1" ]; do shift; done\ncp -R "$1" "$2"\n')
        self._shim("shasum", 'printf "newsha  %s\\n" "$3"\n')

    def _shim(self, name: str, body: str) -> Path:
        path = self.shims / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def _old_output(self):
        app = self.out / "ServerHub.app" / "Contents"
        app.mkdir(parents=True)
        (app / "marker").write_text("old")
        (self.out / self.DMG).write_text("old-dmg")
        (self.out / (self.DMG + ".sha256")).write_text("oldsha\n")
        (self.out / "INSTALL.txt").write_text("old-install")

    def _publish(self, *, ditto=None, extra_path=None):
        script = "\n".join([
            "set -euo pipefail",
            f"OUTPUT_DIR={self.out}",
            f"WORK={self.work}",
            f"APP={self.work}/install/ServerHub.app",
            f"INSTALL_TEXT={self.work}/INSTALL.txt",
            f"DMG_NAME={self.DMG}",
            f"DMG_STAGED={self.work}/{self.DMG}",
            f'DITTO={ditto or self.shims / "ditto"}',
            f'SHASUM={self.shims / "shasum"}',
            'APP_NEW="$OUTPUT_DIR/.ServerHub.app.new"',
            'APP_OLD="$OUTPUT_DIR/.ServerHub.app.old"',
            'DMG_NEW="$OUTPUT_DIR/.$DMG_NAME.new"',
            'SHA_NEW="$OUTPUT_DIR/.$DMG_NAME.sha256.new"',
            'TXT_NEW="$OUTPUT_DIR/.INSTALL.txt.new"',
            _lift_publish_outputs(),
            "publish_outputs",
        ])
        env = {"PATH": f"{extra_path + ':' if extra_path else ''}/usr/bin:/bin"}
        return subprocess.run(["/bin/bash", "-c", script], env=env,
                              capture_output=True, text=True, timeout=30)

    def _names(self):
        return sorted(p.name for p in self.out.iterdir() if p != self.work)

    def _read(self, rel: str) -> str:
        return (self.out / rel).read_text()

    def test_script_publishes_through_staging_names_not_rm_then_copy(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn('rm -rf "$OUTPUT_DIR/ServerHub.app"', text)
        self.assertNotIn('rm -f "$OUTPUT_DIR/$DMG_NAME"', text)
        self.assertIn("publish_outputs\nprintf 'Built", text)

    def test_first_build_publishes_all_four_files_and_leaves_no_staging(self):
        result = self._publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._read("ServerHub.app/Contents/marker"), "new")
        self.assertEqual(self._read(self.DMG), "new-dmg")
        self.assertEqual(self._read(self.DMG + ".sha256"), f"newsha  {self.DMG}\n")
        self.assertEqual(self._read("INSTALL.txt"), "new-install")
        self.assertEqual(
            self._names(),
            sorted(["INSTALL.txt", "ServerHub.app", self.DMG, self.DMG + ".sha256"]),
        )

    def test_rebuild_replaces_the_old_output_and_drops_the_aside_copy(self):
        self._old_output()
        result = self._publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._read("ServerHub.app/Contents/marker"), "new")
        self.assertEqual(self._read(self.DMG), "new-dmg")
        self.assertEqual(self._read("INSTALL.txt"), "new-install")
        self.assertEqual(
            self._names(),
            sorted(["INSTALL.txt", "ServerHub.app", self.DMG, self.DMG + ".sha256"]),
        )

    def test_a_failed_copy_leaves_the_previous_output_untouched(self):
        self._old_output()
        failing = self._shim("ditto-fails", "exit 1\n")
        result = self._publish(ditto=failing)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._read("ServerHub.app/Contents/marker"), "old")
        self.assertEqual(self._read(self.DMG), "old-dmg")
        self.assertEqual(self._read(self.DMG + ".sha256"), "oldsha\n")
        self.assertEqual(self._read("INSTALL.txt"), "old-install")

    def test_a_failed_move_into_place_puts_the_old_app_back(self):
        self._old_output()
        # Refuse only the rename of the staged app onto its final name.
        self._shim(
            "mv",
            'case "$1" in *.ServerHub.app.new) exit 1;; esac\nexec /bin/mv "$@"\n',
        )
        result = self._publish(extra_path=str(self.shims))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not move the new ServerHub.app into place", result.stderr)
        self.assertEqual(self._read("ServerHub.app/Contents/marker"), "old")
        self.assertEqual(self._read(self.DMG), "old-dmg")

    def test_a_kill_between_the_two_renames_is_recovered_by_the_next_run(self):
        self._old_output()
        (self.out / "ServerHub.app").rename(self.out / ".ServerHub.app.old")
        failing = self._shim("ditto-fails", "exit 1\n")
        result = self._publish(ditto=failing)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._read("ServerHub.app/Contents/marker"), "old")
        self.assertFalse((self.out / ".ServerHub.app.old").exists())

    def test_cleanup_removes_staging_but_not_the_aside_copy(self):
        text = SCRIPT.read_text(encoding="utf-8")
        cleanup = re.search(r"^cleanup\(\) \{.*\}$", text, re.M).group(0)
        for staged in ("$APP_NEW", "$DMG_NEW", "$SHA_NEW", "$TXT_NEW"):
            self.assertIn(staged, cleanup)
        self.assertNotIn("APP_OLD", cleanup)


if __name__ == "__main__":
    unittest.main()
