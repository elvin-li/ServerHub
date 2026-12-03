"""install.sh pieces that can be exercised without installing anything.

install.sh itself is never run here (it writes LaunchAgents and calls sudo).
Instead the tests lift individual functions and command lines out of the script
text and run them in a scratch directory, and run deploy/render-pf-conf.py on a
copy of a stock macOS pf.conf.
"""
from __future__ import annotations

import importlib.util
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import _host_guard

BASE = Path(__file__).resolve().parent.parent
INSTALL = (BASE / "install.sh").read_text(encoding="utf-8")

#: Verbatim from a stock macOS /etc/pf.conf (comments dropped).
STOCK_PF_CONF = """\
scrub-anchor "com.apple/*"
nat-anchor "com.apple/*"
rdr-anchor "com.apple/*"
dummynet-anchor "com.apple/*"
anchor "com.apple/*"
load anchor "com.apple" from "/etc/pf.anchors/com.apple"
"""

#: A checkout path that exercises XML and sed metacharacters (and a space).
AWKWARD_BASE = "/tmp/ser ver&hub <x>|y"


def lift_function(name: str) -> str:
    """The text of shell function *name* from install.sh."""
    one_line = re.search(rf"^{name}\(\) \{{.*\}}\s*$", INSTALL, re.M)
    if one_line:
        return one_line.group(0)
    match = re.search(rf"^{name}\(\) \{{.*?^\}}", INSTALL, re.M | re.S)
    if not match:
        raise AssertionError(f"function {name} not found in install.sh")
    return match.group(0)


def load_renderer():
    spec = importlib.util.spec_from_file_location(
        "render_pf_conf", BASE / "deploy" / "render-pf-conf.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ScratchCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-install-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def bash(self, script: str, **env_extra):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root)}
        env.update(env_extra)
        return subprocess.run(
            ["/bin/bash", "-c", script], env=env,
            capture_output=True, text=True, timeout=30,
        )


class PlistWritingTests(ScratchCase):
    def test_write_plist_survives_a_path_with_xml_metacharacters(self):
        agents = self.root / "agents"
        agents.mkdir()
        script = "\n".join([
            "set -euo pipefail",
            lift_function("xml_escape"),
            lift_function("write_plist"),
            f"BASE={AWKWARD_BASE!r}",
            f"VENV={AWKWARD_BASE + '/.venv'!r}",
            f"LOGS={str(self.root / 'logs&x')!r}",
            f"AGENTS={str(agents)!r}",
            "PORT=8086",
            'write_plist local.serverhub.panel app.py serverhub',
        ])
        proc = self.bash(script)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = plistlib.loads((agents / "local.serverhub.panel.plist").read_bytes())
        self.assertEqual(data["WorkingDirectory"], AWKWARD_BASE)
        self.assertEqual(
            data["ProgramArguments"],
            [AWKWARD_BASE + "/.venv/bin/python", AWKWARD_BASE + "/app.py"],
        )
        self.assertEqual(
            data["StandardErrorPath"], str(self.root / "logs&x") + "/serverhub.err.log"
        )
        self.assertEqual(data["EnvironmentVariables"]["SERVERHUB_PORT"], "8086")

    def test_watchdog_template_substitution_survives_metacharacters(self):
        match = re.search(
            r'^sed -e "s\|__WATCHDOG__.*?> "\$AGENTS/\$LABEL_WATCHDOG\.plist"',
            INSTALL, re.M | re.S,
        )
        self.assertIsNotNone(match, "watchdog sed pipeline not found in install.sh")
        agents = self.root / "agents"
        agents.mkdir()
        script = "\n".join([
            "set -euo pipefail",
            lift_function("xml_escape"),
            lift_function("sed_replacement_escape"),
            f"BASE={AWKWARD_BASE!r}",
            f"LOGS={str(self.root / 'logs|x')!r}",
            f"AGENTS={str(agents)!r}",
            "LABEL_WATCHDOG=local.serverhub.watchdog",
            "PORT=9000",
            match.group(0),
        ])
        # The pipeline reads the template relative to $BASE/deploy.
        proc = self.bash(script.replace(
            '"$BASE/deploy/local.serverhub.watchdog.plist"',
            repr(str(BASE / "deploy" / "local.serverhub.watchdog.plist")),
        ))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = plistlib.loads((agents / "local.serverhub.watchdog.plist").read_bytes())
        self.assertEqual(
            data["ProgramArguments"],
            ["/bin/bash", AWKWARD_BASE + "/deploy/panel-watchdog.sh"],
        )
        self.assertEqual(
            data["StandardErrorPath"],
            str(self.root / "logs|x") + "/serverhub-watchdog.err.log",
        )
        self.assertEqual(data["EnvironmentVariables"]["SERVERHUB_PORT"], "9000")

    def test_a_zero_padded_port_is_normalised(self):
        self.assertIn("PORT=$((10#$PORT))", INSTALL)
        out = self.bash('PORT=08086; PORT=$((10#$PORT)); echo "$PORT"')
        self.assertEqual(out.stdout.strip(), "8086")

    def test_secret_umask_does_not_leak_past_the_token_writers(self):
        # `umask 077` at the top level of the script would make every plist
        # written afterwards 0600; both token writers must scope it.
        lines = INSTALL.splitlines()
        found = [i for i, ln in enumerate(lines) if ln.strip() == "umask 077"]
        self.assertTrue(found, "install.sh no longer sets a umask for its tokens?")
        for i in found:
            self.assertEqual(lines[i - 1].strip(), "(",
                             f"line {i + 1}: umask 077 must be inside a subshell")


class PfConfRenderTests(ScratchCase):
    def test_install_script_no_longer_appends_to_pf_conf(self):
        self.assertNotIn("tee -a /etc/pf.conf", INSTALL)
        self.assertIn("deploy/render-pf-conf.py", INSTALL)

    def test_anchors_land_in_their_own_sections(self):
        module = load_renderer()
        with mock.patch("hub.wireguard_net_svc._validate_pf_conf", return_value={"ok": True}):
            desired, check = module.render(STOCK_PF_CONF, self.root / "anchor")
        self.assertTrue(check["ok"])
        lines = [ln.split("  #")[0] for ln in desired.splitlines()]
        nat = lines.index('nat-anchor "serverhub-wireguard"')
        filt = lines.index('anchor "serverhub-wireguard"')
        # translation rules before filter rules: the order pf enforces
        self.assertLess(nat, lines.index('anchor "com.apple/*"'))
        self.assertLess(nat, filt)
        self.assertEqual(lines[-1].split(" from ")[0], 'load anchor "serverhub-wireguard"')

    def test_rendering_is_idempotent(self):
        module = load_renderer()
        with mock.patch("hub.wireguard_net_svc._validate_pf_conf", return_value={"ok": True}):
            once, _ = module.render(STOCK_PF_CONF, self.root / "anchor")
            twice, _ = module.render(once, self.root / "anchor")
        self.assertEqual(once, twice)
        self.assertEqual(sum("serverhub-wireguard" in ln for ln in once.splitlines()), 3)

    @_host_guard.allow_real("pfctl")
    def test_the_naive_append_the_old_installer_did_is_rejected_by_pf(self):
        if not Path("/sbin/pfctl").exists():
            self.skipTest("pfctl is a macOS tool")
        anchor = self.root / "anchor"
        anchor.write_text("nat on en0 from 10.0.0.0/24 to any -> (en0)\n")
        broken = self.root / "pf.conf"
        broken.write_text(
            STOCK_PF_CONF
            + '\nnat-anchor "serverhub-wireguard"\nanchor "serverhub-wireguard"\n'
            + f'load anchor "serverhub-wireguard" from "{anchor}"\n'
        )
        bad = subprocess.run(["/sbin/pfctl", "-n", "-f", str(broken)],
                             capture_output=True, text=True, timeout=30)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("Rules must be in order", bad.stderr)

        current = self.root / "current.conf"
        current.write_text(STOCK_PF_CONF)
        out = self.root / "out.conf"
        proc = subprocess.run(
            [sys.executable, str(BASE / "deploy" / "render-pf-conf.py"),
             str(anchor), str(out), "--current", str(current)],
            env={**os.environ}, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('nat-anchor "serverhub-wireguard"', out.read_text())

    def test_an_invalid_result_is_not_written(self):
        module = load_renderer()
        anchor = self.root / "anchor"
        anchor.write_text("x\n")
        current = self.root / "current.conf"
        current.write_text(STOCK_PF_CONF)
        out = self.root / "out.conf"
        bad = {"ok": False, "message": "pf.conf:3: syntax error"}
        with mock.patch("hub.wireguard_net_svc._validate_pf_conf", return_value=bad):
            rc = module.main([str(anchor), str(out), "--current", str(current)])
        self.assertEqual(rc, 1)
        self.assertFalse(out.exists())

    def test_a_missing_anchor_file_is_an_error(self):
        module = load_renderer()
        rc = module.main([str(self.root / "nope"), str(self.root / "out")])
        self.assertEqual(rc, 1)


class UninstallRunTests(ScratchCase):
    def test_uninstall_clears_watchdog_state_and_stale_lock_dirs(self):
        """uninstall.sh run against shimmed launchctl/sudo and a scratch HOME."""
        shims = self.root / "bin"
        shims.mkdir()
        log = self.root / "shim.log"
        (shims / "launchctl").write_text(
            "#!/bin/bash\nprintf 'launchctl %s\\n' \"$*\" >> \"$SHIM_LOG\"\nexit 113\n"
        )
        (shims / "sudo").write_text(
            "#!/bin/bash\nprintf 'sudo %s\\n' \"$*\" >> \"$SHIM_LOG\"\nexit 0\n"
        )
        for shim in shims.iterdir():
            shim.chmod(0o755)
        tmp = self.root / "tmp"
        tmp.mkdir()
        (tmp / "serverhub-watchdog.8086.state").write_text("2")
        (tmp / "serverhub-watchdog.8086.state.lck").mkdir()
        keep = tmp / "unrelated.txt"
        keep.write_text("x")
        proc = subprocess.run(
            ["/bin/bash", str(BASE / "uninstall.sh")],
            env={"PATH": f"{shims}:/usr/bin:/bin", "HOME": str(self.root),
                 "TMPDIR": str(tmp), "SHIM_LOG": str(log)},
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["unrelated.txt"])
        self.assertTrue(keep.exists())


    def _run_uninstall(self, fallback: Path):
        shims = self.root / "bin"
        shims.mkdir(exist_ok=True)
        for name, code in (("launchctl", 113), ("sudo", 0)):
            (shims / name).write_text(f"#!/bin/bash\nexit {code}\n")
            (shims / name).chmod(0o755)
        tmp = self.root / "tmp"
        tmp.mkdir(exist_ok=True)
        return subprocess.run(
            ["/bin/bash", str(BASE / "uninstall.sh")],
            env={"PATH": f"{shims}:/usr/bin:/bin", "HOME": str(self.root),
                 "TMPDIR": str(tmp), "SERVERHUB_WATCHDOG_FALLBACK_DIR": str(fallback)},
            capture_output=True, text=True, timeout=60,
        )

    def test_uninstall_removes_the_no_tmpdir_watchdog_fallback_dir_for_this_uid_only(self):
        fallback = self.root / "fallback"
        fallback.mkdir()
        uid = os.getuid()
        mine = fallback / f"serverhub-watchdog-{uid}"
        mine.mkdir()
        (mine / "serverhub-watchdog.8086.state").write_text("2")
        (mine / "serverhub-watchdog.8086.state.lck").mkdir()
        other_uid = fallback / f"serverhub-watchdog-{uid + 1}"
        other_uid.mkdir()
        lookalike = fallback / f"serverhub-watchdog-{uid}-x"
        lookalike.mkdir()
        plain = fallback / "serverhub-watchdog-"
        plain.mkdir()
        proc = self._run_uninstall(fallback)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(mine.exists())
        self.assertTrue(other_uid.is_dir())
        self.assertTrue(lookalike.is_dir())
        self.assertTrue(plain.is_dir())

    def test_uninstall_leaves_a_symlinked_watchdog_fallback_alone(self):
        fallback = self.root / "fallback"
        fallback.mkdir()
        target = self.root / "precious"
        target.mkdir()
        (target / "keep.txt").write_text("x")
        link = fallback / f"serverhub-watchdog-{os.getuid()}"
        link.symlink_to(target)
        proc = self._run_uninstall(fallback)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(link.is_symlink())
        self.assertTrue((target / "keep.txt").exists())

    def test_uninstall_without_a_fallback_dir_is_fine(self):
        proc = self._run_uninstall(self.root / "no-such-dir")
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
