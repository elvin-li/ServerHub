"""deploy/repair-wireguard.sh without ever touching the host.

* The step-1 sudoers check is lifted out of the script and run against a fake
  ``hub`` package: on a host that never had the pinned copies (first repair, or an
  Intel Mac) it must accept "install-sudoers.sh will pin ``wg``" instead of
  refusing the host that needs the install.
* The whole script runs in a scratch tree where ``sudo``, ``netstat`` and the
  panel interpreter are shims, with the Homebrew prefix pointed at scratch space
  (SERVERHUB_BREW_PREFIX), to check the verification step: the UDP port comes
  from the conf instead of a hard-coded 51821, and a refused ``wg show`` does not
  end the script before it prints its result.

Nothing here runs sudo, pfctl or launchctl; every command given to the shim is
only logged.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
SCRIPT = BASE / "deploy" / "repair-wireguard.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")


def step1_code() -> str:
    start = TEXT.index('say "1/5  sudoers policy"')
    match = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF\n", TEXT[start:], re.S)
    assert match, "step 1 heredoc not found"
    return match.group(1)


class Step1CheckTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-repair-wg-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.pinned = self.root / "libexec"
        self.pinned.mkdir()
        self.brew_bin = self.root / "brew-bin"
        self.brew_bin.mkdir()
        self.work = self.root / "work"
        (self.work / "hub").mkdir(parents=True)

    def write_hub(self, wg_path: Path):
        (self.work / "hub" / "__init__.py").write_text("")
        (self.work / "hub" / "wireguard_svc.py").write_text(f"WG = {str(wg_path)!r}\n")
        (self.work / "hub" / "paths.py").write_text(
            f"from pathlib import Path\nPINNED_BIN_DIR = Path({str(self.pinned)!r})\n"
        )

    def template(self, *dirs: Path) -> Path:
        lines = "\n".join(
            f"    {d}/wg show interfaces, \\\n    {d}/wg syncconf wg0 /x/y" for d in dirs
        )
        path = self.root / "sudoers"
        path.write_text(f"Cmnd_Alias WG = \\\n{lines}\n")
        return path

    def run_check(self, template: Path, *, wg_on_path: bool, host_candidates=False):
        code = step1_code()
        if not host_candidates:
            # Do not let the real /opt/homebrew or /usr/local on this host decide.
            code = code.replace('("/opt/homebrew/bin/wg", "/usr/local/bin/wg")', "()")
        (self.work / "check.py").write_text(code)
        path = "/usr/bin:/bin"
        if wg_on_path:
            path = f"{self.brew_bin}:{path}"
        return subprocess.run(
            [sys.executable, "check.py", str(template)],
            cwd=self.work, env={"PATH": path, "HOME": str(self.root)},
            capture_output=True, text=True, timeout=30,
        )

    def put_wg(self, directory: Path):
        wg = directory / "wg"
        wg.write_text("#!/bin/sh\n")
        wg.chmod(0o755)
        return wg

    def test_unpinned_host_with_a_wg_to_pin_is_accepted(self):
        self.put_wg(self.brew_bin)
        self.write_hub(self.brew_bin / "wg")  # code still resolves to Homebrew's
        proc = self.run_check(self.template(self.pinned), wg_on_path=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("will be pinned", proc.stdout)

    def test_unpinned_host_without_any_wg_is_refused(self):
        self.write_hub(self.brew_bin / "wg")
        proc = self.run_check(self.template(self.pinned), wg_on_path=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("REFUSING", proc.stderr)

    def test_a_template_naming_some_other_directory_is_still_refused(self):
        self.put_wg(self.brew_bin)
        other = self.root / "other"
        other.mkdir()
        self.put_wg(other)
        self.write_hub(self.brew_bin / "wg")
        proc = self.run_check(self.template(other), wg_on_path=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("REFUSING", proc.stderr)

    def test_an_already_pinned_host_passes(self):
        self.put_wg(self.pinned)
        self.write_hub(self.pinned / "wg")
        proc = self.run_check(self.template(self.pinned), wg_on_path=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("will be pinned", proc.stdout)

    def test_the_shipped_template_names_the_pinned_directory(self):
        # The check parses the real template: if it ever stops naming a single
        # `wg` directory the check above would be exercising nothing.
        template = (BASE / "deploy" / "sudoers.d" / "serverhub").read_text()
        dirs = set(re.findall(r"^\s+(\S+)/wg (?:show|syncconf) ", template, re.M))
        self.assertEqual(dirs, {"/usr/local/libexec/serverhub"})


_SUDO_SHIM = """#!/bin/bash
printf 'sudo %s\\n' "$*" >> "$SHIM_LOG"
case "$*" in
  *"show interfaces"*)
    [ -n "${FAKE_WG_SHOW_FAIL:-}" ] && exit 1
    echo "utun7"; exit 0 ;;
  *listen-port*)
    [ -n "${FAKE_LISTEN_PORT:-}" ] && echo "$FAKE_LISTEN_PORT"
    exit 0 ;;
esac
exit 0
"""

_NETSTAT_SHIM = """#!/bin/bash
cat <<'EOF'
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
udp4       0      0  *.51999                *.*
udp4       0      0  192.168.1.2.519990     *.*
udp6       0      0  *.51821                *.*
EOF
"""

_PY_SHIM = "#!/bin/bash\ncat > /dev/null\nexit 0\n"
_STUB_INSTALL = "#!/bin/bash\necho install-sudoers-stub\nexit 0\n"


class RepairScriptRuns(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-repair-run-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.top = self.root / "checkout"
        (self.top / "deploy" / "sudoers.d").mkdir(parents=True)
        (self.top / ".venv" / "bin").mkdir(parents=True)
        shutil.copy(SCRIPT, self.top / "deploy")
        shutil.copy(BASE / "deploy" / "sudoers.d" / "serverhub",
                    self.top / "deploy" / "sudoers.d")
        self._exe(self.top / "deploy" / "install-sudoers.sh", _STUB_INSTALL)
        self._exe(self.top / ".venv" / "bin" / "python", _PY_SHIM)
        self.shims = self.root / "bin"
        self.shims.mkdir()
        self._exe(self.shims / "sudo", _SUDO_SHIM)
        self._exe(self.shims / "netstat", _NETSTAT_SHIM)
        self.prefix = self.root / "brew"
        (self.prefix / "etc" / "wireguard").mkdir(parents=True)
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.log = self.root / "shim.log"

    @staticmethod
    def _exe(path: Path, body: str):
        path.write_text(body)
        path.chmod(0o755)

    def conf(self, text: str):
        (self.prefix / "etc" / "wireguard" / "wg0.conf").write_text(text)

    def run_script(self, **env_extra):
        env = {
            "PATH": f"{self.shims}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(self.root),
            "TMPDIR": str(self.tmp),
            "SHIM_LOG": str(self.log),
            "SERVERHUB_BREW_PREFIX": str(self.prefix),
        }
        env.update({k: str(v) for k, v in env_extra.items()})
        return subprocess.run(
            ["/bin/bash", str(self.top / "deploy" / "repair-wireguard.sh")],
            env=env, capture_output=True, text=True, timeout=60,
        )

    def test_the_listening_port_comes_from_the_conf(self):
        self.conf("[Interface]\nPrivateKey = x\n  ListenPort = 51999 \nMTU = 1380\n")
        proc = self.run_script()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        line = next(l for l in proc.stdout.splitlines() if "listening" in l)
        self.assertIn("udp 51999", line)
        self.assertIn("udp4 *.51999", line)
        self.assertNotIn("51821", line, "the old hard-coded port must be gone")
        self.assertNotIn("519990", line, "a longer port number is not a match")
        self.assertIn("done.", proc.stdout)

    def test_a_commented_listenport_is_ignored(self):
        self.conf("[Interface]\n# ListenPort = 40000\nListenPort=51821\n")
        proc = self.run_script()
        line = next(l for l in proc.stdout.splitlines() if "listening" in l)
        self.assertIn("udp 51821", line)
        self.assertIn("udp6 *.51821", line)

    def test_without_a_conf_port_the_running_interface_is_asked(self):
        self.conf("[Interface]\nPrivateKey = x\n")
        proc = self.run_script(FAKE_LISTEN_PORT="51999")
        line = next(l for l in proc.stdout.splitlines() if "listening" in l)
        self.assertIn("udp 51999", line)
        self.assertIn("listen-port", self.log.read_text())

    def test_an_unknown_port_is_said_so_instead_of_guessing(self):
        self.conf("[Interface]\nPrivateKey = x\n")
        proc = self.run_script()
        line = next(l for l in proc.stdout.splitlines() if "listening" in l)
        self.assertIn("listen port unknown", line)
        self.assertNotIn("51821", line)

    def test_a_refused_wg_show_does_not_end_the_script_early(self):
        self.conf("[Interface]\nListenPort = 51999\n")
        proc = self.run_script(FAKE_WG_SHOW_FAIL="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("device                : none", proc.stdout)
        self.assertIn("done.", proc.stdout)

    def test_every_privileged_call_goes_through_the_shim(self):
        self.conf("[Interface]\nListenPort = 51999\n")
        self.run_script()
        calls = self.log.read_text().splitlines()
        self.assertTrue(any("wg-quick" in c for c in calls))
        self.assertTrue(all(c.startswith("sudo ") for c in calls))


if __name__ == "__main__":
    unittest.main()
