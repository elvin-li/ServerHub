"""Suite bootstrap: point mutable panel state at a per-run temp directory.

``hub.paths`` resolves ``STATE_ROOT`` / ``DATA_DIR`` / ``CONFIG_FILE`` once, at
import time, from ``SERVERHUB_STATE_DIR`` -- and defaults to the source
checkout.  Individual tests patch the constants they exercise, but any code
path that reaches an unpatched consumer writes into the working tree: a full
run used to bootstrap ``services.yaml`` in the repo root and leave
``data/alert_state.json``, ``data/metrics.jsonl``, ``data/services.yaml.bak.*``
and assorted lock files behind.  ``.gitignore`` hides all of it from
``git status --porcelain``, so CI's static/ drift check never noticed either.

unittest discovery imports this package before any test module, so setting the
variable here lands before the first ``hub`` import resolves the paths.
Subprocesses spawned by tests (the cross-process locking and audit suites)
inherit the same directory through the environment, which keeps their
shared-state semantics intact.

HOME is redirected for the same reason.  Several hub modules derive state
locations from ``Path.home()`` at import time -- hub.backups even
``mkdir``s ``~/Services/backups`` as an import side effect -- so a suite
run used to create ``~/Services/{backups,media,cloudflared}``,
``~/.cloudflared`` and ``~/Library/Logs`` on whatever machine ran it.
With HOME pointing into the per-run temp directory those paths are
hermetic on Linux CI and on a developer's Mac alike.

``setdefault``, not assignment: an explicit ``SERVERHUB_STATE_DIR`` (the e2e
harness, or a developer pointing the suite somewhere deliberate) still wins.
``test_tests_do_not_mutate_the_host`` asserts the redirection took effect.
"""
from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

_shared_dir = (
    "/Users/Shared"
    if sys.platform == "darwin" and os.path.isdir("/Users/Shared") and os.access("/Users/Shared", os.W_OK)
    else None
)
_inherited_root = os.environ.get("_SERVERHUB_TEST_ROOT")
if _inherited_root:
    _root = _inherited_root
else:
    _root = tempfile.mkdtemp(prefix="serverhub-tests-state-", dir=_shared_dir)
    os.environ["_SERVERHUB_TEST_ROOT"] = _root
    _owner_pid = os.getpid()
    atexit.register(
        lambda r=_root, pid=_owner_pid: shutil.rmtree(r, ignore_errors=True) if os.getpid() == pid else None
    )
os.environ.setdefault("SERVERHUB_STATE_DIR", str(Path(_root) / "state"))
# Stubbed subprocess answers must not leak between tests through hub.util.sh's
# memo; tests/test_sh_memo.py turns it back on for itself.
os.environ.setdefault("SERVERHUB_NO_SH_MEMO", "1")
# brew_cache reuses its snapshot while the host's Homebrew launchd jobs and
# plists look unchanged.  On a Mac the real listing would make stubbed brew
# answers stick across tests; tests/test_brew_services_reuse.py turns it on.
os.environ.setdefault("SERVERHUB_NO_BREW_REUSE", "1")
# Tests feed _gpu() canned ``ioreg`` XML through a stubbed sh; on a Mac the
# native IOKit read would answer with the real GPU instead.
# tests/test_sensors_gpu.py turns it back on for its own native tests.
os.environ.setdefault("SERVERHUB_NO_NATIVE_GPU", "1")
# Same for the free-memory percentage: tests feed canned `memory_pressure -Q`
# text; tests/test_memory_level_native.py turns the sysctl read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_MEMLEVEL", "1")
# And for listening sockets: tests feed canned `lsof` text through a stubbed
# sh; tests/test_libproc_listen.py turns the libproc read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_LSOF", "1")
# And for the UTM-open check: tests stub `pgrep -x UTM` through
# subprocess.run; tests/test_proc_names.py turns the sysctl read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_PROCNAME", "1")
# WireGuard keeps `wg --version` answers until the binary changes; stubbed
# answers must not stick across tests.  tests/test_wg_spawns.py turns it on.
os.environ.setdefault("SERVERHUB_NO_VERSION_MEMO", "1")
# host_address skips `ipconfig getifaddr` for interfaces with no IPv4 address,
# which on a Mac includes the en0 that tests stub answers for.
# tests/test_ifaddr_precheck.py turns the check back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_IFADDR", "1")
# The memory card's local-model scan reads process arguments in-process
# instead of `ps aux`; tests feed canned ps tables through stubs.
# tests/test_model_scan_native.py turns the native read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_PROCARGS", "1")
# Immich's container checks reuse a fresh shared `docker ps -a` listing; tests
# stub the per-container filtered answers instead.
# tests/test_immich_shared_listing.py turns the sharing back on.
os.environ.setdefault("SERVERHUB_NO_SHARED_CONTAINER_STATES", "1")
# The container listing reads the engine socket instead of spawning the docker
# CLI; tests feed canned `docker ps` text through a stubbed sh, and on a Mac
# with OrbStack running the socket would answer with the real containers.
# tests/test_docker_api.py turns the socket read back on.
os.environ.setdefault("SERVERHUB_NO_DOCKER_API", "1")
if "SERVERHUB_TESTS_KEEP_HOME" not in os.environ:
    _home = Path(_root) / "home"
    _home.mkdir(parents=True, exist_ok=True)
    os.environ["HOME"] = str(_home)
# The Wi-Fi power check reads configd's dynamic store instead of running
# `networksetup -getairportpower`; tests stub networksetup's answer.
# tests/test_wifi_power_native.py turns the native read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_WIFI", "1")
# SMART probes reuse a disk's last `diskutil info` answer while IOKit names the
# same IOMedia object; tests stub diskutil and expect it read on every call.
# tests/test_disk_info_reuse.py turns the identity read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_DISKID", "1")
# The alias/failover loop keeps its last `ifconfig -a` output while a native
# fingerprint of the interface state holds; tests stub ifconfig's answers.
# tests/test_ifconfig_reuse.py turns the fingerprint back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_IFSTATE", "1")
# The alias pass keeps `route -n get`'s last answer while the kernel's route
# entry (one RTM_GET message) is unchanged; tests stub route's answers.
# tests/test_route_get_reuse.py turns the native read back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_ROUTE", "1")
# The failover loop's gateway check sends its ICMP echo in-process and only
# runs `ping` when no reply came; tests stub ping's answers.
# tests/test_failover_icmp_native.py turns the native echo back on.
os.environ.setdefault("SERVERHUB_NO_NATIVE_ICMP", "1")
# Refuse host-mutating commands (launchctl bootout/kickstart, brew services
# stop, pkill, osascript ...) for the whole suite: unstubbed cloudflared and
# FileBrowser tests used to unload the live tunnel and kill FileBrowser on the
# operator's Mac.  See tests/_host_guard.py.
from tests import _host_guard  # noqa: E402

_host_guard.install()
