"""Local Apple container inventory for the panel."""
from __future__ import annotations

import json
import logging
import shutil
import sys
import threading
import time

import psutil

from hub.util import run_capped

log = logging.getLogger("serverhub.apple_container")

_INV_TTL = 15.0
_snap_lock = threading.Lock()
_snap_cache: dict[str, tuple[float, list]] = {}


def invalidate() -> None:
    with _snap_lock:
        _snap_cache.clear()


def executable() -> str | None:
    if sys.platform == "darwin":
        return shutil.which("container", path="/opt/homebrew/bin:/usr/local/bin")
    return None


def run(*args: str, timeout: int = 10, cap: int = 2 * 1024 * 1024) -> tuple[int, str]:
    binary = executable()
    if not binary:
        return -1, ""
    return run_capped([binary, *args], timeout=timeout, cap=cap)


def read(*args: str):
    code, output = run(*args, "--format", "json")
    if code:
        return None
    try:
        return json.loads(output)
    except ValueError:
        return None


def inventory(kind: str, *, force: bool = False) -> list | None:
    if not force:
        now = time.monotonic()
        with _snap_lock:
            cached = _snap_cache.get(kind)
            if cached is not None and (now - cached[0]) < _INV_TTL:
                return [dict(item) for item in cached[1]]
    if kind == "containers":
        rows = read("ls", "-a")
    else:
        rows = read(kind, "ls")
    if not isinstance(rows, list):
        return None
    result = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            return None
        cfg = row.get("configuration")
        status = row.get("status")
        if cfg is None:
            cfg = {}
        if status is None:
            status = {}
        if not isinstance(cfg, dict) or not isinstance(status, dict):
            return None
        if kind == "containers":
            resources = cfg.get("resources")
            if not isinstance(resources, dict):
                resources = {}
            image = cfg.get("image")
            image_ref = image.get("reference") if isinstance(image, dict) else None
            raw_nets = status.get("networks")
            nets = [n for n in raw_nets if isinstance(n, dict)] if isinstance(raw_nets, list) else []
            result.append({
                "name": row["id"], "image": image_ref,
                "state": status.get("state"), "cpus": resources.get("cpus"),
                "memory": resources.get("memoryInBytes"),
                "networks": [network.get("network") for network in nets],
                "addresses": [net["ipv4Address"] for net in nets if net.get("ipv4Address")],
            })
        else:
            descriptor = cfg.get("descriptor")
            digest = descriptor.get("digest") if isinstance(descriptor, dict) else None
            result.append({
                "name": cfg.get("name") or row["id"],
                "detail": {
                    "image": digest,
                    "volume": cfg.get("driver"),
                    "network": status.get("ipv4Subnet"),
                }[kind],
            })
    with _snap_lock:
        _snap_cache[kind] = (time.monotonic(), [dict(item) for item in result])
    return result


def _buildkit_runtime_age() -> float | None:
    """Return uptime in seconds of a running buildkit VM, or None if stopped.

    Inspects in-memory process metadata via psutil without spawning any CLI or
    touching disk.
    """
    now = time.time()
    for proc in psutil.process_iter(["name", "create_time"]):
        try:
            name = proc.info.get("name") or ""
            if not name.startswith("container-runtime"):
                continue
            cmd = proc.cmdline()
            for idx, arg in enumerate(cmd[:-1]):
                if arg == "--uuid" and cmd[idx + 1] == "buildkit":
                    ctime = float(proc.info.get("create_time") or now)
                    return max(0.0, now - ctime)
        except (psutil.Error, OSError, ValueError, TypeError):
            continue
    return None


def _build_client_active() -> bool:
    """True if any `container ... build` CLI process is currently running."""
    for proc in psutil.process_iter(["name"]):
        try:
            name = proc.info.get("name") or ""
            if name != "container":
                continue
            cmd = proc.cmdline()
            if "build" in cmd[1:]:
                return True
        except (psutil.Error, OSError):
            continue
    return False


def reap_idle_buildkit(*, min_age_s: float = 180.0) -> bool:
    """Stop the Apple `buildkit` builder VM when it has been left idle.

    `container build` auto-starts a 2 CPU / 2 GiB `buildkit` VM and leaves it
    running indefinitely after the build finishes.  Keeping the container in
    `stopped` state (rather than deleting it) reclaims all RAM/CPU while
    avoiding layer re-extraction writes on the next build.
    """
    if sys.platform != "darwin":
        return False
    age = _buildkit_runtime_age()
    if age is None or age < min_age_s:
        return False
    if _build_client_active():
        return False
    if min_age_s > 0:
        time.sleep(1.5)
        if _build_client_active():
            return False
    rc, _ = run("builder", "stop", timeout=20, cap=4096)
    if rc == 0:
        invalidate()
        log.info("stopped idle Apple container buildkit (up %.0fs)", age)
        return True
    return False
