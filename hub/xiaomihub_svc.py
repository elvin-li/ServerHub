"""XiaomiHub (Apple container + unified apple_hostd) management helpers."""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from hub import apple_container
from hub.host_address import host_ip, resolve_value
from hub.paths import user_home
from hub.util import port_open, read_text_capped, run_capped, tail_file_lines


def _default_root() -> Path:
    home = user_home()
    return (home / "Services" / "xiaomihub") if home is not None else Path("/var/empty/xiaomihub")


_DEFAULT_ROOT = _default_root()
_TEXT_CAP = 64 * 1024
_SECRET_LINE_RE = re.compile(
    r"token|miot_key|bind_key|hmac_seed|partner_id|password|passwd|secret"
    r"|api[\s_-]?key|access[\s_-]?key|authorization|bearer|cookie|credential"
    r"|private[\s_-]?key",
    re.IGNORECASE,
)
# A PEM private key: only its BEGIN/END lines name it, the base64 body
# between them matches nothing above.
_PEM_KEY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_PEM_KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_ACTION_SCRIPTS = {
    "start": ("up", 90),
    "stop": ("down", 60),
    "restart": ("up", 90),
    "rebuild": ("rebuild", 300),
}


def root_dir() -> Path:
    raw = (os.environ.get("SERVERHUB_XIAOMIHUB_DIR") or "").strip()
    return Path(raw) if raw else _DEFAULT_ROOT


def script_path() -> Path:
    return root_dir() / "scripts" / "apple-up.sh"


def is_installed() -> bool:
    try:
        return script_path().is_file()
    except OSError:
        return False


def _redact_lines(text: str) -> str:
    if not text:
        return ""
    kept = []
    in_key = False
    for line in text.splitlines():
        if in_key:
            # Inside a PEM private key: drop the body up to and including END
            # (an unterminated block drops the rest of the text).
            if _PEM_KEY_END_RE.search(line):
                in_key = False
            continue
        begin = _PEM_KEY_BEGIN_RE.search(line)
        if begin is not None:
            in_key = _PEM_KEY_END_RE.search(line, begin.end()) is None
            continue
        if not _SECRET_LINE_RE.search(line):
            kept.append(line)
    return "\n".join(kept)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _hostd_status(root: Path) -> dict:
    pidfile = root / "data" / "local" / "apple-hostd.pid"
    pid = None
    running = False
    try:
        if pidfile.is_file() and not pidfile.is_symlink():
            raw = read_text_capped(pidfile, 64).strip()
            if raw.isdigit():
                pid = int(raw)
                running = _pid_alive(pid)
    except OSError:
        pass
    return {"running": running, "pid": pid if running else None}


def _read_json_file(path: Path) -> dict | None:
    try:
        if not path.is_file():
            return None
        data = json.loads(read_text_capped(path, _TEXT_CAP))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_role_policy(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        if not path.is_file():
            return out
        for line in read_text_capped(path, _TEXT_CAP).splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    except OSError:
        pass
    return out


def _read_production_seen(path: Path) -> dict | None:
    try:
        if not path.is_file():
            return None
        parts = read_text_capped(path, 256).strip().split()
        if not parts:
            return None
        ts = int(parts[0]) if parts[0].isdigit() else None
        ip = parts[1] if len(parts) > 1 else None
        age_s = max(0, int(time.time()) - ts) if ts is not None else None
        return {"ts": ts, "ip": ip, "age_s": age_s}
    except (OSError, ValueError):
        return None


def status(*, force: bool = False) -> dict:
    root = root_dir()
    installed = is_installed()
    if not installed:
        return {"installed": False, "state": "stopped", "detail": "XiaomiHub not installed"}

    inventory = apple_container.inventory("containers", force=force)
    engine_up = inventory is not None
    ct_row = next(
        (item for item in (inventory or []) if item.get("name") == "xiaomihub"),
        None,
    )
    ct_state = ct_row.get("state") if isinstance(ct_row, dict) else None
    ct_running = ct_state == "running"

    hostd = _hostd_status(root)
    primary = _read_json_file(root / "data" / "local" / "live-primary.json")
    seen = _read_production_seen(root / "data" / "local" / "production-central.seen")
    policy = _read_role_policy(root / "data" / "local" / "role-policy")
    role = ""
    try:
        role_file = root / "data" / "local" / "gw_role"
        if role_file.is_file():
            role = read_text_capped(role_file, 128).strip()
    except OSError:
        role = ""

    lan_host = host_ip()
    if ct_running or hostd["running"]:
        geek_ok = bool(
            port_open(18086, host="127.0.0.1", timeout=0.3)
            or port_open(18086, host=lan_host, timeout=0.3)
        )
        luci_ok = bool(
            port_open(18088, host="127.0.0.1", timeout=0.3)
            or port_open(18088, host=lan_host, timeout=0.3)
        )
    else:
        geek_ok = False
        luci_ok = False

    primary_ip = primary.get("ip") if isinstance(primary, dict) else None
    if not engine_up:
        state = "warn"
        detail = "Apple container engine unavailable"
    elif ct_running and hostd["running"]:
        state = "ok"
        bits = [role or "running"]
        if primary_ip:
            bits.append(f"→ {primary_ip}")
        bits.append("hostd ok")
        detail = " · ".join(bits)
    elif ct_running and not hostd["running"]:
        state = "warn"
        detail = "Container running · apple-hostd stopped"
    elif not ct_running and hostd["running"]:
        state = "warn"
        detail = f"apple-hostd running · container {ct_state or 'stopped'}"
    else:
        state = "stopped"
        detail = "Stopped"

    return {
        "installed": True,
        "state": state,
        "detail": detail,
        "engine_up": engine_up,
        "container": {
            "name": "xiaomihub",
            "state": ct_state or "missing",
            "running": ct_running,
            "image": ct_row.get("image") if isinstance(ct_row, dict) else None,
            "cpus": ct_row.get("cpus") if isinstance(ct_row, dict) else None,
            "memory": ct_row.get("memory") if isinstance(ct_row, dict) else None,
            "addresses": ct_row.get("addresses") if isinstance(ct_row, dict) else [],
        },
        "hostd": hostd,
        "role": role or (primary.get("role") if isinstance(primary, dict) else ""),
        "primary": primary,
        "production_seen": seen,
        "policy": policy,
        "ports": {
            "geek_ui": {"port": 18086, "open": geek_ok},
            "luci": {"port": 18088, "open": luci_ok},
        },
        "urls": {
            "geek_ui": resolve_value("http://{host}:18086"),
            "identity": resolve_value("http://{host}:18088/identity"),
        },
    }


def run_action(action: str) -> tuple[int, str]:
    spec = _ACTION_SCRIPTS.get(action)
    if spec is None:
        return 1, f"Unsupported action: {action}"
    if not is_installed():
        return 1, "XiaomiHub apple-up.sh not found"
    subcmd, timeout = spec
    rc, output = run_capped(
        ["/bin/sh", str(script_path()), subcmd],
        timeout=timeout,
        cwd=str(root_dir()),
        cap=16_384,
    )
    if action == "rebuild":
        try:
            apple_container.reap_idle_buildkit(min_age_s=0.0)
        except Exception:
            pass
    apple_container.invalidate()
    try:
        from hub.status import invalidate_status
        invalidate_status()
    except Exception:
        pass
    return rc, _redact_lines(output).strip()


def read_logs(tail: int = 80) -> dict:
    root = root_dir()
    lines_cap = max(10, min(int(tail), 400))
    sections: list[str] = []

    code, ct_out = apple_container.run("logs", "-n", str(min(lines_cap, 100)), "xiaomihub", cap=65_536)
    if code == 0 and ct_out.strip():
        sections.append("=== container: xiaomihub ===\n" + _redact_lines(ct_out))

    log_dir = root / "data" / "log"
    for fname in (
        "apple-hostd.log",
        "apple-supervisor.log",
        "apple-miot_central.log",
        "apple-centralctl.log",
    ):
        fpath = log_dir / fname
        try:
            if not fpath.is_file() or fpath.stat().st_size == 0:
                continue
            lines = tail_file_lines(fpath, lines_cap, max_bytes=256 * 1024)
        except OSError:
            continue
        cleaned = _redact_lines("\n".join(lines))
        if cleaned.strip():
            sections.append(f"=== {fname} ===\n{cleaned}")

    return {"logs": "\n\n".join(sections)}
