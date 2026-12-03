"""A fixed view of the "is it installed?" paths of this Mac, for the whole suite.

Code under test asks the file system whether a tool or an app is installed:
``/opt/homebrew/bin/wstunnel``, ``/opt/homebrew/etc/wireguard``, ``/Applications/Plex
Media Server.app``, ``/usr/local/libexec/serverhub/wg`` ...  Those answers used to come
from the machine running the tests, so a suite that passed today failed the day the
operator installed or removed one of them (rclone did, 2026-12-03).  This module answers
them from a fixed table instead.

Only the Homebrew trees (``bin``, ``sbin``, ``etc``, ``var``, ``opt/<pkg>`` except
Python), ``/Applications``, ``/Library/Launch{Daemons,Agents}``, ``/usr/local/{libexec/
serverhub,etc,var,opt,Cellar}``, ``/opt/local``, ``/var/run/wireguard`` and ``/etc/pf.anchors`` and ``/etc/pf.conf`` are covered; the answer never depends
on what is really there.  Python itself (``/opt/homebrew/Cellar``, ``opt/python@*``,
``lib``) and the system tools (``/bin``, ``/usr/bin`` ...) are not touched.

Modes (``SERVERHUB_TESTS_HOST_VIEW``):

``absent`` (default)
    Nothing under those roots exists, what a Linux CI host answers.
``installed``
    Everything a Mac with the panel's whole tool set would have: any executable under a
    ``bin`` / ``sbin`` / ``libexec/serverhub`` directory, any ``.app`` bundle and its
    ``Contents/MacOS`` binaries, the WireGuard config directory and its ``wg0.conf``, the
    WireGuard launch daemon plist.  Used to prove tests do not depend on the answer.
``real``
    The real file system (the old behaviour).

A test that needs one specific state patches the constant it reads, as before.
``with host_view.mode("installed"):`` switches the answer for a block.

Reads go through ``os.stat`` / ``os.lstat`` / ``os.access`` / ``os.listdir`` /
``os.scandir`` (``os.path.exists``, ``isfile``, ``isdir``, ``shutil.which`` and
``pathlib`` all end there), and a read-only ``os.open`` (``hub.util.read_text_capped``)
of a covered path in "absent" mode.  The builtin ``open`` and ``subprocess`` are not
touched: a file the "installed" view calls present is not really there, so code that goes
on to read it sees the real answer (missing), which is what a stubbed read already did.
"""
from __future__ import annotations

import contextlib
import os
import stat as _stat
import zlib

ENV = "SERVERHUB_TESTS_HOST_VIEW"

#: Directory roots whose whole subtree is answered by the view.
_ROOTS = (
    "/opt/homebrew/bin", "/opt/homebrew/sbin", "/opt/homebrew/etc", "/opt/homebrew/var",
    "/Applications", "/Library/LaunchDaemons", "/Library/LaunchAgents",
    "/usr/local/libexec/serverhub", "/usr/local/etc", "/usr/local/var",
    "/usr/local/opt", "/usr/local/Cellar", "/opt/local",
    # WireGuard's runtime state (a running tunnel on this Mac) and the pf anchor file
    "/var/run/wireguard", "/private/var/run/wireguard", "/etc/pf.anchors",
    "/private/etc/pf.anchors",
)
#: Roots that are a directory of packages: ``<root>/<pkg>/...`` is covered unless the
#: package is Python (the interpreter running the suite lives there).
_PKG_ROOTS = ("/opt/homebrew/opt/",)
#: Exact paths covered besides the roots: parents (so ``isdir("/opt/homebrew")`` is
#: answered too).
_EXACT = frozenset({"/opt/homebrew", "/opt/homebrew/opt", "/usr/local/libexec/serverhub",
                    "/etc/pf.conf", "/private/etc/pf.conf"})
#: Tools the panel looks for by name.  ``<tool>`` under ``/usr/local/bin`` and
#: ``/usr/local/sbin`` is answered by the view; every name under ``/opt/homebrew/bin`` is.
#: In "installed" mode these (and only these) exist in every ``bin`` directory, so a
#: system tool such as ``sh`` or ``git`` is never shadowed by a path that cannot run.
TOOLS = frozenset({
    "brew", "wg", "wg-quick", "wireguard-go", "wstunnel", "cloudflared", "nginx", "psql",
    "pg_dump", "pg_restore", "filebrowser", "gh", "grafana", "grafana-server", "rclone",
    "redis-server", "redis-cli", "smartctl", "utmctl", "orb", "orbctl", "docker", "ollama",
    "tailscale", "container", "btop", "duplicacy", "gitea", "minio", "mosquitto",
    "navidrome", "node_exporter", "ntfy", "prometheus", "syncthing", "cloudflare-warp",
    "mkcert", "restic", "aria2c", "ffmpeg", "yt-dlp", "tmux", "jq",
})
_TOOL_DIRS = ("/usr/local/bin/", "/usr/local/sbin/")

#: Names that a test uses on purpose as "not installed" (never reported present).
_NEVER = ("missing", "nonexist", "not-installed", "notinstalled", "absent", "bogus", "nope")

_PREFIXES = tuple(_ROOTS) + _PKG_ROOTS + tuple(_EXACT) + _TOOL_DIRS

_mode = (os.environ.get(ENV) or "absent").strip().lower()
if _mode not in ("absent", "installed", "real"):
    _mode = "absent"

_real = {}


def current_mode() -> str:
    return _mode


@contextlib.contextmanager
def mode(name: str):
    """Switch the answer for a block (a test of the view itself, or one that needs the
    "everything installed" state)."""
    global _mode
    if name not in ("absent", "installed", "real"):
        raise ValueError(name)
    prev, _mode = _mode, name
    try:
        yield
    finally:
        _mode = prev


def _norm(path) -> str | None:
    """The absolute text form of ``path``, or None for fds / non-paths."""
    if isinstance(path, int):
        return None
    try:
        text = os.fspath(path)
    except TypeError:
        return None
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not text.startswith("/"):
        return None
    if "//" in text or "/./" in text or "/../" in text or text.endswith(("/.", "/..")):
        text = os.path.normpath(text)
    elif len(text) > 1 and text.endswith("/"):
        text = text.rstrip("/")
    return text


def _under(text: str, root: str) -> bool:
    return text == root or text.startswith(root + "/")


def is_virtual(path) -> bool:
    """True when the view (not the disk) answers for ``path``."""
    text = _norm(path)
    if text is None:
        return False
    if not text.startswith(_PREFIXES):
        return False
    if text in _EXACT:
        return True
    for root in _ROOTS:
        if _under(text, root):
            return True
    for root in _PKG_ROOTS:
        if text.startswith(root):
            pkg = text[len(root):].split("/", 1)[0]
            if pkg and not pkg.startswith("python"):
                return True
    for root in _TOOL_DIRS:
        if text.startswith(root) and text[len(root):] in TOOLS:
            return True
    return False


_FILE_SUFFIXES = (".conf", ".plist", ".log", ".yaml", ".yml", ".json", ".cfg", ".ini",
                  ".pem", ".key", ".toml", ".txt", ".sh", ".db", ".pid", ".sock")


def _installed_kind(text: str) -> str | None:
    """``"dir"`` / ``"file"`` for a path the "installed" view has, else None."""
    if text in ("/etc/pf.conf", "/private/etc/pf.conf"):
        return "file"
    if text in _EXACT:
        return "dir"
    name = text.rsplit("/", 1)[-1]
    if any(word in name.lower() for word in _NEVER):
        return None
    parts = text.split("/")
    # <prefix>/bin|sbin/<tool>, /usr/local/libexec/serverhub/<tool>
    for root in ("/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/libexec/serverhub"):
        if _under(text, root):
            if text == root:
                return "dir"
            return "file" if name in TOOLS and text.count("/") == root.count("/") + 1 else None
    for root in _TOOL_DIRS:
        if text.startswith(root) and text[len(root):] in TOOLS:
            return "file"
    if text.startswith("/opt/homebrew/opt/"):
        rest = parts[4:]
        if len(rest) == 1:
            return "dir"
        if rest[1] in ("bin", "sbin"):
            if len(rest) == 2:
                return "dir"
            return "file" if len(rest) == 3 and rest[2] in TOOLS else None
        return None
    if _under(text, "/Applications"):
        rest = text[len("/Applications/"):].split("/") if text != "/Applications" else []
        if not rest:
            return "dir"
        if not rest[0].endswith(".app"):
            return None
        if len(rest) == 1:
            return "dir"
        if len(rest) >= 3 and rest[1:3] == ["Contents", "MacOS"]:
            return "dir" if len(rest) == 3 else ("file" if len(rest) == 4 else None)
        if len(rest) == 2 and rest[1] == "Contents":
            return "dir"
        return None
    if text in ("/opt/homebrew/etc/wireguard", "/usr/local/etc/wireguard"):
        return "dir"
    if text in ("/opt/homebrew/etc/wireguard/wg0.conf", "/usr/local/etc/wireguard/wg0.conf"):
        return "file"
    if text == "/Library/LaunchDaemons/com.wireguard.wg0.plist":
        return "file"
    for run_dir in ("/var/run/wireguard", "/private/var/run/wireguard"):
        if text == run_dir:
            return "dir"
        if text in (run_dir + "/wg0.name", run_dir + "/utun0.sock"):
            return "file"
    for anchors in ("/etc/pf.anchors", "/private/etc/pf.anchors"):
        if text == anchors:
            return "dir"
        if text == anchors + "/serverhub-wireguard":
            return "file"
    if text in ("/Library/LaunchDaemons", "/Library/LaunchAgents", "/opt/homebrew/etc",
                "/opt/homebrew/var", "/opt/homebrew/var/log", "/usr/local/etc"):
        return "dir"
    return None


def _children(text: str) -> list[str]:
    """Names listed in a directory of the "installed" view (only the ones above)."""
    if text == "/opt/homebrew/etc/wireguard":
        return ["wg0.conf"]
    if text == "/Library/LaunchDaemons":
        return ["com.wireguard.wg0.plist"]
    if text in ("/var/run/wireguard", "/private/var/run/wireguard"):
        return ["utun0.sock", "wg0.name"]
    if text in ("/etc/pf.anchors", "/private/etc/pf.anchors"):
        return ["serverhub-wireguard"]
    return []


def _fake_stat(kind: str, text: str) -> os.stat_result:
    mode_bits = (_stat.S_IFDIR | 0o755) if kind == "dir" else (_stat.S_IFREG | 0o755)
    ino = 0x7000_0000 + (zlib.crc32(text.encode()) & 0xFFFFF)
    return os.stat_result((mode_bits, ino, 0x7FFF, 1, 0, 0, 0 if kind == "dir" else 1,
                           0, 0, 0))


def _answer(path):
    """None when the real disk should answer; else ``"absent"`` or ``"dir"``/``"file"``."""
    if _mode == "real" or not is_virtual(path):
        return None
    text = _norm(path)
    if _mode == "absent":
        return "absent"
    return _installed_kind(text) or "absent"


def _missing(path):
    return FileNotFoundError(2, "No such file or directory", os.fsdecode(os.fspath(path)))


def _stat_like(name):
    real = _real[name]

    def wrapper(path, *args, **kwargs):
        if not kwargs.get("dir_fd") and not isinstance(path, int):
            answer = _answer(path)
            if answer == "absent":
                raise _missing(path)
            if answer:
                return _fake_stat(answer, _norm(path))
        return real(path, *args, **kwargs)

    wrapper.__name__ = name
    return wrapper


def _access(path, mode_, *args, **kwargs):
    if not kwargs.get("dir_fd") and not isinstance(path, int):
        answer = _answer(path)
        if answer == "absent":
            return False
        if answer:
            if answer == "dir" or not (mode_ & os.W_OK):
                return True
            return False
    return _real["access"](path, mode_, *args, **kwargs)


def _open(path, flags, *args, **kwargs):
    """``os.open`` for reading (``hub.util.read_text_capped``): a file the "absent" view
    does not have cannot be opened.  Writes and the other modes go to the disk."""
    if (_mode == "absent" and not kwargs.get("dir_fd") and not isinstance(path, int)
            and not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) and is_virtual(path)):
        raise _missing(path)
    return _real["open"](path, flags, *args, **kwargs)


def _listdir(path="."):
    if not isinstance(path, int):
        answer = _answer(path)
        if answer == "absent":
            raise _missing(path)
        if answer == "dir":
            names = _children(_norm(path))
            return [n.encode() for n in names] if isinstance(path, bytes) else names
        if answer == "file":
            raise NotADirectoryError(20, "Not a directory", os.fsdecode(path))
    return _real["listdir"](path)


class _Entry:
    """A ``DirEntry`` look-alike for a file the "installed" view lists."""

    def __init__(self, base: str, name: str):
        self.name = name
        self.path = base + "/" + name

    def is_dir(self, follow_symlinks=True):
        return False

    def is_file(self, follow_symlinks=True):
        return True

    def is_symlink(self):
        return False

    def stat(self, follow_symlinks=True):
        return _fake_stat("file", self.path)

    def __fspath__(self):
        return self.path


class _Entries(list):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        return None


def _scandir(path="."):
    if not isinstance(path, int) and (answer := _answer(path)) is not None:
        if answer == "absent":
            raise _missing(path)
        if answer == "file":
            raise NotADirectoryError(20, "Not a directory", os.fsdecode(path))
        base = _norm(path)
        return _Entries(_Entry(base, name) for name in _children(base))
    return _real["scandir"](path)


_installed = False


def install() -> None:
    """Replace the readers once per process (before any ``hub`` import resolves a path).

    Installed in every mode, ``real`` included, so a test can switch the answer for a
    block with :func:`mode`."""
    global _installed
    if _installed:
        return
    _real.update(stat=os.stat, lstat=os.lstat, access=os.access, listdir=os.listdir,
                 scandir=os.scandir, open=os.open)
    os.stat = _stat_like("stat")
    os.lstat = _stat_like("lstat")
    os.access = _access
    os.listdir = _listdir
    os.scandir = _scandir
    os.open = _open
    _installed = True


def real_stat(path, *args, **kwargs):
    """``os.stat`` of the real disk (for the guard's own report and for tests of the view)."""
    return _real["stat"](path, *args, **kwargs)


def real_exists(path) -> bool:
    try:
        _real["stat"](path)
    except (OSError, ValueError):
        return False
    return True


__all__ = ["ENV", "current_mode", "install", "is_virtual", "mode", "real_exists", "real_stat"]
