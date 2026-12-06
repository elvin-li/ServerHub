"""Hot-reloaded services.yaml + safe writes."""
from __future__ import annotations

import copy
import errno
import fcntl
import os
import stat
import threading
import time
from contextlib import contextmanager
from typing import Any

import yaml

from hub import secure_io
from hub.errors import api_error
from hub.paths import BASE, CONFIG_FILE, DATA_DIR, ensure_state_dirs
from hub.util import read_text_capped
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

_cfg = {"mtime": 0.0, "data": {}}
_write_lock = threading.Lock()
_cfg_lock = threading.RLock()
YAML_PATH = CONFIG_FILE
ensure_state_dirs()

#: Multi-MB services.yaml can otherwise OOM every cfg() request.
_YAML_CAP = 1024 * 1024

#: Cross-process write lock for services.yaml.
#:
#: ``_write_lock`` is a threading.Lock, so it only serialises writers inside one
#: interpreter. More than one ServerHub can share this file at once -- the
#: LaunchAgent panel and the packaged ServerHub.app both load hub.config -- and
#: because every writer rewrites the file whole from an in-memory snapshot, the
#: second writer silently reverted the first. Observed in practice: the
#: administrator's username and password_hash disappeared from settings.auth
#: repeatedly, flipping back and forth as the two instances took turns, which
#: put the panel into "setup required" with the credentials gone.
#:
#: A separate lock file is used rather than locking services.yaml itself so the
#: lock survives the atomic replace (which swaps in a new inode).
_LOCK_PATH = DATA_DIR / ".services.yaml.lock"

#: How many services.yaml pre-images to keep. See the retention note in
#: :func:`_save_full_locked` for why this is not a small number.
BACKUP_RETENTION = 30


_drop_leftover_nonfile = secure_io.drop_leftover_nonfile


def _lock_fd() -> int | None:
    """flock fd, or None when a stale node / EIO blocks creating it."""
    try:
        _LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        try:
            st = os.lstat(_LOCK_PATH)
        except FileNotFoundError:
            st = None
        if st is not None and not stat.S_ISREG(st.st_mode):
            try:
                if stat.S_ISDIR(st.st_mode):
                    os.rmdir(_LOCK_PATH)
                else:
                    os.unlink(_LOCK_PATH)
            except OSError:
                return None
        return os.open(_LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        return None


@contextmanager
def _file_lock():
    """Hold an exclusive flock across every process writing services.yaml.

    A stale directory named ``.services.yaml.lock``, or EIO creating it, must
    not 500 PUT /api/settings — fall back to the in-process write lock.
    """
    fd = _lock_fd()
    if fd is None:
        yield
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            yield
            return
        try:
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


#: Top-level keys every route indexes with ``.get`` / ``.items``.
_MAP_KEYS = ("settings", "overrides")
_LIST_KEYS = (
    "apps", "stacks", "quick_links", "log_sources",
    "maintenance", "scripts", "groups_order", "schedules",
    "group_rules",
)


class _CappedIntSafeLoader(yaml.SafeLoader):
    """SafeLoader whose int constructor survives CPython's digit cap."""


def _construct_yaml_int_capped(loader, node):
    try:
        return loader.construct_yaml_int(node)
    except ValueError:
        # Past CPython's 4300-digit int(str) cap the scalar can neither
        # become an int nor ever be re-rendered; load it as None — the same
        # drop docker_cli.parse_int_capped applies to JSON journals — so one
        # poisoned scalar no longer costs the document it sits in.
        return None


_CappedIntSafeLoader.add_constructor(
    "tag:yaml.org,2002:int", _construct_yaml_int_capped,
)


def load_yaml_int_capped(text):
    """``yaml.safe_load`` that survives a >4300-digit decimal int scalar.

    PyYAML builds decimal ints with ``int(str)``, so one over-cap scalar
    raises *bare ValueError* — not YAMLError — out of ``safe_load``.  The
    corrupt-document fallback in :func:`_read_disk` then answered ``{}``
    for the WHOLE config: the admin account read as "setup required", and
    the next :func:`mutate` (PUT /api/settings, a notify/override save)
    rewrote services.yaml from that ``{}`` — persisting the wipe of every
    sibling key.  Retry with a loader whose int constructor drops the
    unrenderable scalar to None; everything genuinely unparseable
    (``!!timestamp .inf``, ``2026-13-01``, ``!!bool 2``, 12k-deep nests)
    still raises to the caller's existing fallback.
    """
    try:
        return yaml.safe_load(text)
    except ValueError as exc:
        if _isa(exc, UnicodeDecodeError):
            raise
        # May re-raise ValueError for non-digit-cap corruption (a bad
        # ``2026-13-01`` date): the caller's corrupt-document path applies.
        return yaml.load(text, Loader=_CappedIntSafeLoader)


def _as_config(data) -> dict:
    """YAML that is not a mapping cannot answer ``.get`` and 500s every route."""
    if not _isa(data, dict):
        return {}
    patch = {}
    for key in _MAP_KEYS:
        if key in data and not _isa(data[key], dict):
            patch[key] = {}
    for key in _LIST_KEYS:
        if key not in data:
            continue
        raw = data[key]
        if not _isa(raw, list):
            patch[key] = []
        elif key != "groups_order":
            cleaned = [x for x in raw if _isa(x, dict)]
            if cleaned != raw:
                patch[key] = cleaned
    if not patch:
        return data
    out = dict(data)
    out.update(patch)
    return out


def _read_disk() -> dict:
    """Parse services.yaml straight from disk, bypassing the mtime cache.

    Reader shape: anything unreadable or unparseable degrades to ``{}`` so a
    page can still render defaults.  :func:`mutate` must NOT use this — its
    write-back would persist that ``{}`` as the new config — it reads through
    :func:`_read_disk_for_mutate`, which refuses instead.
    """
    try:
        return _as_config(
            load_yaml_int_capped(read_text_capped(YAML_PATH, _YAML_CAP)) or {}
        )
    except (
        OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError,
        TypeError, ValueError, AttributeError, KeyError,
    ):
        # UnicodeDecodeError is a ValueError, not an OSError or YAMLError: a
        # torn write after power loss can otherwise raise out of
        # mutate()/cfg() and 500 every route that touches settings.
        # RecursionError is malformed deeply nested YAML — not YAMLError.
        # TypeError/ValueError/AttributeError /KeyError: malformed
        # ``!!timestamp .inf``, ``2026-13-01`` or ``!!bool 2`` are not
        # YAMLError. A >4300-digit decimal int no longer lands here:
        # load_yaml_int_capped drops that one scalar so a mutate() on this
        # snapshot cannot wipe every sibling key from services.yaml.
        return {}


def _read_disk_for_mutate() -> dict:
    """The read side of :func:`mutate`: refuse rather than wipe.

    :func:`_read_disk`'s corrupt-document ``{}`` is the right shape for
    *readers* — a route that cannot parse the file can still render defaults.
    Under :func:`mutate` that same ``{}`` became the snapshot the mutator
    patched and :func:`_save_full_locked` wrote back: a services.yaml that
    was merely *unreadable* (grown past the 1MB read cap by a hand edit or a
    restored ``services.yaml.bak.*``, torn to non-UTF-8 bytes by power loss,
    over-deep, genuinely unparseable, or replaced whole by a stray paste)
    was silently rewritten as ``{}``-plus-patch with an HTTP 200 — the admin
    account, apps, stacks and bookmarks all gone.  Worse, for the oversize
    case even the pre-save backup was skipped (``copy_secret_file`` reads
    capped and its OSError is deliberately swallowed), so that wipe had no
    pre-image to recover from.  Refuse with the coded 503 instead; the file
    the operator could still fix stays byte-identical on disk.

    A *missing* file stays writable — first-run setup creates the config
    through this path — and an empty or comments-only file parses to ``{}``
    legitimately. A stale non-file node (directory/FIFO squatting the path)
    also proceeds: it holds no YAML to lose, and :func:`_save_full_locked`
    already knows how to clear it.
    """
    try:
        regular = stat.S_ISREG(os.stat(YAML_PATH).st_mode)
    except (OSError, ValueError):
        # Missing, dangling symlink, or a name the filesystem cannot even
        # represent (UnicodeEncodeError is a ValueError): nothing readable
        # sits there, so there is nothing this save could destroy.
        regular = False
    if not regular:
        return {}
    try:
        text = read_text_capped(YAML_PATH, _YAML_CAP)
    except FileNotFoundError:
        # Vanished between the stat and the read: same as missing.
        return {}
    except (OSError, UnicodeDecodeError):
        raise api_error("settings.config_unreadable")
    try:
        data = load_yaml_int_capped(text) or {}
    except (
        UnicodeDecodeError, yaml.YAMLError, RecursionError,
        TypeError, ValueError, AttributeError, KeyError,
    ):
        raise api_error("settings.config_unreadable")
    if not _isa(data, dict):
        # A whole-document paste (a compose file, a bare list) is content the
        # operator can still rescue by hand; overwriting it with settings
        # would not be.
        raise api_error("settings.config_unreadable")
    return _as_config(data)


#: Minimal config written on first run.
DEFAULT_CONFIG: dict[str, Any] = {
    "settings": {
        "host_ip": "",
        "metrics_interval": 90,
        "alert_interval": 90,
        "resource_mode": "low",
        "adaptive": True,
        "auth": {"enabled": True, "allow_localhost": False},
        # VM consoles are disabled until an operator maps a UTM VM to a
        # loopback-only VNC listener.  Browser requests never supply endpoints.
        "vm_console": {"allowlist": {}},
        "ui": {"theme": "auto"},
        "thresholds": {
            "enabled": True,
            "cpu_pct": 90,
            "mem_pct": 90,
            "disk_pct": 90,
            "cooldown_sec": 1800,
        },
    },
    "groups_order": [],
    "overrides": {},
    "apps": [],
    "stacks": [],
    "quick_links": [],
    "log_sources": [],
    "maintenance": [],
    "scripts": [],
}


def _bootstrap() -> None:
    """Create services.yaml on first run so a fresh install can boot.

    Prefers services.yaml.example (shipped in the repo) so packagers can adjust
    the starting point without touching code.
    """
    example = BASE / "services.yaml.example"
    try:
        # This file holds the admin password hash the moment setup runs, plus
        # service credentials and tunnel tokens thereafter.
        try:
            # Multi-MB / non-UTF-8 example can otherwise OOM or
            # UnicodeDecodeError out of cfg() on first boot (decode is
            # ValueError, not OSError).
            body = read_text_capped(example, _YAML_CAP)
        except (OSError, UnicodeDecodeError):
            body = _dump(copy.deepcopy(DEFAULT_CONFIG))
        secure_io.create_secret_text(YAML_PATH, body)
    except OSError:
        # Read-only install dir: fall through and let cfg() surface the error.
        pass


#: Read errors that say nothing about the file's content.  Any other OSError
#: (oversize, FIFO, a directory in the way) is a real state of services.yaml.
_TRANSIENT_READ_ERRNOS = frozenset(
    getattr(errno, name) for name in
    ("EIO", "ESTALE", "EMFILE", "ENFILE", "EINTR", "EAGAIN", "ETIMEDOUT", "ENOMEM")
    if hasattr(errno, name)
)


def cfg():
    with _cfg_lock:
        p = YAML_PATH
        try:
            st = os.stat(p)
        except FileNotFoundError:
            _bootstrap()
            try:
                st = os.stat(p)
            except OSError:
                return _cfg["data"]
        except OSError:
            return _cfg["data"]
        m = st.st_mtime
        if m != _cfg["mtime"]:
            try:
                data = _as_config(
                    load_yaml_int_capped(read_text_capped(p, _YAML_CAP)) or {}
                )
            except OSError as exc:
                if exc.errno not in _TRANSIENT_READ_ERRNOS:
                    # Oversize / FIFO / not-a-file: a real state of the
                    # file, read as the empty config as before.
                    data = {}
                    _cfg["data"] = data
                    _cfg["mtime"] = m
                    return data
                # Transient (EIO/ESTALE/EMFILE): keep serving the last good
                # config and leave the mtime unrecorded so the next call
                # retries.  Publishing {} under the new mtime blanked notify
                # channels, overrides and jobs until the next write.
                return _cfg["data"]
            except (
                UnicodeDecodeError, yaml.YAMLError, RecursionError,
                TypeError, ValueError, AttributeError, KeyError,
            ):
                data = {}
            # Publish a complete parse atomically; readers never see half-loaded data.
            _cfg["data"] = data
            _cfg["mtime"] = m
        return _cfg["data"]


def settings_section(name: str) -> dict:
    """``settings.<name>`` as a mapping, or ``{}`` if missing or the wrong type."""
    # ``dict.get(...)``, not ``s.get(...)``: ``cfg()`` normally returns a
    # plain dict, but a malformed whose ``settings`` map (or the config root)
    # is a dict *subclass* with a bombing ``.get`` can otherwise raise
    # straight out of this hot helper — and every route that reads a nested
    # section (ip_aliases/notify/thresholds/terminal/ollama…) inherited the
    # 500 unless it happened to wrap the call. The unbound builtin reads the
    # C-level storage, bypassing the override at no copy cost; the returned
    # section is laundered with ``dict(...)`` so the caller's own ``.get`` is
    # safe too. The ``cfg()`` call itself is guarded like
    # ``settings_api._cfg_map`` / ``system_settings_svc._settings_map``: a
    # snapshot provider that raises can otherwise escape this helper and 500
    # GET /api/settings/other and /api/settings/thresholds while GET
    # /api/settings (whose reads go through the guarded siblings) answered 200
    # over the very same failure.
    try:
        data = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    # _isa, not a bare isinstance: ``isinstance`` consults ``__class__`` when
    # the exact-type check misses, so a snapshot root whose ``__class__`` is a
    # *raising property* would fail on this gate itself — a raw 500 on GET
    # /api/settings/other and /thresholds one step ahead of every guard below
    # (the host12 rule; the raising-provider try above never saw it because
    # the answer, not the call, is the bomb).
    if not _isa(data, dict):
        return {}
    # The unbound reads sit inside a try too: ``dict.get`` bypasses a
    # subclass's own ``.get`` but still runs the hash lookup, and a malformed
    # *hash-shadowing* key (same hash as "settings"/<name>, raising
    # ``__eq__``) would fail on the compare inside the C lookup itself — a raw
    # 500 on GET /api/settings/other and /thresholds (the host10 rule).
    try:
        s = dict.get(data, "settings")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    # _isa on the stored values as well: a ``__class__``-property bomb planted
    # as the ``settings`` block (or the section itself) passes the guarded
    # read whole and can otherwise blow these bare gates the same way.
    if not _isa(s, dict):
        return {}
    try:
        raw = dict.get(s, name)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if not _isa(raw, dict):
        return {}
    try:
        return dict(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}


def _env_text(value) -> str:
    """subprocess env keys/values. Malformed ``str()`` RecursionError / ``\\ud800``
    can otherwise trigger HTTP 500 POST backups and maintenance jobs (Popen
    UTF-8 argv/env).
    """
    if _isa(value, (bytes, bytearray)):
        base = bytes if _isa(value, bytes) else bytearray
        try:
            value = base.decode(value, "utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    elif value is None:
        return ""
    elif not _isa(value, str):
        try:
            value = str(value)
        except RecursionError:
            try:
                return type(value).__name__
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return ""
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    try:
        return str.encode(value, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


def maintenance_env() -> dict:
    """Extra env for backups / scheduled jobs / container updates."""
    out = {}
    for k, v in settings_section("maintenance_env").items():
        key = _env_text(k)
        if key:
            out[key] = _env_text(v)
    return out


def overrides_map() -> dict:
    """Return the validated ``overrides`` mapping from ``cfg()`` or ``{}``."""
    try:
        data = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if not _isa(data, dict):
        return {}
    try:
        ov = dict.get(data, "overrides")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    return ov if _isa(ov, dict) else {}


def override_from(ov: dict, sid) -> dict:
    """Look up and launder one *sid* entry from an already-fetched *ov* map."""
    if not _isa(ov, dict):
        return {}
    try:
        val = dict.get(ov, sid, {})
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if not _isa(val, dict):
        return {}
    try:
        return dict(val)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}


def override(sid):
    """Return laundered override config for *sid*."""
    return override_from(overrides_map(), sid)


def set_override(sid: str, patch: dict) -> dict:
    """Merge patch into overrides[sid] and persist services.yaml."""
    if not sid:
        raise ValueError("sid required")
    result: dict = {}

    def apply(data: dict) -> None:
        ov = data.get("overrides")
        if not _isa(ov, dict):
            ov = {}
            data["overrides"] = ov
        cur = ov.get(sid)
        cur = dict(cur) if _isa(cur, dict) else {}
        for k, v in (patch or {}).items():
            if v is None:
                cur.pop(k, None)
            else:
                cur[k] = v
        ov[sid] = cur
        result.update(cur)

    mutate(apply)
    return result


def drop_override(sid: str) -> None:
    """Remove overrides[sid] so an uninstalled agent does not linger as a ghost."""
    if not sid:
        return

    def apply(data: dict) -> None:
        ov = data.get("overrides")
        if _isa(ov, dict):
            ov.pop(sid, None)

    mutate(apply)


def reload_cfg():
    with _cfg_lock:
        _cfg["mtime"] = 0
        return cfg()


#: Sentinel: a node yaml.safe_dump cannot render (over-cap int); the entry is
#: dropped rather than failing the whole save.
_UNRENDERABLE = object()


_isa = _safe.safe_isinstance


def _renderable_tree(value, depth: int = 0):
    """Drop over-cap ints and launder subclass leftovers so one node cannot
    wedge every save forever.

    A ``str()`` probe, not an isinstance-str gate: the poison is an
    *already-parsed* int (YAML hex/octal loads through ``int(x, 16)``, which
    CPython's 4300-digit cap does not bound), and it can sit in a value, a
    mapping key, a list item or a ``!!set`` member.

    Subclass instances are coerced to their base type through unbound base
    calls: ``yaml.safe_dump`` looks representers up by *exact* type, so a
    malformed str/int/float/dict/list subclass riding a stored section back
    through a save raised RepresenterError — a YAMLError, not the ValueError
    :func:`_dump` retried on — a raw 500 out of PUT /api/settings (the
    terminal/ui/thresholds branches all merge ``settings_section(...)`` values
    back in). The base copy also bypasses subclass method bombs
    (``items``/``__iter__``/``__str__``/``__index__`` raising), which can
    otherwise blow this walk itself on the retry path. Everything genuinely
    plain -- surrogate strings, dates, normal ints -- passes through
    untouched.
    """
    if depth > 64:
        return value
    if type(value) is bool:
        return value
    if _isa(value, int):
        if type(value) is not int:
            try:
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return _UNRENDERABLE
        try:
            str(value)
        except ValueError:
            return _UNRENDERABLE
        return value
    if _isa(value, float):
        if type(value) is float:
            return value
        try:
            # NaN/inf stay: YAML renders them as ``.nan`` / ``.inf``.
            return float.__float__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return _UNRENDERABLE
    if _isa(value, str):
        if type(value) is str:
            return value
        try:
            return str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A lying ``__class__`` (claims str, is not) TypeErrors the
            # unbound copy: no representer could render it either way.
            return _UNRENDERABLE
    if _isa(value, (bytes, bytearray)):
        # bytearray as well: SafeDumper only represents exact bytes.
        try:
            return bytes(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return _UNRENDERABLE
    if not _isa(value, (dict, list, tuple, set, frozenset)):
        try:
            value.__class__
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A ``__class__``-property bomb detonates the dumper's own bare
            # ``ignore_aliases`` isinstance (RuntimeError, not YAMLError):
            # unrepresentable either way — drop the node, keep siblings.
            return _UNRENDERABLE
        return value
    if _isa(value, dict):
        try:
            items = list(dict.items(value))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return _UNRENDERABLE
        out = {}
        for k, v in items:
            k2 = _renderable_tree(k, depth + 1)
            if k2 is _UNRENDERABLE:
                continue
            v2 = _renderable_tree(v, depth + 1)
            if v2 is _UNRENDERABLE:
                continue
            try:
                out[k2] = v2
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # A passthrough key whose ``__hash__`` bombs cannot land in
                # a YAML mapping; drop the entry, keep siblings.
                continue
        return out
    if _isa(value, (set, frozenset)):
        base = set if _isa(value, set) else frozenset
        try:
            members = list(base.__iter__(value))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return _UNRENDERABLE
        cleaned = (_renderable_tree(v, depth + 1) for v in members)
        try:
            return {v for v in cleaned if v is not _UNRENDERABLE}
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A laundered member whose ``__hash__`` bombs cannot join a set.
            return _UNRENDERABLE
    base = list if _isa(value, list) else tuple
    try:
        members = list(base.__iter__(value))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return _UNRENDERABLE
    cleaned = [_renderable_tree(v, depth + 1) for v in members]
    return [v for v in cleaned if v is not _UNRENDERABLE]


def _dump(data: dict) -> str:
    # SafeDumper, not Dumper: a malformed tuple in a hand-built patch can
    # otherwise emit ``!!python/tuple`` into services.yaml.
    try:
        return yaml.safe_dump(
            data,
            allow_unicode=True,
            sort_keys=False,
            width=120,
            default_flow_style=False,
        )
    except RecursionError:
        # Malformed deeply nested services.yaml can otherwise RecursionError
        # PUT /api/settings.
        raise api_error("settings.save_failed")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A malformed YAML hex int past CPython's int->str digit cap loads
        # fine (``int(x, 16)`` is uncapped) but cannot be re-dumped.
        try:
            return yaml.safe_dump(
                _renderable_tree(data),
                allow_unicode=True,
                sort_keys=False,
                width=120,
                default_flow_style=False,
            )
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # ValueError / RecursionError / YAMLError as before, plus any
            # bomb the laundering could not shape: the coded 503, never raw.
            raise api_error("settings.save_failed")


def save_full(data: dict) -> None:
    """Atomically rewrite services.yaml (with timestamped backup).

    Callers that build *data* from an earlier ``cfg()`` snapshot should prefer
    :func:`mutate`, which re-reads the file under the same lock; passing a stale
    snapshot here still overwrites concurrent changes made by another process.
    """
    with _write_lock, _file_lock():
        _save_full_locked(data)


def _save_full_locked(data: dict) -> None:
    """Body of :func:`save_full`; assumes both write locks are held."""
    # A stale empty directory occupying services.yaml can otherwise
    # IsADirectoryError copy_secret_file / replace and 500 every settings
    # save.
    _drop_leftover_nonfile(YAML_PATH, keep_symlink=True)
    text = _dump(data)
    if len(text) > _YAML_CAP:
        # A config larger than the read cap can never be loaded back: every
        # later cfg()/_read_disk() would answer {} — the admin account and
        # every sibling setting gone from the panel's view — and the next
        # mutate() would persist that wipe from the empty snapshot. One
        # unbounded notify-channel value can otherwise do exactly this with a
        # single 200 response. Refusing the save keeps the on-disk file (and
        # everything in it) intact; read_text_capped compares characters, so
        # len() is the right unit.
        raise api_error("settings.save_failed")
    try:
        st = os.lstat(YAML_PATH)
        is_file = stat.S_ISREG(st.st_mode)
    except OSError:
        st = None
        is_file = False
    if is_file and st is not None and (st.st_mode & 0o777) == 0o600 and st.st_size <= _YAML_CAP:
        try:
            if YAML_PATH.read_text(encoding="utf-8", errors="surrogateescape") == text:
                try:
                    reload_cfg()
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    pass
                return
        except (OSError, UnicodeError):
            pass
    if is_file:
        # Nanoseconds, not seconds: two save_full() calls in the same second
        # can otherwise overwrite one backup and silently shrink the recovery
        # window. Under the write lock a collision is still possible on a very
        # fast host, so step the suffix until the name is free.
        suffix = time.time_ns()
        bak = DATA_DIR / f"services.yaml.bak.{suffix}"
        while True:
            try:
                taken = bak.exists()
            except OSError:
                # Dying FUSE/SMB: exists() re-raises EIO/ESTALE and can
                # otherwise trigger HTTP 500 PUT /api/settings.
                taken = False
            if not taken:
                break
            suffix += 1
            bak = DATA_DIR / f"services.yaml.bak.{suffix}"
        # Not shutil.copy2: it creates the destination at the umask and
        # copies the mode afterwards, so a verbatim copy of the admin
        # password hash and every service credential sits at 0644 for the
        # length of the copy.  The backup is exactly as sensitive as the
        # original, so it is 0600 from its first byte.
        try:
            secure_io.copy_secret_file(YAML_PATH, bak, max_bytes=_YAML_CAP)
        except OSError:
            # Dying FUSE / stale node: skip the pre-image rather than 500 PUT
            # /api/settings while the new file can still be written.
            pass
        else:
            # Retention is a recovery window, not just churn control.
            try:
                baks = sorted(DATA_DIR.glob("services.yaml.bak.*"), reverse=True)
            except OSError:
                baks = []
            for old in baks[BACKUP_RETENTION:]:
                try:
                    old.unlink()
                except OSError:
                    pass
    # services.yaml carries service credentials, tunnel tokens and admin
    # passwords.  The previous write_text()+chmod() left the staging file
    # world-readable at the default umask for the whole duration of the
    # write, which is exactly the window hub.secure_io exists to close: the
    # file is now 0600 from the moment it first exists.  The replace stays
    # atomic, so a reader never observes a half-written config.
    try:
        secure_io.replace_secret_text(YAML_PATH, text)
    except OSError:
        # Stale nonempty directory / EIO replacing the file must not 500.
        raise api_error("settings.save_failed")
    # The refresh is best-effort: the new config is already on disk, so a
    # snapshot provider that raises (this cache does not own ``cfg`` — tests
    # and tooling patch it) can otherwise trigger HTTP 500 PUT /api/identity
    # and every other mutate() *after* the save had landed, answering an error
    # for a write that succeeded. Skipping the refresh costs nothing durable:
    # the mtime changed, so the next honest cfg() re-reads the file anyway.
    try:
        reload_cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass


def mutate(mutator) -> dict:
    """Apply *mutator* to the stored config under the cross-process write lock.

    ``mutator(data)`` receives the config as it exists on disk *right now* and
    mutates it in place. This is the safe way to change one key: the read and the
    write happen inside one lock, so a concurrent ServerHub cannot interleave and
    lose the change (or have its own change lost). Returns the written config.
    """
    with _write_lock, _file_lock():
        data = _read_disk_for_mutate()
        mutator(data)
        _save_full_locked(data)
        return data


def deep_merge(base: dict, patch: dict, _merging: frozenset = frozenset()) -> dict:
    """Merge *patch* onto a deep copy of *base*, dict-by-dict.

    Cycle-guarded by identity along the current merge path: a recursive YAML
    anchor (``ip_aliases: &a {self: *a}``) survives ``yaml.safe_load`` and
    ``settings_section``, so a handler that copies its stored section and
    writes it back through :func:`update_settings` hands this function a
    patch that contains itself.  The recursion then never terminated —
    ``copy.deepcopy`` is memo'd against cycles, but this walk was not — and
    PUT /api/system/network/alias/auto answered a RecursionError 500 instead
    of saving.  On re-entering a dict already being merged the base copy wins
    unchanged (there is nothing new underneath: it is the same mapping).  The
    guard is per-path, not global, so a non-cyclic alias reused by two
    sibling keys still merges into both.
    """
    out = copy.deepcopy(base)
    if id(patch) in _merging:
        return out
    _merging = _merging | {id(patch)}
    for k, v in patch.items():
        # _isa: a malformed patch value whose ``__class__`` is a raising
        # property (a stored-section bomb merged back in by PUT /api/settings'
        # terminal branch) can otherwise detonate the bare rank gate here — a
        # raw 500 out of mutate() before the dump-side laundering ever ran.
        if _isa(v, dict) and _isa(out.get(k), dict):
            out[k] = deep_merge(out[k], v, _merging)
        else:
            out[k] = v
    return out


#: Panel / menu-bar UI languages.  Must stay in lockstep with web/src/i18n
#: and macos/ServerHubLauncher.swift.
UI_LOCALES = ("zh-CN", "en", "ja")
DEFAULT_UI_LOCALE = "zh-CN"


def panel_locale() -> str:
    """Locale the web panel last saved, defaulting like GET /api/settings.

    The native menu-bar client follows this rather than macOS
    ``AppleLanguages``: this host's preferred list is ``en-CN`` then
    ``zh-Hans-CN``, so a first-match would keep the menu in English while
    the panel is zh-CN.
    """
    # dict.get, not .get: a malformed cfg() root / settings map that is a dict
    # subclass with a bombing .get must not 500 the menu-bar locale probe (GET
    # /api/status reads this on a cold cache). The cfg() call and the
    # settings/ui reads sit inside a try (the settings_section rule): a
    # snapshot provider that raises escaped this probe bare, and a malformed
    # *hash-shadowing* key (same hash as "settings"/"ui", raising ``__eq__``)
    # survived the unbound read and would fail on the C-level compare — the
    # locale try below starts one read too late to catch either, so a cold GET
    # /api/status answered a raw 500 instead of the default locale.
    try:
        data = cfg()
        settings = dict.get(data, "settings") if _isa(data, dict) else None
        ui = dict.get(settings, "ui") if _isa(settings, dict) else None
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return DEFAULT_UI_LOCALE
    ui = ui if _isa(ui, dict) else {}
    try:
        _locale_raw = dict.get(ui, "locale")
        # Guarded str(), not a bare one: a hand-edited YAML hex/octal locale
        # (``locale: 0xF…``) parses uncapped through ``int(x, 16)`` and the
        # bare ``str()`` raised CPython's 4300-digit ValueError here. That
        # would otherwise trigger HTTP 500 on GET /api/status forever on a
        # cold cache (_build_status has no last-good snapshot to fall back to
        # on first boot) and the member status/services filters the same way.
        # A numeric YAML ``locale: 2023`` still coerces and falls through to
        # the default below. ``except Exception``, not ValueError, and no
        # ``_locale_raw or …``: the old ``or`` reflected into a malformed
        # value's own ``__bool__`` and the ValueError-only catch let that bomb
        # (and any non-ValueError ``__str__`` bomb) raise straight out of this
        # probe — the same cold GET /api/status 500 the digit cap already had.
        # ``str(x)`` of a str *subclass* whose ``__str__`` returns itself also
        # keeps the subclass, so the bound ``.strip()`` / ``in`` /
        # ``.lower()`` below dispatched into malformed overrides; launder to
        # an exact str first.
        raw = "" if _locale_raw is None else str(_locale_raw)
        if type(raw) is not str:
            raw = str.__str__(raw)
        raw = raw.strip() or DEFAULT_UI_LOCALE
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return DEFAULT_UI_LOCALE
    if raw in UI_LOCALES:
        return raw
    low = raw.lower()
    if low.startswith("zh"):
        return "zh-CN"
    if low.startswith("ja"):
        return "ja"
    if low.startswith("en"):
        return "en"
    return DEFAULT_UI_LOCALE


def update_settings(patch: dict[str, Any]) -> dict:
    """Merge into settings key and return new settings.

    Merges onto the on-disk config rather than this process's cached snapshot:
    the background alias/SMART timers call this on their own schedule, and with a
    snapshot the merge could carry stale sibling keys back over a change another
    process had already committed.
    """
    def apply(data: dict) -> None:
        data["settings"] = deep_merge(data.get("settings") or {}, patch)

    return mutate(apply)["settings"]
