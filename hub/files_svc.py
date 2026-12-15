"""On-demand file manager — no long-lived worker; only runs while handling requests.

Optional FileBrowser (port 8125) can be started/stopped for the full UI, but the
built-in browser works without it and uses no extra process memory when idle.
"""
from __future__ import annotations

import asyncio
import errno
import mimetypes
import os
import stat
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

from fastapi import UploadFile
from fastapi.responses import StreamingResponse

from hub.config import settings_section
from hub.errors import api_error, exc_detail
from hub.host_address import host_ip, url_host
from hub.paths import AGENTS_DIR, BASE, STATE_ROOT, UID, user_home
from hub.util import launchctl_timeout_text, read_bytes_capped, reap_async, sh, utf8_env
from hub import _safe


# Ctrl-C and interpreter teardown are the only BaseExceptions the new broad
# guards must not eat (the modules12 rule the sibling sanitizers follow);
# everything else BaseException-shaped that a malformed raises out of its own
# hooks is a bomb like any other.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


def _default_home() -> Path:
    """User home. ``Path.home()`` stale must not 500 import."""
    return user_home() or Path("/var/empty/serverhub-files")


HOME = _default_home()
SERVICES_ROOT = HOME / "Services"
#: Multi-MB FileBrowser LaunchAgent plist can otherwise OOM GET /api/files.
_PLIST_CAP = 256 * 1024

# ─── Protected paths ──────────────────────────────────────────────────────────
# The default roots include ~/Services (which contains this install) and ~, so
# without an explicit deny-list the browser would hand out ServerHub's own
# session-signing key, its credential store and the admin password hash — and
# accept delete/rename on them.  Enforced in _resolve_safe() so a directly
# supplied path is refused too, not just filtered out of a listing.

#: Directory subtrees that are never browsable, downloadable or writable.
PROTECTED_DIRS: tuple[Path, ...] = (
    BASE,                       # immutable ServerHub runtime
    STATE_ROOT,                 # mutable config, tokens, audits, and metrics
    HOME / ".ssh",
    HOME / ".aws",
    HOME / ".gnupg",
    HOME / ".kube",
    HOME / "Library" / "Keychains",
    # A local private-integration directory may contain account credentials,
    # long-lived API tokens, session cookies, and browser profiles. File modes
    # are no defence here because the panel runs as the file owner.
    SERVICES_ROOT / "private_integration",
    SERVICES_ROOT / "backups",
    SERVICES_ROOT / "teslamate" / "backups",
)

#: Basenames that are never exposed, wherever they appear.
PROTECTED_NAMES: frozenset[str] = frozenset({
    ".session-secret",
    "service-credentials.json",
    "backup-credentials.json",
    "twofa.json",
    "api-keys.json",
    "notify-credentials.json",
    "wireguard-peers.json",
    "filebrowser.db",
    ".local-client-token",
    ".setup-token",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
})

#: Filename prefixes that are never exposed (covers services.yaml.bak.<ts>
#: and private-integration credential/session artefacts copied elsewhere).
PROTECTED_PREFIXES: tuple[str, ...] = ("services.yaml", ".env", ".private_")
#: ``db.env`` does not start with ``.env``; Immich stores the Postgres
#: password there under the default ~/Services root.
PROTECTED_SUFFIXES: tuple[str, ...] = (".env",)


def _fold(value: str) -> str:
    """Case-fold a path string so the deny-list matches what the FS opens.

    macOS (APFS) is case-insensitive by default, so a deny-list that compares
    raw strings is trivially bypassed: `Services.YAML` does not equal
    `services.yaml`, and `.../ServerHub/...` is not `relative_to`
    `.../serverhub`, yet all of them open the very same bytes.  Confirmed on
    this host — requesting the install directory with a different capitalisation
    returned the session-signing key and the admin password hash.

    NOTE: os.path.normcase is *not* the primitive to use here.  It only folds
    case on Windows; on darwin it is the identity function (verified on this
    host), so it silently leaves the bypass wide open.  Fold explicitly.

    Folding unconditionally is the safe direction: on a case-sensitive volume
    it can only ever over-match (deny a name that differs just by case), never
    under-match.  A denied file is a visible annoyance; a leaked signing key is
    not.
    """
    try:
        text = str(value)
    except RecursionError:
        return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    return text.lower()


_PROTECTED_LOCK = False
_protected_cache: tuple | None = None


def _protected_rules() -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    frozenset[str],
    tuple[str, ...],
    tuple[str, ...],
]:
    global _protected_cache
    key = (PROTECTED_DIRS, PROTECTED_NAMES, PROTECTED_PREFIXES, PROTECTED_SUFFIXES)
    cached = _protected_cache
    if cached is not None and cached[0] == key:
        return cached[1]
    dir_exacts: list[str] = []
    dir_prefixes: list[str] = []
    seen_dirs: set[str] = set()
    for d in PROTECTED_DIRS:
        forms = [_fold(d)]
        try:
            resolved_dir = _fold(d.resolve())
            if resolved_dir:
                forms.append(resolved_dir)
        except (OSError, RuntimeError, ValueError):
            pass
        for folded_dir in forms:
            if folded_dir and folded_dir not in seen_dirs:
                seen_dirs.add(folded_dir)
                dir_exacts.append(folded_dir)
                dir_prefixes.append(folded_dir.rstrip(os.sep) + os.sep)
    names_set = frozenset(_fold(n) for n in PROTECTED_NAMES)
    prefixes_tuple = tuple(_fold(pre) for pre in PROTECTED_PREFIXES)
    suffixes_tuple = tuple(_fold(suf) for suf in PROTECTED_SUFFIXES)
    rules = (tuple(dir_exacts), tuple(dir_prefixes), names_set, prefixes_tuple, suffixes_tuple)
    _protected_cache = (key, rules)
    return rules


def _matches_protected_folded(
    candidates: list[str],
    folded_name: str,
    rules: tuple[tuple[str, ...], tuple[str, ...], frozenset[str], tuple[str, ...], tuple[str, ...]],
) -> bool:
    dir_exacts, dir_prefixes, names_set, prefixes_tuple, suffixes_tuple = rules
    for folded in candidates:
        for exact in dir_exacts:
            if folded == exact:
                return True
        for prefix in dir_prefixes:
            if folded.startswith(prefix):
                return True
    if folded_name in names_set:
        return True
    if any(folded_name.startswith(pre) for pre in prefixes_tuple):
        return True
    return any(folded_name.endswith(suf) for suf in suffixes_tuple)


def is_protected(p: Path) -> bool:
    """True when *p* is inside a protected subtree or is a protected file."""
    rules = _protected_rules()
    candidates = [_fold(p)]
    try:
        resolved_p = _fold(p.resolve())
        if resolved_p and resolved_p not in candidates:
            candidates.append(resolved_p)
    except (OSError, RuntimeError, ValueError):
        pass
    return _matches_protected_folded(candidates, _fold(p.name), rules)


_ORIG_IS_PROTECTED = is_protected
_ORIG_PATH_ITERDIR = Path.iterdir
_ORIG_PATH_LSTAT = Path.lstat
_ORIG_OS_LSTAT = os.lstat


FB_LABEL = "local.filebrowser"
FB_PLIST = Path(AGENTS_DIR) / f"{FB_LABEL}.plist"
FB_BIN = SERVICES_ROOT / "filebrowser" / "filebrowser-bin"
FB_DB = SERVICES_ROOT / "filebrowser" / "filebrowser.db"
FB_PORT = 8125
FB_ROOT_DEFAULT = SERVICES_ROOT / "media"
# Not /tmp: that directory is world-writable and sticky, so any other local
# account could pre-create this name as a symlink and have ServerHub append the
# child's output into a file of the attacker's choosing, running as the panel
# user.  ~/Library/Logs is the macOS convention, is inside the 0700 home, and is
# already where the LaunchAgent variant of this service writes.
FB_LOG = HOME / "Library" / "Logs" / "filebrowser-hub.log"

# Session note: whether this hub session started FB (so stop can free memory)
_started_by_hub = False


def _settings() -> dict:
    return settings_section("files")


def _setting(key: str, default=None):
    """One files-settings value, or *default* when the section cannot answer.

    A section that cannot even answer a key lookup degrades to the absent
    -key default (the files12 ``_isinst`` fail-closed direction): ``roots``
    falls back to the default candidates, the upload cap to 512 MB.  The
    ``_settings()`` call sits inside the try so a raising section provider
    degrades the same way instead of 500ing.
    
    """
    try:
        return dict.get(_settings(), key, default)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return default


_rc_int = _safe.rc_int


_sh3 = _safe.sh_triple


def _sh_triple(cmd, timeout: int) -> tuple:
    return _safe.safe_sh_call(sh, cmd, timeout, coerce_rc=True, error_rc=-255)


def _host_text() -> str:
    """The advertised host as exact text; a raising/odd provider reads as localhost."""
    try:
        host = host_ip()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return "localhost"
    return _as_text(host).strip() or "localhost"


def _spawn_env() -> dict:
    """A real dict for ``subprocess.Popen(env=…)``; junk degrades to ``{}``."""
    try:
        env = utf8_env()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if type(env) is dict:
        return env
    if _isinst(env, dict):
        try:
            return dict(dict.items(env))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return {}
    return {}


_isinst = _safe.safe_isinstance


#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never Files data.


_as_text = _safe.as_text


def _finite_int(value, default: int = 0) -> int:
    """A stat number JSON and headers can carry, or *default*."""
    try:
        value = int(value)
        float(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # (TypeError, ValueError, OverflowError, OSError) are the ordinary
        # conversion failures.
        return default
    return value


def _max_upload_mb() -> int:
    """The configured upload cap in MB, or 512 on junk.

    ``int(raw)`` with a try only guards *conversions*: YAML parses hex and
    octal integer text uncapped (``int(x, 16)`` is a power-of-two base, so
    CPython's 4300-digit parse limit does not apply), and a malformed
    ``max_upload_mb: 0xFFF…`` was therefore already an over-cap int that
    passed straight through — silently disabling the upload size cap, and
    handing ``files.upload_too_large`` an over-cap ``max_mb`` param that
    ``json.dumps`` cannot render. :func:`_finite_int`'s float() probe rejects
    anything beyond float range, the same junk test the stat numbers get.
    """
    # ``_setting``, not ``_settings().get``: a malformed section key whose
    # ``__hash__`` collides with this literal ran its raising ``__eq__``
    # inside the hash-table probe and would otherwise trigger HTTP 500 on POST
    # /api/files/upload.
    raw = _setting("max_upload_mb")
    # ``type(raw) is bool``, not ``_isinst(raw, bool)`` (and never a bare
    # ``isinstance``, whose ``__class__`` read a raising property can
    # otherwise trigger HTTP 500): bool is final, so the exact-type check
    # covers every honest bool — and the isinstance form also matched a
    # *lying* ``__class__`` claiming bool over real int storage, silently
    # resetting the operator's configured cap to the 512 default (the
    # wrong-rank rule). The liar now falls to ``_finite_int``, which reads the
    # honest number and drops total impostors to the same default.
    if raw is None or type(raw) is bool:
        return 512
    max_mb = _finite_int(raw, 512)
    if max_mb <= 0:
        return 512
    return max_mb


#: Room the multipart framing and the small ``path``/``root_id`` fields may
#: take on top of the file itself before the route stops reading the body.
UPLOAD_FORM_ALLOWANCE = 1024 * 1024


def upload_body_cap() -> tuple[int, int]:
    """``(max_mb, max body bytes)`` for POST /api/files/upload.

    The route counts the request body against this while Starlette parses
    it, so an over-cap upload is cut while it streams in instead of being
    spooled whole to the temp disk before :func:`upload` sees its size.
    """
    max_mb = _max_upload_mb()
    return max_mb, max_mb * 1024 * 1024 + UPLOAD_FORM_ALLOWANCE


def _root_label(value) -> str:
    """Configured root id/name as text, via a ``str()`` probe.

    YAML parses ``id: 2`` / ``name: 2024`` as ints, and the previous
    ``_isinst(value, str)`` gate silently replaced them with the directory
    basename. Two configured roots whose directories share a basename then
    collapsed onto one id: the SPA's picker showed two identical entries and
    ``root_id=2`` — the id the YAML author wrote — answered
    ``files.unknown_root`` (400) with the directory sitting right there. Probe
    with ``str()`` instead (``_as_text`` already eats the ValueError a
    malformed over-cap hex int raises past CPython's digit limit, and scrubs
    lone surrogates before Starlette's UTF-8 encode); only ``None``/bool —
    YAML's ``id: yes`` footgun, junk everywhere else in this file — fall back
    to the basename.

    ``type(value) is bool``, not ``_isinst(value, bool)``: bool is final, so
    the exact-type check covers every honest bool, while the isinstance form
    also matched a *lying* ``__class__`` claiming bool over real str storage
    — and dropped the honest id the YAML author wrote to the basename
    fallback, making the SPA's ``root_id`` answer ``files.unknown_root``
    with the directory sitting right there (the wrong-rank rule).  The liar
    now falls to ``_as_text``, which renders real storage and drops total
    impostors to ``""`` the same as before.
    
    """
    if value is None or type(value) is bool:
        return ""
    return _as_text(value).strip()


def _cfg_path_text(value) -> str | None:
    """Path text for a configured root, or None when nothing usable is stored.

    ``_try_resolve`` ran the dispatching ``str()`` on whatever the settings
    row carried, and the str gate ahead of it matches through a *lying*
    ``__class__`` — so a genuine bytes root path claiming str was rendered as
    its ``repr`` (``"b'/Volumes/media'"``), resolved to a nonexistent
    cwd-relative path, and the root silently vanished from every Files route
    although the directory it named was right there (the logs13 wrong-rank
    rule). Unbound reads recover the real storage: ``str.__str__`` answers the
    character data of any real str (surrogates preserved — they are how the OS
    spells undecodable filename bytes), and a failed str claim falls to the
    base decodes, surrogateescape so the byte path round-trips into the same
    os calls. Anything else takes the ``_as_text`` coercion (a Path-shaped
    stale renders itself; junk and address shapes drop).
    """
    if _isinst(value, str):
        try:
            return str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass  # lying claim; the real storage is probed below
    if _isinst(value, (bytes, bytearray)):
        for base in (bytes, bytearray):
            try:
                return base.decode(value, "utf-8", "surrogateescape")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
    if value is None or type(value) is bool:
        return None
    return _as_text(value) or None


def _try_resolve(value) -> Path | None:
    """Resolve *value*, or None on a stale path the kernel will not follow."""
    try:
        p = Path(os.path.expanduser(str(value))).resolve()
    except (OSError, ValueError, TypeError, RuntimeError):
        return None
    try:
        os.stat(p)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None
    except (ValueError, TypeError, RuntimeError):
        return None
    return p


_is_dir = _safe.safe_is_dir


_exists = _safe.safe_exists


def default_roots() -> list[dict]:
    """Allowlisted roots. Configurable via settings.files.roots."""
    # ``_setting``, not ``_settings().get``: a malformed section key whose
    # ``__hash__`` collides with ``"roots"`` ran its raising ``__eq__`` inside
    # the hash-table probe — before any value gate could help — and would
    # otherwise trigger HTTP 500 on every Files route, because
    # ``_resolve_safe`` starts here.
    custom = _setting("roots")
    # ``_isinst``, not bare ``isinstance``: this gate is the first thing every
    # Files route runs (``_resolve_safe`` → ``default_roots``), and a
    # malformed ``roots`` value whose ``__class__`` is a raising property made
    # ``isinstance`` consult that property on the real-type miss and would
    # otherwise trigger HTTP 500 on GET /api/files, /api/files/list and every
    # sibling raw. A raising ``__class__`` fails closed here to "not a list",
    # so the section degrades to the default candidates like an absent key
    # (the modules8/_isinst rule).
    if _isinst(custom, list):
        # Materialised once, guarded: settings_section() launders the section
        # mapping but not the values inside it, so a malformed list *subclass*
        # whose ``__iter__`` (or ``__len__``, via the old truthiness test)
        # raises can otherwise trigger HTTP 500 GET /api/files and
        # /api/files/list — and with them every route, because _resolve_safe()
        # starts here. The bomb cannot yield its rows, so it degrades to the
        # default candidates like an absent key.
        try:
            custom = list(custom)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            custom = []
    else:
        custom = []
    if custom:
        out = []
        for r in custom:
            try:
                if _isinst(r, str):
                    # _cfg_path_text, not the raw value: the gate above
                    # matches through a lying ``__class__``, and a genuine
                    # bytes path claiming str can otherwise reach
                    # _try_resolve's ``str()`` as its repr and drop the root
                    # (wrong rank).
                    text = _cfg_path_text(r)
                    if not text:
                        continue
                    p = _try_resolve(text)
                    if p is None:
                        continue
                    out.append({
                        "id": _as_text(p.name or "root") or "root",
                        "name": _as_text(p.name or str(p)) or "root",
                        "path": _as_text(p),
                    })
                elif _isinst(r, dict):
                    # Unbound ``dict.get`` (the settings_section convention):
                    # a malformed dict *subclass* row whose bound ``.get`` /
                    # ``__getitem__`` raises can otherwise blow up here — and
                    # when the bomb raised anything outside the old (OSError,
                    # ValueError, TypeError, RuntimeError) arm (a KeyError
                    # get-bomb, say) it escaped the per-row guard entirely and
                    # would otherwise trigger HTTP 500 on every Files route,
                    # because _resolve_safe() starts at default_roots(). The
                    # unbound builtin reads the C-level storage, so the row
                    # now *serves* instead of dropping — its keys are real;
                    # only the override is hostile. _cfg_path_text before
                    # _try_resolve (same wrong-rank rule as the string arm): a
                    # plain or lying-``__class__`` bytes path value can
                    # otherwise be rendered as its repr and the row dropped
                    # although the directory existed. The exact-str answer
                    # also makes the truthiness probe safe.
                    raw_path = _cfg_path_text(dict.get(r, "path"))
                    if not raw_path:
                        continue
                    p = _try_resolve(raw_path)
                    if p is None:
                        continue
                    rid = _root_label(dict.get(r, "id")) or _as_text(p.name) or "root"
                    rname = (
                        _root_label(dict.get(r, "name"))
                        or _as_text(p.name or str(p))
                        or "root"
                    )
                    out.append({
                        "id": rid,
                        "name": rname,
                        "path": _as_text(p),
                    })
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # Broad like the list() guard above: whatever a bombing row
                # value raises (a ``__bool__`` bomb on the path value is not
                # bound to any exception type), the cost is that one row,
                # never the whole Files page.
                continue
        return [x for x in out if _is_dir(Path(x["path"]))]
    candidates = [
        {"id": "services", "name": "Services", "path": str(SERVICES_ROOT)},
        {"id": "media", "name": "Media", "path": str(SERVICES_ROOT / "media")},
        # NOTE: the whole home directory is deliberately NOT a default root — it
        # exposed ~/.ssh and every dotfile credential store.  Users who want it
        # can opt in explicitly via settings.files.roots.
        {"id": "downloads", "name": "Downloads", "path": str(HOME / "Downloads")},
        {"id": "documents", "name": "Documents", "path": str(HOME / "Documents")},
    ]
    out = []
    for c in candidates:
        p = Path(c["path"])
        if not _exists(p):
            continue
        resolved = _try_resolve(p)
        if resolved is not None:
            out.append({
                **c,
                "id": _as_text(c["id"]),
                "name": _as_text(c["name"]),
                "path": _as_text(resolved),
            })
    return out


def _resolve_safe(
    path: str | None,
    root_id: str | None = None,
    *,
    _roots: list[dict] | None = None,
) -> Path:
    """Resolve path, ensure it stays under an allowed root and is not protected."""
    roots = default_roots() if _roots is None else _roots
    if not roots:
        raise api_error("files.no_roots")

    root_path: Path | None = None
    if root_id:
        matched = False
        for r in roots:
            if r["id"] == root_id:
                matched = True
                root_path = _try_resolve(r["path"])
                break
        if not matched or root_path is None:
            raise api_error("files.unknown_root", root_id=root_id)

    if not path or path in (".", "/"):
        if root_path:
            return root_path
        first = _try_resolve(roots[0]["path"])
        if first is None:
            raise api_error("files.no_roots")
        return first

    p = _try_resolve(path)
    if p is None:
        raise api_error("files.not_found", path=str(path)[:200])

    # must be under some allowed root
    if root_path:
        allowed = [root_path]
    else:
        allowed = []
        for r in roots:
            resolved = _try_resolve(r["path"])
            if resolved is not None:
                allowed.append(resolved)
        if not allowed:
            raise api_error("files.no_roots")
    ok = False
    for a in allowed:
        try:
            p.relative_to(a)
            ok = True
            break
        except ValueError:
            continue
    if not ok:
        raise api_error("files.path_outside_root")
    # Protected paths are rejected here, at the single choke point every
    # list/download/upload/rename/delete call passes through, so supplying an
    # exact path cannot bypass the check the way listing filters can.
    if is_protected(p):
        raise api_error("files.path_protected")
    return p


def _entry(
    p: Path,
    root: Path,
    *,
    st: os.stat_result | None = None,
) -> dict:
    try:
        if st is None:
            st = p.lstat()
    except (OSError, ValueError, TypeError) as e:
        # ValueError: malformed ``\\ud800`` in a FUSE/SMB name. pathlib
        # exists/is_dir swallow that; lstat/open do not.
        return {"name": _as_text(p.name), "error": _as_text(e)}
    try:
        mode_val = st.st_mode
        is_link = stat.S_ISLNK(mode_val)
        if is_link:
            try:
                eff_st = p.stat()
            except (OSError, ValueError):
                eff_st = None
        else:
            eff_st = st
        eff_mode = eff_st.st_mode if eff_st is not None else 0
        is_dir_entry = bool(eff_st is not None and stat.S_ISDIR(eff_mode))
        is_file_entry = bool(eff_st is not None and stat.S_ISREG(eff_mode))
        # follow only for size of regular files
        size = 0
        if is_file_entry:
            size = _finite_int(st.st_size)
            if size < 0:
                size = 0
        try:
            rel = str(p.relative_to(root)) if p != root else ""
        except ValueError:
            rel = p.name
        mtime = _finite_int(st.st_mtime)
        try:
            mode = stat.filemode(int(mode_val))
        except (TypeError, ValueError, OverflowError):
            mode = ""
        return {
            "name": _as_text(p.name or str(p)),
            "path": _as_text(p),
            "rel": _as_text(rel),
            "is_dir": is_dir_entry,
            "is_file": is_file_entry,
            "is_link": is_link,
            "size": size,
            "mtime": mtime,
            "mode": mode,
            "ext": _as_text(p.suffix.lower()) if is_file_entry else "",
        }
    except (OSError, TypeError, ValueError) as e:
        return {"name": _as_text(p.name), "error": _as_text(e)}


def list_dir(path: str | None = None, root_id: str | None = None) -> dict:
    roots = default_roots()
    if not roots:
        raise api_error("files.no_roots")
    p = _resolve_safe(path, root_id, _roots=roots)
    try:
        exists = p.exists()
        is_dir = p.is_dir() if exists else False
    except OSError:
        # exists/is_dir on a dying FUSE mount raise EIO before iterdir.
        raise api_error("files.permission_denied", path=str(p))
    if not exists:
        raise api_error("files.not_found", path=str(p))
    if not is_dir:
        raise api_error("files.not_a_dir")

    # pick root for relative paths
    root = _try_resolve(roots[0]["path"])
    if root is None:
        raise api_error("files.no_roots")
    if root_id:
        for r in roots:
            if r["id"] == root_id:
                resolved = _try_resolve(r["path"])
                if resolved is not None:
                    root = resolved
                break
    else:
        for r in roots:
            rp = _try_resolve(r["path"])
            if rp is None:
                continue
            try:
                p.relative_to(rp)
                root = rp
                root_id = r["id"]
                break
            except ValueError:
                continue

    items = []
    use_scandir = Path.iterdir is _ORIG_PATH_ITERDIR
    try:
        # exists/is_dir above can lose a race: the directory is unmounted or
        # replaced before iterdir, and FileNotFoundError / NotADirectoryError
        # can otherwise trigger HTTP 500 the Files page.
        if use_scandir:
            with os.scandir(p) as scan:
                children = list(scan)
        else:
            children = list(p.iterdir())
    except FileNotFoundError:
        raise api_error("files.not_found", path=str(p))
    except NotADirectoryError:
        raise api_error("files.not_a_dir")
    except PermissionError:
        raise api_error("files.permission_denied", path=str(p))
    except OSError:
        # Dying FUSE/SMB mounts raise EIO / EINVAL rather than PermissionError.
        raise api_error("files.permission_denied", path=str(p))
    try:
        # bool(), guarded: a malformed ``show_hidden`` whose ``__bool__``
        # raises (the bookmarks5 BoolBomb class) can otherwise escape here and
        # 500 GET /api/files/list after the directory was already read.
        # ``_setting`` for the read itself: a hash-colliding eq-bomb key
        # answers the default instead of relying on this try alone.
        show_hidden = bool(_setting("show_hidden"))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        show_hidden = False
    rules = _protected_rules() if use_scandir and is_protected is _ORIG_IS_PROTECTED else None
    use_scandir_stat = Path.lstat is _ORIG_PATH_LSTAT and os.lstat is _ORIG_OS_LSTAT
    for c in children:
        name = c.name
        if name.startswith(".") and not show_hidden:
            continue
        if use_scandir:
            c_path = Path(c.path)
            if rules is None:
                if is_protected(c_path):
                    continue
            else:
                try:
                    c_is_link = c.is_symlink()
                except OSError:
                    c_is_link = True
                if c_is_link:
                    if is_protected(c_path):
                        continue
                elif _matches_protected_folded([_fold(c.path)], _fold(name), rules):
                    continue
            if use_scandir_stat:
                try:
                    entry_st = c.stat(follow_symlinks=False)
                except (OSError, ValueError, TypeError):
                    entry_st = None
                items.append(_entry(c_path, root, st=entry_st))
            else:
                items.append(_entry(c_path, root))
        else:
            # Also omit protected entries so they do not show up as rows that
            # error on every click.  _resolve_safe() is the actual gate.
            if is_protected(c):
                continue
            items.append(_entry(c, root))
    items.sort(key=lambda x: (not x.get("is_dir"), (x.get("name") or "").lower()))

    # breadcrumb
    crumbs = []
    cur = p
    while True:
        try:
            cur.relative_to(root)
        except ValueError:
            break
        crumbs.append({"name": _as_text(cur.name or root.name), "path": _as_text(cur)})
        if cur == root:
            break
        cur = cur.parent
    crumbs.reverse()

    return {
        "path": _as_text(p),
        "root_id": _as_text(root_id) if root_id else root_id,
        "root": _as_text(root),
        "crumbs": crumbs,
        "items": items,
        "count": len(items),
    }


def _clean_component(value: str | None) -> str:
    """A single path component: no separators and no control characters.

    Stripping only ``/`` and ``\\`` left tabs, newlines and other control bytes
    in the name.  That is not just cosmetic: a directory created here can later
    be handed to ``POST /api/nfs/exports``, and exports(5) is whitespace
    delimited, so a name containing a tab split one validated path into several
    fields in the root-owned /etc/exports.  Names like this are never
    intentional, so refuse them at the point of creation too.
    """
    if value is None:
        text = ""
    elif not _isinst(value, str):
        raise api_error("files.bad_name")
    else:
        text = value.strip().replace("/", "").replace("\\", "")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise api_error("files.bad_name")
    # Malformed ``\\ud800`` is not a control byte; Path.lstat/mkdir still
    # UnicodeEncodeError, and the JSON encoder then 500s the Files page.
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise api_error("files.bad_name")
    return text


def mkdir(path: str, name: str, root_id: str | None = None) -> dict:
    parent = _resolve_safe(path, root_id)
    try:
        is_dir = parent.is_dir()
    except OSError:
        raise api_error("files.permission_denied", path=str(parent))
    if not is_dir:
        raise api_error("files.parent_not_a_dir")
    name = _clean_component(name)
    if not name or name in (".", ".."):
        raise api_error("files.bad_name")
    dest = parent / name
    if is_protected(dest):
        raise api_error("files.path_protected")
    if os.path.lexists(dest):
        raise api_error("files.exists")
    _resolve_safe(str(dest), root_id)  # re-check under root
    try:
        # O_EXCL equivalent: exists-then-mkdir raced and FileExistsError would
        # otherwise trigger HTTP 500 on the Files page. Let the kernel decide.
        dest.mkdir(parents=False)
    except FileExistsError:
        raise api_error("files.exists")
    except FileNotFoundError:
        # Parent vanished between is_dir and mkdir.
        raise api_error("files.parent_not_a_dir")
    except NotADirectoryError:
        raise api_error("files.parent_not_a_dir")
    except OSError:
        raise api_error("files.permission_denied", path=str(dest))
    return {"ok": True, "path": _as_text(dest)}


def _rmtree_iterative(top: Path) -> None:
    """Remove directory *top* and its subtree without Python-level recursion.

    Same walk shape as shutil's safe-fd path — ``O_NOFOLLOW`` descent via
    ``dir_fd`` so a symlink swapped in mid-delete is unlinked, never
    followed, and parent fds stay open so a moved ancestor cannot redirect
    the deletion — but with an explicit frame stack.  The depth bound
    becomes the process fd limit; running into it is OSError (EMFILE),
    which callers already map to the coded error.  Raises OSError exactly
    like ``shutil.rmtree(ignore_errors=False)``; entries that vanish
    mid-walk are treated as already deleted rather than raised, because a
    concurrent deletion is this operation's goal, not its failure.
    
    """
    o_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    top_fd = os.open(top, o_dir)
    # One frame per open directory: (fd, scandir iterator, name in parent,
    # parent fd).  The top frame has no parent; it is rmdir'd by path.
    frames: list[tuple[int, object, str | None, int | None]] = []

    def _push(fd: int, name: str | None, parent_fd: int | None) -> None:
        try:
            it = os.scandir(fd)
        except BaseException:
            os.close(fd)
            raise
        frames.append((fd, it, name, parent_fd))

    try:
        _push(top_fd, None, None)
        while frames:
            fd, it, name, parent_fd = frames[-1]
            entry = next(it, None)
            if entry is None:
                frames.pop()
                it.close()
                os.close(fd)
                try:
                    if parent_fd is None:
                        os.rmdir(top)
                    else:
                        os.rmdir(name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
                continue
            try:
                st = os.lstat(entry.name, dir_fd=fd)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(st.st_mode):
                try:
                    child = os.open(entry.name, o_dir, dir_fd=fd)
                except FileNotFoundError:
                    continue
                _push(child, entry.name, fd)
            else:
                try:
                    os.unlink(entry.name, dir_fd=fd)
                except FileNotFoundError:
                    pass
    finally:
        # Only reached with frames left when an OSError is propagating;
        # release the walk's fds so the coded-error path does not leak them.
        for fd, it, _name, _parent in frames:
            try:
                it.close()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def _resolve_entry_safe(path: str | None, root_id: str | None = None) -> Path:
    """Like :func:`_resolve_safe`, but a symlink as the last component is the
    entry itself, not its target.

    Delete and rename act on directory entries.  Resolving the last component
    made deleting ``latest -> photos/2024`` remove the real ``photos/2024``
    tree, made renaming the link move its target, and let a link that sits
    outside every root (but points inside one) pass the root check.  The
    parent is resolved and checked under the root exactly as before; only a
    link name is kept unresolved, so every non-link path is unchanged.
    """
    if type(path) is not str or path in ("", ".", "/"):
        return _resolve_safe(path, root_id)
    raw_text = path
    try:
        raw = Path(os.path.expanduser(raw_text))
        name = raw.name
        is_link = bool(name) and name not in (".", "..") and raw.is_symlink()
    except (OSError, ValueError):
        is_link = False
    if not is_link:
        return _resolve_safe(path, root_id)
    parent_text = str(raw.parent)
    if not raw.is_absolute() or parent_text in ("", ".", "/"):
        # _resolve_safe maps "/", "." and "" to a root, so a link right under
        # the filesystem root (/tmp, /var, /etc on macOS) or a relative name
        # would become <root>/<name> and delete/rename a same-named entry
        # there.  Resolve it as before this branch existed: the link is
        # followed and its target checked under the roots (refused outside).
        return _resolve_safe(path, root_id)
    parent = _resolve_safe(parent_text, root_id)
    entry = parent / name
    if is_protected(entry):
        raise api_error("files.path_protected")
    return entry


def delete_path(path: str, root_id: str | None = None) -> dict:
    p = _resolve_entry_safe(path, root_id)
    # never delete roots themselves
    for r in default_roots():
        resolved = _try_resolve(r["path"])
        if resolved is not None and p == resolved:
            raise api_error("files.cannot_delete_root")
    try:
        # exists-then-unlink raced: a file removed between the check and the
        # syscall raised FileNotFoundError and would otherwise trigger HTTP
        # 500 on the Files page.
        if p.is_dir() and not p.is_symlink():
            _rmtree_iterative(p)
        else:
            p.unlink()
    except FileNotFoundError:
        raise api_error("files.not_found", path=str(p)[:200])
    except NotADirectoryError:
        # is_dir() then rmtree: the path became a file in the gap.
        try:
            p.unlink()
        except FileNotFoundError:
            raise api_error("files.not_found", path=str(p)[:200])
        except OSError:
            raise api_error("files.permission_denied", path=str(p))
    except OSError:
        raise api_error("files.permission_denied", path=str(p))
    return {"ok": True, "path": _as_text(p)}


#: Darwin ``renameatx_np`` / ``AT_FDCWD`` / ``RENAME_EXCL``.
_AT_FDCWD = -2
_RENAME_EXCL = 0x0004
_renameatx_np = None


def _dir_rename_no_clobber(src: Path, dest: Path) -> None:
    """Rename a directory without replacing dest.

    POSIX ``rename`` of a directory onto an empty dest directory succeeds and
    deletes dest.  ``dest.exists()`` then ``os.rename`` is therefore still a
    TOCTOU for directories.  ``renameatx_np(RENAME_EXCL)`` is one syscall.
    When libSystem is absent, refuse dest via lstat before rename — never
    ``os.rename`` onto an existing empty directory.
    """
    global _renameatx_np
    import ctypes

    if _renameatx_np is None:
        try:
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            fn = libc.renameatx_np
            fn.argtypes = [
                ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
            ]
            fn.restype = ctypes.c_int
            _renameatx_np = fn
        except OSError:
            _renameatx_np = False
    if _renameatx_np:
        rc = _renameatx_np(
            _AT_FDCWD, os.fsencode(src), _AT_FDCWD, os.fsencode(dest), _RENAME_EXCL,
        )
        if rc == 0:
            return
        err = ctypes.get_errno() or errno.EIO
        raise OSError(err, os.strerror(err), str(src), None, str(dest))
    try:
        os.lstat(dest)
    except FileNotFoundError:
        os.rename(src, dest)
        return
    raise OSError(errno.EEXIST, os.strerror(errno.EEXIST), str(src), None, str(dest))


def _rename_no_clobber(src: Path, dest: Path) -> None:
    """Rename *src* to *dest* without replacing an existing dest.

    POSIX ``rename`` replaces a dest file (and an empty dest directory).
    ``dest.exists()`` then ``Path.rename`` is a TOCTOU: a name planted in the
    gap is overwritten and ``FileExistsError`` is never raised.  ``link`` +
    ``unlink`` is exclusive for files; directories use ``RENAME_EXCL``.
    """
    try:
        # A symlink takes the RENAME_EXCL path too: Darwin link(2) follows
        # a symlink, so link+unlink turned a renamed link into a hard link
        # to its target (and failed outright for a link to a directory).
        directory = src.is_symlink() or src.is_dir()
    except OSError:
        directory = False
    if directory:
        _dir_rename_no_clobber(src, dest)
        return
    os.link(src, dest)
    try:
        src.unlink()
    except FileNotFoundError:
        # Dest holds the remaining link; the rename completed.
        pass


def rename_path(path: str, new_name: str, root_id: str | None = None) -> dict:
    p = _resolve_entry_safe(path, root_id)
    new_name = _clean_component(new_name)
    if not new_name or new_name in (".", ".."):
        raise api_error("files.bad_name")
    try:
        dest = p.parent.resolve() / new_name
    except (OSError, ValueError, RuntimeError):
        raise api_error("files.bad_name")
    if is_protected(dest):
        raise api_error("files.path_protected")
    try:
        taken = os.path.lexists(dest)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise api_error("files.bad_name")
        raise api_error("files.permission_denied", path=str(dest))
    if taken:
        raise api_error("files.dest_exists")
    _resolve_safe(str(dest), root_id)
    try:
        _rename_no_clobber(p, dest)
    except FileExistsError:
        raise api_error("files.dest_exists")
    except FileNotFoundError:
        # Source vanished between resolve and rename.  Pass the path: the
        # ``files.not_found`` template interpolates ``{path}``, and raising
        # bare left the literal placeholder in the message the SPA shows
        # (there is no err.files.not_found locale key, so the English
        # fallback is exactly what the operator reads).
        raise api_error("files.not_found", path=str(p)[:200])
    except OSError as exc:
        if exc.errno == errno.EEXIST:
            raise api_error("files.dest_exists")
        if exc.errno in {errno.ENOTEMPTY, errno.EISDIR}:
            raise api_error("files.dest_exists")
        if exc.errno == errno.ENOENT:
            raise api_error("files.not_found", path=str(p)[:200])
        raise api_error("files.permission_denied", path=str(p))
    return {"ok": True, "path": _as_text(dest), "from": _as_text(p)}


def _path_of_fd(fd: int) -> str | None:
    """The path Darwin actually opened, or None when the kernel will not say.

    ``O_NOFOLLOW`` only refuses a symlink at the last component.  An ancestor
    swapped for a symlink after :func:`_resolve_safe` still leads ``open()``
    into STATE_ROOT.  ``F_GETPATH`` is the path of the fd, so the denylist
    can run against what was opened rather than what was asked for.
    """
    try:
        import fcntl

        raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(4096))
    except (OSError, AttributeError, TypeError, ValueError):
        return None
    if not _isinst(raw, (bytes, bytearray)):
        return None
    text = bytes(raw).split(b"\x00", 1)[0].decode("utf-8", "surrogateescape")
    return text or None


def _reject_opened_outside(fd: int, root_id: str | None) -> None:
    opened = _path_of_fd(fd)
    if not opened:
        return
    _resolve_safe(opened, root_id)


def download(path: str, root_id: str | None = None) -> StreamingResponse:
    p = _resolve_safe(path, root_id)
    # Open the last component ourselves.
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOENT, errno.EISDIR}:
            raise api_error("files.file_only")
        raise api_error("files.permission_denied", path=str(p))
    except ValueError:
        # Malformed ``\\ud800`` in the last component: os.open encodes
        # strictly, unlike Path.exists.
        raise api_error("files.file_only")
    try:
        try:
            st = os.fstat(fd)
        except OSError:
            # Dying FUSE/SMB after open: EIO can otherwise trigger HTTP 500
            # GET /api/files/download.
            raise api_error("files.permission_denied", path=str(p))
        if not stat.S_ISREG(st.st_mode):
            raise api_error("files.file_only")
        _reject_opened_outside(fd, root_id)
        media = mimetypes.guess_type(str(p))[0] or "application/octet-stream"
        length = _finite_int(st.st_size)
        if length < 0:
            length = 0
        headers = {
            "Content-Length": str(length),
            "Content-Disposition": "attachment; filename*=UTF-8''" + quote(_as_text(p.name)),
        }

        if hasattr(os, "set_blocking"):
            try:
                os.set_blocking(fd, True)
            except OSError:
                pass
        fh = os.fdopen(fd, "rb")
        fd = -1

        def chunks():
            with fh:
                while True:
                    buf = fh.read(262144)
                    if not buf:
                        break
                    yield buf

        return StreamingResponse(chunks(), media_type=media, headers=headers)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        if fd >= 0:
            os.close(fd)
        raise


async def upload(
    path: str,
    file: UploadFile,
    root_id: str | None = None,
    *,
    max_mb: int | None = None,
) -> dict:
    # Every filesystem touch below runs in a worker thread.  This is the only
    # async route that hits the disk, and upload targets include external
    # drives under power management: a stat() or open() against a spun-down
    # HDD blocks for the whole spin-up, and inline on the event loop that
    # freezes every other request in the process for 5-15 seconds.
    def _prepare() -> tuple[Path, str, int]:
        parent = _resolve_safe(path, root_id)
        try:
            is_dir = parent.is_dir()
        except OSError:
            raise api_error("files.permission_denied", path=str(parent))
        if not is_dir:
            raise api_error("files.dest_not_a_dir")
        try:
            raw_name = Path(str(file.filename or "upload.bin")).name
        except (OSError, ValueError, TypeError):
            raise api_error("files.bad_filename")
        name = _clean_component(raw_name)
        if not name or name in (".", ".."):
            raise api_error("files.bad_filename")
        dest = parent / name
        _resolve_safe(str(dest), root_id)
        # Create the last component ourselves.  exists()+open("wb") followed
        # a symlink planted in the gap; O_EXCL|O_NOFOLLOW is one syscall.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            fd = os.open(dest, flags, 0o644)
        except FileExistsError:
            raise api_error("files.upload_would_overwrite", name=name)
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.EEXIST}:
                raise api_error("files.upload_would_overwrite", name=name)
            if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
                # Parent vanished or became a file between is_dir and open.
                raise api_error("files.dest_not_a_dir")
            raise api_error("files.permission_denied", path=str(dest))
        opened = _path_of_fd(fd)
        if opened:
            try:
                _resolve_safe(opened, root_id)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                os.close(fd)
                for victim in (opened, dest):
                    try:
                        Path(victim).unlink()
                    except OSError:
                        pass
                raise
        return dest, name, fd

    dest, name, fd = await asyncio.to_thread(_prepare)
    if max_mb is None:
        max_mb = _max_upload_mb()
    max_bytes = max_mb * 1024 * 1024
    written = 0

    def _cleanup_partial() -> None:
        try:
            f.close()
        except OSError:
            pass
        try:
            dest.unlink()
        except OSError:
            pass

    try:
        f = os.fdopen(fd, "wb")
        fd = -1
        try:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise api_error("files.upload_too_large", max_mb=max_mb)
                await asyncio.to_thread(f.write, chunk)
            # The close sits INSIDE the guarded region: it flushes the
            # buffered tail, so ENOSPC/EIO surfaces here as readily as in
            # write() — and can otherwise escape this function raw (see below)
            # with the torn file left on disk.
            await asyncio.to_thread(f.close)
        except asyncio.CancelledError:
            _cleanup_partial()
            raise
        except BaseException:
            await asyncio.to_thread(_cleanup_partial)
            raise
    except OSError as exc:
        # A failing disk write (ENOSPC on a full volume, EIO on a dying
        # FUSE/SMB mount) is OSError out of write()/close() — none of the
        # except arms mapped it, so POST /api/files/upload answered a raw
        # uncoded 500 after validation had already passed.  503 like
        # compose.save_failed / settings.save_failed: a disk that cannot
        # be written is a dependency state, not a defect in the upload.
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            await asyncio.to_thread(dest.unlink)
        except OSError:
            pass
        raise api_error("files.upload_write_failed", error=exc_detail(exc))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        await file.close()
    return {"ok": True, "path": _as_text(dest), "size": written, "name": _as_text(name)}


# ─── Optional FileBrowser process (full UI) ───────────────────────────────────

def filebrowser_status() -> dict:
    running = False
    pid = None
    # _sh_triple, not a bare unpack + ``rc == 0``: this module does not own
    # ``sh``, and a raising runner / wrong-arity answer / rc-``__eq__`` bomb
    # each can otherwise raise out of this status read and 500 GET /api/files
    # (overview embeds this status beside the roots), GET
    # /api/files/filebrowser and both sidecar mutations.
    rc, out, _ = _sh_triple(["/bin/launchctl", "print", f"gui/{UID}/{FB_LABEL}"], timeout=5)
    out = _as_text(out)
    if rc == 0 and "state = running" in out:
        running = True
        for line in out.splitlines():
            if "pid =" in line:
                try:
                    pid = int(line.split("=")[-1].strip())
                except (TypeError, ValueError, OverflowError):
                    pass
    if not running:
        rc2, out2, _ = _sh_triple(["/usr/bin/pgrep", "-x", "filebrowser-bin"], timeout=5)
        out2 = _as_text(out2)
        if rc2 == 0 and out2.strip():
            running = True
            try:
                pid = int(out2.splitlines()[0].strip())
            except (TypeError, ValueError, OverflowError):
                pass
    # _host_text, not a bare host_ip(): this module does not own the host
    # provider, and a raising one — or a str-subclass answer whose
    # ``__format__`` bombs — can otherwise detonate the f-string below one
    # seam ahead of _as_text and 500 GET /api/files, GET
    # /api/files/filebrowser, POST ensure and POST stop.
    host = _host_text()
    # _as_text, not str: these paths derive from the home directory, and a
    # home whose on-disk name holds undecodable bytes reaches here as lone
    # surrogates (os surrogateescape). The listing fields are sanitized in
    # _entry(); these were returned raw, so GET /api/files can otherwise
    # trigger HTTP 500 at Starlette's UTF-8 encode while the listing itself
    # was clean.
    return {
        "installed": _exists(FB_BIN) or _exists(FB_PLIST),
        "running": running,
        "pid": pid,
        "port": FB_PORT,
        "url": _as_text(f"http://{url_host(host)}:{FB_PORT}"),
        "plist": _as_text(FB_PLIST) if _exists(FB_PLIST) else None,
        "bin": _as_text(FB_BIN) if _exists(FB_BIN) else None,
        "root": _as_text(FB_ROOT_DEFAULT),
        "started_by_hub": _started_by_hub,
        "keepalive": _plist_keepalive(),
    }


def _plist_keepalive() -> bool | None:
    if not _exists(FB_PLIST):
        return None
    try:
        import plistlib
        pl = plistlib.loads(read_bytes_capped(FB_PLIST, _PLIST_CAP))
        return bool(_isinst(pl, dict) and pl.get("KeepAlive"))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _fb_on_disk() -> bool:
    """True when the FileBrowser binary is still present on disk.

    Every failed direct spawn collapses into the same except arm below, so
    mapping it to the coded 503 must first confirm the binary actually left
    the disk (the docker ``cli_on_disk`` / vms ``_cli_missing`` /
    photoshub ``_ctl_on_disk`` rule) — with the binary still present, the
    raw start failure is the truth.  A stat that raises (EIO under a dying
    volume holding ~/Services) counts as gone: the tool is unreachable
    either way.
    """
    try:
        return FB_BIN.is_file()
    except (OSError, ValueError):
        return False


def ensure_filebrowser() -> dict:
    """Start FileBrowser only if needed (on-demand)."""
    global _started_by_hub
    st = filebrowser_status()
    if st["running"]:
        return {"ok": True, "message": "FileBrowser is already running", **st, "started": False}
    if not _exists(FB_BIN) and not _exists(FB_PLIST):
        raise api_error("files.fb_not_installed")

    dom = f"gui/{UID}"
    kick_note = ""
    if _exists(FB_PLIST):
        # _sh_triple: the results are ignored, but a *raising* patched/odd
        # runner can otherwise escape these fire-and-forget spawns and 500
        # POST /api/files/filebrowser/ensure raw.
        _sh_triple(["/bin/launchctl", "bootstrap", dom, str(FB_PLIST)], timeout=10)
        rc_k, _out_k, err_k = _sh_triple(
            ["/bin/launchctl", "kickstart", "-k", f"{dom}/{FB_LABEL}"], timeout=10)
        kick_note = launchctl_timeout_text(rc_k, err_k, "kickstart", 10)
    elif _exists(FB_BIN):
        # Direct start without KeepAlive. Pass an argv vector so spaces or shell
        # metacharacters in the user's home path can never change the command.
        try:
            FB_ROOT_DEFAULT.mkdir(parents=True, exist_ok=True)
            SERVICES_ROOT.joinpath("filebrowser").mkdir(parents=True, exist_ok=True)
            FB_LOG.parent.mkdir(parents=True, exist_ok=True)
            # O_NOFOLLOW refuses to follow a symlink planted at this exact
            # path, so a pre-existing link fails the start instead of
            # redirecting the child's stdout into whatever it points at.
            # O_NONBLOCK: a stale FIFO at the log path parked the plain
            # write-open until a reader appeared, holding POST
            # /api/files/filebrowser/ensure forever; with it the open fails
            # ENXIO instead, which the except arm below maps to the coded
            # start failure. Writes to a regular log file never block, so the
            # flag is inert on the happy path.
            log_fd = os.open(
                FB_LOG,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                | getattr(os, "O_NONBLOCK", 0),
                0o600,
            )
            try:
                if not stat.S_ISREG(os.fstat(log_fd).st_mode):
                    raise OSError(errno.EINVAL, "not a regular log file")
                if hasattr(os, "set_blocking"):
                    os.set_blocking(log_fd, True)
            except BaseException:
                os.close(log_fd)
                raise
            with os.fdopen(log_fd, "ab") as log:
                fb_proc = subprocess.Popen(
                    [
                        str(FB_BIN), "-d", str(FB_DB), "-r", str(FB_ROOT_DEFAULT),
                        "-a", "127.0.0.1", "-p", str(FB_PORT),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                    # _spawn_env, not a bare utf8_env(): a patched/odd env
                    # provider raising outside the typed arm below can
                    # otherwise trigger HTTP 500 POST
                    # /api/files/filebrowser/ensure raw.
                    env=_spawn_env(),
                )
                reap_async(fb_proc)
        except (OSError, ValueError, TypeError):
            # Stale ``\\ud800`` env/path UnicodeEncodeError is ValueError, not
            # OSError.
            if not _fb_on_disk():
                # The _exists gate blessed this binary moments ago; vanished
                # between the check and the spawn (an uninstall or an
                # unmounted ~/Services volume), the answer can otherwise be
                # the uncoded 500 fb_start_failed instead of a 503 like the
                # other tool-absent states.
                raise api_error("files.fb_missing")
            raise api_error("files.fb_start_failed")
    else:
        raise api_error("files.fb_start_failed")

    # wait up to ~3s for port
    for _ in range(15):
        time.sleep(0.2)
        st2 = filebrowser_status()
        if st2["running"]:
            _started_by_hub = True
            return {"ok": True, "message": "FileBrowser started on demand", **st2, "started": True}
    st3 = filebrowser_status()
    return {
        "ok": st3["running"],
        "message": "Start command sent" if st3["running"] else (
            "Start timed out; check the logs" + (f" ({kick_note})" if kick_note else "")),
        **st3,
        "started": st3["running"],
    }


def stop_filebrowser() -> dict:
    """Stop FileBrowser to free memory. Disables KeepAlive temporarily via bootout."""
    global _started_by_hub
    dom = f"gui/{UID}"
    if _exists(FB_PLIST):
        # _sh_triple: a raising patched/odd runner can otherwise escape these
        # fire-and-forget spawns and 500 POST /api/files/filebrowser/stop.
        _sh_triple(["/bin/launchctl", "bootout", f"{dom}/{FB_LABEL}"], timeout=10)
    # Exact comm, not ``-f``: an editor or ``tail`` whose argv mentions the
    # binary must not be SIGTERM'd.
    _sh_triple(["/usr/bin/pkill", "-x", "filebrowser-bin"], timeout=5)
    _started_by_hub = False
    time.sleep(0.3)
    st = filebrowser_status()
    return {
        "ok": not st["running"],
        "message": "FileBrowser stopped, memory released" if not st["running"] else "A process is still running",
        **st,
    }


def set_filebrowser_ondemand(enabled: bool = True) -> dict:
    """Write LaunchAgent RunAtLoad/KeepAlive off for true on-demand (no boot RAM)."""
    if not _exists(FB_PLIST):
        raise api_error("files.fb_no_plist")
    import plistlib
    from hub import secure_io
    try:
        pl = plistlib.loads(read_bytes_capped(FB_PLIST, _PLIST_CAP))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # An enumerated tuple is a losing game against plistlib's XML path: a
        # torn or invalid-UTF-8 plist raises xml.parsers.expat.ExpatError, a
        # junk <date> raises AttributeError, and a stray <key> outside any
        # <dict> raises IndexError — none of them ValueError, so every one
        # escaped the previous (OSError, ValueError, OverflowError,
        # RecursionError) arm and would otherwise trigger HTTP 500 on POST
        # /api/files/filebrowser/ondemand raw. The try wraps only the capped
        # read + parse (the coded raise sits outside it), and any parse
        # failure means the same one thing — not a usable LaunchAgent — so
        # swallow broadly like the sibling reader _plist_keepalive() and the
        # repo's other plist readers.
        raise api_error("files.fb_bad_plist")
    if not _isinst(pl, dict):
        raise api_error("files.fb_bad_plist")
    if enabled:
        pl["RunAtLoad"] = False
        pl["KeepAlive"] = False
    else:
        pl["RunAtLoad"] = True
        pl["KeepAlive"] = True
    try:
        payload = plistlib.dumps(pl)
    except (OverflowError, ValueError, TypeError, RecursionError):
        # The XML parser reads ``<integer>0x…</integer>`` uncapped (a
        # power-of-two base dodges CPython's 4300-digit parse limit), so a
        # malformed hex integer loads fine and then OverflowErrors the
        # writer's 64-bit range check — which can otherwise trigger HTTP 500
        # POST /api/files/filebrowser/ondemand after loads() had already been
        # guarded. TypeError: a loaded value dumps cannot represent.
        raise api_error("files.fb_bad_plist")
    try:
        secure_io.replace_bytes(FB_PLIST, payload)
    except OSError:
        raise api_error("files.permission_denied", path=str(FB_PLIST))
    # reload definition if loaded.
    dom = f"gui/{UID}"
    kick_note = ""
    _sh_triple(["/bin/launchctl", "bootout", f"{dom}/{FB_LABEL}"], timeout=8)
    if not enabled:
        # re-enable resident mode
        _sh_triple(["/bin/launchctl", "bootstrap", dom, str(FB_PLIST)], timeout=8)
        rc_k, _out_k, err_k = _sh_triple(
            ["/bin/launchctl", "kickstart", f"{dom}/{FB_LABEL}"], timeout=8)
        kick_note = launchctl_timeout_text(rc_k, err_k, "kickstart", 8)
    return {
        "ok": True,
        "ondemand": enabled,
        "message": ("Set to on-demand (not resident at boot)" if enabled else "Set to resident (starts at boot)")
        + (f" ({kick_note})" if kick_note else ""),
        "plist": _as_text(FB_PLIST),
    }


def overview() -> dict:
    return {
        "roots": default_roots(),
        "filebrowser": filebrowser_status(),
        "builtin": True,
        "hint": "The built-in file manager only uses resources while this page is open; the full FileBrowser can be started and stopped on demand.",
    }
