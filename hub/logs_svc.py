"""Central log tail from configured sources."""
from __future__ import annotations

import datetime
import errno
import os
import re
import stat
import sys
from pathlib import Path

from hub import files_svc
from hub.config import cfg
from hub.errors import api_error
from hub.paths import user_home
from hub.util import tail_file_lines
from hub import _safe

# Real control flow must keep propagating even through the bomb guards (the
# modules12 convention): swallowing a Ctrl-C or an interpreter shutdown to
# save one log row would turn the sanitizer into a hang. Everything else
# BaseException-shaped that a malformed raises out of its own hooks is a bomb
# like any other.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
# Malformed ``str()`` of an arbitrary object can otherwise leak a CPython ``<…
# object at 0x…>`` into published id/name/path (and into a tail line that was
# never file text). Fail-closed: that token is junk, not a configured source
# field and not a log row.
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")


_isa = _safe.safe_isinstance


_utf8_text = _safe.as_text


def _label_text(value) -> str:
    """Published id/name/path: stale object-repr tokens drop."""
    text = _utf8_text(value)
    try:
        if not text or _ADDR_REPR_RE.search(text):
            return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    return text


def _rows_list(value) -> list:
    """Exact list from a possibly-poisoned tailer answer; junk reads []."""
    for base in (list, tuple):
        if _isa(value, base):
            try:
                return list(base.__iter__(value))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return []
    return []


def _exact_str(text) -> str | None:
    """*text* as an exact ``str``, or None when it cannot be copied."""
    if type(text) is str:
        return text
    if not _isa(text, str):
        return None
    try:
        return str.__str__(text)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


_mapping_get = _safe.mapping_get


_truthy = _safe.safe_truthy


def _finite_stat_size(raw) -> int:
    try:
        size = None
        if _isa(raw, int):
            try:
                size = int.__index__(raw)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                if not _isa(raw, float):
                    raise
        if size is None:
            if _isa(raw, float):
                value = float.__float__(raw)
                if value != value or value in (float("inf"), float("-inf")):
                    return 0
                size = int(value)
            else:
                size = int(raw)
        float(size)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return 0
    return max(0, size)


def _stat_size(path: Path) -> int:
    """Return bounded integer ``st_size`` for *path*, or ``0`` on unreadable values."""
    try:
        raw = path.stat().st_size
    except OSError:
        return 0
    return _finite_stat_size(raw)


_ORIG_STAT_SIZE = _stat_size


def _config_text(value) -> str | None:
    """A configured id/name as text, or None when the entry must skip it.

    YAML hex/octal (``id: 0x2A``) loads *already-int* — uncapped, because
    ``int(x, 16)`` is exempt from CPython's 4300-digit conversion limit. The
    original panel accepted numeric ids verbatim, so the strict
    ``isinstance(str)`` gate a later sweep added silently hid the whole
    configured source from GET /api/logs (and 404'd its tail). A renderable
    int coerces through the ``str()`` probe; an unrenderable >4300-malformed
    digit — whose ``str()`` is the same digit-cap ValueError ``json.dumps``
    would raise — returns None so only its field/entry drops. bool passes
    ``isinstance(int)`` and must not become ``"True"``.
    """
    if _isa(value, str):
        # Exact-str launder (the json6 ``str.__str__`` convention): a subclass
        # returned verbatim kept its poisoned ``encode``/``__len__`` in play
        # for every later bound read, and one self-``__str__`` encode bomb as
        # an id/name can otherwise trigger HTTP 500 both logs routes. The
        # unbound base ``__str__`` copies the carried text to an exact str. No
        # ``return None`` on failure (the audit13 recover-the-real- storage
        # rule): this gate matches through a *lying* ``__class__`` too, so a
        # genuine bytes/bytearray (or date, or int) id/name claiming ``str``
        # reached the descriptor, was rejected for its real layout, and the
        # old unconditional None silently unlisted a source whose ``b"logid"``
        # decodes perfectly — degrade at the wrong rank, the same shape logs12
        # sealed in the decode arms. Falling through lets each later arm
        # real-type-check the honest storage; a total impostor (claims str,
        # carries no renderable layout) matches none of them and still drops
        # at the tail gate.
        try:
            return str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
    if _isa(value, (bytes, bytearray)):
        # Unbound decode: ``bytes(value)`` dispatches into a subclass
        # ``__bytes__`` override, and one such bomb as an id can otherwise
        # trigger HTTP 500 both logs routes before anything was listed. Both
        # bases are tried, real layout first-come (the modules12 rule):
        # picking the base off the *claimed* ``__class__`` handed a genuine
        # bytearray lying ``bytes`` to ``bytes.decode``, and its perfectly
        # decodable id/name vanished to None — the source silently unlisted.
        for base in (bytes, bytearray):
            try:
                return base.decode(value, "utf-8", "replace")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        return None
    if _isa(value, (datetime.date, datetime.datetime)):
        # _exact_str: ``str(...)`` keeps a str-*subclass* isoformat result
        # verbatim when its ``__str__`` returns itself (the json6 self-str
        # convention), so a subclass ``__len__``/``__bool__`` bomb riding a
        # malformed date's isoformat can otherwise detonate the ``if not
        # raw_id:`` truthiness probe in _entries — 500ing both logs routes.
        try:
            return _exact_str(str(value.isoformat()))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    if _isa(value, bool) or not _isa(value, int):
        # ``_isa`` for the bool head too, not ``type(x) is bool``: a
        # ``__class__`` liar claiming bool would otherwise slip past the
        # exact-type check, match the int gate through the same lie, and
        # publish its object repr as a configured id/name.  A value that
        # claims to be bool renders like one — dropped, never "True".
        return None
    try:
        # _exact_str: ``str(x)`` returns the ``tp_str`` result *verbatim* when
        # an int-subclass ``__str__`` override hands back a str subclass, so a
        # poisoned ``__len__``/``__bool__`` riding that result can otherwise
        # detonate the ``if not raw_id:`` truthiness probe in _entries —
        # 500ing both logs routes after this catch had already passed.
        return _exact_str(str(value))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # ValueError is the >4300-digit cap; anything else is an int-subclass
        # ``__str__`` bomb — including one raising a *BaseException* subclass,
        # which can otherwise sail past the old ``except Exception`` and 500
        # both logs routes. Either way the field cannot be rendered — drop it,
        # not the page.
        return None


def _lookup_id(value) -> str | None:
    """The tail lookup key, or None when nothing listed could match it.

    A source id is only ever a dict key here — the tail is a plain file
    read, so nothing about it lands in a subprocess argv.  The
    ``require_positional`` argv gate a security sweep bolted onto
    ``tail_log`` therefore refused values that are perfectly legal ids:
    a configured ``id: 日志`` (the panel defaults to zh-CN) or ``id: my
    log`` was listed by GET /api/logs yet 400'd its own tail — on the
    Logs page and in the Services script-log fallback that feeds
    ``log_sources`` ids straight back into ``tail_log``.

    The listing scrubbed its keys through :func:`_utf8_text`, so the raw value
    is scrubbed the same way *before* the dict lookup — a lone surrogate must
    compare against the replace-encoded key it was listed under. Non-str
    callers follow the ``_config_text`` rule: a renderable int coerces
    (matching the ``"42"`` the listing publishes for ``id: 0x2A``), bool and
    over-cap ints match nothing.
    """
    if not _isa(value, str):
        value = _config_text(value)
        if value is None:
            return None
    return _utf8_text(value)


def _log_path_allowed(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError, ValueError):
        resolved = path
    return not files_svc.is_protected(path) and not files_svc.is_protected(resolved)


def _entries() -> list[tuple[Path, dict]]:
    """(raw path, published row) per usable configured source.

    The published row scrubs lone surrogates out of every field (they
    would 500 Starlette's UTF-8 encode), so the row's ``path`` text
    cannot be trusted to re-open the file: a surrogateescape name — one
    weird byte in an on-disk filename — listed as ``exists: true`` yet
    its scrubbed U+FFFD text names nothing, and the tail answered
    "(file does not exist)" for a file the listing had just stat'ed.
    The tail therefore reads through the raw ``Path`` kept here.
    """
    # Guarded cfg() (the try/except-around-cfg() union rule ups_svc / status /
    # scheduler_svc / smart_test_svc already follow): the call itself sat
    # outside any try, so a config snapshot provider that *raises* on read (a
    # dying seam or a patched loader) escaped every _mapping_get below and
    # would otherwise trigger HTTP 500 on GET /api/logs and GET /api/logs/{id}
    # at once. No config degrades to the unconfigured defaults, the same
    # answer an empty services.yaml gets. ``except BaseException``: a provider
    # raising a *BaseException* subclass (the watchdog/timeout shape) can
    # otherwise sail past the logs11 ``except Exception`` and 500 both routes
    # raw all over again.
    try:
        root = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        root = None
    # _mapping_get / unbound list reads throughout: cfg() normally hands out
    # plain parsed YAML, but a malformed cache poisoned with dict/list
    # *subclasses* passes every isinstance gate here while its ``.get`` /
    # ``__bool__`` / ``__iter__`` / ``__getitem__`` overrides raise — one such
    # bomb can otherwise trigger HTTP 500 GET /api/logs and GET /api/logs/{id}
    # together. The unbound reads keep the sane data stored underneath the
    # override.
    sources = _mapping_get(root, "log_sources")
    rows = None
    if _isa(sources, list):
        try:
            # Unbound ``list.__iter__`` doubles as the impostor gate: a lying
            # ``__class__`` property that *returns* list passes ``_isa`` yet
            # is no list at all, and the bare ``list.__len__(sources)`` can
            # otherwise raise the descriptor TypeError out of :func:`_entries`
            # — 500ing GET /api/logs and GET /api/logs/{id} together. Only a
            # real list (or subclass, its poisoned ``__iter__``/``__len__``
            # bypassed) snapshots.
            rows = list(list.__iter__(sources))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            rows = None
    if not rows:
        home = user_home()
        if home is None:
            return []
        rows = [
            {"id": "autostart", "name": "Autostart", "path": str(home / "Library/Logs/server-autostart.log")},
            {"id": "serverhub", "name": "ServerHub", "path": str(home / "Library/Logs/serverhub.err.log")},
            {"id": "ha", "name": "Home Assistant", "path": str(home / "Services/homeassistant/config/home-assistant.log")},
        ]
    out = []
    for s in rows:
        raw_path = _mapping_get(s, "path")
        if not _truthy(raw_path):
            continue
        raw_id = _config_text(_mapping_get(s, "id"))
        if not raw_id:
            continue
        if _isa(raw_path, (bytes, bytearray)):
            # A bytes path (os.listdir(b"...") malformed value) can otherwise
            # stringify to the garbage relative name ``b'/…'``; the
            # fs-encoding decode keeps the surrogateescape text that names the
            # real on-disk file. Unbound, because
            # ``os.fsdecode(bytes(raw_path))`` dispatched into a subclass
            # ``__bytes__`` override — one such bomb as a path can otherwise
            # trigger HTTP 500 both logs routes. Both bases are tried, real
            # layout first-come (the modules12 rule): picking the base off the
            # *claimed* ``__class__`` handed a genuine bytearray lying
            # ``bytes`` to ``bytes.decode``, and a source whose on-disk path
            # was perfectly decodable silently vanished from the listing —
            # degrade at the wrong rank.
            decoded = None
            for base in (bytes, bytearray):
                try:
                    decoded = base.decode(
                        raw_path,
                        sys.getfilesystemencoding(),
                        sys.getfilesystemencodeerrors(),
                    )
                    break
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
            if decoded is not None:
                raw_path = decoded
            elif not _isa(raw_path, str):
                # Claimed-bytes junk with no readable layout drops, as before.
                continue
        if _isa(raw_path, str):
            # Exact-str launder (the json6 ``str.__str__`` convention, the
            # same one ``_config_text`` gives the id/name fields): a str
            # *subclass* left the poisoned ``__str__`` in play for the bound
            # ``str(raw_path)`` below, and one whose ``__str__`` *raised*
            # anything outside the narrow catch (a plain ``KeyError`` /
            # ``LookupError`` / ``StopIteration`` malformed value, not the
            # OSError/ValueError/TypeError/RuntimeError it listed) can
            # otherwise trigger HTTP 500 GET /api/logs and GET /api/logs/{id}
            # together. The unbound base ``__str__`` reads the carried path
            # text underneath the override, so the source keeps listing and
            # tailing its real file.
            try:
                raw_path = str.__str__(raw_path)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        try:
            # _exact_str before Path(): ``str(raw_path)`` of a non-str
            # malformed returns its ``__str__`` result *verbatim* when that
            # result is a str subclass, and ``Path`` stores the raw text and
            # parses it *lazily* — so a poisoned ``__getitem__``/``replace``
            # riding the subclass would fail on later, inside
            # ``_log_path_allowed`` / ``is_file``, outside this guard, and
            # would otherwise trigger HTTP 500 on both logs routes. The
            # exact-str copy leaves nothing poisoned for pathlib to trip on.
            path_text = _exact_str(str(raw_path))
            if path_text is None:
                continue
            p = Path(os.path.expanduser(path_text))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # RuntimeError: stale HOME unset on a ``~/…`` log path.
            continue
        if not _log_path_allowed(p):
            continue
        try:
            if _stat_size is _ORIG_STAT_SIZE:
                st = p.stat()
                exists = stat.S_ISREG(st.st_mode)
                size = _finite_stat_size(st.st_size) if exists else 0
            else:
                exists = p.is_file()
                size = _stat_size(p) if exists else 0
        except (OSError, ValueError):
            exists, size = False, 0
        sid = _label_text(raw_id)
        if not sid:
            continue
        name = _config_text(_mapping_get(s, "name"))
        if not name:
            name = sid
        else:
            name = _label_text(name)
        out.append((p, {
            "id": sid,
            "name": name,
            "path": _label_text(p),
            "exists": exists,
            "size": size,
        }))
    return out


def log_sources() -> list:
    return [row for _, row in _entries()]


def _clamp_lines(raw, default: int = 200) -> int:
    if _isa(raw, bool) or raw is None:
        value = default
    else:
        try:
            # Unbound base read for int subclasses (the _stat_size rule):
            # ``int(raw)`` dispatches into a subclass ``__int__``/
            # ``__index__`` override, and one raising anything outside the old
            # narrow (TypeError, ValueError, OverflowError) catch — the
            # Services script-log fallback hands ``tail_log`` its caller's raw
            # ``lines`` — can otherwise trigger HTTP 500 the tail instead of
            # falling back to the default.
            value = int.__index__(raw) if _isa(raw, int) else int(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            value = default
    return max(10, min(value, 2000))


_ORIG_LOG_SOURCES = log_sources


def tail_log(source_id: str, lines: int = 200) -> dict:
    source_id = _lookup_id(source_id)
    if source_id is None:
        raise api_error("logs.unknown_source")
    if log_sources is _ORIG_LOG_SOURCES:
        entries = _entries()
        sources = {row["id"]: row for _, row in entries}
    else:
        entries = None
        sources = {s["id"]: s for s in log_sources()}
    if source_id not in sources:
        raise api_error("logs.unknown_source")
    meta = sources[source_id]
    name = meta.get("name") if _isa(meta.get("name"), str) else source_id
    name = _label_text(name)

    def _missing(path: Path) -> dict:
        return {"id": _label_text(source_id), "name": name, "path": _label_text(path),
                "exists": False, "size": 0, "log": "(file does not exist)", "lines": 0}

    p = None
    meta_path = meta.get("path")
    for raw, row in (entries if entries is not None else _entries()):
        if row["id"] == source_id and row["path"] == meta_path:
            p = raw
    if p is None:
        try:
            # _exact_str, same as _entries: a stubbed log_sources() can hand
            # back a path whose ``str()`` is a poisoned str subclass, and
            # Path parses its stored text lazily — outside this guard.
            p = Path(_exact_str(str(meta_path or "")) or "")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            raise api_error("logs.read_failed")
    if not _log_path_allowed(p):
        raise api_error("logs.protected")
    try:
        p = p.resolve()
    except ValueError:
        # Embedded NUL: such a path can never name an on-disk file.
        return _missing(p)
    except RuntimeError:
        # Symlink loop: ``resolve()`` signals it as RuntimeError, not OSError.
        return _missing(p)
    except OSError:
        raise api_error("logs.read_failed")
    if not _log_path_allowed(p):
        raise api_error("logs.protected")
    path_s = _label_text(p)
    try:
        is_file = p.is_file()
    except (FileNotFoundError, ValueError):
        return _missing(p)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            return _missing(p)
        raise api_error("logs.read_failed")
    if not is_file:
        return _missing(p)
    lines = _clamp_lines(lines)
    try:
        file_size = _stat_size(p)
        parts = _rows_list(tail_file_lines(p, lines))
        lines_out = []
        for row in parts:
            text = _utf8_text(row)
            try:
                leftover_repr = bool(text) and bool(_ADDR_REPR_RE.search(text))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                leftover_repr = True
            if leftover_repr:
                continue
            if not text and not _isa(row, (str, bytes, bytearray)):
                continue
            lines_out.append(text)
        try:
            joined = "\n".join(lines_out)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            joined = ""
            lines_out = []
        return {"id": _label_text(source_id), "name": name, "path": path_s,
                "exists": True, "size": file_size,
                "log": joined,
                "lines": len(lines_out)}
    except OSError:
        # Race between the is_file gate above and the open: the file was
        # rotated/unlinked (FileNotFoundError), or a non-regular node — a
        # FIFO, device, socket, directory, even a symlink loop — was swapped
        # onto the name (EINVAL/ENXIO/EISDIR/ELOOP out of ``tail_file_lines``,
        # which refuses to read anything that is not a regular file). A fresh
        # disk probe on the failure path (the vanished-CLI rule) decides the
        # answer: a name that no longer holds a regular file gets the same
        # missing-200 the listing gives, not a 500 blaming the server for
        # logrotate (or a stale FIFO) doing its thing. While the probe still
        # sees a real file — ghost ENOENT, EACCES, or O_NOFOLLOW refusing a
        # symlink swapped over the resolved name — read_failed stands.
        try:
            still_there = p.is_file()
        except (OSError, ValueError):
            still_there = False
        if not still_there:
            return _missing(p)
        raise api_error("logs.read_failed")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A read-path bomb raising a *BaseException* subclass can otherwise
        # sail past the ``except Exception`` here and escape the route raw
        # instead of taking the coded read_failed answer.
        raise api_error("logs.read_failed")
