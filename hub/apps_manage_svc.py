"""Unified application management: Docker stacks, native (brew/system), VMs.

Provides inventory + detail (ports/network/data paths/logs) + actions
(start/stop/restart/uninstall) for the Apps console.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
from pathlib import Path

from fastapi import HTTPException

from hub import cli_args
from hub.config import cfg
from hub.docker_cli import (
    _jsonable, cli_on_disk, docker, engine_up, inspect_object,
    looks_cli_vanished, looks_engine_down,
)
from hub.errors import api_error, exc_detail, soft_fail
from hub.host_address import host_ip, url_host
from hub.paths import DOCKER, user_home
from hub.util import cached_snapshot, fan_out, read_bytes_capped, run_capped, sh, strftime_now, tail_file_lines

#: Real control flow must keep propagating even through the bomb guards
#: (the modules12/jobs13 convention): swallowing a Ctrl-C or an interpreter
#: shutdown to save one JSON field would turn the sanitizer into a hang.
#: Everything else BaseException-shaped that a leftover raises out of its
#: own hooks is a bomb like any other — the apps12 sweep sealed the rc/shape
#: family, but every guard in this module stopped at ``except Exception``,
#: so a leftover whose hooks raise a *BaseException* subclass (the
#: watchdog/timeout shape the modules12/logs12/jobs13 sweeps sealed on
#: their own surfaces) sailed past every catch at once and 500'd the four
#: Apps managed routes raw.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never Apps-page data (the
#: audit14/modules14/bookmarks rule).  Only the free-text *coercion* arms of
#: ``_utf8_text`` / ``_field_text`` are scrubbed with it; real str/bytes
#: storage is data — a docker log line may legitimately contain the pattern —
#: and stays verbatim.
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")


def _isa(value, kinds) -> bool:
    """``isinstance`` that survives a leftover ``__class__``-property bomb.

    ``isinstance`` consults ``value.__class__`` when the exact-type check
    misses, so a cross-module leftover whose ``__class__`` is a *raising
    property* detonated the bare type gates themselves — planted as an
    autostart-toggle / ``vm_action`` / uninstall result it blew
    ``_safe_payload``'s dict gate (a raw 500 on POST /api/apps/managed/action
    one line past the apps8 seam), planted as a ``config.override`` return or
    override *value* it raised out of ``_launchd_apps`` (a 500 on
    GET /api/apps/managed/detail?id=launchd:* and a wiped launchd section),
    and planted as a listing row it raised out of ``_clean_rows`` and wiped
    the row's whole section from GET /api/apps/managed.  A real subclass
    still matches through the C-level type check; only a value that cannot
    answer what it is takes the non-matching branch (the docker_cli /
    storage_svc rule).

    ``except BaseException``: the apps8 guard stopped at ``Exception``, so a
    leftover whose ``__class__`` property raises a *BaseException* subclass
    sailed past this catch — the gate every sanitizer arm in this module
    stands on — and past every sibling ``except Exception`` up the stack
    (``_collect`` included), a raw 500 on all four Apps managed routes.
    Only genuine control flow keeps propagating.
    """
    try:
        return isinstance(value, kinds)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _decode_bytes(value):
    """Unbound base decode: a leftover subclass ``.decode`` bomb cannot 500.

    Both bases are tried, real layout first-come (the jobs13/modules12
    decode rule): the old arm picked the base off the *claimed*
    ``__class__`` (``bytes if _isa(value, bytes)``), so a genuine
    ``bytearray`` whose ``__class__`` lied ``bytes`` was handed to
    ``bytes.decode``, rejected by the descriptor, and its perfectly
    decodable content fell through to the ``str()`` scrub — a
    ``bytearray(b'…')`` repr in a ports/name field instead of the honest
    text.  Returns ``None`` for a total impostor (real type is neither
    base); the caller degrades it like any other junk leftover.
    """
    for base in (bytes, bytearray):
        try:
            return base.decode(value, "utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return None


def _jsonable_safe(value):
    """``docker_cli._jsonable``, fenced: its own guards stop at ``Exception``.

    The launder is another module's funnel and every net inside it is
    Exception-shaped, so one nested leftover whose hooks raise a
    *BaseException* subclass detonated the launder itself — out of
    ``_clean_rows`` (wiping a whole inventory section via _collect's
    fallback) and out of ``_safe_payload`` (a raw 500 on the detail, logs
    and action routes *after* the work had already run).  A bombed value
    reads as unlaunderable (``None``); the caller degrades it at its own
    rank — a listing row costs itself, a payload falls to the per-field
    salvage in ``_safe_payload``.
    """
    try:
        return _jsonable(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _rc_int(rc) -> int:
    """Exact exit status for the ``==`` probes; a bomb reads as failure.

    ``actions.run_action`` is another module's return, and an rc-*subclass*
    whose ``__eq__`` raises used to detonate the bare ``rc == 0`` probe —
    the apps8 seam absorbed it into a bare ``ok: false``, but the action's
    own output text was lost with it.  ``-255`` is no honest exit status,
    so a bomb keeps the failure branch (the storage_svc/ups_svc rule).

    ``except BaseException``: the bare ``isinstance`` gates inside the try
    read a raising ``__class__`` property, and an rc whose property raises
    a *BaseException* subclass sailed past the apps11/apps12 catch — out
    of ``_run_capped_pair`` (no outer net) and past ``_compose_cmd``'s
    Exception-only seam, a raw 500 on the compose logs and action routes.
    """
    try:
        if type(rc) is bool:
            return int(rc)
        if _isa(rc, int):
            return int.__index__(rc)
        return int(rc)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return -255


def _user_home() -> Path | None:
    """``paths.user_home``, fenced: this module does not own the provider.

    ``user_home`` names only the typed ``Path.home()`` failures (OSError /
    RuntimeError / ValueError), so a leftover provider raising anything
    else — a *BaseException* subclass included — sailed through the bare
    reads in ``_native_detail`` and ``_native_logs``, where no seam stands
    behind ``detail()`` / ``logs()``: a raw 500 on
    GET /api/apps/managed/detail?id=native:* and
    GET /api/apps/managed/logs?id=native:* (the host-ip provider twin).
    ``type``-based gate on the answer: a junk home that is not really a
    Path would detonate the bare ``home / "…"`` joins one line later.
    Every caller already owns the ``None`` degrade.
    """
    try:
        home = user_home()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    return home if issubclass(type(home), Path) else None


def _default_services_root() -> Path:
    """Services tree under ``~/Services``.  ``Path.home()`` leftover must not 500 import."""
    home = _user_home()
    return (home / "Services") if home is not None else Path("/var/empty/serverhub-services")


SERVICES_ROOT = _default_services_root()
#: Leftover multi-MB LaunchAgent plist used to OOM GET /api/apps/managed.
_PLIST_CAP = 256 * 1024


def _plist_dict(path: Path) -> dict | None:
    try:
        # read_bytes_capped, not a bare open(): a plain open of a leftover FIFO
        # occupying ``*.plist`` parks until a writer appears, which hung
        # GET /api/apps/managed (and detail/logs via _launchd_apps) forever.
        # The capped reader opens O_NONBLOCK, refuses non-regular files with
        # the OSError this except already turns into "no plist", and keeps the
        # oversize cap as OSError(EFBIG).
        raw = read_bytes_capped(path, _PLIST_CAP)
    except OSError:
        return None
    try:
        data = plistlib.loads(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    return data if _isa(data, dict) else None


def _utf8_text(value) -> str:
    """Drop leftover lone surrogates so Starlette's UTF-8 encode cannot 500."""
    # _isa + unbound decode: a ``__class__``-property bomb used to detonate
    # the bytes gate itself, and a bytes-subclass ``.decode`` bomb rode the
    # old bound call (planted as an override value it raised out of
    # ``_launchd_apps`` — a 500 on the launchd detail route and a wiped
    # launchd section).  ``_decode_bytes`` answers ``None`` for a *lying*
    # ``__class__`` (claims bytes, is not): the value falls to the scrub
    # below like any other junk leftover (docker_cli twin).
    if _isa(value, (bytes, bytearray)):
        decoded = _decode_bytes(value)
        if decoded is not None:
            return decoded
    # Real layout, not the claimed one: ``type(value)`` never consults a
    # lying ``__class__`` property, so the coercion probes below cannot be
    # steered.  Genuine str storage (subclasses included) is *data* and
    # skips the probe and the belt.
    real_str = issubclass(type(value), str)
    if not real_str:
        # Only a type that renders *itself* may coerce.  This free-text arm
        # ran ``str()`` on any leftover shape, and for a type that never
        # overrode ``__str__``/``__repr__`` the answer is the default
        # ``object.__repr__`` — ``<X object at 0x7f...>``, a raw heap
        # address — which a junk config-override field (name/port/group/url)
        # carried verbatim onto GET /api/apps/managed and its launchd
        # detail, and a junk cloudflared ``active_tunnel`` carried into the
        # native detail's status text (the audit14/modules14 slot-probe
        # rule, sealed on those surfaces but never here).  The probe reads
        # the slots off the real type, so a flickering ``__class__``
        # property cannot swap them out and no instance hook ever runs.
        try:
            cls = type(value)
            if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
                return ""
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    try:
        text = str(value)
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
        # A ``__str__`` bomb raising a *BaseException* subclass used to
        # sail past the ``except Exception`` here and 500 the Apps routes
        # at value, field and status-text rank.
        return ""
    if not real_str and _ADDR_REPR_RE.search(text):
        # Belt for what the slot probe cannot see: a function / bound-method
        # leftover (a C-level ``__repr__`` override) and a custom ``__str__``
        # whose *rendering* embeds a default repr still answered an address.
        # Only this coercion arm is scrubbed — real str/bytes storage above
        # is data and stays verbatim.
        return ""
    # Unbound base encode — ``str()`` of a str subclass whose ``__str__``
    # returns self keeps the subclass, so a bound ``.encode`` bomb could
    # still fire here (the modules5 unbound convention, like docker_cli).
    try:
        return str.encode(text, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A lying-``__class__`` str impostor reaches here as a non-str; junk.
        return ""


def _mapping_get(mapping, key, default=None):
    """Field read that a dict-subclass ``.get`` bomb cannot 500.

    The ups_svc convention: ``_isa(x, dict)`` passes an odd subclass
    whose ``get`` raises, and one such ``list_containers()`` /
    ``list_all_vms()`` payload used to raise out of ``_container_rows`` /
    ``_vm_detail`` and 500 the Apps detail, logs and autostart-action
    routes.  ``dict.get`` reads the real storage underneath the override,
    so a subclass that only poisoned its method keeps its sane data.

    _isa, not a bare isinstance: a mapping whose ``__class__`` is a raising
    property used to detonate the gate itself.  The try around the unbound
    read: even ``dict.get`` runs the *stored keys'* own ``__eq__`` during
    the hash probe, so a leftover str-subclass key whose hash shadows the
    real key (a hash-war ``name``/``port`` in a torn services.yaml
    override) used to raise out of ``_launchd_apps`` — a 500 on the
    launchd detail route and a wiped launchd section.  Only the shadowed
    field degrades to its default (the storage_svc rule).

    ``except BaseException``: a shadow key whose ``__eq__`` raises a
    *BaseException* subclass sailed past the apps9 catch and up through
    every Exception-only seam above it — the same hash-probe detonation,
    one exception rank over.
    """
    if not _isa(mapping, dict):
        return default
    try:
        return dict.get(mapping, key, default)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return default


def _truthy(value) -> bool:
    """``bool(value)`` that survives a leftover ``__bool__`` bomb (jobs).

    ``except BaseException``: a ``__bool__`` bomb raising a *BaseException*
    subclass (an engine-probe leftover riding into ``inventory``'s
    ``engine_up`` flag, a toggle result's ``ok``) sailed past the old
    catch — a raw 500 on GET /api/apps/managed itself.
    """
    try:
        return bool(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _run_capped_pair(argv, *, cwd, timeout, env, cap):
    """``run_capped``'s ``(rc, text)``, fail-closed for a leftover shape.

    ``_compose_cmd`` unpacked the return bare and probed the rc bare
    (``rc == -1`` / ``rc != 0`` / ``rc == 0``): a leftover 3-tuple blew the
    unpack with ValueError and an rc-subclass whose ``__eq__``/``__ne__``
    raises detonated the probes — the try around the runner absorbed both
    into ``ok: false``, but the compose output already in hand was folded
    into the bomb's own message with it (the apps11 ``run_action`` story,
    one seam over).  A *raising* run_capped still propagates to the
    caller's except and keeps its honest failure text; only a junk shape
    reads as the ``-255`` no-exit-status failure with no output (the
    ``_sh_triple`` convention).
    """
    ret = run_capped(argv, cwd=cwd, timeout=timeout, env=env, cap=cap)
    # ``except BaseException``: a sequence subclass whose ``__iter__``
    # raises a *BaseException* subclass blew the unpack past the apps12
    # catch — and past ``_compose_cmd``'s Exception-only seam behind it.
    try:
        rc, msg = ret
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return -255, ""
    return _rc_int(rc), msg


def _sh_triple(argv, timeout):
    """``sh()``'s ``(rc, out, err)``, fail-closed for a leftover shape.

    The launchctl-print branch of ``_native_logs`` unpacked the return
    bare: a leftover 2-tuple blew the unpack with ValueError and a
    sequence-subclass whose ``__iter__`` raises detonated it outright —
    both raw 500s on GET /api/apps/managed/logs?id=native:* where a
    *raising* spawn already degrades to "no logs".  ``-255`` is no honest
    exit status (the _rc_int convention), so junk reads as failure.

    ``except BaseException``: a sequence subclass whose ``__iter__`` raises
    a *BaseException* subclass blew the unpack past the apps11 catch — a
    raw 500 on GET /api/apps/managed/logs?id=native:* with no seam behind.
    """
    try:
        rc, out, err = sh(argv, timeout=timeout)
        return rc, out, err
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return -255, "", ""


def _clean_rows(raw) -> list[dict]:
    """Laundered dict rows from another service's list payload.

    ``_jsonable`` copies a dict subclass through the C-level storage and
    scrubs every nested value, so a leftover ``.get``/``items``/``__bool__``
    /``__eq__`` bomb — or a >4300-digit int, a lone surrogate, raw bytes —
    in one row cannot raise out of the loops (or Starlette's encoder)
    downstream.  ``list.__iter__`` walks the real storage of a list
    subclass whose own ``__iter__`` raises (the modules convention).  A
    row that is not a dict at all costs itself, never its siblings.

    _isa on the list gate and on every row gate: a listing (or one row)
    whose ``__class__`` is a *raising property* used to detonate the bare
    isinstance itself — one poisoned row raised out of this loop and wiped
    its whole section (docker / native / vm) from GET /api/apps/managed via
    _collect's fallback, exactly the row-wipe this launderer exists to stop.

    ``_jsonable_safe``, not a bare ``_jsonable``: the launder's own nets
    stop at ``Exception``, so one nested value whose hooks raise a
    *BaseException* subclass detonated the launder itself and wiped the
    row's whole section the same way.  The bombed row costs itself only.
    """
    if not _isa(raw, list):
        return []
    out: list[dict] = []
    for row in list.__iter__(raw):
        cleaned = _jsonable_safe(row) if _isa(row, dict) else None
        if _isa(cleaned, dict):
            out.append(cleaned)
    return out


def _as_text(value) -> str:
    # _isa on every gate: a ``__class__``-property bomb used to detonate the
    # first isinstance below.  Unbound decode: a bytes-subclass ``.decode``
    # bomb rode the old bound call; a lying ``__class__`` (claims bytes, is
    # not) reads as ``None`` from the both-bases decode and falls to the
    # str() scrub.
    if _isa(value, (bytes, bytearray)):
        decoded = _decode_bytes(value)
        if decoded is not None:
            return decoded
    if _isa(value, str):
        return _utf8_text(value)
    if _isa(value, float):
        # Base coercion to an exact float first: a float-subclass ``__ne__``
        # bomb used to detonate the bare ``value != value`` NaN probe.
        try:
            probe = float.__float__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A *lying* ``__class__`` steered honest storage into this arm
            # and the descriptor's refusal used to throw it away as "" (the
            # files16/notify13 wrong-rank shape): a genuine int port whose
            # ``__class__`` lied float rendered empty although its real
            # layout answers.  Fall through to the scrub, which coerces off
            # the real type.
            probe = None
        if probe is not None and (probe != probe or probe in (float("inf"), float("-inf"))):
            return ""
    if value is None:
        return ""
    try:
        # RecursionError on leftover ``str(e)`` is handled inside ``_utf8_text``.
        # Calling ``str(value)`` here used to skip that and return "".
        return _utf8_text(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


def _field_text(value, fallback: str = "") -> str:
    """JSON-safe leftover YAML field (``.inf`` / dates / ``!!binary`` / ``!!set`` / ``\\ud800``).

    _isa on every rank gate: an override value whose ``__class__`` is a
    raising property used to detonate the *first* isinstance below — a raw
    500 on GET /api/apps/managed/detail?id=launchd:* and a wiped launchd
    section, one step ahead of every scrub this helper carries.  A lying
    ``__class__`` bool impostor reads as junk (fallback), not as a value.
    """
    if value is None or _isa(value, bool):
        return fallback
    if _isa(value, float):
        # Base coercion to an exact float first: a float-subclass ``__eq__``
        # / ``__ne__`` bomb (a poisoned override ``port``) used to detonate
        # the bare NaN/inf probes below (the docker_cli._jsonable rule).
        try:
            probe = float.__float__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # The descriptor refused the real layout, so the claim was a
            # lie — the old ``return fallback`` here threw honest storage
            # away at the wrong rank (a genuine override ``port: 8080``
            # whose ``__class__`` lied float rendered as the fallback).
            # ``isinstance`` checks the real MRO *first*, so falling
            # through lets the arm the real storage matches render it
            # (the modules14/files16 wrong-rank rule).
            probe = None
        if probe is not None:
            if probe != probe or probe in (float("inf"), float("-inf")):
                return fallback
            return str(probe)
    if _isa(value, int):
        # A YAML hex/octal leftover dodges the int(str) digit cap, so an
        # override ``port: 0xfff…`` arrives as a >4300-digit int whose str()
        # is ValueError — it used to escape this helper and 500
        # GET /api/apps/managed/detail (and cost inventory whole sections).
        # int.__index__ first: an int-subclass ``__str__`` bomb used to
        # raise past the ValueError catch the digit cap already has.
        try:
            coerced = int.__index__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A lying ``__class__`` claiming int: real storage recovers in
            # the arm it genuinely matches below.
            coerced = None
        if coerced is not None:
            try:
                return str(coerced)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # The >4300-digit cap on honest int storage: junk, fallback.
                return fallback
    if _isa(value, str) and issubclass(type(value), str):
        # The real-layout check keeps the wrong-rank door shut both ways: a
        # genuine container claiming str used to render its repr blob here,
        # and a junk object claiming str rode ``_utf8_text``'s old bare
        # ``str()`` out as its ``object.__repr__`` heap address.  Liars fall
        # through to the arm (or the scrubbed coercion) their real storage
        # answers.
        return _utf8_text(value)
    if _isa(value, (bytes, bytearray)):
        # Unbound both-bases decode: a bytes-subclass ``.decode`` bomb in an
        # override field used to fire the old bound call; a lying
        # ``__class__`` reads as ``None`` and falls through to the arm the
        # real storage matches.
        decoded = _decode_bytes(value)
        if decoded is not None:
            return decoded
    if _isa(value, (dict, list, tuple, set, frozenset)) and issubclass(
        type(value), (dict, list, tuple, set, frozenset)
    ):
        return fallback
    try:
        iso = getattr(value, "isoformat", None)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A ``__getattr__`` bomb raising something besides AttributeError
        # escapes getattr's default (the docker_cli._jsonable rule).
        iso = None
    if callable(iso):
        try:
            text = iso()
            return _utf8_text(text) if _isa(text, str) and text else fallback
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return fallback
    # Through the scrubbed coercion arm, not bare ``str(value)``: the old
    # exact-str result of ``str()`` rode ``_utf8_text``'s verbatim data
    # branch, so a plain-object override value rendered its
    # ``object.__repr__`` — a raw heap address — as a name/port/group field
    # on GET /api/apps/managed (the audit14 ``str(k)`` shape).  A value that
    # coerces to nothing keeps the fallback.
    text = _utf8_text(value)
    return text if text else fallback


def _optional_text(value) -> str | None:
    text = _field_text(value, "")
    return text or None


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _scrub_utf8(value, depth: int = 0):
    if depth > 32:
        return None
    if _isa(value, str):
        return _utf8_text(value)
    if _isa(value, dict):
        out = {}
        for k, v in value.items():
            try:
                key = k if _isa(k, str) else str(k)
                key = _utf8_text(key)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
            out[key] = _scrub_utf8(v, depth + 1)
        return out
    if _isa(value, list):
        return [_scrub_utf8(v, depth + 1) for v in value]
    return value


def _salvage_dict(payload) -> dict | None:
    """Per-field salvage when one BaseException-shaped bomb blows the launder.

    ``_jsonable`` walks the whole payload eagerly and its own nets stop at
    ``Exception``, so one nested leftover whose hooks raise a
    *BaseException* subclass used to cost the entire response — a raw 500
    on the detail, logs and action routes after the work had already run,
    even though every sibling field was sane.  Read each top-level entry
    off the real dict storage and launder it alone: the bombed field
    degrades to ``null``, its siblings keep answering.  ``dict.items``
    itself rejects a lying-``__class__`` impostor (real type is not a
    dict) with a TypeError — ``None`` keeps the old unlaunderable-shape
    contract for the caller.
    """
    try:
        items = list(dict.items(payload))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    out = {}
    for entry in items:
        try:
            k, v = entry
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        # _utf8_text never raises (post-widening) and answers an exact str,
        # so inserting the key cannot dispatch into a leftover __hash__/__eq__.
        out[_utf8_text(k)] = _jsonable_safe(v)
    return out


def _safe_payload(payload):
    """Starlette encodes with allow_nan=False; leftover inf/bytes/dates/``\\ud800`` 500 the Apps page.

    _isa, not a bare isinstance: an action result whose ``__class__`` is a
    raising property used to detonate this very gate — a raw 500 on
    POST /api/apps/managed/action one line past the apps8 collaborator
    seam, after the action had already run.  A payload that cannot be
    laundered into a dict (a lying-``__class__`` dict impostor drops out of
    ``_jsonable``'s ``dict()`` copy) is handed back as-is: ``action()`` /
    ``_native_logs`` own the answer for an unusable shape.

    ``_jsonable_safe`` + ``_salvage_dict``: a genuine dict whose one nested
    value raises a *BaseException* subclass out of the Exception-guarded
    launder used to 500 the route raw; now the bombed field costs itself
    (``null``) and the siblings render.  Only a real impostor still takes
    the hand-back-as-is branch.
    """
    if not _isa(payload, dict):
        return payload
    cleaned = _jsonable_safe(payload)
    if not _isa(cleaned, dict):
        cleaned = _salvage_dict(payload)
    if not _isa(cleaned, dict):
        return payload
    return _scrub_utf8(cleaned)
#: Apps page polls every 15s. An 8s snapshot missed on every sit tick
#: (~940ms rebuild). 22s lets the 15s poll hit; brew_cache._TTL must stay
#: strictly longer so inventory rebuilds do not re-run brew services list.
_INV_TTL = 22.0


def invalidate_inventory() -> None:
    """Drop the app inventory snapshot so the next read reflects a change.

    Public because the app store installs and uninstalls without going through
    :func:`action`, and it has to be able to say "this list is stale now".  It
    used to reach in and assign ``_inv_cache["t"] = 0`` from native_catalog,
    wrapped in ``except Exception: pass`` -- so renaming this cache would have
    turned invalidation into a silent no-op and left an uninstalled app showing
    as installed.  The cache now lives inside the ``cached_snapshot`` decorator,
    which is another reason to go through this function rather than the dict.
    """
    inventory.invalidate()


def _host_ip() -> str:
    """``host_address.host_ip``, fenced: this module does not own the provider.

    ``host_address``'s own nets stop at ``except Exception``, so a leftover
    riding its config seam (``cfg()``) that raises a *BaseException*
    subclass sailed out of ``host_ip()`` raw — and ``_docker_detail`` /
    ``_native_detail`` / ``_vm_detail`` read this helper bare with no seam
    behind ``detail()``: a raw 500 on GET /api/apps/managed/detail for all
    three kinds, where the inventory's ``_collect`` fallback already
    absorbed the same bomb.  ``_as_text`` on the answer: a junk *return*
    (a ``__str__`` bomb, a default-repr object) used to ride the bare
    f-string URL builders as its heap-address repr.  An unusable provider
    costs the address fields only, never the route.
    """
    try:
        value = host_ip()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    return _as_text(value)


# ─── Docker stacks ───────────────────────────────────────────────────────────

def _docker_stacks() -> list[dict]:
    items = []
    try:
        from hub import containers_svc
        # _clean_rows: one hostile row (subclass ``.get``/``__bool__`` bomb,
        # huge int, surrogate) used to raise out of this loop and cost the
        # whole docker section of the Apps page via _collect's fallback.
        stacks = _clean_rows(containers_svc.list_stacks())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        stacks = []
    # map stack path → containers via compose project label or cwd
    containers = []
    try:
        from hub import containers_svc
        containers = _container_rows(
            containers_svc.list_containers(with_stats=False)
        )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass

    for s in stacks:
        sid = s.get("id") if _isa(s.get("id"), str) else ""
        raw_path = s.get("path") if _isa(s.get("path"), str) else ""
        if not sid:
            try:
                sid = Path(raw_path).name
            except (OSError, ValueError, TypeError):
                continue
        if not sid:
            continue
        path = raw_path or str(SERVICES_ROOT / sid)
        compose_file = s.get("compose_file")
        if not _isa(compose_file, str) or not compose_file:
            compose_file = "docker-compose.yml"
        try:
            compose = Path(path) / compose_file
        except (OSError, ValueError, TypeError):
            continue
        # match containers by compose project name or name prefix
        related = []
        running_names = s.get("running_containers")
        if not _isa(running_names, list):
            running_names = []
        for c in containers:
            if not _isa(c, dict):
                continue
            proj = str(c.get("project") or "")
            cid = str(c.get("id") or "")
            if proj == sid or cid == sid or cid in running_names or c.get("id") in running_names:
                related.append(c)
        # use stack's own list when project labels missing
        if not related and running_names:
            by_id = {}
            for c in containers:
                if not _isa(c, dict):
                    continue
                ident = c.get("id")
                if _isa(ident, bool) or not _isa(ident, (str, int)):
                    continue
                by_id[ident] = c
                by_id[str(ident)] = c
            for n in running_names:
                if _isa(n, bool) or not _isa(n, (str, int)):
                    continue
                if n in by_id:
                    related.append(by_id[n])
        n_running = sum(1 for c in related if c.get("state") == "ok" or c.get("raw_state") == "running")
        st = s.get("status") or ("ok" if n_running else "down")
        ports = []
        for c in related:
            p = c.get("ports") or ""
            if p:
                ports.append(str(p))
        # stack autostart: any related container has restart policy
        auto_n = sum(1 for c in related if c.get("autostart"))
        url = _url_from_docker_ports(ports) or _url_from_known_stack(sid)
        acts = _docker_actions(n_running, len(related), bool(s.get("compose_path") or _exists(compose)))
        if url and "open" not in acts:
            acts = list(acts) + ["open"]
        n_known = len(related) or len(running_names)
        items.append({
            "id": f"docker:{sid}",
            "source_id": sid,
            "kind": "docker",
            "name": _field_text(s.get("name"), sid) or sid,
            "state": "ok" if n_running or st == "ok" else ("warn" if related else "down"),
            "status_text": (
                f"{n_running}/{n_known} containers running"
                if n_known
                else (_field_text(st, "down") or "down")
            ),
            "path": path,
            "compose_file": _optional_text(s.get("compose_path")) or (
                str(compose) if _exists(compose) else None
            ),
            "installed": True,
            "ports_summary": " · ".join(ports[:4]) if ports else "",
            "container_count": n_known,
            "running_count": n_running,
            "autostart": auto_n > 0,
            "autostart_detail": f"{auto_n}/{len(related)} containers autostart" if related else None,
            "actions": acts,
            "category": "docker",
            "url": url,
        })
    # orphan compose dirs under Services with docker-compose.yml not in stacks
    try:
        known = {s.get("id") for s in stacks if _isa(s, dict)}
        if _is_dir(SERVICES_ROOT):
            for d in sorted(SERVICES_ROOT.iterdir()):
                if not _is_dir(d) or d.name in known:
                    continue
                if _exists(d / "docker-compose.yml") or _exists(d / "compose.yml"):
                    items.append({
                        "id": f"docker:{d.name}",
                        "source_id": d.name,
                        "kind": "docker",
                        "name": d.name,
                        "state": "down",
                        "status_text": "compose directory (not registered)",
                        "path": str(d),
                        "compose_file": str(d / "docker-compose.yml") if _exists(d / "docker-compose.yml") else str(d / "compose.yml"),
                        "installed": True,
                        "ports_summary": "",
                        "container_count": 0,
                        "running_count": 0,
                        "actions": ["start", "uninstall", "logs", "detail"],
                        "category": "docker",
                        "url": None,
                    })
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    return items


def _docker_actions(running: int, total: int, has_compose: bool) -> list[str]:
    acts = ["detail", "logs", "autostart"]
    if has_compose:
        if running:
            acts += ["stop", "restart"]
        else:
            acts += ["start"]
        acts += ["update", "uninstall"]
    return acts


def _url_from_docker_ports(port_strs: list[str]) -> str | None:
    """Parse '0.0.0.0:4000->4000/tcp' → http://host:4000"""
    host = url_host(_host_ip())
    for raw in port_strs:
        ps = raw if _isa(raw, str) else (str(raw) if raw not in (None, "") else "")
        if not ps:
            continue
        # 0.0.0.0:4000->4000/tcp  or  [::]:8123->8123/tcp
        m = re.search(r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]):(\d+)->", ps)
        if not m:
            m = re.search(r":(\d+)->", ps)
        if m:
            port = m.group(1)
            if port in ("1883", "5432", "6379", "3306", "5672", "9092"):
                continue  # no browser UI
            return f"http://{host}:{port}"
    return None


def _url_from_known_stack(sid: str) -> str | None:
    host = url_host(_host_ip())
    known = {
        "teslamate": f"http://{host}:4000",
        "music-assistant": f"http://{host}:8095",
        "homeassistant": f"http://{host}:8123",
        "jellyfin": f"http://{host}:8096",
        "immich": f"http://{host}:2283",
        "portainer": f"http://{host}:9000",
        "uptime-kuma": f"http://{host}:3001",
        "navidrome": f"http://{host}:4533",
        "grafana": f"http://{host}:3000",
        "filebrowser": f"http://{host}:8125",
        "vaultwarden": f"http://{host}:8222",
        "nextcloud": f"http://{host}:8084",
        "paperless-ngx": f"http://{host}:8010",
        "qbittorrent": f"http://{host}:8081",
        "code-server": f"http://{host}:8443",
        "duplicati": f"http://{host}:8200",
        "ntfy": f"http://{host}:2586",
        "dozzle": f"http://{host}:8888",
        "homepage": f"http://{host}:3002",
        "homarr": f"http://{host}:7575",
        "glance": f"http://{host}:8087",
        "dockge": f"http://{host}:5001",
        "stirling-pdf": f"http://{host}:8082",
        "it-tools": f"http://{host}:8083",
        "gitea": f"http://{host}:3000",
        "syncthing": f"http://{host}:8384",
        "wg-easy": f"http://{host}:51821",
        "nginx-proxy-manager": f"http://{host}:81",
        "ubuntu-vnc": f"http://{host}:6080",
        "webtop": f"http://{host}:3000",
        "minio": f"http://{host}:9001",
        "adguard-home": f"http://{host}:3000",
    }
    key = (sid or "").lower()
    return known.get(sid) or known.get(key)


def _compose_cmd(compose_path: str, *args: str, timeout: int = 180) -> dict:
    if not DOCKER or not _exists(Path(DOCKER)):
        return soft_fail("services.docker_unavailable")
    p = Path(compose_path)
    if not _exists(p):
        return soft_fail("compose.file_missing", path=str(p))
    try:
        # _run_capped_pair, not a bare unpack: a leftover runner shape (a
        # wrong-arity tuple, an rc-subclass ``__eq__``/``__ne__`` bomb) used
        # to detonate the unpack or the rc probes below — absorbed by this
        # try into ``ok: false``, but with the compose output text lost.
        rc, msg = _run_capped_pair(
            [DOCKER, "compose", "-f", str(p), *args],
            cwd=str(p.parent),
            timeout=timeout,
            env=dict(os.environ),
            cap=4000,
        )
        text = (_as_text(msg) or f"exit {rc}").strip()
        unreachable = looks_engine_down(text) or (
            # The DOCKER binary vanished between the _exists() gate above and
            # this spawn: run_capped's exact ``(-1, "not found")`` sentinel,
            # which used to fall through as an uncoded ``ok: false`` the SPA
            # cannot translate.  The sentinel is any FileNotFoundError spawn
            # — a stack directory (the compose cwd) deleted between the
            # _exists(p) gate and the spawn raises identically — so the
            # binary must be confirmed gone from disk before it reads as a
            # vanished CLI (the compose_svc / actions convention): with the
            # CLI still present and the engine merely off, the coded 503
            # pointed the operator at the wrong remedy.
            rc == -1 and looks_cli_vanished(text) and not cli_on_disk()
        )
        if rc != 0 and unreachable and not engine_up(force=True):
            # Every Apps-page compose action (up/stop/restart/pull/logs) used
            # to hand the raw untranslated daemon stderr back as ok:false,
            # pointing away from the real remedy (start the engine).  Same
            # convention as network_svc._classify_docker_failure, kept as the
            # coded soft-fail because this helper's contract is a dict the SPA
            # renders.  The probe is *forced*: the memoised answer has a 5s
            # TTL and the seconds right after the engine stops are when a
            # stale "up" would misclassify this.  A failure while the engine
            # really is up keeps the daemon's message -- it is then the truth.
            return soft_fail("container.engine_down")
        return {"ok": rc == 0, "message": text}
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        # A runner raising a *BaseException* subclass used to sail past the
        # apps8 Exception-only seam — a raw 500 on the compose logs and
        # action routes.  Same contract: the honest failure text answers.
        return {"ok": False, "message": _as_text(e)}


def _container_log(lines: int):
    """A tail-reader for one container, bound to *lines*.  Never raises.

    Returns the same "stdout or stderr, last 4000 chars" body the serial version
    produced, so a failing container still contributes its error text rather
    than removing its section from the document.
    """
    def read(name: str) -> str:
        if not cli_args.is_safe_positional(name):
            return ""
        try:
            _, out, err = docker("logs", "--tail", str(lines), name, timeout=30)
        except _CONTROL_FLOW:
            raise
        except BaseException as exc:  # noqa: BLE001 - one container must not lose the rest
            # leftover ``str(exc)`` RecursionError / ``\\ud800`` used to 500 GET /api/apps.
            return _as_text(exc)[-4000:]
        return _as_text(out or err)[-4000:]

    return read


def _inspect(name: str) -> tuple[int, str]:
    """``(rc, stdout)`` for one container inspect.  Never raises.

    ``fan_out`` re-raises on iteration, so an exception here would lose every
    container's detail rather than one container's.  A non-zero rc is already a
    case the caller handles by falling back to the list fields.
    """
    if not cli_args.is_safe_positional(name):
        return 1, ""
    try:
        rc, out, _ = docker("inspect", name, timeout=15)
        return rc, out
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return 1, ""


def _container_rows(payload) -> list:
    """``list_containers()`` rows, laundered, or [] for the wrong shape.

    A list leftover (or ``containers: 5``) used to raise on ``.get`` /
    ``for c in 5`` and 500 the Apps detail and logs pages.  _mapping_get +
    _clean_rows: a dict-subclass payload whose ``.get`` bombs, a
    list-subclass ``containers`` whose ``__iter__`` bombs, and per-row
    subclass ``.get`` / value ``__bool__``/``__eq__`` bombs all still
    500'd GET /api/apps/managed/detail, GET /api/apps/managed/logs and
    the POST /api/apps/managed/action autostart branch after that.
    """
    return _clean_rows(_mapping_get(payload, "containers"))


def _docker_detail(source_id: str) -> dict:
    from hub import containers_svc
    path = str(SERVICES_ROOT / source_id)
    compose = Path(path) / "docker-compose.yml"
    if not _exists(compose):
        compose = Path(path) / "compose.yml"
    try:
        containers = _container_rows(containers_svc.list_containers(with_stats=False))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # list_containers itself can raise (a hostile cached row KeyErrors
        # its own aggregation, or the engine backend is unreachable); that
        # must cost the containers section of the detail page, never the
        # route — _docker_stacks already absorbs this same call.
        containers = []
    related = []
    for c in containers:
        if not _isa(c, dict):
            continue
        proj = str(c.get("project") or "")
        cid = str(c.get("id") or c.get("name") or "")
        # A numeric inspect Id used to reach startswith as an int and 500 the
        # Apps detail page.  Skip the empty-prefix match that would attach
        # every container to a blank source_id.
        if proj == source_id or cid == source_id or (source_id and cid.startswith(str(source_id))):
            related.append(c)

    mounts = []
    networks = []
    ports = []
    env_sample = []
    # `docker inspect` carries a 15s timeout and was issued once per container in
    # series, so a stack of six put up to a minute and a half on the critical path
    # of one detail page.  The inspects are independent reads, so they overlap;
    # parsing and list-building stay in this loop, in `related` order, because the
    # four lists below are rendered as tables and appending from workers would
    # interleave rows differently on every refresh.
    inspected = fan_out(
        lambda name: _inspect(name),
        [c.get("id") or c.get("name") for c in related],
    )

    for c, (rc, out) in zip(related, inspected):
        name = c.get("id") or c.get("name")
        # _rc_int, not a bare ``rc != 0``: ``_inspect`` guards the docker()
        # *call* and unpack but hands the rc slot back verbatim, and an
        # rc-*subclass* whose ``__ne__`` raises rode through its try and
        # detonated this probe — a raw 500 on
        # GET /api/apps/managed/detail?id=docker:* where apps11 already
        # sealed the same bomb on the ``sh()`` seam of the native logs.
        if _rc_int(rc) != 0:
            # fall back to list fields
            if c.get("ports"):
                ports.append({"container": name, "published": c.get("ports"), "target": ""})
            continue
        # Guarded parse: ``_inspect`` hands the out slot back verbatim, and
        # ``inspect_object`` names only the parse errors — a str-subclass
        # out whose hooks raise (a BaseException subclass included) used to
        # detonate the parse itself and 500 the detail route after every
        # inspect had already run.  Junk output reads as "no inspect data",
        # the same degrade a torn payload already takes.
        try:
            data = inspect_object(out)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            data = None
        if data is None:
            continue
        net_settings = data.get("NetworkSettings") if _isa(data.get("NetworkSettings"), dict) else {}
        for m in data.get("Mounts") if _isa(data.get("Mounts"), list) else []:
            if not _isa(m, dict):
                continue
            mounts.append({
                "container": name,
                "type": m.get("Type"),
                "source": m.get("Source"),
                "destination": m.get("Destination"),
                "rw": m.get("RW"),
            })
        nets = net_settings.get("Networks") if _isa(net_settings.get("Networks"), dict) else {}
        for net_name, net in nets.items():
            if not _isa(net, dict):
                continue
            networks.append({
                "container": name,
                "network": net_name,
                "ip": net.get("IPAddress"),
                "gateway": net.get("Gateway"),
            })
        ports_map = net_settings.get("Ports") if _isa(net_settings.get("Ports"), dict) else {}
        for cport, binds in ports_map.items():
            if binds and _isa(binds, list):
                for b in binds:
                    if not _isa(b, dict):
                        continue
                    ports.append({
                        "container": name,
                        "published": f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}",
                        "target": cport,
                    })
            else:
                ports.append({"container": name, "published": None, "target": cport})
        cfg_app = data.get("Config") if _isa(data.get("Config"), dict) else {}
        for e in cfg_app.get("Env") if _isa(cfg_app.get("Env"), list) else []:
            if not _isa(e, str):
                continue
            if any(k in e.upper() for k in ("PASSWORD", "SECRET", "TOKEN", "KEY=")):
                env_sample.append(f"{e.split('=', 1)[0]}=***")
            else:
                env_sample.append(e)

    data_paths = []
    root = Path(path)
    if _is_dir(root):
        for sub in ("data", "config", "pgdata", "redis", "media", "library", "uploads", "downloads"):
            p = root / sub
            if _exists(p):
                data_paths.append(str(p))
        data_paths.append(str(root))

    db_hints = []
    for m in mounts:
        if not _isa(m, dict):
            continue
        dest = str(m.get("destination") or "").lower()
        src = str(m.get("source") or "")
        if any(x in dest or x in src.lower() for x in ("postgres", "mysql", "mariadb", "mongo", "redis", "pgdata")):
            db_hints.append({"type": "volume/mount", "path": src, "mount": m.get("destination")})

    running = sum(1 for c in related if c.get("state") == "ok" or c.get("raw_state") == "running")
    display_name = source_id
    try:
        from hub import containers_svc as cs
        for s in cs.list_stacks():
            if s.get("id") == source_id:
                display_name = s.get("name") or source_id
                break
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass

    return {
        "id": f"docker:{source_id}",
        "source_id": source_id,
        "kind": "docker",
        "name": display_name,
        "state": "ok" if running else "down",
        "path": path,
        "compose_file": str(compose) if _exists(compose) else None,
        "containers": [
            {
                "name": str(c.get("id") or c.get("name") or ""),
                "image": _optional_text(c.get("image")),
                "state": _optional_text(c.get("state") or c.get("status")),
                "ports": _optional_text(c.get("ports")) if not _isa(c.get("ports"), (dict, list)) else c.get("ports"),
                "id": str(c.get("cid") or c.get("id") or ""),
            }
            for c in related
        ],
        "ports": ports[:40],
        "networks": networks[:40],
        "mounts": mounts[:40],
        "data_paths": data_paths[:20],
        "databases": db_hints[:10],
        "env_sample": env_sample[:30],
        "actions": _docker_actions(running, len(related), _exists(compose)) + (
            ["open"] if (_url_from_docker_ports(
                [str(c.get("ports") or "") for c in related if c.get("ports")]
            ) or _url_from_known_stack(source_id)) else []
        ),
        "url": _url_from_docker_ports(
            [str(c.get("ports") or "") for c in related if c.get("ports")]
        ) or _url_from_known_stack(source_id),
        "host_ip": _host_ip(),
    }


def _docker_logs(source_id: str, lines: int = 120) -> dict:
    path = SERVICES_ROOT / source_id
    compose = path / "docker-compose.yml"
    if not _exists(compose):
        compose = path / "compose.yml"
    if _exists(compose):
        r = _compose_cmd(str(compose), "logs", "--no-color", "--tail", str(lines), timeout=60)
        out = {"ok": r["ok"], "log": r["message"], "source": str(compose)}
        if _isa(r.get("code"), str):
            # engine-down (or another coded soft-fail): keep the code so the
            # SPA can translate it instead of rendering raw daemon stderr.
            out["code"] = r["code"]
        return out
    # fallback: logs of matching containers
    from hub import containers_svc
    try:
        containers = _container_rows(containers_svc.list_containers(with_stats=False))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Same guard as _docker_detail: a raising list_containers used to
        # 500 GET /api/apps/managed/logs instead of answering "no logs".
        containers = []
    matching = []
    for c in containers:
        if not _isa(c, dict):
            continue
        name = c.get("name") if _isa(c.get("name"), str) else str(c.get("id") or "")
        labels = c.get("labels") if _isa(c.get("labels"), dict) else {}
        proj = labels.get("com.docker.compose.project") or ""
        if proj == source_id or (_isa(name, str) and name.startswith(source_id or "")):
            matching.append(name)

    # `docker logs` carries a 30s timeout and ran once per container in series, so
    # a stack of five could sit for two and a half minutes before returning any
    # log at all.  The reads are independent; `fan_out` preserves order, which
    # matters because the chunks are concatenated into one document and the
    # operator should not see the sections reshuffle between refreshes.
    chunks = [
        f"===== {name} =====\n{body}"
        for name, body in zip(matching, fan_out(_container_log(lines), matching))
    ]
    return {"ok": bool(chunks), "log": "\n\n".join(chunks) or "no logs", "source": "docker logs"}


# ─── Native ──────────────────────────────────────────────────────────────────

def _native_apps(force: bool = False) -> list[dict]:
    from hub import native_catalog
    # _clean_rows: one hostile row (subclass ``.get``/``__bool__`` bomb, a
    # huge int, a lone surrogate) used to raise out of this loop and cost
    # the whole native section of the Apps page via _collect's fallback.
    raw = _clean_rows(native_catalog.list_native_apps(force=force))
    installed = [
        a for a in raw
        if a.get("installed") and _isa(a.get("id"), str)
    ]

    # Both autostart lookups used to be issued *inside* the per-app loop, so a
    # whole `brew services` enumeration ran once for every brew-backed app.  On
    # this machine that is 480ms x 8 apps, which was the single largest cost on
    # the Apps page -- larger than Docker and the VM listing put together.  They
    # answer the same question for every app, so they are read once here and
    # indexed; the loop below does a dict lookup instead of a subprocess.
    #
    # Failures stay non-fatal, matching the per-app try/except this replaces: an
    # unavailable brew or launchctl leaves the autostart flag unknown, exactly as
    # before, rather than dropping the app from the inventory.
    brew_autostart: dict = {}
    launchd_autostart: dict = {}
    try:
        from hub import autostart_svc

        if any(a.get("package") and a.get("method") in ("brew_formula", "brew_cask")
               for a in installed):
            brew_autostart = {
                bi.get("name"): bi.get("autostart")
                for bi in autostart_svc._brew_service_items()
            }
        launchd_autostart = {
            bi.get("label"): bi.get("autostart")
            for bi in autostart_svc._launchd_items()
        }
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass

    items = []
    for a in installed:
        running = a.get("running")
        # CLI-only tools (no service): treat installed as ok, not "down"
        state = "ok" if running else ("down" if running is False else "ok")
        # Always expose uninstall + detail for every installed native app
        acts = ["detail", "logs", "uninstall"]
        if a.get("method") in ("brew_formula", "brew_cask") and a.get("package"):
            if running:
                acts = ["stop", "restart", "detail", "logs", "uninstall"]
            elif running is False:
                acts = ["start", "detail", "logs", "uninstall"]
            else:
                acts = ["detail", "logs", "uninstall"]
            # cask apps: open + quit via open/osascript
            if a.get("method") == "brew_cask":
                if running:
                    acts = ["stop", "detail", "uninstall"]
                else:
                    acts = ["start", "detail", "uninstall"]
        url = a.get("url_hint") or ""
        if url and "open" not in acts:
            acts.append("open")
        # also open when we can derive from ports only
        if not url and a.get("ports"):
            from hub.native_catalog import _resolve_url
            url = _resolve_url("", _host_ip(), a.get("ports") or [])
            if url and "open" not in acts:
                acts.append("open")

        # map brew package → autostart from brew services / launchd
        auto = None
        auto_id = None
        # _isa(str) gates: a leftover junk ``package`` /
        # ``launchd_label`` (a dict or list from a torn native listing) is
        # unhashable, and the ``.get`` lookups below used to raise
        # TypeError — costing the whole native section via _collect.
        pkg_name = a.get("package")
        launchd_label = a.get("launchd_label")
        if not _isa(launchd_label, str):
            launchd_label = ""
        if _isa(pkg_name, str) and pkg_name and a.get("method") in ("brew_formula", "brew_cask"):
            auto_id = f"brew:{pkg_name}"
            # _mapping_get, not a bare ``.get``: the index is our own dict
            # but its *stored keys* are another module's rows verbatim, and
            # a leftover hash-shadowing str-subclass key (its ``__eq__``
            # fires during the hash probe) used to raise out of this loop
            # and wipe the whole native section of GET /api/apps/managed
            # via _collect's fallback.  Only the shadowed flag degrades.
            auto = _mapping_get(brew_autostart, pkg_name)
        elif launchd_label or a.get("id") in ("native-filebrowser", "native-homeassistant"):
            label = launchd_label or (
                "local.filebrowser" if a.get("id") == "native-filebrowser" else "com.homeassistant.core"
            )
            auto_id = f"launchd:{label}"
            auto = _mapping_get(launchd_autostart, label)
            if running:
                acts = ["stop", "restart", "detail", "logs", "uninstall", "open", "autostart"]
            else:
                acts = ["start", "detail", "logs", "uninstall", "open", "autostart"]
            if not url and a.get("url_hint"):
                url = a.get("url_hint")
        elif a.get("id") == "native-screen-sharing":
            auto = True  # system feature when enabled
            auto_id = None
            # Always expose VNC open (Screen Sharing client via vnc://)
            url = f"vnc://{url_host(_host_ip())}"
            acts = [x for x in acts if x not in ("logs",)]
            if "open" not in acts:
                acts.append("open")
            if "start" not in acts:
                # open also re-enables if needed is separate; keep open primary
                pass

        # Cloudflare Tunnel: managed LaunchAgent (local.cloudflared-tunnel)
        cf_extra = None
        if a.get("id") == "native-cloudflared":
            try:
                from hub import cloudflared_svc
                cf = cloudflared_svc.status()
                # _mapping_get/_truthy/_field_text on every status field:
                # the payload is another module's return.  A ``tunnels``
                # value whose ``__bool__`` raises used to detonate the bare
                # ``or []`` inside this try — the absorbed bomb silently
                # flipped a *running* tunnel row to "down".  A junk
                # ``active_tunnel`` (a ``__str__``-bomb int, a >4300-digit
                # int, a ``__bool__`` bomb) detonated the status-text
                # f-string *outside* the try and wiped the whole native
                # section of GET /api/apps/managed via _collect's fallback;
                # sanitized here, it costs the tunnel name only.
                running = _truthy(_mapping_get(cf, "running"))
                state = "ok" if running else "down"
                auto_id = f"launchd:{cloudflared_svc.LABEL}"
                auto = _is_file(cloudflared_svc.PLIST)
                acts = (
                    ["stop", "restart", "detail", "logs", "uninstall", "autostart"]
                    if running
                    else ["start", "detail", "logs", "uninstall", "autostart"]
                )
                # _jsonable_safe: a tunnels list whose one nested value
                # raises a BaseException subclass detonated the launder
                # itself past this branch's old Exception-only net — and
                # silently flipped a *running* tunnel row to "down".
                tunnels = _jsonable_safe(_mapping_get(cf, "tunnels"))
                cf_extra = {
                    "logged_in": _truthy(_mapping_get(cf, "logged_in")),
                    "active_tunnel": _field_text(_mapping_get(cf, "active_tunnel"), ""),
                    "tunnels": tunnels if _isa(tunnels, list) else [],
                }
                notes_extra = _field_text(_mapping_get(cf, "notes"), "")
                base_notes = _field_text(_mapping_get(a, "notes"), "")
                if base_notes:
                    a = {**a, "notes": base_notes + " · " + notes_extra}
                else:
                    a = {**a, "notes": notes_extra}
            except _CONTROL_FLOW:
                raise
            except BaseException:
                state = "down"
                acts = ["start", "detail", "logs", "uninstall"]

        if auto is not None and "autostart" not in acts:
            acts = list(acts) + ["autostart"]

        item = {
            "id": f"native:{a['id']}",
            "source_id": a["id"],
            "kind": "native",
            "name": _field_text(a.get("name"), a["id"]) or a["id"],
            # already filtered to installed; state from running (None → ok)
            "state": state,
            "status_text": (
                "running" if running else ("stopped" if running is False or state == "down" else "installed")
            ),
            "path": None,
            "package": a.get("package"),
            "method": a.get("method"),
            "installed": True,
            "ports_summary": ", ".join(
                str(p) for p in (a.get("ports") if _isa(a.get("ports"), list) else [])
                if p not in (None, "")
            ),
            "autostart": auto,
            "autostart_id": auto_id,
            "actions": acts,
            "category": _field_text(a.get("category"), "other") or "other",
            "url": _optional_text(url) if url else None,
            "notes": _field_text(a.get("notes"), ""),
        }
        if cf_extra:
            item["cloudflared"] = cf_extra
            if cf_extra.get("active_tunnel"):
                item["status_text"] = (
                    f"running · {cf_extra['active_tunnel']}"
                    if running
                    else f"stopped · {cf_extra['active_tunnel']}"
                )
        items.append(item)
    return items


def _native_detail(source_id: str) -> dict:
    from hub import native_catalog
    app = next((a for a in native_catalog.NATIVE_APPS if a["id"] == source_id), None)
    if not app:
        raise api_error("apps.native_not_found")
    # _clean_rows: a subclass ``.get``/``__eq__`` bomb row, or a value
    # ``__bool__`` bomb behind ``listed.get("running")`` below, used to 500
    # GET /api/apps/managed/detail for every native app while the listing
    # itself rendered fine.  The try: a *raising* listing (brew backend
    # torn mid-probe) must fall back to the static catalog entry, never
    # 500 the route — _native_apps reaches this same call through
    # _collect's fallback.
    try:
        listed_rows = _clean_rows(native_catalog.list_native_apps(force=True))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        listed_rows = []
    listed = next(
        (a for a in listed_rows if a.get("id") == source_id),
        {},
    )
    pkg = app.get("package")
    pkg_key = pkg.split("@", 1)[0] if _isa(pkg, str) and pkg else ""
    data_paths = []
    # _user_home, not the bare provider: a raising leftover used to 500 the
    # native detail route with no seam behind detail().
    home = _user_home()
    # common brew prefixes
    bases = [Path("/opt/homebrew/var"), Path("/usr/local/var")]
    if home is not None:
        bases.append(home / "Library/Application Support")
    bases.append(SERVICES_ROOT)
    for base in bases:
        if not _exists(base) or not pkg_key:
            continue
        # look for package-named dirs
        try:
            candidates = list(base.glob(f"*{pkg_key}*"))
        except (OSError, ValueError):
            continue
        for cand in candidates:
            if _is_dir(cand):
                data_paths.append(str(cand))
    if source_id == "native-filebrowser":
        data_paths.append(str(SERVICES_ROOT / "filebrowser"))
    if app.get("open"):
        app_path = Path(f"/Applications/{app['open']}.app")
        if _exists(app_path):
            data_paths.append(str(app_path))

    from hub.native_catalog import _port_list
    port_nums = _port_list(app.get("ports"))
    ports = [{"published": f"0.0.0.0:{p}", "target": p} for p in port_nums]
    # live listen check
    listen = []
    try:
        from hub import tools_svc
        for row in (tools_svc.listening_ports(80).get("ports") or []):
            if not _isa(row, dict):
                continue
            name = row.get("name") or ""
            for p in port_nums:
                if f":{p}" in name or name.endswith(str(p)):
                    listen.append(row)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass

    db_hints = []
    for p in data_paths:
        low = p.lower()
        if any(x in low for x in ("postgres", "mysql", "redis", "mongo", "db")):
            db_hints.append({"type": "path", "path": p})

    out = {
        "id": f"native:{source_id}",
        "source_id": source_id,
        "kind": "native",
        "name": app.get("name") or source_id,
        "state": "ok" if listed.get("running") else ("down" if listed.get("running") is False else "ok"),
        "package": pkg,
        "method": app.get("method"),
        "ports": ports,
        "listening": listen[:20],
        "networks": [{"network": "host", "ip": _host_ip()}],
        "mounts": [],
        "data_paths": data_paths[:20],
        "databases": db_hints,
        "notes": app.get("notes") or "",
        "url": app.get("url_hint") or listed.get("url_hint"),
        "actions": listed.get("actions") or ["detail", "uninstall"],
        "host_ip": _host_ip(),
        "plist_hint": f"~/Library/LaunchAgents/homebrew.mxcl.{pkg}.plist" if pkg else None,
    }
    if source_id == "native-cloudflared":
        try:
            from hub import cloudflared_svc
            cf = cloudflared_svc.status()
            # _mapping_get/_truthy/_field_text on every scalar read, the
            # _native_apps cf-branch convention this detail twin never got:
            # a junk ``notes`` used to TypeError the bare ``+`` concat and
            # absorb the *whole* cloudflared section into ``ok: false``
            # although every sibling field was sane, and a junk
            # ``active_tunnel`` (a plain default-repr object) rode the bare
            # f-string into ``status_text`` as its ``object.__repr__`` — a
            # raw heap address on the wire.  Each junk field costs itself.
            cf_running = _truthy(_mapping_get(cf, "running"))
            active = _field_text(_mapping_get(cf, "active_tunnel"), "")
            cf_notes = _field_text(_mapping_get(cf, "notes"), "")
            out["state"] = "ok" if cf_running else "down"
            # The status payload is handed on, but through the launder with
            # the scalar reads above pinned over their junk-prone slots —
            # the old verbatim hand-off carried the same default-repr
            # address out inside ``cloudflared.active_tunnel``.
            cf_view = _jsonable_safe(cf) if _isa(cf, dict) else None
            if not _isa(cf_view, dict):
                cf_view = _salvage_dict(cf) if _isa(cf, dict) else None
            if not _isa(cf_view, dict):
                cf_view = {}
            cf_view["running"] = cf_running
            cf_view["active_tunnel"] = active
            cf_view["notes"] = cf_notes
            out["cloudflared"] = cf_view
            out["plist_hint"] = str(cloudflared_svc.PLIST)
            out["path"] = str(cloudflared_svc.STATE_DIR)
            out["actions"] = (
                ["stop", "restart", "detail", "logs", "uninstall"]
                if cf_running
                else ["start", "detail", "logs", "uninstall"]
            )
            base_notes = _field_text(out.get("notes"), "")
            out["notes"] = (base_notes + " · " + cf_notes) if base_notes else cf_notes
            if active:
                out["status_text"] = (
                    f"running · {active}" if cf_running else f"stopped · {active}"
                )
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            # A *raising* status backend keeps the apps13 contract — the
            # section answers ``ok: false``, never a 500 on
            # GET /api/apps/managed/detail?id=native:native-cloudflared.
            out["cloudflared"] = {"ok": False, "message": _as_text(e)}
    return out


def _native_logs(source_id: str, lines: int = 120) -> dict:
    from hub import native_catalog
    app = next((a for a in native_catalog.NATIVE_APPS if a["id"] == source_id), None)
    if not app:
        return {"ok": False, "log": "unknown app"}
    if source_id == "native-cloudflared":
        from hub import cloudflared_svc
        try:
            cf_logs = cloudflared_svc.logs(lines=lines)
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            # A raising backend used to 500 the logs modal; exc_detail, not
            # bare str(e): a leftover ``\ud800`` / RecursionError in the
            # message must cost the message, never the modal (the _vm_logs
            # convention).
            return {"ok": False, "log": exc_detail(e)}
        # The one branch of logs() that hands another module's payload back
        # verbatim: a return whose ``__class__`` is a raising property (or a
        # lying dict impostor) used to ride into logs()'s _safe_payload and
        # 500 GET /api/apps/managed/logs where a *raising* backend already
        # answered ok:false.  Same contract: junk shapes cost the log body.
        cleaned = _jsonable_safe(cf_logs) if _isa(cf_logs, dict) else None
        if _isa(cleaned, dict):
            return cleaned
        return {"ok": False, "log": f"unusable log payload ({type(cf_logs).__name__})"}
    pkg = app.get("package")
    chunks = []
    # _user_home, not the bare provider: a raising leftover used to 500 the
    # native logs route with no seam behind logs().
    home = _user_home()
    # brew services log paths
    for logp in (
        Path(f"/opt/homebrew/var/log/{pkg}.log") if pkg else None,
        Path(f"/opt/homebrew/var/log/{pkg}/error.log") if pkg else None,
        (home / f"Library/Logs/{pkg}.log") if pkg and home is not None else None,
    ):
        if logp and _exists(logp):
            try:
                chunks.append(
                    f"===== {logp} =====\n" + "\n".join(tail_file_lines(logp, lines))
                )
            except _CONTROL_FLOW:
                raise
            except BaseException as e:
                chunks.append(f"{logp}: {_as_text(e)}")
    # launchctl print for brew services
    if pkg:
        # _sh_triple + _rc_int: the bare unpack and the bare ``rc != 0``
        # probe each 500'd this route on a leftover ``sh()`` shape (a
        # wrong-arity tuple, an ``__iter__`` bomb, an rc-subclass whose
        # ``__ne__`` raises).  _as_text before the ``or``, not ``out or
        # err``: a str-subclass stdout whose ``__bool__`` raises detonated
        # the bare truthiness probe while the text underneath was real.
        rc, out, err = _sh_triple(
            ["/bin/launchctl", "print", f"gui/{os.getuid()}/homebrew.mxcl.{pkg}"],
            timeout=8,
        )
        if _rc_int(rc) != 0:
            rc, out, err = _sh_triple(
                ["/bin/launchctl", "print", f"homebrew.mxcl.{pkg}"],
                timeout=8,
            )
        text = _as_text(out) or _as_text(err)
        if text:
            chunks.append(f"===== launchctl =====\n{text[-3000:]}")
    if not chunks:
        chunks.append("No dedicated log file found. System-level logs are available under Tools → System Logs.")
    return {"ok": True, "log": "\n\n".join(chunks), "source": "native"}


# ─── User LaunchAgents (self-hosted, not brew / not the panel) ───────────────

_BREW_AGENT_PREFIXES = ("homebrew.mxcl.", "homebrew.au.")


def _catalog_launchd_labels() -> set[str]:
    from hub import native_catalog
    return {
        str(app.get("launchd_label") or "").lower()
        for app in native_catalog.NATIVE_APPS
        if app.get("launchd_label")
    }


def _launchd_apps() -> list[dict]:
    """LaunchAgents that the Apps page can start, stop, and uninstall.

    Brew formulae already appear as native apps; the panel's own agents are
    refused by the uninstall guard.  What remains is the self-hosted set
    (Kiro-Go and the like) that used to show on Services only, with no
    uninstall on this page.
    """
    from hub import config
    from hub.launchd_cache import Listing
    from hub.launchd_cache import listing as launchd_listing
    from hub.paths import AGENTS_DIR
    from hub.services_uninstall_svc import PROTECTED_LABELS

    _EMPTY_LISTING = Listing({})

    agents = Path(AGENTS_DIR)
    if not _is_dir(agents):
        return []
    try:
        listing = launchd_listing()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        listing = _EMPTY_LISTING
    catalog = _catalog_launchd_labels()
    items = []
    try:
        plists = sorted(agents.glob("*.plist"))
    except OSError:
        return []
    for path in plists:
        label = path.stem
        low = label.lower()
        if low in PROTECTED_LABELS or low in catalog:
            continue
        if any(low.startswith(prefix) for prefix in _BREW_AGENT_PREFIXES):
            continue
        program = ""
        workdir = ""
        data = _plist_dict(path)
        if data is None:
            program = ""
            workdir = ""
        else:
            args = data.get("ProgramArguments") or []
            if not _isa(args, list):
                args = []
            # leftover RecursionError on ``str(Label)`` / argv used to 500 GET /api/apps.
            program = _as_text(args[0] if args else data.get("Program"))
            workdir = _as_text(data.get("WorkingDirectory"))
            label = _as_text(data.get("Label") or label) or path.stem
            if program and not workdir:
                workdir = _as_text(Path(program).parent)
        # launchctl prints "-" in the pid column for a loaded-but-idle agent,
        # so the raw column is truthy for a job that is not running at all.
        # pid_for() tests it for digits; loaded says whether launchd knows the
        # label, which is the difference between idle and not installed.
        #
        # Every reading below is guarded: the apps8 try covers listing()
        # *raising*, but a leftover listing object rode past it and each
        # bare read was its own detonation point inside this loop — a raw
        # 500 on GET /api/apps/managed/detail?id=launchd:* and a silently
        # emptied launchd section of GET /api/apps/managed via _collect's
        # fallback.  A ``pid_for`` that raises, a ``loaded`` set whose
        # ``__contains__`` bombs, a ``jobs.get`` bomb, a job entry whose
        # ``__bool__``/``__getitem__`` bombs — each costs its own reading
        # (the agent degrades to "not loaded"), never the agent or the
        # route.  _field_text on the pid and last-exit values: a
        # >4300-digit int is ValueError inside the f-string ``str()``
        # itself, and an ``__eq__``-bomb last exit used to detonate the
        # tuple ``in`` probe below.
        try:
            pid = listing.pid_for(label)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pid = None
        pid_text = _field_text(pid, "") if pid is not None else ""
        running = pid is not None and bool(pid_text)
        try:
            loaded = bool(label in listing.loaded)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            loaded = False
        try:
            entry = listing.jobs.get(label)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            entry = None
        last = None
        if _truthy(entry):
            try:
                last = entry[1]
            except _CONTROL_FLOW:
                raise
            except BaseException:
                last = None
        # The membership probe compares as sanitized text, so a junk last
        # exit reads as "no exit status" instead of running its dunders.
        last_text = _field_text(last, "")
        keep = bool(data.get("KeepAlive")) if data else False
        interval = bool(
            data
            and (data.get("StartInterval") or data.get("StartCalendarInterval"))
        )
        try:
            ov = config.override(label)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A torn services.yaml read used to raise out of this loop:
            # GET /api/apps/managed/detail?id=launchd:* was a raw 500, and
            # the whole launchd section of the inventory vanished via
            # _collect's fallback.  The override is cosmetics (name, group,
            # port, url) — losing it must cost those fields, not the agent.
            ov = None
        # _isa, not a bare isinstance: an override whose ``__class__`` is a
        # raising property used to detonate this gate one line past the
        # apps8 try — a raw 500 on GET /api/apps/managed/detail?id=launchd:*
        # and a silently emptied launchd section via _collect's fallback.
        if not _isa(ov, dict):
            ov = {}
        # Same hide as Services discovery: a Disabled/hidden agent (zaoxue
        # tunnel, dummy brew pins) must not sit in Apps as a permanent red row.
        if _truthy(_mapping_get(ov, "hide")):
            continue
        # _mapping_get: an override payload that is a dict subclass whose
        # ``.get`` bombs (the ups_svc convention) costs its fields only.
        name = _field_text(_mapping_get(ov, "name"), label) or label
        # Interval jobs hold no PID between ticks.  Treating that as down is
        # what painted Immich keepalive / Cloudflare DDNS red on Apps while
        # the Services page correctly said "Loaded · scheduled task".
        if interval:
            if not loaded:
                state, status_text = "down", "Not loaded"
                acts = ["start", "detail", "logs", "uninstall"]
            else:
                state = "ok"
                if last_text not in ("", "-", "0"):
                    status_text = f"Loaded · scheduled task · last exit code {last_text}"
                else:
                    status_text = "Loaded · scheduled task"
                acts = ["run", "detail", "logs", "uninstall", "stop"]
        elif running:
            state, status_text = "ok", f"Running · pid {pid_text}"
            acts = ["stop", "restart", "detail", "logs", "uninstall"]
        elif loaded and last_text not in ("", "-", "0") and keep:
            state, status_text = "down", f"Crash-looping · last exit {last_text}"
            acts = ["start", "detail", "logs", "uninstall"]
        elif loaded and last_text not in ("", "-", "0"):
            state, status_text = "down", f"Exited · last exit {last_text}"
            acts = ["start", "detail", "logs", "uninstall"]
        elif loaded:
            state, status_text = "down", "Loaded but not running"
            acts = ["start", "detail", "logs", "uninstall"]
        else:
            state, status_text = "down", "Not loaded"
            acts = ["start", "detail", "logs", "uninstall"]
        items.append({
            "id": f"launchd:{label}",
            "source_id": label,
            "kind": "launchd",
            "name": name,
            "state": state,
            "status_text": status_text,
            "path": workdir,
            "package": None,
            "method": "launchd",
            "installed": True,
            "ports_summary": _field_text(_mapping_get(ov, "port"), ""),
            "autostart": True,
            "autostart_id": f"launchd:{label}",
            "actions": acts,
            "category": _field_text(_mapping_get(ov, "group"), "other") or "other",
            "url": _optional_text(_mapping_get(ov, "url")),
        })
    return items


def _launchd_detail(label: str) -> dict:
    from hub import services_uninstall_svc
    listed = next((item for item in _launchd_apps() if item.get("source_id") == label), None)
    if not listed:
        raise api_error("apps.launchd_not_found")
    # Laundered like every other cross-module payload merged into a detail
    # page: a subclass ``.get`` bomb or ``__bool__`` bomb value in the
    # uninstall preview must cost its field, never the whole detail route.
    # The try covers a preview that raises *raw* the same way (a torn
    # reader mid-request); preview's own coded answers stay coded — apps5
    # pins the FIFO-plist detail as services.uninstall_unknown, not a 200
    # with blank preview fields.
    try:
        raw_preview = services_uninstall_svc.preview(label)
    except HTTPException:
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException:
        raw_preview = None
    # _jsonable_safe + _salvage_dict, not the bare launder: the launder's
    # own nets stop at ``Exception``, so *one* nested preview value whose
    # hooks raise a BaseException subclass used to blank every preview
    # field at once (program / workdir / plist / remove_data_path) although
    # the siblings were sane — the ``_safe_payload`` per-field rule, which
    # this branch's apps13 sweep never got.  The bombed field costs itself.
    preview = _jsonable_safe(raw_preview) if _isa(raw_preview, dict) else None
    if not _isa(preview, dict):
        preview = _salvage_dict(raw_preview) if _isa(raw_preview, dict) else None
    if not _isa(preview, dict):
        preview = {}
    return {
        **listed,
        "program": preview.get("program") or "",
        "workdir": preview.get("workdir") or "",
        "plist": preview.get("plist") or "",
        "can_remove_data": preview.get("can_remove_data"),
        "remove_data_path": preview.get("remove_data_path") or "",
        "data_paths": [preview["remove_data_path"]] if preview.get("remove_data_path") else [],
    }


def _launchd_logs(label: str, lines: int = 120) -> dict:
    from hub.paths import AGENTS_DIR

    path = Path(AGENTS_DIR) / f"{label}.plist"
    if not _is_file(path):
        raise api_error("apps.launchd_not_found")
    chunks = []
    data = _plist_dict(path)
    if data is None:
        return {"ok": False, "log": "invalid plist", "source": "launchd"}
    for key in ("StandardOutPath", "StandardErrorPath"):
        logp = data.get(key)
        if not logp:
            continue
        try:
            p = Path(str(logp)).expanduser()
        except (OSError, ValueError, TypeError, RuntimeError):
            # RuntimeError: leftover HOME unset on ``~/Library/Logs/…``.
            # _as_text, not ``{logp!s}``: an over-cap plist ``<integer>``
            # (hex spelling dodges the int(str) parse cap) lands here via
            # the digit-cap ValueError, and formatting it again raised the
            # same ValueError *inside* the handler — 500ing
            # GET /api/apps/managed/logs instead of reporting the bad path.
            chunks.append(f"===== {_as_text(logp) or '(unprintable)'} =====\n(invalid path)")
            continue
        if not _is_file(p):
            chunks.append(f"===== {p} =====\n(missing)")
            continue
        try:
            chunks.append(
                f"===== {p} =====\n" + "\n".join(tail_file_lines(p, lines))
            )
        except OSError as exc:
            chunks.append(f"{p}: {_as_text(exc)}")
    if not chunks:
        chunks.append("No StandardOutPath / StandardErrorPath on this agent.")
    return {"ok": True, "log": "\n\n".join(chunks), "source": "launchd"}


# ─── VMs ─────────────────────────────────────────────────────────────────────

def _vm_rows(payload) -> list[dict]:
    """``list_all_vms()`` rows, laundered.

    A dict-subclass payload whose ``.get`` bombs, per-row subclass
    ``.get``/``__eq__`` bombs, a list-subclass ``ips`` whose ``__iter__``
    bombs, and value ``__bool__`` bombs behind ``v.get("state") or ""``
    all still 500'd GET /api/apps/managed/detail for VMs (and cost the
    whole VM section of the inventory via _collect's fallback).
    """
    return _clean_rows(_mapping_get(payload, "vms"))


def _vms() -> list[dict]:
    from hub import vms_svc
    items = []
    for v in _vm_rows(vms_svc.list_all_vms()):
        state = v.get("state") or v.get("status") or "unknown"
        running = state in ("ok", "running", "started")
        vid = v.get("id") or v.get("uuid") or v.get("name")
        items.append({
            "id": f"vm:{vid}",
            "source_id": vid,
            "kind": "vm",
            "name": _field_text(v.get("display_name") or v.get("name"), str(vid) if vid else "") or (
                _field_text(vid, "") or ""
            ),
            "state": "ok" if running else ("stopped" if state in ("stopped", "stop") else _field_text(state, "unknown")),
            "status_text": _field_text(v.get("detail"), "") or _field_text(state, ""),
            "backend": _optional_text(v.get("backend")),
            "path": None,
            "installed": True,
            "ports_summary": "",
            "ips": [
                ip for ip in (v.get("ips") if _isa(v.get("ips"), list) else [])
                if _isa(ip, str) or (_isa(ip, (int, float)) and ip == ip and ip not in (float("inf"), float("-inf")))
            ],
            "url": _optional_text(v.get("url")),
            "actions": _vm_actions(v),
            "category": "vm",
        })
    return items


def _vm_actions(v: dict) -> list[str]:
    raw_acts = v.get("actions")
    acts = list(raw_acts) if _isa(raw_acts, list) else []
    # normalize
    out = ["detail"]
    state = v.get("state") or ""
    if state in ("ok", "running", "started"):
        out += ["stop", "restart"]
        if "suspend" in acts or "pause" in acts:
            out.append("suspend")
    else:
        out.append("start")
    if "clone" in acts:
        out.append("clone")
    if "delete" in acts:
        out.append("uninstall")
    if v.get("url"):
        out.append("open")
    return out


def _vm_detail(source_id: str) -> dict:
    from hub import vms_svc
    try:
        vm_rows = _vm_rows(vms_svc.list_all_vms())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A raising list_all_vms (utmctl torn mid-listing) used to 500 the
        # detail route; with no rows the lookup below answers the same
        # coded 404 an unusable payload already does.
        vm_rows = []
    v = next(
        (
            x for x in vm_rows
            if (x.get("id") or x.get("uuid") or x.get("name")) == source_id
        ),
        None,
    )
    if not v:
        raise api_error("apps.vm_not_found")
    ips = v.get("ips") if _isa(v.get("ips"), list) else []
    return {
        "id": f"vm:{source_id}",
        "source_id": source_id,
        "kind": "vm",
        "name": v.get("display_name") or v.get("name") or source_id,
        "state": v.get("state"),
        "backend": v.get("backend"),
        "uuid": v.get("uuid"),
        "ips": ips,
        "url": v.get("url"),
        "detail": v.get("detail"),
        "ports": [],
        "networks": [{"network": "vm", "ip": ip} for ip in ips],
        "mounts": [],
        "data_paths": [],
        "databases": [],
        "actions": _vm_actions(v),
        "host_ip": _host_ip(),
        "notes": "UTM disk images live in the UTM library directory; OrbStack machine data is managed by OrbStack.",
    }


def _vm_logs(source_id: str, lines: int = 80) -> dict:
    # VMs rarely expose easy logs; return status dump
    try:
        d = _vm_detail(source_id)
        try:
            log = json.dumps(
                _jsonable(d), ensure_ascii=False, indent=2, allow_nan=False,
            )[:8000]
        except (TypeError, ValueError, OverflowError, RecursionError):
            log = ""
        return {
            "ok": True,
            "log": log,
            "source": "vm-status",
        }
    except HTTPException:
        # apps.vm_not_found (the row vanished between the list and the logs
        # click) used to be swallowed into ``str(e)`` — the Python dict repr
        # ``404: {'code': …}`` that the logs modal rendered verbatim.  The
        # coded 404 is what the SPA translates, exactly as the launchd
        # branch already answers for a vanished agent.
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        # exc_detail, not bare str(e): a leftover ``\ud800`` / RecursionError
        # in a backend message must cost the message, never the modal.
        return {"ok": False, "log": exc_detail(e)}


# ─── Public API ──────────────────────────────────────────────────────────────

#: Fallbacks for a collector that failed outright.  A backend being unreachable
#: should cost its own section of the Apps page, not the page.
_COLLECTOR_FALLBACK = {
    "docker": [], "native": [], "launchd": [], "vms": [], "engine": False, "host": "",
}


def _collect(entry):
    """Run one inventory collector by name, absorbing its own failure.

    Dispatched by name rather than by passing callables so the fallback for a
    failure is declared next to it: ``fan_out`` re-raises on iteration, and an
    unreachable Docker socket must not empty the native and VM sections too.
    """
    which, argument = entry
    try:
        raw_settings = cfg().get("settings")
        apple_eng = _isa(raw_settings, dict) and dict.get(raw_settings, "container_engine") == "apple"
        if which == "docker":
            return [] if apple_eng else _docker_stacks()
        if which == "native":
            return _native_apps(force=bool(argument))
        if which == "launchd":
            return _launchd_apps()
        if which == "vms":
            return _vms()
        if which == "engine":
            if apple_eng:
                from hub import apple_container
                return apple_container.inventory("containers") is not None
            return engine_up()
        return _host_ip()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # ``except BaseException``: fan_out re-raises on iteration, so a
        # collector detonated by a BaseException-shaped leftover used to
        # 500 GET /api/apps/managed outright instead of costing its own
        # section — the very wipe this dispatcher exists to stop.
        return _COLLECTOR_FALLBACK[which]


@cached_snapshot(_INV_TTL)
def inventory(force: bool = False) -> dict:
    # The three collectors are independent aggregations over different backends --
    # compose stacks, Homebrew/native installs, and VMs -- and each shells out
    # several times.  Run in series their latencies simply added, so the Apps page
    # waited for Docker, then brew, then utmctl before rendering anything, even
    # though each collector is internally overlapped already.
    #
    # engine_up() and _host_ip() join the same batch: both are cheap but neither
    # depends on the others, and engine_up in particular can block on a Docker
    # socket that is not answering.
    #
    # Nested pools are fine here: each fan_out builds and disposes its own, and no
    # inner task waits on an outer one, so there is nothing to deadlock against.
    # force=True must re-probe brew/bin so the panel picks up just-installed natives.
    docker_items, native_items, launchd_items, vm_items, engine, host = fan_out(
        _collect,
        [
            ("docker", None),
            ("native", force),
            ("launchd", None),
            ("vms", None),
            ("engine", None),
            ("host", None),
        ],
    )
    all_items = native_items + docker_items + launchd_items + vm_items
    # sort: running first, then kind, name
    def sort_key(x):
        st = x.get("state")
        kind_rank = {"native": 0, "docker": 1, "launchd": 2}.get(x.get("kind"), 3)
        return (
            0 if st == "ok" else 1 if st == "warn" else 2,
            kind_rank,
            str(x.get("name") or ""),
        )
    all_items.sort(key=sort_key)
    counts = {
        "total": len(all_items),
        "native": len(native_items),
        "docker": len(docker_items),
        "launchd": len(launchd_items),
        "vm": len(vm_items),
        "running": sum(1 for x in all_items if x.get("state") == "ok"),
        "stopped": sum(1 for x in all_items if x.get("state") in ("down", "stopped")),
    }
    v = {
        "ts": strftime_now("%H:%M:%S"),
        "items": all_items,
        "counts": counts,
        "host_ip": host,
        # _truthy: a non-bool leftover from the engine probe used to be
        # stringified into the payload as an object repr; the flag's
        # contract is a bool, and a value that cannot even answer
        # __bool__ reads as down (the tools7 convention).
        # ``type(engine) is bool``, not isinstance: an engine probe leftover
        # whose ``__class__`` is a raising property detonated the gate
        # itself, and a *lying* ``__class__`` (claims bool, is not) rode
        # through it verbatim into Starlette's encoder — both raw 500s on
        # GET /api/apps/managed.  bool cannot be subclassed, so the exact
        # check is complete; everything else answers through _truthy.
        "engine_up": engine if type(engine) is bool else _truthy(engine),
    }
    return _safe_payload(v)


def detail(app_id: str) -> dict:
    kind, _, source_id = app_id.partition(":")
    if not source_id:
        # allow bare ids
        if app_id.startswith("native-"):
            kind, source_id = "native", app_id
        else:
            raise api_error("apps.bad_id")
    source_id = cli_args.require_positional(source_id, label="app id")
    if kind == "docker":
        return _safe_payload(_docker_detail(source_id))
    if kind == "native":
        return _safe_payload(_native_detail(source_id))
    if kind == "launchd":
        return _safe_payload(_launchd_detail(source_id))
    if kind == "vm":
        return _safe_payload(_vm_detail(source_id))
    raise api_error("apps.unknown_kind", kind=kind)


def logs(app_id: str, lines: int = 120) -> dict:
    kind, _, source_id = app_id.partition(":")
    if not source_id:
        # Same bare-id rule as detail(): an empty source used to fall through
        # — ``_docker_logs("")`` prefix-matched *every* container, so
        # GET /api/apps/managed/logs?id=docker answered the whole fleet's
        # logs concatenated for an id that names nothing.
        if app_id.startswith("native-"):
            kind, source_id = "native", app_id
        else:
            raise api_error("apps.bad_id")
    source_id = cli_args.require_positional(source_id, label="app id")
    try:
        lines = max(20, min(int(lines or 120), 500))
    except (TypeError, ValueError, OverflowError):
        lines = 120
    if kind == "docker":
        return _safe_payload(_docker_logs(source_id, lines))
    if kind == "native":
        return _safe_payload(_native_logs(source_id, lines))
    if kind == "launchd":
        return _safe_payload(_launchd_logs(source_id, lines))
    if kind == "vm":
        return _safe_payload(_vm_logs(source_id, lines))
    raise api_error("apps.unknown_kind", kind=kind)


def action(app_id: str, action_name: str, **kwargs) -> dict:
    """start|stop|restart|update|uninstall|suspend|autostart_on|autostart_off

    The result is laundered like detail() and logs(): most branches hand
    back another module's payload verbatim (autostart toggles, vm_action,
    uninstall previews), and a lone surrogate, a >4300-digit int or raw
    bytes in one of those used to 500 Starlette's encoder *after* the
    action had already run.

    The same branches hand the *call* to another module too, and a raising
    collaborator (a torn autostart toggle, ``vm_action``, an uninstall
    backend, ``_launchctl_load``/``_launchctl_unload``) still 500'd the
    route where junk in the returned payload no longer could.  The seam is
    here rather than at each of the dozen call sites because the contract
    is uniform: coded HTTPExceptions stay coded for the SPA to translate,
    everything else answers ``ok: false`` with the failure text —
    exc_detail, not bare str(e), so a leftover ``\\ud800`` /
    RecursionError in the message costs the message, never the response.
    """
    try:
        result = _action(app_id, action_name, **kwargs)
    except HTTPException:
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        # A collaborator raising a *BaseException* subclass (a torn toggle,
        # ``vm_action``, an uninstall backend) sailed past the apps8
        # Exception-only seam — a raw 500 on POST /api/apps/managed/action
        # after the work had already run.  Same contract as its Exception
        # twin: the action answers ``ok: false`` with the failure text.
        result = {"ok": False, "message": exc_detail(e)}
    safe = _safe_payload(result)
    if type(safe) is dict:
        return safe
    # A collaborator that *returned* junk instead of raising it: a
    # ``__class__``-property bomb or a lying dict impostor rode past the
    # seam above (the try only covers a raising call) and 500'd — first on
    # ``_safe_payload``'s old bare isinstance, then in Starlette's encoder
    # when the unlaunderable shape came back verbatim.  Same contract as a
    # raising collaborator: the action answers ``ok: false``, never a 500.
    # ``type(...)`` never consults ``__class__``, so naming the shape in
    # the message cannot re-detonate the bomb it reports.
    return {"ok": False, "message": f"unusable action result ({type(result).__name__})"}


def _action(app_id: str, action_name: str, **kwargs) -> dict:
    action_name = (action_name or "").strip().lower()
    kind, _, source_id = app_id.partition(":")
    if not source_id:
        # Same bare-id rule as detail(): an empty source used to fall
        # through and act on the Services root itself (``docker compose``
        # at ~/Services, autostart across every prefix-matched container).
        if app_id.startswith("native-"):
            kind, source_id = "native", app_id
        else:
            raise api_error("apps.bad_id")
    source_id = cli_args.require_positional(source_id, label="app id")
    invalidate_inventory()

    # Autostart toggles
    if action_name in ("autostart_on", "autostart_off", "enable_autostart", "disable_autostart"):
        enabled = action_name in ("autostart_on", "enable_autostart")
        from hub import autostart_svc
        if kind == "docker":
            # enable for all containers in stack / or single container name
            from hub import containers_svc
            # _container_rows: the raw ``.get("containers") or []`` on a
            # dict-subclass payload (or hostile rows) used to 500
            # POST /api/apps/managed/action before any toggle ran.  The
            # try: a *raising* list_containers falls through to the
            # single-container toggle below, same as an empty listing.
            try:
                containers = _container_rows(
                    containers_svc.list_containers(with_stats=False)
                )
            except _CONTROL_FLOW:
                raise
            except BaseException:
                containers = []
            related = []
            for c in containers:
                cid = str(c.get("id") or "")
                project = str(c.get("project") or "")
                # A bare ``cid.startswith(source_id)`` also took other
                # stacks' containers (stack ``app`` rewrote ``apple-tv``'s
                # restart policy).  The name prefix is only a fallback for
                # an unlabelled container, and needs a separator after it.
                if (
                    project == source_id
                    or cid == source_id
                    or (
                        not project
                        and any(cid.startswith(source_id + sep) for sep in "-_.")
                    )
                ):
                    related.append(c)
            if not related:
                # try treat source_id as container name
                return autostart_svc.set_docker_autostart(source_id, enabled)
            results = []
            ok = True
            for c in related:
                ident = str(c.get("id") or "")
                if not ident:
                    continue
                try:
                    r = autostart_svc.set_docker_autostart(ident, enabled)
                except _CONTROL_FLOW:
                    raise
                except BaseException as e:
                    # One container's raising toggle must cost its own line,
                    # not the containers already toggled: the blanket seam in
                    # action() would fold their results into one bare
                    # ``ok: false`` after the work had partially run.
                    r = {"ok": False, "message": exc_detail(e)}
                # _mapping_get/_truthy/_as_text: the toggle result is another
                # module's payload — a subclass ``.get`` bomb or ``__bool__``
                # bomb here used to 500 the action after toggles already ran.
                results.append(f"{ident}: {_as_text(_mapping_get(r, 'message'))}")
                ok = ok and _truthy(_mapping_get(r, "ok"))
            return {"ok": ok, "message": "\n".join(results)[-2000:], "autostart": enabled}
        if kind == "launchd":
            return autostart_svc.set_launchd_autostart(source_id, enabled)
        if kind == "native":
            # map to brew/launchd
            from hub import native_catalog
            app = next((a for a in native_catalog.NATIVE_APPS if a["id"] == source_id), None)
            if not app:
                raise api_error("apps.native_not_found")
            if source_id == "native-cloudflared":
                from hub import cloudflared_svc
                if enabled:
                    if not _is_file(cloudflared_svc.TOKEN_FILE):
                        raise api_error("apps.cloudflared_token_required")
                    cloudflared_svc._write_launchagent_token()
                    return cloudflared_svc._launchctl_bootstrap()
                return cloudflared_svc.stop()
            if app.get("package") and app.get("method") in ("brew_formula", "brew_cask"):
                return autostart_svc.set_brew_autostart(app["package"], enabled)
            label = app.get("launchd_label")
            if source_id == "native-filebrowser":
                label = label or "local.filebrowser"
            if label:
                return autostart_svc.set_launchd_autostart(label, enabled)
            raise api_error("apps.autostart_unsupported")
        if kind == "vm":
            raise api_error("apps.vm_autostart_external")
        raise api_error("apps.bad_autostart_kind", kind=kind)

    if kind == "docker":
        path = SERVICES_ROOT / source_id
        compose = path / "docker-compose.yml"
        if not _exists(compose):
            compose = path / "compose.yml"
        if action_name == "start":
            return _compose_cmd(str(compose), "up", "-d")
        if action_name == "stop":
            return _compose_cmd(str(compose), "stop")
        if action_name == "restart":
            return _compose_cmd(str(compose), "restart")
        if action_name == "update":
            r1 = _compose_cmd(str(compose), "pull", timeout=600)
            r2 = _compose_cmd(str(compose), "up", "-d", timeout=300)
            out = {
                "ok": r1["ok"] and r2["ok"],
                "message": (r1["message"] + "\n" + r2["message"])[-2500:],
            }
            code = next(
                (r.get("code") for r in (r1, r2) if _isa(r.get("code"), str)),
                None,
            )
            if code:
                out["code"] = code
            return out
        if action_name == "uninstall":
            from hub import catalog
            return catalog.uninstall_template(
                source_id,
                remove_data=bool(kwargs.get("remove_data", True)),
                confirm=True,
            )
        raise api_error("apps.docker_action_unsupported", action=action_name)

    if kind == "launchd":
        if action_name == "uninstall":
            from hub import services_uninstall_svc
            return services_uninstall_svc.uninstall(
                source_id, remove_data=bool(kwargs.get("remove_data", False)),
            )
        if action_name in ("start", "stop", "restart", "run"):
            from hub import actions
            try:
                rc, out, err = actions.run_action(source_id, action_name)
            except HTTPException:
                # actions.unknown_target and friends: the coded answer the
                # SPA translates.
                raise
            except _CONTROL_FLOW:
                raise
            except BaseException as e:
                # A torn registry row / raising backend used to 500 the
                # action instead of reporting the failure.
                return {"ok": False, "message": _as_text(e)}
            # _rc_int: an rc-subclass ``__eq__`` bomb in run_action's return
            # used to detonate the bare ``rc == 0`` probe — the action()
            # seam absorbed it, but the action's own output text was folded
            # into a bare ``ok: false`` with it.  _truthy on the ``or``:
            # a ``__bool__`` bomb riding *out* must cost its text only.
            return {
                "ok": _rc_int(rc) == 0,
                "message": _as_text(out if _truthy(out) else err).strip() or action_name,
            }
        raise api_error("apps.native_action_unsupported", action=action_name)

    if kind == "native":
        from hub import native_catalog
        app = next((a for a in native_catalog.NATIVE_APPS if a["id"] == source_id), None)
        if not app:
            raise api_error("apps.native_not_found")
        pkg = app.get("package")
        if action_name == "uninstall":
            return native_catalog.uninstall_native(
                source_id, remove_data=bool(kwargs.get("remove_data", False))
            )
        # Generic LaunchAgent apps (filebrowser, homeassistant, …)
        label = app.get("launchd_label")
        if source_id == "native-filebrowser":
            label = label or "local.filebrowser"
        if label and action_name in ("start", "stop", "restart"):
            from hub.native_catalog import _launchctl_load, _launchctl_unload
            from hub.paths import AGENTS_DIR
            plist = Path(AGENTS_DIR) / f"{label}.plist"
            if action_name == "start":
                if not _exists(plist):
                    # re-run install to materialize plist if missing
                    from hub import native_catalog as nc
                    r = nc.install_native(source_id)
                    return r
                return _launchctl_load(label, plist)
            if action_name == "stop":
                return _launchctl_unload(label)
            if action_name == "restart":
                if _exists(plist):
                    return _launchctl_load(label, plist)
                return {"ok": False, "message": f"{plist} not found"}

        # Screen Sharing / VNC — open activates macOS Screen Sharing client
        if source_id == "native-screen-sharing" and action_name == "open":
            from hub.native_catalog import _run
            host = url_host(_host_ip()) or "localhost"
            # Prefer loopback when panel runs on the same Mac (reliable client launch)
            targets = [f"vnc://{host}"]
            if host not in ("127.0.0.1", "localhost"):
                targets.append("vnc://localhost")
            last = {"ok": False, "message": "could not open Screen Sharing"}
            for uri in targets:
                # open URL scheme → launches /System/Library/CoreServices/RemoteManagement/Screensharing.app
                r = _run(["/usr/bin/open", uri], timeout=15)
                if r.get("ok"):
                    return {"ok": True, "message": f"Screen Sharing client launched · {uri}", "url": uri}
                last = r
            # Fallback: open Screen Sharing app directly
            r2 = _run(
                ["/usr/bin/open", "-a", "Screen Sharing", f"vnc://{host}"],
                timeout=15,
            )
            if r2.get("ok"):
                return {
                    "ok": True,
                    "message": f"Screen Sharing opened · vnc://{host}",
                    "url": f"vnc://{host}",
                }
            return last

        # Cloudflare Tunnel — never use bare brew services (needs token/config)
        if source_id == "native-cloudflared":
            from hub import cloudflared_svc
            if action_name == "start":
                # Prefer last known tunnel / existing token
                st = cloudflared_svc._load_state()
                name = st.get("tunnel_name")
                if _is_file(cloudflared_svc.TOKEN_FILE):
                    return cloudflared_svc.restart()
                if name and cloudflared_svc._logged_in():
                    return cloudflared_svc.start_with_tunnel(name)
                return {
                    "ok": False,
                    "message": (
                        "Select a tunnel in the detail page and start it first, or paste a Zero Trust token. "
                        "(Panel → Cloudflared detail → Tunnel maintenance)"
                    ),
                }
            if action_name == "stop":
                return cloudflared_svc.stop()
            if action_name == "restart":
                return cloudflared_svc.restart()

        if pkg and app.get("method") in ("brew_formula", "brew_cask"):
            # _raise_if_brew_vanished: these are the same ``brew services``
            # spawns as autostart_svc.set_brew_autostart and _run_brew, but
            # this path handed the uncoded ``{ok: false, message: "not
            # found"}`` sentinel straight back to the SPA when brew vanished
            # between inventory and the click.  The disk confirmation inside
            # keeps a raw sentinel from a still-present brew untouched.
            from hub.native_catalog import _raise_if_brew_vanished, _run, BREW
            if action_name == "start":
                if app.get("method") == "brew_formula":
                    if source_id == "native-ollama" and native_catalog.ollama_api_already_served():
                        return {
                            "ok": True,
                            "message": "Ollama is already serving :11434; not starting a second brew daemon",
                        }
                    if source_id == "native-redis":
                        return {
                            "ok": True,
                            "message": "Valkey/Redis is already serving :6379; not starting Homebrew Redis",
                        }
                    return _raise_if_brew_vanished(
                        _run([BREW, "services", "start", pkg], timeout=120)
                    )
                if app.get("open"):
                    return _run(["/usr/bin/open", "-a", app["open"]], timeout=15)
            if action_name == "stop":
                if app.get("method") == "brew_formula":
                    return _raise_if_brew_vanished(
                        _run([BREW, "services", "stop", pkg], timeout=120)
                    )
                if app.get("open"):
                    return _run(
                        ["/usr/bin/osascript", "-e", f'quit app "{app["open"]}"'],
                        timeout=15,
                    )
            if action_name == "restart":
                if app.get("method") == "brew_formula":
                    return _raise_if_brew_vanished(
                        _run([BREW, "services", "restart", pkg], timeout=120)
                    )
            if action_name == "open" and app.get("open"):
                return _run(["/usr/bin/open", "-a", app["open"]], timeout=15)
        raise api_error("apps.native_action_unsupported", action=action_name)

    if kind == "vm":
        from hub import vms_svc
        if action_name == "uninstall":
            action_name = "delete"
        if action_name == "pause":
            # "suspend" is the verb vms_svc speaks (``utmctl suspend``); the
            # mapping used to run the other way (suspend → "pause", an action
            # no backend has), so the Apps-page suspend button on a running
            # UTM VM — offered by _vm_actions — always answered the coded
            # vms.utm_unsupported_action 400 instead of suspending.
            action_name = "suspend"
        return vms_svc.vm_action(source_id, action_name)

    raise api_error("apps.unknown_kind", kind=kind)
