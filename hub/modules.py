"""Extensible module registry — inspired by CasaOS / plugin dashboards.

Each module declares id, title, APIs it owns, and dashboard widgets.
Keeps ServerHub feature surface discoverable and documentable.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from hub import _safe


@dataclass
class ModuleInfo:
    id: str
    name: str
    description: str
    category: str  # system | docker | storage | network | apps | ops
    apis: list[str] = field(default_factory=list)
    ui_routes: list[str] = field(default_factory=list)
    inspired_by: list[str] = field(default_factory=list)
    enabled: bool = True


MODULES: list[ModuleInfo] = [
    ModuleInfo(
        id="dashboard",
        name="Dashboard",
        description="System tiles, trends, anomalies, ports and scheduled digests",
        category="system",
        apis=["/api/status", "/api/metrics", "/api/health"],
        ui_routes=["/"],
    ),
    ModuleInfo(
        id="services",
        name="Services",
        description="Unified discovery and start/stop for launchd, scripts, apps and the OrbStack engine",
        category="system",
        apis=["/api/status", "/api/action"],
        ui_routes=["/services"],
    ),
    ModuleInfo(
        id="brew",
        name="Homebrew Services",
        description="brew services list/start/stop/restart",
        category="system",
        apis=["/api/brew/services", "/api/brew/services/{name}/action"],
        ui_routes=["/brew", "/tools"],
    ),
    ModuleInfo(
        id="docker",
        name="Docker / OrbStack",
        description="Container table, batch actions, update checks, console, log SSE",
        category="docker",
        apis=["/api/containers", "/api/images", "/api/volumes", "/api/networks"],
        ui_routes=["/containers"],
    ),
    ModuleInfo(
        id="compose",
        name="Compose Stacks",
        description="Stack list, YAML editing, validation, pull/up/down",
        category="docker",
        apis=["/api/stacks", "/api/compose/{stack_id}"],
        ui_routes=["/apps", "/compose"],
    ),
    ModuleInfo(
        id="catalog",
        name="App Catalog",
        description="One-click deploys from template variable forms",
        category="apps",
        apis=["/api/catalog"],
        ui_routes=["/apps"],
    ),
    ModuleInfo(
        id="storage",
        name="Storage Array",
        description="Multiple volumes + multi-disk SMART + HDD sleep/wake",
        category="storage",
        apis=["/api/storage", "/api/storage/disks", "/api/storage/disks/{id}/power"],
        ui_routes=["/main"],
    ),
    ModuleInfo(
        id="shares",
        name="Shares",
        description="SMB + file service status",
        category="storage",
        apis=["/api/shares"],
        ui_routes=["/shares"],
    ),
    ModuleInfo(
        id="network",
        name="Network",
        description="Interfaces / listening ports / routes",
        category="network",
        apis=["/api/system/network"],
        ui_routes=["/network"],
    ),
    ModuleInfo(
        id="gateway",
        name="System Nginx Gateway",
        description="Site-wide reverse proxy · automatic conf.d site discovery · reload",
        category="network",
        apis=["/api/nginx", "/api/nginx/reload"],
        ui_routes=["/gateway"],
    ),
    ModuleInfo(
        id="adaptive",
        name="Adaptive Discovery",
        description="LaunchAgent port inference, orphaned listeners, Compose/site scanning",
        category="system",
        apis=["/api/status", "/api/adaptive/compose-scan"],
        ui_routes=["/", "/services"],
    ),
    ModuleInfo(
        id="bookmarks",
        name="Bookmark Probes",
        description="HTTP health checks for quick-access links",
        category="apps",
        apis=["/api/bookmarks"],
        ui_routes=["/", "/bookmarks"],
    ),
    ModuleInfo(
        id="sensors",
        name="Sensors",
        description="CPU load details, memory, disk I/O sampling",
        category="system",
        apis=["/api/system/sensors"],
        ui_routes=["/", "/tools"],
    ),
    ModuleInfo(
        id="logs",
        name="Log Center",
        description="Multi-source tail / filter / download",
        category="ops",
        apis=["/api/logs"],
        ui_routes=["/logs"],
    ),
    ModuleInfo(
        id="alerts",
        name="Alerts",
        description="State changes + HA notifications",
        category="ops",
        apis=["/api/alerts"],
        ui_routes=["/alerts"],
    ),
    ModuleInfo(
        id="backups",
        name="Backups",
        description="PG dumps / config tarballs",
        category="ops",
        apis=["/api/backups"],
        ui_routes=["/backups"],
    ),

    ModuleInfo(
        id="photoshub",
        name="PhotosHub",
        description="Family photo pipeline: originals rate, Photos to Immich bridge, delete-review, external HDD backup",
        category="apps",
        apis=["/api/photoshub/status", "/api/photoshub/action", "/api/photoshub/pending-delete", "/api/photoshub/config"],
        ui_routes=["/photoshub"],
    ),

    ModuleInfo(
        id="tools",
        name="Tools",
        description="Diagnostics, processes, Docker usage, scheduled tasks",
        category="ops",
        apis=["/api/system/diagnostics", "/api/system/processes"],
        ui_routes=["/tools"],
    ),
]


#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never module data (the
#: bookmarks/assistant rule).  Only the free-text *coercion* arms are
#: scrubbed with it; real str/bytes storage is data and stays verbatim.


# Real control flow must keep propagating even through the bomb guards:
# swallowing a Ctrl-C or an interpreter shutdown to save one JSON row would
# turn the sanitizer into a hang. Everything else BaseException-shaped that a
# malformed raises out of its own hooks is a bomb like any other.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


_isinst = _safe.safe_isinstance


_real = _safe.safe_real




_utf8_text = _safe.as_text


_key_text = _safe.key_text


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, impostor="none", iso_fallback=True)


def _module_row(m) -> dict | None:
    """Serialize one registry entry. Junk rows can otherwise trigger HTTP 500 GET
    /api/modules.
    """
    row = None
    if _isinst(m, ModuleInfo):
        try:
            row = asdict(m)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # Field-level salvage: ``asdict`` walks every field eagerly
            # (``getattr`` then ``copy.deepcopy``), so one raising property on
            # a malformed ``ModuleInfo`` subclass — or one nested value whose
            # ``__reduce_ex__``/``__deepcopy__`` bombs — can otherwise drop
            # the *whole* row even though every other field was sane. Pull
            # each declared field individually; a bombed field vanishes alone
            # and ``_jsonable`` still sanitizes whatever survives. Both tries
            # reach past ``Exception``: a field property or a nested deepcopy
            # hook raising a *BaseException* subclass can otherwise skip the
            # salvage entirely and 500 the route raw.
            salvage = {}
            for f in fields(ModuleInfo):
                try:
                    salvage[f.name] = getattr(m, f.name)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
            if salvage:
                row = salvage
            # A lying ``__class__`` claiming ModuleInfo carries none of
            # the declared fields — but the claim may sit on *genuine
            # dict storage* whose entries render fine one arm below (the
            # files16/notify13 recover-the-real-storage rule): the old
            # early return unlisted that whole row at the wrong rank.
            # Fall through; a total impostor still drops like before.
    if row is None and _real(m, dict):
        # No pre-copy: ``dict(m)`` on a subclass that overrides ``__iter__``
        # abandons CPython's fast storage copy for the generic mapping path,
        # running the subclass's ``keys()`` and ``__getitem__`` — a bomb in
        # either (or a junk ``keys()`` return) would otherwise trigger HTTP
        # 500 on GET /api/modules before ``_jsonable`` ever saw the row. Its
        # dict arm already copies via unbound ``dict.items``, straight off the
        # real storage.
        row = m
    if row is None:
        return None
    row = _jsonable(row)
    if not _isinst(row, dict):
        return None
    try:
        cat = dict.get(row, "category")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        cat = None
    if not _isinst(cat, str):
        # A malformed list (``category: [ops]``) is unhashable and would
        # otherwise trigger HTTP 500 on ``modules_by_category`` via
        # setdefault.
        try:
            dict.__setitem__(row, "category", "other")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    try:
        enabled = dict.get(row, "enabled")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        enabled = None
    if type(enabled) is not bool:
        try:
            dict.__setitem__(row, "enabled", True)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    return row


def _registry_entries() -> list:
    """Snapshot the registry off its real storage; a malformed cannot 500.

    ``for m in MODULES`` dispatched through the *bound* ``__iter__``, so a
    malformed registry object — a list subclass whose ``__iter__`` raises or
    answers a generator that bombs mid-walk, a dict/str subclass with the same
    override, or a lying ``__class__`` impostor claiming ``list`` — blew the
    very first opcode of the walk, outside any try, and rode out of GET
    /api/modules as a raw 500 wiping the entire response. The unbound base
    ``__iter__`` reads the real C-level storage (the modules5 sequence rule at
    registry rank), so every genuine row still renders; an impostor whose real
    layout the descriptor rejects fails closed to an empty registry instead of
    a 500.
    """
    reg = MODULES
    if type(reg) is list:
        return list(reg)
    for base in (list, tuple, set, frozenset):
        if _isinst(reg, base):
            try:
                return list(base.__iter__(reg))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # ``continue``, not ``return []``: the old arm stopped at
                # the *claimed* base, so a genuine tuple registry whose
                # ``__class__`` lied ``list`` was handed to
                # ``list.__iter__``, rejected by the descriptor, and every
                # perfectly renderable row it really held vanished — the
                # whole Modules page wiped at registry rank, the same
                # wrong-rank degrade the value-rank sequence arm already
                # shed.  The descriptor matching the real storage wins on
                # a later pass; a total impostor (real type is none of the
                # four) still fails every base and drops to the empty
                # registry exactly as before.
                continue
    return []


def list_modules() -> list[dict]:
    out = []
    for m in _registry_entries():
        try:
            row = _module_row(m)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        if row is not None:
            out.append(row)
    return out


def modules_by_category() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for row in list_modules():
        try:
            cat = dict.get(row, "category") if _isinst(row, dict) else None
        except _CONTROL_FLOW:
            raise
        except BaseException:
            cat = None
        if not _isinst(cat, str):
            cat = "other"
        try:
            out.setdefault(cat, []).append(row)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            try:
                out.setdefault("other", []).append(row)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
    return out
