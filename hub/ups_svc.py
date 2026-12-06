"""UPS / battery power monitoring via pmset (macOS).

macOS recognises USB UPS units natively: ``pmset -g batt`` reports the active
power source and the UPS (or internal battery) charge state, and
``pmset -g ups`` reports the system's own emergency-shutdown thresholds.
Both are cheap reads, cached 30s and shared between the dashboard tile, the
/api/ups endpoint and the alert sweep, so none of them spawns its own
process storm.

No UPS is not an error: a Mac mini on wall power answers
``{"present": false}`` and every consumer renders "not detected".
"""
from __future__ import annotations

import re

from hub.config import cfg, update_settings
from hub.util import cached_snapshot, sh
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Panel-level alert policy (settings.ups).  Distinct from the pmset halt
#: thresholds, which are the *system's* hard shutdown policy: the panel warns
#: first so the operator can act before macOS pulls the plug.
#: Safe-shutdown (soft landing) policy defaults — settings.ups.shutdown.
#: ``None`` for a trigger means "this condition is off"; with both off the
#: policy can never fire, which the settings API refuses to save while
#: ``enabled`` is true.  ``stacks`` is either the literal "all" or an ordered
#: list of stack ids — order is the stop order.  See hub/ups_policy.py for
#: the state machine that consumes this.
SHUTDOWN_DEFAULTS = {
    "enabled": False,
    "trigger_pct": 25,
    "trigger_remaining_min": None,
    "require_both": False,
    "stacks": "all",
    "stop_scripts": [],
}

UPS_DEFAULTS = {
    "alerts_enabled": True,
    "low_battery_pct": 20,
    "shutdown": SHUTDOWN_DEFAULTS,
}

_PCT_RE = re.compile(r"(\d{1,3})%")
#: "3:12 remaining" — pmset prints h:mm.  "(no estimate)" simply won't match.
_REMAIN_RE = re.compile(r"(\d+):(\d{2})\s+remaining")
_SOURCE_RE = re.compile(r"now drawing from\s+'([^']+)'", re.I)


_isa = _safe.safe_isinstance


_rc_int = _safe.rc_int


def _sh_triple(argv, timeout) -> tuple:
    return _safe.safe_sh_call(sh, argv, timeout, bound_unpack=True, coerce_rc=True)


_as_text = _safe.as_text


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(
        value,
        depth,
        dict_mode="bound_per_pair",
        base_iter=False,
        iso_fallback=True,
    )


_mapping_get = _safe.mapping_get


def _finite_int(raw, default: int | None):
    """``int(inf)`` OverflowError is not ValueError; malformed ``.inf`` must fall
    back.
    """
    if _isa(raw, bool) or raw is None:
        return default
    if _isa(raw, float):
        try:
            # Base coercion to an exact float, so the NaN/inf probe below
            # never runs a subclass ``__eq__``.
            raw = float.__float__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return default
        if raw != raw or raw in (float("inf"), float("-inf")):
            return default
    if _isa(raw, int) and type(raw) is not int:
        try:
            # Base coercion: an int subclass whose ``__int__``/``__str__``
            # raises must fall back, not 500.
            raw = int.__index__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return default
    try:
        n = int(raw)
        float(n)
        return n
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # int() runs the value's own __int__/__index__/__trunc__: a malformed
        # conversion bomb raising outside Type/Value/OverflowError is the same
        # unreadable value, never a 500.
        return default


def _parse_batt(text: str) -> dict:
    """One pmset -g batt dump -> power-source + device fields.

    Handles the three shapes this command takes: a desktop with no battery
    (one "Now drawing from" line), a MacBook (``-InternalBattery-0 …``) and
    an external UPS (``-APC Back-UPS ES 750 …`` with source ``'UPS Power'``).
    """
    text = _as_text(text)
    source = "unknown"
    devices: list[dict] = []

    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m = _SOURCE_RE.search(s)
        if m:
            label = m.group(1).lower()
            if "ac" in label:
                source = "ac"
            elif "ups" in label:
                source = "ups"
            elif "battery" in label:
                source = "battery"
            continue
        if not s.startswith("-"):
            continue
        # Device line: "-<name> (id=…)\t85%; discharging; 3:12 remaining present: true"
        body = s[1:]
        low = body.lower()
        if "present: false" in low:
            continue
        name = body.split("(id=")[0].split("\t")[0].strip()
        # The charge details follow the first TAB (or the id parenthesis).
        details = body[len(body.split("(id=")[0].split("\t")[0]):].lower()
        percent = None
        m = _PCT_RE.search(body)
        if m:
            try:
                percent = max(0, min(100, int(m.group(1))))
            except ValueError:
                percent = None
        # "finishing charge" is pmset's word for the last percent of a charge.
        charging = (("charging" in details) and ("discharging" not in details)
                    and ("not charging" not in details)) or "finishing charge" in details
        remaining_min = None
        # "h:mm remaining" is a runtime only while discharging: on wall power
        # pmset prints the time until full ("charging; 1:20 remaining") or
        # "charged; 0:00 remaining", which read as "≈ 0 min remaining".
        on_wall = charging or "charged" in details or "ac attached" in details
        m = None if on_wall else _REMAIN_RE.search(details)
        if m:
            try:
                remaining_min = int(m.group(1)) * 60 + int(m.group(2))
                float(remaining_min)
            except (TypeError, ValueError, OverflowError):
                remaining_min = None
        devices.append({
            "name": name or None,
            "kind": "internal_battery" if name.lower().startswith("internalbattery") else "ups",
            "percent": percent,
            "charging": charging,
            "remaining": remaining_min,
        })

    # One device per row: a MacBook with a USB UPS lists both, and fields of
    # one can otherwise leak into the other's.
    device = None
    if devices:
        want = "internal_battery" if source == "battery" else "ups"
        matching = [d for d in devices if d["kind"] == want]
        device = (matching or devices)[-1]
        if device["name"] is None:
            device["name"] = next((d["name"] for d in reversed(devices) if d["name"]), None)
    if source == "ac" and device is not None:
        device["remaining"] = None

    # A UPS device implies UPS wall-power semantics even when pmset words the
    # source line as generic "Battery Power".
    on_battery = source in ("battery", "ups")
    present = device is not None and device["name"] is not None
    return {
        "present": present,
        "kind": device["kind"] if device else None,
        "name": device["name"] if device else None,
        "source": source,
        "on_ac": source == "ac",
        "on_battery": on_battery,
        "battery_percent": device["percent"] if device else None,
        "charging": device["charging"] if present else None,
        "time_remaining_min": device["remaining"] if device else None,
    }


def _parse_ups_thresholds(text: str) -> dict | None:
    """pmset -g ups -> the system's shutdown thresholds, or None when unset.

    Values of -1 mean "not configured" and are omitted, so the UI can render
    only the thresholds that actually exist.  pmset prints each line as
    ``haltlevel  on  20`` (name, on/off, value); an ``off`` threshold is not
    configured either.  The bare ``name value`` form is still read.
    """
    out: dict = {}
    for line in _as_text(text).splitlines():
        parts = line.strip().split()
        if len(parts) == 3 and parts[1].lower() in ("on", "off"):
            if parts[1].lower() == "off":
                continue
            parts = [parts[0], parts[2]]
        if len(parts) == 2 and parts[0] in ("haltlevel", "haltafter", "haltremain"):
            try:
                value = int(parts[1])
            except ValueError:
                continue
            if value >= 0:
                out[parts[0]] = value
    return out or None


@cached_snapshot(30.0)
def ups_snapshot() -> dict:
    """Hardware state only; policy settings are merged in ups_status()."""
    # _rc_int on both probes: an rc-subclass ``__eq__`` bomb from a patched or
    # odd ``sh`` can otherwise detonate the bare ``rc == 0`` reads here and
    # 500 GET /api/ups (the host9 identity_svc rule). _sh_triple on both
    # calls: a torn or iteration-refusing seam result can otherwise blow the
    # unpack itself, one step ahead of those field guards.
    rc, out, _ = _sh_triple(["/usr/bin/pmset", "-g", "batt"], timeout=5)
    snapshot = _parse_batt(out if _rc_int(rc) == 0 else "")
    if snapshot["present"]:
        rc2, out2, _ = _sh_triple(["/usr/bin/pmset", "-g", "ups"], timeout=5)
        snapshot["halt_levels"] = _parse_ups_thresholds(out2 if _rc_int(rc2) == 0 else "")
    else:
        snapshot["halt_levels"] = None
    return snapshot


def _normalized_shutdown(raw: dict | None) -> dict:
    """Stored shutdown policy -> complete dict, unknown keys dropped."""
    out = dict(SHUTDOWN_DEFAULTS)
    if _isa(raw, dict):
        try:
            items = list(raw.items())
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A shutdown block that refuses iteration (odd dict subclass
            # passing the isinstance gate) can otherwise raise out of this
            # merge and 500 GET /api/ups; the defaults are the honest degrade.
            items = []
        for pair in items:
            # Per-pair guard: ``k in SHUTDOWN_DEFAULTS`` hashes the key, so
            # one unhashable malformed key — or a torn non-pair row from a
            # subclass ``items()`` — can otherwise raise out of the old
            # comprehension *after* the guarded materialize above and 500 GET
            # /api/ups along with every sane sibling key.
            try:
                k, v = pair
                if k in SHUTDOWN_DEFAULTS:
                    out[k] = v
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
    # Explicit null still means "condition off"; malformed inf must not leak
    # into GET /api/ups (Starlette allow_nan=False) or fire the policy.
    if out.get("trigger_pct") is not None:
        out["trigger_pct"] = _finite_int(out["trigger_pct"], None)
    if out.get("trigger_remaining_min") is not None:
        out["trigger_remaining_min"] = _finite_int(out["trigger_remaining_min"], None)
    return out


def ups_settings() -> dict:
    # Guarded cfg(): a config root that raises on read (a dying seam or a
    # patched loader) can otherwise escape every _mapping_get below — the call
    # itself sat outside any try — and 500 GET /api/ups, the plan/drill routes
    # and PUT /api/ups/settings all at once. No config reads as the defaults,
    # the same degrade every other unreadable block gets.
    try:
        root = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        root = None
    # _mapping_get at every rank: the ``.get`` bombs pass the isinstance
    # gates below, and this function backs four routes at once.
    settings = _mapping_get(root, "settings")
    raw = _mapping_get(settings, "ups")
    # _isa: a ``__class__``-property bomb stored as settings.ups can otherwise
    # detonate this gate ahead of the guarded items() read below.
    if not _isa(raw, dict):
        raw = {}
    try:
        raw_items = list(raw.items())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # settings.ups that refuses iteration: same class as the shutdown
        # block below — unguarded the comprehension raised and would otherwise
        # trigger HTTP 500 on GET /api/ups instead of falling back to the
        # defaults.
        raw_items = []
    out = dict(UPS_DEFAULTS)
    for pair in raw_items:
        # Per-pair guard, matching _normalized_shutdown: ``k in UPS_DEFAULTS``
        # hashes the key, so one unhashable malformed key — or a torn non-pair
        # row from a subclass ``items()`` — can otherwise raise here and 500
        # GET /api/ups with every sane sibling key.
        try:
            k, v = pair
            if k in UPS_DEFAULTS and k != "shutdown" and v is not None:
                out[k] = v
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    if "alerts_enabled" in out:
        try:
            out["alerts_enabled"] = bool(out["alerts_enabled"])
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A __bool__ bomb value is unreadable either way; the default
            # is the honest degrade, never a 500.
            out["alerts_enabled"] = UPS_DEFAULTS["alerts_enabled"]
    if "low_battery_pct" in out:
        pct = _finite_int(out["low_battery_pct"], UPS_DEFAULTS["low_battery_pct"])
        out["low_battery_pct"] = UPS_DEFAULTS["low_battery_pct"] if pct is None else pct
    out["shutdown"] = _normalized_shutdown(_mapping_get(raw, "shutdown"))
    return _jsonable(out)


def save_ups_settings(patch: dict) -> dict:
    clean = {k: v for k, v in patch.items() if k in UPS_DEFAULTS and k != "shutdown"}
    shutdown = patch.get("shutdown")
    if _isa(shutdown, dict):
        # Partial patch: update_settings deep-merges dicts, so only the keys
        # provided here move; lists (stacks order) are replaced wholesale.
        clean["shutdown"] = {k: v for k, v in shutdown.items() if k in SHUTDOWN_DEFAULTS}
    update_settings({"ups": clean})
    return ups_settings()


def ups_status(force: bool = False) -> dict:
    """Snapshot + policy, the shape /api/ups serves and the alert sweep reads."""
    snap = ups_snapshot(force=force)
    try:
        # ``{**snap}`` TypeErrors on a non-mapping (a lying ``__class__``
        # impostor from a patched seam passes no isinstance gate honestly);
        # the settings half of the payload must survive it.
        merged = {**snap} if _isa(snap, dict) else {}
    except _CONTROL_FLOW:
        raise
    except BaseException:
        merged = {}
    # Launder *before* the "settings" insert, not after: writing a str key
    # into the raw copy probes every stored key that shares its hash, so a
    # malformed hash-shadowing snapshot key (hashes like "settings", raising
    # ``__eq__``) can otherwise detonate the bare ``merged["settings"] = ...``
    # itself and 500 GET /api/ups. _jsonable rebuilds the mapping with
    # exact-str keys first, so the insert only ever compares honest strings.
    merged = _jsonable(merged)
    if not _isa(merged, dict):
        merged = {}
    merged["settings"] = ups_settings()
    return merged
