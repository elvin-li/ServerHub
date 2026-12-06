"""System identification (Unraid Identification settings)."""
from __future__ import annotations

import ipaddress
import platform
import re
from pathlib import Path

from fastapi import HTTPException

from hub.config import cfg, update_settings
from hub.errors import api_error
from hub.host_address import configured_host, host_ip as effective_host_ip
from hub.util import LazyPool, sh, ttl_memo
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

_pool = LazyPool(7, "hub-identity")

#: The one binary :func:`set_identity` spawns.  Module-level so the
#: vanished-CLI probe re-checks the exact path the spawn used.
SCUTIL = "/usr/sbin/scutil"

#: Caps for the two free-text identity fields persisted into services.yaml.
MAX_COMMENT = 256
MAX_HOST_IP = 253

#: Values :func:`hub.host_address.host_ip` reads as "detect the LAN address".
_HOST_AUTO_VALUES = frozenset({"", "auto", "automatic", "dhcp", "dynamic"})
#: One DNS label (RFC 1123): letters, digits and inner hyphens, 1-63 long.
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
#: An IPv6 zone (``fe80::1%en0``) is an interface name.  ``ipaddress`` takes any
#: characters after ``%``, so ``fe80::1%@evil.com`` made links that open evil.com.
_SCOPE_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,15}\Z")


def validate_host_ip(value) -> str:
    """*value* stripped, or the coded 400 ``settings.invalid_host_ip``.

    ``host_ip`` becomes ``{host}`` in bookmark and compose URLs, so it must be
    an automatic selector, an IP literal (IPv6 bare or in brackets) or a DNS
    hostname.  A port, scheme, path, space or underscore made links that no
    browser could open.  An IPv6 zone must be an interface-like name
    (``%en0``): other text after ``%`` could point a link at another host.  A dotted name whose last label is all digits
    (``999.1.1.1``, ``1.2.3``) is a mistyped IPv4 address, not a hostname.
    """
    text = _as_text(value).strip()
    if text.lower() in _HOST_AUTO_VALUES:
        return text
    literal = text[1:-1] if text.startswith("[") and text.endswith("]") else None
    try:
        address = ipaddress.ip_address(literal if literal is not None else text)
    except ValueError:
        address = None
    if address is not None:
        scope = getattr(address, "scope_id", None)
        if scope is not None and not _SCOPE_ID_RE.match(scope):
            raise api_error("settings.invalid_host_ip", host=text[:80])
        if literal is None or address.version == 6:
            return text
    elif literal is None and len(text) <= MAX_HOST_IP:
        labels = text.split(".")
        if all(_HOST_LABEL_RE.match(label) for label in labels) and not labels[-1].isdigit():
            return text
    raise api_error("settings.invalid_host_ip", host=text[:80])


def _scutil_missing(rc, err) -> bool:
    """Whether an ``sh()`` result means scutil itself is gone.

    ``sh`` reports a FileNotFoundError spawn as ``(-1, "", "not found")`` — a
    sentinel, never a real scutil exit.  The sentinel alone must not classify:
    rc -1 is also what a timeout or a signal-killed run reports, so the disk
    is re-probed *on this failure path only* (the vms ``_cli_missing`` /
    docker ``cli_on_disk`` rule — a successful spawn never pays the stat).
    Timeouts keep their own sentinel and are deliberately not classified;
    an authorization failure is a real scutil exit and never matches.
    """
    # _rc_int: an rc-subclass ``__eq__``/``__ne__`` bomb from a patched/odd
    # ``sh`` can otherwise detonate this bare probe out of PUT /api/identity.
    # A bomb reads as -255, which is not the spawn sentinel, so the 503 is
    # still only ever raised after an honest sentinel plus the disk confirm.
    if _rc_int(rc) != -1 or _as_text(err).strip() != "not found":
        return False
    try:
        return not Path(SCUTIL).is_file()
    except (OSError, ValueError):
        # An unreadable /usr/sbin must not upgrade the failure to a 503.
        return False


_isa = _safe.safe_isinstance


_rc_int = _safe.rc_int


_sh3 = _safe.sh_triple


def _spawn(argv, timeout) -> tuple:
    return _safe.safe_sh_call(sh, argv, timeout)


_as_text = _safe.as_text


_truthy = _safe.safe_truthy


_mapping_get = _safe.mapping_get


def _pick(value, fallback):
    """``value or fallback`` that a malformed ``__bool__`` bomb cannot 500."""
    return value if _truthy(value) else fallback


def _encodable(text: str) -> bool:
    """False for a lone surrogate — no encoder (scutil argv, Bonjour, JSON)
    can carry it, so it is a bad name, not a spawn-time ValueError."""
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _local_hostname(name: str) -> str:
    """*name* as a LocalHostName (DNS label) the way System Settings derives it.

    Whitespace, ``_`` and ``.`` become ``-``; anything else outside
    ``[A-Za-z0-9-]`` (apostrophes, CJK) is dropped; runs of ``-`` collapse
    and the ends are trimmed.  ``""`` when nothing usable is left.
    """
    text = re.sub(r"[\s_.]+", "-", name)
    text = re.sub(r"[^A-Za-z0-9-]", "", text)
    text = re.sub(r"-{2,}", "-", text).strip("-")
    return text[:63].rstrip("-")


@ttl_memo(300.0)
def platform_string() -> str:
    """``platform.platform()``, which is not the string formatting it looks like.

    On macOS it shells out twice: ``uname -p``, and then ``file -b`` on the Python
    binary via ``platform.architecture()``. ``platform.uname()`` is cached inside the
    standard library but ``architecture()`` is not, and two callers reaching it
    concurrently on a cold interpreter each pay -- which is what one
    ``/api/diagnostics`` bundle did, since both this module and the bundle header want
    the string. Single-flight, so they share one answer.

    Process-static in practice: the OS version and the interpreter do not change under
    a running panel.
    """
    # Malformed ``\\ud800`` in ``uname`` can otherwise trigger HTTP 500 GET
    # /api/diagnostics (``_diag_host`` / Tools About) under Starlette's UTF-8
    # encoder.
    return _as_text(platform.platform())


def get_identity() -> dict:
    # Seven independent reads that can otherwise run partly in series: five in
    # a pool, and then `platform.platform()` (two spawns) and the LAN address
    # (two more) after it, in the return dict itself -- four spawns of pure
    # tail on a request the Settings page makes on every open. Nothing here
    # feeds anything else, so it is one wave.
    f_host = _pool.submit(sh, ["/bin/hostname"], timeout=3)
    f_comp = _pool.submit(sh, ["/usr/sbin/scutil", "--get", "ComputerName"], timeout=3)
    f_local = _pool.submit(sh, ["/usr/sbin/scutil", "--get", "LocalHostName"], timeout=3)
    f_model = _pool.submit(sh, ["/usr/sbin/sysctl", "-n", "hw.model"], timeout=3)
    f_tz = _pool.submit(time_zone)
    f_platform = _pool.submit(platform_string)
    f_ip = _pool.submit(effective_host_ip)

    def _result(fut, fallback):
        try:
            return fut.result()
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return fallback

    # `.result()` re-raises; one scutil/sysctl miss must not 500 Settings.
    rc, hostname, _ = _sh3(_result(f_host, (1, "", "")))
    rc2, comp, _ = _sh3(_result(f_comp, (1, "", "")))
    rc3, local, _ = _sh3(_result(f_local, (1, "", "")))
    rc4, model, _ = _sh3(_result(f_model, (1, "", "")))
    # _pick, not ``or``: these three answers come from seams this module does
    # not own (time_zone rides a patched sh; platform_string and
    # effective_host_ip are patched by tests and tooling), and a malformed
    # ``__bool__`` bomb answered into the bare ``or`` can otherwise detonate
    # the truth test itself — a raw 500 on GET /api/identity before _as_text
    # ever saw the value.
    tz = _pick(_result(f_tz, ""), "")
    platform_name = _pick(_result(f_platform, ""), "")
    host_ip = _pick(_result(f_ip, ""), "")
    # dict.get + a laundered copy (the config.settings_section rule): a
    # malformed dict-*subclass* planted as the config root or the settings
    # block passes ``isinstance`` and its bound ``.get`` bomb can otherwise
    # raise straight out of this read and 500 GET /api/identity. The try
    # around ``cfg()`` itself and ``_isa`` on the root are the same rule one
    # step earlier: a raising config read or a ``__class__``-property bomb as
    # the root can otherwise trigger HTTP 500 the route before the laundering
    # ever ran.
    try:
        root = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        root = None
    raw = None
    if _isa(root, dict):
        try:
            raw = dict.get(root, "settings")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            raw = None
    if _isa(raw, dict):
        try:
            s = dict(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            s = {}
    else:
        s = {}
    # Fallbacks (platform.node / machine, configured_host) can otherwise skip
    # `_as_text`; malformed ``\ud800`` there would otherwise trigger HTTP 500
    # on GET /api/identity. _rc_int on every probe: an rc-subclass ``__eq__``
    # bomb from a patched/odd ``sh`` can otherwise detonate the bare ``rc ==
    # 0`` reads here. configured_host() under its own try: this module does
    # not own the host_address seam, and a raising provider ran bare inside
    # the return dict — the one identity field whose failure still would
    # otherwise trigger HTTP 500 on the route while its host_ip sibling (pool
    # + _result) already degraded.
    try:
        host_cfg = configured_host()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        host_cfg = ""
    # platform.node()/machine() under their own try (the configured_host rule
    # one block up): these are module-level seams tests and tooling patch, and
    # both ran bare inside the return dict — a raising machine() would
    # otherwise trigger HTTP 500 on GET /api/identity outright through the
    # ``arch`` field, and a raising node() did the same the moment the
    # hostname spawn missed and the fallback branch was actually taken. Each
    # now costs only its own field, like every sibling above.
    try:
        node_name = platform.node()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        node_name = ""
    try:
        machine = platform.machine()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        machine = ""
    return {
        "hostname": _as_text(hostname if _rc_int(rc) == 0 else node_name),
        "computer_name": _as_text(comp) if _rc_int(rc2) == 0 else "",
        "local_hostname": _as_text(local) if _rc_int(rc3) == 0 else "",
        "model": _as_text(model if _rc_int(rc4) == 0 else machine),
        "platform": _as_text(platform_name),
        "arch": _as_text(machine),
        "host_ip": _as_text(host_ip),
        "host_ip_config": _as_text(host_cfg),
        # _pick, not ``or``: a malformed ``__bool__``-bomb comment value can
        # otherwise detonate the truth test itself and 500 GET /api/identity.
        "comment": _as_text(_pick(
            _mapping_get(s, "server_comment"),
            _pick(_mapping_get(s, "description"), ""),
        )),
        "timezone": _as_text(tz),
    }


@ttl_memo(60.0)
def time_zone() -> str:
    """The zone name behind /etc/localtime.

    Memoised because two of the sections in one ``/api/diagnostics`` bundle want it --
    ``get_datetime_info`` and ``get_identity`` -- and they run concurrently, so the
    read happened twice per request. The panel has no path that changes the timezone
    (the Settings page points the operator at System Settings for it), and the symlink
    does not move on its own, so a short TTL is enough and there is nothing to
    invalidate on.

    Single-flight matters here rather than incidentally: both callers sit inside the
    same fan-out, so without it they miss the cold cache together and each pays.

    The second probe is a fallback, not a second question: `ls -l` is tried first
    because it works when /etc/localtime is a regular file, and `readlink` covers the
    symlink case. Only one of them runs on a given host.
    """
    # _spawn + _rc_int (the get_identity seam rule): a raising or shape-junk
    # sh answer can otherwise blow the unpack / the bare ``rc == 0`` out of
    # this memoised probe instead of degrading to "unknown zone".
    rc, out, _ = _spawn(["/bin/ls", "-l", "/etc/localtime"], 3)
    text = _as_text(out)
    if _rc_int(rc) == 0 and "zoneinfo/" in text:
        return text.split("zoneinfo/")[-1].strip()
    rc, out, _ = _spawn(["/usr/bin/readlink", "/etc/localtime"], 3)
    text = _as_text(out)
    if "zoneinfo/" in text:
        return text.split("zoneinfo/")[-1].strip()
    return ""


def set_identity(computer_name: str | None = None, comment: str | None = None, host_ip: str | None = None) -> dict:
    """Update panel-stored identity; ComputerName needs user approval via scutil (may need admin)."""
    patch = {}
    msgs = []
    if comment is not None:
        # Scrubbed before it becomes YAML/JSON: a lone ``\ud800`` in the body
        # can otherwise be persisted raw into services.yaml, where every
        # consumer had to re-scrub it forever (and the patch dict itself could
        # never be JSON-encoded again).
        comment_text = _as_text(comment)
        if len(comment_text) > MAX_COMMENT:
            raise api_error("identity.value_too_long", field="comment", max=MAX_COMMENT)
        patch["server_comment"] = comment_text
    if host_ip is not None:
        host_ip_text = _as_text(host_ip).strip()
        if len(host_ip_text) > MAX_HOST_IP:
            raise api_error("identity.value_too_long", field="host_ip", max=MAX_HOST_IP)
        patch["host_ip"] = validate_host_ip(host_ip_text)
    if patch:
        # The saver is a seam this module does not own (tests and tooling
        # patch it, and hub.config's own failures arrive as coded
        # HTTPExceptions).
        try:
            update_settings(patch)
        except HTTPException:
            raise
        except _CONTROL_FLOW:
            raise
        except BaseException:
            raise api_error("settings.save_failed")
        msgs.append("Panel settings updated")
    if computer_name:
        name = str(computer_name).strip()
        if (
            not name
            or len(name) > 63
            or name.startswith("-")
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name)
            or not _encodable(name)
        ):
            raise api_error("identity.bad_name")
        # Try without sudo first.
        rc, out, err = _spawn([SCUTIL, "--set", "ComputerName", name], 5)
        # _rc_int: an rc-subclass ``__ne__`` bomb from a patched/odd ``sh``
        # can otherwise detonate this bare probe and 500 PUT /api/identity; a
        # bomb reads as failure and takes the privileges-message branch.
        if _rc_int(rc) != 0:
            if _scutil_missing(rc, err):
                # A vanished scutil can otherwise answer ok:true with a
                # message blaming administrator privileges — the rename was
                # silently lost.
                raise api_error("identity.scutil_missing")
            # Malformed ``\ud800`` in scutil stderr can otherwise trigger HTTP
            # 500 PUT /api/identity.
            msgs.append(
                "Setting ComputerName needs administrator privileges: "
                + _as_text(_pick(err, out))
            )
        else:
            msgs.append("ComputerName set")
            # _spawn even though the answer is discarded: a raising runner can
            # otherwise trigger HTTP 500 the request here, after ComputerName
            # had already been renamed through the guarded spawn above.
            local_name = _local_hostname(name)
            if not local_name:
                msgs.append("LocalHostName unchanged: the name has no letters or digits it can use")
            else:
                lrc, _lout, _lerr = _spawn([SCUTIL, "--set", "LocalHostName", local_name], 5)
                if _rc_int(lrc) != 0:
                    msgs.append("LocalHostName could not be set: " + local_name)
    try:
        identity = get_identity()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        identity = {}
    if not _isa(identity, dict):
        identity = {}
    return {
        "ok": True,
        "message": _as_text("; ".join(msgs) or "No changes"),
        "identity": identity,
    }
