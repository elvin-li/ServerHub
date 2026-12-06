"""Bookmark / quick_link health checks — green / gray / red.

health:
  ok      — reachable (green)
  stopped — the linked service/VM is deliberately stopped (gray)
  error   — expected online but the probe failed / unexpected exception (red)
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from hub.config import cfg
from hub.host_address import resolve_value
from hub.http_guard import _ip_from_host, is_numeric_host
from hub.errors import exc_detail
from hub.util import LazyPool, cached_snapshot, fan_out, strftime_now
from hub import _safe

_TTL = 120.0
_pool = LazyPool(2, "hub-bookmarks")


def shutdown_executor() -> None:
    _pool.shutdown()

#: Real control flow must keep propagating even through the bomb guards:
#: swallowing a Ctrl-C or an interpreter shutdown to save one bookmark row
#: would turn the sanitizer into a hang. Everything else BaseException-shaped
#: that a malformed raises out of its own hooks is a bomb like any other —
#: every guard below can otherwise stop at ``except Exception``, so a
#: malformed whose hooks raise a *BaseException* subclass (the
#: jobs13/nas13/assistant13 watchdog/timeout shape) sailed past every net at
#: once and would otherwise trigger HTTP 500 on GET /api/bookmarks raw.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: A probe is an HTTP reachability check, nothing else.  urlopen also speaks
#: file:, ftp: and data:, and bookmark URLs are not all typed by the operator --
#: some are derived from container labels and VM metadata discovered at runtime --
#: so a "bookmark" could otherwise make the panel read a local file and report
#: its status back through the dashboard.
_ALLOWED_SCHEMES = frozenset({"http", "https"})

#: Suffixes that mean "a host on my own network", where a self-signed
#: certificate is the norm rather than a sign of interception.
_PRIVATE_SUFFIXES = (".local", ".lan", ".internal", ".home", ".arpa")

#: Names that must never be probed. ``localhost`` is the panel itself;
#: ``metadata`` / ``metadata.google.internal`` are cloud IMDS aliases.
_BLOCKED_PROBE_NAMES = frozenset({
    "localhost",
    "metadata",
    "metadata.google.internal",
})


def _is_blocked_probe_host(host: str) -> bool:
    """Loopback, link-local (including 169.254.169.254), and IMDS names.

    Bookmark URLs come from quick_links and from discovered container/VM
    labels. Probing those would turn the dashboard into a LAN SSRF client
    against the panel, the metadata service, and other loopback listeners.
    """
    name = (host or "").strip().strip("[]").lower()
    if not name or name in _BLOCKED_PROBE_NAMES:
        return True
    # Same decimal / hex / IPv4-mapped parse as notify and Immich: ipaddress
    # rejects ``2852039166``, which is 169.254.169.254, and can otherwise pass
    # as a single-label LAN name (TLS off, then a connect to IMDS).
    addr = _ip_from_host(name)
    if addr is None:
        # A number-only host we cannot classify (``0x1a9fea9fe``,
        # ``6425673729``) is still an IP literal to libc, and macOS wraps it
        # to its low 32 bits: 169.254.169.254 and 127.0.0.1 respectively.
        return is_numeric_host(name)
    return bool(
        addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
    )


def _is_private_host(host: str) -> bool:
    """Whether *host* is a LAN name we may probe with TLS verification off.

    RFC1918, ``.local`` / ``.lan`` / similar suffixes, and dotless short names
    are the Heimdall-style home-NAS case. Loopback, link-local, and unspecified
    addresses are not LAN for this purpose — they are blocked by
    :func:`_is_blocked_probe_host` before a socket is opened.

    Deliberately decided from the literal hostname and *not* from a DNS lookup.
    A resolver is not a trustworthy input for a security decision: split-horizon
    DNS, and fake-IP proxies such as Clash or Surge, map every public name into a
    private-looking range (198.18.0.0/15 in the case that surfaced this), which
    would have silently turned verification off for the entire internet.
    """
    name = (host or "").strip().strip("[]").lower()
    if not name or _is_blocked_probe_host(name):
        return False
    if name.endswith(_PRIVATE_SUFFIXES):
        return True
    addr = _ip_from_host(name)
    if addr is not None:
        return bool(addr.is_private)
    # Not a literal address.
    return (
        "." not in name and ":" not in name and any(c.isalpha() for c in name)
        and not is_numeric_host(name)
    )


class _SchemeSafeRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that leave http/https.

    Without this, validating the bookmark URL up front is pointless: the remote
    server can answer 302 to a file: or ftp: location and urllib will follow it.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        if (parts.scheme or "").lower() not in _ALLOWED_SCHEMES:
            return None
        dest = parts.hostname or ""
        src = urllib.parse.urlsplit(getattr(req, "full_url", "") or "").hostname or ""
        # Loopback / link-local / IMDS are refused from every source, including
        # a LAN bookmark that 302s onto 169.254.169.254. A public bookmark that
        # 302s onto RFC1918 is still SSRF. LAN→LAN redirects stay allowed: that
        # is how a home NAS bookmark follows its own login bounce.
        if _is_blocked_probe_host(dest):
            return None
        if _is_private_host(dest) and not _is_private_host(src):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _BlockedPeer(OSError):
    """Every address the probe host resolved to is loopback / link-local / IMDS."""

    def __init__(self):
        super().__init__("blocked host")


def _peer_blocked(ip) -> bool:
    return bool(
        ip is None
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
    )


def _checked_connect(host: str, port: int, timeout):
    """Resolve *host* once and dial the first answer that is not blocked."""
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    last: OSError = _BlockedPeer()
    for _fam, _type, _proto, _canon, sa in infos:
        if _peer_blocked(_ip_from_host(str(sa[0]).split("%", 1)[0])):
            continue
        try:
            return socket.create_connection((sa[0], port), timeout)
        except OSError as exc:
            last = exc
    raise last


class _CheckedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _checked_connect(self.host, self.port, self.timeout)


class _CheckedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        sock = _checked_connect(self.host, self.port, self.timeout)
        try:
            context = getattr(self, "_context", None) or ssl.create_default_context()
            self.sock = context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            try:
                sock.close()
            except OSError:
                pass
            raise


class _CheckedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_CheckedHTTPConnection, req)


class _CheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        context = self._context

        def factory(*args, **kwargs):
            kwargs.setdefault("context", context)
            return _CheckedHTTPSConnection(*args, **kwargs)

        return self.do_open(factory, req)


def _probe_ms(t0: float) -> int:
    """Finite elapsed ms. Malformed ``time.time() = inf`` would otherwise raise
    OverflowError on GET /api/bookmarks.
    """
    try:
        ms = int((time.time() - t0) * 1000)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # BaseException, not the (TypeError, ValueError, OverflowError) trio:
        # a malformed clock whose arithmetic hooks raise anything else — a
        # BaseException-subclass bomb included — escaped the narrower net, and
        # two of this helper's three call sites sit *inside* ``_probe``'s own
        # except handlers where nothing above caught it.
        return 0
    if ms != ms or ms in (float("inf"), float("-inf")):
        return 0
    return ms


def _probe(url: str, timeout: float = 3.0) -> dict:
    t0 = time.time()
    try:
        parts = urllib.parse.urlsplit(url)
        scheme = (parts.scheme or "").lower()
        if scheme not in _ALLOWED_SCHEMES:
            return {"ok": False, "status": None, "ms": 0,
                    "error": f"unsupported scheme: {scheme or 'none'}"}
        if _is_blocked_probe_host(parts.hostname or ""):
            return {"ok": False, "status": None, "ms": 0,
                    "error": "blocked host"}
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": "ServerHub-BookmarkProbe/1.0"},
        )
        # Checked handlers on every hop, redirects included: each connection
        # resolves once and dials only an address that passed the check.
        handlers: list = [_SchemeSafeRedirects, _CheckedHTTPHandler()]
        if scheme == "https":
            if _is_private_host(parts.hostname or ""):
                # LAN service: a self-signed certificate is expected here, and
                # there is no meaningful interception risk inside the home network.
                ctx = ssl._create_unverified_context()
            else:
                # Public host: verify, so a network attacker cannot decide what
                # the dashboard reports about an internet-facing service.
                ctx = ssl.create_default_context()
            handlers.append(_CheckedHTTPSHandler(context=ctx))
        else:
            # An http bookmark may 302 to https: verify that hop by default.
            handlers.append(_CheckedHTTPSHandler(context=ssl.create_default_context()))
        # Empty ProxyHandler so HTTP(S)_PROXY cannot take this probe (and its
        # Host decision) to a resolver we did not check — the same hole notify
        # and the remote catalog already closed.
        handlers.append(urllib.request.ProxyHandler({}))
        # One opener so the scheme-safe redirect handler applies on every path.
        opener = urllib.request.build_opener(*handlers)
        with opener.open(req, timeout=timeout) as r:
            code = r.status
            r.read(256)
        ms = _probe_ms(t0)
        ok = 200 <= code < 400
        return {"ok": ok, "status": code, "ms": ms, "error": None}
    except urllib.error.HTTPError as e:
        try:
            ms = _probe_ms(t0)
            # 401/403 still means service is up
            ok = e.code in (401, 403)
            # _error_text, not a bare exc_detail: a junk ``reason`` (a plain
            # object riding a malformed HTTPError) rendered its default
            # object.__repr__ — a raw heap address — verbatim into this cell.
            return {"ok": ok, "status": e.code, "ms": ms, "error": _error_text(getattr(e, "reason", e), 120)}
        finally:
            close = getattr(e, "close", None)
            if callable(close):
                try:
                    close()
                except BaseException:
                    pass
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        # BaseException, not Exception: a raw-kept str-subclass url whose
        # ``find`` / ``strip`` / ``__bool__`` hooks raise a BaseException
        # subclass would fail on urlsplit / the host gates past the old net,
        # rode through the fan_out batch and would otherwise trigger HTTP 500
        # on the whole list route. The host gates run before any socket opens,
        # so a bomb still fails closed — the row reads error, no probe
        # happens. _error_text: a hook exception carrying a junk arg leaked
        # that arg's default repr — a heap address — into this cell.
        ms = _probe_ms(t0)
        return {"ok": False, "status": None, "ms": ms, "error": _error_text(e, 120)}


_isinst = _safe.safe_isinstance


_real = _safe.safe_real


def _key_text(value) -> str | None:
    """Coerce a YAML/backend malformed into a scrubbed lookup key, or None.

    * YAML hex/octal integers load uncapped (``int(x, 16)`` is exempt from
    CPython's 4300-digit conversion limit), so a malformed ``service: 0xFF…``
    arrived *already-int* and the bare ``str(key)`` raised the digit-cap
    ValueError — a 500 on GET /api/bookmarks from the lookup, and a
    silently-empty backend index from ``put``. The probe is a str() attempt,
    not an ``isinstance(key, str)`` gate: a finite numeric id (``id: 8080``)
    must keep matching its backend row. * inventories publish names scrubbed
    (``vms_svc._as_text``) while YAML ``service: "cam\\ud800"`` stayed raw, so
    the two sides of the index keyed by different forms and a stopped VM's
    bookmark probed red instead of gray. Keys are scrubbed on both put and
    lookup.

    Keyed off the *real* storage (``_real``), not the claim: the old gates
    asked ``_isinst``, which consults a lying ``__class__`` whenever the
    real-MRO check misses, so a genuine str ``service:`` lying ``int`` was
    steered into the int arm, refused by the unbound ``int.__index__``, and
    dropped at the wrong rank — and a genuine str/int lying ``bool`` was
    dropped by the bool gate outright — so a stopped VM's bookmark probed
    red instead of gray even though the key text was right there.  A claim
    with no str/int storage underneath keeps the old None drop.
    
    """
    if _real(value, bool):
        return None
    if _real(value, int):
        if type(value) is not int:
            try:
                # Base coercion to an exact int (the modules5 rule): an
                # int-subclass ``__str__`` bomb riding ``service:`` can
                # otherwise raise past the ValueError-only catch below and 500
                # GET /api/bookmarks out of ``_resolve_backend``'s lookup.
                # BaseException, not Exception: an ``__index__`` bomb raising
                # a BaseException subclass sailed past the old net too.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
        try:
            # ``except ValueError`` stays exactly this narrow (the pinned
            # union guard): *value* is an exact int here, so ``str()`` can
            # only raise the digit-cap ValueError — no hook of the malformed
            # runs on this line anymore.
            s = str(value)
        except ValueError:
            return None
    elif _real(value, str):
        s = value
    else:
        return None
    return _utf8_text(s) or None


_mapping_get = _safe.mapping_get


def _plain_dict(value) -> dict | None:
    return _safe.plain_dict(value, copy_exact=True)


def _cmp_text(value) -> str:
    """*value* as an exact str for ``==`` / ``in`` decisions, else ``""``."""
    if not _isinst(value, str):
        return ""
    return _utf8_text(value)


def _cfg_get(key: str):
    """One config read, or None — a malformed config bomb cannot 500 through.

    * a ``cfg`` that raises, or answers a non-mapping (None after a torn
      reload) — the ``.get`` AttributeError'd;
    * a dict-*subclass* config whose ``.get`` is a bomb (the usage5 row
      class riding the whole mapping instead of one row) — bypassed here
      by the unbound ``dict.get``, which reads the C-level storage;
    * a hash-shadowing key: a str-subclass key whose ``__hash__`` matches
      ``"quick_links"`` / ``"overrides"`` but whose ``__eq__`` raises.
      One subclass key degrades the whole dict to the generic lookup, so
      even the *exact-str probe key*'s ``.get`` asks the stored bomb's
      ``__eq__`` first and raised out of a plain ``dict``.

    The shadow case falls back to an item scan so one bomb key costs only
    itself: a shadowed ``overrides`` must not take ``quick_links`` with it.
    
    """
    try:
        m = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # BaseException too: a cfg() raising a BaseException-subclass bomb (a
        # malformed watchdog/timeout shape) can otherwise sail past the old
        # net on the very first read of the request.
        return None
    if not _isinst(m, dict):
        return None
    try:
        return dict.get(m, key)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    try:
        pairs = list(dict.items(m))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    for pair in pairs:
        try:
            k, v = pair
            if type(k) is str and k == key:
                return v
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return None


_truthy = _safe.safe_truthy


def _backend_index() -> dict:
    """Map id / name / url → backend runtime info for expected-state checks."""
    idx: dict[str, dict] = {}

    def put(key, info: dict):
        s = _key_text(key)
        if not s:
            return
        idx[s] = info
        # also strip common prefixes
        if s.startswith("orb:"):
            idx[s[4:]] = info

    def put_url(url, info: dict):
        u = _key_text(url)
        if u:
            put("url:" + u.rstrip("/"), info)

    # Three unrelated inventories -- UTM, OrbStack and the container engine --
    # and none of them reads another's answer, yet this waited out their sum:
    # measured at six spawns in six waves, `utmctl list` then `orbctl list -f
    # json` then `orbctl list` then `docker ps -a`, one after another. Order
    # is restored below rather than taken from completion, and that matters
    # here beyond cosmetics: `put()` lets a later entry overwrite an earlier
    # one on the same key, so which backend wins a name collision is decided
    # by this sequence. `fan_out` returns results in submission order, so the
    # winner is the same one as when this ran top to bottom. Each collector
    # absorbs its own failure, where a single try/except can otherwise span
    # UTM and Orb together -- so an unavailable UTM also cost the Orb machines
    # their state, and every bookmark pointing at a stopped Orb machine got
    # probed over the network instead of being reported as stopped.
    # BaseException, not Exception, in each collector: an inventory raising a
    # BaseException-subclass bomb can otherwise sail past the old
    # per-collector net, ride the fan_out iteration into this builder's
    # future, and re-raise at ``f_idx.result()`` past *its* Exception-only net
    # — a raw 500 on GET /api/bookmarks from the pool thread.
    def utm_vms() -> list:
        try:
            from hub import vms_svc
            return list(vms_svc.list_utm_vms() or [])
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return []

    try:
        raw_settings = cfg().get("settings")
        apple_eng = isinstance(raw_settings, dict) and dict.get(raw_settings, "container_engine") == "apple"
    except _CONTROL_FLOW:
        raise
    except BaseException:
        apple_eng = False

    def orb_machines() -> list:
        if apple_eng:
            return []
        try:
            from hub import vms_svc
            return list(vms_svc.list_orb_machines() or [])
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return []

    def containers() -> list:
        if apple_eng:
            try:
                from hub import apple_container
                inv = apple_container.inventory("containers") or []
                return [
                    {
                        "id": row.get("name"),
                        "name": row.get("name"),
                        "state": "ok" if row.get("state") == "running" else "down",
                    }
                    for row in inv if isinstance(row, dict) and row.get("name")
                ]
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return []
        try:
            from hub.discovery.containers import discover_containers
            items, _ = discover_containers()
            return list(items or [])
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return []

    vm_rows, orb_rows, container_rows = fan_out(
        lambda collect: collect(), [utm_vms, orb_machines, containers], max_workers=3
    )

    # Per-row absorption, not one try spanning the loop: a single bomb row (a
    # dict-subclass ``.get`` bomb, or a ``__bool__`` bomb riding the ``or
    # "down"`` fallback) can otherwise abort the whole loop and silently wipe
    # every sibling's entry — so all their stopped bookmarks probed red
    # instead of gray. ``_plain_dict`` copies through C-level storage first,
    # so the row's own methods never run.
    for v in vm_rows + orb_rows:
        v = _plain_dict(v)
        if v is None:
            continue
        try:
            info = {
                "state": v.get("state") or "down",
                "status": v.get("status"),
                "kind": "vm",
                "backend": v.get("backend"),
                "name": v.get("name") or v.get("id"),
                "id": v.get("id"),
            }
            put(v.get("id"), info)
            put(v.get("uuid"), info)
            put(v.get("orb_name"), info)
            put(v.get("name"), info)
            put_url(v.get("url"), info)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # BaseException too: a stored shadow key riding a copied row's
            # C-level storage can otherwise blow this loop past the old net
            # and wipe every sibling's entry the same way as the Exception
            # twin.
            continue

    for c in container_rows:
        c = _plain_dict(c)
        if c is None:
            continue
        try:
            info = {
                "state": c.get("state") or "down",
                "status": c.get("detail") or c.get("status"),
                "kind": "container",
                "name": c.get("name") or c.get("id"),
                "id": c.get("id"),
            }
            put(c.get("id"), info)
            put(c.get("name"), info)
            put_url(c.get("url"), info)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue

    # overrides: map sid + url → best-effort (may fill gaps for launchd etc.)
    # _plain_dict, not a bare isinstance: a dict-subclass overrides mapping
    # whose ``items()`` raised can otherwise discard the entire index built
    # above, so every stopped VM's bookmark probed red instead of gray.
    # _cfg_get: a raising / non-mapping / bomb-keyed config can otherwise do
    # the same.
    raw_ov = _plain_dict(_cfg_get("overrides")) or {}
    for sid, raw in raw_ov.items():
        try:
            # resolve_value stays deliberately raise-on-junk (the bookmarks5
            # pin): the walk itself is the junk detector.
            ov = resolve_value(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        ov = _plain_dict(ov)
        if ov is None:
            continue
        key = _key_text(sid)
        if not key or key in idx:
            continue
        # only mark intentionally hidden/disabled as stopped if flag set.
        if _cmp_text(ov.get("expected")) == "stopped" or ov.get("disabled") is True:
            # _truthy: a __bool__-bomb name can otherwise raise out of the
            # ``or`` and cost the whole index the same way as the items()
            # bomb.
            name = ov.get("name")
            info = {
                "state": "stopped",
                "status": "disabled",
                "kind": "override",
                "name": name if _truthy(name) else key,
                "id": key,
            }
            put(key, info)
            put_url(ov.get("url"), info)

    return idx


def _index_lookup(idx: dict, key) -> dict | None:
    """Look up a backend row. YAML leftovers like ``service: [nginx]`` are unhashable.
    """
    if not _isinst(idx, dict):
        return None
    s = _key_text(key)
    if not s:
        return None
    row = idx.get(s)
    return row if _isinst(row, dict) else None


def _resolve_backend(link: dict, idx: dict) -> dict | None:
    """Find linked backend for a bookmark entry."""
    if not _isinst(link, dict):
        return None
    # _mapping_get throughout: a raw-kept row's hash-shadowing key (see
    # _mapping_get) can otherwise detonate these bound reads per link.
    for key in (
        _mapping_get(link, "service"),
        _mapping_get(link, "id"),
        _mapping_get(link, "vm"),
        _mapping_get(link, "backend_id"),
    ):
        hit = _index_lookup(idx, key)
        if hit is not None:
            return hit
    url = (_key_text(_mapping_get(link, "url")) or "").rstrip("/")
    if url:
        hit = _index_lookup(idx, f"url:{url}")
        if hit is not None:
            return hit
    # match override sid by identical url.
    raw_ov = _plain_dict(_cfg_get("overrides")) or {}
    for sid, raw in raw_ov.items():
        try:
            # raise-on-junk kept; the absorbing net widens (see _backend_index).
            # This copy runs per link on the request thread, where a
            # BaseException-shaped row bomb was a raw 500 past the old net.
            ov = resolve_value(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        ov = _plain_dict(ov)
        if ov is None:
            continue
        ou = (_key_text(ov.get("url")) or "").rstrip("/")
        if ou and ou == url:
            hit = _index_lookup(idx, sid)
            if hit is not None:
                return hit
    return None


def _compose_result(link: dict, probe: dict | None, backend: dict | None) -> dict:
    """Merge HTTP probe + backend expected-state into tri-state health."""
    if not _isinst(backend, dict):
        backend = None
    # _truthy, not a bare ``or``: a __bool__-bomb id/service value can
    # otherwise raise here and 500 the list route with every healthy sibling
    # row.
    lid = _mapping_get(link, "id")
    service = _mapping_get(link, "service")
    base = {
        "name": _mapping_get(link, "name"),
        "url": _mapping_get(link, "url"),
        "id": lid if _truthy(lid) else service,
        "service": service if _truthy(service) else lid,
    }
    # _cmp_text throughout: these compares can otherwise run raw, so an __eq__
    # bomb riding a backend row's state / status / kind would otherwise
    # trigger HTTP 500 on the list route from here — the tuple membership asks
    # the subclass first.
    b_state = _cmp_text((backend or {}).get("state"))
    # intentional stop / suspended (treat suspended as stopped-ish warn gray? user said 主动停止=灰)
    if b_state in ("stopped", "down") and _cmp_text((backend or {}).get("kind")) == "vm":
        # VM: "stopped" = intentional; legacy "down" from old code treated as stopped for VMs
        # after our fix VMs use "stopped"; keep both
        if b_state == "stopped" or _cmp_text((backend or {}).get("status")) in (
            "stopped", "stop", "exited", "created", "shutdown"
        ):
            return {
                **base,
                "ok": False,
                "health": "stopped",
                "status": None,
                "ms": None,
                "error": None,
                "reason": "backend_stopped",
                "backend": {
                    "id": backend.get("id"),
                    "name": backend.get("name"),
                    "kind": backend.get("kind"),
                    "state": backend.get("state"),
                    "status": backend.get("status"),
                },
            }
    if b_state == "stopped":
        return {
            **base,
            "ok": False,
            "health": "stopped",
            "status": None,
            "ms": None,
            "error": None,
            "reason": "backend_stopped",
            "backend": {
                "id": (backend or {}).get("id"),
                "name": (backend or {}).get("name"),
                "kind": (backend or {}).get("kind"),
                "state": b_state,
                "status": (backend or {}).get("status"),
            },
        }

    probe = probe or {"ok": False, "status": None, "ms": None, "error": "no probe"}
    if probe.get("ok"):
        health = "ok"
    else:
        # expected online (or unlinked) but unreachable → red
        health = "error"

    return {
        **base,
        "ok": health == "ok",
        "health": health,
        "status": probe.get("status"),
        "ms": probe.get("ms"),
        "error": probe.get("error"),
        "reason": None if health == "ok" else "probe_failed",
        "backend": (
            {
                "id": backend.get("id"),
                "name": backend.get("name"),
                "kind": backend.get("kind"),
                "state": backend.get("state"),
                "status": backend.get("status"),
            }
            if backend
            else None
        ),
    }




#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never bookmark data.
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")


def _error_text(exc, cap: int = 120) -> str:
    """``exc_detail`` with the address belt for the probe ``error`` cells.

    ``exc_detail`` renders an exception's *message objects* through ``str()``,
    so a stale exception carrying a junk arg — or an ``HTTPError`` whose
    ``reason`` is junk — answered the default ``object.__repr__``: ``<X object
    at 0x7f...>``, a raw heap address, which the row's ``error`` cell carried
    verbatim onto GET /api/bookmarks. The final ``_jsonable`` scrub cannot
    catch it there: by then the cell is *real str storage*, which is data and
    stays verbatim (the bookmarks12 pin). The belt belongs at this seam
    instead — a probe error is coerced rendering, never operator data — and
    degrades the whole cell to the same ``"error"`` token ``exc_detail``
    already answers for a message it cannot read at all.
    """
    try:
        text = exc_detail(exc, cap)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return "error"
    if type(text) is not str:
        return "error"
    return "error" if _ADDR_REPR_RE.search(text) else text




_str_text = _safe.str_text
_decode_bytes = _safe.decode_bytes_or_str
_utf8_text = _safe.as_text


_jsonable = _safe.jsonable


@cached_snapshot(_TTL)
def list_bookmarks() -> dict:
    """Bookmark health, cached for _TTL with one in-flight refresh.

    This cache had no lock at all before, which cost two things on a dashboard with
    more than one tab open: the probe sweep ran once per concurrent request instead
    of once -- up to eight HTTP probes each, the entire cost of this module -- and
    the two-key publish could be observed half-applied, so a reader saw the new
    timestamp beside the previous payload and served a stale answer as fresh for a
    whole TTL.
    """
    # The backend inventory does not read the link list, and resolving the links
    # reaches the host address -- a route lookup followed by an `ipconfig`, two
    # spawns deep -- so the two overlap instead of queueing.  Together with the
    # fan-out inside `_backend_index`, this took the endpoint from six spawns in six
    # waves to the same six in two.
    #
    # `_backend_index` is the one that can be slow (three CLIs), so it is submitted
    # first; the link resolution is then this thread's own work rather than a wait.
    f_idx = _pool.submit(_backend_index)

    # _cfg_get: the very first read of the request.
    raw_links = _cfg_get("quick_links")
    # Materialised once, off the *real* storage: the old bound
    # ``list(raw_links)`` dispatched a list-subclass ``__iter__`` bomb —
    # first a 500 from the exception handler itself (it raised a second
    # time out of the identical call in the except fallback), then, once
    # absorbed, a silent wipe of every perfectly renderable row the real
    # C-level storage held.  The unbound ``base.__iter__`` snapshot reads
    # that storage without running the override (the modules14 registry-
    # rank rule), and each base is tried against the real layout so a
    # lying ``__class__`` cannot steer the read; a total impostor fails
    # every base and keeps the old empty-list drop.
    base_links: list = []
    if _isinst(raw_links, list):
        # Both bases against the gate's claim: a genuine tuple lying
        # ``list`` recovers through ``tuple.__iter__``; an honest tuple
        # never passed this gate before and still does not.
        for base in (list, tuple):
            if not _real(raw_links, base):
                continue
            try:
                base_links = list(base.__iter__(raw_links))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
            break
    try:
        # raise-on-junk kept (the bookmarks5 pin): resolve_value's walk is the
        # junk detector and this absorb is its contract.
        links = resolve_value(list(base_links))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        links = base_links
    if not _isinst(links, list):
        links = []
    # Plain-dict every row up front: resolve_value launders well-behaved rows
    # into plain dicts, but its all-or-nothing fallback keeps the raw list
    # when any single row bombs, so a dict-subclass ``.get`` bomb can
    # otherwise ride into every loop below and 500 the route. Non-dict junk
    # rows were already skipped everywhere; dropping them here changes
    # nothing.
    links = [row for row in (_plain_dict(l) for l in links) if row is not None]
    # Launder real-str urls up front: resolve_value normally answers exact
    # strs, but its all-or-nothing fallback keeps the whole list raw when a
    # sibling row bombs, so a raw-kept str-subclass ``__bool__`` / ``__len__``
    # bomb url can otherwise trigger HTTP 500 the dedupe loop's bare ``not u``
    # and, even short of that, to vanish its row at the ``_truthy`` probe gate
    # — though the underlying url text was fine. The unbound ``str.encode``
    # reads the C-level storage, so only a value with *real* str storage is
    # rewritten; a lying ``__class__`` impostor raises here and keeps its
    # existing drop/error path.
    for row in links:
        # _mapping_get: a raw-kept row's hash-shadowing ``url`` key can
        # otherwise detonate this bound read — the first seam of the request
        # loop.
        u = _mapping_get(row, "url")
        if _isinst(u, str) and type(u) is not str:
            try:
                row["url"] = str.encode(u, "utf-8", "replace").decode("utf-8")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
    # _plain_dict, not a bare isinstance: an overrides mapping whose
    # ``items()`` raised can otherwise trigger HTTP 500 the merge loop below.
    overrides = _plain_dict(_cfg_get("overrides")) or {}
    # also from overrides urls
    for sid, raw in overrides.items():
        try:
            # raise-on-junk kept; only the absorbing net widens (see above).
            ov = resolve_value(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
        ov = _plain_dict(ov)
        if ov is None:
            continue
        # _truthy: a __bool__-bomb url or name value can otherwise raise
        # straight out of this ``and`` / ``or`` and 500 the route.
        if _truthy(ov.get("url")) and ov.get("hide") is not True:
            name = ov.get("name")
            if not _truthy(name):
                name = sid
            # Laundered compare on *both* sides: the left is a link url that
            # survived resolve_value's all-or-nothing fallback, and a str
            # *subclass* ``__eq__`` bomb there is called first even on the
            # right (subclass reflected-first rule). The right is the override
            # url — resolve_value launders strs, but passes other types
            # through raw, so a non-str ``url:`` __eq__ bomb can otherwise
            # trigger HTTP 500 this dedupe from the reflected side. A non-str
            # url can never equal a str link url, so it skips the scan
            # entirely.
            ov_url = ov["url"]
            ov_cmp = _utf8_text(ov_url) if _isinst(ov_url, str) else None
            # _mapping_get in the scan: a raw-kept link row's shadow ``url``
            # key can otherwise detonate the bound read inside this any().
            if ov_cmp is None or not any(
                _isinst(l, dict)
                and _isinst(_mapping_get(l, "url"), str)
                and _utf8_text(_mapping_get(l, "url")) == ov_cmp
                for l in links
            ):
                links.append({
                    "name": name,
                    "url": ov["url"],
                    "id": sid,
                    "service": sid,
                })

    try:
        idx = f_idx.result()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # `_backend_index` already absorbs per-CLI failures; this is the last
        # net so a raise there still leaves the bookmark list.
        idx = {}
    if not _isinst(idx, dict):
        idx = {}

    # decide which need probe
    to_probe = []
    preassigned: dict[int, dict] = {}  # link index → result without probe
    for i, link in enumerate(links):
        # _truthy: a __bool__-bomb url value can otherwise raise out of the
        # bare ``not link.get("url")`` and 500 the route.
        if not _isinst(link, dict) or not _truthy(_mapping_get(link, "url")):
            continue
        backend = _resolve_backend(link, idx)
        # _cmp_text on state / status / kind: a __bool__-bomb status can
        # otherwise raise out of a bare ``str(… or "")`` here, and an
        # __eq__-bomb state / kind then would otherwise trigger HTTP 500 on
        # the compares below the same way — at decision time, after the index
        # had already been built.
        b_state = _cmp_text((backend or {}).get("state"))
        vm_status = _cmp_text((backend or {}).get("status")).lower()
        if b_state == "stopped" or (
            backend
            and _cmp_text(backend.get("kind")) == "vm"
            and vm_status in (
                "stopped", "stop", "exited", "created", "shutdown"
            )
        ):
            preassigned[i] = _compose_result(link, None, backend)
        else:
            to_probe.append((i, link, backend))

    def probe(url: str) -> dict:
        """Never raises: one unreachable bookmark must not drop the other rows."""
        try:
            return _probe(url)
        except _CONTROL_FLOW:
            raise
        except BaseException as e:  # noqa: BLE001 -- surfaced in the row
            # _error_text: same address belt as _probe's own seams — a
            # junk arg riding the escape leaked its repr into the cell.
            return {"ok": False, "status": None, "ms": 0, "error": _error_text(e, 120)}

    probes: dict[int, dict] = {
        i: _compose_result(link, result, backend)
        for (i, link, backend), result in zip(
            to_probe, fan_out(probe, [_mapping_get(link, "url") for _, link, _ in to_probe])
        )
    }

    ordered = []
    seen = set()
    for i, link in enumerate(links):
        if not _isinst(link, dict):
            continue
        # _mapping_get: same raw-kept shadow-``url`` class as the probe
        # decision loop — this dedupe runs after every probe succeeded.
        u = _mapping_get(link, "url")
        if not _isinst(u, str):
            continue
        # Exact-str copy *before any truthiness*: the old ``… or not u`` asked
        # the raw value for ``bool()`` first, so a raw-kept str subclass
        # ``__bool__`` / ``__len__`` bomb (resolve_value's all-or-nothing
        # fallback keeps the whole list raw when a sibling row bombs) and a
        # lying ``__class__`` str impostor with a bomb ``__bool__`` — admitted
        # by ``_isinst``, never laundered because it is not a real str — both
        # would otherwise trigger HTTP 500 on the route from this dedupe,
        # after every probe had already succeeded. ``_utf8_text`` answers an
        # exact str, so ``not u`` / ``u in seen`` / ``seen.add`` below cannot
        # ask the malformed anything. The same copy already guarded the hash
        # side (a raw-kept ``__hash__`` bomb / ``__hash__ = None`` url can
        # otherwise trigger HTTP 500 the membership check).
        u = _utf8_text(u)
        if not u or u in seen:
            continue
        if i in preassigned:
            ordered.append(preassigned[i])
            seen.add(u)
        elif i in probes:
            ordered.append(probes[i])
            seen.add(u)

    up = sum(1 for r in ordered if r.get("health") == "ok")
    stopped = sum(1 for r in ordered if r.get("health") == "stopped")
    down = sum(1 for r in ordered if r.get("health") == "error")
    v = {
        "bookmarks": ordered,
        "up": up,
        "stopped": stopped,
        "down": down,
        "checked_at": strftime_now("%H:%M:%S"),
    }
    cleaned = _jsonable(v)
    return cleaned if _isinst(cleaned, dict) else v
