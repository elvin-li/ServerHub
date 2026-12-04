from __future__ import annotations

import glob
import hashlib
import plistlib
import socket
import ssl
from pathlib import Path

from hub.adaptive import (
    _classify_head,
    _utf8_text,
    enrich_service,
    friendly_name,
    guess_group,
    ports_for_pid,
    ports_from_plist,
    url_from_plist,
)
from hub.config import override
from hub.group_rules import configured_group_rules, resolve_group
from hub.host_address import resolve_template
from hub.launchd_cache import _EMPTY as _EMPTY_LISTING
from hub.launchd_cache import listing as launchd_listing, read_plist_cached
from hub.paths import AGENTS_DIR
from hub.proc_utils import pids_for_argv
from hub.service_signatures import configured_signatures, identify
from hub.stale_runtime import pid_exe_path
from hub.util import fan_out, port_open, read_bytes_capped

_ORIG_PORT_OPEN = port_open
_ORIG_READ_BYTES_CAPPED = read_bytes_capped

#: Leftover multi-MB LaunchAgent plist used to OOM GET /api/status.
_PLIST_CAP = 256 * 1024
#: Match adaptive._PROBE_TIMEOUT_S: a local UI answers in milliseconds, and
#: stacking a TLS handshake after a hang used to add a second full wait to
#: every /api/status poll (the ESPHome-on-deleted-python case).
_HTTP_TIMEOUT = 0.6
#: Handshake only.  350ms was enough on an idle loopback and too tight when
#: the host was at 100% CPU — Sunshine :47990 flapped to
#: "HTTP not answering" for one alert cycle (alerts.jsonl, 2026-08-18).
_TLS_TIMEOUT = 0.8
_TLS_CTX = ssl._create_unverified_context()
_HTTP_REQ = (
    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
    "User-Agent: ServerHub/status\r\nConnection: close\r\n\r\n"
)
#: One failed HTTP/TLS probe is not a verdict.  ESPHome on a deleted
#: interpreter fails every poll, so the third miss still surfaces within
#: two dashboard ticks.  Two timeouts under a multi-minute CPU spike
#: (alerts.jsonl, 2026-08-18 04:49, 96–100%) must not page the operator.
_HTTP_STRIKES = 3
_http_misses: dict[str, int] = {}

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

def _isinst(value, types) -> bool:
    """``isinstance`` that a leftover ``__class__`` bomb cannot 500 through.

    Fail-closed: a raising ``__class__`` property cannot 500 a JSON route.
    """
    try:
        return isinstance(value, types)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False



def _lan_fallback_host() -> str | None:
    try:
        from hub.host_address import host_ip
        ip = host_ip()
        if _isinst(ip, str) and ip and ip not in ("127.0.0.1", "localhost", "::1"):
            return ip
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    return None


def _tls_alive(port, host: str = "127.0.0.1") -> bool:
    """True when *host*:*port* completes a TLS handshake.

    Sunshine (and other TLS-only UIs) close a plaintext GET without a status
    line, so a header probe looks dead while ``https://127.0.0.1:*port*/``
    still answers 401.  A handshake is enough: this check is "the daemon is
    talking", not "the certificate is valid".
    """
    try:
        with socket.create_connection(
            (host, int(port)), timeout=_TLS_TIMEOUT,
        ) as raw:
            raw.settimeout(_TLS_TIMEOUT)
            with _TLS_CTX.wrap_socket(raw, server_hostname=host):
                return True
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _http_alive_on(host: str, port_n: int) -> tuple[bool, bool]:
    """Return ``(alive, refused)`` for an HTTP/TLS probe on *host*:*port_n*."""
    timed_out = False
    head = b""
    try:
        with socket.create_connection(
            (host, port_n), timeout=_HTTP_TIMEOUT,
        ) as sock:
            sock.settimeout(_HTTP_TIMEOUT)
            sock.sendall(_HTTP_REQ.format(port=port_n).encode())
            try:
                head = sock.recv(256)
            except (TimeoutError, socket.timeout):
                timed_out = True
    except (TimeoutError, socket.timeout):
        return False, False
    except ConnectionRefusedError:
        return False, True
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return (_tls_alive(port_n) if host == "127.0.0.1" else _tls_alive(port_n, host=host)), False
    if timed_out:
        return False, False
    if _classify_head(head):
        return True, False
    if head:
        # Spoke something that is not HTTP or TLS.  Do not spend a handshake
        # timeout confirming it — Redis on a URL override would hang here.
        return False, False
    return (_tls_alive(port_n) if host == "127.0.0.1" else _tls_alive(port_n, host=host)), False


def _http_alive(port) -> bool:
    """True when anything HTTP or TLS answers on loopback:*port* (or LAN IP if
    the daemon explicitly bound to the host's LAN interface instead of loopback).
    """
    try:
        port_n = int(port)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # YAML leftover ``port: .inf``: ``int(inf)`` is OverflowError, not
        # ValueError.  This probe runs behind ``fan_out``, which re-raises
        # and would empty GET /api/status rather than skip one agent.
        return False
    alive, refused = _http_alive_on("127.0.0.1", port_n)
    if alive:
        return True
    if refused:
        lan_ip = _lan_fallback_host()
        if lan_ip:
            lan_alive, _ = _http_alive_on(lan_ip, port_n)
            if lan_alive:
                return True
        return _tls_alive(port_n)
    return False


def _http_answering(label: str, alive: bool) -> bool:
    """True when the row should still read as HTTP-alive.

    The first miss is held; a later success clears the counter.  Tests reset
    :data:`_http_misses` so the first-miss behaviour is explicit.
    """
    key = str(label or "")
    if not key:
        return bool(alive)
    if alive:
        _http_misses.pop(key, None)
        return True
    n = _http_misses.get(key, 0) + 1
    _http_misses[key] = n
    return n < _HTTP_STRIKES


def _wants_http_probe(ctx: dict) -> bool:
    if not ctx.get("port"):
        return False
    sig = ctx.get("sig")
    # Signature says this port is not a web UI (redis, postgres, mqtt, …)
    # even if the operator also stored a docs URL on the override.
    if sig and sig.get("http") is False:
        return False
    if ctx.get("url"):
        return True
    return bool(sig and sig.get("http") is True)


def launchctl_table():
    """label -> (pid, status), from the shared listing (hub/launchd_cache.py).

    This module's own `launchctl list` was a fourth copy of the same read, and the
    only one spelled without an absolute path -- so it depended on the panel's PATH,
    which a LaunchAgent does not necessarily set.
    """
    return launchd_listing().jobs


_ORIG_LAUNCHCTL_TABLE = launchctl_table

#: Detail for a row whose launchd state could not be read this pass.
_LISTING_UNAVAILABLE = "launchd state unavailable (launchctl list failed or timed out)"
#: Detail for a row whose orphan check could not read the process table.
_PS_UNAVAILABLE = "process state unavailable (ps aux failed or timed out)"


def _launchctl_table_and_health():
    """``(table, failed)``: failed when ``launchctl list`` did not answer.

    A timed-out or failed listing comes back as the shared empty listing.  Read
    as data, it says no agent is loaded, and every KeepAlive job turned "down /
    Not loaded" at once on a loaded host.  A patched ``launchctl_table`` (tests)
    is taken at its word.
    """
    if launchctl_table is not _ORIG_LAUNCHCTL_TABLE:
        return launchctl_table(), False
    snap = launchd_listing()
    return snap.jobs, snap is _EMPTY_LISTING


def _probe_port(port) -> bool | None:
    """Port reachability that never raises, for use inside the pool."""
    try:
        if port_open(port):
            return True
        if port_open is _ORIG_PORT_OPEN:
            lan_ip = _lan_fallback_host()
            if lan_ip:
                return port_open(port, host=lan_ip)
        return False
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _renderable_port(value):
    """*value*, unless it is an int the encoder cannot render at all.

    A hand-edited hex leftover (``port: 0xfff…`` in an override, or a plist
    ``<integer>0x…</integer>`` — both parse uncapped because base 16 is
    exempt from CPython's int(str) digit cap) used to reach the
    ``f" · :{port}"`` detail lines below, whose int->str conversion raised
    the digit-cap ValueError and killed the whole collector — every launchd
    row silently vanished from /api/status and the Services page.
    """
    if type(value) is int:
        try:
            str(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    return value


def _enrich(entry):
    """``enrich_service`` for one item, absorbing its own failures.

    ``fan_out`` re-raises on iteration, so one service whose URL probe blew up
    would otherwise empty the whole service list rather than losing its own
    adaptive extras.
    """
    item, pl, pid = entry
    try:
        return enrich_service(item, pl=pl, pid=pid)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return item


def _annotate_ollama_agent(item: dict) -> None:
    """Tag LaunchAgents that actually start Ollama so the services table can find them.

    Cheap: a plist glob already cached by ``ollama_svc._candidate_labels``.  Does
    not probe :11434 — that belongs on the Ollama page, not on every status poll.
    """
    label = str(item.get("id") or "")
    if "ollama" not in label.lower():
        return
    try:
        from hub.ollama_svc import _candidate_labels

        if label not in _candidate_labels():
            return
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return
    if not item.get("port"):
        item["port"] = 11434
    detail = item.get("detail") or ""
    if "Ollama" not in detail:
        item["detail"] = f"{detail} · Ollama" if detail else "Ollama"


#: The parser the cache trusts, captured at import.  A patched
#: ``plistlib.loads`` (a test, a shim) bypasses the cache: it is called on
#: every pass and nothing it returns is kept.
_PLIST_LOADS = plistlib.loads
#: path -> (blake2b digest of the plist bytes, their parse), from the
#: previous discover_launchd pass.  Later passes share these dicts, so
#: nothing may mutate them.
_plist_cache: dict[str, tuple[bytes, dict]] = {}


def _parse_plist(path: str, raw, parsed: dict):
    """``plistlib.loads(raw)``, reusing the previous pass's parse of identical bytes.

    Every status build re-parsed every LaunchAgent plist (84 on the
    reference host).  Each parse builds an expat parser inside a reference
    cycle (its handlers are bound methods of the ``_PlistParser`` that owns
    it), so a build left about 1 MiB that only the cyclic GC frees, on top
    of the parsing CPU.  The file is still read on every pass, so an edit
    shows at once even when it keeps the size and mtime.  Each exact-dict
    parse goes into *parsed*, which becomes the next pass's cache, so a
    removed plist leaves the cache with it.
    """
    loads = plistlib.loads
    if loads is not _PLIST_LOADS or type(raw) is not bytes:
        return loads(raw)
    digest = hashlib.blake2b(raw, digest_size=16).digest()
    hit = _plist_cache.get(path)
    if hit is not None and hit[0] == digest:
        pl = hit[1]
    else:
        pl = loads(raw)
    if type(pl) is dict:
        parsed[path] = (digest, pl)
    return pl


def discover_launchd():
    global _plist_cache
    table, listing_failed = _launchctl_table_and_health()
    # Two network waits used to sit inside this loop, once per installed
    # LaunchAgent: the port reachability check (a connect that costs its whole
    # timeout when nothing is listening) and enrich_service, which probes a
    # detected port for an HTTP or HTTPS URL.  Fifteen agents therefore put
    # fifteen of each on /api/status, the endpoint the dashboard polls.
    #
    # So the work is staged instead: parse and resolve here, fan the connects out,
    # decide state from the answers, then fan the enrichment out.  Plist reads and
    # override lookups stay on this thread -- they are local and cheap, and
    # ports_for_pid already answers from a shared lsof snapshot.
    extras = configured_signatures()
    rules = configured_group_rules()
    contexts = []
    seen_labels: set[str] = set()
    parsed: dict = {}
    for path in sorted(glob.glob(f"{AGENTS_DIR}/*.plist")):
        try:
            if plistlib.loads is _PLIST_LOADS and read_bytes_capped is _ORIG_READ_BYTES_CAPPED:
                pl = read_plist_cached(path, _PLIST_CAP) or {}
            else:
                pl = _parse_plist(path, read_bytes_capped(path, _PLIST_CAP), parsed)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pl = {}
        if not _isinst(pl, dict):
            pl = {}
        stem = Path(path).stem
        # launchd registers the job under Label, which can differ from the
        # filename.  Using the stem made a renamed plist look "Not loaded"
        # and sent kickstart at the wrong id.
        # leftover RecursionError on ``str(Label)`` used to 500 GET /api/status.
        label = _utf8_text(pl.get("Label") or stem)
        if label in seen_labels:
            continue
        seen_labels.add(label)
        ov = override(label)
        if not ov and stem != label:
            ov = override(stem)
        if ov.get("hide"):
            continue
        interval = bool(pl.get("StartInterval") or pl.get("StartCalendarInterval"))
        arguments = pl.get("ProgramArguments") or []
        if not _isinst(arguments, list):
            arguments = []
        # Login helpers that delegate to LaunchServices are intentionally
        # one-shot: /usr/bin/open exits after handing the bundle to macOS. A
        # loaded job with exit code 0 is healthy even though it has no PID.
        launchservices_open = bool(
            pl.get("RunAtLoad")
            and arguments
            and arguments[0] == "/usr/bin/open"
        )
        pid, last = table.get(label, (None, None))
        loaded, running = pid is not None, pid not in (None, "-")
        ps_unavailable = False
        plist_disabled = bool(pl.get("Disabled"))

        # App-managed helpers (e.g. Baidu Netdisk) hold a singleton outside
        # launchd.  The agent stays loaded, exits on the lock, and used to
        # report Exited while the helper was healthy.  Match the full
        # ProgramArguments command prefix (never basename pgrep): host
        # zsh / true / cloudflared used to flip those rows to state=ok.
        # Disabled / interval / /usr/bin/open login jobs, and jobs launchd
        # has not listed, must not adopt.
        if (
            loaded
            and not running
            and not plist_disabled
            and not interval
            and not launchservices_open
            and arguments
        ):
            try:
                orphans = pids_for_argv(arguments, strict=True)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                orphans = []
            if orphans is None:
                # `ps aux` timed out or is held after a timeout: the helper
                # may well be running, so this row is unknown, not down.
                ps_unavailable = True
                orphans = []
            if orphans:
                pid = str(orphans[0])
                running = True

        # Adaptive port: override → plist args/env → live pid lsof
        port = _renderable_port(ov.get("port"))
        detected = [
            p for p in ports_from_plist(pl) if _renderable_port(p) is not None
        ]
        if port is None and detected:
            port = detected[0]
        if port is None and running and pid not in (None, "-"):
            live = ports_for_pid(pid)
            if live:
                port = live[0]
                detected = live

        url = resolve_template(ov.get("url") or url_from_plist(pl))
        name = ov.get("name") or friendly_name(label)
        group = ov.get("group") or resolve_group(
            {
                "id": label,
                "launchd": label,
                "port": port,
                "ports": detected,
            },
            fallback=guess_group(label, pl, interval),
            launchd_interval=interval,
            rules=rules,
        )
        # Signature library: a recognised binary gets its real name, and a
        # generic "Native Services" group yields to the signature category.
        # Overrides and more specific groups (Gateway, Homebrew, …) win.
        prog = ""
        raw_prog = pl.get("Program") or (arguments[0] if arguments else "")
        try:
            prog = Path(_utf8_text(raw_prog)).name if raw_prog else ""
        except (OSError, ValueError, TypeError):
            # _utf8_text, not str(): a hex plist ``<integer>`` Program past
            # the int->str digit cap used to raise the same ValueError again
            # right here and kill the whole collector — every launchd row
            # silently vanished from /api/status and the Services page.
            text = _utf8_text(raw_prog)
            prog = text.rsplit("/", 1)[-1] if text else ""
        sig = identify(prog, port, extras=extras)
        if not (sig and sig.get("confidence") == "high"):
            sig = None
        elif not ov.get("name"):
            name = sig["name"]
        if sig and not ov.get("group") and group == "Native Services":
            group = sig["category"]

        contexts.append({
            "label": label, "ov": ov, "pl": pl, "interval": interval,
            "launchservices_open": launchservices_open, "pid": pid, "last": last,
            "loaded": loaded, "running": running, "port": port,
            "ps_unavailable": ps_unavailable,
            "detected": detected, "url": url, "name": name, "group": group,
            "sig": sig,
        })
    # Rebuilt each pass, so a removed plist leaves the cache with it.
    _plist_cache = parsed

    # None where no port was resolved, matching the previous conditional.
    reachability = fan_out(
        lambda port: _probe_port(port) if port else None,
        [ctx["port"] for ctx in contexts],
    )

    # TCP-open is not "the UI works": ESPHome kept accepting connects on a
    # deleted Homebrew Python while HTTP/WS died in connection_made.  Probe
    # loopback HTTP only for agents that look like web UIs, and only after
    # TCP already answered — postgres/mqtt stay on the port check.
    http_needed = []
    for i, (ctx, p) in enumerate(zip(contexts, reachability)):
        if (
            ctx["running"]
            and p
            and not ctx["interval"]
            and not ctx["launchservices_open"]
            and _wants_http_probe(ctx)
        ):
            http_needed.append((i, ctx["port"]))
    http_ok: dict[int, bool] = {}
    if http_needed:
        answers = fan_out(_http_alive, [port for _, port in http_needed])
        http_ok = {
            i: _http_answering(contexts[i]["label"], bool(ok))
            for (i, _), ok in zip(http_needed, answers)
        }

    items = []
    for idx, (ctx, p) in enumerate(zip(contexts, reachability)):
        label, ov, pl = ctx["label"], ctx["ov"], ctx["pl"]
        interval, launchservices_open = ctx["interval"], ctx["launchservices_open"]
        pid, last = ctx["pid"], ctx["last"]
        loaded, running = ctx["loaded"], ctx["running"]
        port, detected = ctx["port"], ctx["detected"]
        url, name, group = ctx["url"], ctx["name"], ctx["group"]

        plist_disabled = bool(pl.get("Disabled"))
        if not running and plist_disabled:
            # Operator-disabled jobs are stopped, not crashed.  Interval
            # PhotosHub agents ship with Disabled=true and are absent from
            # `launchctl list`; calling that "down" filled Needs Attention.
            state, detail, actions = "stopped", "Disabled", ["start", "logs"]
        elif interval:
            if not loaded:
                state, detail = "down", "Not loaded"
            elif last not in ("0", None):
                # Calendar/interval jobs keep the last exit code until the
                # next run.  A 3:30 timeout would otherwise sit in 需关注
                # all day; freshness_svc already watches the artifact.
                state = "ok"
                detail = f"Loaded · scheduled task · last exit code {last}"
            else:
                state, detail = "ok", "Loaded · scheduled task"
            actions = ["run", "logs"] + (["stop"] if loaded else ["start"])
        elif launchservices_open and loaded:
            if last in ("0", None):
                state = "ok"
                detail = "loaded · opens app at login"
            else:
                state = "warn"
                detail = f"loaded · app open failed · exit {last}"
            actions = ["run", "logs", "stop"]
        elif running and (p is None or p):
            exe = None
            if pid not in (None, "-"):
                try:
                    exe = pid_exe_path(pid)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    exe = None
            exe_missing = False
            if exe:
                try:
                    exe_missing = not Path(exe).exists()
                except (OSError, ValueError, TypeError):
                    exe_missing = True
            if exe_missing:
                state = "warn"
                detail = f"Running on missing interpreter · pid {pid}"
                actions = ["restart", "stop", "logs"]
            elif http_ok.get(idx) is False:
                state = "warn"
                detail = f"Process alive but HTTP :{port} not answering"
                actions = ["restart", "stop", "logs"]
            else:
                state = "ok"
                detail = f"Running · pid {pid}" + (f" · :{port}" if port else "")
                actions = ["restart", "stop", "logs"]
        elif running:
            state, detail, actions = "warn", f"Process alive but port :{port} not responding", ["restart", "stop", "logs"]
        elif loaded and p is True and pl.get("KeepAlive"):
            # launchd's pid column is "-" (exec'd child, KeepAlive restart
            # window) but the configured port is already accepting.  p is
            # None means no port was resolved — that stays on the down
            # branch below.  A closed port (p is False) is not healthy.
            # Without KeepAlive nothing respawns the job, so a pid-less
            # agent stays "down" even if some other process owns the port.
            state = "ok"
            detail = f"Loaded · :{port} answering"
            actions = ["restart", "stop", "logs"]
        else:
            keep = bool(pl.get("KeepAlive"))
            if loaded and last not in ("0", None, "-", "") and keep:
                state, detail, actions = (
                    "down",
                    f"Crash-looping · last exit {last}",
                    ["start", "logs"],
                )
            elif loaded and last not in ("0", None, "-", ""):
                state, detail, actions = (
                    "down",
                    f"Exited · last exit {last}",
                    ["start", "logs"],
                )
            else:
                state, detail, actions = "down", ("Loaded but not running" if loaded else "Not loaded"), ["start", "logs"]
        if listing_failed and not loaded and state == "down":
            # "launchctl did not answer" is not "the job is unloaded": the
            # next sweep with a real listing decides, so a slow host does not
            # page every agent at once and a real outage still alerts.
            state, detail = "unknown", _LISTING_UNAVAILABLE
        elif ctx.get("ps_unavailable") and state == "down":
            # Same rule for the process table the orphan check reads: a held
            # or timed-out `ps aux` is no reading, and paging every
            # app-managed helper for it is a false outage.
            state, detail = "unknown", _PS_UNAVAILABLE
        if url and "open" not in actions:
            actions = list(actions) + ["open"]

        item = {
            "id": label,
            "kind": "launchd",
            "name": name,
            "state": state,
            "detail": detail,
            "url": url,
            "group": group,
            "actions": actions,
            "port": port,
        }
        if detected:
            item["meta"] = {"detected_ports": detected, "adaptive": not bool(ov.get("port"))}
            if not ov.get("port") or not ov.get("url") or not ov.get("name"):
                item["auto"] = True
        if ctx.get("sig"):
            item.setdefault("meta", {})["signature"] = ctx["sig"]
            item["signature"] = ctx["sig"]
        _annotate_ollama_agent(item)
        items.append((item, pl, pid if running else None))

    # keep enrich for any remaining gaps.  Independent per service, and it can
    # reach for a URL over the network, so it is the second thing worth
    # overlapping; fan_out preserves order, and this list is rendered.
    if len(_http_misses) > 256:
        for dead in [k for k in _http_misses if k not in seen_labels]:
            _http_misses.pop(dead, None)
    return fan_out(_enrich, items)
