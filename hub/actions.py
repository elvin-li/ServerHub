"""Start / stop / restart targets."""
from __future__ import annotations

import glob
import plistlib
import re
import shlex
import subprocess
import threading
import time
from pathlib import Path

from fastapi import HTTPException

from hub import cli_args
from hub.config import cfg
from hub.docker_cli import cli_on_disk, engine_up, looks_cli_vanished, looks_engine_down
from hub.errors import api_error
from hub.launchd_cache import invalidate_launchd
from hub.paths import AGENTS_DIR, BREW, DOCKER, ORB, UID, UTMCTL
from hub.util import read_bytes_capped, reap_async, sh, utf8_env

_PROCESS_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
#: Leftover multi-MB LaunchAgent plist used to OOM start/stop and GET registry.
_PLIST_CAP = 256 * 1024
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")


def _isinst(value, types) -> bool:
    """``isinstance`` that a leftover ``__class__`` bomb cannot 500 through.

    CPython's ``isinstance`` reads the operand's ``__class__`` whenever the
    real-type fast check misses, so a leftover whose ``__class__`` is a
    raising property blew unguarded gates in :func:`registry` (YAML apps /
    scripts rows, Orb machine rows), :func:`_plist_dict` (LaunchAgent
    loads), :func:`_registry_id`, and :func:`_script_argv` — POST
    ``/api/action`` and GET registry consumers answered HTTP 500 instead
    of dropping the junk row.  Fail-closed: treat the leftover as none of
    the claimed types.  A lying ``__class__`` (answers ``int``) is *not*
    an error and still reports its claim here.
    """
    try:
        return isinstance(value, types)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _as_text(value) -> str:
    """``sh`` leftovers arrive as int/None/bytes; leftover ``\\ud800`` used to 500 action JSON."""
    if value is None:
        return ""
    for base in (bytes, bytearray):
        try:
            return base.decode(value, "utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    try:
        return str.encode(str.__str__(value), "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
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
        return ""
    try:
        text = str.encode(text, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    return "" if _ADDR_REPR_RE.search(text) else text


def _path_is_file(path) -> bool:
    try:
        return Path(path).is_file()
    except OSError:
        return False


def _app_process_name(name: str) -> str:
    """Refuse osascript interpolation of an option-shaped or quoted process name."""
    try:
        value = str(name or "").strip()
    except ValueError:
        # A hand-edited hex leftover (``process: 0xfff…`` loads uncapped
        # through YAML) raised the int->str digit-cap ValueError here and
        # 500'd POST /api/action; it can never name a real process, so it
        # gets the same coded 400 as an option-shaped name.
        raise api_error("actions.bad_process_name")
    if not _PROCESS_NAME_RE.fullmatch(value):
        raise api_error("actions.bad_process_name")
    return value


def _script_argv(command) -> list[str]:
    if _isinst(command, (list, tuple)):
        # ``str()`` not ``_as_text``: leftover ``!!binary`` ``b'--all'`` must
        # stay ``"b'--all'"``, not decode into a real ``--all`` option.
        argv = []
        for part in command:
            try:
                argv.append(str(part))
            except ValueError:
                # A hand-edited hex leftover (``start: [cmd, 0xfff…]`` loads
                # uncapped through YAML) raised the int->str digit-cap
                # ValueError here and 500'd POST /api/action; the scalar path
                # already collapses the same leftover into this coded 400.
                raise api_error("actions.empty_script")
    else:
        try:
            argv = shlex.split(str(command))
        except ValueError:
            # Unmatched quotes (and other shlex parse errors) used to 500
            # start/stop of a script target instead of a 400.
            raise api_error("actions.empty_script")
    if not argv:
        raise api_error("actions.empty_script")
    # Leftover ``\ud800`` used to UnicodeEncodeError ``Popen`` on start.
    checked = cli_args.as_argv([_as_text(part) for part in argv])
    if checked is None:
        raise api_error("actions.empty_script")
    return checked


def _apple_script_action(meta: dict, action: str):
    apple_name = meta.get("apple_container")
    if not (_isinst(apple_name, str) and apple_name.strip()):
        return None
    safe_name = cli_args.require_positional(apple_name.strip(), label="container name")
    if safe_name == "xiaomihub":
        from hub import xiaomihub_svc
        if xiaomihub_svc.is_installed() and action in ("start", "stop", "restart"):
            rc, out = xiaomihub_svc.run_action(action)
            return rc, out if rc == 0 else "", "" if rc == 0 else (out or "XiaomiHub operation failed")
    if not meta.get("start") and not meta.get("stop") and action in ("start", "stop", "restart"):
        from hub import apple_container
        if action == "restart":
            apple_container.run("stop", safe_name, timeout=25, cap=4096)
            rc, out = apple_container.run("start", safe_name, timeout=25, cap=4096)
        else:
            rc, out = apple_container.run(action, safe_name, timeout=25, cap=4096)
        apple_container.invalidate()
        return rc, out if rc == 0 else "", "" if rc == 0 else (out or "Apple container operation failed")
    return None


def _launchctl(args: list[str]):
    """Run a state-changing `launchctl` subcommand and drop the shared listing.

    Invalidated *after* the command rather than before it: clearing first leaves a
    window in which a concurrent reader refills the cache from the pre-change
    session, and that entry would then be served for the rest of its TTL.
    """
    try:
        rc, out, err = sh(["/bin/launchctl", *args])
    finally:
        invalidate_launchd()
    if rc == -1 and err == "timeout":
        # ``sh`` collapses a timeout into the bare word; the caller shows it to a
        # person, so say which command gave up and after how long.
        err = f"launchctl {args[0] if args else ''} timed out after 10s".replace("  ", " ")
    return rc, out, err


#: `launchctl bootstrap` of a job that is already in the session is not a
#: failure of Start.  Older macOS reports that as 17 (EEXIST); current macOS
#: reports it as 5 (EIO) with the wording "Bootstrap failed: 5: Input/output
#: error".  Either way the job is loaded — kickstart is the start we wanted.
_BOOTSTRAP_ALREADY = {0, 5, 17}


def _bootstrap_ok_to_kickstart(rc: int, out: str = "", err: str = "") -> bool:
    """True when bootstrap succeeded, or the job was already in the session."""
    if rc in _BOOTSTRAP_ALREADY:
        return True
    return "already" in f"{err} {out}".lower()


def _job_pid_and_status(label: str) -> tuple[str, str] | None:
    """``(pid, last_exit)`` from the shared listing, or None if not loaded."""
    try:
        from hub.launchd_cache import listing
        entry = listing(force=True).jobs.get(label)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    if entry is None:
        return None
    return entry[0], entry[1]


def _confirm_launchd_alive(label: str, rc: int, out: str, err: str,
                           *, attempts: int = 6, delay: float = 0.25):
    """After kickstart, treat a KeepAlive crash loop as a failed start.

    ``launchctl kickstart`` returns 0 even when the process exits immediately.
    The Services page then toasted success while the job sat at
    ``state = spawn scheduled`` / last exit 255 — the same UX as Cloudflare
    with an invalid token.
    """
    if rc != 0:
        return rc, out, err
    last = None
    for i in range(max(1, attempts)):
        last = _job_pid_and_status(label)
        if last is None:
            time.sleep(delay)
            continue
        pid, status = last
        if str(pid).isdigit():
            return 0, out, err
        if status not in ("", "-", "0") and i >= 1:
            raise api_error(
                "actions.crash_loop",
                label=_as_text(label),
                exit=_as_text(status),
            )
        time.sleep(delay)
    if last is None:
        return 1, "", "Start command issued but the job is not loaded; check the log"
    pid, status = last
    if str(pid).isdigit():
        return 0, out, err
    if status not in ("", "-", "0"):
        raise api_error(
            "actions.crash_loop",
            label=_as_text(label),
            exit=_as_text(status),
        )
    return 0, out, err


def _plist_dict(path) -> dict | None:
    try:
        data = plistlib.loads(read_bytes_capped(path, _PLIST_CAP))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    return data if _isinst(data, dict) else None


def _plist_disabled(path: str) -> bool:
    pl = _plist_dict(path)
    return bool(pl and pl.get("Disabled"))


def _set_plist_disabled(path: str, disabled: bool) -> None:
    """Persist the Disabled key so the services page matches launchctl."""
    pl = _plist_dict(path)
    if pl is None:
        return
    if bool(pl.get("Disabled")) == bool(disabled):
        return
    pl["Disabled"] = bool(disabled)
    from hub import secure_io
    secure_io.replace_bytes(path, plistlib.dumps(pl))


def _registry_id(raw) -> str:
    """Registry key text for a configured id; ``""`` drops the entry.

    YAML numeric ids (``id: 8080``) load as int and the strict
    ``isinstance(sid, str)`` gate silently hid the entry from this registry
    while ``collect_apps`` / ``collect_scripts`` still rendered its row with
    start/stop buttons — POST /api/action answered ``actions.unknown_target``
    for a service the dashboard itself offered.  The jobs._task_id rule: a
    renderable int coerces through the ``str()`` probe; an over-cap hex
    leftover (``id: 0xfff…`` loads uncapped; its ``str()`` raises the same
    digit-cap ValueError ``json.dumps`` would) drops only its entry; bool
    passes ``isinstance(int)`` and must not become ``"True"``.  Matches
    ``discovery.apps._entry_id`` so the id a row serves is the key here.
    """
    if _isinst(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8", "replace")
    if _isinst(raw, str):
        return _as_text(raw).strip()
    if type(raw) is bool or not _isinst(raw, int):
        return ""
    try:
        return str(raw)
    except ValueError:
        return ""


def _is_apple_engine() -> bool:
    try:
        data = cfg()
        raw_settings = dict.get(data, "settings") if _isinst(data, dict) else None
        return _isinst(raw_settings, dict) and dict.get(raw_settings, "container_engine") == "apple"
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def registry():
    reg = {}
    for a in cfg().get("apps") if _isinst(cfg().get("apps"), list) else []:
        if not _isinst(a, dict):
            continue
        sid = _registry_id(a.get("id"))
        if not sid:
            continue
        if a.get("container_engine") or a.get("docker_engine"):
            reg[sid] = ("app-engine", a)
        else:
            reg[sid] = ("app", a)
    for s in cfg().get("scripts") if _isinst(cfg().get("scripts"), list) else []:
        if not _isinst(s, dict):
            continue
        sid = _registry_id(s.get("id"))
        if not sid:
            continue
        reg[sid] = ("script", s)
    try:
        plist_paths = glob.glob(f"{AGENTS_DIR}/*.plist")
    except OSError:
        plist_paths = []
    for path in plist_paths:
        stem = Path(path).stem
        label = stem
        pl = _plist_dict(path)
        if pl and pl.get("Label"):
            label = _as_text(pl["Label"]).strip() or stem
        meta = ("launchd", {"label": label, "path": path})
        reg.setdefault(label, meta)
        if stem != label:
            reg.setdefault(stem, meta)
    if _is_apple_engine():
        try:
            from hub import apple_container
            for row in apple_container.inventory("containers") or ():
                if _isinst(row, dict):
                    cname = _as_text(row.get("name")).strip()
                    if cname:
                        reg.setdefault(cname, ("apple-container", {}))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
    else:
        rc, out, _ = sh([DOCKER, "ps", "-a", "--format", "{{.Names}}"], timeout=8)
        if rc == 0:
            for n in _as_text(out).splitlines():
                if n:
                    reg.setdefault(n, ("container", {}))
    rc, out, _ = sh([UTMCTL, "list"], timeout=6)
    if rc == 0:
        for line in _as_text(out).splitlines()[1:]:
            parts = line.split(None, 2)
            if len(parts) == 3:
                reg.setdefault(parts[2], ("vm", {"backend": "utm"}))
                reg.setdefault(parts[0], ("vm", {"backend": "utm", "name": parts[2]}))
    # OrbStack Linux machines
    try:
        from hub import vms_svc
        for m in vms_svc.list_orb_machines():
            if not _isinst(m, dict):
                continue
            oid = _as_text(m.get("id")).strip()
            oname = _as_text(m.get("orb_name")).strip()
            if oid:
                reg.setdefault(oid, ("vm", {"backend": "orb", "name": oname or oid}))
            if oname:
                reg.setdefault(oname, ("vm", {"backend": "orb", "name": oname}))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    return reg


def vm_restart_async(name):
    from hub import vms_svc

    # One worker per VM, shared with the vms_svc restart: a repeated POST used
    # to start another thread that force-stopped the machine again.
    if not vms_svc.claim_restart(name):
        return 0, "Restart already in progress (takes about 1-2 minutes)", ""

    def job():
        try:
            # sh(), not bare subprocess.run: the status probe had no timeout (a
            # wedged utmctl parked this thread forever), and a TimeoutExpired
            # from stop/start escaped the thread — leaving the VM stopped with
            # the restart silently abandoned halfway.  sh() bounds every call
            # and reports failure as a return code instead of raising.
            sh([UTMCTL, "stop", name, "--force"], timeout=120)
            for _ in range(40):
                _, out, _ = sh([UTMCTL, "status", name], timeout=10)
                if out == "stopped":
                    break
                time.sleep(3)
            sh([UTMCTL, "start", name], timeout=60)
        finally:
            vms_svc.release_restart(name)

    try:
        threading.Thread(target=job, daemon=True).start()
    except BaseException:
        vms_svc.release_restart(name)
        raise
    return 0, "Restart started (takes about 1-2 minutes)", ""


def run_action(target, action):
    # YAML leftover ``.inf`` / ``\\ud800`` used to AttributeError
    # ``startswith`` or UnicodeEncodeError the action JSON.
    target = _as_text(target)
    action = _as_text(action)
    reg = registry()
    if target not in reg:
        # allow orb:name / direct vm action via vms_svc
        if target.startswith("orb:") or action in ("start", "stop", "restart", "suspend", "delete"):
            raw = target[4:] if target.startswith("orb:") else target
            try:
                cli_args.require_positional(raw, label="vm")
            except HTTPException:
                raise api_error("actions.unknown_target", target=target)
            try:
                from hub import vms_svc
                r = vms_svc.vm_action(target, action)
                return (0 if r.get("ok") else 1, _as_text(r.get("message") or ""), "")
            except HTTPException:
                raise
            except _CONTROL_FLOW:
                raise
            except BaseException:
                raise api_error("actions.unknown_target", target=target)
        raise api_error("actions.unknown_target", target=target)
    kind, meta = reg[target]
    if kind == "launchd":
        label, dom = meta["label"], f"gui/{UID}"
        # Each branch changes what `launchctl list` reports, and the panel refetches
        # the services page straight after an action.  `_launchctl` drops the shared
        # listing (hub/launchd_cache.py) once the command has actually run, so that
        # refetch cannot be served a snapshot taken before it.
        if action == "restart":
            rc, o, e = _launchctl(["kickstart", "-k", f"{dom}/{label}"])
            return _confirm_launchd_alive(label, rc, o, e)
        if action == "run":
            return _launchctl(["kickstart", f"{dom}/{label}"])
        if action == "stop":
            try:
                _set_plist_disabled(meta["path"], True)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
            return _launchctl(["bootout", f"{dom}/{label}"])
        if action == "start":
            if _plist_disabled(meta["path"]):
                _launchctl(["enable", f"{dom}/{label}"])
                try:
                    _set_plist_disabled(meta["path"], False)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    pass
            rc, o, e = _launchctl(["bootstrap", dom, meta["path"]])
            if rc == 5 and _job_pid_and_status(label) is None:
                # launchdb marks the job disabled even though Disabled=false in plist.
                _launchctl(["enable", f"{dom}/{label}"])
                rc, o, e = _launchctl(["bootstrap", dom, meta["path"]])
            if not _bootstrap_ok_to_kickstart(rc, o, e):
                return rc, o, e
            rc, o, e = _launchctl(["kickstart", f"{dom}/{label}"])
            return _confirm_launchd_alive(label, rc, o, e)
    if kind == "apple-container" and action in ("start", "stop", "restart"):
        from hub import apple_container
        name = cli_args.require_positional(target, label="container name")
        if action == "restart":
            apple_container.run("stop", name, timeout=25, cap=4096)
            rc, out = apple_container.run("start", name, timeout=25, cap=4096)
        else:
            rc, out = apple_container.run(action, name, timeout=25, cap=4096)
        apple_container.invalidate()
        return rc, out if rc == 0 else "", "" if rc == 0 else (out or "Apple container operation failed")
    if kind == "container" and action in ("start", "stop", "restart", "pause", "unpause", "remove", "kill"):
        # Registry keys are container names. An option-shaped name (or a
        # caller-supplied target that somehow landed here) must not become
        # ``docker stop --all``.
        name = cli_args.require_positional(target, label="container name")
        if action == "remove":
            rc, out, err = sh([DOCKER, "rm", "-f", "--", name], timeout=90)
        else:
            rc, out, err = sh([DOCKER, action, "--", name], timeout=90)
        text = _as_text(err) or _as_text(out)
        unreachable = looks_engine_down(text) or (
            # A DOCKER binary that vanished before this spawn is sh()'s exact
            # ``(-1, "not found")`` sentinel — it used to fall through as an
            # uncoded ``{ok: false, message: "not found"}`` the SPA cannot
            # translate.  The sentinel alone is not proof (any
            # FileNotFoundError spawn collapses into it), so the binary must
            # be confirmed gone from disk first — the compose_svc /
            # catalog convention.
            rc == -1 and looks_cli_vanished(text) and not cli_on_disk()
        )
        if rc != 0 and unreachable and not engine_up(force=True):
            # POST /api/action and the Services bulk path used to hand the
            # raw untranslated daemon stderr back as an uncoded ok:false.
            # Coded 503 like the Containers page; the probe is forced (5s
            # memo) and only runs on this failure path.
            raise api_error("container.engine_down")
        if (
            rc == -1
            and looks_cli_vanished(_as_text(err) or _as_text(out))
            and not cli_on_disk()
            and not engine_up(force=True)
        ):
            # ``sh`` collapses a FileNotFoundError spawn into rc -1 + the
            # two-word "not found" sentinel — a docker CLI that vanished
            # between the registry read and the spawn used to hand that raw
            # sentinel back as an uncoded HTTP 500.  Same operator-facing
            # state as the daemon-socket branch above, so the same coded
            # 503; the disk confirm keeps a vanished cwd (identical
            # sentinel, CLI still present) on its raw result, and the
            # forced probe stays the final arbiter.
            raise api_error("container.engine_down")
        return rc, out, err
    # brew formula services (when not registered as local LaunchAgent)
    if action in ("start", "stop", "restart", "run") and str(target).startswith("homebrew.mxcl."):
        pkg = cli_args.require_positional(
            str(target).replace("homebrew.mxcl.", "", 1),
            label="brew service name",
        )
        # hub.paths.BREW rather than a local `which(...) or "/opt/homebrew/..."`:
        # that form has no /usr/local fallback, so on an Intel host with brew off
        # PATH this branch found nothing and the service silently never started.
        brew = BREW
        if _path_is_file(brew):
            act = "restart" if action == "run" else action
            return sh([brew, "services", act, pkg], timeout=90)
    if kind == "vm":
        try:
            from hub import vms_svc
            vid = target
            if meta.get("backend") == "orb" and not str(target).startswith("orb:"):
                vid = f"orb:{meta.get('name') or target}"
            elif meta.get("name") and meta.get("backend") == "utm":
                vid = meta.get("name") or target
            r = vms_svc.vm_action(vid, action)
            return (0 if r.get("ok") else 1, _as_text(r.get("message") or ""), "")
        except HTTPException:
            raise
        except _CONTROL_FLOW:
            raise
        except BaseException:
            name = cli_args.require_positional(target, label="vm")
            if action == "start":
                return sh([UTMCTL, "start", name], timeout=60)
            if action == "stop":
                return sh([UTMCTL, "stop", name, "--force"], timeout=120)
            if action == "restart":
                return vm_restart_async(name)
    if kind == "app":
        process = _app_process_name(meta.get("process") or "")
        if action in ("stop", "restart"):
            sh(["/usr/bin/osascript", "-e", f'quit app "{process}"'], timeout=15)
            time.sleep(2)
        if action in ("start", "restart"):
            return sh(["/usr/bin/open", "-ga", process])
        return 0, "stopped", ""
    if kind == "app-engine":
        if _is_apple_engine():
            from hub import apple_container
            if action in ("start", "stop"):
                rc, out = apple_container.run("system", action, timeout=60, cap=4096)
                apple_container.invalidate()
                return rc, out if rc == 0 else "", "" if rc == 0 else (out or f"Apple container {action} failed")
        if action == "start":
            rc, o, e = sh([ORB, "start"], timeout=60)
            if rc == 0:
                return rc, o or "OrbStack started", e
            return sh(["/usr/bin/open", "-ga", "OrbStack"])
        if action == "stop":
            rc, o, e = sh([ORB, "stop"], timeout=60)
            if rc == 0:
                return rc, o or "OrbStack stopped", e
            return sh(["/usr/bin/osascript", "-e", 'quit app "OrbStack"'], timeout=20)
    if kind == "script":
        apple_res = _apple_script_action(meta, action)
        if apple_res is not None:
            return apple_res
        if action in ("stop", "restart") and meta.get("stop"):
            sh(_script_argv(meta["stop"]), timeout=30)
            time.sleep(1)
        if action in ("start", "restart") and meta.get("start"):
            argv = _script_argv(meta["start"])
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                    env=utf8_env(),
                )
                reap_async(proc)
            except (OSError, ValueError, TypeError) as exc:
                # Leftover ``\\ud800`` env UnicodeEncodeError is ValueError, not OSError.
                return 1, "", _as_text(exc)
            if meta.get("apple_container"):
                from hub import apple_container
                apple_container.invalidate()
            return 0, "started", ""
        if meta.get("apple_container"):
            from hub import apple_container
            apple_container.invalidate()
        return 0, "stopped", ""
    raise api_error("actions.bad_action", action=action, kind=kind)
