"""Per-user access to SMB share folders via filesystem ACLs.

Research result (macOS 26, this machine): the native ``sharing`` tool and the
``dscl /SharePoints`` records carry only share-wide flags — guest access,
read-only, sealed — with **no per-user field at all**.  What actually decides
which authenticated user may enter an SMB share on macOS is the filesystem:
``smbd`` acts as the connected user, so POSIX bits plus NFSv4-style ACLs
(``chmod +a`` / ``ls -le``) are the real per-user access control.  That is the
same mechanism OMV reaches with ``setfacl`` — macOS just spells it differently.

This module therefore reads and edits ACL entries on the *share directory*:

* ``read_acl``    — parse ``ls -lde`` into structured entries,
* ``local_users`` — the pickable macOS accounts (uid ≥ 500, not ``_service``),
* ``set_user_access`` — replace one user's entries with a canonical grant.

Verified live: the owner of a directory may edit its ACL without privileges;
anything else needs root, which goes through the same web password path as the
other privileged share operations (:func:`hub.macos_admin.run_admin_sequence`).
macOS normalises permission tokens on directories (``read``→``list``,
``execute``→``search``, ``write``→``add_file``, ``append``→``add_subdirectory``),
so verification after a write classifies tokens semantically instead of
comparing strings.
"""
from __future__ import annotations

import os
import re
import threading
from pathlib import Path

from hub import macos_admin
from hub.util import sh
from hub import _safe

CHMOD = "/bin/chmod"
LS = "/bin/ls"
DSCL = "/usr/bin/dscl"

#: Real control flow must keep propagating even through the bomb guards (the
#: modules12/jobs13/apps13 convention): swallowing a Ctrl-C or an interpreter
#: shutdown to save one JSON field would turn the sanitizer into a hang.
#: Everything else BaseException-shaped that a malformed raises out of its own
#: hooks is a bomb like any other — the users12 sweep sealed the
#: raising-runner/admin seams, but every guard in this module stopped at
#: ``except Exception``, so a malformed whose hooks raise a *BaseException*
#: subclass (the watchdog/timeout shape the sibling sweeps sealed on their own
#: surfaces) sailed past every catch at once and would otherwise trigger HTTP
#: 500 on GET and PUT /api/shares/acl raw.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Canonical grants written by set_user_access.  Inheritance flags are included
#: so files created later inside the share inherit the same access.
_READ_PERMS = (
    "read,execute,readattr,readextattr,readsecurity,file_inherit,directory_inherit"
)
_RW_PERMS = (
    "read,write,execute,delete,append,readattr,writeattr,readextattr,"
    "writeextattr,readsecurity,delete_child,file_inherit,directory_inherit"
)
LEVELS = ("none", "read", "readwrite")

#: Tokens that mean "can change content" once macOS has normalised the entry.
_WRITE_TOKENS = {
    "write", "add_file", "append", "add_subdirectory", "delete",
    "delete_child", "writeattr", "writeextattr", "writesecurity", "chown",
}

#: ``ls -le`` ACL line:  `` 0: user:alice allow read,write`` — the qualifier
#: may itself contain spaces (display-name groups), so the kind:name pair is
#: matched non-greedily up to the allow/deny verb.
_ACL_LINE = re.compile(
    r"^\s*(?P<index>\d+):\s+"
    r"(?P<kind>user|group):(?P<name>.+?)\s+"
    r"(?P<inherited>inherited\s+)?"
    r"(?P<effect>allow|deny)\s+"
    r"(?P<perms>\S+)\s*$"
)

#: Same shape the panel accounts use — and, not coincidentally, what macOS
#: accepts as a record name.  Rejects anything that could smuggle an option
#: or a second field into the chmod ACL spec.
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$")


_isa = _safe.safe_isinstance


#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never share/ACL data (the
#: bookmarks/assistant/files13 rule).  Only the free-text *coercion* arm of
#: ``_as_text`` is scrubbed with it; real str/bytes storage is data — an ls
#: line may legitimately contain the pattern — and stays verbatim.


_as_text = _safe.as_text


_truthy = _safe.safe_truthy


def _pick(value, fallback):
    """``value or fallback`` that a malformed ``__bool__`` bomb cannot 500."""
    return value if _truthy(value) else fallback


_rc_int = _safe.rc_int


_sh3 = _safe.sh_triple


def _sh_call(argv, *, timeout) -> tuple:
    """One guarded spawn: the *call* itself can no longer cost the route.

    ``_sh3`` launders the answer's shape, but every seam still ran the call
    bare — and this module does not own ``sh`` (tests and tooling patch it;
    the wireguard ``_sh_answer`` guarded-call rule). A malformed stub that
    *raises* instead of answering blew ``read_acl`` (a raw 500 on GET and PUT
    /api/shares/acl before any gate ran), both dscl reads in ``local_users``
    (a raw 500 through the picker half of the GET, or one poisoned per-user
    RealName read costing the whole picker) and ``_run_unprivileged`` (a raw
    500 on the PUT's owner-run path one line ahead of its failure funnel). A
    raising runner reads as ``(-255, "", "")``: nonzero (a runner that cannot
    answer is never consent to claim success) and never the ``-1`` spawn
    sentinel, and with no marker text it can never mint the disk-confirmed
    vanished-CLI 503 either. An honest answer — the ``-1`` sentinel included —
    keeps riding ``_sh3`` untouched.

    ``except BaseException``: the users12 guard stopped at ``Exception``, so a
    malformed runner raising a *BaseException* subclass (the watchdog/timeout
    shape) sailed past the guard built for it — the same raw 500s on GET and
    PUT /api/shares/acl the guard exists to absorb, one exception rank over.
    Only genuine control flow keeps propagating: a Ctrl-C mid-spawn must still
    stop the process, not read as one more failed ls.
    """
    try:
        answer = sh(argv, timeout=timeout)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return (-255, "", "")
    return _sh3(answer)


def _str_keyed(plain: dict) -> dict:
    """*plain* (an exact dict) with every key an exact ``str``.

    One hash-shadowing key — same hash as the literal a reader fetches,
    raising ``__eq__`` — detonates the *probe itself*: ``dict.get`` on a
    laundered copy is still a hash-table probe, one seam earlier than any
    value gate (the compose10 / files13 shadow-key class).  A shadow over
    ``ok`` / ``error`` / ``message`` in a privileged result blew
    ``_plain_result`` and ``set_user_access``'s failure funnel — raw 500s
    on PUT /api/shares/acl in place of the coded refusals.  ``str.__str__``
    copies through the C storage, so laundering cannot itself detonate;
    non-str keys drop — no reader ever looks a field up by one.
    """
    # Iterating a plain dict's keys never dispatches into a subclass, so
    # this probe cannot raise; the common all-exact-str map returns as-is.
    if all(type(k) is str for k in plain):
        return plain
    out = {}
    for k, v in plain.items():
        if type(k) is str:
            out[k] = v
        elif _isa(k, str):
            # _isa: a ``__class__``-property-bomb KEY blew a bare gate.
            # str.__str__ TypeErrors on a lying-``__class__`` impostor and
            # the junk key drops like any other non-str — BaseException
            # rank included, so a bombed key can never cost the copy.
            try:
                out[str.__str__(k)] = v
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
    return out


def _plain_result(result) -> dict:
    """A privileged-helper result as a plain dict with a real bool ``ok``."""
    if _isa(result, dict):
        try:
            # _str_keyed after the copy: a hash-shadowing ``ok`` key kept its
            # raising ``__eq__`` through ``dict()`` and would fail on the very
            # next ``plain.get("ok")`` probe — and the ``{**result, "error":
            # ...}`` merge in set_user_access after it — raw 500s on PUT
            # /api/shares/acl out of the laundering itself. ``except
            # BaseException``: a subclass whose ``keys()`` / ``__iter__``
            # raises a *BaseException* subclass took ``dict()``'s slow path
            # past the users10 catch — the same detonation one rank over.
            plain = _str_keyed(dict(result))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return {"ok": False, "error": "failed"}
    else:
        return {"ok": False, "error": "failed"}
    plain["ok"] = _truthy(plain.get("ok"))
    return plain


def _admin_sequence(commands) -> dict:
    """A plain admin result even when the privileged helper itself raises.

    ``except BaseException``: the users12 guard stopped at ``Exception``, so a
    malformed helper raising a *BaseException* subclass blew both escalation
    seams past the guard built for it — a raw 500 on PUT /api/shares/acl in
    place of the coded authorization failure. Only genuine control flow keeps
    propagating: an interpreter shutdown mid-escalation must never be reported
    as one more failed grant.
    """
    try:
        answer = macos_admin.run_admin_sequence(commands)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {"ok": False, "error": "failed"}
    return _plain_result(answer)


class ShareAclError(Exception):
    """Validation failure with a stable API error code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _tool_on_disk(path: str) -> bool:
    """Fresh disk probe for the failure paths only (raid/vms rule).

    ``Path.is_file()`` can itself raise on a dying volume (EIO/ESTALE); a disk
    that cannot even answer for /bin is not confirmably carrying the tool.
    """
    try:
        return Path(path).is_file()
    except (OSError, ValueError):
        return False


#: What a spawn of a gone binary reads like through run_admin / sh: the
#: shell's own refusal (``sh: /bin/chmod: command not found`` / ``No such
#: file or directory``) or sh()'s FileNotFoundError sentinel (``not found``).
#: Purely a message-pattern gate: classification additionally requires the
#: fresh :func:`_tool_on_disk` probe, and only the generic failure shape is
#: eligible — timeouts and authorization outcomes keep their original shape.
_VANISH_MARKERS = ("command not found", "no such file or directory", "not found")


def parse_acl_listing(output: str) -> dict:
    """Structured view of one ``ls -lde <dir>`` listing.

    Returns ``{"mode", "owner", "group", "entries": [...]}`` where each entry
    is ``{"index", "kind", "name", "effect", "perms", "inherited", "level"}``.
    ``level`` classifies an *allow* entry as read / readwrite from its tokens.
    """
    lines = [line for line in _as_text(output).splitlines() if line.strip()]
    if not lines:
        raise ShareAclError("shares.acl_read_failed")
    head = lines[0].split()
    if len(head) < 4:
        raise ShareAclError("shares.acl_read_failed")
    mode, owner, group = head[0], head[2], head[3]
    entries: list[dict] = []
    for line in lines[1:]:
        match = _ACL_LINE.match(line)
        if not match:
            continue
        try:
            index = int(match.group("index"))
        except ValueError:
            # ``(\d+)`` bounds the charset but not the length: ``int()`` of a
            # >4300-digit index is ValueError (CPython's str->int cap), not
            # ShareAclError, so it can otherwise raise past the routers'
            # handler and 500 GET and PUT /api/shares/acl through read_acl.
            # The index is load-bearing — removals run ``chmod -a# <index>`` —
            # so a row whose number is unusable is skipped like any other
            # unparsable line rather than given a guessed position.
            continue
        perms = [p for p in match.group("perms").split(",") if p]
        level = None
        if match.group("effect") == "allow":
            level = "readwrite" if any(p in _WRITE_TOKENS for p in perms) else "read"
        entries.append({
            "index": index,
            "kind": _as_text(match.group("kind")),
            "name": _as_text(match.group("name")),
            "effect": _as_text(match.group("effect")),
            "perms": [_as_text(p) for p in perms],
            "inherited": bool(match.group("inherited")),
            "level": level,
        })
    return {
        "mode": _as_text(mode),
        "owner": _as_text(owner),
        "group": _as_text(group),
        "entries": entries,
    }


def _validated_dir(path: str) -> Path:
    try:
        raw = Path(str(path or ""))
    except ValueError as error:
        raise ShareAclError("shares.bad_path") from error
    if not raw.is_absolute():
        raise ShareAclError("shares.bad_path")
    try:
        resolved = raw.resolve(strict=True)
        is_dir = resolved.is_dir()
    except (OSError, ValueError, RuntimeError) as error:
        # Path.resolve() raises RuntimeError on a symlink loop.
        # is_dir() still raises EIO/ESTALE on a dying mount after resolve().
        raise ShareAclError("shares.bad_path") from error
    if not is_dir or resolved == Path("/"):
        raise ShareAclError("shares.bad_path")
    return resolved


def read_acl(path: str) -> dict:
    """ACL and ownership of *path* (validated absolute directory)."""
    resolved = _validated_dir(path)
    # _sh_call (_sh3 inside): a malformed subclass/impostor answer can
    # otherwise blow this unpack itself — and a patched sh that *raises* blew
    # the call one token earlier — a raw 500 on GET and PUT /api/shares/acl
    # before any gate ran.
    rc, output, error = _sh_call([LS, "-lde", str(resolved)], timeout=8)
    # _rc_int: an rc-subclass ``__ne__`` bomb from a patched/odd ``sh`` can
    # otherwise detonate this gate — a raw 500 on GET and PUT /api/shares/acl
    # in place of the coded read failure. Junk rc reads as failure, and the
    # vanish classification below still needs the message marker plus the
    # fresh disk probe, so junk can never fake a vanished CLI.
    if _rc_int(rc) != 0:
        # An ls confirmed vanished by a fresh disk probe answers the coded
        # 503, not the 500 "the ACL could not be read" that blames the
        # directory.
        lowered = _as_text(_pick(error, output)).lower()
        if any(marker in lowered for marker in _VANISH_MARKERS) and not _tool_on_disk(LS):
            raise ShareAclError("shares.acl_tool_missing")
        raise ShareAclError("shares.acl_read_failed")
    parsed = parse_acl_listing(output)
    try:
        stat = resolved.stat()
        owned = stat.st_uid == os.getuid()
    except OSError:
        owned = False
    return {
        "path": _as_text(resolved),
        **parsed,
        # Whether the panel process can edit without the admin password.
        "owned_by_panel": owned,
    }


def local_users() -> list[dict]:
    """macOS accounts that make sense in a share-access picker.

    ``dscl . -list /Users UniqueID`` names every record; service accounts
    (``_spotlight`` …) start with an underscore and real people start at
    uid 500 on macOS, so both filters together keep exactly the human set.
    """
    # _sh_call (_sh3 inside): a poisoned dscl answer can otherwise raise out
    # of this unpack — and a raising patched sh out of the call itself — and
    # 500 GET /api/shares/acl through the picker half.
    rc, output, _ = _sh_call([DSCL, ".", "-list", "/Users", "UniqueID"], timeout=8)
    # _rc_int: an rc-``__ne__`` bomb can otherwise raise out of this gate and
    # 500 GET /api/shares/acl — the route reads the picker outside any try.
    if _rc_int(rc) != 0:
        return []
    users: list[dict] = []
    for line in _as_text(output).splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0].startswith("_"):
            continue
        try:
            uid = int(parts[1])
        except (TypeError, ValueError, OverflowError):
            # Malformed UniqueID ``inf`` would otherwise raise OverflowError
            # on GET /api/shares/acl.
            continue
        if uid < 500:
            continue
        username = parts[0]
        real_name = ""
        # _sh_call (_sh3 inside): one poisoned per-user RealName answer can
        # otherwise blow the unpack — and one raising read the call itself —
        # and cost the whole picker as a raw 500.
        rc_name, name_out, _ = _sh_call(
            [DSCL, ".", "-read", f"/Users/{username}", "RealName"], timeout=5
        )
        # _rc_int: the same rc-``__eq__`` bomb class, per picked user — one
        # poisoned RealName read can otherwise cost the whole picker as a raw
        # 500.
        if _rc_int(rc_name) == 0:
            # Two shapes: "RealName: Alice" on one line, or the value alone on
            # the following line when it contains spaces.
            lines = [l.strip() for l in _as_text(name_out).splitlines() if l.strip()]
            if lines:
                first = lines[0]
                real_name = (
                    first.partition(":")[2].strip()
                    if first.lower().startswith("realname")
                    else first
                )
                if not real_name and len(lines) > 1:
                    real_name = lines[1]
        users.append({
            "username": _as_text(username),
            "uid": uid,
            "real_name": _as_text(real_name),
        })
    return sorted(users, key=lambda u: u["uid"])


def _validate_username(username: str) -> str:
    try:
        # A str() probe, not an isinstance gate: a numeric malformed keeps
        # behaving as its string form, while a >4300-digit *already-int*
        # (YAML/plist hex loads with int(x, 16), exempt from the int(str)
        # parse cap) earns the coded refusal instead of the digit-cap
        # ValueError a bare str() raises past the router.
        name = str(username or "").strip()
    except ValueError as error:
        raise ShareAclError("shares.acl_bad_user") from error
    if not _USERNAME_RE.match(name):
        raise ShareAclError("shares.acl_bad_user")
    known = {user["username"] for user in local_users()}
    if name not in known:
        # With dscl gone from disk, local_users() degrades to [] (the GET
        # keeps its ACL data and just shows an empty picker), so a well-formed
        # grant can otherwise answer the 400 "unknown local macOS user" —
        # blaming the operator's pick for a vanished CLI. Same bar as
        # routers/shares._share_directory's sharing_missing: the fresh disk
        # probe runs on this empty-listing failure path only, and an honestly
        # empty picker with dscl on disk keeps the honest refusal.
        if not known and not _tool_on_disk(DSCL):
            raise ShareAclError("shares.acl_tool_missing")
        raise ShareAclError("shares.acl_bad_user")
    return name


def _removal_then_grant(entries: list[dict], username: str, level: str) -> list[list[str]]:
    """The chmod argv sequence replacing *username*'s direct entries.

    Removals go by index, highest first — each ``chmod -a#`` renumbers the
    entries below it, so ascending order would remove the wrong lines.
    Inherited entries are left alone: they belong to a parent directory.
    """
    commands: list[list[str]] = []
    indices = [
        entry["index"]
        for entry in entries
        if entry["kind"] == "user" and entry["name"] == username and not entry["inherited"]
    ]
    for index in sorted(indices, reverse=True):
        commands.append([CHMOD, "-a#", str(index), "__PATH__"])
    if level != "none":
        perms = _RW_PERMS if level == "readwrite" else _READ_PERMS
        commands.append([CHMOD, "+a", f"user:{username} allow {perms}", "__PATH__"])
    return commands


def _direct_entries(entries: list[dict], username: str) -> list[dict]:
    return [
        entry
        for entry in entries
        if entry["kind"] == "user" and entry["name"] == username and not entry["inherited"]
    ]


def _grant_verified(entries: list[dict], username: str, level: str) -> bool:
    granted = _direct_entries(entries, username)
    if level == "none":
        return not granted
    return any(entry["effect"] == "allow" and entry["level"] == level for entry in granted)


#: Admin outcomes after which no chmod ran, so there is nothing to restore.
_NOTHING_RAN = frozenset({
    "password_required", "password_incorrect", "cancelled", "invalid_command",
    "unavailable",
})


def _error_code(result: dict) -> str:
    raw = result.get("error")
    return _as_text(raw) if _isa(raw, str) else ""


def _shape(entries: list[dict]) -> list[tuple]:
    return [(entry["effect"], tuple(entry["perms"])) for entry in entries]


def _recover_failed_grant(resolved: Path, username: str, level: str,
                          original: list[dict], run) -> dict | None:
    """After a failed edit: keep a grant that landed, else restore *original*.

    Returns the success answer when the edit landed after all, ``{"ok": False,
    "restored": bool}`` after a restore attempt, or None when the user's
    entries are untouched (nothing to do) or the ACL cannot be read.
    ``chmod +a# <index>`` puts each entry back at its old position: once the
    user's current entries are gone the others keep their relative order,
    so inserting the originals in ascending index order rebuilds the list.
    """
    try:
        now = read_acl(str(resolved))
    except ShareAclError:
        return None
    current = _direct_entries(now["entries"], username)
    wanted = _direct_entries(original, username)
    if _shape(current) == _shape(wanted):
        return None
    if _grant_verified(now["entries"], username, level):
        return {"ok": True, **now}
    commands = [
        [CHMOD, "-a#", str(entry["index"]), str(resolved)]
        for entry in sorted(current, key=lambda e: e["index"], reverse=True)
    ]
    for entry in sorted(wanted, key=lambda e: e["index"]):
        spec = f"user:{username} {entry['effect']} {','.join(entry['perms'])}"
        commands.append([CHMOD, "+a#", str(entry["index"]), spec, str(resolved)])
    run(commands)
    try:
        after = read_acl(str(resolved))
    except ShareAclError:
        return {"ok": False, "restored": False}
    restored = _shape(_direct_entries(after["entries"], username)) == _shape(wanted)
    return {"ok": False, "restored": restored}


def _timed_out_answer(resolved: Path, username: str, level: str, result: dict) -> dict:
    """The failure answer after a timed-out admin sequence: no write, one read.

    The answer stays a failure whatever the read shows, because the edit may
    still be in flight; the read only tells the operator what is there now.
    """
    try:
        now = read_acl(str(resolved))
        present = _grant_verified(now["entries"], username, level)
    except ShareAclError:
        present = None
    if present:
        note = ("state unknown: the requested access is present now, but the "
                "edit may still be running; check the folder's ACL")
    else:
        note = "state unknown: the edit may still be running; check the folder's ACL"
    raw_message = result.get("message")
    message = _as_text(raw_message).strip() if _isa(raw_message, str) else ""
    return {**result, "state_unknown": True,
            "message": f"{message}; {note}" if message else note}


def _run_unprivileged(commands: list[list[str]]) -> dict:
    for command in commands:
        # ``capture_output=True`` can otherwise keep chmod chatter in RAM for
        # the full timeout.
        rc, out, err = _sh_call(command, timeout=15)
        # _rc_int: an rc-``__ne__`` bomb can otherwise blow this probe one
        # line ahead of the funnel that classifies the failure — a raw 500 on
        # PUT /api/shares/acl on the owner-run path.
        if _rc_int(rc) != 0:
            # int/bytes/date leftovers can otherwise AttributeError ``.strip``
            # / TypeError ``"denied" in bytes`` on PUT /api/shares/acl.
            message = _as_text(_pick(err, _pick(out, "failed"))).strip()[:200]
            lowered = message.lower()
            if "operation not permitted" in lowered or "permission denied" in lowered:
                return {"ok": False, "error": "needs_root", "message": message}
            return {"ok": False, "error": "failed", "message": message or "failed"}
    return {"ok": True}


#: One ACL edit per folder at a time.  Removals go by ``chmod -a# <index>``
#: read a moment earlier: two concurrent edits of one folder (two tabs, two
#: quick picks for different users) read the same indices, the first one's
#: removal renumbered the list, and the second removed the first's new grant
#: by its stale index while both answered ok.  The admin path can wait on a
#: password, so the lock is per folder, not module-wide.
_EDIT_LOCKS: dict[str, threading.Lock] = {}
_EDIT_LOCKS_GUARD = threading.Lock()


def _edit_lock(path: str) -> threading.Lock:
    with _EDIT_LOCKS_GUARD:
        lock = _EDIT_LOCKS.get(path)
        if lock is None:
            if len(_EDIT_LOCKS) >= 1024:
                # Bounded: drop locks nobody holds (share folders are few).
                for key in [k for k, v in _EDIT_LOCKS.items() if not v.locked()]:
                    del _EDIT_LOCKS[key]
            lock = _EDIT_LOCKS[path] = threading.Lock()
        return lock


def set_user_access(path: str, username: str, level: str) -> dict:
    """Replace *username*'s ACL entries on *path* with one canonical grant.

    Owner-run when the panel user owns the directory; otherwise through the
    web-password sudo path shared by every privileged share operation.  The
    result is read back and verified — the caller gets the state that is
    actually on disk, not an assumption.
    """
    if level not in LEVELS:
        raise ShareAclError("shares.acl_bad_level")
    resolved = _validated_dir(path)
    username = _validate_username(username)
    with _edit_lock(str(resolved)):
        return _set_user_access_locked(resolved, username, level)


def _set_user_access_locked(resolved: Path, username: str, level: str) -> dict:
    before = read_acl(str(resolved))
    template = _removal_then_grant(before["entries"], username, level)
    if not template:
        # Nothing to remove and nothing to add: "none" on a user with no entry.
        return {"ok": True, **read_acl(str(resolved))}
    commands = [
        [part if part != "__PATH__" else str(resolved) for part in command]
        for command in template
    ]

    # _admin_sequence (_plain_result inside): a raising malformed stub for
    # run_admin_sequence can otherwise blow either escalation seam as a raw
    # 500 on PUT /api/shares/acl, one token ahead of the answer launder.
    run = _admin_sequence
    if before["owned_by_panel"]:
        result = _run_unprivileged(commands)
        if not result.get("ok") and result.get("error") == "needs_root":
            result = _admin_sequence(commands)
        else:
            run = _run_unprivileged
    else:
        result = _admin_sequence(commands)
    if not result.get("ok") and run is _admin_sequence and _truthy(result.get("timed_out")):
        # The sudo wait timed out but the root shell it started may still be
        # editing this ACL.  The index-based recovery would interleave a
        # second root ``chmod -a#/+a#`` sequence with it (RSEC2 T4): read
        # only, and say the state is unknown.
        result = _timed_out_answer(resolved, username, level, result)
    elif not result.get("ok") and level != "none" and _direct_entries(before["entries"], username) \
            and _error_code(result) not in _NOTHING_RAN:
        # The removals may have landed and the grant not (a timeout, a
        # dying mount): the user would be left with no entry at all.
        # A grant that did land despite the error answer is kept;
        # otherwise the old entries go back where they were.
        outcome = _recover_failed_grant(resolved, username, level, before["entries"], run)
        if outcome is not None:
            if outcome.get("ok"):
                return outcome
            restored = bool(outcome.get("restored"))
            raw_message = result.get("message")
            note = ("previous access restored" if restored
                    else "previous access NOT restored; check the folder's ACL")
            message = _as_text(raw_message).strip() if _isa(raw_message, str) else ""
            result = {**result, "restored": restored,
                      "message": f"{message}; {note}" if message else note}
    if not result.get("ok"):
        # _isa + _as_text, not a bare ``raw_error and``: the truth test would
        # fail on a str-subclass ``__bool__`` bomb, and keeping the subclass
        # instance let an ``__eq__`` bomb blow the ``== "failed"`` probe below
        # (and the router's mapping lookup after it). The unbound scrub reads
        # the real text underneath the override, so a bombed-but-legible
        # "cancelled" still earns its coded refusal instead of the generic
        # one. _isa, not isinstance: an error value whose ``__class__`` is a
        # raising property blew the gate itself and would otherwise trigger
        # HTTP 500 on PUT /api/shares/acl one line ahead of the scrub.
        raw_error = result.get("error")
        error = (_as_text(raw_error) if _isa(raw_error, str) else "") or "failed"
        # A chmod confirmed vanished by a fresh disk probe answers the coded
        # 503, not the generic 500 sharing failure.  Only the generic failure
        # shape is eligible — timeouts and authorization outcomes (cancelled,
        # password_required, …) keep their original shape.
        if error == "failed":
            raw_message = result.get("message")
            message = (_as_text(raw_message) if _truthy(raw_message) else "").lower()
            if any(marker in message for marker in _VANISH_MARKERS) and not _tool_on_disk(CHMOD):
                return {"ok": False, "error": "acl_tool_missing"}
        return {**result, "error": error}

    after = read_acl(str(resolved))
    if not _grant_verified(after["entries"], username, level):
        return {"ok": False, "error": "verification_failed"}
    return {"ok": True, **after}
