"""Multi-channel alert notifications, standard library only.

Storage split follows the repo convention:

* non-secret channel parameters live in services.yaml under
  ``settings.notify.channels`` (via ``hub.config``);
* secret fields (SMTP passwords, bot tokens, webhook URLs that embed a
  token) live in ``data/notify-credentials.json``, written 0600-at-creation
  through ``hub.secure_io`` — never in services.yaml and never echoed back
  by the API.

The pre-existing ``settings.notify.{enabled, ha_*}`` Home Assistant config
is honoured as an implicit channel: nothing is rewritten on upgrade, the
legacy keys keep working, and the legacy ``include_warn``/``notify_resolve``
switches keep their old meaning for that one channel.

Failure containment: a channel that raises must never take the alert
thread or its sibling channels with it.  Every send is wrapped, failures
are logged and reported in the result dict, and dispatch itself never
raises.
"""
from __future__ import annotations

import errno
import json
import logging
import re
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait as futures_wait

from hub import config, secure_io
from hub.errors import api_error, exc_detail, soft_fail
from hub.http_guard import (
    RedirectRefused,
    _ip_from_host,
    is_allowed_webhook_url,
    no_redirect_opener,
    notify_connect_peer,
    pinned_no_redirect_opener,
)
from hub.paths import DATA_DIR
from hub.util import read_text_capped, safe_json_loads
from hub import _safe

_OPENER = no_redirect_opener()

_log = logging.getLogger("serverhub.notify")

#: Real control flow must keep propagating even through the bomb guards (the
#: modules12/logs12 convention): swallowing a Ctrl-C or an interpreter
#: shutdown to save one channel row would turn the sanitizer into a hang.
#: Everything else BaseException-shaped that a malformed raises out of its own
#: hooks is a bomb like any other.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Where channel secrets live.  Module-level so tests can point it at a
#: scratch directory, same pattern as service_credentials.INDEX_FILE.
SECRETS_FILE = DATA_DIR / "notify-credentials.json"
#: Multi-MB notify-credentials.json can otherwise OOM GET
#: /api/alerts/channels.
_SECRETS_CAP = 256 * 1024
#: Longest single secret value the API accepts.  Unbounded, one 300KB
#: "webhook URL" pushed the whole file past _SECRETS_CAP: every later read
#: answered {} (all channels lost their has_* flags and their sends), and the
#: next innocent write rewrote the file from that empty snapshot — wiping
#: every sibling channel's secrets.  4KB is far beyond any real token or URL.
_SECRET_VALUE_MAX = 4096
_secrets_lock = threading.Lock()

#: Network budget per channel.  A dead SMTP server or webhook endpoint must
#: not stall the single alert thread for long.  This is per socket operation
#: (SMTP alone does connect/starttls/login/send/quit), so a single dead
#: channel can still take several multiples of it — which is why dispatch()
#: additionally enforces DISPATCH_BUDGET below.
TIMEOUT = 10

#: Wall-clock ceiling for one dispatch() call across *all* channels.  The
#: caller is the single alert thread; before this existed, six channels on a
#: dead network stacked their per-socket-op timeouts serially and one sweep
#: could stall for minutes — delaying down/resolve, SMART and UPS alerts,
#: the last of which is a countdown scenario that cannot wait.  Channels
#: still in flight when the budget expires are reported as failed; their
#: worker threads finish (and are discarded) in the background.
DISPATCH_BUDGET = 15.0

#: Concurrent channel sends per dispatch.  Matches util.MAX_PROBE_WORKERS in
#: spirit: these threads only wait on sockets, so width is about not spawning
#: an unbounded pile, not about CPU.
_DISPATCH_WORKERS = 8

#: Severity order for min_level routing.  "ok" only appears on resolve
#: events, which are gated by notify_resolve instead.
LEVELS = {"info": 0, "ok": 0, "warn": 1, "down": 2}

#: id charset kept URL- and YAML-friendly; it also keys the secrets file.
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

#: CPython's angle-repr shape (``<X object at 0x7f...>`` and the function /
#: bound-method variants) — a raw heap address, never channel data (the
#: bookmarks/assistant rule).  Only the free-text *coercion* arms are
#: scrubbed with it; real str/bytes storage is data and stays verbatim.
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")

#: Per-type schema: which keys are plain config (services.yaml), which are
#: secrets (credentials file), which must be present to send at all, and
#: which hold URLs that need the SSRF scheme check.
CHANNEL_TYPES: dict[str, dict] = {
    "email": {
        "fields": ("host", "port", "tls", "username", "from_addr", "to"),
        "secrets": ("password",),
        "required": ("host", "to"),
        "secret_required": (),
        "urls": (),
    },
    "ntfy": {
        "fields": ("server", "topic"),
        "secrets": ("token",),
        "required": ("topic",),
        "secret_required": (),
        "urls": ("server",),
    },
    "telegram": {
        "fields": ("chat_id",),
        "secrets": ("bot_token",),
        "required": ("chat_id",),
        "secret_required": ("bot_token",),
        "urls": (),
    },
    "discord": {
        "fields": (),
        "secrets": ("webhook_url",),
        "required": (),
        "secret_required": ("webhook_url",),
        "urls": ("webhook_url",),
    },
    "slack": {
        "fields": (),
        "secrets": ("webhook_url",),
        "required": (),
        "secret_required": ("webhook_url",),
        "urls": ("webhook_url",),
    },
    "webhook": {
        # The whole URL is treated as a secret: services like ntfy.sh topics
        # or bespoke endpoints routinely embed a token in the path.
        "fields": (),
        "secrets": ("url",),
        "required": (),
        "secret_required": ("url",),
        "urls": ("url",),
    },
    "home_assistant": {
        "fields": ("ha_url", "ha_service"),
        "secrets": ("ha_token", "ha_webhook_url"),
        "required": (),
        "secret_required": (),
        "urls": ("ha_url", "ha_webhook_url"),
    },
}

#: The implicit channel synthesised from the legacy settings.notify keys.
#: Not a valid explicit id (see _ID_RE), so it can never collide.
LEGACY_ID = "__legacy_home_assistant__"


def _http_url_ok(url: str) -> bool:
    """http(s) only, and never cloud metadata or link-local.

    ``urlsplit`` raises on a torn IPv6 paste (``http://[::1``); that used
    to 500 POST /api/alerts/channels instead of ``notify.bad_url``.
    
    """
    try:
        return is_allowed_webhook_url(url)
    except ValueError:
        return False


_isa = _safe.safe_isinstance


def valid_channel_id(cid) -> bool:
    return _isa(cid, str) and bool(_ID_RE.fullmatch(cid))


_mapping_get = _safe.mapping_get


_truthy = _safe.safe_truthy


def _pick(value, fallback):
    """``value or fallback`` that a malformed ``__bool__`` bomb cannot 500."""
    return value if _truthy(value) else fallback


def _plain_row(ch) -> dict | None:
    """A channel row as a *plain* dict copy, or None for a non-mapping.

    ``dict.items(subclass)`` reads CPython's C-level storage, bypassing a
    malformed row's overridden ``.get`` / ``items`` / ``keys`` (the bomb class
    backups6/sched6 sealed elsewhere), so every read on the returned map is on
    a plain dict. A row whose copy itself raises — including a *lying*
    ``__class__`` impostor that passes the dict gate but is no dict underneath
    (the unbound view TypeErrors) — is junk and drops.
    """
    if not _isa(ch, dict):
        return None
    try:
        items = list(dict.items(ch))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    out = {}
    for k, v in items:
        if type(k) is not str:
            if not _isa(k, str):
                continue
            try:
                k = str.__str__(k)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        try:
            out[k] = v
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # An unhashable / hash-bomb key holds nothing addressable.
            continue
    return out


def _decode_bytes_or_none(value) -> str | None:
    """Both-bases first-come decode, or None when neither layout matches.

    The distinction the callers that *recover* need: ``b""`` decodes to a
    legitimate ``""``, while a value that fails both base descriptors is no
    bytes at all — its honest storage (a genuine str behind a lying-bytes
    ``__class__``) may still render at a later arm instead of vanishing.
    """
    for base in (bytes, bytearray):
        try:
            return base.decode(value, "utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return None




def _id_text(raw) -> str:
    """A channel id coerced to its string form via the str() probe."""
    if _isa(raw, str):
        if type(raw) is str:
            return raw
        try:
            return str.__str__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # No ``return ""`` on the descriptor's rejection (the logs13/
            # audit13 recover-the-real-storage rule): this gate matches
            # through a *lying* ``__class__`` too, so a genuine bytes /
            # bytearray / int / date id claiming ``str`` reached the unbound
            # read, was refused for its real layout, and the whole row
            # silently unlisted — invisible to GET /api/alerts/channels and
            # unreachable by PUT/DELETE/test — although ``b"chan1"`` / 123
            # render perfectly one arm below.  Degrade at the wrong rank;
            # fall through and let each later arm real-type-check the
            # honest storage.  A total impostor matches none of them and
            # still drops at the tail gates.
            pass
    if raw is None or type(raw) is bool:
        return ""
    if _isa(raw, (bytes, bytearray)):
        # Both-bases first-come decode: the arm a genuine bytes id lying
        # ``str`` falls through to.  A bare ``str(raw)`` on real bytes
        # would render the quoted ``b'…'`` repr, never a usable id.
        decoded = _decode_bytes_or_none(raw)
        if decoded is not None:
            return decoded
        return ""
    if _isa(raw, int) and type(raw) is not int:
        # Base coercion to an exact int: an int-subclass ``__str__`` bomb
        # id must keep its real number, not drop the row.
        try:
            raw = int.__index__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    try:
        cls = type(raw)
        if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
            # For a type that never overrode ``__str__`` / ``__repr__`` the
            # coercion below answers the default ``object.__repr__`` — ``<X
            # object at 0x7f…>``, a raw heap address — which can otherwise
            # become a *listed channel id*, rendered verbatim by GET
            # /api/alerts/channels and echoed through dispatch results (the
            # bookmarks/assistant slot-probe rule). A slot probe on the real
            # ``type(raw)``: a flickering ``__class__`` property cannot swap
            # the real type out.
            return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    try:
        text = str(raw)
    except ValueError:
        # Past the int->str digit cap the id cannot be rendered, matched,
        # or used as a secrets key — treat the row as having no id at all.
        return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A ``__str__`` bomb raising a *BaseException* subclass can otherwise
        # sail past the ``except Exception`` here — one such malformed as a
        # row's id would otherwise trigger HTTP 500 on all six channel routes
        # at once and raised out of dispatch() on the alert thread.
        return ""
    if type(text) is not str:
        # ``str()`` returns a subclass instance verbatim when ``__str__``
        # manufactures one: an id whose coercion answered an ``__eq__``-bomb
        # str subclass broke this function's exact-str promise, and every
        # later ``== cid`` (get_channel behind POST/PUT/DELETE/test) would
        # fail on the stored comparison — a raw 500 on four routes at once.
        # The unbound base read copies the real text.
        try:
            text = str.__str__(text)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    # Belt for what the slot probe cannot see: a function / bound-malformed
    # method (C-level ``__repr__`` override) still renders a heap address.
    return "" if _ADDR_REPR_RE.search(text) else text


# ── configuration ─────────────────────────────────────────────────────────────

def _raw_notify_cfg() -> dict:
    # Try-wrapped: settings_section's own ``_isa(raw, dict)`` gate runs a
    # malformed section's ``__class__`` property, so a bomb planted as the
    # whole ``settings.notify`` value can otherwise raise out of this read and
    # 500 five of the six channel routes at once (dispatch alone wrapped it).
    # ``except BaseException``: a snapshot provider (or a hook the section
    # read runs) raising a *BaseException* subclass can otherwise sail past
    # both this catch and dispatch()'s — the one raise its never-raises
    # contract could not hold. Only genuine control flow keeps propagating.
    try:
        raw = config.settings_section("notify")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    return raw if _isa(raw, dict) else {}


def channels(raw: dict | None = None) -> list[dict]:
    """Explicit channels from services.yaml (legacy HA is not among them)."""
    if raw is None:
        raw = _raw_notify_cfg()
    out = []
    rows = _mapping_get(raw, "channels")
    if not _isa(rows, list):
        rows = []
    # Unbound base iteration: a list-subclass ``__iter__`` bomb cannot 500 and
    # the real rows still walk.
    try:
        walk = list(list.__iter__(rows))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        walk = []
    for ch in walk:
        # Plain-dict copy first (C-level storage): the row's own overridden
        # ``.get`` / ``keys`` never runs.  Rows are the live cfg() cache,
        # so the copy also keeps them unmutated.
        ch = _plain_row(ch)
        if ch is None:
            continue
        # str() probe, not an isinstance gate: a numeric YAML ``id: 123``
        # must behave as "123" everywhere, and a hex over-cap id (whose str()
        # raises the digit-cap ValueError) must drop the row, not the route.
        cid = _id_text(ch.get("id"))
        if not cid:
            continue
        # Membership on a dict hashes the key.
        ctype = _id_text(ch.get("type"))
        if ctype and ctype in CHANNEL_TYPES:
            ch["id"] = cid
            ch["type"] = ctype
            out.append(ch)
    return out


def get_channel(cid: str) -> dict | None:
    for ch in channels():
        if ch.get("id") == cid:
            return ch
    return None


def save_channel(ch: dict, *, must_exist: bool = False) -> dict | None:
    """Upsert one channel into settings.notify.channels (cross-process safe)."""
    found = {"row": False}

    def apply(data: dict) -> None:
        settings = data.get("settings")
        if not _isa(settings, dict):
            settings = {}
            data["settings"] = settings
        notify = settings.get("notify")
        if not _isa(notify, dict):
            notify = {}
            settings["notify"] = notify
        chans = notify.get("channels")
        if not _isa(chans, list):
            chans = []
            notify["channels"] = chans
        for i, existing in enumerate(chans):
            # _id_text, not ``==``: a numeric YAML ``id: 123`` can otherwise
            # miss the str "123" here and the upsert appended a duplicate row.
            if _isa(existing, dict) and _id_text(existing.get("id")) == ch["id"]:
                chans[i] = ch
                found["row"] = True
                return
        if not must_exist:
            chans.append(ch)

    config.mutate(apply)
    if must_exist and not found["row"]:
        return None
    return ch


def delete_channel(cid: str) -> bool:
    """Remove one channel row *and* its stored credential — or refuse."""
    with _secrets_lock, secure_io.file_lock(SECRETS_FILE):
        _require_secrets_readable()
    removed = []

    def apply(data: dict) -> None:
        settings = data.get("settings")
        if not _isa(settings, dict):
            return
        notify = settings.get("notify")
        if not _isa(notify, dict):
            return
        chans = notify.get("channels")
        if not _isa(chans, list):
            return
        # _id_text, not ``==``: a numeric YAML ``id: 123`` was listed but
        # could never be deleted (``123 == "123"`` is False → 404 forever).
        kept = [c for c in chans if not (_isa(c, dict) and _id_text(c.get("id")) == cid)]
        if len(kept) != len(chans):
            removed.append(cid)
        notify["channels"] = kept

    config.mutate(apply)
    # Unconditional, not ``if removed``: a half-completed earlier delete (row
    # gone, credentials write failed) leaves orphaned secrets under this id,
    # and the retried DELETE can otherwise 404 without touching them — the
    # orphan had no recovery path short of hand-editing the file.
    drop_channel_secrets(cid)
    return bool(removed)


def _min_rank(ch: dict) -> int:
    # _utf8_text, not bare str(): YAML hex/octal loads uncapped, so a
    # hand-edited ``min_level: 0xFF…`` arrives already-int and ``str()`` on it
    # is the digit-cap ValueError. That raised out of _channel_wants inside
    # dispatch() — killing the alert thread's sweep despite the never-raises
    # contract — and out of effective_settings, whose caller fell back to the
    # raw legacy flags and silently stopped notifying for every explicit
    # channel. An unrenderable level falls back to the "warn" default. _pick,
    # not ``or``: the truth test hidden in ``… or "warn"`` can otherwise
    # detonate a ``__bool__`` bomb value the same way.
    return LEVELS.get(_utf8_text(_pick(_mapping_get(ch, "min_level"), "warn")),
                      LEVELS["warn"])


def effective_settings(raw: dict) -> dict:
    """The view alerts.notify_settings() hands to the alert call sites.

    The call sites in hub/alerts.py gate on the *global* ``enabled`` /
    ``include_warn`` / ``notify_resolve`` flags before ever reaching
    dispatch().  With explicit channels those flags become "does any channel
    want this at all"; the per-channel filter inside dispatch() then does the
    precise routing.  With no enabled explicit channel the raw dict is
    returned untouched, so a pure-legacy install behaves exactly as before.
    """
    # _truthy: a ``__bool__`` bomb flag must read as junk (False), never
    # raise out of the alert engine's settings read.
    enabled = [c for c in channels(raw) if _truthy(c.get("enabled", True))]
    if not enabled:
        return raw
    # _plain_row, not ``dict(raw)``: the bare copy keeps a plain-object
    # hash-shadowing key (same hash as "enabled"/"include_warn"/
    # "notify_resolve", raising ``__eq__``) verbatim, and the widening writes
    # below would fail on the stored key's comparison — the raise fell back to
    # the raw legacy flags in alerts.notify_settings(), whose _mapping_get
    # then read the shadowed flag as junk: every explicit channel silently
    # stopped notifying. The laundered copy holds only exact-str keys, so the
    # writes always land and the widening survives.
    out = _plain_row(raw)
    if out is None:
        out = {}
    out["enabled"] = True
    if any(_min_rank(c) <= LEVELS["warn"] for c in enabled):
        out["include_warn"] = True
    if any(_truthy(c.get("notify_resolve", True)) for c in enabled):
        out["notify_resolve"] = True
    return out


def _legacy_target(raw: dict) -> tuple[dict, dict] | None:
    """The legacy HA settings as an implicit (channel, secrets) pair.

    Returns None when the legacy config has nothing to send to, so installs
    that never configured Home Assistant get no phantom channel.
    """
    # _truthy / _pick, not bare truth tests: a malformed ``__bool__`` bomb in
    # any legacy field can otherwise raise out of dispatch() (never-raises
    # contract) and 500 POST /api/alerts/test.
    if not (_truthy(_mapping_get(raw, "ha_webhook_url"))
            or _truthy(_mapping_get(raw, "webhook_url"))
            or _truthy(_mapping_get(raw, "ha_token"))):
        return None
    ch = {
        "id": LEGACY_ID,
        "type": "home_assistant",
        "name": "Home Assistant",
        "enabled": _truthy(_mapping_get(raw, "enabled")),
        # include_warn defaults to True here.  The stricter per-callsite
        # defaults (service warns need an explicit include_warn) are already
        # enforced by the gates in hub/alerts.py before dispatch() runs.
        "min_level": "warn" if _truthy(_mapping_get(raw, "include_warn", True)) else "down",
        "notify_resolve": _truthy(_mapping_get(raw, "notify_resolve", True)),
        "ha_url": _mapping_get(raw, "ha_url"),
        "ha_service": _mapping_get(raw, "ha_service"),
    }
    secrets = {
        "ha_token": _pick(_mapping_get(raw, "ha_token"), ""),
        "ha_webhook_url": _pick(_mapping_get(raw, "ha_webhook_url"),
                                _pick(_mapping_get(raw, "webhook_url"), "")),
    }
    return ch, secrets


# ── secret storage ────────────────────────────────────────────────────────────

_drop_leftover_nonfile = secure_io.drop_leftover_nonfile


_capped_json_int = _safe.capped_json_int


def _load_secrets() -> dict[str, dict]:
    try:
        raw = safe_json_loads(
            read_text_capped(SECRETS_FILE, _SECRETS_CAP, encoding="utf-8"),
            parse_int=_capped_json_int,
        )
    except (OSError, ValueError, RecursionError):
        # ValueError covers json.JSONDecodeError *and* UnicodeDecodeError
        # (torn write leaving non-UTF-8 bytes); the alert sweep reads this.
        return {}
    if not _isa(raw, dict):
        return {}
    # Scrub keys (and values) *on load*, before they become lookup keys.
    # ``json.loads`` happily produces a lone-surrogate KEY from an escaped
    # ``"\\ud800…"`` in the file; _write_secrets scrubbed only at write time,
    # so the in-memory maps that set/drop/channel_secrets index — and hand to
    # the senders on the alert thread — still carried surrogates that no
    # UTF-8 encode downstream (urllib headers, SMTP login) can survive.
    cleaned = _json_safe(raw)
    return cleaned if _isa(cleaned, dict) else {}


def _require_secrets_readable() -> None:
    """Refuse a secrets *write* while the stored file cannot be read back.

    A *missing* file and a stale non-regular node (FIFO / directory / socket,
    surfaced as OSError EINVAL by ``read_text_capped``) hold no sibling rows
    to preserve: those still start from ``{}``, and ``_write_secrets``
    replaces the stale node as before. The read paths (``channel_secrets``,
    ``dispatch``) keep degrading to ``{}`` — they can never destroy anything.

    A parseable *non-dict* root (a whole-document paste: a bare list or
    scalar) refuses too, the ``_read_disk_for_mutate`` rule: it is content
    the operator can still rescue by hand, and the merge's ``{}`` snapshot
    would replace it wholesale on the very next write.
    
    """
    try:
        text = read_text_capped(SECRETS_FILE, _SECRETS_CAP, encoding="utf-8")
    except FileNotFoundError:
        return
    except UnicodeDecodeError:
        raise api_error("notify.secrets_unreadable")
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.EINVAL:
            return
        raise api_error("notify.secrets_unreadable")
    try:
        data = safe_json_loads(text, parse_int=_capped_json_int)
    except (ValueError, RecursionError):
        raise api_error("notify.secrets_unreadable")
    if data is not None and not _isa(data, dict):
        raise api_error("notify.secrets_unreadable")


def _secret_map(data: dict, cid: str) -> dict:
    raw = data.get(cid)
    if not _isa(raw, dict):
        return {}
    try:
        return dict(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}


def channel_secrets(cid: str) -> dict:
    with _secrets_lock:
        return _secret_map(_load_secrets(), cid)


_ORIG_CHANNEL_SECRETS = channel_secrets


def all_channel_secrets() -> dict[str, dict]:
    with _secrets_lock:
        return _load_secrets()


def _has_control_chars(text: str) -> bool:
    # Same rule as rsync_svc._has_control_chars: C0 controls and DEL.
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


def set_channel_secrets(cid: str, values: dict, *, require: tuple = ()) -> None:
    """Merge secret values for one channel.  Empty string deletes a field.

    ``None`` means "leave unchanged", so the API can accept a partial edit
    without ever having seen (or re-sent) the current secret.

    Control characters are refused at this boundary rather than at send time:
    a telegram token pasted with a trailing ``\n`` makes urllib raise with the
    full request URL — token included — in the exception text, which then
    lands verbatim in a 0644 error log.  No legitimate secret contains one.
    """
    # file_lock as well as _secrets_lock: the two panel processes sharing
    # data/ (packaged .app + LaunchAgent) both edit this file, and a write
    # from a stale snapshot can otherwise erase the other process's change —
    # or resurrect credentials a concurrent delete had just removed.
    with _secrets_lock, secure_io.file_lock(SECRETS_FILE):
        _require_secrets_readable()
        data = _load_secrets()
        cur = _secret_map(data, cid)
        for key, value in (values or {}).items():
            if value is None:
                continue
            try:
                value = str(value)
            except RecursionError:
                raise api_error("notify.secret_control_chars", field="value")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
            if _has_control_chars(value):
                raise api_error("notify.secret_control_chars", field=str(key))
            if len(value) > _SECRET_VALUE_MAX:
                # An unbounded value can otherwise push the whole file past
                # the read cap — see _SECRET_VALUE_MAX.
                raise api_error("notify.value_too_long",
                                field=str(key), max=_SECRET_VALUE_MAX)
            if value == "":
                cur.pop(key, None)
            else:
                cur[key] = value
        for field in require or ():
            if not cur.get(field):
                raise api_error("notify.missing_field", field=str(field))
        if cur:
            data[cid] = cur
        else:
            data.pop(cid, None)
        # Never persist a document the loader will refuse to read back:
        # a merged file past _SECRETS_CAP makes every later _load_secrets
        # answer {} — all channels lose their secrets in one write.  The
        # probe mirrors _write_secrets' exact dump (indent included);
        # read_text_capped compares characters, so len() is the right unit.
        try:
            payload = json.dumps(_json_safe(data), ensure_ascii=False,
                                 indent=2, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            payload = ""
        if len(payload) + 1 > _SECRETS_CAP:
            raise api_error("notify.secrets_too_large")
        _write_secrets(data)


def restore_channel_secrets(cid: str, previous: dict) -> None:
    """Put one channel's secret map back exactly as *previous* held it.

    The undo for an edit whose secrets landed but whose services.yaml row
    did not: without it the channel kept the new credential beside the old
    settings while the API answered an error.
    """
    with _secrets_lock, secure_io.file_lock(SECRETS_FILE):
        data = _load_secrets()
        if previous:
            data[cid] = dict(previous)
        elif cid in data:
            del data[cid]
        else:
            return
        _write_secrets(data)


def drop_channel_secrets(cid: str) -> None:
    with _secrets_lock, secure_io.file_lock(SECRETS_FILE):
        data = _load_secrets()
        if cid in data:
            del data[cid]
            _write_secrets(data)


_decode_bytes = _safe.decode_bytes
_utf8_text = _safe.as_text


_json_safe = _safe.jsonable


def _write_secrets(data: dict) -> None:
    """Persist the credentials file without rewriting malformed Infinity."""
    cleaned = _json_safe(data)
    if not _isa(cleaned, dict):
        cleaned = {}
    _drop_leftover_nonfile(SECRETS_FILE)
    try:
        secure_io.replace_secret_text(
            SECRETS_FILE,
            json.dumps(cleaned, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        )
    except (OSError, TypeError, ValueError, RecursionError):
        # Stale directory / EIO must not 500 PUT /api/alerts/channels.
        # RecursionError: malformed nested secrets after _json_safe is not
        # OSError.
        pass


def public_channel(ch: dict, *, _all_secrets: dict[str, dict] | None = None) -> dict:
    """API-safe view: config fields verbatim, secrets as has_* booleans only."""
    # Plain-dict copy first: a dict-subclass row's own ``.get`` bomb must
    # never run; _id_text (not bare str()) for the type, since an int-subclass
    # ``__str__`` bomb — and the hex-YAML over-cap id, whose str() raises the
    # digit-cap ValueError — can otherwise trigger HTTP 500 GET
    # /api/alerts/channels right here.
    ch = _plain_row(ch) or {}
    spec = CHANNEL_TYPES.get(_id_text(ch.get("type"))) or {"fields": (), "secrets": ()}
    raw_id = _id_text(ch.get("id"))
    if _all_secrets is not None and channel_secrets is _ORIG_CHANNEL_SECRETS:
        stored = _secret_map(_all_secrets, raw_id)
    else:
        stored = channel_secrets(raw_id)
    cid = _json_safe(raw_id if raw_id else ch.get("id"))
    name = _json_safe(ch.get("name"))
    if not (_isa(name, str) and name.strip()):
        name = cid if _isa(cid, str) and cid else cid
    out = {
        "id": cid,
        "type": _json_safe(ch.get("type")),
        "name": name,
        # _truthy / _pick, not bool() / ``or``: a ``__bool__`` bomb flag value
        # can otherwise trigger HTTP 500 GET /api/alerts/channels out of these
        # reads.
        "enabled": _truthy(ch.get("enabled", True)),
        # _utf8_text directly, not around a bare str(): a hex-YAML over-cap
        # ``min_level`` made the inner str() raise the digit-cap ValueError
        # before _utf8_text ever ran, 500ing GET /api/alerts/channels.
        "min_level": _utf8_text(_pick(ch.get("min_level"), "warn")) or "warn",
        "notify_resolve": _truthy(ch.get("notify_resolve", True)),
        "config": {},
        "has": {s: _truthy(_mapping_get(stored, s)) for s in spec["secrets"]},
    }
    for field in spec["fields"]:
        value = _json_safe(ch.get(field))
        if value is not None:
            out["config"][field] = value
    return out


_ORIG_PUBLIC_CHANNEL = public_channel


# ── senders ───────────────────────────────────────────────────────────────────

def _open_request(req, timeout, dest_ip=None):
    """Open *req*, pinning TCP to *dest_ip* when the send-path resolved one.

    Tests patch this instead of ``_OPENER.open`` so a hostname URL never
    triggers a second ``getaddrinfo`` inside urllib.
    """
    opener = pinned_no_redirect_opener(dest_ip) if dest_ip else _OPENER
    return opener.open(req, timeout=timeout)


def _smtp_tls_context():
    """Verify the SMTP peer.  stdlib starttls/SMTP_SSL default to CERT_NONE."""
    import ssl

    return ssl.create_default_context()


def _smtp_connect(host: str, port: int, timeout: float, *, use_ssl=False, dest_ip=None):
    """Build an SMTP client whose TCP peer is *dest_ip* when given.

    ``EHLO`` / STARTTLS / TLS SNI stay on *host*.  Constructing without a
    host first is what lets us swap ``_get_socket`` before the connect;
    callers that used ``SMTP(host, port)`` resolved twice.
    """
    import smtplib
    import socket

    ctor = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    ssl_ctx = _smtp_tls_context() if use_ssl else None
    if not dest_ip:
        if use_ssl:
            return ctor(host, port, timeout=timeout, context=ssl_ctx)
        return ctor(host, port, timeout=timeout)
    smtp = ctor(timeout=timeout, context=ssl_ctx) if use_ssl else ctor(timeout=timeout)
    smtp._host = host
    ctx = ssl_ctx or getattr(smtp, "context", None)

    def _get_socket(_sock_host, sock_port, sock_timeout):
        raw = socket.create_connection((dest_ip, sock_port), sock_timeout)
        if use_ssl and ctx is not None:
            try:
                return ctx.wrap_socket(raw, server_hostname=host)
            except BaseException:
                try:
                    raw.close()
                except OSError:
                    pass
                raise
        return raw

    smtp._get_socket = _get_socket
    try:
        smtp.connect(host, port)
    except BaseException:
        try:
            smtp.close()
        except BaseException:
            pass
        raise
    return smtp


def _post(url: str, payload: dict, headers: dict | None = None) -> dict:
    if not is_allowed_webhook_url(url, resolve=False):
        return soft_fail("notify.bad_url", field="url")
    try:
        host = (urlsplit(url).hostname or "").strip("[]")
    except ValueError:
        return soft_fail("notify.bad_url", field="url")
    try:
        # Malformed ``level: .inf`` / a YAML date in the payload can otherwise
        # raise out of dumps (or send Infinity) before the socket was opened.
        body = json.dumps(_json_safe(payload), default=str, allow_nan=False).encode()
    except (TypeError, ValueError, OverflowError, RecursionError) as e:
        return {"ok": False, "message": exc_detail(e, _UNCUT)}
    # One DNS lookup.  Connecting via the hostname would resolve again
    # and could land on a metadata A record that was not in this answer.
    peer = notify_connect_peer(host) if host else None
    if not peer:
        return soft_fail("notify.bad_url", field="url")
    dest_ip = peer if _ip_from_host(peer) is not None else None
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with _open_request(req, TIMEOUT, dest_ip=dest_ip) as r:
            return {
                "ok": True,
                "status": r.status,
                "body": r.read(200).decode(errors="replace"),
            }
    except RedirectRefused as e:
        return {"ok": False, "message": exc_detail(e, _UNCUT)}
    except urllib.error.HTTPError as e:
        try:
            detail = e.read(200).decode(errors="replace")
        finally:
            try:
                e.close()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
        return {"ok": False, "message": f"HTTP {e.code}: {detail}"}
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        return {"ok": False, "message": exc_detail(e, _UNCUT)}


def _recipients(raw) -> list[str]:
    # _isa: a __class__-property bomb ``to`` can otherwise raise here instead
    # of degrading to notify.missing_field (the send is wrapped, but the coded
    # soft-fail beats a junk exception message).
    if _isa(raw, str):
        return [a.strip() for a in re.split(r"[,;\s]+", raw) if a.strip()]
    if _isa(raw, list):
        try:
            return [str(a).strip() for a in raw if str(a).strip()]
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return []
    return []


def _send_email(ch: dict, secrets: dict, title: str, message: str, **_) -> dict:
    import socket
    from email.message import EmailMessage

    host = str(ch.get("host") or "").strip()
    to = _recipients(ch.get("to"))
    if not host or not to:
        return soft_fail("notify.missing_field", field="host" if not host else "to")
    peer = notify_connect_peer(host)
    if not peer:
        return soft_fail("notify.bad_url", field="host")
    dest_ip = peer if _ip_from_host(peer) is not None and peer != host.lower().strip("[]") else None
    mode = str(ch.get("tls") or "starttls").lower()
    try:
        port = int(ch.get("port") or 0)
    except (TypeError, ValueError, OverflowError):
        port = 0
    username = str(ch.get("username") or "").strip()
    password = str(secrets.get("password") or "")
    sender = str(ch.get("from_addr") or "").strip() or username or f"serverhub@{socket.gethostname()}"

    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg.set_content(message)

    try:
        if mode == "ssl":
            smtp = _smtp_connect(host, port or 465, TIMEOUT, use_ssl=True, dest_ip=dest_ip)
        else:
            smtp = _smtp_connect(host, port or 587, TIMEOUT, use_ssl=False, dest_ip=dest_ip)
        try:
            if mode == "starttls":
                smtp.starttls(context=_smtp_tls_context())
            if username and password:
                smtp.login(username, password)
            smtp.send_message(msg)
        finally:
            try:
                smtp.quit()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
            finally:
                try:
                    smtp.close()
                except BaseException:
                    pass
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        return {"ok": False, "message": exc_detail(e, _UNCUT)}
    return {"ok": True, "message": f"sent to {len(to)} recipient(s)"}


#: alert level -> ntfy priority (1 min … 5 urgent).
_NTFY_PRIORITY = {"down": 5, "warn": 4}


def _send_ntfy(ch: dict, secrets: dict, title: str, message: str, *, level=None, **_) -> dict:
    server = str(ch.get("server") or "https://ntfy.sh").strip().rstrip("/")
    topic = str(ch.get("topic") or "").strip()
    if not topic:
        return soft_fail("notify.missing_field", field="topic")
    headers = {}
    token = str(secrets.get("token") or "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    # JSON publish to the server root: unlike per-topic PUTs with X-Title
    # headers, this keeps non-latin1 titles intact (urllib rejects them in
    # headers) and needs no escaping.
    return _post(server + "/", {
        "topic": topic,
        "title": title,
        "message": message,
        "priority": _NTFY_PRIORITY.get(str(level or ""), 3),
    }, headers)


def _send_telegram(ch: dict, secrets: dict, title: str, message: str, **_) -> dict:
    token = str(secrets.get("bot_token") or "").strip()
    chat_id = str(ch.get("chat_id") or "").strip()
    if not token or not chat_id:
        return soft_fail("notify.missing_field", field="bot_token" if not token else "chat_id")
    return _post(f"https://api.telegram.org/bot{token}/sendMessage", {
        "chat_id": chat_id,
        "text": f"{title}\n{message}"[:4000],
    })


def _send_discord(ch: dict, secrets: dict, title: str, message: str, **_) -> dict:
    url = str(secrets.get("webhook_url") or "").strip()
    if not url:
        return soft_fail("notify.missing_field", field="webhook_url")
    # Discord caps content at 2000 characters.
    return _post(url, {"content": f"**{title}**\n{message}"[:1900]})


def _send_slack(ch: dict, secrets: dict, title: str, message: str, **_) -> dict:
    url = str(secrets.get("webhook_url") or "").strip()
    if not url:
        return soft_fail("notify.missing_field", field="webhook_url")
    return _post(url, {"text": f"*{title}*\n{message}"})


def _send_webhook(ch: dict, secrets: dict, title: str, message: str, *, level=None, event=None, **_) -> dict:
    url = str(secrets.get("url") or "").strip()
    if not url:
        return soft_fail("notify.missing_field", field="url")
    # Superset of the historical HA-webhook payload, so anything that parsed
    # the old {title, message, text} keeps working when pointed at this type.
    return _post(url, {
        "title": title,
        "message": message,
        "text": f"{title}: {message}",
        "level": level,
        "event": event,
    })


def _send_home_assistant(ch: dict, secrets: dict, title: str, message: str, **_) -> dict:
    """The pre-channels send_ha_notify body, fed from channel config."""
    url = str(secrets.get("ha_webhook_url") or "").strip()
    if url:
        return _post(url, {
            "title": title,
            "message": message,
            "text": f"{title}: {message}",
        })
    token = str(secrets.get("ha_token") or "")
    if not token:
        return soft_fail("notify.missing_field", field="ha_webhook_url")
    base = str(ch.get("ha_url") or "http://localhost:8123").rstrip("/")
    if not _http_url_ok(base):
        return soft_fail("notify.bad_url", field="ha_url")
    service = str(ch.get("ha_service") or "notify.notify")
    parts = service.split(".", 1)
    domain = parts[0] if len(parts) == 2 else "notify"
    svc = parts[1] if len(parts) == 2 else parts[0]
    return _post(
        f"{base}/api/services/{domain}/{svc}",
        {"title": title, "message": message},
        {"Authorization": f"Bearer {token}"},
    )


_SENDERS = {
    "email": _send_email,
    "ntfy": _send_ntfy,
    "telegram": _send_telegram,
    "discord": _send_discord,
    "slack": _send_slack,
    "webhook": _send_webhook,
    "home_assistant": _send_home_assistant,
}


# ── dispatch ──────────────────────────────────────────────────────────────────

def _channel_wants(ch: dict, level, event) -> bool:
    # _truthy: a ``__bool__`` bomb flag can otherwise raise out of dispatch()
    # on the alert thread (never-raises contract) and 500 POST
    # /api/alerts/test.
    if not _truthy(_mapping_get(ch, "enabled", True)):
        return False
    if event == "test":
        return True
    if event == "resolved":
        return _truthy(_mapping_get(ch, "notify_resolve", True))
    rank = LEVELS.get(str(level or "down"), LEVELS["down"])
    return rank >= _min_rank(ch)


#: Shortest secret value worth redacting; shorter ones (a port, "1") would
#: shred ordinary text and cannot identify a credential anyway.
_REDACT_MIN = 6


def _secret_fragments(secrets) -> list[str]:
    """Texts that must not appear in a failure message for this channel.

    Each secret value, and for URL secrets also the path+query and the path
    alone: ``http.client.InvalidURL`` and friends quote the request path, not
    the whole URL, and a Discord/Slack/webhook URL is a secret end to end.
    """
    out: set[str] = set()
    if not _isa(secrets, dict):
        return []
    try:
        values = list(dict.values(secrets))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    for value in values:
        if not _isa(value, str):
            continue
        text = value.strip()
        if len(text) < _REDACT_MIN:
            continue
        out.add(text)
        if "://" in text:
            try:
                parts = urlsplit(text)
            except ValueError:
                continue
            if len(parts.path) >= _REDACT_MIN:
                out.add(parts.path)
                if parts.query:
                    out.add(f"{parts.path}?{parts.query}")
    # Longest first, so a path is not redacted inside its own full URL first.
    return sorted(out, key=len, reverse=True)


#: Senders hand back exception text this long; :func:`_send_via` redacts it
#: and only then cuts it to :data:`MESSAGE_CAP`.  Cutting first (the old
#: ``exc_detail(e)`` 200-character cap inside the sender) could split a
#: secret, and the leading half no longer matched the redaction.
_UNCUT = 4000
MESSAGE_CAP = 200
#: A text that ends in this many characters of a secret (an HTTP body read
#: cut at 200 bytes) has that tail dropped too; shorter overlaps are prose.
_SECRET_TAIL_MIN = 8


def _redact(value, secrets):
    """*value* with this channel's secrets cut out; non-text passes through.

    Whole fragments are replaced; a text that ends in the first
    :data:`_SECRET_TAIL_MIN`+ characters of one (it was cut inside the
    secret before it got here) loses that tail as well.
    """
    if type(value) is str:
        text = value
    elif _isa(value, BaseException):
        text = _utf8_text(value)
    else:
        return value
    if not text:
        return text
    frags = _secret_fragments(secrets)
    for frag in frags:
        if frag in text:
            text = text.replace(frag, "[redacted]")
    for frag in frags:
        for k in range(min(len(frag) - 1, len(text)), _SECRET_TAIL_MIN - 1, -1):
            if text.endswith(frag[:k]):
                text = text[:-k] + "[redacted]"
                break
    return text


def _send_via(sender, ch: dict, secrets: dict, title: str, message: str,
              *, level, event) -> dict:
    """One channel's send, shaped for a worker thread: never raises."""
    try:
        res = sender(ch, secrets, title, message, level=level, event=event)
    except _CONTROL_FLOW:
        raise
    except BaseException as e:  # a broken channel must not sink the others
        # BaseException, not Exception: a bomb config field detonating
        # *inside* a sender's own truth test with a BaseException subclass
        # rode the future back into dispatch(), whose ``fut.result()`` net
        # also stopped at Exception — a raise out of the never-raises
        # contract on the alert thread and a 500 on POST /api/alerts/test.
        res = {"ok": False, "message": _utf8_text(e)}
    if not _isa(res, dict):
        # A sender that returns None/list can otherwise AttributeError
        # *outside* the try, so the "never raises" contract only covered
        # exceptions, not types. _isa: a return wearing a __class__-property
        # bomb would fail on the gate.
        res = {"ok": False, "message": "invalid sender response"}
    # Malformed YAML ``id: "\ud800"`` / a sender returning inf/bytes/a date
    # can otherwise trigger HTTP 500 POST /api/alerts/test under Starlette's
    # UTF-8 encoder. _pick/_truthy/_mapping_get: bomb fields in a junk result
    # read as junk.
    return _json_safe({
        "id": _id_text(_mapping_get(ch, "id")),
        "type": _mapping_get(ch, "type"),
        "ok": _truthy(_mapping_get(res, "ok")),
        # Redacted: transport errors quote the request path (Telegram's is
        # /bot<token>/...), and this text is logged and returned to the API.
        "message": _cap_text(_redact(_pick(_mapping_get(res, "message"),
                                           _pick(_mapping_get(res, "body"), "")), secrets)),
    })


def _cap_text(value):
    """Cut redacted text to :data:`MESSAGE_CAP`; non-text passes through."""
    return value[:MESSAGE_CAP] if type(value) is str else value


def dispatch(title: str, message: str, *, level=None, event=None, channel_id: str | None = None) -> dict:
    """Send one notification through every channel that wants it.

    Never raises: this runs on the alert engine's single thread, and a dead
    alert thread is silent — the worst failure mode an alerting system has.
    A channel targeted explicitly by ``channel_id`` (the per-channel test
    button) bypasses the enabled/level filter; that is the point of testing.

    Channels send **concurrently**, and the whole call is bounded by
    :data:`DISPATCH_BUDGET`.  Serial sends multiplied every dead endpoint's
    socket timeouts into minutes of alert-thread stall; results keep the
    channel enumeration order regardless of completion order.
    """
    try:
        raw = _raw_notify_cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        raw = {}
    # _isa, not bare isinstance: a raw section wearing a __class__-property
    # bomb can otherwise detonate this gate itself — the one raise the try
    # above could not catch, killing the alert thread's sweep.
    if not _isa(raw, dict):
        raw = {}
    targets: list[tuple[dict, dict]] = []
    legacy = _legacy_target(raw)
    if legacy:
        targets.append(legacy)
    chs = channels(raw)
    all_secrets = (
        all_channel_secrets()
        if chs and channel_secrets is _ORIG_CHANNEL_SECRETS
        else None
    )
    for ch in chs:
        # channels() already coerced ids via the str() probe; _id_text here
        # keeps the never-raises contract even for a caller that hands
        # dispatch a raw over-cap hex id (str() alone was the digit-cap
        # ValueError that killed the alert thread's sweep).
        cid = _id_text(ch.get("id"))
        secrets = _secret_map(all_secrets, cid) if all_secrets is not None else channel_secrets(cid)
        targets.append((ch, secrets))

    wanted: list[tuple] = []
    for ch, secrets in targets:
        cid = _id_text(ch.get("id"))
        if channel_id is not None:
            if cid != channel_id:
                continue
        elif not _channel_wants(ch, level, event):
            continue
        # Resolved here, on the caller's thread, so a test's patch of
        # _SENDERS cannot lapse before an abandoned worker looks it up.
        sender = _SENDERS.get(str(ch.get("type")))
        if sender is None:
            continue
        wanted.append((ch, secrets, sender))

    results = []
    if wanted:
        pool = ThreadPoolExecutor(
            max_workers=min(len(wanted), _DISPATCH_WORKERS),
            thread_name_prefix="notify-send",
        )
        futures = [
            pool.submit(_send_via, sender, ch, secrets, title, message,
                        level=level, event=event)
            for ch, secrets, sender in wanted
        ]
        futures_wait(futures, timeout=DISPATCH_BUDGET)
        # wait=False: a channel that outlived the budget keeps its thread
        # until its own socket timeouts fire, but nobody blocks on it.
        pool.shutdown(wait=False)
        for (ch, _secrets, _sender), fut in zip(wanted, futures):
            if fut.done():
                try:
                    results.append(fut.result())
                except _CONTROL_FLOW:
                    raise
                except BaseException as e:
                    # The pool worker stores BaseException subclasses on the
                    # future too, and ``fut.result()`` re-raises them here —
                    # the old Exception net let a bomb ride out of dispatch.
                    # Same malformed ``id: "\ud800"`` as _send_via: the
                    # timeout/exception path can otherwise skip _json_safe and
                    # 500 POST /api/alerts/test under Starlette's UTF-8
                    # encoder.
                    results.append(_json_safe({
                        "id": _id_text(ch.get("id")),
                        "type": ch.get("type"),
                        "ok": False,
                        "message": _redact(e, _secrets),
                    }))
            else:
                results.append(_json_safe({
                    "id": _id_text(ch.get("id")),
                    "type": ch.get("type"),
                    "ok": False,
                    "message": f"timed out ({DISPATCH_BUDGET:.0f}s dispatch budget exhausted)",
                }))
        for r in results:
            if _isa(r, dict) and not r.get("ok"):
                _log.warning(
                    "notify channel %s (%s) failed: %s",
                    r.get("id"), r.get("type"), r.get("message"),
                )

    if not results:
        out = soft_fail("notify.no_match")
        out["results"] = []
        return out
    failed = [r for r in results if _isa(r, dict) and not r.get("ok")]
    return _json_safe({
        "ok": not failed,
        "sent": len(results) - len(failed),
        "failed": len(failed),
        "message": "; ".join(f"{r.get('id') or r.get('type')}: {r.get('message')}" for r in failed)[:400]
        if failed else f"sent via {len(results)} channel(s)",
        "results": results,
    })
