#!/usr/bin/env python3
"""ServerHub menu bar — dynamic thin client over the panel API (:8086)."""
import json
import gc
import os
import stat
import subprocess
import threading
import urllib.request
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

import rumps
from rumps.rumps import NSApp

from hub.util import safe_json_loads


def _validated_port() -> str:
    raw = str(os.environ.get("SERVERHUB_PORT", "8086") or "").strip()
    try:
        num = int(raw)
    except (TypeError, ValueError, OverflowError):
        return "8086"
    return str(num) if 1 <= num <= 65535 else "8086"


# Port must match the panel (install.sh writes SERVERHUB_PORT into the plist).
API = f"http://127.0.0.1:{_validated_port()}"
#: install.sh writes local.serverhub.panel; older trees used the other two.
_PANEL_LABELS = (
    "local.serverhub.panel",
    "local.serverhub",
    "com.elvin.serverhub",
)
LOCAL_TOKEN_FILE = Path(__file__).resolve().parent / "data" / ".local-client-token"
#: Multi-MB junk in the token file can otherwise OOM every 30s poll.
_TOKEN_CAP = 4096
#: ``json.load(urlopen(...))`` of multi-MB /api/status can otherwise OOM the
#: same rumps timer. A full status peek is tens of KB.
_BODY_CAP = 256 * 1024
REFRESH_SECONDS = 30
#: While the panel is unreachable the timer keeps firing every REFRESH_SECONDS
#: (rumps restarts and fires a timer at once when its interval is changed, so
#: the interval is left alone) but most ticks return without touching the
#: network.  The first two misses are retried at the normal pace, then the gap
#: doubles up to this ceiling.
MAX_BACKOFF_SECONDS = 300
#: /api/maintenance lists scheduled tasks and changes rarely.  It is re-read on
#: every Nth status tick, at once after a user action, and on every tick while
#: a task is running (the menu shows a spinner for it).
MAINTENANCE_EVERY = 4
DOT = {"ok": "🟢", "warn": "🟡", "down": "🔴"}
_SCHEME_PORTS = {"http": 80, "https": 443}

_MENU = {
    "zh-CN": {
        "open_panel": "打开 ServerHub 面板",
        "needs_attention": "⚠️ 需处理（{n}）",
        "summary": "{ok} 正常 · {warn} 警告 · {down} 停止",
        "backend_down": "⚠️ 面板后端 (8086) 无响应",
        "start_panel": "▶️ 启动面板服务",
        "quit": "❌ 退出图标",
        "open_url": "🌐 打开 {url}",
        "restart": "🔄 重启",
        "stop": "⏹ 停止",
        "start": "▶️ 启动",
        "run": "⚡ 立即运行",
        "notify_done": "✅ 完成 {message}",
        "notify_fail": "❌ 失败 {message}",
        "confirm_maint": "确定执行「{name}」？",
        "alert_ok": "执行",
        "alert_cancel": "取消",
        "maint_started": "🚀 已开始，日志在面板查看",
        "maint_start_fail": "❌ 启动失败 {e}",
        "docker_start_all": "启动全部容器",
        "docker_stop_all": "停止全部容器",
        "docker_restart_all": "重启全部容器",
        "confirm_docker": "确定{action}？",
        "docker_error": "❌ {e}",
        "docker_page": "📦 Docker 页",
        "storage_array": "💾 存储阵列",
        "docker_shortcuts": "📦 Docker 快捷",
        "start_all": "▶️ 全部启动",
        "stop_all": "⏹ 全部停止",
        "restart_all": "🔄 全部重启",
        "maintenance": "🧰 维护与更新",
        "group_counts": "{head} {group}（{ok}/{total}）",
    },
    "en": {
        "open_panel": "Open ServerHub Panel",
        "needs_attention": "⚠️ Needs Attention ({n})",
        "summary": "{ok} OK · {warn} warnings · {down} down",
        "backend_down": "⚠️ ServerHub Backend Unavailable",
        "start_panel": "▶️ Start ServerHub",
        "quit": "❌ Quit Menu Bar App",
        "open_url": "🌐 Open {url}",
        "restart": "🔄 Restart",
        "stop": "⏹ Stop",
        "start": "▶️ Start",
        "run": "⚡ Run Now",
        "notify_done": "✅ Done {message}",
        "notify_fail": "❌ Failed {message}",
        "confirm_maint": "Run “{name}”?",
        "alert_ok": "Run",
        "alert_cancel": "Cancel",
        "maint_started": "🚀 Started — view logs in the panel",
        "maint_start_fail": "❌ Failed to start {e}",
        "docker_start_all": "Start all containers",
        "docker_stop_all": "Stop all containers",
        "docker_restart_all": "Restart all containers",
        "confirm_docker": "{action}?",
        "docker_error": "❌ {e}",
        "docker_page": "📦 Docker Page",
        "storage_array": "💾 Storage Array",
        "docker_shortcuts": "📦 Docker Shortcuts",
        "start_all": "▶️ Start All",
        "stop_all": "⏹ Stop All",
        "restart_all": "🔄 Restart All",
        "maintenance": "🧰 Maintenance & Updates",
        "group_counts": "{head} {group} ({ok}/{total})",
    },
    "ja": {
        "open_panel": "ServerHub パネルを開く",
        "needs_attention": "⚠️ 要確認（{n}）",
        "summary": "{ok} 正常 · {warn} 警告 · {down} 障害",
        "backend_down": "⚠️ ServerHub バックエンドが応答しません",
        "start_panel": "▶️ ServerHub を起動",
        "quit": "❌ メニューバーアプリを終了",
        "open_url": "🌐 {url} を開く",
        "restart": "🔄 再起動",
        "stop": "⏹ 停止",
        "start": "▶️ 開始",
        "run": "⚡ 今すぐ実行",
        "notify_done": "✅ 完了 {message}",
        "notify_fail": "❌ 失敗 {message}",
        "confirm_maint": "「{name}」を実行しますか？",
        "alert_ok": "実行",
        "alert_cancel": "キャンセル",
        "maint_started": "🚀 開始しました。ログはパネルで確認",
        "maint_start_fail": "❌ 起動に失敗 {e}",
        "docker_start_all": "すべてのコンテナを起動",
        "docker_stop_all": "すべてのコンテナを停止",
        "docker_restart_all": "すべてのコンテナを再起動",
        "confirm_docker": "{action}しますか？",
        "docker_error": "❌ {e}",
        "docker_page": "📦 Docker ページ",
        "storage_array": "💾 ストレージ",
        "docker_shortcuts": "📦 Docker ショートカット",
        "start_all": "▶️ すべて起動",
        "stop_all": "⏹ すべて停止",
        "restart_all": "🔄 すべて再起動",
        "maintenance": "🧰 メンテナンスと更新",
        "group_counts": "{head} {group}（{ok}/{total}）",
    },
}


def _normalize_locale(raw):
    text = str(raw or "").strip().lower()
    if text.startswith("zh"):
        return "zh-CN"
    if text.startswith("ja"):
        return "ja"
    if text.startswith("en"):
        return "en"
    return "zh-CN"


def _t(locale, key, **params):
    table = _MENU.get(locale) or _MENU["zh-CN"]
    template = table.get(key) or _MENU["en"].get(key) or key
    if not params:
        return template
    safe = {}
    for name, value in params.items():
        try:
            safe[name] = _utf8_text(value)
        except Exception:
            continue
    try:
        out = template.format(**safe)
    except (KeyError, IndexError, ValueError, TypeError, RecursionError, OverflowError):
        # RecursionError: malformed recursive ``__format__``/``__str__`` is
        # not ValueError; OverflowError: malformed inf width/precision.
        out = template
    try:
        return _utf8_text(out)
    except Exception:
        return template


def _act(locale):
    return {
        "restart": _t(locale, "restart"),
        "stop": _t(locale, "stop"),
        "start": _t(locale, "start"),
        "run": _t(locale, "run"),
    }


def _port_of(url):
    """Best-effort port for a service URL, or None.

    Services configured with an explicit ``port`` are easy; the rest only carry
    a URL, so recover the number from it — an explicit ``:port`` when present,
    otherwise the scheme default. Never raises: a malformed URL just yields no
    port, and the row falls back to showing the name alone.
    """
    if not url:
        return None
    try:
        parts = urlsplit(str(url))
        if parts.port:
            return parts.port
        return _SCHEME_PORTS.get(parts.scheme)
    except ValueError:
        return None


def _utf8_text(value):
    """Drop lone surrogates so dumps(ensure_ascii=False) can encode."""
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return str(value).encode("utf-8", "replace").decode("utf-8")


def _jsonable(value, depth=0):
    """Coerce leftovers so json.dumps(..., allow_nan=False) cannot crash."""
    if depth > 32:
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return value
    if isinstance(value, str):
        return _utf8_text(value)
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, (str, bytes, bytearray)):
                try:
                    k = str(k)
                except Exception:
                    continue
            out[_utf8_text(k)] = _jsonable(v, depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v, depth + 1) for v in value]
    try:
        return _utf8_text(value)
    except Exception:
        return None


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _as_list(value):
    return value if isinstance(value, list) else []


_token_lock = threading.Lock()
#: (st_mtime_ns, st_size, st_ino, token)
_token_cache = None
_ORIG_URLOPEN = urllib.request.urlopen


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_no_redirect_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirect(),
)


def _safe_web_url(url) -> str | None:
    try:
        text = str(url or "").strip()
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return text


def _open_web(url) -> None:
    safe = _safe_web_url(url)
    if safe:
        webbrowser.open(safe)


def _local_token() -> str:
    """Loopback token, cached by stat signature with bounded regular-file read."""
    global _token_cache
    try:
        st = os.stat(LOCAL_TOKEN_FILE)
    except OSError:
        return ""
    if not stat.S_ISREG(st.st_mode) or st.st_size > _TOKEN_CAP:
        return ""
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    with _token_lock:
        hit = _token_cache
    if hit is not None and hit[:3] == sig:
        return hit[3]
    try:
        fd = os.open(LOCAL_TOKEN_FILE, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        if hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(_TOKEN_CAP + 1)
    except OSError:
        return ""
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(raw) > _TOKEN_CAP:
        return ""
    token = raw.decode("utf-8", "replace").strip()
    with _token_lock:
        _token_cache = (sig[0], sig[1], sig[2], token)
    return token


def _open_url(req, *, timeout):
    if urllib.request.urlopen is _ORIG_URLOPEN:
        return _no_redirect_opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _json(url, method="GET", data=None, timeout=10):
    body = None
    headers = {}
    token = _local_token()
    if token:
        headers["X-ServerHub-Local-Token"] = token
    if data is not None:
        try:
            body = json.dumps(
                _jsonable(data), ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            return {"ok": False, "message": str(exc)}
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, method=method, data=body, headers=headers)
    with _open_url(req, timeout=timeout) as r:
        try:
            raw = r.read(_BODY_CAP + 1)
        except OSError:
            return {}
        if len(raw) > _BODY_CAP:
            return {}
        try:
            return safe_json_loads(raw)
        except (ValueError, RecursionError, TypeError):
            return {}


def api_status():
    return _json(f"{API}/api/status", timeout=5)


def api_action(target, action):
    try:
        return _json(f"{API}/api/action", method="POST",
                     data={"target": target, "action": action}, timeout=120)
    except Exception as e:
        return {"ok": False, "message": str(e)}


_kickstart_lock = threading.Lock()
_kickstart_in_flight = False


def _kickstart_panel():
    """Start whichever panel launchd label is actually installed asynchronously."""
    global _kickstart_in_flight
    with _kickstart_lock:
        if _kickstart_in_flight:
            return
        _kickstart_in_flight = True

    def _run():
        global _kickstart_in_flight
        uid = os.getuid()
        try:
            for label in _PANEL_LABELS:
                try:
                    result = subprocess.run(
                        ["/bin/launchctl", "kickstart", "-k", f"gui/{uid}/{label}"],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=10,
                    )
                except subprocess.TimeoutExpired:
                    continue
                if result.returncode == 0:
                    return
        finally:
            with _kickstart_lock:
                _kickstart_in_flight = False

    threading.Thread(
        target=_run,
        name="serverhub-kickstart",
        daemon=True,
    ).start()


def _menu_signature(status, tasks):
    """Return only the state that changes menu structure or callbacks."""
    status = _as_dict(status)
    groups = []
    for group in _as_list(status.get("groups")):
        if not isinstance(group, dict):
            continue
        services = []
        for service in _as_list(group.get("services")):
            if not isinstance(service, dict):
                continue
            services.append({
                "id": service.get("id"),
                "name": service.get("name"),
                "state": service.get("state"),
                "url": service.get("url"),
                # Part of the row label now, so a port change must rebuild.
                "port": service.get("port"),
                "actions": _as_list(service.get("actions")),
                "links": _as_list(service.get("links")),
            })
        groups.append({"group": group.get("group"), "services": services})
    shape = {
        "locale": _normalize_locale(status.get("locale")),
        "counts": _as_dict(status.get("counts")),
        "groups": groups,
        "problems": [
            p.get("id") for p in _as_list(status.get("problems"))
            if isinstance(p, dict)
        ],
        "links": [
            link for link in _as_list(status.get("links"))
            if isinstance(link, dict)
        ],
        "tasks": [
            {
                "id": task.get("id"),
                "name": task.get("name"),
                "running": bool(task.get("running")),
                "confirm": bool(task.get("confirm")),
            }
            for task in _as_list(tasks)
            if isinstance(task, dict)
        ],
    }
    return json.dumps(
        _jsonable(shape),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _ticks_to_skip(failures):
    """Timer ticks to leave unanswered after *failures* misses in a row.

    0, 0, 1, 3, 7, 9, 9 ... for 0, 1, 2, 3, 4, 5, 6 ... misses, which is a poll
    every 30 s, 30 s, 60 s, 120 s, 240 s, then 300 s.
    """
    if failures <= 2:
        return 0
    gap = min(REFRESH_SECONDS * 2 ** (failures - 2), MAX_BACKOFF_SECONDS)
    return int(gap // REFRESH_SECONDS) - 1


def _forget_callbacks(menu):
    """Release rumps' global callback references before removing a menu.

    rumps keeps callbacks in a process-global dictionary and Menu.clear()
    does not remove them. Rebuilding a menu on every poll therefore retains
    every old NSMenuItem and callback indefinitely.
    """
    for item in tuple(menu.values()):
        if hasattr(item, "values"):
            _forget_callbacks(item)
        native_item = getattr(item, "_menuitem", None)
        if native_item is not None:
            NSApp._ns_to_py_and_callback.pop(native_item, None)


class ServerHubBar(rumps.App):
    def __init__(self):
        super().__init__(name="ServerHub", title="🖥", quit_button=None)
        self._menu_state = None
        self._summary_item = None
        self._locale = "zh-CN"
        self._failures = 0
        self._skip_ticks = 0
        self._tasks = []
        self._tasks_age = None  # status ticks since /api/maintenance was read
        self._actions_lock = threading.Lock()
        self._actions_in_flight = set()
        self.timer = rumps.Timer(self.tick, REFRESH_SECONDS)
        self.timer.start()
        self.tick(None)

    def _run_async_action(self, key, worker):
        with self._actions_lock:
            if key in self._actions_in_flight:
                return
            self._actions_in_flight.add(key)

        def _entry():
            try:
                worker()
            finally:
                with self._actions_lock:
                    self._actions_in_flight.discard(key)

        threading.Thread(target=_entry, name=f"menubar-{key}", daemon=True).start()

    def replace_menu(self, menu, state, summary_item=None):
        _forget_callbacks(self.menu)
        self.menu.clear()
        self.menu = menu
        self._menu_state = state
        self._summary_item = summary_item
        gc.collect()

    def make_action(self, target, action, name):
        def cb(_):
            loc = self._locale

            def _worker():
                res = api_action(target, action)
                key = "notify_done" if res.get("ok") else "notify_fail"
                rumps.notification(
                    "ServerHub", name,
                    _t(loc, key, message=str(res.get("message", ""))[:120]),
                )

            self._run_async_action(f"svc:{target}:{action}", _worker)
        return cb

    def make_maint(self, t):
        def cb(_):
            loc = self._locale
            if t.get("confirm"):
                if rumps.alert(
                    title="ServerHub",
                    message=_t(loc, "confirm_maint", name=t["name"]),
                    ok=_t(loc, "alert_ok"), cancel=_t(loc, "alert_cancel"),
                ) != 1:
                    return
            try:
                _json(f"{API}/api/maintenance/{t['id']}/run", method="POST", timeout=10)
                self._tasks_age = None  # re-read the task list on the next tick
                rumps.notification("ServerHub", t["name"], _t(loc, "maint_started"))
                _open_web(API)
            except Exception as e:
                rumps.notification(
                    "ServerHub", t["name"], _t(loc, "maint_start_fail", e=e),
                )
        return cb

    def docker_all(self, action):
        def cb(_):
            loc = self._locale
            labels = {
                "start": _t(loc, "docker_start_all"),
                "stop": _t(loc, "docker_stop_all"),
                "restart": _t(loc, "docker_restart_all"),
            }
            if action in ("stop", "restart"):
                if rumps.alert(
                    title="ServerHub",
                    message=_t(loc, "confirm_docker", action=labels.get(action, action)),
                    ok=_t(loc, "alert_ok"), cancel=_t(loc, "alert_cancel"),
                ) != 1:
                    return

            def _worker():
                try:
                    j = _json(
                        f"{API}/api/containers/all", method="POST",
                        data={"action": action}, timeout=180,
                    )
                    rumps.notification(
                        "ServerHub", "Docker",
                        f"{labels.get(action, action)} {j.get('done', 0)}/{j.get('total', 0)}",
                    )
                except Exception as e:
                    rumps.notification(
                        "ServerHub", "Docker", _t(loc, "docker_error", e=e),
                    )

            self._run_async_action(f"docker_all:{action}", _worker)
        return cb

    def svc_item(self, s):
        # Show the port on the row itself.  Knowing a service is green is only
        # half the answer — the next question is always "on which port", and
        # opening the panel just to read a number is a detour.  Prefer the
        # port the API reports, else recover it from the URL (an explicit
        # :port, otherwise the scheme default).
        s = _as_dict(s)
        port = s.get("port") or _port_of(s.get("url"))
        title = f"{DOT.get(s.get('state'), '⚪')} {s.get('name') or s.get('id') or '?'}"
        if port:
            title += f"  :{port}"
        item = rumps.MenuItem(_utf8_text(title))
        act = _act(self._locale)
        if s.get("url"):
            # Spell out the target so the click is predictable, and so the LAN
            # address can be read off (and typed into a phone) directly.
            item.add(rumps.MenuItem(
                _t(self._locale, "open_url", url=s["url"]),
                callback=lambda _, u=s["url"]: _open_web(u),
            ))
        for link in _as_list(s.get("links")):
            if not isinstance(link, dict) or not link.get("url"):
                continue
            item.add(rumps.MenuItem(
                f"🌐 {_utf8_text(link.get('name') or link.get('url'))}",
                callback=lambda _, u=link["url"]: _open_web(u),
            ))
        for a in _as_list(s.get("actions")):
            if a not in act:
                continue
            item.add(rumps.MenuItem(
                act[a], callback=self.make_action(s.get("id"), a, s.get("name") or s.get("id")),
            ))
        return item

    def _set_title(self, title):
        # Assigning rumps' ``title`` pokes the NSStatusItem even when the
        # text is unchanged.
        if getattr(self, "title", None) != title:
            self.title = title

    def tick(self, sender):
        # The rumps timer passes itself; a user action calls ``tick(None)`` and
        # must refresh at once, whatever the back-off says.
        manual = sender is None
        if not manual and self._skip_ticks > 0:
            self._skip_ticks -= 1
            return
        try:
            d = api_status()
        except Exception:
            self._failures += 1
            self._skip_ticks = _ticks_to_skip(self._failures)
            loc = self._locale
            self._set_title("🖥⚠️")
            if self._menu_state != "offline":
                self.replace_menu([
                    rumps.MenuItem(_t(loc, "backend_down")),
                    rumps.MenuItem(_t(loc, "start_panel"), callback=lambda _: _kickstart_panel()),
                    None,
                    rumps.MenuItem(_t(loc, "quit"), callback=lambda _: rumps.quit_application()),
                ], "offline")
            return

        self._failures = 0
        self._skip_ticks = 0
        try:
            self._rebuild_menu(d, manual)
        except Exception:
            # Status already arrived.
            return

    def _maintenance_tasks(self, refresh):
        """Maintenance task list, re-read from the panel only when due."""
        due = (
            refresh
            or self._tasks_age is None
            or self._tasks_age >= MAINTENANCE_EVERY - 1
            or any(isinstance(t, dict) and t.get("running") for t in self._tasks)
        )
        if not due:
            self._tasks_age += 1
            return self._tasks
        try:
            tasks = _json(f"{API}/api/maintenance", timeout=4)
        except Exception:
            tasks = []
        if not isinstance(tasks, list):
            tasks = []
        self._tasks = tasks
        self._tasks_age = 0
        return tasks

    def _rebuild_menu(self, d, refresh_tasks=False):
        self._locale = _normalize_locale(d.get("locale") if isinstance(d, dict) else None)
        loc = self._locale
        c = _as_dict(_as_dict(d).get("counts"))
        down, warn, ok_n = c.get("down") or 0, c.get("warn") or 0, c.get("ok") or 0
        self._set_title(
            "🖥" if not (down or warn)
            else f"🖥{'🔴' + str(down) if down else '🟡'}"
        )

        tasks = self._maintenance_tasks(refresh_tasks)

        summary_title = _t(loc, "summary", ok=ok_n, warn=warn, down=down)
        system = _as_dict(_as_dict(d).get("system"))
        if system:
            summary_title += f" · load {system.get('load1', '')}"
        state = _menu_signature(d, tasks)
        if state == self._menu_state and self._summary_item is not None:
            self._summary_item.title = summary_title
            return

        summary_item = rumps.MenuItem(summary_title, callback=lambda _: _open_web(API))
        menu = [
            summary_item,
            rumps.MenuItem(_t(loc, "open_panel"), callback=lambda _: _open_web(API)),
            rumps.MenuItem(_t(loc, "docker_page"), callback=lambda _: _open_web(API + "/containers")),
            rumps.MenuItem(_t(loc, "storage_array"), callback=lambda _: _open_web(API + "/main")),
            None,
        ]

        # Problems first (Unraid-style attention)
        problems = [
            s for s in _as_list(_as_dict(d).get("problems")) if isinstance(s, dict)
        ]
        if problems:
            pi = rumps.MenuItem(_t(loc, "needs_attention", n=len(problems)))
            for s in problems[:12]:
                pi.add(self.svc_item(s))
            menu.append(pi)
            menu.append(None)

        for grp in _as_list(_as_dict(d).get("groups")):
            if not isinstance(grp, dict):
                continue
            items = [s for s in _as_list(grp.get("services")) if isinstance(s, dict)]
            bad = [s for s in items if s.get("state") not in ("ok", "stopped")]
            if len(items) == 1:
                menu.append(self.svc_item(items[0]))
                continue
            if not items:
                continue
            head = DOT["ok"] if not bad else DOT[
                "down" if any(s.get("state") == "down" for s in bad) else "warn"
            ]
            gi = rumps.MenuItem(
                _t(
                    loc, "group_counts",
                    head=head,
                    group=grp.get("group") or "Other",
                    ok=len(items) - len(bad),
                    total=len(items),
                )
            )
            for s in items:
                gi.add(self.svc_item(s))
            menu.append(gi)

        menu.append(None)
        di = rumps.MenuItem(_t(loc, "docker_shortcuts"))
        di.add(rumps.MenuItem(_t(loc, "start_all"), callback=self.docker_all("start")))
        di.add(rumps.MenuItem(_t(loc, "stop_all"), callback=self.docker_all("stop")))
        di.add(rumps.MenuItem(_t(loc, "restart_all"), callback=self.docker_all("restart")))
        menu.append(di)

        if tasks:
            mi = rumps.MenuItem(_t(loc, "maintenance"))
            for t in tasks:
                if not isinstance(t, dict):
                    continue
                lbl = ("⏳ " if t.get("running") else "") + str(t.get("name") or t.get("id") or "")
                mi.add(rumps.MenuItem(lbl, callback=self.make_maint(t)))
            menu.append(mi)

        for link in _as_list(_as_dict(d).get("links"))[:6]:
            if not isinstance(link, dict) or not link.get("url"):
                continue
            menu.append(rumps.MenuItem(
                f"🔗 {link.get('name') or link.get('url')}",
                callback=lambda _, u=link["url"]: _open_web(u),
            ))
        menu += [
            None,
            rumps.MenuItem(_t(self._locale, "quit"), callback=lambda _: rumps.quit_application()),
        ]
        self.replace_menu(menu, state, summary_item)


if __name__ == "__main__":
    ServerHubBar().run()
