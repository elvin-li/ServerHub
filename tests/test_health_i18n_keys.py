"""Health rows carry dictionary keys beside their English text.

``hub/health_i18n.keys`` adds ``name_key`` / ``detail_key`` / ``fix_key`` and one
``params`` dict to a row; the SPA shows ``t(key, params)`` and falls back to the
English text.  This module pins the contract the SPA relies on:

* every key a row ships exists in zh-CN, en and ja, with the same placeholders;
* the English dictionary text, filled with the row's params, equals the English
  text the row carries (so the English page does not change);
* every ``healthchk.*`` dictionary entry is used by the backend;
* a row without keys is exactly what it was before (no new fields).

The rows come from running each producer against mocked probes, failing and
passing, so a key that is mistyped or a placeholder the call site forgets fails
here and not on a user's screen.
"""
from __future__ import annotations

import ast
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
HUB = BASE / "hub"
I18N = BASE / "web" / "src" / "i18n"
LOCALES = {"zh-CN": "zh-CN.js", "en": "en.js", "ja": "ja.js"}
PLACEHOLDER = re.compile(r"\{(\w+)\}")
PRODUCERS = ("health_svc.py", "immich_svc.py", "ollama_svc.py", "stale_runtime.py")


def dictionary_group(filename: str, group: str) -> dict[str, str]:
    """``key -> text`` of a flat ``  group: {`` block (one ``    key: 'text',`` per line)."""
    lines = (I18N / filename).read_text(encoding="utf-8").split("\n")
    start = lines.index(f"  {group}: {{")
    out: dict[str, str] = {}
    for line in lines[start + 1:]:
        if line == "  },":
            return out
        m = re.fullmatch(r"    (\w+): '((?:[^'\\]|\\.)*)',", line)
        if not m:
            raise AssertionError(f"{filename}: not a one-line entry in {group}: {line!r}")
        out[m.group(1)] = re.sub(r"\\(.)", r"\1", m.group(2))
    raise AssertionError(f"{filename}: {group} is not closed")


DICT = {name: dictionary_group(f, "healthchk") for name, f in LOCALES.items()}


def render(template: str, params: dict) -> str:
    return PLACEHOLDER.sub(lambda m: str(params[m.group(1)]), template)


class DictionaryTests(unittest.TestCase):
    def test_the_three_locales_define_the_same_keys(self):
        base = set(DICT["en"])
        self.assertGreater(len(base), 90)
        for name, entries in DICT.items():
            self.assertEqual(set(entries), base, f"{name} differs from en")

    def test_placeholders_match_across_locales(self):
        for key, en in DICT["en"].items():
            want = set(PLACEHOLDER.findall(en))
            for name in ("zh-CN", "ja"):
                self.assertEqual(set(PLACEHOLDER.findall(DICT[name][key])), want, f"{name}.{key}")

    def test_zh_and_ja_are_translated(self):
        # Entries that are a bare status word or a technical string may be
        # spelled the same; everything with a sentence must carry CJK text.
        cjk = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]")
        for name in ("zh-CN", "ja"):
            bad = [k for k, v in DICT[name].items() if not cjk.search(v)]
            self.assertEqual(bad, [], f"{name} values without CJK text")

    def test_every_entry_is_shipped_by_the_backend(self):
        literals: set[str] = set()
        for name in PRODUCERS:
            tree = ast.parse((HUB / name).read_text(encoding="utf-8"))
            literals |= {n.value for n in ast.walk(tree)
                         if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        unused = sorted(set(DICT["en"]) - literals)
        self.assertEqual(unused, [], "healthchk entries no producer ships")

    def test_every_literal_key_a_producer_passes_exists(self):
        """``keys("name", "detail", "fix", ...)``: the first three string arguments."""
        missing = []
        for name in PRODUCERS:
            tree = ast.parse((HUB / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id in ("_keys", "_health_keys")):
                    continue
                for arg in node.args[:3]:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if arg.value not in DICT["en"]:
                            missing.append(f"{name}:{node.lineno} {arg.value}")
        self.assertEqual(missing, [])


class KeysHelperTests(unittest.TestCase):
    def test_a_row_without_keys_gets_no_new_field(self):
        from hub.health_i18n import keys
        self.assertEqual(keys(), {})
        self.assertEqual(keys(None, None, None, port=1), {})

    def test_keys_are_prefixed_and_params_are_text(self):
        from hub.health_i18n import keys
        self.assertEqual(
            keys("a", None, "c", n=3, label="x"),
            {"name_key": "healthchk.a", "fix_key": "healthchk.c",
             "params": {"n": "3", "label": "x"}},
        )

    def test_an_unrenderable_param_costs_only_its_placeholder(self):
        from hub.health_i18n import keys

        class Bomb:
            def __str__(self):
                raise RuntimeError("boom")

        self.assertEqual(keys("a", port=Bomb())["params"], {"port": ""})
        self.assertEqual(keys("a", port=10 ** 5000 if False else 7)["params"], {"port": "7"})

    def test_check_drops_the_fix_key_of_a_passing_row(self):
        from hub import health_svc
        from hub.health_i18n import keys
        row = health_svc._check("x", "X", "warn", True, "fine", "", keys("n", "d", "f"))
        self.assertNotIn("fix_key", row)
        self.assertEqual(row["name_key"], "healthchk.n")
        row = health_svc._check("x", "X", "warn", False, "bad", "do this", keys("n", "d", "f"))
        self.assertEqual(row["fix_key"], "healthchk.f")


class RenderedRowsTests(unittest.TestCase):
    """Run every producer against mocked probes and check each keyed field."""

    seen: dict[str, set] = {}

    def setUp(self):
        from hub import health_svc, launchd_cache
        health_svc._cache.update(t=0.0, v=None)
        self.addCleanup(lambda: health_svc._cache.update(t=0.0, v=None))
        launchd_cache.invalidate_launchd()
        self.addCleanup(launchd_cache.invalidate_launchd)

    def check_rows(self, rows, label):
        self.assertTrue(rows, f"{label}: no rows")
        for row in rows:
            for field in ("name", "detail", "fix"):
                key = row.get(f"{field}_key")
                if key is None:
                    continue
                where = f"{label}:{row['id']}.{field}"
                self.assertTrue(key.startswith("healthchk."), where)
                suffix = key[len("healthchk."):]
                self.assertIn(suffix, DICT["en"], where)
                params = row.get("params") or {}
                for locale, entries in DICT.items():
                    for ph in PLACEHOLDER.findall(entries[suffix]):
                        self.assertIn(ph, params, f"{where}: {locale} wants {{{ph}}}")
                self.assertEqual(render(DICT["en"][suffix], params), row[field], where)
                self.seen.setdefault(suffix, set()).add(where)
            if not row.get("fix"):
                self.assertNotIn("fix_key", row, f"{label}:{row['id']}")

    # -- health_svc ---------------------------------------------------------

    def test_nginx(self):
        from hub import health_svc as h
        for running, ok in ((True, True), (False, False)):
            with mock.patch.object(h, "nginx_overview", return_value={"running": running, "pid": 7, "site_count": 3}), \
                 mock.patch.object(h, "nginx_test", return_value={"ok": ok, "message": "syntax is ok"}):
                self.check_rows(h._nginx_pair(), f"nginx running={running}")
        with mock.patch.object(h, "nginx_overview", side_effect=RuntimeError("not installed")):
            rows = h._nginx_pair()
        self.check_rows(rows, "nginx missing")
        self.assertEqual(rows[0]["name_key"], "healthchk.nginx_missing_name")

    def test_key_ports(self):
        from hub import health_svc as h
        for up in (True, False):
            with mock.patch.object(h, "_probe_port", return_value=up), \
                 mock.patch.object(h, "_panel_port", return_value=8086):
                rows = h._port_checks()
            self.check_rows(rows, f"ports up={up}")
            keyed = {r["id"]: r for r in rows}
            self.assertEqual(keyed["port_8086"]["name_key"], "healthchk.port_panel_name")
            self.assertNotIn("name_key", keyed["port_8443"])  # product + port only
            if not up:
                self.assertEqual(keyed["port_8443"]["fix_key"], "healthchk.port_fix_https")
                self.assertNotIn("fix_key", keyed["port_8086"])  # a command

    def test_smart(self):
        from hub import health_svc as h
        for rc, out in ((0, "SMART overall-health self-assessment test result: PASSED"),
                        (8, "SMART overall-health self-assessment test result: FAILED"),
                        (0, "\n")):
            with mock.patch.object(h, "sh", return_value=(rc, out, "")), \
                 mock.patch.object(h, "smartctl_readable", return_value=True):
                self.check_rows(h._smart_checks(), f"smart rc={rc}")

    def test_time_machine(self):
        from hub import health_svc as h
        for up in (True, False):
            with mock.patch("hub.shares_svc.time_machine_records",
                            return_value={"Backup": {"time_machine": True}, "Other": {}}), \
                 mock.patch("hub.shares_svc.smb_service_running", return_value=up):
                self.check_rows(h._time_machine_checks(), f"tm up={up}")
        with mock.patch("hub.shares_svc.time_machine_records", side_effect=RuntimeError("boom")):
            self.check_rows(h._time_machine_checks(), "tm failed")

    def test_wireguard(self):
        from hub import health_svc as h
        scenarios = [
            ({"interface": "wg0"}, ("utun4", [["r"]], ""), {"healthy": True, "defects": []}, {}),
            ({"interface": "wg0"}, ("", [], ""), {"healthy": False, "defects": ["bad_sleep"]}, {}),
            ({"interface": "wg0"}, ("", [], ""), {"healthy": False, "defects": []}, {}),
            ({"interface": "wg0"}, ("", [], "tool said no"), {"healthy": False, "defects": []}, {}),
            ({"interface": "wg0", "wstunnel_enabled": True}, ("utun4", [["r"]], ""),
             {"healthy": True, "defects": []}, {"running": False}),
            ({"interface": "wg0", "wstunnel_enabled": True}, ("utun4", [["r"]], ""),
             {"healthy": True, "defects": []},
             {"running": True, "listen": "0.0.0.0:1", "stable_restrict": False}),
            ({"interface": "wg0", "wstunnel_enabled": True}, ("utun4", [["r"]], ""),
             {"healthy": True, "defects": []},
             {"running": True, "listen": "a", "desired_listen": "b", "stable_restrict": True,
              "stale_restrict": False, "aligned": False}),
        ]
        for i, (settings, live, daemon, wst) in enumerate(scenarios):
            with self.subTest(i=i), \
                 mock.patch("hub.wireguard_svc.installation", return_value={"installed": True}), \
                 mock.patch("hub.wireguard_svc.conf_path", return_value=Path(__file__)), \
                 mock.patch("hub.wireguard_svc.settings", return_value=settings), \
                 mock.patch("hub.wireguard_svc.live_interface", return_value=live), \
                 mock.patch("hub.wireguard_net_svc.daemon_state", return_value=daemon), \
                 mock.patch("hub.wireguard_wstunnel.status", return_value=wst):
                self.check_rows(h._wireguard_checks(), f"wg {i}")
        with mock.patch("hub.wireguard_svc.installation", side_effect=RuntimeError("boom")):
            self.check_rows(h._wireguard_checks(), "wg failed")

    def test_workers(self):
        from hub import health_svc as h
        rows = [{"name": "alerter", "alive": True, "stale": False}]
        for dead in ([], ["alerter: thread died"]):
            with mock.patch("hub.worker_health.snapshot", return_value=rows), \
                 mock.patch("hub.worker_health.problems", return_value=dead):
                self.check_rows(h._worker_checks(), f"workers dead={bool(dead)}")
        # Real problems: each detail item renders its own English line, and the
        # joined lines are the row's English detail.
        rows = [
            {"name": "alerter", "alive": False, "stale": False},
            {"name": "sampler", "alive": True, "stale": True, "age_sec": 120.4, "interval": 60},
        ]
        with mock.patch("hub.worker_health.snapshot", return_value=rows):
            (row,) = h._worker_checks()
        self.check_rows([row], "workers real problems")
        lines = []
        for item in row["detail_items"]:
            suffix = item["detail_key"][len("healthchk."):]
            for locale, entries in DICT.items():
                for ph in PLACEHOLDER.findall(entries[suffix]):
                    self.assertIn(ph, item["params"], f"{locale}.{suffix} wants {{{ph}}}")
            lines.append(render(DICT["en"][suffix], item["params"]))
            self.seen.setdefault(suffix, set()).add("workers.detail_items")
        self.assertEqual("; ".join(lines)[:160], row["detail"])

    def test_stale_runtime(self):
        from hub import health_svc as h, stale_runtime
        stale = [{"label": f"local.a{i}", "pid": 1, "exe": "/x"} for i in range(2)]
        with mock.patch.object(stale_runtime, "scan", return_value=stale):
            self.check_rows(stale_runtime.health_checks(), "stale")
        many = [{"label": "local.very-long-label-%03d" % i, "pid": 1, "exe": "/x"} for i in range(12)]
        with mock.patch.object(stale_runtime, "scan", return_value=many):
            rows = stale_runtime.health_checks()
        self.assertNotIn("detail_key", rows[0])  # the English detail is cut at 160
        self.check_rows(rows, "stale long")
        with mock.patch.object(stale_runtime, "scan", side_effect=RuntimeError("boom")):
            self.check_rows(h._stale_runtime_checks(), "stale failed")

    def test_collected_rows(self):
        """disk, engine, brew, KeepAlive, backup dir and the fallbacks, through ``_collect_checks``."""
        import plistlib
        from collections import namedtuple
        from hub import health_svc as h

        usage = namedtuple("usage", "total used free")
        brew_rows = [{"name": n, "status": s} for n, s in (
            ("postgresql@17", "started"), ("postgresql@18", "none"),
            ("mosquitto", "weird state"), ("grafana", "error"))]
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            agents.mkdir()
            (agents / "local.a.plist").write_bytes(
                plistlib.dumps({"Label": "local.dead", "KeepAlive": True}))
            home = Path(tmp) / "home"
            (home / "Services" / "backups").mkdir(parents=True)
            scenarios = [
                (usage(460 * 2**30, 420 * 2**30, 40 * 2**30), False, home, True),
                (usage(460 * 2**30, 100 * 2**30, 360 * 2**30), True, Path(tmp) / "empty", True),
                (usage(0, 0, 0), True, home, False),
            ]
            for i, (du, engine, user, writable) in enumerate(scenarios):
                with self.subTest(i=i), \
                     mock.patch.object(h.shutil, "disk_usage", return_value=du), \
                     mock.patch.object(h, "AGENTS_DIR", str(agents)), \
                     mock.patch.object(h, "user_home", return_value=user), \
                     mock.patch.object(h.os, "access", return_value=writable), \
                     mock.patch.object(h, "_engine_up", return_value=engine), \
                     mock.patch.object(h, "_nginx_pair", return_value=[]), \
                     mock.patch.object(h, "_port_checks", return_value=[]), \
                     mock.patch.object(h, "_running_labels", return_value=frozenset()), \
                     mock.patch.object(h, "_brew_snapshot", return_value=brew_rows), \
                     mock.patch.object(h, "_smart_checks", return_value=[]), \
                     mock.patch.object(h, "_immich_checks", return_value=[]), \
                     mock.patch.object(h, "_wireguard_checks", return_value=[]), \
                     mock.patch.object(h, "_time_machine_checks", return_value=[]), \
                     mock.patch.object(h, "_ollama_checks", return_value=[]), \
                     mock.patch.object(h, "_stale_runtime_checks", return_value=[]), \
                     mock.patch.object(h, "_worker_checks", return_value=[]):
                    rows = h.run_checks(force=True)["checks"]
                self.check_rows(rows, f"collect {i}")
                by_id = {r["id"]: r for r in rows}
                if i == 0:
                    self.assertEqual(by_id["brew_mosquitto"].get("detail_key"), None)  # brew's own wording
                    self.assertEqual(by_id["brew_grafana"]["detail_key"], "healthchk.brew_error")
                    self.assertEqual(by_id["la_local.dead"]["params"], {"label": "local.dead"})

    def test_brew_launchd_state(self):
        from hub import health_svc as h
        with mock.patch.object(h, "_running_labels", return_value=frozenset({"homebrew.mxcl.mosquitto"})), \
             mock.patch.object(h, "_brew_snapshot", return_value=[{"name": "mosquitto", "status": "none"}]), \
             mock.patch.object(h, "_engine_up", return_value=True), \
             mock.patch.object(h, "_nginx_pair", return_value=[]), \
             mock.patch.object(h, "_port_checks", return_value=[]), \
             mock.patch.object(h, "_smart_checks", return_value=[]), \
             mock.patch.object(h, "_immich_checks", return_value=[]), \
             mock.patch.object(h, "_wireguard_checks", return_value=[]), \
             mock.patch.object(h, "_time_machine_checks", return_value=[]), \
             mock.patch.object(h, "_ollama_checks", return_value=[]), \
             mock.patch.object(h, "_stale_runtime_checks", return_value=[]), \
             mock.patch.object(h, "_worker_checks", return_value=[]), \
             mock.patch.object(h, "AGENTS_DIR", "/nonexistent-agents"):
            rows = {r["id"]: r for r in h.run_checks(force=True)["checks"]}
        self.assertEqual(rows["brew_mosquitto"]["detail"], "running (launchd)")
        self.check_rows([rows["brew_mosquitto"]], "brew launchd")

    # -- immich -------------------------------------------------------------

    def _immich(self, **over):
        from hub import immich_svc as m
        cfg = over.pop("cfg", {"settings": {}})
        ct = over.pop("ct", (True, "Up 3 hours (healthy)"))
        http = over.pop("http", (200, "pong"))
        with mock.patch.object(m, "cfg", return_value=cfg), \
             mock.patch.object(m, "engine_up", return_value=over.pop("engine", True)), \
             mock.patch.object(m, "cli_on_disk", return_value=over.pop("cli", True)), \
             mock.patch.object(m, "_shared_container_states", return_value=None), \
             mock.patch.object(m, "_container_state", return_value=ct), \
             mock.patch.object(m, "_http", return_value=http), \
             mock.patch.object(m, "worker_pid", return_value=over.pop("pid", 123)), \
             mock.patch.object(m, "_worker_uptime", return_value="01:02:03"), \
             mock.patch.object(m, "_path_is_file", return_value=over.pop("file", True)), \
             mock.patch.object(m, "_path_is_exec", return_value=over.pop("exe", True)), \
             mock.patch.object(m, "read_text_capped", return_value="ml_url_shim" if over.pop("wired", True) else ""), \
             mock.patch.object(m, "port_open", return_value=over.pop("port", True)), \
             mock.patch.object(m, "loaded_labels", return_value=frozenset({"local.immich-keepalive"}) if over.pop("ka", True) else frozenset()):
            return m.run_checks(force=True)["checks"]

    def setUp_immich(self):
        from hub import immich_svc
        immich_svc.run_checks.invalidate()

    def test_immich_all_good(self):
        self.setUp_immich()
        self.check_rows(self._immich(), "immich ok")

    def test_immich_everything_down(self):
        self.setUp_immich()
        rows = self._immich(ct=(False, "container not found"), http=(None, "refused"), pid=None,
                            file=False, exe=False, wired=False, port=False, ka=False)
        self.check_rows(rows, "immich down")
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["immich_ct_immich_server"]["detail_key"], "healthchk.immich_ct_missing")
        self.assertEqual(by_id["immich_worker"]["name_key"], "healthchk.immich_worker_name")
        # Docker's own Status text and the error codes keep no key: the SPA translates them.
        self.setUp_immich()
        rows = self._immich(ct=(True, "Up 3 hours (healthy)"))
        self.assertNotIn("detail_key", {r["id"]: r for r in rows}["immich_ct_immich_server"])

    def test_immich_engine_rows(self):
        self.setUp_immich()
        self.check_rows(self._immich(engine=False), "immich engine down")
        self.setUp_immich()
        from hub import immich_svc as m
        with mock.patch.object(m.apple_container, "inventory", return_value=None):
            self.check_rows(self._immich(cfg={"settings": {"container_engine": "apple"}}), "immich apple")

    def test_immich_worker_states(self):
        from hub import immich_svc as m
        for pid, quarantined in ((5, False), (5, True), (None, True), (None, False)):
            with mock.patch.object(m, "_worker_uptime", return_value="1:00"):
                self.check_rows([m._worker_check(pid, quarantined)], f"worker {pid} {quarantined}")

    # -- ollama -------------------------------------------------------------

    def test_ollama(self):
        from hub import ollama_svc as o
        scenarios = [
            (["a", "b"], None, [{"name": "llama3"}, {"name": "qwen"}]),
            (["a"], None, []),
            (["a"], RuntimeError("refused"), []),
        ]
        for i, (cands, error, resident) in enumerate(scenarios):
            with self.subTest(i=i), \
                 mock.patch.object(o, "discover_label", return_value="homebrew.mxcl.ollama"), \
                 mock.patch.object(o, "binary_path", return_value="/x/ollama"), \
                 mock.patch.object(o, "base_url", return_value="http://127.0.0.1:11434"), \
                 mock.patch.object(o, "_agent_origins", return_value=""), \
                 mock.patch.object(o, "origins_allow_lan", return_value=False), \
                 mock.patch.object(o, "_lan_cors_answers", return_value=False), \
                 mock.patch.object(o, "_candidate_labels", return_value=cands), \
                 mock.patch.object(o, "_api", side_effect=error or (lambda path, *a, **k: {"version": "0.9.0"})), \
                 mock.patch.object(o, "parse_ps", return_value=resident):
                self.check_rows(o.health_checks(), f"ollama {i}")
        # No agent label: the LAN-origin fix names the LaunchAgent in general.
        for label in (None, "homebrew.mxcl.ollama"):
            with mock.patch.object(o, "discover_label", return_value=label), \
                 mock.patch.object(o, "binary_path", return_value="/x/ollama"), \
                 mock.patch.object(o, "_candidate_labels", return_value=[label] if label else []), \
                 mock.patch.object(o, "base_url", return_value="http://127.0.0.1:11434"), \
                 mock.patch.object(o, "_api", return_value={"version": "1"}), \
                 mock.patch.object(o, "parse_ps", return_value=[]), \
                 mock.patch.object(o, "_agent_origins", return_value=""), \
                 mock.patch.object(o, "origins_allow_lan", return_value=False), \
                 mock.patch.object(o, "_lan_cors_answers", return_value=False):
                rows = o.health_checks()
            self.check_rows(rows, f"ollama lan label={label}")
            lan = {r["id"]: r for r in rows}["ollama_lan_origins"]
            self.assertEqual(lan["fix_key"], "healthchk.ollama_lan_fix" if label else "healthchk.ollama_lan_fix_agent")

    def test_brew_words_are_the_status_tokens(self):
        from hub import health_svc as h
        for token, suffix in h._BREW_DETAIL_KEYS.items():
            self.assertEqual(DICT["en"][suffix], token)

    def test_ollama_fallback_row(self):
        from hub import health_svc as h
        with mock.patch("hub.ollama_svc.health_checks", side_effect=RuntimeError("boom")):
            self.check_rows(h._ollama_checks(), "ollama failed")
        with mock.patch("hub.immich_svc.run_checks", side_effect=RuntimeError("boom")):
            self.check_rows(h._immich_checks(), "immich failed")


    def test_zz_the_scenarios_reach_every_dictionary_entry(self):
        """Runs last in this class (unittest sorts method names): a dictionary
        entry no scenario renders is either unused or untested."""
        from hub import health_svc
        seen = set(self.seen) | set(health_svc._BREW_DETAIL_KEYS.values())
        if len(self.seen) < 50:
            self.skipTest("run the whole class: the scenarios did not all execute")
        self.assertEqual(sorted(set(DICT["en"]) - seen), [])


if __name__ == "__main__":
    unittest.main()
