from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "macos" / "ServerHubLauncher.swift"


def _menubar_js(locale: str) -> dict[str, str]:
    text = (ROOT / "web" / "src" / "i18n" / f"{locale}.js").read_text(encoding="utf-8")
    block = re.search(r"\n  menubar: \{([\s\S]*?)\n  \},", text)
    if block is None:
        raise AssertionError(f"web/src/i18n/{locale}.js has no menubar block")
    return dict(re.findall(r"(\w+): '([^']*)'", block.group(1)))


class MacOSLauncherContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.temporary = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.temporary.name) / "ServerHubLauncher"
        if sys.platform != "darwin":
            cls.compile_result = subprocess.CompletedProcess(
                args=["swiftc"],
                returncode=127,
                stdout="",
                stderr="Apple SDK / usable swiftc is not available on this host",
            )
        else:
            try:
                cls.compile_result = subprocess.run(
                    [
                        "swiftc",
                        "-parse-as-library",
                        "-warnings-as-errors",
                        "-target",
                        f"{os.uname().machine}-apple-macosx13.0",
                        "-framework",
                        "AppKit",
                        "-framework",
                        "Foundation",
                        "-framework",
                        "SwiftUI",
                        str(SOURCE),
                        str(ROOT / "macos" / "WorkbenchModels.swift"),
                        str(ROOT / "macos" / "WorkbenchStore.swift"),
                        str(ROOT / "macos" / "WorkbenchView.swift"),
                        "-o",
                        str(cls.binary),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            except FileNotFoundError:
                cls.compile_result = subprocess.CompletedProcess(
                    args=["swiftc"],
                    returncode=127,
                    stdout="",
                    stderr="swiftc not found",
                )

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def localization_snapshot(
        self,
        language: str | None = None,
        *,
        apple_language: str | None = None,
    ) -> str:
        if self.compile_result.returncode != 0:
            self.skipTest(
                "Apple SDK / usable swiftc is not available on this host: "
                + (self.compile_result.stderr or "swiftc failed").strip()
            )
        self.assertEqual(
            self.compile_result.returncode,
            0,
            self.compile_result.stdout + self.compile_result.stderr,
        )
        environment = os.environ.copy()
        environment.pop("SERVERHUB_LANGUAGE", None)
        if language is not None:
            environment["SERVERHUB_LANGUAGE"] = language
        arguments = [str(self.binary)]
        if apple_language is not None:
            arguments.extend(["-AppleLanguages", f"({apple_language})"])
        arguments.append("--dump-localization")
        result = subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            env=environment,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_python_launch_is_isolated_and_keeps_bundle_immutable(self):
        self.assertNotIn('"PYTHONPATH": root.path', self.source)
        self.assertIn('"PYTHONDONTWRITEBYTECODE": "1"', self.source)
        # The runtime path travels in the environment, never inside the source.
        self.assertNotIn("String(reflecting:", self.source)
        self.assertIn('sys.path.insert(0, os.environ["SERVERHUB_RUNTIME_DIR"])', self.source)
        self.assertIn('["-I", "-B", "-c", PythonScripts.bootstrap]', self.source)
        self.assertIn('<string>-I</string><string>-B</string><string>-c</string>', self.source)
        self.assertIn('environment: runtimeEnvironment', self.source)
        self.assertIn('"SERVERHUB_HOST": "127.0.0.1"', self.source)

    def test_stopped_is_neutral_but_down_is_failure(self):
        self.assertIn('case "stopped": return "⚪️"', self.source)
        self.assertIn('case "down": return "🔴"', self.source)
        warning = re.search(r"let warning = ([^\n]+)", self.source)
        self.assertIsNotNone(warning)
        self.assertIn("counts?.down", warning.group(1))
        self.assertNotIn("counts?.stopped", warning.group(1))

    def test_summary_distinguishes_failure_from_stopped(self):
        self.assertIn('故障 · \\(counts?.stopped ?? 0) 已停止', self.source)
        self.assertIn('down · \\(counts?.stopped ?? 0) stopped', self.source)

    def test_fully_stopped_group_avoids_zero_over_zero_running(self):
        self.assertIn("if active.isEmpty {", self.source)
        self.assertIn('"\\(dot) \\(name)（\\(stopped) 已停止）"', self.source)
        self.assertIn('"\\(dot) \\(name) (\\(stopped) stopped)"', self.source)
        self.assertNotIn("（0/0 运行", self.source)

    def test_service_logs_open_panel_instead_of_action_api(self):
        self.assertIn('action.id == "logs"', self.source)
        self.assertIn("#selector(openPanelLogs)", self.source)
        self.assertIn('panelURL.appendingPathComponent("logs")', self.source)
        self.assertIn('localized("📄 查看日志", "📄 View Logs", "📄 ログを見る")', self.source)
        self.assertNotIn(
            'ServiceActionPayload(\n                    target: target,\n                    action: "logs"',
            self.source,
        )

    def test_disruptive_actions_require_confirmation(self):
        for action in ("stop", "restart", "pause", "suspend"):
            self.assertRegex(
                self.source,
                rf'case "{action}":\s*return localized\(',
                f"{action} must have a localized confirmation message",
            )
        self.assertIn("serviceConfirmation(action: payload.action, name: payload.name)", self.source)
        self.assertIn('localized("确认操作", "Confirm Action", "操作の確認")', self.source)

    def test_menu_signature_tracks_service_and_quick_links(self):
        self.assertIn("service.links ?? []", self.source)
        self.assertIn("status.links ?? []", self.source)
        self.assertIn('"quick:', self.source)

    def test_forced_refresh_is_replayed_after_inflight_poll(self):
        self.assertIn("private var forceRefreshPending = false", self.source)
        self.assertIn("if forceMenu { forceRefreshPending = true }", self.source)
        self.assertIn("let rerunForced = self.forceRefreshPending", self.source)
        self.assertIn("self.refreshStatus(forceMenu: true)", self.source)

    def test_action_response_must_be_valid_json(self):
        self.assertRegex(
            self.source,
            r"let decoded = try\? JSONDecoder\(\)\.decode\(ServiceActionResponse\.self, from: data\)",
        )
        self.assertIn("guard let decoded, let ok = decoded.ok else", self.source)
        self.assertIn("APIRequestError.invalidResponse", self.source)
        self.assertNotIn(
            "decoded ?? ServiceActionResponse(ok: true, message: nil)",
            self.source,
        )

    def test_only_duplicate_service_action_is_disabled_and_rechecked(self):
        self.assertIn("menu.autoenablesItems = false", self.source)
        self.assertIn("private func managedSubmenu() -> NSMenu", self.source)
        self.assertIn("result.autoenablesItems = false", self.source)
        self.assertIn("result.delegate = self", self.source)
        self.assertIn("func menuWillOpen(_ menu: NSMenu)", self.source)
        self.assertIn("updateMenuAvailability(menu)", self.source)
        self.assertIn("menuItem.isEnabled = menuItem.action != nil", self.source)
        self.assertEqual(
            self.source.count("let submenu = managedSubmenu()"),
            3,
            "every dynamic submenu must opt out of AppKit automatic validation",
        )
        self.assertNotIn("let submenu = NSMenu()", self.source)
        self.assertIn("private var serviceActionsInFlight = Set<String>()", self.source)
        self.assertIn("guard !serviceActionsInFlight.contains(actionKey) else", self.source)
        self.assertIn("serviceActionsInFlight.insert(actionKey)", self.source)
        self.assertIn("self.serviceActionsInFlight.remove(actionKey)", self.source)
        self.assertRegex(
            self.source,
            r"actionItem\.isEnabled = !serviceActionsInFlight\.contains\(",
        )
        self.assertNotIn("serviceActionInFlight", self.source)
        self.assertRegex(self.source, r"asyncAfter\(deadline: \.now\(\) \+ 2(?:\.0)?\)")

    def test_snapshot_lists_the_same_visible_actions(self):
        self.assertGreaterEqual(self.source.count("visibleActions(service)"), 2)
        self.assertIn('print("ACTION\\t', self.source)
        self.assertIn('localized("📄 查看日志", "📄 View Logs", "📄 ログを見る")', self.source)

    def test_external_links_are_limited_to_http_and_https(self):
        self.assertIn('scheme == "http" || scheme == "https"', self.source)
        self.assertIn("url.host != nil", self.source)
        self.assertRegex(
            self.source,
            r"private func linkItem[\s\S]*?guard let safeURL = safeWebURL\(url\)",
        )
        self.assertRegex(
            self.source,
            r"openRepresentedURL[\s\S]*?let url = safeWebURL\(raw\)",
        )
        self.assertEqual(self.source.count("private func inferredPort("), 1)

    def test_start_panel_defers_to_existing_elvin_job(self):
        self.assertIn('"com.elvin.serverhub"', self.source)
        self.assertIn("func loadedPanelLabel()", self.source)
        self.assertIn("existing != Labels.panel", self.source)
        self.assertIn("using existing \\(existing)", self.source)

    def test_first_launch_waits_for_health_and_shows_setup_token_locally(self):
        self.assertIn("let started = self.manager.startPanel()", self.source)
        self.assertIn("guard self.manager.waitUntilHealthy() else", self.source)
        self.assertIn("let setupToken = self.manager.setupToken()", self.source)
        self.assertIn("NSTextField(string: setupToken)", self.source)
        self.assertIn("alert.accessoryView = tokenField", self.source)
        self.assertNotIn("NSPasteboard.general", self.source)
        self.assertNotIn("pasteboard.setString(setupToken, forType: .string)", self.source)
        self.assertIn('manager.panelURL.appendingPathComponent("settings")', self.source)

    def test_setup_token_never_enters_url_or_command_output(self):
        self.assertNotRegex(self.source, r"URL\(string:[^\n]*setupToken")
        self.assertNotRegex(self.source, r"panelURL[^\n]*setupToken")
        self.assertNotRegex(self.source, r"print\([^\n]*setupToken")
        self.assertNotRegex(self.source, r"NSLog\([^\n]*setupToken")
        self.assertNotRegex(self.source, r"arguments:[^\n]*setupToken")

    def test_launch_failures_are_actionable(self):
        self.assertIn("private func showLaunchFailure(_ result: CommandResult)", self.source)
        self.assertIn('localized("打开日志", "Open Logs", "ログを開く")', self.source)
        self.assertIn('manager.home.appendingPathComponent("Library/Logs")', self.source)
        self.assertIn("String(detail.prefix(2_000))", self.source)

    def test_simplified_chinese_localization_snapshot(self):
        snapshot = self.localization_snapshot("zh-Hans")

        self.assertIn("LANG\tzh-CN", snapshot)
        self.assertIn("SUMMARY\t2 正常 · 1 警告 · 1 故障 · 1 已停止", snapshot)
        self.assertIn("GROUP\t⚪️ 样例服务（1 已停止）", snapshot)
        self.assertIn("ACTION\trestart\t🔄 重启", snapshot)
        self.assertIn("ACTION\tlogs\t📄 查看日志", snapshot)
        self.assertIn("MENU\t打开 ServerHub 面板", snapshot)
        self.assertIn("ATTENTION\t⚠️ 需处理（1）", snapshot)
        self.assertIn("CONFIRM\t重启 Sample？服务会短暂中断。", snapshot)

    def test_english_localization_snapshot(self):
        snapshot = self.localization_snapshot("en-US")

        self.assertIn("LANG\ten", snapshot)
        self.assertIn("SUMMARY\t2 OK · 1 warnings · 1 down · 1 stopped", snapshot)
        self.assertIn("GROUP\t⚪️ Sample Services (1 stopped)", snapshot)
        self.assertIn("ACTION\trestart\t🔄 Restart", snapshot)
        self.assertIn("ACTION\tlogs\t📄 View Logs", snapshot)
        self.assertIn("MENU\tOpen ServerHub Panel", snapshot)
        self.assertIn("ATTENTION\t⚠️ Needs Attention (1)", snapshot)
        self.assertIn(
            "CONFIRM\tRestart Sample? The service will be briefly unavailable.",
            snapshot,
        )
        self.assertIsNone(
            re.search(r"[㐀-䶿一-鿿]", snapshot),
            "English menu snapshots must not contain Chinese text",
        )

    def test_japanese_locale_uses_japanese_menu(self):
        snapshot = self.localization_snapshot("ja-JP")

        self.assertIn("LANG\tja", snapshot)
        self.assertIn("MENU\tServerHub パネルを開く", snapshot)
        self.assertIn("ATTENTION\t⚠️ 要確認（1）", snapshot)
        self.assertIn("ACTION\tlogs\t📄 ログを見る", snapshot)
        self.assertIn(
            "CONFIRM\tSample を再起動しますか？サービスは一時的に中断します。",
            snapshot,
        )

    def test_unknown_locale_falls_back_to_english(self):
        snapshot = self.localization_snapshot("de-DE")

        self.assertIn("LANG\ten", snapshot)
        self.assertIn("MENU\tOpen ServerHub Panel", snapshot)
        self.assertIn("ACTION\tlogs\t📄 View Logs", snapshot)
        self.assertIsNone(re.search(r"[㐀-䶿一-鿿]", snapshot))

    def test_traditional_chinese_locale_uses_chinese_menu(self):
        snapshot = self.localization_snapshot("zh-Hant-TW")

        self.assertIn("LANG\tzh-CN", snapshot)
        self.assertIn("MENU\t打开 ServerHub 面板", snapshot)
        self.assertIn("SUMMARY\t2 正常 · 1 警告 · 1 故障 · 1 已停止", snapshot)

    def test_apple_languages_selects_simplified_chinese_without_override(self):
        snapshot = self.localization_snapshot(apple_language="zh-Hans")

        self.assertIn("LANG\tzh-CN", snapshot)
        self.assertIn("MENU\t打开 ServerHub 面板", snapshot)
        self.assertIn("ACTION\tlogs\t📄 查看日志", snapshot)

    def test_apple_languages_selects_english_without_override(self):
        snapshot = self.localization_snapshot(apple_language="en-US")

        self.assertIn("LANG\ten", snapshot)
        self.assertIn("MENU\tOpen ServerHub Panel", snapshot)
        self.assertIn("ACTION\tlogs\t📄 View Logs", snapshot)
        self.assertIsNone(re.search(r"[㐀-䶿一-鿿]", snapshot))

    def test_empty_override_falls_back_to_preferred_language(self):
        snapshot = self.localization_snapshot("", apple_language="zh-Hans")

        self.assertIn("LANG\tzh-CN", snapshot)
        self.assertIn("MENU\t打开 ServerHub 面板", snapshot)

    def test_override_ignores_surrounding_whitespace_and_case(self):
        snapshot = self.localization_snapshot("  ZH-hant-TW  ")

        self.assertIn("LANG\tzh-CN", snapshot)
        self.assertIn("ACTION\tlogs\t📄 查看日志", snapshot)

    def test_menu_follows_status_locale_from_the_panel(self):
        self.assertIn("L10n.apply(status.locale)", self.source)
        self.assertIn("let locale: String?", self.source)
        self.assertIn("parts.append(status.locale ?? \"\")", self.source)

    def test_menu_chrome_matches_web_i18n_dictionaries(self):
        """Native menu chrome must stay in lockstep with web/src/i18n."""
        for locale, language in (("zh-CN", "zh-CN"), ("en", "en-US"), ("ja", "ja-JP")):
            with self.subTest(locale=locale):
                strings = _menubar_js(locale)
                snapshot = self.localization_snapshot(language)
                self.assertIn(f"MENU\t{strings['open_panel']}", snapshot)
                self.assertIn(
                    f"ATTENTION\t{strings['needs_attention'].format(n=1)}",
                    snapshot,
                )
                self.assertIn(
                    "SUMMARY\t"
                    + strings["summary"].format(ok=2, warnings=1, down=1, stopped=1),
                    snapshot,
                )
                self.assertIn(f"ACTION\tlogs\t{strings['view_logs']}", snapshot)
                self.assertIn(f"ACTION\trestart\t{strings['restart']}", snapshot)
                self.assertIn(
                    "CONFIRM\t" + strings["confirm_restart"].format(name="Sample"),
                    snapshot,
                )

    def test_poll_interval_backs_off_while_the_panel_is_down(self):
        if self.compile_result.returncode != 0:
            self.skipTest("Apple SDK / usable swiftc is not available on this host")
        result = subprocess.run(
            [str(self.binary), "--dump-poll-schedule"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        delays = {}
        for line in result.stdout.splitlines():
            tag, failures, seconds = line.split("\t")
            self.assertEqual(tag, "POLL")
            delays[int(failures)] = int(seconds)
        # Healthy panel and the first two misses keep the 60 s cadence, then it
        # doubles to a 300 s ceiling instead of hammering a dead port.
        self.assertEqual(
            [delays[n] for n in range(9)],
            [60, 60, 60, 120, 240, 300, 300, 300, 300],
        )

    def test_poll_timer_is_rearmed_after_each_refresh(self):
        self.assertIn("repeats: false", self.source)
        self.assertNotIn("repeats: true", self.source)
        completion = self.source[
            self.source.index("let rerunForced = self.forceRefreshPending"):
        ]
        self.assertLess(
            completion.index("self.refreshInFlight = false"),
            completion.index("self.startPollingTimer()"),
        )
        self.assertIn("self.consecutiveFailures = 0", self.source)
        self.assertIn("self.consecutiveFailures += 1", self.source)

    def test_alerts_are_non_modal_so_status_item_never_deadlocks(self):
        """Modal NSAlert.runModal() inside DispatchQueue.main deadlocked the
        menu-bar icon and exhausted the 512 GCD thread limit."""
        self.assertNotIn("runModal()", self.source)
        self.assertIn("private final class NonModalAlertSession", self.source)
        self.assertIn("presentAlert(", self.source)

    def test_subprocess_drains_pipe_before_wait_until_exit(self):
        read_idx = self.source.index("readDataToEndOfFile()")
        wait_idx = self.source.index("process.waitUntilExit()")
        self.assertLess(read_idx, wait_idx)

    def test_http_client_uses_ephemeral_session_without_disk_cache(self):
        self.assertIn("URLSessionConfiguration.ephemeral", self.source)
        self.assertNotIn("URLSession.shared", self.source)


if __name__ == "__main__":
    unittest.main()
