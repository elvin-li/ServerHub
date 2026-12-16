import AppKit
import Darwin
import Foundation

@MainActor
final class NonModalAlertSession: NSObject, NSWindowDelegate {
    private let alert: NSAlert
    private let onSelect: (Int) -> Void
    private let onClose: () -> Void
    private var finished = false

    init(alert: NSAlert, onSelect: @escaping (Int) -> Void, onClose: @escaping () -> Void) {
        self.alert = alert
        self.onSelect = onSelect
        self.onClose = onClose
        super.init()
    }

    func show() {
        if alert.buttons.isEmpty {
            alert.addButton(withTitle: localized("好", "OK", "OK"))
        }
        if alert.buttons.count > 1, let cancelButton = alert.buttons.last, cancelButton.keyEquivalent.isEmpty {
            cancelButton.keyEquivalent = "\u{1b}"
        }
        alert.layout()
        for (index, button) in alert.buttons.enumerated() {
            button.tag = index
            button.target = self
            button.action = #selector(buttonPressed(_:))
        }
        let window = alert.window
        window.delegate = self
        window.level = .floating
        window.collectionBehavior.insert([.canJoinAllSpaces, .fullScreenAuxiliary])
        window.center()
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func closeSilently() {
        guard !finished else { return }
        finished = true
        alert.window.delegate = nil
        alert.window.close()
        onClose()
    }

    @objc private func buttonPressed(_ sender: NSButton) {
        guard !finished else { return }
        finished = true
        let choice = sender.tag
        alert.window.delegate = nil
        alert.window.close()
        onClose()
        onSelect(choice)
    }

    func windowWillClose(_ notification: Notification) {
        guard !finished else { return }
        finished = true
        onClose()
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let manager = ServiceManager()
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private let statusRow = NSMenuItem(title: localized("正在启动…", "Starting…", "起動中…"), action: nil, keyEquivalent: "")
    private let loginItem = NSMenuItem(title: localized("登录时启动", "Start at Login", "ログイン時に起動"), action: #selector(toggleLogin), keyEquivalent: "")
    private lazy var normalStatusImage = makeStatusImage(warning: false)
    private lazy var warningStatusImage = makeStatusImage(warning: true)
    private var lastWarningState: Bool?
    private var timer: Timer?
    private var sleepPaused = false
    private var isMenuOpen = false
    private var menuPopulated = false
    private var lastKnownStatus: PanelStatus?
    private var pendingMenuRebuild: (applied: Bool, status: PanelStatus?, summary: String)?
    private var lastRefreshDate: Date = .distantPast
    private var lastHealthRefreshDate: Date = .distantPast
    private var activeAlerts: [String: NonModalAlertSession] = [:]
    private var menuSignature = ""
    private static let offlineMenuSignature = "__offline__"
    private var lastToolTip = ""
    private var refreshInFlight = false
    private var consecutiveFailures = 0
    private var forceRefreshPending = false
    private var serviceActionsInFlight = Set<String>()
    private var workbenchStore: WorkbenchStore?
    private var workbenchController: WorkbenchWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        setStatusIcon(warning: false)
        setToolTip("ServerHub")
        // AppKit's automatic menu validation can disable every targeted leaf item
        // while an asynchronous service action is running. We manage the only
        // transient disabled state explicitly so links, logs and Quit stay usable.
        menu.autoenablesItems = false
        menu.delegate = self
        rebuildSkeletonMenu()
        statusItem.menu = menu

        let workspaceCenter = NSWorkspace.shared.notificationCenter
        workspaceCenter.addObserver(
            self,
            selector: #selector(handleSystemSleep),
            name: NSWorkspace.screensDidSleepNotification,
            object: nil
        )
        workspaceCenter.addObserver(
            self,
            selector: #selector(handleSystemSleep),
            name: NSWorkspace.willSleepNotification,
            object: nil
        )
        workspaceCenter.addObserver(
            self,
            selector: #selector(handleSystemWake),
            name: NSWorkspace.screensDidWakeNotification,
            object: nil
        )
        workspaceCenter.addObserver(
            self,
            selector: #selector(handleSystemWake),
            name: NSWorkspace.didWakeNotification,
            object: nil
        )

        let firstLaunch = !UserDefaults.standard.bool(forKey: "ServerHubFirstLaunchCompleted")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            self.manager.removeLegacyMenuBar()
            if firstLaunch || self.manager.isLoginEnabled() {
                let login = self.manager.setLoginEnabled(true)
                if firstLaunch && login.status == 0 {
                    UserDefaults.standard.set(true, forKey: "ServerHubFirstLaunchCompleted")
                }
            }
            let started = self.manager.startPanel()
            guard started.status == 0 else {
                DispatchQueue.main.async { self.showLaunchFailure(started) }
                return
            }
            guard self.manager.waitUntilHealthy() else {
                DispatchQueue.main.async {
                    self.showLaunchFailure(CommandResult(
                        status: 1,
                        output: localized(
                            "后台未能在 20 秒内响应。",
                            "The backend did not respond within 20 seconds.",
                            "バックエンドが 20 秒以内に応答しませんでした。"
        )
                    ))
                }
                return
            }
            let setupToken = self.manager.setupToken()
            DispatchQueue.main.async {
                self.finishLaunch(setupToken: setupToken, firstLaunch: firstLaunch)
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if let wc = workbenchController, wc.window?.isVisible == true {
            wc.showWorkbench()
            return false
        }
        NSWorkspace.shared.open(manager.panelURL)
        return false
    }

    /// One-shot timer, re-armed after every completed refresh, so any refresh
    /// (menu open, action, wake) pushes the next background poll back by a full
    /// interval and the interval can grow while the panel is down.
    private func startPollingTimer() {
        timer?.invalidate()
        guard !sleepPaused else {
            timer = nil
            return
        }
        let delay = pollDelay(consecutiveFailures: consecutiveFailures)
        let nextTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                if self.isMenuOpen {
                    self.refreshStatus()
                } else {
                    self.refreshHealth()
                }
            }
        }
        nextTimer.tolerance = delay / 6
        timer = nextTimer
    }

    @objc private func handleSystemSleep() {
        sleepPaused = true
        timer?.invalidate()
        timer = nil
    }

    @objc private func handleSystemWake() {
        guard sleepPaused else { return }
        sleepPaused = false
        consecutiveFailures = 0
        if isMenuOpen {
            refreshStatus(forceMenu: true)
        } else {
            refreshHealth()
        }
    }

    private func setStatusIcon(warning: Bool) {
        guard lastWarningState != warning else { return }
        lastWarningState = warning
        statusItem.button?.image = warning ? warningStatusImage : normalStatusImage
    }

    private func setToolTip(_ value: String) {
        guard lastToolTip != value else { return }
        lastToolTip = value
        statusItem.button?.toolTip = value
    }

    private func presentAlert(
        key: String,
        _ alert: NSAlert,
        onSelect: @escaping (Int) -> Void = { _ in }
    ) {
        activeAlerts[key]?.closeSilently()
        let session = NonModalAlertSession(
            alert: alert,
            onSelect: onSelect,
            onClose: { [weak self] in
                self?.activeAlerts.removeValue(forKey: key)
            }
        )
        activeAlerts[key] = session
        session.show()
    }

    private func item(_ title: String, action: Selector, key: String = "") -> NSMenuItem {
        let result = NSMenuItem(title: title, action: action, keyEquivalent: key)
        result.target = self
        return result
    }

    private func managedSubmenu() -> NSMenu {
        let result = NSMenu()
        result.autoenablesItems = false
        result.delegate = self
        return result
    }

    private func updateMenuAvailability(_ currentMenu: NSMenu) {
        currentMenu.autoenablesItems = false
        currentMenu.delegate = self
        for menuItem in currentMenu.items {
            if menuItem.isSeparatorItem { continue }
            if menuItem === statusRow {
                menuItem.isEnabled = false
            } else if let payload = menuItem.representedObject as? ServiceActionPayload {
                let actionKey = serviceActionKey(target: payload.target, action: payload.action)
                menuItem.isEnabled = !serviceActionsInFlight.contains(actionKey)
            } else if let submenu = menuItem.submenu {
                updateMenuAvailability(submenu)
                menuItem.isEnabled = !submenu.items.isEmpty
            } else {
                menuItem.isEnabled = menuItem.action != nil
            }
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        if menu === self.menu {
            isMenuOpen = true
            loginItem.state = manager.isLoginEnabled() ? .on : .off
            if !menuPopulated {
                rebuildMenu(status: lastKnownStatus)
                menuPopulated = true
            }
            if Date().timeIntervalSince(lastRefreshDate) >= 5 || lastKnownStatus == nil {
                refreshStatus(forceMenu: true)
            }
        }
        updateMenuAvailability(menu)
    }

    func menuDidClose(_ menu: NSMenu) {
        guard menu === self.menu else { return }
        isMenuOpen = false
        pendingMenuRebuild = nil
        lastKnownStatus = nil
        menuPopulated = false
        menuSignature = ""
        rebuildSkeletonMenu()
    }

    private func rebuildSkeletonMenu() {
        menuPopulated = false
        menu.removeAllItems()
        statusRow.isEnabled = false
        menu.addItem(statusRow)
        menu.addItem(.separator())
        menu.addItem(item(localized("打开 ServerHub 面板", "Open ServerHub Panel", "ServerHub パネルを開く"), action: #selector(openPanel), key: "o"))
        menu.addItem(item(localized("打开进程工作台…", "Open Process Workbench…", "プロセスワークベンチを開く…"), action: #selector(openWorkbench), key: "w"))
        menu.addItem(.separator())
        menu.addItem(item(localized("启动 ServerHub", "Start ServerHub", "ServerHub を起動"), action: #selector(startPanel)))
        menu.addItem(item(localized("停止 ServerHub", "Stop ServerHub", "ServerHub を停止"), action: #selector(stopPanel)))
        menu.addItem(item(localized("重启 ServerHub", "Restart ServerHub", "ServerHub を再起動"), action: #selector(restartPanel)))
        menu.addItem(.separator())
        loginItem.title = localized("登录时启动", "Start at Login", "ログイン時に起動")
        loginItem.target = self
        loginItem.action = #selector(toggleLogin)
        loginItem.state = manager.isLoginEnabled() ? .on : .off
        menu.addItem(loginItem)
        menu.addItem(item(localized("打开日志文件夹", "Open Logs Folder", "ログフォルダを開く"), action: #selector(openLogs)))
        menu.addItem(.separator())
        menu.addItem(item(localized("退出菜单栏应用", "Quit Menu Bar App", "メニューバーアプリを終了"), action: #selector(quitApp), key: "q"))
    }

    private func rebuildMenu(status: PanelStatus?) {
        menu.removeAllItems()
        statusRow.isEnabled = false
        menu.addItem(statusRow)
        menu.addItem(.separator())
        menu.addItem(item(localized("打开 ServerHub 面板", "Open ServerHub Panel", "ServerHub パネルを開く"), action: #selector(openPanel), key: "o"))
        menu.addItem(item(localized("打开进程工作台…", "Open Process Workbench…", "プロセスワークベンチを開く…"), action: #selector(openWorkbench), key: "w"))

        if let status {
            let problems = status.problems ?? []
            if !problems.isEmpty {
                menu.addItem(.separator())
                let attention = NSMenuItem(
                    title: localized("⚠️ 需处理（\(problems.count)）", "⚠️ Needs Attention (\(problems.count))", "⚠️ 要確認（\(problems.count)）"),
                    action: nil,
                    keyEquivalent: ""
                )
                let submenu = managedSubmenu()
                for service in problems.prefix(12) {
                    submenu.addItem(serviceItem(service))
                }
                attention.submenu = submenu
                menu.addItem(attention)
            }

            if !(status.groups ?? []).isEmpty {
                menu.addItem(.separator())
            }
            for group in status.groups ?? [] {
                let services = group.services ?? []
                guard !services.isEmpty else { continue }
                if services.count == 1 {
                    menu.addItem(serviceItem(services[0]))
                    continue
                }
                let groupItem = NSMenuItem(title: groupTitle(group), action: nil, keyEquivalent: "")
                let submenu = managedSubmenu()
                for service in services {
                    submenu.addItem(serviceItem(service))
                }
                groupItem.submenu = submenu
                menu.addItem(groupItem)
            }

            let links = (status.links ?? []).filter { $0.url != nil }
            if !links.isEmpty {
                menu.addItem(.separator())
                for link in links.prefix(8) {
                    menu.addItem(linkItem("🔗 \(link.name ?? localized("链接", "Link", "リンク"))", url: link.url))
                }
            }
        }

        menu.addItem(.separator())
        menu.addItem(item(localized("启动 ServerHub", "Start ServerHub", "ServerHub を起動"), action: #selector(startPanel)))
        menu.addItem(item(localized("停止 ServerHub", "Stop ServerHub", "ServerHub を停止"), action: #selector(stopPanel)))
        menu.addItem(item(localized("重启 ServerHub", "Restart ServerHub", "ServerHub を再起動"), action: #selector(restartPanel)))
        menu.addItem(.separator())
        loginItem.title = localized("登录时启动", "Start at Login", "ログイン時に起動")
        loginItem.target = self
        loginItem.action = #selector(toggleLogin)
        loginItem.state = manager.isLoginEnabled() ? .on : .off
        menu.addItem(loginItem)
        menu.addItem(item(localized("打开日志文件夹", "Open Logs Folder", "ログフォルダを開く"), action: #selector(openLogs)))
        menu.addItem(.separator())
        menu.addItem(item(localized("退出菜单栏应用", "Quit Menu Bar App", "メニューバーアプリを終了"), action: #selector(quitApp), key: "q"))
    }

    private func serviceItem(_ service: PanelService) -> NSMenuItem {
        let result = NSMenuItem(title: serviceTitle(service), action: nil, keyEquivalent: "")
        let submenu = managedSubmenu()

        if let url = service.url {
            submenu.addItem(linkItem(localized("🌐 打开 \(url)", "🌐 Open \(url)", "🌐 \(url) を開く"), url: url))
        }
        for link in service.links ?? [] {
            if let url = link.url {
                submenu.addItem(linkItem("🌐 \(link.name ?? localized("打开", "Open", "開く"))", url: url))
            }
        }
        for action in visibleActions(service) {
            if action.id == "logs" {
                submenu.addItem(item(action.title, action: #selector(openPanelLogs)))
                continue
            }
            guard let target = service.id else { continue }
            let actionItem = item(action.title, action: #selector(runServiceAction(_:)))
            actionItem.representedObject = ServiceActionPayload(
                target: target,
                action: action.id,
                name: service.name ?? target
            )
            actionItem.isEnabled = !serviceActionsInFlight.contains(
                serviceActionKey(target: target, action: action.id)
            )
            submenu.addItem(actionItem)
        }
        if submenu.items.isEmpty {
            result.isEnabled = false
        } else {
            result.submenu = submenu
        }
        return result
    }

    private func linkItem(_ title: String, url: String?) -> NSMenuItem {
        guard let safeURL = safeWebURL(url) else {
            let result = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            result.isEnabled = false
            return result
        }
        let result = item(title, action: #selector(openRepresentedURL(_:)))
        result.representedObject = safeURL.absoluteString as NSString
        return result
    }

    private func signature(_ status: PanelStatus) -> String {
        var parts = [
            String(status.counts?.ok ?? 0),
            String(status.counts?.warn ?? 0),
            String(status.counts?.down ?? 0),
            String(status.counts?.stopped ?? 0),
            String(status.counts?.unknown ?? 0),
        ]
        for group in status.groups ?? [] {
            parts.append(group.group ?? "")
            for service in group.services ?? [] {
                let links = (service.links ?? []).map {
                    "\($0.name ?? "")=\($0.url ?? "")"
                }.joined(separator: ",")
                parts.append([
                    service.id ?? "",
                    service.name ?? "",
                    service.state ?? "",
                    service.url ?? "",
                    service.port.map(String.init) ?? "",
                    (service.actions ?? []).joined(separator: ","),
                    links,
                ].joined(separator: "|"))
            }
        }
        parts.append(status.locale ?? "")
        parts.append(contentsOf: (status.problems ?? []).compactMap(\.id))
        parts.append(contentsOf: (status.links ?? []).map {
            "quick:\($0.name ?? "")=\($0.url ?? "")"
        })
        return parts.joined(separator: "\u{1f}")
    }

    private func summary(_ status: PanelStatus) -> String {
        statusSummary(status)
    }

    private func makeStatusImage(warning: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
            let color = warning ? NSColor.systemOrange : NSColor.labelColor
            color.setFill()
            for (index, width) in [14.0, 14.0, 14.0].enumerated() {
                let y = 13.0 - CGFloat(index) * 5.0
                NSBezierPath(roundedRect: NSRect(x: 2, y: y, width: width, height: 3.2), xRadius: 1.2, yRadius: 1.2).fill()
            }
            return true
        }
        image.isTemplate = !warning
        return image
    }

    private func applyMenuUpdate(status: PanelStatus?, summary: String) {
        lastKnownStatus = status
        statusRow.title = summary
        guard isMenuOpen else {
            pendingMenuRebuild = nil
            return
        }
        pendingMenuRebuild = nil
        rebuildMenu(status: status)
        menuPopulated = true
        statusRow.title = summary
    }

    private func finishLaunch(setupToken: String?, firstLaunch: Bool) {
        refreshHealth()
        guard let setupToken else {
            if (firstLaunch || !NSApp.isHidden) && !CommandLine.arguments.contains("--silent") {
                NSWorkspace.shared.open(manager.panelURL)
            }
            return
        }

        let tokenField = NSTextField(string: setupToken)
        tokenField.isEditable = false
        tokenField.isSelectable = true
        tokenField.isBordered = true
        tokenField.drawsBackground = true
        tokenField.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        tokenField.frame = NSRect(x: 0, y: 0, width: 430, height: 24)

        let alert = NSAlert()
        alert.messageText = localized("完成 ServerHub 首次设置", "Finish Setting Up ServerHub", "ServerHub の初期設定を完了")
        alert.informativeText = localized(
            "一次性设置令牌如下所示，可在框中选中复制。请在即将打开的本机设置页面中粘贴；完成设置后令牌会自动删除。",
            "The one-time setup token is shown below — select it in the field to copy. Paste it into the local setup page that opens next; the token is deleted after setup.",
            "以下のワンタイム設定トークンを選択してコピーし、次に開く本機のセットアップページへ貼り付けてください。設定完了後にトークンは削除されます。"
        )
        alert.alertStyle = .informational
        alert.accessoryView = tokenField
        alert.addButton(withTitle: localized("打开设置", "Open Setup", "セットアップを開く"))
        presentAlert(key: "setup", alert) { [weak self] _ in
            guard let self else { return }
            NSWorkspace.shared.open(self.manager.panelURL.appendingPathComponent("settings"))
        }
    }

    private func showLaunchFailure(_ result: CommandResult) {
        let unavailable = localized("⚠️ ServerHub 启动失败", "⚠️ ServerHub Failed to Start", "⚠️ ServerHub の起動に失敗")
        menuSignature = Self.offlineMenuSignature
        statusRow.title = unavailable
        setStatusIcon(warning: true)
        setToolTip(unavailable)
        applyMenuUpdate(status: nil, summary: unavailable)
        startPollingTimer()

        let detail = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        let reason = detail.isEmpty
            ? localized("后台进程未能启动。", "The backend process could not start.", "バックエンドプロセスを起動できませんでした。")
            : String(detail.prefix(2_000))
        let alert = NSAlert()
        alert.messageText = localized("无法启动 ServerHub", "Unable to Start ServerHub", "ServerHub を起動できません")
        alert.informativeText = reason + "\n\n" + localized(
            "请查看日志后，从菜单栏选择“启动 ServerHub”重试。",
            "Check the logs, then choose “Start ServerHub” from the menu bar to retry.",
            "ログを確認してから、メニューバーで「ServerHub を起動」を選んで再試行してください。"
        )
        alert.alertStyle = .warning
        alert.addButton(withTitle: localized("打开日志", "Open Logs", "ログを開く"))
        alert.addButton(withTitle: localized("关闭", "Close", "閉じる"))
        presentAlert(key: "launch-failure", alert) { [weak self] choice in
            guard let self, choice == 0 else { return }
            NSWorkspace.shared.open(self.manager.home.appendingPathComponent("Library/Logs"))
        }
    }

    private func notify(_ title: String, message: String, failure: Bool) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = failure ? .warning : .informational
        alert.addButton(withTitle: localized("好", "OK", "OK"))
        presentAlert(key: "notify", alert)
    }

    private func notify(_ title: String, _ result: CommandResult) {
        notify(
            title,
            message: result.status == 0
                ? localized("已完成", "Completed", "完了")
                : (result.output.isEmpty ? localized("操作失败", "Operation failed", "操作に失敗しました") : result.output),
            failure: result.status != 0
        )
    }

    private func perform(_ title: String, action: @escaping () -> CommandResult) {
        statusRow.title = "\(title)…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = action()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                self?.refreshStatus(forceMenu: true)
                if result.status != 0 { self?.notify(title, result) }
            }
        }
    }

    private func refreshHealth() {
        if refreshInFlight { return }
        refreshInFlight = true
        manager.fetchHealth { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                self.lastHealthRefreshDate = Date()
                switch result {
                case let .success(health):
                    self.consecutiveFailures = 0
                    L10n.apply(health.locale)
                    let summaryStatus = PanelStatus(
                        counts: health.counts,
                        groups: nil,
                        problems: nil,
                        links: nil,
                        locale: health.locale
                    )
                    let counts = health.counts
                    let warning = (counts?.warn ?? 0) > 0 || (counts?.down ?? 0) > 0 || (counts?.unknown ?? 0) > 0
                    let summaryText = self.summary(summaryStatus)
                    self.statusRow.title = summaryText
                    self.setStatusIcon(warning: warning)
                    self.setToolTip(warning
                        ? localized("ServerHub — 需要处理", "ServerHub — Needs Attention", "ServerHub — 要確認")
                        : localized("ServerHub — 正常", "ServerHub — Healthy", "ServerHub — 正常"))
                case .failure:
                    self.consecutiveFailures += 1
                    let unavailable = localized("⚠️ ServerHub 后台无响应", "⚠️ ServerHub Backend Unavailable", "⚠️ ServerHub バックエンドが応答しません")
                    self.statusRow.title = unavailable
                    self.setStatusIcon(warning: true)
                    self.setToolTip(localized(
                        "ServerHub — 后台无响应",
                        "ServerHub — Backend Unavailable",
                        "ServerHub — バックエンドが応答しません"
                    ))
                }
                self.refreshInFlight = false
                self.startPollingTimer()
                if self.isMenuOpen && self.forceRefreshPending {
                    self.forceRefreshPending = false
                    self.refreshStatus(forceMenu: true)
                }
            }
        }
    }

    private func refreshStatus(forceMenu: Bool = false) {
        if refreshInFlight {
            if forceMenu { forceRefreshPending = true }
            return
        }
        refreshInFlight = true
        manager.fetchStatus { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                self.lastRefreshDate = Date()
                switch result {
                case let .success(status):
                    self.consecutiveFailures = 0
                    L10n.apply(status.locale)
                    let counts = status.counts
                    let warning = (counts?.warn ?? 0) > 0 || (counts?.down ?? 0) > 0 || (counts?.unknown ?? 0) > 0
                    let summaryText = self.summary(status)
                    self.statusRow.title = summaryText
                    self.setStatusIcon(warning: warning)
                    self.setToolTip(warning
                        ? localized("ServerHub — 需要处理", "ServerHub — Needs Attention", "ServerHub — 要確認")
                        : localized("ServerHub — 正常", "ServerHub — Healthy", "ServerHub — 正常"))
                    let signature = self.signature(status)
                    if forceMenu || signature != self.menuSignature {
                        self.menuSignature = signature
                        self.applyMenuUpdate(status: status, summary: summaryText)
                    }
                case .failure:
                    self.consecutiveFailures += 1
                    let unavailable = localized("⚠️ ServerHub 后台无响应", "⚠️ ServerHub Backend Unavailable", "⚠️ ServerHub バックエンドが応答しません")
                    self.statusRow.title = unavailable
                    self.setStatusIcon(warning: true)
                    self.setToolTip(localized(
                        "ServerHub — 后台无响应",
                        "ServerHub — Backend Unavailable",
                        "ServerHub — バックエンドが応答しません"
                    ))
                    if forceMenu || self.menuSignature != Self.offlineMenuSignature {
                        self.menuSignature = Self.offlineMenuSignature
                        self.applyMenuUpdate(status: nil, summary: unavailable)
                    }
                }
                let rerunForced = self.forceRefreshPending
                self.forceRefreshPending = false
                self.refreshInFlight = false
                self.startPollingTimer()
                if rerunForced {
                    self.refreshStatus(forceMenu: true)
                }
            }
        }
    }

    private func confirmAction(_ title: String, message: String, onConfirm: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .warning
        alert.addButton(withTitle: localized("继续", "Continue", "続ける"))
        alert.addButton(withTitle: localized("取消", "Cancel", "キャンセル"))
        presentAlert(key: "confirm", alert) { choice in
            if choice == 0 {
                onConfirm()
            }
        }
    }

    @objc private func openRepresentedURL(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String,
              let url = safeWebURL(raw) else { return }
        NSWorkspace.shared.open(url)
    }

    @objc private func openPanelLogs() {
        NSWorkspace.shared.open(manager.panelURL.appendingPathComponent("logs"))
    }

    private func serviceActionKey(target: String, action: String) -> String {
        "\(target)\u{1f}\(action)"
    }

    private func executeServiceAction(payload: ServiceActionPayload, sender: NSMenuItem, actionKey: String) {
        guard !serviceActionsInFlight.contains(actionKey) else { return }
        serviceActionsInFlight.insert(actionKey)
        sender.isEnabled = false
        statusRow.title = localized(
            "正在\(sender.title.replacingOccurrences(of: " ", with: "")) \(payload.name)…",
            "Running \(sender.title.replacingOccurrences(of: " ", with: "")) for \(payload.name)…",
            "\(sender.title.replacingOccurrences(of: " ", with: "")) を \(payload.name) に実行中…"
        )
        manager.serviceAction(target: payload.target, action: payload.action) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                self.serviceActionsInFlight.remove(actionKey)
                switch result {
                case let .success(response):
                    if response.ok == false {
                        self.notify(
                            payload.name,
                            message: response.message ?? localized("操作失败", "Operation failed", "操作に失敗しました"),
                            failure: true
                        )
                    }
                case let .failure(error):
                    self.notify(payload.name, message: error.localizedDescription, failure: true)
                }
                self.refreshStatus(forceMenu: true)
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                    self?.refreshStatus(forceMenu: true)
                }
            }
        }
    }

    @objc private func runServiceAction(_ sender: NSMenuItem) {
        guard let payload = sender.representedObject as? ServiceActionPayload else { return }
        let actionKey = serviceActionKey(target: payload.target, action: payload.action)
        guard !serviceActionsInFlight.contains(actionKey) else { return }
        if let message = serviceConfirmation(action: payload.action, name: payload.name) {
            confirmAction(localized("确认操作", "Confirm Action", "操作の確認"), message: message) { [weak self] in
                self?.executeServiceAction(payload: payload, sender: sender, actionKey: actionKey)
            }
            return
        }
        executeServiceAction(payload: payload, sender: sender, actionKey: actionKey)
    }

    @objc private func openPanel() { NSWorkspace.shared.open(manager.panelURL) }
    @objc private func openWorkbench() {
        let store = workbenchStore ?? WorkbenchStore(
            panelURL: manager.panelURL,
            stateRoot: manager.stateRoot,
            homeDir: manager.home
        )
        workbenchStore = store
        let controller = workbenchController ?? WorkbenchWindowController(store: store)
        controller.onClose = { [weak self] in
            self?.workbenchController = nil
            self?.workbenchStore = nil
        }
        workbenchController = controller
        controller.showWorkbench()
    }
    @objc private func startPanel() {
        perform(localized("正在启动 ServerHub", "Starting ServerHub", "ServerHub を起動しています")) { self.manager.startPanel() }
    }
    @objc private func stopPanel() {
        confirmAction(
            localized("停止 ServerHub？", "Stop ServerHub?", "ServerHub を停止しますか？"),
            message: localized(
                "管理面板和菜单栏服务数据将暂时不可用。",
                "The admin panel and menu bar service data will be temporarily unavailable.",
                "管理パネルとメニューバーのサービスデータは一時的に利用できなくなります。"
            )
        ) { [weak self] in
            guard let self else { return }
            self.perform(localized("正在停止 ServerHub", "Stopping ServerHub", "ServerHub を停止しています")) { self.manager.stopPanel() }
        }
    }
    @objc private func restartPanel() {
        confirmAction(
            localized("重启 ServerHub？", "Restart ServerHub?", "ServerHub を再起動しますか？"),
            message: localized("管理面板会短暂中断。", "The admin panel will be briefly unavailable.", "管理パネルは一時的に利用できなくなります。")
        ) { [weak self] in
            guard let self else { return }
            self.perform(localized("正在重启 ServerHub", "Restarting ServerHub", "ServerHub を再起動しています")) { self.manager.restartPanel() }
        }
    }
    @objc private func toggleLogin() {
        let enabled = !manager.isLoginEnabled()
        perform(
            enabled
                ? localized("正在启用登录自启", "Enabling Start at Login", "ログイン時起動を有効にしています")
                : localized("正在关闭登录自启", "Disabling Start at Login", "ログイン時起動を無効にしています")
        ) {
            self.manager.setLoginEnabled(enabled)
        }
    }
    @objc private func openLogs() { NSWorkspace.shared.open(manager.home.appendingPathComponent("Library/Logs")) }
    @objc private func quitApp() { NSApp.terminate(nil) }
}

func serviceConfirmation(action: String, name: String) -> String? {
    switch action {
    case "stop":
        return localized(
            "停止 \(name)？服务将不可用，直到再次启动。",
            "Stop \(name)? The service will be unavailable until it is started again.",
            "\(name) を停止しますか？再起動するまで利用できなくなります。"
        )
    case "restart":
        return localized(
            "重启 \(name)？服务会短暂中断。",
            "Restart \(name)? The service will be briefly unavailable.",
            "\(name) を再起動しますか？サービスは一時的に中断します。"
        )
    case "pause":
        return localized(
            "暂停 \(name)？服务在继续前将不可用。",
            "Pause \(name)? The service will be unavailable until it is resumed.",
            "\(name) を一時停止しますか？再開するまで利用できなくなります。"
        )
    case "suspend":
        return localized(
            "挂起 \(name)？虚拟机会暂停运行。",
            "Suspend \(name)? The virtual machine will pause.",
            "\(name) をサスペンドしますか？仮想マシンは一時停止します。"
        )
    default:
        return nil
    }
}

func dumpLocalizationSnapshot() {
    let status = PanelStatus(
        counts: ServiceCounts(ok: 2, warn: 1, down: 1, stopped: 1, unknown: 0),
        groups: nil,
        problems: nil,
        links: nil,
        locale: nil
    )
    let group = ServiceGroup(
        group: localized("样例服务", "Sample Services", "サンプルサービス"),
        services: [
            PanelService(
                id: "sample",
                name: localized("样例", "Sample", "サンプル"),
                state: "stopped",
                url: nil,
                port: nil,
                actions: ["start", "restart", "stop", "logs"],
                links: nil,
                detail: nil
            ),
        ]
    )
    print("LANG\t\(L10n.language.rawValue)")
    print("SUMMARY\t\(statusSummary(status))")
    print("ATTENTION\t\(localized("⚠️ 需处理（1）", "⚠️ Needs Attention (1)", "⚠️ 要確認（1）"))")
    print("GROUP\t\(groupTitle(group))")
    for action in visibleActions(group.services?[0] ?? PanelService(
        id: nil, name: nil, state: nil, url: nil, port: nil, actions: nil, links: nil, detail: nil
    )) {
        print("ACTION\t\(action.id)\t\(action.title)")
    }
    print("MENU\t\(localized("打开 ServerHub 面板", "Open ServerHub Panel", "ServerHub パネルを開く"))")
    print("CONFIRM\t\(serviceConfirmation(action: "restart", name: "Sample") ?? "")")
}

@main
struct ServerHubLauncher {
    @MainActor static func main() {
        let arguments = CommandLine.arguments.dropFirst()
        if arguments.contains("--dump-localization") {
            dumpLocalizationSnapshot()
            return
        }
        if arguments.contains("--dump-poll-schedule") {
            for failures in 0...8 {
                print("POLL\t\(failures)\t\(Int(pollDelay(consecutiveFailures: failures)))")
            }
            return
        }
        if arguments.contains("--dump-menu") {
            exit(dumpMenuSnapshot())
        }
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
