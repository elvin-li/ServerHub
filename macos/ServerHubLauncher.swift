import AppKit
import Darwin
import Foundation

private enum MenuLanguage: String {
    case zhCN = "zh-CN"
    case english = "en"
    case japanese = "ja"

    static func resolve(_ raw: String) -> MenuLanguage {
        let requested = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if requested.hasPrefix("zh") { return .zhCN }
        if requested.hasPrefix("ja") { return .japanese }
        return .english
    }
}

private enum L10n {
    private static let lock = NSLock()
    private static var current: MenuLanguage = MenuLanguage.resolve(initialRequested())

    static var language: MenuLanguage {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    static func apply(_ raw: String?) {
        let text = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !text.isEmpty else { return }
        let next = MenuLanguage.resolve(text)
        lock.lock()
        current = next
        lock.unlock()
    }

    private static func initialRequested() -> String {
        let override = ProcessInfo.processInfo.environment["SERVERHUB_LANGUAGE"]?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let override, !override.isEmpty {
            return override
        }
        return Locale.preferredLanguages.first ?? "en"
    }

    static func text(_ simplifiedChinese: String, _ english: String, _ japanese: String) -> String {
        switch language {
        case .zhCN: return simplifiedChinese
        case .japanese: return japanese
        case .english: return english
        }
    }
}

private func localized(_ simplifiedChinese: String, _ english: String, _ japanese: String) -> String {
    L10n.text(simplifiedChinese, english, japanese)
}

private enum Labels {
    static let panel = "local.serverhub"
    static let launcher = "local.serverhub-launcher"
}

/// Python source handed to `python -I -B -c`.
///
/// These are constants on purpose: no path is ever interpolated into the source.
/// Swift's debug description of a string, not a Python literal.  It
/// writes a control character as `\u{7F}`, which Python rejects with
/// "truncated \uXXXX escape", and an older build that interpolated the path
/// unquoted failed with a SyntaxError.  The runtime directory travels in
/// `SERVERHUB_RUNTIME_DIR` (set in `runtimeEnvironment` and in the launchd
/// plist), so any path works: spaces, quotes, backslashes, non-ASCII.
private enum PythonScripts {
    static let runtimeDirectory = "SERVERHUB_RUNTIME_DIR"

    static let bootstrap = """
    import os, sys
    sys.path.insert(0, os.environ["SERVERHUB_RUNTIME_DIR"])
    from hub import auth
    from hub.config import cfg
    cfg()
    auth.local_client_token()
    if auth.setup_required():
        auth.setup_token()
    """

    static let launch = "import os, runpy, sys; root = os.environ['SERVERHUB_RUNTIME_DIR']; sys.path.insert(0, root); runpy.run_path(os.path.join(root, 'app.py'), run_name='__main__')"
}

/// Seconds until the next background status poll.
///
/// A healthy panel is polled every 60 s.  After three failures in a row the panel
/// is plainly not coming back within a minute, so the gap doubles (120 s, 240 s)
/// up to 300 s instead of retrying a refused connection once a minute for as long
/// as the panel stays down.  Opening the menu, a start/stop/restart and a wake
/// from sleep still refresh at once, and one success returns to 60 s.
private func pollDelay(consecutiveFailures failures: Int) -> TimeInterval {
    let base: TimeInterval = 60
    let free = 2
    guard failures > free else { return base }
    return min(base * pow(2, Double(failures - free)), 300)
}

private struct CommandResult {
    let status: Int32
    let output: String
}

private struct ServiceCounts: Decodable {
    let ok: Int?
    let warn: Int?
    let down: Int?
    let stopped: Int?
    let unknown: Int?
}

private struct ServiceLink: Decodable {
    let name: String?
    let url: String?
}

private struct PanelService: Decodable {
    let id: String?
    let name: String?
    let state: String?
    let url: String?
    let port: Int?
    let actions: [String]?
    let links: [ServiceLink]?
    let detail: String?
}

private struct ServiceGroup: Decodable {
    let group: String?
    let services: [PanelService]?
}

private struct PanelStatus: Decodable {
    let counts: ServiceCounts?
    let groups: [ServiceGroup]?
    let problems: [PanelService]?
    let links: [ServiceLink]?
    let locale: String?
}

private struct ServiceActionRequest: Encodable {
    let target: String
    let action: String
}

private struct ServiceActionResponse: Decodable {
    let ok: Bool?
    let message: String?
}

private final class ResultBox<Value>: @unchecked Sendable {
    var value: Value?
}

private func safeWebURL(_ rawURL: String?) -> URL? {
    guard let rawURL,
          let url = URL(string: rawURL),
          let scheme = url.scheme?.lowercased(),
          scheme == "http" || scheme == "https",
          url.host != nil else { return nil }
    return url
}

private func inferredPort(_ rawURL: String?) -> Int? {
    guard let url = safeWebURL(rawURL) else { return nil }
    if let port = url.port { return port }
    return url.scheme?.lowercased() == "http" ? 80 : 443
}

private func stateDot(_ state: String?) -> String {
    switch state ?? "unknown" {
    case "ok": return "🟢"
    case "stopped": return "⚪️"
    case "down": return "🔴"
    default: return "🟡"
    }
}

private func serviceTitle(_ service: PanelService) -> String {
    let fallback = localized("服务", "Service", "サービス")
    var title = "\(stateDot(service.state)) \(service.name ?? service.id ?? fallback)"
    if let port = service.port ?? inferredPort(service.url) {
        title += "  :\(port)"
    }
    return title
}

private func groupTitle(_ group: ServiceGroup) -> String {
    let services = group.services ?? []
    let active = services.filter { ($0.state ?? "unknown") != "stopped" }
    let stopped = services.count - active.count
    let healthy = active.filter { ($0.state ?? "unknown") == "ok" }.count
    let problemStates = active.map { $0.state ?? "unknown" }.filter { $0 != "ok" }
    let dot = problemStates.contains("down") ? "🔴"
        : (!problemStates.isEmpty ? "🟡" : (active.isEmpty ? "⚪️" : "🟢"))
    let name = group.group ?? localized("服务", "Services", "サービス")
    if active.isEmpty {
        return localized(
            "\(dot) \(name)（\(stopped) 已停止）",
            "\(dot) \(name) (\(stopped) stopped)",
            "\(dot) \(name)（\(stopped) 停止中）"
        )
    }
    let stoppedSuffix = stopped > 0
        ? localized(" · \(stopped) 已停止", " · \(stopped) stopped", " · \(stopped) 停止中")
        : ""
    return localized(
        "\(dot) \(name)（\(healthy)/\(active.count) 运行\(stoppedSuffix)）",
        "\(dot) \(name) (\(healthy)/\(active.count) running\(stoppedSuffix))",
        "\(dot) \(name)（\(healthy)/\(active.count) 実行中\(stoppedSuffix)）"
        )
}

private func statusSummary(_ status: PanelStatus) -> String {
    let counts = status.counts
    let warnings = (counts?.warn ?? 0) + (counts?.unknown ?? 0)
    return localized(
        "\(counts?.ok ?? 0) 正常 · \(warnings) 警告 · \(counts?.down ?? 0) 故障 · \(counts?.stopped ?? 0) 已停止",
        "\(counts?.ok ?? 0) OK · \(warnings) warnings · \(counts?.down ?? 0) down · \(counts?.stopped ?? 0) stopped",
        "\(counts?.ok ?? 0) 正常 · \(warnings) 警告 · \(counts?.down ?? 0) 障害 · \(counts?.stopped ?? 0) 停止"
        )
}

private var serviceActionLabels: [String: String] {
    [
        "restart": localized("🔄 重启", "🔄 Restart", "🔄 再起動"),
        "stop": localized("⏹ 停止", "⏹ Stop", "⏹ 停止"),
        "start": localized("▶️ 启动", "▶️ Start", "▶️ 開始"),
        "run": localized("⚡ 立即运行", "⚡ Run Now", "⚡ 今すぐ実行"),
        "pause": localized("⏸ 暂停", "⏸ Pause", "⏸ 一時停止"),
        "unpause": localized("▶️ 继续", "▶️ Resume", "▶️ 再開"),
        "resume": localized("▶️ 继续", "▶️ Resume", "▶️ 再開"),
        "suspend": localized("💤 挂起", "💤 Suspend", "💤 サスペンド"),
    ]
}

private func visibleActions(_ service: PanelService) -> [(id: String, title: String)] {
    let labels = serviceActionLabels
    var actions: [(id: String, title: String)] = []
    for action in service.actions ?? [] {
        if action == "logs" {
            actions.append((id: action, title: localized("📄 查看日志", "📄 View Logs", "📄 ログを見る")))
        } else if let title = labels[action] {
            actions.append((id: action, title: title))
        }
    }
    return actions
}

private func dumpMenuSnapshot() -> Int32 {
    let manager = ServiceManager()
    let result = ResultBox<Result<PanelStatus, Error>>()
    let completed = DispatchSemaphore(value: 0)
    manager.fetchStatus {
        result.value = $0
        completed.signal()
    }
    guard completed.wait(timeout: .now() + 8) == .success else {
        FileHandle.standardError.write(Data("ServerHub menu snapshot timed out\n".utf8))
        return 1
    }
    guard let fetched = result.value else {
        FileHandle.standardError.write(Data("ServerHub menu snapshot returned no result\n".utf8))
        return 1
    }
    switch fetched {
    case let .failure(error):
        FileHandle.standardError.write(Data("ServerHub menu snapshot failed: \(error.localizedDescription)\n".utf8))
        return 1
    case let .success(status):
        L10n.apply(status.locale)
        print("SUMMARY\t\(statusSummary(status))")
        let problems = status.problems ?? []
        print("ATTENTION\t\(problems.count)")
        for service in problems.prefix(12) {
            print("PROBLEM\t\(serviceTitle(service))")
        }
        for group in status.groups ?? [] {
            let services = group.services ?? []
            guard !services.isEmpty else { continue }
            print("GROUP\t\(groupTitle(group))")
            for service in services {
                print("SERVICE\t\(serviceTitle(service))")
                if let url = safeWebURL(service.url) {
                    print("LINK\tservice\t\(url.absoluteString)")
                }
                for link in service.links ?? [] {
                    if let url = safeWebURL(link.url) {
                        print("LINK\tservice-extra\t\(url.absoluteString)")
                    }
                }
                for action in visibleActions(service) {
                    print("ACTION\t\(service.id ?? "")\t\(action.id)\t\(action.title)")
                }
            }
        }
        for link in status.links ?? [] {
            if let url = safeWebURL(link.url) {
                print("LINK\tquick\t\(url.absoluteString)")
            }
        }
        return 0
    }
}

private enum APIRequestError: LocalizedError {
    case invalidResponse
    case http(Int, String)

    var errorDescription: String? {
        switch self {
        case .invalidResponse:
            return "The ServerHub API returned an invalid response."
        case let .http(status, message):
            return message.isEmpty ? "ServerHub API request failed (HTTP \(status))." : message
        }
    }
}

private final class ServiceActionPayload: NSObject {
    let target: String
    let action: String
    let name: String

    init(target: String, action: String, name: String) {
        self.target = target
        self.action = action
        self.name = name
    }
}

private final class ServiceManager: @unchecked Sendable {
    let uid = getuid()
    let home = FileManager.default.homeDirectoryForCurrentUser
    let appURL = Bundle.main.bundleURL
    let root: URL
    let stateRoot: URL
    let pythonURL: URL
    let isBundledRuntime: Bool
    let port: String
    private let session: URLSession
    private let tokenLock = NSLock()
    private var cachedLocalToken: String?
    private var cachedTokenMtime: Date?
    private static let statusBodyLimit = 512 * 1024
    private static let tokenFileLimit = 4096

    deinit {
        session.finishTasksAndInvalidate()
    }

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        session = URLSession(configuration: config)

        let resources = Bundle.main.resourceURL
        let packagedRoot = resources?.appendingPathComponent("ServerHubRuntime", isDirectory: true)
        let packagedApp = packagedRoot?.appendingPathComponent("app.py")
        let hasPackagedRuntime = packagedApp.map {
            FileManager.default.fileExists(atPath: $0.path)
        } ?? false
        let supportRoot = home.appendingPathComponent(
            "Library/Application Support/ServerHub",
            isDirectory: true
        )

        let existingPanel = Self.existingPanelHints(
            agentsURL: home.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        )
        if hasPackagedRuntime, let packagedRoot {
            root = packagedRoot
            stateRoot = existingPanel.stateDir ?? supportRoot
            pythonURL = packagedRoot.appendingPathComponent("python/bin/python3")
            isBundledRuntime = true
        } else {
            let savedRoot = UserDefaults.standard.string(forKey: "ServerHubInstallRoot").map {
                URL(fileURLWithPath: $0, isDirectory: true)
            }
            let rootFile = resources?.appendingPathComponent("install-root.txt")
            let recordedRoot = rootFile.flatMap { try? String(contentsOf: $0, encoding: .utf8) }
                .map {
                    URL(
                        fileURLWithPath: $0.trimmingCharacters(in: .whitespacesAndNewlines),
                        isDirectory: true
                    )
                }
            let fallback = supportRoot.appendingPathComponent("runtime", isDirectory: true)
            let candidates = [recordedRoot, existingPanel.workingDir, savedRoot, fallback].compactMap { $0 }
            let resolvedRoot = candidates.first(where: {
                FileManager.default.fileExists(atPath: $0.appendingPathComponent("app.py").path)
            }) ?? fallback
            root = resolvedRoot
            stateRoot = existingPanel.stateDir ?? resolvedRoot
            pythonURL = resolvedRoot.appendingPathComponent(".venv/bin/python")
            isBundledRuntime = false
        }
        let envPort = ProcessInfo.processInfo.environment["SERVERHUB_PORT"]
        let rawPort = (envPort?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
            ? envPort
            : existingPanel.port
        port = Self.validatedPort(rawPort)
        if UserDefaults.standard.string(forKey: "ServerHubInstallRoot") != root.path {
            UserDefaults.standard.set(root.path, forKey: "ServerHubInstallRoot")
        }
    }

    private static func existingPanelHints(agentsURL: URL) -> (workingDir: URL?, stateDir: URL?, port: String?) {
        for label in ["com.elvin.serverhub", Labels.panel, "local.serverhub.panel"] {
            let url = agentsURL.appendingPathComponent("\(label).plist")
            guard let data = try? Data(contentsOf: url),
                  let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
            else { continue }
            let env = plist["EnvironmentVariables"] as? [String: Any]
            let workPath = (plist["WorkingDirectory"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let statePath = (env?["SERVERHUB_STATE_DIR"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let plistPort = (env?["SERVERHUB_PORT"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let workURL = (workPath?.isEmpty == false) ? URL(fileURLWithPath: workPath!, isDirectory: true) : nil
            let candidateState = (statePath?.isEmpty == false)
                ? URL(fileURLWithPath: statePath!, isDirectory: true)
                : workURL
            let verifiedState: URL?
            if let candidateState,
               FileManager.default.fileExists(atPath: candidateState.appendingPathComponent("data/.local-client-token").path) {
                verifiedState = candidateState
            } else {
                verifiedState = nil
            }
            return (workURL, verifiedState, plistPort)
        }
        return (nil, nil, nil)
    }

    /// Validated TCP port, or the default, matching `app.py:_port()`.
    ///
    /// Reject non-numeric values (avoiding `URL(string:)` nil crashes) and
    /// path separators (`/` or whitespace) so `launchctl setenv` cannot
    /// redirect requests carrying the local-client token off the expected host,
    /// while keeping port resolution aligned with `app.py`.
    static func validatedPort(_ raw: String?) -> String {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              let parsed = Int(trimmed),
              (1...65535).contains(parsed)
        else { return "8086" }
        return String(parsed)
    }

    /// Never force-unwrapped: `port` is validated, and the fallback keeps a bad
    /// value from being fatal even if that ever changes.
    var panelURL: URL {
        URL(string: "http://127.0.0.1:\(port)")
            ?? URL(string: "http://127.0.0.1:8086")!
    }
    var setupURL: URL { panelURL.appendingPathComponent("settings") }
    var errorLogURL: URL { logsURL.appendingPathComponent("serverhub.err.log") }
    private var agentsURL: URL { home.appendingPathComponent("Library/LaunchAgents", isDirectory: true) }
    private var logsURL: URL { home.appendingPathComponent("Library/Logs", isDirectory: true) }
    private var panelPlist: URL { agentsURL.appendingPathComponent("\(Labels.panel).plist") }
    private var domain: String { "gui/\(uid)" }
    private var localTokenURL: URL { stateRoot.appendingPathComponent("data/.local-client-token") }
    private var setupTokenURL: URL { stateRoot.appendingPathComponent("data/.setup-token") }
    private var runtimeEnvironment: [String: String] {
        [
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "SERVERHUB_PORT": port,
            "SERVERHUB_HOST": "127.0.0.1",
            PythonScripts.runtimeDirectory: root.path,
            "SERVERHUB_STATE_DIR": stateRoot.path,
        ]
    }

    @discardableResult
    func run(
        _ executable: String,
        _ arguments: [String],
        environment: [String: String] = [:]
    ) -> CommandResult {
        let process = Process()
        let pipe = Pipe()
        defer {
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
        }
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment.merging(environment) { _, new in new }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
            try? pipe.fileHandleForWriting.close()
            let timeoutItem = DispatchWorkItem { [weak process] in
                if let proc = process, proc.isRunning {
                    proc.terminate()
                }
            }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 30, execute: timeoutItem)
            // Drain the pipe before waitUntilExit so a child producing more than
            // the kernel pipe buffer (~64 KiB) cannot deadlock waiting to write.
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            timeoutItem.cancel()
            return CommandResult(status: process.terminationStatus, output: String(decoding: data, as: UTF8.self))
        } catch {
            return CommandResult(status: 127, output: error.localizedDescription)
        }
    }

    private func xmlEscaped(_ value: String) -> String {
        // XML 1.0 has no representation for C0 controls other than tab, LF and
        // CR (nor for U+FFFE/U+FFFF), not even as character references: one such
        // byte in an environment value makes launchd reject the whole plist.
        var legal = String.UnicodeScalarView()
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 0x09, 0x0A, 0x0D, 0x20...0xD7FF, 0xE000...0xFFFD, 0x10000...0x10FFFF:
                legal.append(scalar)
            default:
                break
            }
        }
        return String(legal).replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }

    private func bootstrapState() -> CommandResult {
        return run(pythonURL.path, ["-I", "-B", "-c", PythonScripts.bootstrap], environment: runtimeEnvironment)
    }

    private func readLimitedUTF8(from url: URL, maxBytes: Int) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: maxBytes + 1),
              data.count <= maxBytes,
              let text = String(data: data, encoding: .utf8)?
                  .trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty
        else { return nil }
        return text
    }

    func setupToken() -> String? {
        readLimitedUTF8(from: setupTokenURL, maxBytes: Self.tokenFileLimit)
    }

    func waitUntilHealthy(timeout: TimeInterval = 20) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            var request = localRequest(path: "api/health")
            request.timeoutInterval = 1
            let completed = DispatchSemaphore(value: 0)
            let healthy = ResultBox<Bool>()
            let task = session.dataTask(with: request) { _, response, _ in
                healthy.value = (response as? HTTPURLResponse)?.statusCode == 200
                completed.signal()
            }
            task.resume()
            if completed.wait(timeout: .now() + 2) == .success {
                if healthy.value == true { return true }
            } else {
                task.cancel()
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        return false
    }

    func ensurePanelDefinition() throws {
        let app = root.appendingPathComponent("app.py")
        guard FileManager.default.isExecutableFile(atPath: pythonURL.path), FileManager.default.fileExists(atPath: app.path) else {
            throw NSError(domain: "ServerHub", code: 1, userInfo: [NSLocalizedDescriptionKey: "ServerHub runtime is incomplete at \(root.path)"])
        }
        try FileManager.default.createDirectory(
            at: stateRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try FileManager.default.createDirectory(
            at: stateRoot.appendingPathComponent("data", isDirectory: true),
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let initialized = bootstrapState()
        guard initialized.status == 0 else {
            throw NSError(domain: "ServerHub", code: 2, userInfo: [NSLocalizedDescriptionKey: initialized.output])
        }
        try FileManager.default.createDirectory(at: agentsURL, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logsURL, withIntermediateDirectories: true)
        let environmentXML = runtimeEnvironment.sorted(by: { $0.key < $1.key }).map {
            "<key>\(xmlEscaped($0.key))</key><string>\(xmlEscaped($0.value))</string>"
        }.joined()
        let launchScript = PythonScripts.launch
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>Label</key><string>\(Labels.panel)</string>
          <key>ProgramArguments</key><array><string>\(xmlEscaped(pythonURL.path))</string><string>-I</string><string>-B</string><string>-c</string><string>\(xmlEscaped(launchScript))</string></array>
          <key>WorkingDirectory</key><string>\(xmlEscaped(root.path))</string>
          <key>EnvironmentVariables</key><dict>\(environmentXML)</dict>
          <key>RunAtLoad</key><true/>
          <key>KeepAlive</key><true/>
          <!-- Interactive, not Background: launchd throttles Background jobs on
               both CPU and disk I/O, and this one serves the HTTP panel a user
               is sitting in front of.  Under a loaded machine the throttle
               turned an 8.5s start into well over a minute, which reads as
               "the panel did not come back".  The menu-bar helper below has
               always been Interactive; the service it fronts should not be
               starved harder than its own launcher. -->
          <key>ProcessType</key><string>Interactive</string>
          <key>StandardOutPath</key><string>\(xmlEscaped(logsURL.appendingPathComponent("serverhub.out.log").path))</string>
          <key>StandardErrorPath</key><string>\(xmlEscaped(logsURL.appendingPathComponent("serverhub.err.log").path))</string>
        </dict></plist>
        """
        if (try? String(contentsOf: panelPlist, encoding: .utf8)) != plist {
            try plist.write(to: panelPlist, atomically: true, encoding: .utf8)
        }
    }

    func removeLegacyMenuBar() {
        for legacy in ["local.serverhub-menubar", "local.serverhub.menubar", "com.elvin.serverhub-menubar"] {
            let legacyPlist = agentsURL.appendingPathComponent("\(legacy).plist")
            let target = "\(domain)/\(legacy)"
            let hasPlist = FileManager.default.fileExists(atPath: legacyPlist.path)
            guard hasPlist || run("/bin/launchctl", ["print", target]).status == 0 else { continue }
            _ = run("/bin/launchctl", ["bootout", target])
            _ = run("/bin/launchctl", ["disable", target])
            try? FileManager.default.removeItem(at: legacyPlist)
        }
    }

    /// Labels this host has used for the Python panel, preferred first.
    private var panelLabelCandidates: [String] {
        ["com.elvin.serverhub", Labels.panel, "local.serverhub.panel"]
    }

    func loadedPanelLabel() -> String? {
        for label in panelLabelCandidates {
            if run("/bin/launchctl", ["print", "\(domain)/\(label)"]).status == 0 {
                return label
            }
        }
        return nil
    }

    func isPanelJobLoaded() -> Bool {
        loadedPanelLabel() != nil
    }

    func startPanel() -> CommandResult {
        let existingLabel = loadedPanelLabel()
        if let existing = existingLabel, existing != Labels.panel {
            // Another lineage already owns :8086. Writing local.serverhub on
            // top of com.elvin.serverhub is what produced EADDRINUSE loops
            // and the settings.auth wipe.
            return CommandResult(status: 0, output: "using existing \(existing)")
        }
        do { try ensurePanelDefinition() } catch { return CommandResult(status: 1, output: error.localizedDescription) }
        _ = run("/bin/launchctl", ["enable", "\(domain)/\(Labels.panel)"])
        if existingLabel == nil {
            let loaded = run("/bin/launchctl", ["bootstrap", domain, panelPlist.path])
            if loaded.status != 0 && !isPanelJobLoaded() { return loaded }
        }
        return run("/bin/launchctl", ["kickstart", "\(domain)/\(Labels.panel)"])
    }

    func stopPanel() -> CommandResult {
        guard let label = loadedPanelLabel() else {
            return CommandResult(status: 0, output: "")
        }
        let result = run("/bin/launchctl", ["bootout", "\(domain)/\(label)"])
        if result.status == 0 || !isPanelJobLoaded() { return CommandResult(status: 0, output: result.output) }
        return result
    }

    func restartPanel() -> CommandResult {
        if let existing = loadedPanelLabel(), existing != Labels.panel {
            return run("/bin/launchctl", ["kickstart", "-k", "\(domain)/\(existing)"])
        }
        do { try ensurePanelDefinition() } catch { return CommandResult(status: 1, output: error.localizedDescription) }
        if !isPanelJobLoaded() { return startPanel() }
        return run("/bin/launchctl", ["kickstart", "-k", "\(domain)/\(Labels.panel)"])
    }

    private var launcherLabelCandidates: [String] {
        ["com.elvin.serverhub-launcher", Labels.launcher, "local.serverhub.launcher"]
    }

    private func resolvedLauncherLabel() -> String {
        for label in launcherLabelCandidates {
            if FileManager.default.fileExists(atPath: agentsURL.appendingPathComponent("\(label).plist").path) {
                return label
            }
        }
        return Labels.launcher
    }

    func isLoginEnabled() -> Bool {
        launcherLabelCandidates.contains { label in
            FileManager.default.fileExists(atPath: agentsURL.appendingPathComponent("\(label).plist").path)
        }
    }

    func setLoginEnabled(_ enabled: Bool) -> CommandResult {
        if enabled {
            do {
                let activeLabel = resolvedLauncherLabel()
                let activePlist = agentsURL.appendingPathComponent("\(activeLabel).plist")
                try FileManager.default.createDirectory(at: agentsURL, withIntermediateDirectories: true)
                try FileManager.default.createDirectory(at: logsURL, withIntermediateDirectories: true)
                let plist = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                <plist version="1.0"><dict>
                  <key>Label</key><string>\(activeLabel)</string>
                  <key>ProgramArguments</key><array>
                    <string>/usr/bin/open</string><string>-gj</string><string>\(xmlEscaped(appURL.path))</string>
                  </array>
                  <key>RunAtLoad</key><true/>
                  <key>ProcessType</key><string>Interactive</string>
                  <key>LimitLoadToSessionType</key><string>Aqua</string>
                  <key>StandardOutPath</key><string>\(xmlEscaped(logsURL.appendingPathComponent("serverhub-launcher.out.log").path))</string>
                  <key>StandardErrorPath</key><string>\(xmlEscaped(logsURL.appendingPathComponent("serverhub-launcher.err.log").path))</string>
                </dict></plist>
                """
                let target = "\(domain)/\(activeLabel)"
                let loaded = run("/bin/launchctl", ["print", target])
                let ownsCurrentProcess = loaded.output.contains("pid = \(getpid())")
                let existingPlist = try? String(contentsOf: activePlist, encoding: .utf8)
                let unchanged = existingPlist == plist
                if !unchanged {
                    try plist.write(to: activePlist, atomically: true, encoding: .utf8)
                }
                if ownsCurrentProcess || (unchanged && loaded.status == 0) {
                    return CommandResult(status: 0, output: "updated for next login")
                }
                _ = run("/bin/launchctl", ["bootout", target])
                _ = run("/bin/launchctl", ["enable", target])
                let result = run("/bin/launchctl", ["bootstrap", domain, activePlist.path])
                if result.status != 0 && run("/bin/launchctl", ["print", target]).status != 0 {
                    return result
                }
                return CommandResult(status: 0, output: "enabled")
            } catch {
                return CommandResult(status: 1, output: error.localizedDescription)
            }
        }
        var lastError: Error?
        for label in launcherLabelCandidates {
            let plistURL = agentsURL.appendingPathComponent("\(label).plist")
            let target = "\(domain)/\(label)"
            _ = run("/bin/launchctl", ["bootout", target])
            _ = run("/bin/launchctl", ["disable", target])
            do {
                try FileManager.default.removeItem(at: plistURL)
            } catch CocoaError.fileNoSuchFile {
                continue
            } catch {
                lastError = error
            }
        }
        if let lastError {
            return CommandResult(status: 1, output: lastError.localizedDescription)
        }
        return CommandResult(status: 0, output: "disabled")
    }

    private func loadLocalToken() -> String? {
        let mtime = (try? FileManager.default.attributesOfItem(atPath: localTokenURL.path))?[.modificationDate] as? Date
        tokenLock.lock()
        if let mtime, mtime == cachedTokenMtime, let token = cachedLocalToken {
            tokenLock.unlock()
            return token
        }
        tokenLock.unlock()
        guard let token = readLimitedUTF8(from: localTokenURL, maxBytes: Self.tokenFileLimit) else {
            tokenLock.lock()
            cachedLocalToken = nil
            cachedTokenMtime = nil
            tokenLock.unlock()
            return nil
        }
        tokenLock.lock()
        cachedLocalToken = token
        cachedTokenMtime = mtime
        tokenLock.unlock()
        return token
    }

    private func localRequest(path: String, method: String = "GET", body: Data? = nil) -> URLRequest {
        var request = URLRequest(url: panelURL.appendingPathComponent(path))
        request.httpMethod = method
        request.httpBody = body
        request.timeoutInterval = method == "GET" ? 6 : 120
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if body != nil {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let token = loadLocalToken() {
            request.setValue(token, forHTTPHeaderField: "X-ServerHub-Local-Token")
        }
        return request
    }

    func fetchStatus(_ completion: @escaping (Result<PanelStatus, Error>) -> Void) {
        let request = localRequest(path: "api/status")
        session.dataTask(with: request) { data, response, error in
            if let error {
                completion(.failure(error))
                return
            }
            guard let http = response as? HTTPURLResponse,
                  let data,
                  data.count <= Self.statusBodyLimit else {
                completion(.failure(APIRequestError.invalidResponse))
                return
            }
            guard http.statusCode == 200 else {
                let message = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])
                    .flatMap { $0["message"] as? String } ?? ""
                completion(.failure(APIRequestError.http(http.statusCode, message)))
                return
            }
            do {
                completion(.success(try JSONDecoder().decode(PanelStatus.self, from: data)))
            } catch {
                completion(.failure(error))
            }
        }.resume()
    }

    func serviceAction(target: String, action: String, completion: @escaping (Result<ServiceActionResponse, Error>) -> Void) {
        do {
            let body = try JSONEncoder().encode(ServiceActionRequest(target: target, action: action))
            let request = localRequest(path: "api/action", method: "POST", body: body)
            session.dataTask(with: request) { data, response, error in
                if let error {
                    completion(.failure(error))
                    return
                }
                guard let http = response as? HTTPURLResponse, let data else {
                    completion(.failure(APIRequestError.invalidResponse))
                    return
                }
                let decoded = try? JSONDecoder().decode(ServiceActionResponse.self, from: data)
                guard (200..<300).contains(http.statusCode) else {
                    completion(.failure(APIRequestError.http(http.statusCode, decoded?.message ?? "")))
                    return
                }
                guard let decoded, let ok = decoded.ok else {
                    completion(.failure(APIRequestError.invalidResponse))
                    return
                }
                guard ok else {
                    completion(.failure(APIRequestError.http(http.statusCode, decoded.message ?? "")))
                    return
                }
                completion(.success(decoded))
            }.resume()
        } catch {
            completion(.failure(error))
        }
    }
}

@MainActor
private final class NonModalAlertSession: NSObject, NSWindowDelegate {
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
private final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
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
    private var pendingMenuRebuild: (applied: Bool, status: PanelStatus?, summary: String)?
    private var lastRefreshDate: Date = .distantPast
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
        rebuildMenu(status: nil)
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
            Task { @MainActor in self?.refreshStatus() }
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
        refreshStatus()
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
            if Date().timeIntervalSince(lastRefreshDate) >= 5 {
                refreshStatus()
            }
        }
        updateMenuAvailability(menu)
    }

    func menuDidClose(_ menu: NSMenu) {
        guard menu === self.menu else { return }
        isMenuOpen = false
        if let pending = pendingMenuRebuild {
            pendingMenuRebuild = nil
            rebuildMenu(status: pending.status)
            statusRow.title = pending.summary
        }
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
        if isMenuOpen {
            pendingMenuRebuild = (applied: false, status: status, summary: summary)
            statusRow.title = summary
            return
        }
        pendingMenuRebuild = nil
        rebuildMenu(status: status)
        statusRow.title = summary
    }

    private func finishLaunch(setupToken: String?, firstLaunch: Bool) {
        refreshStatus(forceMenu: true)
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

private func serviceConfirmation(action: String, name: String) -> String? {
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

private func dumpLocalizationSnapshot() {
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
private struct ServerHubLauncher {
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
