import AppKit
import Darwin
import Foundation

enum MenuLanguage: String {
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

enum L10n {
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

func localized(_ simplifiedChinese: String, _ english: String, _ japanese: String) -> String {
    L10n.text(simplifiedChinese, english, japanese)
}

enum Labels {
    static let panel = "local.serverhub"
    static let launcher = "local.serverhub-launcher"
}

enum LauncherEnv {
    static let runtimeDirectory = "SERVERHUB_RUNTIME_DIR"
}

/// Seconds until the next background status poll.
///
/// A healthy panel is polled every 60 s.  After three failures in a row the panel
/// is plainly not coming back within a minute, so the gap doubles (120 s, 240 s)
/// up to 300 s instead of retrying a refused connection once a minute for as long
/// as the panel stays down.  Opening the menu, a start/stop/restart and a wake
/// from sleep still refresh at once, and one success returns to 60 s.
func pollDelay(consecutiveFailures failures: Int) -> TimeInterval {
    let base: TimeInterval = 60
    let free = 2
    guard failures > free else { return base }
    return min(base * pow(2, Double(failures - free)), 300)
}

struct CommandResult {
    let status: Int32
    let output: String
}

struct ServiceCounts: Decodable {
    let ok: Int?
    let warn: Int?
    let down: Int?
    let stopped: Int?
    let unknown: Int?
}

struct ServiceLink: Decodable {
    let name: String?
    let url: String?
}

struct PanelService: Decodable {
    let id: String?
    let name: String?
    let state: String?
    let url: String?
    let port: Int?
    let actions: [String]?
    let links: [ServiceLink]?
    let detail: String?
}

struct ServiceGroup: Decodable {
    let group: String?
    let services: [PanelService]?
}

struct PanelStatus: Decodable {
    let counts: ServiceCounts?
    let groups: [ServiceGroup]?
    let problems: [PanelService]?
    let links: [ServiceLink]?
    let locale: String?
}

struct HealthSummary: Decodable {
    let ok: Bool?
    let counts: ServiceCounts?
    let engine_up: Bool?
    let locale: String?
}

struct ServiceActionRequest: Encodable {
    let target: String
    let action: String
}

struct ServiceActionResponse: Decodable {
    let ok: Bool?
    let message: String?
}

final class ResultBox<Value>: @unchecked Sendable {
    var value: Value?
}

func safeWebURL(_ rawURL: String?) -> URL? {
    guard let rawURL,
          let url = URL(string: rawURL),
          let scheme = url.scheme?.lowercased(),
          scheme == "http" || scheme == "https",
          url.host != nil else { return nil }
    return url
}

func inferredPort(_ rawURL: String?) -> Int? {
    guard let url = safeWebURL(rawURL) else { return nil }
    if let port = url.port { return port }
    return url.scheme?.lowercased() == "http" ? 80 : 443
}

func stateDot(_ state: String?) -> String {
    switch state ?? "unknown" {
    case "ok": return "🟢"
    case "stopped": return "⚪️"
    case "down": return "🔴"
    default: return "🟡"
    }
}

func serviceTitle(_ service: PanelService) -> String {
    let fallback = localized("服务", "Service", "サービス")
    var title = "\(stateDot(service.state)) \(service.name ?? service.id ?? fallback)"
    if let port = service.port ?? inferredPort(service.url) {
        title += "  :\(port)"
    }
    return title
}

func groupTitle(_ group: ServiceGroup) -> String {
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

func statusSummary(_ status: PanelStatus) -> String {
    let counts = status.counts
    let warnings = (counts?.warn ?? 0) + (counts?.unknown ?? 0)
    return localized(
        "\(counts?.ok ?? 0) 正常 · \(warnings) 警告 · \(counts?.down ?? 0) 故障 · \(counts?.stopped ?? 0) 已停止",
        "\(counts?.ok ?? 0) OK · \(warnings) warnings · \(counts?.down ?? 0) down · \(counts?.stopped ?? 0) stopped",
        "\(counts?.ok ?? 0) 正常 · \(warnings) 警告 · \(counts?.down ?? 0) 障害 · \(counts?.stopped ?? 0) 停止"
        )
}

var serviceActionLabels: [String: String] {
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

func visibleActions(_ service: PanelService) -> [(id: String, title: String)] {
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

func dumpMenuSnapshot() -> Int32 {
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

