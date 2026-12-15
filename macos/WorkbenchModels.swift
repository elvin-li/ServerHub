import Foundation

enum WorkloadFacet: String, CaseIterable, Identifiable, Hashable {
    case all
    case problems
    case launchd
    case appleContainer
    case script
    case orphan

    var id: String { rawValue }
}

enum WorkbenchDetailTab: String, CaseIterable, Identifiable {
    case overview
    case logs
    case config

    var id: String { rawValue }
}

enum AnyJSONValue: Decodable, Hashable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case null

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? c.decode(Double.self) {
            self = .number(n)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else {
            self = .null
        }
    }

    var displayText: String {
        switch self {
        case .string(let s): return s
        case .bool(let b): return b ? "true" : "false"
        case .number(let n):
            if n.rounded() == n { return String(Int64(n)) }
            return String(format: "%.2f", n)
        case .null: return "—"
        }
    }

    var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }
}

struct WorkbenchLink: Decodable, Hashable, Identifiable {
    let name: String
    let url: String

    var id: String { "\(name)|\(url)" }
}

struct WorkbenchProbeBadge: Decodable, Hashable, Identifiable {
    let label: String
    let value: String

    var id: String { "\(label)|\(value)" }
}

struct WorkbenchProbeModule: Decodable, Hashable, Identifiable {
    let name: String
    let state: String?
    let enabled: Bool?
    let restarts: Int?
    let uptime_secs: Int?
    let last_error: String?

    var id: String { name }
}

struct WorkbenchProbeToggles: Decodable, Hashable {
    let values: [String: Bool]
    let writable: Bool
}

struct WorkbenchProbeResult: Decodable, Hashable {
    let ok: Bool
    let degraded: Bool
    let degraded_reason: String?
    let latency_ms: Int?
    let badges: [WorkbenchProbeBadge]?
    let modules: [WorkbenchProbeModule]?
    let toggles: WorkbenchProbeToggles?
    let summary: String?
}

struct WorkbenchServiceMeta: Decodable, Hashable {
    let plist: String?
    let working_dir: String?
    let program_args: [String]?
    let run_at_load: Bool?
    let keep_alive: Bool?
    let last_exit: Int?
    let log_files: [String]?
    let image: String?
    let cpus: Int?
    let memory: UInt64?
    let addresses: [String]?
    let networks: [String]?
}

struct WorkbenchService: Decodable, Identifiable, Hashable {
    let id: String
    let kind: String?
    let backend: String?
    let apple_container: String?
    let name: String?
    let group: String?
    let state: String?
    let detail: String?
    let url: String?
    let links: [WorkbenchLink]?
    let port: Int?
    let ports: [Int]?
    let pid: Int?
    let rss_bytes: UInt64?
    let actions: [String]?
    let auto: Bool?
    let probe: WorkbenchProbeResult?
    let meta: WorkbenchServiceMeta?

    var displayName: String { (name?.isEmpty == false ? name : nil) ?? id }
    var stateKey: String { state ?? "unknown" }
    var isProblem: Bool { stateKey != "ok" && stateKey != "stopped" }
    var isAppleContainer: Bool {
        (kind == "container" && backend == "apple") || (apple_container?.isEmpty == false)
    }

    var allLinks: [WorkbenchLink] {
        var out: [WorkbenchLink] = []
        var seen: Set<String> = []
        if let u = url, !u.isEmpty, seen.insert(u).inserted {
            out.append(WorkbenchLink(name: "Open", url: u))
        }
        for l in links ?? [] {
            if !l.url.isEmpty, seen.insert(l.url).inserted {
                out.append(l)
            }
        }
        return out
    }
}

struct WorkbenchGroup: Decodable, Identifiable {
    let group: String
    let services: [WorkbenchService]

    var id: String { group }
}

struct WorkbenchCounts: Decodable {
    let ok: Int
    let warn: Int
    let down: Int
    let stopped: Int
    let unknown: Int

    private enum CodingKeys: String, CodingKey {
        case ok, warn, down, stopped, unknown
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Int.self, forKey: .ok) ?? 0
        warn = try c.decodeIfPresent(Int.self, forKey: .warn) ?? 0
        down = try c.decodeIfPresent(Int.self, forKey: .down) ?? 0
        stopped = try c.decodeIfPresent(Int.self, forKey: .stopped) ?? 0
        unknown = try c.decodeIfPresent(Int.self, forKey: .unknown) ?? 0
    }
}

struct WorkbenchSystemStats: Decodable {
    let hostname: String?
    let os: String?
    let arch: String?
    let os_version: String?
    let cpus: Int?
    let ncpu: Int?
    let uptime_sec: UInt64?
    let uptime_hours: Double?
    let load_1: Double?
    let load1: Double?
    let load_5: Double?
    let load5: Double?
    let load_15: Double?
    let load15: Double?
    let mem_total_bytes: UInt64?
    let mem_total_gb: Double?
    let mem_used_bytes: UInt64?
    let mem_pct: Double?
    let mem_used_pct: Double?

    var effectiveCpus: Int? { cpus ?? ncpu }
    var effectiveLoad1: Double? { load_1 ?? load1 }
    var effectiveUptimeSec: UInt64? {
        if let u = uptime_sec, u > 0 { return u }
        if let h = uptime_hours, h > 0 { return UInt64(h * 3600.0) }
        return nil
    }
    var effectiveMemTotalGb: Double? {
        if let bytes = mem_total_bytes, bytes > 0 { return Double(bytes) / 1_073_741_824.0 }
        if let gb = mem_total_gb, gb > 0 { return gb }
        return nil
    }
    var effectiveMemPct: Double? { mem_pct ?? mem_used_pct }
}

struct WorkbenchStatusPayload: Decodable {
    let version: String?
    let ts: String?
    let locale: String?
    let engine_up: Bool?
    let container_engine: String?
    let counts: WorkbenchCounts?
    let system: WorkbenchSystemStats?
    let groups: [WorkbenchGroup]?
    let problems: [WorkbenchService]?
}

struct LocalInspection: Sendable {
    let plistPath: String?
    let programArgs: [String]
    let workingDir: String?
    let stdoutPath: String?
    let stderrPath: String?
    let envKeys: [String]
    let logsText: String
}

enum LocalHostInspector {
    private static let secretLineRegex = try? NSRegularExpression(
        pattern: #"token|miot_key|bind_key|hmac_seed|partner_id|password|passwd|secret|api[\s_-]?key|access[\s_-]?key|authorization|bearer|cookie|credential|private[\s_-]?key"#,
        options: [.caseInsensitive]
    )

    static func inspect(service: WorkbenchService, home: URL) -> LocalInspection {
        var plistPath = service.meta?.plist
        var programArgs = service.meta?.program_args ?? []
        var workingDir = service.meta?.working_dir
        var stdoutPath: String? = nil
        var stderrPath: String? = nil
        var envKeys: [String] = []
        var candidateLogs = service.meta?.log_files ?? []

        if plistPath == nil && service.kind == "launchd" {
            let direct = home.appendingPathComponent("Library/LaunchAgents/\(service.id).plist")
            if FileManager.default.fileExists(atPath: direct.path) {
                plistPath = direct.path
            }
        }

        if let pPath = plistPath,
           let data = try? Data(contentsOf: URL(fileURLWithPath: pPath)),
           let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
            if let args = dict["ProgramArguments"] as? [String], !args.isEmpty {
                programArgs = args
            } else if let prog = dict["Program"] as? String {
                programArgs = [prog]
            }
            if let wd = dict["WorkingDirectory"] as? String {
                workingDir = wd
            }
            if let so = dict["StandardOutPath"] as? String, !so.isEmpty, so != "/dev/null" {
                stdoutPath = so
                if !candidateLogs.contains(so) { candidateLogs.append(so) }
            }
            if let se = dict["StandardErrorPath"] as? String, !se.isEmpty, se != "/dev/null" {
                stderrPath = se
                if !candidateLogs.contains(se) { candidateLogs.append(se) }
            }
            if let env = dict["EnvironmentVariables"] as? [String: Any] {
                envKeys = env.keys.sorted()
            }
        }

        var sections: [String] = []
        if let containerName = service.apple_container, !containerName.isEmpty {
            if let out = runContainerLogs(name: containerName) {
                let clean = redactSecrets(out)
                if !clean.isEmpty {
                    sections.append("=== container: \(containerName) ===\n\(clean)")
                }
            }
        }
        for rawPath in candidateLogs {
            let expanded = expandTilde(rawPath, home: home)
            if let tail = tailFile(path: expanded, lines: 160) {
                let clean = redactSecrets(tail)
                if !clean.isEmpty {
                    sections.append("=== \(expanded) ===\n\(clean)")
                }
            }
        }

        return LocalInspection(
            plistPath: plistPath,
            programArgs: programArgs,
            workingDir: workingDir,
            stdoutPath: stdoutPath,
            stderrPath: stderrPath,
            envKeys: envKeys,
            logsText: sections.joined(separator: "\n\n")
        )
    }

    private static func runContainerLogs(name: String) -> String? {
        let cli = "/opt/homebrew/bin/container"
        guard FileManager.default.isExecutableFile(atPath: cli) else { return nil }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: cli)
        proc.arguments = ["logs", "-n", "120", name]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8)
        } catch {
            return nil
        }
    }

    private static func tailFile(path: String, lines: Int) -> String? {
        guard let fh = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? fh.close() }
        let size = fh.seekToEndOfFile()
        let cap: UInt64 = 192 * 1024
        let offset = size > cap ? size - cap : 0
        fh.seek(toFileOffset: offset)
        let data = fh.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        var rows = text.components(separatedBy: .newlines)
        if offset > 0 && !rows.isEmpty { rows.removeFirst() }
        if rows.count > lines { rows = Array(rows.suffix(lines)) }
        return rows.joined(separator: "\n")
    }

    private static func expandTilde(_ raw: String, home: URL) -> String {
        if raw.hasPrefix("~/") {
            return home.appendingPathComponent(String(raw.dropFirst(2))).path
        }
        return raw
    }

    private static func redactSecrets(_ text: String) -> String {
        guard let re = secretLineRegex else { return text }
        return text
            .components(separatedBy: .newlines)
            .map { line in
                let range = NSRange(location: 0, length: line.utf16.count)
                return re.firstMatch(in: line, range: range) != nil
                    ? "[redacted line containing secret key]"
                    : line
            }
            .joined(separator: "\n")
    }
}
