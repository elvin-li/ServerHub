import Foundation

enum WorkloadFacet: String, CaseIterable, Identifiable, Hashable {
    case all
    case problems
    case paused
    case disabled
    case launchd
    case appleContainer
    case script
    case orphan

    var id: String { rawValue }
}

enum WorkloadSortMode: String, CaseIterable, Identifiable, Hashable {
    case group
    case memory
    case cpu
    case state
    case name

    var id: String { rawValue }
}

enum AppleContainerSection: String, CaseIterable, Identifiable, Hashable {
    case containers
    case images
    case volumes
    case networks
    case system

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
    let detail: String?
    let last_run_at: String?

    var id: String { name }
}

struct WorkbenchProbeToggles: Decodable, Hashable {
    let values: [String: Bool]
    let labels: [String: String]?
    let writable: Bool
}

struct WorkbenchProbeAction: Decodable, Hashable, Identifiable {
    let id: String
    let label: String
    let confirm: Bool?
}

struct WorkbenchProbeResult: Decodable, Hashable {
    let ok: Bool
    let degraded: Bool
    let degraded_reason: String?
    let latency_ms: Int?
    let badges: [WorkbenchProbeBadge]?
    let modules: [WorkbenchProbeModule]?
    let toggles: WorkbenchProbeToggles?
    let actions: [WorkbenchProbeAction]?
    let summary: String?
}

struct WorkbenchServiceMeta: Decodable, Hashable {
    let plist: String?
    let working_dir: String?
    let program_args: [String]?
    let run_at_load: Bool?
    let keep_alive: Bool?
    let disabled: Bool?
    let start_interval: Int?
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
    let cpu_pct: Double?
    let threads: Int?
    let rss_spark: [Double]?
    let actions: [String]?
    let auto: Bool?
    let run_policy: String?
    let monitor_paused: Bool?
    let monitor_paused_until: Int?
    let monitor_note: String?
    let migrated_from: String?
    let superseded_by: String?
    let stale_reason: String?
    let probe: WorkbenchProbeResult?
    let meta: WorkbenchServiceMeta?

    var displayName: String { (name?.isEmpty == false ? name : nil) ?? id }
    var stateKey: String { state ?? "unknown" }
    var effectiveRunPolicy: String {
        if let rp = run_policy, !rp.isEmpty { return rp }
        if meta?.disabled == true { return "disabled" }
        if meta?.keep_alive == true { return "always" }
        return "on_demand"
    }
    var isMonitorPaused: Bool { monitor_paused == true }
    var isDisabledPolicy: Bool { effectiveRunPolicy == "disabled" }
    var isAlwaysPolicy: Bool { effectiveRunPolicy == "always" }
    var isProblem: Bool { superseded_by == nil && stale_reason == nil && !isMonitorPaused && stateKey != "ok" && stateKey != "stopped" }
    var isAppleContainer: Bool {
        (kind == "container" && backend == "apple") || (apple_container?.isEmpty == false)
    }
    var isSelfPanel: Bool {
        ["com.elvin.serverhub", "local.serverhub", "local.serverhub.panel"].contains(id)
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
    let rss_bytes: UInt64?
    let ok_count: Int?
    let total_count: Int?
    let services: [WorkbenchService]

    var id: String { group }
}

struct WorkbenchGroupMemory: Decodable, Identifiable {
    let group: String
    let rss_bytes: UInt64
    let count: Int?
    let ok_count: Int?

    var id: String { group }
}

struct WorkbenchTopMemory: Decodable, Identifiable {
    let id: String
    let name: String?
    let group: String?
    let state: String?
    let rss_bytes: UInt64
    let cpu_pct: Double?
}

struct WorkbenchTelemetry: Decodable {
    let managed_rss_bytes: UInt64?
    let managed_cpu_pct: Double?
    let active_pids: Int?
    let group_memory: [WorkbenchGroupMemory]?
    let top_memory: [WorkbenchTopMemory]?
}

struct WorkbenchCounts: Decodable {
    let ok: Int
    let warn: Int
    let down: Int
    let stopped: Int
    let unknown: Int
    let paused: Int

    private enum CodingKeys: String, CodingKey {
        case ok, warn, down, stopped, unknown, paused
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Int.self, forKey: .ok) ?? 0
        warn = try c.decodeIfPresent(Int.self, forKey: .warn) ?? 0
        down = try c.decodeIfPresent(Int.self, forKey: .down) ?? 0
        stopped = try c.decodeIfPresent(Int.self, forKey: .stopped) ?? 0
        unknown = try c.decodeIfPresent(Int.self, forKey: .unknown) ?? 0
        paused = try c.decodeIfPresent(Int.self, forKey: .paused) ?? 0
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

struct WorkbenchReconcileItem: Decodable, Identifiable, Hashable {
    let id: String
    let kind: String
    let old_id: String
    let old_name: String?
    let old_kind: String?
    let old_container: String?
    let new_id: String?
    let new_name: String?
    let new_kind: String?
    let container_exists: Bool?
    let engine_up: Bool?
    let auto_prunable: Bool?
    let summary: String?
}

struct WorkbenchReconcilePayload: Decodable {
    let count: Int?
    let items: [WorkbenchReconcileItem]?
}

struct WorkbenchStatusPayload: Decodable {
    let version: String?
    let ts: String?
    let locale: String?
    let engine_up: Bool?
    let container_engine: String?
    let counts: WorkbenchCounts?
    let system: WorkbenchSystemStats?
    let telemetry: WorkbenchTelemetry?
    let groups: [WorkbenchGroup]?
    let problems: [WorkbenchService]?
    let reconcile: WorkbenchReconcilePayload?
}

struct AppleMountItem: Decodable, Hashable {
    let src: String
    let dst: String
}

struct AppleContainerRow: Decodable, Identifiable, Hashable {
    let id: String
    let name: String
    let raw_name: String?
    let subtitle: String?
    let image: String?
    let state: String?
    let raw_state: String?
    let status: String?
    let network: String?
    let ip: String?
    let ports: String?
    let mounts: [AppleMountItem]?
    let cpus: Int?
    let memory: UInt64?
    let started_at: String?
    let created_at: String?
}

struct AppleContainerStats: Decodable, Hashable {
    let cpu: String?
    let cpu_num: Double?
    let mem: String?
    let mem_pct: String?
    let mem_used_bytes: UInt64?
    let mem_limit_bytes: UInt64?
    let net: String?
    let block: String?
    let pids: Int?
}

struct AppleContainersResponse: Decodable {
    let engine_up: Bool
    let containers: [AppleContainerRow]
    let stats: [String: AppleContainerStats]?
}

struct AppleImageRow: Decodable, Identifiable, Hashable {
    let Name: String?
    let Repository: String?
    let Tag: String?
    let Digest: String?
    let Size: String?
    let SizeBytes: UInt64?
    let CreatedAt: String?

    var id: String { Name ?? "\(Repository ?? ""):\(Tag ?? "")" }
}

struct AppleImagesResponse: Decodable {
    let engine_up: Bool?
    let images: [AppleImageRow]
}

struct AppleVolumeRow: Decodable, Identifiable, Hashable {
    let Name: String
    let Driver: String?

    var id: String { Name }
}

struct AppleVolumesResponse: Decodable {
    let engine_up: Bool?
    let volumes: [AppleVolumeRow]
}

struct AppleNetworkRow: Decodable, Identifiable, Hashable {
    let Name: String
    let Subnet: String?
    let Gateway: String?
    let Mode: String?
    let Builtin: Bool?
    let Driver: String?

    var id: String { Name }
}

struct AppleNetworksResponse: Decodable {
    let engine_up: Bool?
    let networks: [AppleNetworkRow]
}

struct AppleDfLine: Decodable, Identifiable, Hashable {
    let type: String
    let total: String
    let active: String
    let size: String
    let reclaimable: String

    var id: String { type }
}

struct AppleDfPayload: Decodable {
    let engine_up: Bool
    let lines: [AppleDfLine]
}

struct AppleBuilderStatus: Decodable {
    let running: Bool
    let raw: String?
}

struct AppleSystemInfoPayload: Decodable {
    let status: String?
    let server: AppleSystemEndpoint?
    let client: AppleSystemEndpoint?
    let paths: AppleSystemPaths?
}

struct AppleSystemEndpoint: Decodable {
    let version: String?
    let appName: String?
}

struct AppleSystemPaths: Decodable {
    let appRoot: String?
    let installRoot: String?
}

struct AppleSystemResponse: Decodable {
    let engine_up: Bool
    let status: AppleSystemInfoPayload?
    let df: AppleDfPayload?
    let builder: AppleBuilderStatus?
}

// MARK: - Local LLM Model Center (MLX-LM / Ollama)

struct ModelServiceInfo: Decodable {
    let label: String?
    let pid: Int?
    let running: Bool?
    let rss_bytes: UInt64?
    let api_label: String?
    let api_running: Bool?
}

struct LocalModelRow: Decodable, Identifiable, Hashable {
    let name: String
    let size: UInt64?
    let family: String?
    let parameter_size: String?
    let quantization: String?
    let context_length: Int?
    let capabilities: [String]?
    let modified: String?
    let format: String?
    let source: String?
    let path: String?
    let active: Bool?
    let loaded: Bool?
    let switchable: Bool?

    var id: String { name }
}

struct ResidentModelRow: Decodable, Identifiable, Hashable {
    let name: String
    let size: UInt64?
    let size_vram: UInt64?
    let context_length: Int?
    let forever: Bool?
    let expires_at: String?

    var id: String { name }
}

struct ModelPullState: Decodable {
    let running: Bool
    let model: String?
    let ok: Bool?
    let rc: Int?
    let log: String?
}

struct ModelCenterStatusPayload: Decodable {
    let ts: Int?
    let installed: Bool?
    let runtime: String?
    let active_model: String?
    let models_dir: String?
    let disk_total_bytes: UInt64?
    let hf_available: Bool?
    let reachable: Bool?
    let running: Bool?
    let url: String?
    let version: String?
    let error: String?
    let label: String?
    let service: ModelServiceInfo?
    let models: [LocalModelRow]
    let resident: [ResidentModelRow]?
    let pull: ModelPullState?
}

struct ModelTestResult: Decodable {
    let ok: Bool?
    let model: String?
    let response: String?
    let thinking: String?
    let duration_s: Double?
    let duration_ms: Int?
    let tokens_per_s: Double?
}

struct ModelChatEntry: Identifiable, Hashable {
    let id = UUID()
    let role: String
    let content: String
    let thinking: String?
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

    static func resolveContainerCLI() -> String? {
        for path in ["/opt/homebrew/bin/container", "/usr/local/bin/container"] {
            if FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    private static func runContainerLogs(name: String) -> String? {
        guard let cli = resolveContainerCLI() else { return nil }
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
