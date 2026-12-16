import AppKit
import Foundation

@MainActor
final class WorkbenchStore: ObservableObject {
    @Published var status: WorkbenchStatusPayload?
    @Published var selectedFacet: WorkloadFacet = .all
    @Published var selectedGroup: String?
    @Published var selectedAppleSection: AppleContainerSection? = nil
    @Published var selectedServiceID: String?
    @Published var sortMode: WorkloadSortMode = .group
    @Published var detailTab: WorkbenchDetailTab = .overview
    @Published var searchText: String = ""
    @Published var stateFilter: String = "all"
    @Published var loading: Bool = false
    @Published var actionBusy: Bool = false
    @Published var bannerError: String?
    @Published var actionMessage: String?
    @Published var inspection: LocalInspection?
    @Published var logFilterText: String = ""
    @Published var logLevelFilter: String = "all"
    @Published var inspectingLogs: Bool = false
    @Published var togglingKeys: Set<String> = []
    @Published var runningProbeActionID: String? = nil
    @Published var policyBusy: Bool = false
    @Published var reconcileBusy: Bool = false

    // Built-in Apple container management state (replaces Orchard)
    @Published var appleEngineUp: Bool = false
    @Published var appleContainers: [AppleContainerRow] = []
    @Published var appleStats: [String: AppleContainerStats] = [:]
    @Published var appleImages: [AppleImageRow] = []
    @Published var appleVolumes: [AppleVolumeRow] = []
    @Published var appleNetworks: [AppleNetworkRow] = []
    @Published var appleSystem: AppleSystemResponse?
    @Published var appleSelectedContainerID: String?
    @Published var appleContainerLogsText: String = ""
    @Published var appleInspectJSON: String = ""
    @Published var appleExecOutput: String = ""
    @Published var appleBusy: Bool = false
    @Published var applePullImageRef: String = ""
    @Published var appleVolumeName: String = ""
    @Published var appleVolumeSize: String = ""
    @Published var appleNetworkName: String = ""
    @Published var appleNetworkSubnet: String = ""
    @Published var appleExecCommand: String = ""
    @Published var appleShowRunSheet: Bool = false
    @Published var appleRunImage: String = ""
    @Published var appleRunName: String = ""
    @Published var appleRunPorts: String = ""
    @Published var appleRunVolumes: String = ""
    @Published var appleRunNetwork: String = "serverhub-services"
    @Published var appleRunCpus: String = ""
    @Published var appleRunMemory: String = ""

    // Built-in Local Model Center state (MLX-LM / Ollama)
    @Published var selectedModelsCenter: Bool = false
    @Published var modelStatus: ModelCenterStatusPayload?
    @Published var selectedModelName: String?
    @Published var modelBusy: Bool = false
    @Published var modelPullInput: String = ""
    @Published var modelPullUseMirror: Bool = false
    @Published var modelPullLog: ModelPullState?
    @Published var modelTestPrompt: String = "用一句话介绍你当前运行的硬件和模型特性。"
    @Published var modelTestNumPredict: Int = 96
    @Published var modelTestBusy: Bool = false
    @Published var modelTestResult: ModelTestResult?
    @Published var modelTestError: String?
    @Published var modelChatInput: String = ""
    @Published var modelChatBusy: Bool = false
    @Published var modelChatMessages: [ModelChatEntry] = []
    @Published var modelDeleteConfirmTarget: LocalModelRow?

    private let panelURL: URL
    private let stateRoot: URL
    private let homeDir: URL
    private var timer: Timer?
    private var modelPullTimer: Timer?
    private var dismissActionTask: Task<Void, Never>?
    private let session: URLSession

    init(panelURL: URL, stateRoot: URL, homeDir: URL) {
        self.panelURL = panelURL
        self.stateRoot = stateRoot
        self.homeDir = homeDir
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = URLSession(configuration: cfg)
    }

    func startPolling() {
        refresh(force: false)
        refreshModelCenter(force: false)
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 8.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.refresh(force: false)
                if self.selectedAppleSection != nil {
                    self.refreshAppleCenter()
                }
                if self.selectedModelsCenter {
                    self.refreshModelCenter(force: false)
                }
            }
        }
    }

    func stopPolling() {
        timer?.invalidate()
        timer = nil
        stopModelPullPolling()
    }

    /// Release all timers, active requests, and cached payloads when the
    /// workbench window closes so menu-bar idle memory drops back to baseline.
    func teardown() {
        stopPolling()
        dismissActionTask?.cancel()
        dismissActionTask = nil
        session.invalidateAndCancel()
        status = nil
        inspection = nil
        appleContainers = []
        appleStats = [:]
        appleImages = []
        appleVolumes = []
        appleNetworks = []
        appleSystem = nil
        appleContainerLogsText = ""
        appleInspectJSON = ""
        appleExecOutput = ""
        modelStatus = nil
        modelPullLog = nil
        modelTestResult = nil
        modelChatMessages = []
    }

    var allServices: [WorkbenchService] {
        (status?.groups ?? []).flatMap(\.services)
    }

    var filteredServices: [WorkbenchService] {
        let base = allServices.filter { svc in
            if let grp = selectedGroup, svc.group != grp { return false }
            switch selectedFacet {
            case .all: break
            case .problems: if !svc.isProblem { return false }
            case .paused: if !svc.isMonitorPaused { return false }
            case .disabled: if !svc.isDisabledPolicy { return false }
            case .launchd: if svc.kind != "launchd" { return false }
            case .appleContainer: if !svc.isAppleContainer { return false }
            case .script: if svc.kind != "script" { return false }
            case .orphan: if svc.kind != "auto" { return false }
            }
            switch stateFilter {
            case "ok": if svc.stateKey != "ok" { return false }
            case "warn": if !svc.isProblem { return false }
            case "stopped": if svc.stateKey != "stopped" { return false }
            case "paused": if !svc.isMonitorPaused { return false }
            default: break
            }
            let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !q.isEmpty {
                let hay = [
                    svc.displayName,
                    svc.id,
                    svc.group ?? "",
                    svc.detail ?? "",
                    (svc.ports ?? []).map(String.init).joined(separator: " "),
                ]
                .joined(separator: " ")
                .lowercased()
                if !hay.contains(q) { return false }
            }
            return true
        }
        let groupOrder: [String: Int] = {
            var map: [String: Int] = [:]
            for (idx, grp) in (status?.groups ?? []).enumerated() {
                map[grp.group] = idx
            }
            return map
        }()
        let stateRank: [String: Int] = ["down": 0, "warn": 1, "stopped": 2, "ok": 3, "unknown": 4]
        return base.sorted { a, b in
            switch sortMode {
            case .memory:
                let ra = a.rss_bytes ?? a.meta?.memory ?? 0
                let rb = b.rss_bytes ?? b.meta?.memory ?? 0
                if ra != rb { return ra > rb }
            case .cpu:
                let ca = a.cpu_pct ?? -1
                let cb = b.cpu_pct ?? -1
                if ca != cb { return ca > cb }
            case .state:
                let sa = stateRank[a.stateKey] ?? 9
                let sb = stateRank[b.stateKey] ?? 9
                if sa != sb { return sa < sb }
            case .name:
                break
            case .group:
                let ga = groupOrder[a.group ?? ""] ?? 999
                let gb = groupOrder[b.group ?? ""] ?? 999
                if ga != gb { return ga < gb }
            }
            return a.displayName.localizedCaseInsensitiveCompare(b.displayName) == .orderedAscending
        }
    }

    var selectedService: WorkbenchService? {
        guard let id = selectedServiceID else { return filteredServices.first }
        return allServices.first(where: { $0.id == id }) ?? filteredServices.first
    }

    func countForFacet(_ facet: WorkloadFacet) -> Int {
        allServices.filter { svc in
            switch facet {
            case .all: return true
            case .problems: return svc.isProblem
            case .paused: return svc.isMonitorPaused
            case .disabled: return svc.isDisabledPolicy
            case .launchd: return svc.kind == "launchd"
            case .appleContainer: return svc.isAppleContainer
            case .script: return svc.kind == "script"
            case .orphan: return svc.kind == "auto"
            }
        }.count
    }

    func selectService(_ id: String?) {
        selectedServiceID = id
        setActionMessage(nil)
        inspectSelected()
    }

    private func setActionMessage(_ message: String?) {
        dismissActionTask?.cancel()
        actionMessage = message
        guard message != nil else { return }
        dismissActionTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled else { return }
            self?.actionMessage = nil
        }
    }

    func inspectSelected() {
        guard let svc = selectedService else {
            inspection = nil
            return
        }
        let home = self.homeDir
        inspectingLogs = true
        Task.detached(priority: .userInitiated) {
            let result = LocalHostInspector.inspect(service: svc, home: home)
            await MainActor.run { [weak self] in
                guard let self else { return }
                if self.selectedService?.id == svc.id {
                    self.inspection = result
                }
                self.inspectingLogs = false
            }
        }
    }

    func refresh(force: Bool) {
        if loading && !force { return }
        loading = true
        var comp = URLComponents(url: panelURL.appendingPathComponent("api/status"), resolvingAgainstBaseURL: false)
        if force {
            comp?.queryItems = [URLQueryItem(name: "force", value: "true")]
        }
        guard let url = comp?.url else {
            loading = false
            return
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 8
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let tok = loadLocalToken() {
            req.setValue(tok, forHTTPHeaderField: "X-ServerHub-Local-Token")
        }
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                    let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    self.bannerError = "HTTP \(code)"
                    self.loading = false
                    return
                }
                let decoded = try JSONDecoder().decode(WorkbenchStatusPayload.self, from: data)
                self.status = decoded
                self.bannerError = nil
                if self.selectedServiceID == nil {
                    self.selectedServiceID = self.filteredServices.first?.id
                    self.inspectSelected()
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.loading = false
        }
    }

    func runAction(target: String, action: String) {
        if actionBusy { return }
        actionBusy = true
        actionMessage = nil
        var req = URLRequest(url: panelURL.appendingPathComponent("api/action"))
        req.httpMethod = "POST"
        req.timeoutInterval = 45
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let tok = loadLocalToken() {
            req.setValue(tok, forHTTPHeaderField: "X-ServerHub-Local-Token")
        }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["target": target, "action": action])
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                    let msg = obj?["message"] as? String
                    self.setActionMessage(msg?.isEmpty == false ? msg : "\(action) ok")
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "Action failed")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.actionBusy = false
            self.refresh(force: true)
            self.inspectSelected()
        }
    }

    func resetFilters() {
        searchText = ""
        stateFilter = "all"
        selectedGroup = nil
        selectedAppleSection = nil
        selectedModelsCenter = false
        selectedFacet = .all
    }

    var selectedAppleContainer: AppleContainerRow? {
        if let id = appleSelectedContainerID,
           let match = appleContainers.first(where: { $0.id == id || $0.name == id }) {
            return match
        }
        return appleContainers.first
    }

    private func parseAPIErrorMessage(from data: Data, fallback: String) -> String {
        if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            if let detail = obj["detail"] as? [String: Any],
               let dmsg = detail["message"] as? String, !dmsg.isEmpty {
                return dmsg
            }
            if let msg = obj["message"] as? String, !msg.isEmpty {
                return msg
            }
            if let err = obj["error"] as? String, !err.isEmpty {
                return err
            }
        }
        return fallback
    }

    private func authorizedRequest(path: String, method: String = "GET", body: Any? = nil, timeout: TimeInterval = 30) -> URLRequest? {
        let trimmed = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: trimmed, relativeTo: panelURL)?.absoluteURL else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = timeout
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let tok = loadLocalToken() {
            req.setValue(tok, forHTTPHeaderField: "X-ServerHub-Local-Token")
        }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        return req
    }

    private func fetchDecoded<T: Decodable>(_ type: T.Type, path: String) async -> T? {
        guard let req = authorizedRequest(path: path) else { return nil }
        guard let (data, resp) = try? await session.data(for: req),
              let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            return nil
        }
        return try? JSONDecoder().decode(type, from: data)
    }

    func refreshAppleCenter() {
        Task {
            async let containersReq = fetchDecoded(AppleContainersResponse.self, path: "api/containers")
            async let imagesReq = fetchDecoded(AppleImagesResponse.self, path: "api/images")
            async let volumesReq = fetchDecoded(AppleVolumesResponse.self, path: "api/volumes")
            async let networksReq = fetchDecoded(AppleNetworksResponse.self, path: "api/networks")
            async let systemReq = fetchDecoded(AppleSystemResponse.self, path: "api/containers/apple/system")

            let (cRes, iRes, vRes, nRes, sRes) = await (
                containersReq, imagesReq, volumesReq, networksReq, systemReq
            )
            if let decoded = cRes {
                self.appleEngineUp = decoded.engine_up
                self.appleContainers = decoded.containers
                self.appleStats = decoded.stats ?? [:]
                if self.appleSelectedContainerID == nil {
                    self.appleSelectedContainerID = decoded.containers.first?.id
                }
            }
            if let decoded = iRes {
                self.appleImages = decoded.images
            }
            if let decoded = vRes {
                self.appleVolumes = decoded.volumes
            }
            if let decoded = nRes {
                self.appleNetworks = decoded.networks
            }
            if let decoded = sRes {
                self.appleSystem = decoded
            }
        }
    }

    private func postAppleJSON(path: String, body: Any, successLabel: String, timeout: TimeInterval = 45, completion: (() -> Void)? = nil) {
        if appleBusy { return }
        guard let req = authorizedRequest(path: path, method: "POST", body: body, timeout: timeout) else { return }
        appleBusy = true
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let okFlag = (obj?["ok"] as? Bool) ?? true
                let msg = obj?["message"] as? String
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode), okFlag {
                    self.bannerError = nil
                    self.setActionMessage(msg?.isEmpty == false ? msg : successLabel)
                    completion?()
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "\(successLabel) 失败")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.appleBusy = false
            self.refreshAppleCenter()
            self.refresh(force: true)
        }
    }

    func appleContainerAction(name: String, action: String) {
        guard let encoded = name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else { return }
        postAppleJSON(path: "api/containers/\(encoded)/action", body: ["action": action], successLabel: "\(name) \(action)")
    }

    func runAppleContainer(image: String, name: String, ports: String, volumes: String, network: String, cpus: String, memory: String) {
        var payload: [String: Any] = [
            "image": image.trimmingCharacters(in: .whitespacesAndNewlines),
            "ports": splitTokens(ports),
            "volumes": splitTokens(volumes),
        ]
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanName.isEmpty { payload["name"] = cleanName }
        let cleanNet = network.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanNet.isEmpty { payload["network"] = cleanNet }
        if let c = Int(cpus.trimmingCharacters(in: .whitespacesAndNewlines)), c > 0 { payload["cpus"] = c }
        let cleanMem = memory.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanMem.isEmpty { payload["memory"] = cleanMem }
        postAppleJSON(path: "api/containers/run", body: payload, successLabel: "已创建并启动容器", timeout: 120)
    }

    func execAppleContainer(name: String, command: String) {
        guard let encoded = name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let req = authorizedRequest(
                path: "api/containers/\(encoded)/exec",
                method: "POST",
                body: ["command": command, "shell": "/bin/sh"],
                timeout: 45
              ) else { return }
        appleBusy = true
        let sess = session
        Task {
            do {
                let (data, _) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                self.appleExecOutput = (obj?["output"] as? String) ?? ""
            } catch {
                self.appleExecOutput = error.localizedDescription
            }
            self.appleBusy = false
        }
    }

    func inspectAppleContainer(name: String) {
        guard let encoded = name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let req = authorizedRequest(path: "api/containers/\(encoded)/inspect", method: "GET", timeout: 12) else { return }
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                    self.appleInspectJSON = "Inspect failed (HTTP \((resp as? HTTPURLResponse)?.statusCode ?? 0))"
                    return
                }
                if let obj = try? JSONSerialization.jsonObject(with: data),
                   let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
                   let str = String(data: pretty, encoding: .utf8) {
                    self.appleInspectJSON = str
                } else {
                    self.appleInspectJSON = String(data: data, encoding: .utf8) ?? ""
                }
            } catch {
                self.appleInspectJSON = error.localizedDescription
            }
        }
    }

    func fetchAppleContainerLogs(name: String) {
        guard let encoded = name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let req = authorizedRequest(path: "api/containers/apple/logs/\(encoded)?tail=200", method: "GET", timeout: 12) else { return }
        let sess = session
        Task {
            do {
                let (data, _) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                self.appleContainerLogsText = (obj?["logs"] as? String) ?? ""
            } catch {
                self.appleContainerLogsText = error.localizedDescription
            }
        }
    }

    func pullAppleImage(ref: String) {
        postAppleJSON(path: "api/images/pull", body: ["image": ref], successLabel: "拉取镜像 \(ref)", timeout: 300)
    }

    func removeAppleImage(ref: String, force: Bool = true) {
        postAppleJSON(path: "api/images/remove", body: ["image": ref, "force": force], successLabel: "已删除镜像 \(ref)")
    }

    func createAppleVolume(name: String, size: String) {
        var body: [String: Any] = ["name": name]
        let s = size.trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.isEmpty { body["size"] = s }
        postAppleJSON(path: "api/volumes/create", body: body, successLabel: "已创建数据卷 \(name)")
    }

    func removeAppleVolume(name: String) {
        postAppleJSON(path: "api/volumes/remove", body: ["name": name, "force": false], successLabel: "已删除数据卷 \(name)")
    }

    func createAppleNetwork(name: String, subnet: String) {
        var body: [String: Any] = ["name": name]
        let s = subnet.trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.isEmpty { body["subnet"] = s }
        postAppleJSON(path: "api/networks/create", body: body, successLabel: "已创建网络 \(name)")
    }

    func removeAppleNetwork(name: String) {
        postAppleJSON(path: "api/networks/remove", body: ["name": name, "force": false], successLabel: "已删除网络 \(name)")
    }

    func pruneApple(kind: String) {
        postAppleJSON(path: "api/prune", body: ["kind": kind], successLabel: "已清理未使用资源 (\(kind))", timeout: 90)
    }

    func appleSystemAction(_ action: String) {
        postAppleJSON(path: "api/containers/apple/system", body: ["action": action], successLabel: "引擎操作: \(action)", timeout: 60)
    }

    func openContainerShellInTerminal(name: String) {
        let valid = name.range(of: #"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"#, options: .regularExpression) != nil
        guard valid else {
            bannerError = "无效的容器名称: \(name)"
            return
        }
        let cli = LocalHostInspector.resolveContainerCLI() ?? "container"
        let shellCmd = "\(cli) exec -it \(name) /bin/sh -c 'command -v bash >/dev/null && exec bash || exec sh'"
        let escaped = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "tell application \"Terminal\"\nactivate\ndo script \"\(escaped)\"\nend tell"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        do {
            try proc.run()
        } catch {
            bannerError = "无法启动 Terminal: \(error.localizedDescription)"
        }
    }

    private func splitTokens(_ raw: String) -> [String] {
        raw.components(separatedBy: CharacterSet(charactersIn: ",\n"))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    func toggleProbeFeature(serviceID: String, key: String, value: Bool) {
        if togglingKeys.contains(key) { return }
        guard let encodedID = serviceID.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else { return }
        togglingKeys.insert(key)
        setActionMessage(nil)
        var req = URLRequest(url: panelURL.appendingPathComponent("api/services/\(encodedID)/probe-action"))
        req.httpMethod = "POST"
        req.timeoutInterval = 12
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let tok = loadLocalToken() {
            req.setValue(tok, forHTTPHeaderField: "X-ServerHub-Local-Token")
        }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["action": "toggle", "key": key, "value": value])
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    self.bannerError = nil
                    self.setActionMessage("\(key) → \(value ? "ON" : "OFF")")
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "Toggle failed")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.togglingKeys.remove(key)
            self.refresh(force: true)
        }
    }

    func runProbeCommand(serviceID: String, actionID: String, label: String) {
        if runningProbeActionID != nil { return }
        guard let encodedID = serviceID.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else { return }
        runningProbeActionID = actionID
        setActionMessage(nil)
        var req = URLRequest(url: panelURL.appendingPathComponent("api/services/\(encodedID)/probe-action"))
        req.httpMethod = "POST"
        req.timeoutInterval = 12
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let tok = loadLocalToken() {
            req.setValue(tok, forHTTPHeaderField: "X-ServerHub-Local-Token")
        }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["action": "command", "id": actionID])
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let resultObj = obj?["result"] as? [String: Any]
                let msg = (resultObj?["message"] as? String) ?? (obj?["message"] as? String)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    self.bannerError = nil
                    self.setActionMessage(msg ?? "\(label) 完成")
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "\(label) 失败")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.runningProbeActionID = nil
            self.refresh(force: true)
        }
    }

    func openWebPanel() {
        openExternalURL(panelURL.absoluteString)
    }

    func copyToPasteboard(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        setActionMessage("已复制 \(label)")
    }

    func openTerminal(at path: String) {
        let dirURL = URL(fileURLWithPath: path)
        if let termURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") {
            let cfg = NSWorkspace.OpenConfiguration()
            NSWorkspace.shared.open([dirURL], withApplicationAt: termURL, configuration: cfg) { _, _ in }
        }
    }

    func openContainersWorkspace() {
        selectedModelsCenter = false
        selectedAppleSection = .containers
        selectedGroup = nil
        refreshAppleCenter()
    }

    func updateServicePolicy(
        id: String,
        runPolicy: String? = nil,
        keepAlive: Bool? = nil,
        runAtLoad: Bool? = nil,
        monitorPaused: Bool? = nil,
        pauseMinutes: Int? = nil,
        applyNow: Bool = true,
        label: String,
        completion: (() -> Void)? = nil
    ) {
        if policyBusy { return }
        guard let encoded = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else { return }
        var body: [String: Any] = ["apply_now": applyNow]
        if let rp = runPolicy { body["run_policy"] = rp }
        if let ka = keepAlive { body["keep_alive"] = ka }
        if let ral = runAtLoad { body["run_at_load"] = ral }
        if let mp = monitorPaused { body["monitor_paused"] = mp }
        if let mins = pauseMinutes { body["pause_minutes"] = mins }
        guard let req = authorizedRequest(path: "api/services/\(encoded)/policy", method: "PUT", body: body, timeout: 45) else {
            return
        }
        policyBusy = true
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let okFlag = (obj?["ok"] as? Bool) ?? true
                let warn = obj?["runtime_warning"] as? String
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode), okFlag {
                    self.bannerError = warn?.isEmpty == false ? "策略已保存，但运行时操作提示: \(warn!)" : nil
                    self.setActionMessage("\(label) 已更新")
                    completion?()
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "\(label) 更新失败")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.policyBusy = false
            self.refresh(force: true)
            self.inspectSelected()
        }
    }

    func setRunPolicy(id: String, policy: String) {
        let titleMap = [
            "always": "持续运行策略",
            "on_demand": "按需运行策略",
            "disabled": "禁止运行策略",
        ]
        updateServicePolicy(id: id, runPolicy: policy, applyNow: true, label: titleMap[policy] ?? policy)
    }

    func setLaunchdKeepAlive(id: String, enabled: Bool) {
        updateServicePolicy(
            id: id,
            runPolicy: enabled ? "always" : "on_demand",
            keepAlive: enabled,
            applyNow: false,
            label: enabled ? "启用崩溃保活 KeepAlive" : "关闭崩溃保活 KeepAlive"
        )
    }

    func setLaunchdRunAtLoad(id: String, enabled: Bool) {
        updateServicePolicy(
            id: id,
            runAtLoad: enabled,
            applyNow: false,
            label: enabled ? "启用开机自启 RunAtLoad" : "关闭开机自启 RunAtLoad"
        )
    }

    func pauseMonitoring(id: String, minutes: Int?) {
        let label = minutes.map { "暂停监控 \($0) 分钟" } ?? "持续暂停监控"
        updateServicePolicy(
            id: id,
            monitorPaused: true,
            pauseMinutes: minutes,
            applyNow: false,
            label: label
        )
    }

    func resumeMonitoring(id: String) {
        updateServicePolicy(
            id: id,
            monitorPaused: false,
            applyNow: false,
            label: "恢复监控"
        )
    }

    func unlockAndStartService(id: String) {
        updateServicePolicy(id: id, runPolicy: "on_demand", applyNow: false, label: "解除禁用") {
            self.runAction(target: id, action: "start")
        }
    }

    func applyReconcile(item: WorkbenchReconcileItem, removeOldContainer: Bool) {
        var body: [String: Any] = [
            "old_id": item.old_id,
            "remove_old_container": removeOldContainer,
        ]
        if let nid = item.new_id, !nid.isEmpty {
            body["new_id"] = nid
        }
        sendReconcile(body: body, label: "同步迁移配置")
    }

    func applyAllReconciles(removeOldContainers: Bool = false) {
        sendReconcile(body: [
            "apply_all": true,
            "remove_old_container": removeOldContainers,
        ], label: "全部同步清理")
    }

    private func sendReconcile(body: [String: Any], label: String) {
        if reconcileBusy { return }
        guard let req = authorizedRequest(path: "api/services/reconcile", method: "POST", body: body, timeout: 45) else {
            return
        }
        reconcileBusy = true
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let okFlag = (obj?["ok"] as? Bool) ?? true
                let warn = obj?["runtime_warning"] as? String
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode), okFlag {
                    self.bannerError = warn?.isEmpty == false ? "已同步，提示: \(warn!)" : nil
                    self.setActionMessage("\(label)完成")
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "\(label)失败")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.reconcileBusy = false
            self.refresh(force: true)
            self.refreshAppleCenter()
            self.inspectSelected()
        }
    }

    func openModelsWorkspace() {
        selectedAppleSection = nil
        selectedGroup = nil
        selectedModelsCenter = true
        refreshModelCenter(force: true)
    }

    func refreshModelCenter(force: Bool = false) {
        let q = force ? "api/ollama/status?force=true" : "api/ollama/status"
        guard let req = authorizedRequest(path: q, timeout: 15) else { return }
        let sess = session
        Task {
            if let (data, resp) = try? await sess.data(for: req),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let decoded = try? JSONDecoder().decode(ModelCenterStatusPayload.self, from: data) {
                self.modelStatus = decoded
                let names = decoded.models.map(\.name)
                if let sel = self.selectedModelName, names.contains(sel) {
                    // keep selection
                } else if let active = decoded.active_model, !active.isEmpty, names.contains(active) {
                    self.selectedModelName = active
                } else {
                    self.selectedModelName = names.first
                }
                if decoded.pull?.running == true && self.modelPullTimer == nil {
                    self.startModelPullPolling()
                }
            }
        }
    }

    private func postModelJSON(path: String, body: Any, successLabel: String, timeout: TimeInterval = 60, completion: (() -> Void)? = nil) {
        if modelBusy { return }
        guard let req = authorizedRequest(path: path, method: "POST", body: body, timeout: timeout) else { return }
        modelBusy = true
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let okFlag = (obj?["ok"] as? Bool) ?? true
                let msg = obj?["message"] as? String
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode), okFlag {
                    self.bannerError = nil
                    self.setActionMessage(msg?.isEmpty == false ? msg! : successLabel)
                    completion?()
                } else {
                    self.bannerError = self.parseAPIErrorMessage(from: data, fallback: "\(successLabel) 失败")
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.modelBusy = false
            self.refreshModelCenter(force: true)
            self.refresh(force: true)
        }
    }

    func controlModelService(_ action: String) {
        let labelMap = ["start": "启动模型服务", "stop": "停止模型服务", "restart": "重启模型服务"]
        postModelJSON(path: "api/ollama/service", body: ["action": action], successLabel: labelMap[action] ?? action, timeout: 45)
    }

    func switchLocalModel(name: String, start: Bool = true) {
        postModelJSON(
            path: "api/ollama/models/switch",
            body: ["model": name, "start": start],
            successLabel: "已切换至 \(name)",
            timeout: 45
        ) {
            self.selectedModelName = name
        }
    }

    func unloadLocalModel(name: String) {
        postModelJSON(path: "api/ollama/models/unload", body: ["model": name], successLabel: "已卸载 \(name)", timeout: 30)
    }

    func deleteLocalModel(name: String) {
        postModelJSON(path: "api/ollama/models/delete", body: ["model": name, "confirm": true], successLabel: "已删除 \(name)", timeout: 45) {
            if self.selectedModelName == name {
                self.selectedModelName = nil
            }
        }
    }

    func startModelPull() {
        let name = modelPullInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !modelBusy else { return }
        var payload: [String: Any] = ["model": name]
        if modelStatus?.runtime == "mlx-lm" && modelPullUseMirror {
            payload["mirror"] = "https://hf-mirror.com"
        }
        postModelJSON(path: "api/ollama/pull", body: payload, successLabel: "已启动拉取 \(name)", timeout: 30) {
            self.modelPullInput = ""
            self.startModelPullPolling()
        }
    }

    func startModelPullPolling() {
        pollModelPullLog()
        modelPullTimer?.invalidate()
        modelPullTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pollModelPullLog()
            }
        }
    }

    func stopModelPullPolling() {
        modelPullTimer?.invalidate()
        modelPullTimer = nil
    }

    func pollModelPullLog() {
        guard let req = authorizedRequest(path: "api/ollama/pull/log", timeout: 10) else { return }
        let sess = session
        Task {
            if let (data, resp) = try? await sess.data(for: req),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let decoded = try? JSONDecoder().decode(ModelPullState.self, from: data) {
                self.modelPullLog = decoded
                if !decoded.running {
                    self.stopModelPullPolling()
                    self.refreshModelCenter(force: true)
                }
            }
        }
    }

    func runModelTest(model: String) {
        let prompt = modelTestPrompt.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !prompt.isEmpty, !modelTestBusy else { return }
        guard let req = authorizedRequest(
            path: "api/ollama/test",
            method: "POST",
            body: ["model": model, "prompt": prompt, "num_predict": modelTestNumPredict],
            timeout: 120
        ) else { return }
        modelTestBusy = true
        modelTestResult = nil
        modelTestError = nil
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                   let decoded = try? JSONDecoder().decode(ModelTestResult.self, from: data) {
                    self.modelTestResult = decoded
                } else {
                    self.modelTestError = self.parseAPIErrorMessage(from: data, fallback: "推理测试失败")
                }
            } catch {
                self.modelTestError = error.localizedDescription
            }
            self.modelTestBusy = false
        }
    }

    func sendModelChat(model: String) {
        let prompt = modelChatInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !prompt.isEmpty, !modelChatBusy else { return }
        modelChatInput = ""
        modelChatMessages.append(ModelChatEntry(role: "user", content: prompt, thinking: nil))
        let history = modelChatMessages.suffix(20).map { ["role": $0.role, "content": $0.content] }
        guard let req = authorizedRequest(
            path: "api/ollama/chat",
            method: "POST",
            body: ["model": model, "messages": history, "num_predict": 256],
            timeout: 120
        ) else { return }
        modelChatBusy = true
        let sess = session
        Task {
            do {
                let (data, resp) = try await sess.data(for: req)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                   let text = String(data: data, encoding: .utf8) {
                    var contentAcc = ""
                    var thinkingAcc = ""
                    for line in text.split(separator: "\n") {
                        guard let lineData = line.data(using: .utf8),
                              let obj = (try? JSONSerialization.jsonObject(with: lineData)) as? [String: Any],
                              let msg = obj["message"] as? [String: Any] else { continue }
                        if let c = msg["content"] as? String { contentAcc += c }
                        if let t = msg["thinking"] as? String { thinkingAcc += t }
                    }
                    self.modelChatMessages.append(ModelChatEntry(
                        role: "assistant",
                        content: contentAcc.isEmpty ? "(空回复)" : contentAcc,
                        thinking: thinkingAcc.isEmpty ? nil : thinkingAcc
                    ))
                } else {
                    let err = self.parseAPIErrorMessage(from: data, fallback: "对话请求失败")
                    self.modelChatMessages.append(ModelChatEntry(role: "assistant", content: "❌ \(err)", thinking: nil))
                }
            } catch {
                self.modelChatMessages.append(ModelChatEntry(role: "assistant", content: "❌ \(error.localizedDescription)", thinking: nil))
            }
            self.modelChatBusy = false
        }
    }

    func openExternalURL(_ raw: String) {
        guard let u = URL(string: raw),
              let scheme = u.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else { return }
        NSWorkspace.shared.open(u)
    }

    func revealInFinder(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    private func loadLocalToken() -> String? {
        let path = stateRoot.appendingPathComponent("data/.local-client-token")
        return try? String(contentsOf: path, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
