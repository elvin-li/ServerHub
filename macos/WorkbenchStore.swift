import AppKit
import Foundation

@MainActor
final class WorkbenchStore: ObservableObject {
    @Published var status: WorkbenchStatusPayload?
    @Published var selectedFacet: WorkloadFacet = .all
    @Published var selectedGroup: String?
    @Published var selectedServiceID: String?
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

    private let panelURL: URL
    private let stateRoot: URL
    private let homeDir: URL
    private var timer: Timer?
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
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 8.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refresh(force: false)
            }
        }
    }

    func stopPolling() {
        timer?.invalidate()
        timer = nil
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
            case .launchd: if svc.kind != "launchd" { return false }
            case .appleContainer: if !svc.isAppleContainer { return false }
            case .script: if svc.kind != "script" { return false }
            case .orphan: if svc.kind != "auto" { return false }
            }
            switch stateFilter {
            case "ok": if svc.stateKey != "ok" { return false }
            case "warn": if !svc.isProblem { return false }
            case "stopped": if svc.stateKey != "stopped" { return false }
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
        return base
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
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let msg = obj?["message"] as? String
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    self.setActionMessage(msg?.isEmpty == false ? msg : "\(action) ok")
                } else {
                    self.bannerError = msg ?? "Action failed"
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
        selectedFacet = .all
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
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let msg = obj?["message"] as? String
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    self.bannerError = nil
                    self.setActionMessage("\(key) → \(value ? "ON" : "OFF")")
                } else {
                    self.bannerError = msg ?? "Toggle failed"
                }
            } catch {
                self.bannerError = error.localizedDescription
            }
            self.togglingKeys.remove(key)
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

    func openInOrchard(containerName: String?) {
        let orchardURL = URL(fileURLWithPath: "/Applications/Orchard.app")
        if let deep = URL(string: "orchard://containers/\(containerName ?? "")"),
           NSWorkspace.shared.urlForApplication(toOpen: deep) != nil {
            NSWorkspace.shared.open(deep)
        } else {
            NSWorkspace.shared.open(orchardURL)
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
