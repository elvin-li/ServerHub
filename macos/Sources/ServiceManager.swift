import AppKit
import Darwin
import Foundation

enum APIRequestError: LocalizedError {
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

final class ServiceActionPayload: NSObject {
    let target: String
    let action: String
    let name: String

    init(target: String, action: String, name: String) {
        self.target = target
        self.action = action
        self.name = name
    }
}

final class ServiceManager: @unchecked Sendable {
    let uid = getuid()
    let home = FileManager.default.homeDirectoryForCurrentUser
    let appURL = Bundle.main.bundleURL
    let root: URL
    let stateRoot: URL
    let binaryURL: URL
    let isBundledRuntime: Bool
    let port: String
    private let tokenLock = NSLock()
    private var cachedLocalToken: String?
    private var cachedTokenMtime: Date?
    private static let statusBodyLimit = 512 * 1024
    private static let tokenFileLimit = 4096

    init() {
        let resources = Bundle.main.resourceURL
        let packagedRoot = resources?.appendingPathComponent("ServerHubRuntime", isDirectory: true)
        let packagedBin = packagedRoot?.appendingPathComponent("serverhub-rs")
        let hasPackagedRuntime = packagedBin.map {
            FileManager.default.isExecutableFile(atPath: $0.path)
        } ?? false
        let supportRoot = home.appendingPathComponent(
            "Library/Application Support/ServerHub",
            isDirectory: true
        )

        let existingPanel = Self.existingPanelHints(
            agentsURL: home.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        )
        if hasPackagedRuntime, let packagedRoot, let packagedBin {
            root = packagedRoot
            stateRoot = existingPanel.stateDir ?? supportRoot
            binaryURL = packagedBin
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
            let resolvedRoot = candidates.first(where: { dir in
                FileManager.default.isExecutableFile(atPath: dir.appendingPathComponent("rust/target/release/serverhub-rs").path)
                    || FileManager.default.isExecutableFile(atPath: dir.appendingPathComponent("serverhub-rs").path)
                    || FileManager.default.fileExists(atPath: dir.appendingPathComponent("static/index.html").path)
            }) ?? fallback
            root = resolvedRoot
            stateRoot = existingPanel.stateDir ?? resolvedRoot
            let devBin = resolvedRoot.appendingPathComponent("rust/target/release/serverhub-rs")
            let directBin = resolvedRoot.appendingPathComponent("serverhub-rs")
            binaryURL = FileManager.default.isExecutableFile(atPath: devBin.path) ? devBin : directBin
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
            "SERVERHUB_PORT": port,
            "SERVERHUB_HOST": "127.0.0.1",
            LauncherEnv.runtimeDirectory: root.path,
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
            if case let .success(res) = localHTTPRequest(path: "api/health", timeoutSec: 1),
               res.status == 200 {
                return true
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        return false
    }

    func ensurePanelDefinition() throws {
        guard FileManager.default.isExecutableFile(atPath: binaryURL.path) else {
            throw NSError(domain: "ServerHub", code: 1, userInfo: [NSLocalizedDescriptionKey: "ServerHub binary missing at \(binaryURL.path)"])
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
        try FileManager.default.createDirectory(at: agentsURL, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logsURL, withIntermediateDirectories: true)
        let environmentXML = runtimeEnvironment.sorted(by: { $0.key < $1.key }).map {
            "<key>\(xmlEscaped($0.key))</key><string>\(xmlEscaped($0.value))</string>"
        }.joined()
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>Label</key><string>\(Labels.panel)</string>
          <key>ProgramArguments</key><array><string>\(xmlEscaped(binaryURL.path))</string></array>
          <key>WorkingDirectory</key><string>\(xmlEscaped(root.path))</string>
          <key>EnvironmentVariables</key><dict>\(environmentXML)</dict>
          <key>RunAtLoad</key><true/>
          <key>KeepAlive</key><true/>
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

    private func localHTTPRequest(
        path: String,
        method: String = "GET",
        body: Data? = nil,
        timeoutSec: Int = 6,
        maxBytes: Int = statusBodyLimit
    ) -> Result<(status: Int, body: Data), Error> {
        guard let portNum = UInt16(port), portNum > 0 else {
            return .failure(APIRequestError.invalidResponse)
        }
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            return .failure(NSError(domain: NSPOSIXErrorDomain, code: Int(errno)))
        }
        defer { Darwin.close(fd) }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: timeoutSec, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = portNum.bigEndian
        guard "127.0.0.1".withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
            return .failure(APIRequestError.invalidResponse)
        }

        let connRC = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connRC == 0 else {
            return .failure(NSError(domain: NSPOSIXErrorDomain, code: Int(errno)))
        }

        let normalizedPath = path.hasPrefix("/") ? String(path.dropFirst()) : path
        var reqText = "\(method) /\(normalizedPath) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\nAccept: application/json\r\n"
        if let token = loadLocalToken() {
            reqText += "X-ServerHub-Local-Token: \(token)\r\n"
        }
        if let body {
            reqText += "Content-Type: application/json\r\nContent-Length: \(body.count)\r\n"
        }
        reqText += "\r\n"

        var reqBytes = Data(reqText.utf8)
        if let body { reqBytes.append(body) }

        let sendErr: Error? = reqBytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return nil }
            var sent = 0
            while sent < rawBuf.count {
                let n = Darwin.send(fd, base.advanced(by: sent), rawBuf.count - sent, 0)
                if n > 0 {
                    sent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return NSError(domain: NSPOSIXErrorDomain, code: Int(errno == 0 ? EPIPE : errno))
                }
            }
            return nil
        }
        if let sendErr {
            return .failure(sendErr)
        }

        let headerHeadroom = 16 * 1024
        let cap = maxBytes + headerHeadroom
        var rawResponse = Data()
        var chunk = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let n = chunk.withUnsafeMutableBytes { buf in
                Darwin.recv(fd, buf.baseAddress, buf.count, 0)
            }
            if n > 0 {
                if rawResponse.count + n > cap {
                    return .failure(APIRequestError.invalidResponse)
                }
                rawResponse.append(chunk, count: n)
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return .failure(NSError(domain: NSPOSIXErrorDomain, code: Int(errno)))
            }
        }

        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let sepRange = rawResponse.range(of: separator),
              let headerText = String(data: rawResponse.subdata(in: 0..<sepRange.lowerBound), encoding: .utf8)
        else {
            return .failure(APIRequestError.invalidResponse)
        }
        let headerLines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = headerLines.first else {
            return .failure(APIRequestError.invalidResponse)
        }
        let statusParts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard statusParts.count >= 2, let statusCode = Int(statusParts[1]) else {
            return .failure(APIRequestError.invalidResponse)
        }

        let isChunked = headerLines.dropFirst().contains { line in
            let low = line.lowercased()
            return low.hasPrefix("transfer-encoding:") && low.contains("chunked")
        }
        let rawBody = rawResponse.subdata(in: sepRange.upperBound..<rawResponse.count)
        let decodedBody: Data
        if isChunked {
            guard let unchunked = Self.decodeChunkedBody(rawBody, maxBytes: maxBytes) else {
                return .failure(APIRequestError.invalidResponse)
            }
            decodedBody = unchunked
        } else {
            guard rawBody.count <= maxBytes else {
                return .failure(APIRequestError.invalidResponse)
            }
            decodedBody = rawBody
        }
        return .success((statusCode, decodedBody))
    }

    private static func decodeChunkedBody(_ data: Data, maxBytes: Int) -> Data? {
        var out = Data()
        var idx = data.startIndex
        let crlf = Data([0x0D, 0x0A])
        while idx < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: idx..<data.endIndex),
                  let sizeLine = String(data: data.subdata(in: idx..<lineEnd.lowerBound), encoding: .ascii)
            else {
                return nil
            }
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard let chunkLen = Int(hexPart, radix: 16), chunkLen >= 0 else {
                return nil
            }
            idx = lineEnd.upperBound
            if chunkLen == 0 {
                return out
            }
            guard idx + chunkLen <= data.endIndex, out.count + chunkLen <= maxBytes else {
                return nil
            }
            out.append(data.subdata(in: idx..<(idx + chunkLen)))
            idx += chunkLen
            if idx + 2 <= data.endIndex && data[idx] == 0x0D && data[idx + 1] == 0x0A {
                idx += 2
            } else {
                return nil
            }
        }
        return out
    }

    func fetchHealth(_ completion: @escaping (Result<HealthSummary, Error>) -> Void) {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            switch self.localHTTPRequest(path: "api/health", timeoutSec: 4, maxBytes: 32 * 1024) {
            case let .failure(error):
                completion(.failure(error))
            case let .success((status, data)):
                guard status == 200 else {
                    let message = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])
                        .flatMap { $0["message"] as? String } ?? ""
                    completion(.failure(APIRequestError.http(status, message)))
                    return
                }
                do {
                    completion(.success(try JSONDecoder().decode(HealthSummary.self, from: data)))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    func fetchStatus(_ completion: @escaping (Result<PanelStatus, Error>) -> Void) {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            switch self.localHTTPRequest(path: "api/status", timeoutSec: 6, maxBytes: Self.statusBodyLimit) {
            case let .failure(error):
                completion(.failure(error))
            case let .success((status, data)):
                guard status == 200 else {
                    let message = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])
                        .flatMap { $0["message"] as? String } ?? ""
                    completion(.failure(APIRequestError.http(status, message)))
                    return
                }
                do {
                    completion(.success(try JSONDecoder().decode(PanelStatus.self, from: data)))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    func serviceAction(target: String, action: String, completion: @escaping (Result<ServiceActionResponse, Error>) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                let body = try JSONEncoder().encode(ServiceActionRequest(target: target, action: action))
                switch self.localHTTPRequest(path: "api/action", method: "POST", body: body, timeoutSec: 120) {
                case let .failure(error):
                    completion(.failure(error))
                case let .success((status, data)):
                    let decoded = try? JSONDecoder().decode(ServiceActionResponse.self, from: data)
                    guard (200..<300).contains(status) else {
                        completion(.failure(APIRequestError.http(status, decoded?.message ?? "")))
                        return
                    }
                    guard let decoded, let ok = decoded.ok else {
                        completion(.failure(APIRequestError.invalidResponse))
                        return
                    }
                    guard ok else {
                        completion(.failure(APIRequestError.http(status, decoded.message ?? "")))
                        return
                    }
                    completion(.success(decoded))
                }
            } catch {
                completion(.failure(error))
            }
        }
    }
}

