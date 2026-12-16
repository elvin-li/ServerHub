import AppKit
import SwiftUI

struct SwiftUISparkline: View {
    let points: [Double]

    var body: some View {
        GeometryReader { geo in
            let w = max(geo.size.width, 1)
            let h = max(geo.size.height, 1)
            let minV = points.min() ?? 0
            let maxV = points.max() ?? 0
            let span = maxV - minV
            let dx = w / CGFloat(max(points.count - 1, 1))
            let pts: [CGPoint] = points.enumerated().map { idx, val in
                let x = CGFloat(idx) * dx
                let y = span <= 1e-6 ? h * 0.5 : (h - 2) - CGFloat((val - minV) / span) * (h - 4)
                return CGPoint(x: x, y: y)
            }
            ZStack {
                Path { path in
                    guard let first = pts.first, let last = pts.last else { return }
                    path.move(to: CGPoint(x: first.x, y: h))
                    for p in pts { path.addLine(to: p) }
                    path.addLine(to: CGPoint(x: last.x, y: h))
                    path.closeSubpath()
                }
                .fill(Color.accentColor.opacity(0.14))

                Path { path in
                    guard let first = pts.first else { return }
                    path.move(to: first)
                    for p in pts.dropFirst() { path.addLine(to: p) }
                }
                .stroke(Color.accentColor, style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
            }
        }
    }
}

struct GroupMemoryMiniBar: View {
    let segments: [WorkbenchGroupMemory]
    private let palette: [Color] = [.blue, .green, .orange, .purple, .pink, .teal, .gray]

    var body: some View {
        let total = Double(segments.reduce(0) { $0 + $1.rss_bytes })
        GeometryReader { geo in
            HStack(spacing: 1.5) {
                ForEach(Array(segments.enumerated()), id: \.element.id) { idx, seg in
                    let frac = total > 0 ? max(0.03, Double(seg.rss_bytes) / total) : 0.1
                    RoundedRectangle(cornerRadius: 2)
                        .fill(palette[idx % palette.count])
                        .frame(width: max(3, geo.size.width * CGFloat(frac) - 1.5), height: 6)
                        .help("\(seg.group): \(String(format: "%.1f MiB", Double(seg.rss_bytes) / 1_048_576.0))")
                }
            }
        }
        .frame(height: 6)
    }
}

struct TabPickerBar: View {
    @Binding var selected: WorkbenchDetailTab

    var body: some View {
        HStack {
            Picker("", selection: $selected) {
                Text("概览与探针").tag(WorkbenchDetailTab.overview)
                Text("实时日志").tag(WorkbenchDetailTab.logs)
                Text("配置与 Plist").tag(WorkbenchDetailTab.config)
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(maxWidth: 320)
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}

extension String {
    func ifEmpty(_ fallback: String) -> String {
        isEmpty ? fallback : self
    }
}

struct NonSelectableRowModifier: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 14.0, *) {
            content.selectionDisabled()
        } else {
            content
        }
    }
}

@MainActor
final class WorkbenchWindowController: NSWindowController, NSWindowDelegate {
    private let store: WorkbenchStore
    var onClose: (() -> Void)?

    init(store: WorkbenchStore) {
        self.store = store
        let hosting = NSHostingController(rootView: WorkbenchRootView(store: store))
        let window = NSWindow(contentViewController: hosting)
        window.title = "ServerHub · 本地进程与容器工作台"
        window.toolbarStyle = .unifiedCompact
        window.setContentSize(NSSize(width: 1200, height: 780))
        window.minSize = NSSize(width: 940, height: 580)
        window.setFrameAutosaveName("ServerHubWorkbenchWindow")
        window.isReleasedWhenClosed = false
        window.center()
        super.init(window: window)
        window.delegate = self
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func showWorkbench() {
        NSApp.setActivationPolicy(.regular)
        store.startPolling()
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowWillClose(_ notification: Notification) {
        store.teardown()
        window?.contentViewController = nil
        window?.delegate = nil
        NSApp.setActivationPolicy(.accessory)
        onClose?()
        onClose = nil
    }
}
