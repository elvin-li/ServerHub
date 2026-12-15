import AppKit
import SwiftUI

struct WorkbenchRootView: View {
    @ObservedObject var store: WorkbenchStore

    var body: some View {
        NavigationSplitView {
            sidebar
        } content: {
            workloadList
        } detail: {
            detailInspector
        }
        .navigationSplitViewStyle(.balanced)
        .toolbar {
            ToolbarItem(placement: .status) {
                if let counts = store.status?.counts {
                    HStack(spacing: 6) {
                        HStack(spacing: 4) {
                            Circle().fill(Color.green).frame(width: 7, height: 7)
                            Text("\(counts.ok)")
                                .font(.caption.monospacedDigit().weight(.semibold))
                        }
                        if counts.warn + counts.down > 0 {
                            HStack(spacing: 4) {
                                Circle().fill(counts.down > 0 ? Color.red : Color.orange).frame(width: 7, height: 7)
                                Text("\(counts.warn + counts.down)")
                                    .font(.caption.monospacedDigit().weight(.semibold))
                            }
                            .foregroundStyle(counts.down > 0 ? Color.red : Color.orange)
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(Capsule())
                    .help("运行中 / 告警服务计数")
                }
            }
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    store.refresh(force: true)
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .disabled(store.loading)
                .keyboardShortcut("r", modifiers: .command)
                .help("刷新状态 (⌘R)")

                Button {
                    store.openWebPanel()
                } label: {
                    Image(systemName: "safari")
                }
                .keyboardShortcut("w", modifiers: [.command, .shift])
                .help("在浏览器打开 Web 面板 (⇧⌘W)")

                Button {
                    store.openInOrchard(containerName: store.selectedService?.apple_container)
                } label: {
                    Image(systemName: "shippingbox")
                }
                .help("打开 Orchard 容器管理")
            }
        }
        .onAppear { store.startPolling() }
        .onDisappear { store.stopPolling() }
    }

    private var sidebar: some View {
        List(selection: Binding(
            get: {
                if let grp = store.selectedGroup { return "group:\(grp)" }
                return "facet:\(store.selectedFacet.rawValue)"
            },
            set: { newVal in
                guard let val = newVal else { return }
                if val.hasPrefix("group:") {
                    store.selectedFacet = .all
                    store.selectedGroup = String(val.dropFirst(6))
                } else if val.hasPrefix("facet:"),
                          let facet = WorkloadFacet(rawValue: String(val.dropFirst(6))) {
                    store.selectedGroup = nil
                    store.selectedFacet = facet
                }
            }
        )) {
            Section("运行视角") {
                sidebarRow("全部工作负载", icon: "square.grid.2x2", tag: "facet:all", count: store.countForFacet(.all))
                sidebarRow("需处理异常", icon: "exclamationmark.triangle", tag: "facet:problems", count: store.countForFacet(.problems), highlight: store.countForFacet(.problems) > 0)
                sidebarRow("原生进程 (launchd)", icon: "gearshape.2", tag: "facet:launchd", count: store.countForFacet(.launchd))
                sidebarRow("Apple 容器", icon: "shippingbox", tag: "facet:appleContainer", count: store.countForFacet(.appleContainer))
                sidebarRow("托管脚本", icon: "terminal", tag: "facet:script", count: store.countForFacet(.script))
                sidebarRow("自动发现监听", icon: "network", tag: "facet:orphan", count: store.countForFacet(.orphan))
            }

            if let groups = store.status?.groups, !groups.isEmpty {
                Section("服务分组") {
                    ForEach(groups) { grp in
                        sidebarRow(
                            grp.group,
                            icon: "folder",
                            tag: "group:\(grp.group)",
                            count: grp.services.count
                        )
                    }
                }
            }

            if let sys = store.status?.system {
                Section("宿主机") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(sys.hostname ?? "Mac Server")
                                .font(.caption.weight(.semibold))
                            Spacer()
                            if let up = sys.effectiveUptimeSec, up > 0 {
                                Text("↑ \(formatDuration(Int(up)))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        if let l1 = sys.effectiveLoad1, let cpus = sys.effectiveCpus, cpus > 0 {
                            let loadRatio = min(max(l1 / Double(cpus), 0.0), 1.0)
                            hostMeterRow(
                                label: String(format: "Load %.2f / %dC", l1, cpus),
                                pctText: String(format: "%.0f%%", loadRatio * 100.0),
                                ratio: loadRatio
                            )
                        }
                        if let memPct = sys.effectiveMemPct, let gb = sys.effectiveMemTotalGb, gb > 0 {
                            let ratio = min(max(memPct / 100.0, 0.0), 1.0)
                            hostMeterRow(
                                label: String(format: "内存 %.0f GiB", gb),
                                pctText: String(format: "%.1f%%", memPct),
                                ratio: ratio
                            )
                        }
                    }
                    .padding(.vertical, 3)
                    .modifier(NonSelectableRowModifier())
                }
            }
        }
        .listStyle(.sidebar)
        .navigationSplitViewColumnWidth(min: 190, ideal: 210, max: 260)
    }

    private func sidebarRow(_ title: String, icon: String, tag: String, count: Int, highlight: Bool = false) -> some View {
        HStack {
            Label(title, systemImage: icon)
            Spacer()
            Text("\(count)")
                .font(.caption.monospacedDigit())
                .padding(.horizontal, 6)
                .padding(.vertical, 1)
                .background(highlight ? Color.orange.opacity(0.22) : Color.secondary.opacity(0.14))
                .foregroundStyle(highlight ? Color.orange : Color.secondary)
                .clipShape(Capsule())
        }
        .tag(tag)
    }

    private var workloadList: some View {
        VStack(spacing: 0) {
            VStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                        .font(.caption)
                    TextField("搜索名称 / ID / 端口...", text: $store.searchText)
                        .textFieldStyle(.plain)
                    if !store.searchText.isEmpty {
                        Button {
                            store.searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("清除搜索")
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(Color.secondary.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 7))

                Picker("状态", selection: $store.stateFilter) {
                    Text("全部").tag("all")
                    Text("运行中").tag("ok")
                    Text("告警").tag("warn")
                    Text("已停止").tag("stopped")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
            }
            .padding(10)

            if let err = store.bannerError {
                HStack {
                    Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.red)
                    Text(err).font(.caption).lineLimit(2)
                    Spacer()
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 6)
            }

            Divider()

            if store.filteredServices.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "line.3.horizontal.decrease.circle")
                        .font(.system(size: 30))
                        .foregroundStyle(.secondary)
                    Text("无匹配的工作负载")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Button("重置筛选") {
                        store.resetFilters()
                    }
                    .buttonStyle(.bordered)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(store.filteredServices, selection: Binding(
                    get: { store.selectedService?.id },
                    set: { store.selectService($0) }
                )) { svc in
                    let isSelected = store.selectedService?.id == svc.id
                    HStack(spacing: 10) {
                        ZStack {
                            if svc.stateKey == "ok" {
                                Circle()
                                    .fill(Color.green.opacity(0.2))
                                    .frame(width: 15, height: 15)
                            }
                            Circle()
                                .fill(statusColor(svc.stateKey))
                                .frame(width: 8, height: 8)
                        }
                        .frame(width: 16, height: 16)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(svc.displayName)
                                    .font(.body.weight(.medium))
                                    .lineLimit(1)
                                Spacer(minLength: 4)
                                if let rss = svc.rss_bytes ?? svc.meta?.memory, rss > 0 {
                                    Text(formatBytes(rss))
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
                                        .fixedSize()
                                        .layoutPriority(1)
                                }
                                if let p = svc.port ?? svc.ports?.first {
                                    Text(":\(p)")
                                        .font(.caption2.monospacedDigit())
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(isSelected ? Color.white.opacity(0.22) : Color.accentColor.opacity(0.12))
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
                                        .clipShape(RoundedRectangle(cornerRadius: 4))
                                        .fixedSize()
                                        .layoutPriority(1)
                                }
                                Text(kindBadge(svc))
                                    .font(.caption2)
                                    .foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
                                    .fixedSize()
                                    .layoutPriority(1)
                            }
                            if let summary = svc.probe?.summary, !summary.isEmpty {
                                Text(summary)
                                    .font(.caption)
                                    .foregroundStyle(
                                        isSelected
                                            ? AnyShapeStyle(.white.opacity(0.92))
                                            : AnyShapeStyle(svc.probe?.degraded == true ? Color(nsColor: .systemOrange) : Color.accentColor)
                                    )
                                    .lineLimit(1)
                            } else {
                                Text((svc.detail?.isEmpty == false ? svc.detail : nil) ?? svc.id)
                                    .font(.caption)
                                    .foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
                                    .lineLimit(1)
                            }
                        }
                    }
                    .padding(.vertical, 3)
                    .tag(svc.id)
                    .contextMenu {
                        serviceContextMenu(svc)
                    }
                }
                .listStyle(.inset)
            }
        }
        .navigationSplitViewColumnWidth(min: 280, ideal: 320, max: 400)
    }

    @ViewBuilder
    private func serviceContextMenu(_ svc: WorkbenchService) -> some View {
        let acts = svc.actions ?? []
        if acts.contains("start") {
            Button("启动") { store.runAction(target: svc.id, action: "start") }
        }
        if acts.contains("restart") {
            Button("重启") { store.runAction(target: svc.id, action: "restart") }
        }
        if acts.contains("stop") {
            Button("停止") { store.runAction(target: svc.id, action: "stop") }
        }
        if svc.isAppleContainer {
            Divider()
            Button("在 Orchard 中打开") {
                store.openInOrchard(containerName: svc.apple_container ?? svc.id)
            }
        }
        let links = svc.allLinks
        if !links.isEmpty {
            Divider()
            ForEach(links) { link in
                Button("打开 \(link.name)") { store.openExternalURL(link.url) }
            }
        }
    }

    @ViewBuilder
    private var detailInspector: some View {
        if let svc = store.selectedService {
            VStack(spacing: 0) {
                detailHeader(svc)
                Divider()
                TabPickerBar(selected: $store.detailTab)
                Divider()
                Group {
                    switch store.detailTab {
                    case .overview: overviewTab(svc)
                    case .logs: logsTab(svc)
                    case .config: configTab(svc)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .navigationSplitViewColumnWidth(min: 420, ideal: 520)
        } else {
            VStack(spacing: 10) {
                Image(systemName: "server.rack")
                    .font(.system(size: 36))
                    .foregroundStyle(.secondary)
                Text("从中间列表选择一个工作负载")
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationSplitViewColumnWidth(min: 420, ideal: 520)
        }
    }

    private func detailHeader(_ svc: WorkbenchService) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                Circle()
                    .fill(statusColor(svc.stateKey))
                    .frame(width: 11, height: 11)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(svc.displayName)
                            .font(.title3.weight(.semibold))
                            .lineLimit(1)
                        Text(stateBadgeText(svc.stateKey))
                            .font(.caption2.weight(.semibold))
                            .fixedSize()
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(statusColor(svc.stateKey).opacity(0.16))
                            .foregroundStyle(statusColor(svc.stateKey))
                            .clipShape(Capsule())
                    }
                    HStack(spacing: 6) {
                        Text("\(svc.id) · \(svc.group ?? "—") · \(kindBadge(svc))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Button {
                            store.copyToPasteboard(svc.id, label: "ID")
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                        .help("复制服务 ID")
                    }
                }
                Spacer(minLength: 8)
                HStack(spacing: 6) {
                    if (svc.actions ?? []).contains("start") {
                        Button {
                            store.runAction(target: svc.id, action: "start")
                        } label: {
                            Label("启动", systemImage: "play.fill")
                        }
                        .fixedSize()
                        .buttonStyle(.borderedProminent)
                        .disabled(store.actionBusy)
                    }
                    if (svc.actions ?? []).contains("restart") {
                        Button {
                            store.runAction(target: svc.id, action: "restart")
                        } label: {
                            Label("重启", systemImage: "arrow.clockwise")
                        }
                        .fixedSize()
                        .disabled(store.actionBusy)
                    }
                    if (svc.actions ?? []).contains("stop") {
                        Button {
                            store.runAction(target: svc.id, action: "stop")
                        } label: {
                            Label("停止", systemImage: "stop.fill")
                        }
                        .fixedSize()
                        .disabled(store.actionBusy)
                    }
                    if svc.isAppleContainer {
                        Button {
                            store.openInOrchard(containerName: svc.apple_container ?? svc.id)
                        } label: {
                            Label("Orchard", systemImage: "shippingbox")
                        }
                        .fixedSize()
                    }
                }
            }

            let links = svc.allLinks
            if !links.isEmpty || store.actionMessage != nil {
                HStack(spacing: 8) {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(links) { link in
                                Button {
                                    store.openExternalURL(link.url)
                                } label: {
                                    HStack(spacing: 4) {
                                        Text(link.name)
                                        Image(systemName: "arrow.up.right")
                                            .font(.caption2)
                                    }
                                    .font(.caption)
                                    .fixedSize()
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Color.accentColor.opacity(0.12))
                                    .foregroundStyle(Color.accentColor)
                                    .clipShape(Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    if let msg = store.actionMessage {
                        HStack(spacing: 4) {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.caption2)
                            Text(msg).font(.caption).lineLimit(1)
                        }
                        .fixedSize()
                        .foregroundStyle(.green)
                    }
                }
            }
        }
        .padding(14)
        .background(.regularMaterial)
    }

    private func overviewTab(_ svc: WorkbenchService) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                let portsStr = (svc.ports ?? []).map { ":\($0)" }.joined(separator: " ").ifEmpty("—")
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 135), spacing: 10)], spacing: 10) {
                    kpiMetricCard(title: "运行状态", value: stateBadgeText(svc.stateKey), accent: statusColor(svc.stateKey))
                    kpiMetricCard(title: "PID", value: svc.pid.map(String.init) ?? "—")
                    kpiMetricCard(title: "常驻内存", value: formatBytes(svc.rss_bytes ?? svc.meta?.memory))
                    kpiMetricCard(title: "监听端口", value: portsStr)
                        .help(portsStr)
                }
                .frame(maxWidth: .infinity)

                if let probe = svc.probe {
                    GroupBox {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                Label(
                                    probe.ok ? (probe.degraded ? "已降级" : "健康") : "探针不可达",
                                    systemImage: probe.ok ? (probe.degraded ? "exclamationmark.triangle.fill" : "checkmark.circle.fill") : "xmark.octagon.fill"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(probe.ok ? (probe.degraded ? Color(nsColor: .systemOrange) : .green) : .red)
                                if let reason = probe.degraded_reason {
                                    Text("(\(reason))").font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if let ms = probe.latency_ms {
                                    Text("\(ms) ms")
                                        .font(.caption.monospacedDigit().weight(.medium))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Color.secondary.opacity(0.12))
                                        .clipShape(Capsule())
                                }
                            }

                            if let badges = probe.badges, !badges.isEmpty {
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 135), spacing: 8)], spacing: 8) {
                                    ForEach(Array(badges.enumerated()), id: \.offset) { _, b in
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text(b.label).font(.caption2).foregroundStyle(.secondary)
                                            Text(b.value).font(.callout.monospacedDigit().weight(.semibold))
                                        }
                                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                                        .padding(9)
                                        .background(Color.accentColor.opacity(0.06))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 7)
                                                .stroke(Color.secondary.opacity(0.15), lineWidth: 1)
                                        )
                                        .clipShape(RoundedRectangle(cornerRadius: 7))
                                    }
                                }
                                .frame(maxWidth: .infinity)
                            }

                            if let mods = probe.modules, !mods.isEmpty {
                                Divider()
                                Text("子模块 (\(mods.count))").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 6)], spacing: 6) {
                                    ForEach(Array(mods.enumerated()), id: \.offset) { _, m in
                                        HStack(spacing: 6) {
                                            Circle()
                                                .fill(moduleDotColor(m))
                                                .frame(width: 7, height: 7)
                                            Text(m.name).font(.caption.monospaced()).lineLimit(1)
                                            Spacer(minLength: 4)
                                            if let restarts = m.restarts, restarts > 0 {
                                                Text("↻\(restarts)")
                                                    .font(.caption2.monospacedDigit())
                                                    .foregroundStyle(Color(nsColor: .systemOrange))
                                                    .fixedSize()
                                                    .layoutPriority(1)
                                            }
                                            if let up = m.uptime_secs, up > 0 {
                                                Text(formatDuration(up))
                                                    .font(.caption2.monospacedDigit())
                                                    .foregroundStyle(.secondary)
                                                    .fixedSize()
                                                    .layoutPriority(1)
                                            } else {
                                                Text(m.state ?? "unknown")
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                                    .fixedSize()
                                                    .layoutPriority(1)
                                            }
                                        }
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 5)
                                        .background(Color.secondary.opacity(0.07))
                                        .clipShape(RoundedRectangle(cornerRadius: 6))
                                        .help(m.last_error ?? m.name)
                                    }
                                }
                                .frame(maxWidth: .infinity)
                            }

                            if let toggles = probe.toggles, !toggles.values.isEmpty {
                                Divider()
                                HStack {
                                    Text(toggles.writable ? "特性开关 (实时控制)" : "特性开关 (只读预览)")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                }
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 185), spacing: 8)], spacing: 8) {
                                    ForEach(toggles.values.keys.sorted(), id: \.self) { k in
                                        let on = toggles.values[k] ?? false
                                        HStack(spacing: 8) {
                                            Text(k).font(.caption.monospaced()).lineLimit(1)
                                            Spacer()
                                            if store.togglingKeys.contains(k) {
                                                ProgressView().controlSize(.small)
                                            } else if toggles.writable {
                                                Toggle("", isOn: Binding(
                                                    get: { on },
                                                    set: { nextVal in
                                                        store.toggleProbeFeature(serviceID: svc.id, key: k, value: nextVal)
                                                    }
                                                ))
                                                .labelsHidden()
                                                .toggleStyle(.switch)
                                                .controlSize(.small)
                                            } else {
                                                Text(on ? "ON" : "OFF")
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(on ? .green : .secondary)
                                            }
                                        }
                                        .padding(.horizontal, 9)
                                        .padding(.vertical, 5)
                                        .background(Color.secondary.opacity(0.08))
                                        .clipShape(RoundedRectangle(cornerRadius: 6))
                                    }
                                }
                                .frame(maxWidth: .infinity)
                            }
                        }
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    } label: {
                        Label("声明式 HTTP 探针遥测", systemImage: "waveform.path.ecg")
                    }
                }
            }
            .padding(14)
        }
    }

    private func logsTab(_ svc: WorkbenchService) -> some View {
        let rawLines = (store.inspection?.logsText ?? "").components(separatedBy: .newlines)
        let q = store.logFilterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filteredLines = rawLines.filter { line in
            let low = line.lowercased()
            if store.logLevelFilter == "error" && !(low.contains("error") || low.contains("fatal") || low.contains("panic") || low.contains("fail")) {
                return false
            }
            if store.logLevelFilter == "warn" && !(low.contains("warn") || low.contains("error") || low.contains("fail")) {
                return false
            }
            if !q.isEmpty && !low.contains(q) {
                return false
            }
            return !line.isEmpty
        }

        return VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField("过滤日志行...", text: $store.logFilterText)
                    .textFieldStyle(.roundedBorder)
                Picker("级别", selection: $store.logLevelFilter) {
                    Text("全部").tag("all")
                    Text("告警+").tag("warn")
                    Text("错误").tag("error")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 175)
                Text("\(filteredLines.count) 行")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Button {
                    store.copyToPasteboard(filteredLines.joined(separator: "\n"), label: "日志")
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .disabled(filteredLines.isEmpty)
                .help("复制当前日志")
                Button("刷新日志") { store.inspectSelected() }
                    .disabled(store.inspectingLogs)
            }
            .padding(10)
            Divider()
            if filteredLines.isEmpty {
                VStack {
                    Spacer()
                    Text(store.inspectingLogs ? "正在读取日志..." : "暂无匹配的可读日志 (\(svc.id))")
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                ScrollView {
                    Text(attributedLogs(filteredLines))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .background(Color(nsColor: .textBackgroundColor))
            }
        }
    }

    private func configTab(_ svc: WorkbenchService) -> some View {
        let hasAnyConfig = store.inspection?.plistPath != nil
            || (store.inspection?.programArgs.isEmpty == false)
            || store.inspection?.workingDir != nil
            || (store.inspection?.envKeys.isEmpty == false)
            || svc.meta?.image != nil
        return ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if !hasAnyConfig {
                    VStack(spacing: 8) {
                        Image(systemName: "doc.text.magnifyingglass")
                            .font(.system(size: 28))
                            .foregroundStyle(.secondary)
                        Text("当前工作负载无 Plist 或容器元数据")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 40)
                }
                if let plist = store.inspection?.plistPath {
                    GroupBox("LaunchAgent Plist") {
                        HStack {
                            Text(plist).font(.caption.monospaced()).textSelection(.enabled)
                            Spacer()
                            Button("复制") { store.copyToPasteboard(plist, label: "路径") }.fixedSize()
                            Button("在 Finder 中显示") { store.revealInFinder(plist) }.fixedSize()
                        }
                        .padding(4)
                    }
                }
                if let args = store.inspection?.programArgs, !args.isEmpty {
                    let cmdText = args.joined(separator: " \\\n  ")
                    GroupBox {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(cmdText)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            HStack {
                                Spacer()
                                Button("复制命令") { store.copyToPasteboard(args.joined(separator: " "), label: "启动命令") }
                                    .fixedSize()
                            }
                        }
                        .padding(4)
                    } label: {
                        Text("启动命令 (ProgramArguments)")
                    }
                }
                if let wd = store.inspection?.workingDir {
                    GroupBox("工作目录") {
                        HStack {
                            Text(wd).font(.caption.monospaced()).textSelection(.enabled)
                            Spacer()
                            Button("终端打开") { store.openTerminal(at: wd) }.fixedSize()
                            Button("在 Finder 中显示") { store.revealInFinder(wd) }.fixedSize()
                        }
                        .padding(4)
                    }
                }
                if let envKeys = store.inspection?.envKeys, !envKeys.isEmpty {
                    GroupBox("环境变量键名（已脱敏值）") {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 130), spacing: 6)], alignment: .leading, spacing: 6) {
                            ForEach(envKeys, id: \.self) { k in
                                Text(k)
                                    .font(.caption2.monospaced())
                                    .lineLimit(1)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background(Color.secondary.opacity(0.1))
                                    .clipShape(RoundedRectangle(cornerRadius: 5))
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(4)
                    }
                }
                if let img = svc.meta?.image {
                    GroupBox("Apple 容器配置") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("镜像: \(img)")
                            if let ips = svc.meta?.addresses, !ips.isEmpty {
                                Text("IP: \(ips.joined(separator: ", "))")
                            }
                            if let cpus = svc.meta?.cpus {
                                Text("CPU 配额: \(cpus)")
                            }
                        }
                        .font(.caption.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(4)
                    }
                }
            }
            .padding(14)
        }
    }

    private func hostMeterRow(label: String, pctText: String, ratio: Double) -> some View {
        let color: Color = ratio > 0.85 ? .red : (ratio > 0.70 ? .orange : .green)
        return VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(label).font(.caption2).foregroundStyle(.secondary)
                Spacer()
                Text(pctText).font(.caption2.monospacedDigit().weight(.medium)).foregroundStyle(.secondary)
            }
            ProgressView(value: min(max(ratio, 0.0), 1.0))
                .progressViewStyle(.linear)
                .tint(color)
        }
    }

    private func kpiMetricCard(title: String, value: String, accent: Color = .primary) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption2).foregroundStyle(.secondary)
            Text(value)
                .font(.callout.monospacedDigit().weight(.semibold))
                .foregroundStyle(accent)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(Color.secondary.opacity(0.08))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color.secondary.opacity(0.12), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func stateBadgeText(_ st: String) -> String {
        switch st {
        case "ok": return "RUNNING"
        case "warn": return "DEGRADED"
        case "down": return "DOWN"
        case "stopped": return "STOPPED"
        default: return st.uppercased()
        }
    }

    private func moduleDotColor(_ m: WorkbenchProbeModule) -> Color {
        let s = (m.state ?? "").lowercased()
        if s == "error" || s == "failed" || s == "crashed" || s == "degraded" { return .red }
        if m.enabled == false || s == "disabled" || s == "stopped" || s == "idle" { return .gray }
        if s == "running" || s == "ok" { return .green }
        return .orange
    }

    private func logLineColor(_ line: String) -> Color {
        let low = line.lowercased()
        if low.contains("error") || low.contains("fatal") || low.contains("panic") || low.contains("fail") {
            return .red
        }
        if low.contains("warn") {
            return Color(nsColor: .systemOrange)
        }
        return .primary
    }

    private func attributedLogs(_ lines: [String]) -> AttributedString {
        var out = AttributedString()
        for (idx, line) in lines.enumerated() {
            var part = AttributedString(idx + 1 < lines.count ? "\(line)\n" : line)
            part.foregroundColor = logLineColor(line)
            out.append(part)
        }
        return out
    }

    private func formatDuration(_ secs: Int) -> String {
        if secs < 60 { return "\(secs)s" }
        let m = secs / 60
        if m < 60 { return "\(m)m" }
        let h = m / 60
        if h < 24 { return "\(h)h \(m % 60)m" }
        let d = h / 24
        return "\(d)d \(h % 24)h"
    }

    private func statusColor(_ st: String) -> Color {
        switch st {
        case "ok": return .green
        case "warn", "unknown": return .orange
        case "down": return .red
        default: return .gray
        }
    }

    private func kindBadge(_ svc: WorkbenchService) -> String {
        if svc.isAppleContainer { return "Apple 容器" }
        switch svc.kind ?? "" {
        case "launchd": return "launchd"
        case "script": return "脚本"
        case "auto": return "端口"
        default: return svc.kind ?? "service"
        }
    }

    private func formatBytes(_ bytes: UInt64?) -> String {
        guard let b = bytes, b > 0 else { return "—" }
        return String(format: "%.1f MiB", Double(b) / 1_048_576.0)
    }
}

private struct TabPickerBar: View {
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

private extension String {
    func ifEmpty(_ fallback: String) -> String {
        isEmpty ? fallback : self
    }
}

private struct NonSelectableRowModifier: ViewModifier {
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

    init(store: WorkbenchStore) {
        self.store = store
        let hosting = NSHostingController(rootView: WorkbenchRootView(store: store))
        let window = NSWindow(contentViewController: hosting)
        window.title = "ServerHub · 本地进程与容器工作台"
        window.toolbarStyle = .unifiedCompact
        window.setContentSize(NSSize(width: 1200, height: 780))
        window.minSize = NSSize(width: 940, height: 580)
        window.setFrameAutosaveName("ServerHubWorkbenchWindow")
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
        store.stopPolling()
        NSApp.setActivationPolicy(.accessory)
    }
}
