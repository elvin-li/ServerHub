import AppKit
import SwiftUI

struct WorkbenchRootView: View {
    @ObservedObject var store: WorkbenchStore

    var body: some View {
        NavigationSplitView {
            sidebar
        } content: {
            if store.selectedModelsCenter {
                modelsCenterContent
            } else if let section = store.selectedAppleSection {
                appleCenterContent(section)
            } else {
                workloadList
            }
        } detail: {
            if store.selectedModelsCenter {
                modelsCenterDetail
            } else if let section = store.selectedAppleSection {
                appleCenterDetail(section)
            } else {
                detailInspector
            }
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
                    store.openContainersWorkspace()
                } label: {
                    Image(systemName: "shippingbox")
                }
                .help("打开内置 Apple 容器管理")

                Button {
                    store.openModelsWorkspace()
                } label: {
                    Image(systemName: "cpu")
                }
                .help("打开本地模型中心")
            }
        }
        .onAppear { store.startPolling() }
        .onDisappear { store.stopPolling() }
    }

    private var sidebar: some View {
        List(selection: Binding(
            get: {
                if store.selectedModelsCenter { return "models:center" }
                if let sec = store.selectedAppleSection { return "apple:\(sec.rawValue)" }
                if let grp = store.selectedGroup { return "group:\(grp)" }
                return "facet:\(store.selectedFacet.rawValue)"
            },
            set: { newVal in
                guard let val = newVal else { return }
                if val == "models:center" {
                    store.selectedModelsCenter = true
                    store.selectedAppleSection = nil
                    store.selectedGroup = nil
                    store.refreshModelCenter(force: true)
                } else if val.hasPrefix("apple:"),
                   let sec = AppleContainerSection(rawValue: String(val.dropFirst(6))) {
                    store.selectedModelsCenter = false
                    store.selectedAppleSection = sec
                    store.selectedGroup = nil
                    store.refreshAppleCenter()
                } else if val.hasPrefix("group:") {
                    store.selectedModelsCenter = false
                    store.selectedAppleSection = nil
                    store.selectedFacet = .all
                    store.selectedGroup = String(val.dropFirst(6))
                } else if val.hasPrefix("facet:"),
                          let facet = WorkloadFacet(rawValue: String(val.dropFirst(6))) {
                    store.selectedModelsCenter = false
                    store.selectedAppleSection = nil
                    store.selectedGroup = nil
                    store.selectedFacet = facet
                }
            }
        )) {
            Section("运行视角") {
                sidebarRow("全部工作负载", icon: "square.grid.2x2", tag: "facet:all", count: store.countForFacet(.all))
                sidebarRow("需处理异常", icon: "exclamationmark.triangle", tag: "facet:problems", count: store.countForFacet(.problems), highlight: store.countForFacet(.problems) > 0)
                sidebarRow("已暂停监控", icon: "pause.circle", tag: "facet:paused", count: store.countForFacet(.paused))
                sidebarRow("禁止运行", icon: "nosign", tag: "facet:disabled", count: store.countForFacet(.disabled))
                sidebarRow("原生进程 (launchd)", icon: "gearshape.2", tag: "facet:launchd", count: store.countForFacet(.launchd))
                sidebarRow("Apple 容器", icon: "shippingbox", tag: "facet:appleContainer", count: store.countForFacet(.appleContainer))
                sidebarRow("托管脚本", icon: "terminal", tag: "facet:script", count: store.countForFacet(.script))
                sidebarRow("自动发现监听", icon: "network", tag: "facet:orphan", count: store.countForFacet(.orphan))
            }

            if let groups = store.status?.groups, !groups.isEmpty {
                Section("服务分组") {
                    ForEach(groups) { grp in
                        let rssTxt = (grp.rss_bytes ?? 0) > 0 ? shortMem(grp.rss_bytes ?? 0) : nil
                        sidebarRow(
                            grp.group,
                            icon: iconForGroup(grp.group),
                            tag: "group:\(grp.group)",
                            count: grp.services.count,
                            subBadge: rssTxt
                        )
                    }
                }
            }

            Section("容器中心") {
                sidebarRow("容器实例", icon: "shippingbox.fill", tag: "apple:containers", count: store.appleContainers.count)
                sidebarRow("OCI 镜像", icon: "opticaldisc", tag: "apple:images", count: store.appleImages.count)
                sidebarRow("数据卷", icon: "externaldrive", tag: "apple:volumes", count: store.appleVolumes.count)
                sidebarRow("虚拟网络", icon: "point.3.connected.trianglepath.dotted", tag: "apple:networks", count: store.appleNetworks.count)
                sidebarSimpleRow("引擎与存储", icon: "cpu", tag: "apple:system")
            }

            Section("模型中心") {
                sidebarRow(
                    "本地模型",
                    icon: "cpu",
                    tag: "models:center",
                    count: store.modelStatus?.models.count ?? 0,
                    subBadge: store.modelStatus?.running == true ? "运行中" : nil
                )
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
                        if let tlm = store.status?.telemetry,
                           let managedRss = tlm.managed_rss_bytes, managedRss > 0 {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("托管进程 \(shortMem(managedRss))")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    if let cpu = tlm.managed_cpu_pct {
                                        Text(String(format: "CPU %.1f%%", cpu))
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                if let grpMem = tlm.group_memory?.filter({ $0.rss_bytes > 0 }), !grpMem.isEmpty {
                                    GroupMemoryMiniBar(segments: grpMem)
                                }
                            }
                        }
                    }
                    .padding(.vertical, 3)
                    .modifier(NonSelectableRowModifier())
                }
            }
        }
        .listStyle(.sidebar)
        .navigationSplitViewColumnWidth(min: 205, ideal: 225, max: 275)
    }

    private func iconForGroup(_ group: String) -> String {
        switch group {
        case "家庭应用": return "house.fill"
        case "智能家居": return "homekit"
        case "Gravity 量化": return "chart.line.uptrend.xyaxis"
        case "AI 服务": return "brain.head.profile"
        case "网关与代理": return "network"
        case "数据与监控": return "cylinder.split.1x2"
        case "系统与调度": return "gearshape.2"
        default: return "folder"
        }
    }

    private func sidebarSimpleRow(_ title: String, icon: String, tag: String) -> some View {
        Label(title, systemImage: icon)
            .tag(tag)
    }

    private func sidebarRow(_ title: String, icon: String, tag: String, count: Int, highlight: Bool = false, subBadge: String? = nil) -> some View {
        HStack(spacing: 4) {
            Label(title, systemImage: icon)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let subBadge {
                Text(subBadge)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .fixedSize()
            }
            Text("\(count)")
                .font(.caption.monospacedDigit())
                .padding(.horizontal, 6)
                .padding(.vertical, 1)
                .background(highlight ? Color.orange.opacity(0.22) : Color.secondary.opacity(0.14))
                .foregroundStyle(highlight ? Color.orange : Color.secondary)
                .clipShape(Capsule())
                .fixedSize()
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

                HStack(spacing: 6) {
                    Image(systemName: "arrow.up.arrow.down")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Picker("排序", selection: $store.sortMode) {
                        Text("按分组").tag(WorkloadSortMode.group)
                        Text("按内存").tag(WorkloadSortMode.memory)
                        Text("按 CPU").tag(WorkloadSortMode.cpu)
                        Text("按状态").tag(WorkloadSortMode.state)
                        Text("按名称").tag(WorkloadSortMode.name)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                }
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

            if let items = store.status?.reconcile?.items, !items.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Label("检测到运行时迁移 / 残留配置 (\(items.count))", systemImage: "arrow.triangle.2.circlepath")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.blue)
                        Spacer()
                        if items.count > 1 {
                            Button("全部同步") {
                                store.applyAllReconciles(removeOldContainers: false)
                            }
                            .font(.caption2)
                            .disabled(store.reconcileBusy)
                        }
                    }
                    ForEach(items) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.summary ?? item.old_id)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                            HStack(spacing: 6) {
                                Button("同步并清理旧配置") {
                                    store.applyReconcile(item: item, removeOldContainer: false)
                                }
                                .font(.caption2)
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(store.reconcileBusy)
                                if item.container_exists == true {
                                    Button("同步并删旧容器") {
                                        store.applyReconcile(item: item, removeOldContainer: true)
                                    }
                                    .font(.caption2)
                                    .controlSize(.small)
                                    .disabled(store.reconcileBusy)
                                }
                            }
                        }
                    }
                }
                .padding(8)
                .background(Color.blue.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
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
                                if svc.isMonitorPaused {
                                    Text("暂停监控")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(isSelected ? Color.white.opacity(0.22) : Color.orange.opacity(0.16))
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(Color.orange))
                                        .clipShape(Capsule())
                                        .fixedSize()
                                } else if svc.isDisabledPolicy {
                                    Text("禁用")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(isSelected ? Color.white.opacity(0.22) : Color.red.opacity(0.14))
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(Color.red))
                                        .clipShape(Capsule())
                                        .fixedSize()
                                } else if svc.isAlwaysPolicy {
                                    Text("守护")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(isSelected ? Color.white.opacity(0.22) : Color.blue.opacity(0.12))
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(Color.blue))
                                        .clipShape(Capsule())
                                        .fixedSize()
                                }
                                if svc.migrated_from != nil {
                                    Text("已迁原生")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(isSelected ? Color.white.opacity(0.22) : Color.teal.opacity(0.14))
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(Color.teal))
                                        .clipShape(Capsule())
                                        .fixedSize()
                                } else if svc.superseded_by != nil {
                                    Text("旧配置")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(isSelected ? Color.white.opacity(0.22) : Color.secondary.opacity(0.16))
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(Color.secondary))
                                        .clipShape(Capsule())
                                        .fixedSize()
                                }
                                Spacer(minLength: 4)
                                if let rss = svc.rss_bytes ?? svc.meta?.memory, rss > 0 {
                                    Text(formatBytes(rss))
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
                                        .fixedSize()
                                        .layoutPriority(1)
                                }
                                if let cpu = svc.cpu_pct, cpu > 0 {
                                    Text(String(format: "%.1f%%", cpu))
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.82)) : AnyShapeStyle(.secondary))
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
        Divider()
        Menu("运行策略") {
            Button("持续运行（守护保活）") { store.setRunPolicy(id: svc.id, policy: "always") }
            Button("按需运行（不持续）") { store.setRunPolicy(id: svc.id, policy: "on_demand") }
            if !svc.isSelfPanel {
                Button("禁止运行（停并禁用）") { store.setRunPolicy(id: svc.id, policy: "disabled") }
            }
        }
        if svc.isMonitorPaused {
            Button("恢复监控") { store.resumeMonitoring(id: svc.id) }
        } else {
            Menu("暂停监控") {
                Button("暂停 30 分钟") { store.pauseMonitoring(id: svc.id, minutes: 30) }
                Button("暂停 2 小时") { store.pauseMonitoring(id: svc.id, minutes: 120) }
                Button("暂停 24 小时") { store.pauseMonitoring(id: svc.id, minutes: 1440) }
                Button("持续暂停（直到手动恢复）") { store.pauseMonitoring(id: svc.id, minutes: nil) }
            }
        }
        if svc.isAppleContainer {
            Divider()
            Button("终端 Shell") {
                store.openContainerShellInTerminal(name: svc.apple_container ?? svc.id)
            }
            Button("打开容器中心") {
                store.selectedAppleSection = .containers
                store.appleSelectedContainerID = svc.apple_container ?? svc.id
                store.refreshAppleCenter()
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
                        if svc.isMonitorPaused {
                            Text("监控已暂停")
                                .font(.caption2.weight(.semibold))
                                .fixedSize()
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.orange.opacity(0.16))
                                .foregroundStyle(Color.orange)
                                .clipShape(Capsule())
                        }
                        if svc.isDisabledPolicy {
                            Text("已禁止运行")
                                .font(.caption2.weight(.semibold))
                                .fixedSize()
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.red.opacity(0.15))
                                .foregroundStyle(Color.red)
                                .clipShape(Capsule())
                        } else if svc.isAlwaysPolicy {
                            Text("持续运行")
                                .font(.caption2.weight(.semibold))
                                .fixedSize()
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.blue.opacity(0.14))
                                .foregroundStyle(Color.blue)
                                .clipShape(Capsule())
                        }
                        if svc.migrated_from != nil {
                            Text("已迁至当前运行时")
                                .font(.caption2.weight(.semibold))
                                .fixedSize()
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.teal.opacity(0.15))
                                .foregroundStyle(Color.teal)
                                .clipShape(Capsule())
                        } else if svc.superseded_by != nil {
                            Text("已被新版替代")
                                .font(.caption2.weight(.semibold))
                                .fixedSize()
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.16))
                                .foregroundStyle(Color.secondary)
                                .clipShape(Capsule())
                        }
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
                    if svc.isDisabledPolicy && svc.stateKey != "ok" {
                        Button {
                            store.unlockAndStartService(id: svc.id)
                        } label: {
                            Label("解除禁用并启动", systemImage: "play.fill")
                        }
                        .fixedSize()
                        .buttonStyle(.borderedProminent)
                        .disabled(store.actionBusy || store.policyBusy)
                    } else if (svc.actions ?? []).contains("start") {
                        Button {
                            store.runAction(target: svc.id, action: "start")
                        } label: {
                            Label("启动", systemImage: "play.fill")
                        }
                        .fixedSize()
                        .buttonStyle(.borderedProminent)
                        .disabled(store.actionBusy || store.policyBusy)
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
                            store.openContainerShellInTerminal(name: svc.apple_container ?? svc.id)
                        } label: {
                            Label("Shell", systemImage: "terminal")
                        }
                        .fixedSize()

                        Button {
                            store.selectedAppleSection = .containers
                            store.appleSelectedContainerID = svc.apple_container ?? svc.id
                            store.refreshAppleCenter()
                        } label: {
                            Label("容器管理", systemImage: "shippingbox")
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
                let cpuThreadsStr: String = {
                    let c = svc.cpu_pct.map { String(format: "%.1f%%", $0) } ?? "—"
                    if let th = svc.threads, th > 0 {
                        return "\(c) · \(th)T"
                    }
                    return c
                }()
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 130), spacing: 10)], spacing: 10) {
                    kpiMetricCard(title: "运行状态", value: stateBadgeText(svc.stateKey), accent: statusColor(svc.stateKey))
                    kpiMetricCard(title: "PID", value: svc.pid.map(String.init) ?? "—")
                    kpiMetricCard(title: "常驻内存", value: formatBytes(svc.rss_bytes ?? svc.meta?.memory))
                    kpiMetricCard(title: "CPU / 线程", value: cpuThreadsStr)
                    kpiMetricCard(title: "监听端口", value: portsStr)
                        .help(portsStr)
                }
                .frame(maxWidth: .infinity)

                policyAndMonitorBox(svc)

                if let spark = svc.rss_spark, spark.count >= 2 {
                    GroupBox {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("近期内存趋势")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                let minV = spark.min() ?? 0
                                let maxV = spark.max() ?? 0
                                let curV = spark.last ?? 0
                                Text(String(format: "最低 %.1f · 当前 %.1f · 峰值 %.1f MiB", minV, curV, maxV))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            SwiftUISparkline(points: spark)
                                .frame(height: 44)
                        }
                        .padding(6)
                    }
                }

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
                                        .help([m.last_error, m.detail, m.last_run_at].compactMap { $0 }.joined(separator: " · ").isEmpty ? m.name : [m.last_error, m.detail, m.last_run_at].compactMap { $0 }.joined(separator: " · "))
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
                                let sortedKeys = toggles.values.keys.sorted { a, b in
                                    if a == "auto_heal" { return true }
                                    if b == "auto_heal" { return false }
                                    return a < b
                                }
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 195), spacing: 8)], spacing: 8) {
                                    ForEach(sortedKeys, id: \.self) { k in
                                        let on = toggles.values[k] ?? false
                                        let label = toggles.labels?[k] ?? k
                                        HStack(spacing: 8) {
                                            Text(label).font(.caption).lineLimit(1)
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
                                        .help(k)
                                    }
                                }
                                .frame(maxWidth: .infinity)
                            }

                            if let actions = probe.actions, !actions.isEmpty {
                                Divider()
                                HStack(spacing: 8) {
                                    Text("快捷操作")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    ForEach(actions) { act in
                                        Button {
                                            store.runProbeCommand(serviceID: svc.id, actionID: act.id, label: act.label)
                                        } label: {
                                            if store.runningProbeActionID == act.id {
                                                ProgressView().controlSize(.small)
                                            } else {
                                                Text(act.label)
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .disabled(store.runningProbeActionID != nil)
                                    }
                                    Spacer()
                                }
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

    @ViewBuilder
    private func policyAndMonitorBox(_ svc: WorkbenchService) -> some View {
        let curPolicy = svc.effectiveRunPolicy
        let isSelf = svc.isSelfPanel
        let hasPlist = svc.kind == "launchd" && svc.meta?.plist != nil
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("运行与监控策略", systemImage: "slider.horizontal.3")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    if store.policyBusy {
                        ProgressView().controlSize(.small)
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        policyChoiceButton(
                            title: "持续运行",
                            selected: curPolicy == "always",
                            tint: .blue,
                            disabled: store.policyBusy
                        ) {
                            store.setRunPolicy(id: svc.id, policy: "always")
                        }
                        policyChoiceButton(
                            title: "按需运行",
                            selected: curPolicy == "on_demand",
                            tint: .accentColor,
                            disabled: store.policyBusy
                        ) {
                            store.setRunPolicy(id: svc.id, policy: "on_demand")
                        }
                        policyChoiceButton(
                            title: "禁止运行",
                            selected: curPolicy == "disabled",
                            tint: .red,
                            disabled: store.policyBusy || isSelf
                        ) {
                            store.setRunPolicy(id: svc.id, policy: "disabled")
                        }
                        Spacer()
                    }
                    Text(policyDescription(curPolicy, hasPlist: hasPlist, isSelf: isSelf))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if hasPlist {
                    Divider()
                    HStack(spacing: 18) {
                        Toggle(
                            "崩溃自动拉起 (KeepAlive)",
                            isOn: Binding(
                                get: { svc.meta?.keep_alive == true },
                                set: { store.setLaunchdKeepAlive(id: svc.id, enabled: $0) }
                            )
                        )
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .disabled(store.policyBusy)

                        Toggle(
                            "开机自启 (RunAtLoad)",
                            isOn: Binding(
                                get: { svc.meta?.run_at_load == true },
                                set: { store.setLaunchdRunAtLoad(id: svc.id, enabled: $0) }
                            )
                        )
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .disabled(store.policyBusy)

                        if let iv = svc.meta?.start_interval, iv > 0 {
                            Text("定时周期 \(iv)s")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                }

                Divider()
                HStack(spacing: 10) {
                    if svc.isMonitorPaused {
                        Label(pauseSummaryText(svc), systemImage: "pause.circle.fill")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("恢复监控") {
                            store.resumeMonitoring(id: svc.id)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.policyBusy)
                    } else {
                        Label("监控开启中（异常与探针正常上报）", systemImage: "eye.fill")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Menu("暂停监控") {
                            Button("暂停 30 分钟") { store.pauseMonitoring(id: svc.id, minutes: 30) }
                            Button("暂停 2 小时") { store.pauseMonitoring(id: svc.id, minutes: 120) }
                            Button("暂停 24 小时") { store.pauseMonitoring(id: svc.id, minutes: 1440) }
                            Divider()
                            Button("持续暂停（直到手动恢复）") { store.pauseMonitoring(id: svc.id, minutes: nil) }
                        }
                        .disabled(store.policyBusy)
                    }
                }
            }
            .padding(4)
        }
    }

    private func policyChoiceButton(
        title: String,
        selected: Bool,
        tint: Color,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(selected ? .semibold : .regular))
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(selected ? tint.opacity(0.18) : Color.secondary.opacity(0.08))
                .foregroundStyle(selected ? tint : Color.primary)
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(selected ? tint.opacity(0.55) : Color.secondary.opacity(0.22), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 6))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
    }

    private func policyDescription(_ policy: String, hasPlist: Bool, isSelf: Bool) -> String {
        if isSelf {
            return "当前为 ServerHub 自身主进程：允许切换保活或暂停其他监控，禁止自禁用。"
        }
        switch policy {
        case "always":
            return hasPlist
                ? "持续运行：已写入 KeepAlive=true / RunAtLoad=true，意外退出会由 launchd 自动拉起，停止时直接标记为异常。"
                : "持续运行：纳入异常健康基线，若未在运行将立即标红告警，切换时会自动尝试启动。"
        case "disabled":
            return hasPlist
                ? "禁止运行：已执行 bootout + launchctl disable 并写入 Disabled=true，禁止手动启动且不触发异常告警。"
                : "禁止运行：已阻止通过面板启动（尝试停止当前实例），保持静默停止状态。"
        default:
            return hasPlist
                ? "按需运行：已关闭 KeepAlive 守护，进程按需启停；正常停止不会视为故障。"
                : "按需运行：允许手动启停，未启动时仅显示为已停止，不视为故障。"
        }
    }

    private func pauseSummaryText(_ svc: WorkbenchService) -> String {
        if let until = svc.monitor_paused_until {
            let rem = max(1, (until - Int(Date().timeIntervalSince1970) + 59) / 60)
            if rem >= 60 {
                let hrs = rem / 60
                let mins = rem % 60
                return mins > 0
                    ? "监控已暂停（剩余约 \(hrs) 小时 \(mins) 分钟，不触发异常告警与主动探针）"
                    : "监控已暂停（剩余约 \(hrs) 小时，不触发异常告警与主动探针）"
            }
            return "监控已暂停（剩余约 \(rem) 分钟，不触发异常告警与主动探针）"
        }
        return "监控已持续暂停（需手动恢复，期间不触发异常告警与主动探针）"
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
        return shortMem(b)
    }

    private func shortMem(_ bytes: UInt64) -> String {
        let mib = Double(bytes) / 1_048_576.0
        if mib >= 1024.0 {
            return String(format: "%.2f GiB", mib / 1024.0)
        }
        return String(format: "%.1f MiB", mib)
    }

    @ViewBuilder
    private func appleCenterContent(_ section: AppleContainerSection) -> some View {
        AppleCenterContentView(store: store, section: section)
            .navigationSplitViewColumnWidth(min: 280, ideal: 340, max: 420)
    }

    @ViewBuilder
    private func appleCenterDetail(_ section: AppleContainerSection) -> some View {
        AppleCenterDetailView(store: store, section: section)
            .navigationSplitViewColumnWidth(min: 420, ideal: 560)
    }

    @ViewBuilder
    private var modelsCenterContent: some View {
        ModelCenterContentView(store: store)
            .navigationSplitViewColumnWidth(min: 300, ideal: 360, max: 440)
    }

    @ViewBuilder
    private var modelsCenterDetail: some View {
        ModelCenterDetailView(store: store)
            .navigationSplitViewColumnWidth(min: 440, ideal: 580)
    }
}
