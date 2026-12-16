import AppKit
import SwiftUI

struct AppleCenterContentView: View {
    @ObservedObject var store: WorkbenchStore
    let section: AppleContainerSection

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(sectionTitle(section))
                    .font(.headline)
                Spacer()
                if store.appleBusy {
                    ProgressView().controlSize(.small)
                }
                Button {
                    store.refreshAppleCenter()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("刷新容器数据")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            Divider()

            switch section {
            case .containers:
                List(store.appleContainers, selection: $store.appleSelectedContainerID) { ct in
                    HStack(spacing: 8) {
                        Circle()
                            .fill(ct.raw_state == "running" ? Color.green : Color.gray)
                            .frame(width: 8, height: 8)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(ct.name).font(.body.weight(.medium)).lineLimit(1)
                                Spacer()
                                if let stats = store.appleStats[ct.id], let mem = stats.mem {
                                    Text(mem).font(.caption2.monospacedDigit()).foregroundStyle(.secondary)
                                }
                            }
                            Text(ct.image ?? "—")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .padding(.vertical, 3)
                    .tag(ct.id)
                }
                .listStyle(.inset)
            case .images:
                List(store.appleImages) { img in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(img.Name ?? img.id).font(.body.weight(.medium)).lineLimit(1)
                            Text(img.Digest ?? "").font(.caption2.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                        }
                        Spacer()
                        if let sz = img.Size {
                            Text(sz).font(.caption2.monospacedDigit()).foregroundStyle(.secondary)
                        }
                        Button(role: .destructive) {
                            store.removeAppleImage(ref: img.Name ?? img.id)
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                        .disabled(store.appleBusy)
                    }
                    .padding(.vertical, 3)
                }
                .listStyle(.inset)
            case .volumes:
                List(store.appleVolumes) { vol in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(vol.Name).font(.body.weight(.medium))
                            Text(vol.Driver ?? "local").font(.caption2).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            store.removeAppleVolume(name: vol.Name)
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                        .disabled(store.appleBusy)
                    }
                    .padding(.vertical, 3)
                }
                .listStyle(.inset)
            case .networks:
                List(store.appleNetworks) { net in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(net.Name).font(.body.weight(.medium))
                                if net.Builtin == true {
                                    Text("内置").font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.15)).clipShape(Capsule())
                                }
                            }
                            Text("\(net.Subnet ?? "—") · \(net.Gateway ?? "—")")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if net.Builtin != true && net.Name != "default" {
                            Button(role: .destructive) {
                                store.removeAppleNetwork(name: net.Name)
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .disabled(store.appleBusy)
                        }
                    }
                    .padding(.vertical, 3)
                }
                .listStyle(.inset)
            case .system:
                List {
                    HStack {
                        Image(systemName: "power")
                        Text(store.appleSystem?.engine_up == true ? "Apple container 引擎运行中" : "Apple container 引擎已停止")
                    }
                    HStack {
                        Image(systemName: "hammer")
                        Text(store.appleSystem?.builder?.running == true ? "Builder 运行中" : "Builder 未运行")
                    }
                }
                .listStyle(.inset)
            }
        }
        .onAppear { store.refreshAppleCenter() }
    }

    private func sectionTitle(_ sec: AppleContainerSection) -> String {
        switch sec {
        case .containers: return "Apple 容器实例"
        case .images: return "OCI 镜像"
        case .volumes: return "数据卷"
        case .networks: return "虚拟网络"
        case .system: return "引擎与存储"
        }
    }
}

struct AppleCenterDetailView: View {
    @ObservedObject var store: WorkbenchStore
    let section: AppleContainerSection

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                switch section {
                case .containers:
                    containersDetail
                case .images:
                    imagesDetail
                case .volumes:
                    volumesDetail
                case .networks:
                    networksDetail
                case .system:
                    systemDetail
                }
            }
            .padding(14)
        }
        .sheet(isPresented: $store.appleShowRunSheet) {
            VStack(alignment: .leading, spacing: 10) {
                Text("启动新的 Apple 容器").font(.headline)
                TextField("镜像引用 (例如 alpine:latest)", text: $store.appleRunImage).textFieldStyle(.roundedBorder)
                TextField("容器名 (可选)", text: $store.appleRunName).textFieldStyle(.roundedBorder)
                TextField("端口映射 (例如 8080:80，逗号分隔)", text: $store.appleRunPorts).textFieldStyle(.roundedBorder)
                TextField("挂载路径 (例如 /host:/container，逗号分隔)", text: $store.appleRunVolumes).textFieldStyle(.roundedBorder)
                HStack(spacing: 8) {
                    TextField("网络", text: $store.appleRunNetwork).textFieldStyle(.roundedBorder)
                    TextField("CPU 核数", text: $store.appleRunCpus).textFieldStyle(.roundedBorder).frame(width: 90)
                    TextField("内存 (如 512M)", text: $store.appleRunMemory).textFieldStyle(.roundedBorder).frame(width: 110)
                }
                HStack {
                    Spacer()
                    Button("取消") { store.appleShowRunSheet = false }
                    Button("创建并启动") {
                        store.runAppleContainer(
                            image: store.appleRunImage, name: store.appleRunName, ports: store.appleRunPorts,
                            volumes: store.appleRunVolumes, network: store.appleRunNetwork, cpus: store.appleRunCpus, memory: store.appleRunMemory
                        )
                        store.appleShowRunSheet = false
                        store.appleRunImage = ""
                        store.appleRunName = ""
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.appleRunImage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(18)
            .frame(width: 440)
        }
    }

    @ViewBuilder
    private var containersDetail: some View {
        HStack {
            Text("容器管理")
                .font(.title3.weight(.semibold))
            Spacer()
            Button {
                store.appleShowRunSheet = true
            } label: {
                Label("运行新容器", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
        }

        if let ct = store.selectedAppleContainer {
            let isUp = ct.raw_state == "running"
            let stats = store.appleStats[ct.id]
            GroupBox(ct.name) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        Text(ct.image ?? "—").font(.caption.monospaced()).foregroundStyle(.secondary)
                        Spacer()
                        if isUp {
                            Button("终端 Shell") { store.openContainerShellInTerminal(name: ct.id) }
                            Button("重启") { store.appleContainerAction(name: ct.id, action: "restart") }
                            Button("停止") { store.appleContainerAction(name: ct.id, action: "stop") }
                        } else {
                            Button("启动") { store.appleContainerAction(name: ct.id, action: "start") }
                                .buttonStyle(.borderedProminent)
                        }
                        Button("日志") { store.fetchAppleContainerLogs(name: ct.id) }
                        Button("Inspect") { store.inspectAppleContainer(name: ct.id) }
                        Button("删除", role: .destructive) { store.appleContainerAction(name: ct.id, action: "rm") }
                    }

                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 130), spacing: 8)], spacing: 8) {
                        statTile("状态", ct.raw_state ?? ct.state ?? "—")
                        statTile("CPU", stats?.cpu ?? (ct.cpus.map { "\($0) vCPU" } ?? "—"))
                        statTile("内存", stats?.mem ?? "—")
                        statTile("IP 地址", ct.ip ?? "—")
                        statTile("网络 I/O", stats?.net ?? "—")
                        statTile("磁盘 I/O", stats?.block ?? "—")
                    }

                    if let mounts = ct.mounts, !mounts.isEmpty {
                        Divider()
                        Text("挂载目录").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        ForEach(mounts, id: \.dst) { m in
                            Text("\(m.src) → \(m.dst)").font(.caption2.monospaced()).textSelection(.enabled)
                        }
                    }

                    if isUp {
                        Divider()
                        HStack(spacing: 8) {
                            TextField("在容器内执行 /bin/sh -c ...", text: $store.appleExecCommand)
                                .textFieldStyle(.roundedBorder)
                            Button("执行") {
                                store.execAppleContainer(name: ct.id, command: store.appleExecCommand)
                            }
                            .disabled(store.appleExecCommand.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.appleBusy)
                        }
                        if !store.appleExecOutput.isEmpty {
                            Text(store.appleExecOutput)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .background(Color(nsColor: .textBackgroundColor))
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
                .padding(6)
            }

            if !store.appleContainerLogsText.isEmpty {
                GroupBox("最近日志") {
                    Text(store.appleContainerLogsText)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(6)
                }
            }
            if !store.appleInspectJSON.isEmpty {
                GroupBox("配置 Inspect（敏感环境变量已脱敏）") {
                    Text(store.appleInspectJSON)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(6)
                }
            }
        } else {
            Text("暂无 Apple 容器，请点击右上角运行新容器。")
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var imagesDetail: some View {
        GroupBox("拉取 OCI 镜像") {
            HStack {
                TextField("镜像名，例如 docker.io/library/alpine:latest", text: $store.applePullImageRef)
                    .textFieldStyle(.roundedBorder)
                Button("拉取镜像") {
                    let target = store.applePullImageRef.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !target.isEmpty else { return }
                    store.pullAppleImage(ref: target)
                    store.applePullImageRef = ""
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.appleBusy)
                Button("清理未使用镜像", role: .destructive) {
                    store.pruneApple(kind: "images")
                }
                .disabled(store.appleBusy)
            }
            .padding(6)
        }
    }

    @ViewBuilder
    private var volumesDetail: some View {
        GroupBox("创建数据卷") {
            HStack {
                TextField("卷名称", text: $store.appleVolumeName).textFieldStyle(.roundedBorder)
                TextField("容量 (可选，如 2G)", text: $store.appleVolumeSize).textFieldStyle(.roundedBorder).frame(width: 150)
                Button("创建") {
                    let name = store.appleVolumeName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    store.createAppleVolume(name: name, size: store.appleVolumeSize)
                    store.appleVolumeName = ""
                    store.appleVolumeSize = ""
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.appleBusy)
                Button("清理未使用卷", role: .destructive) {
                    store.pruneApple(kind: "volumes")
                }
                .disabled(store.appleBusy)
            }
            .padding(6)
        }
    }

    @ViewBuilder
    private var networksDetail: some View {
        GroupBox("创建 vmnet 网络") {
            HStack {
                TextField("网络名称", text: $store.appleNetworkName).textFieldStyle(.roundedBorder)
                TextField("子网 CIDR (可选)", text: $store.appleNetworkSubnet).textFieldStyle(.roundedBorder).frame(width: 170)
                Button("创建") {
                    let name = store.appleNetworkName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    store.createAppleNetwork(name: name, subnet: store.appleNetworkSubnet)
                    store.appleNetworkName = ""
                    store.appleNetworkSubnet = ""
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.appleBusy)
                Button("清理未使用网络", role: .destructive) {
                    store.pruneApple(kind: "networks")
                }
                .disabled(store.appleBusy)
            }
            .padding(6)
        }
    }

    @ViewBuilder
    private var systemDetail: some View {
        GroupBox("Apple container 引擎与 Builder 控制") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    if let ver = store.appleSystem?.status?.server?.version {
                        Text("APIServer v\(ver)").font(.caption.monospaced())
                    }
                    Spacer()
                    Button(store.appleSystem?.engine_up == true ? "停止引擎" : "启动引擎") {
                        store.appleSystemAction(store.appleSystem?.engine_up == true ? "stop" : "start")
                    }
                    Button(store.appleSystem?.builder?.running == true ? "停止 Builder" : "启动 Builder") {
                        store.appleSystemAction(store.appleSystem?.builder?.running == true ? "builder_stop" : "builder_start")
                    }
                    Button("一键清理全部冗余", role: .destructive) {
                        store.pruneApple(kind: "system")
                    }
                }
                if let root = store.appleSystem?.status?.paths?.appRoot {
                    Text("数据目录: \(root)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
            }
            .padding(6)
        }

        if let lines = store.appleSystem?.df?.lines, !lines.isEmpty {
            GroupBox("空间占用 (system df)") {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(lines) { ln in
                        HStack {
                            Text(ln.type).font(.callout.weight(.medium))
                            Spacer()
                            Text("活跃 \(ln.active)/\(ln.total)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Text(ln.size)
                                .font(.callout.monospacedDigit().weight(.semibold))
                            Text("可回收 \(ln.reclaimable)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(6)
            }
        }
    }

    private func statTile(_ k: String, _ v: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(k).font(.caption2).foregroundStyle(.secondary)
            Text(v).font(.caption.monospacedDigit().weight(.semibold)).lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }
}
