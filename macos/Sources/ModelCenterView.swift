import AppKit
import SwiftUI

struct ModelCenterContentView: View {
    @ObservedObject var store: WorkbenchStore

    private var st: ModelCenterStatusPayload? { store.modelStatus }
    private var isRunning: Bool { st?.running == true }
    private var isMLX: Bool { st?.runtime == "mlx-lm" }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Circle()
                    .fill(isRunning ? Color.green : Color.gray)
                    .frame(width: 8, height: 8)
                Text("本地模型中心")
                    .font(.headline)
                if let rt = st?.runtime, !rt.isEmpty {
                    Text(rt.uppercased())
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.14))
                        .foregroundStyle(Color.accentColor)
                        .clipShape(Capsule())
                }
                Spacer()
                if store.modelBusy {
                    ProgressView().controlSize(.small)
                }
                Button {
                    store.refreshModelCenter(force: true)
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("刷新本地模型状态")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            Divider()

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    if isRunning {
                        Button("停止服务") { store.controlModelService("stop") }
                            .disabled(store.modelBusy)
                        Button("重启") { store.controlModelService("restart") }
                            .disabled(store.modelBusy)
                    } else {
                        Button("启动服务") { store.controlModelService("start") }
                            .buttonStyle(.borderedProminent)
                            .disabled(store.modelBusy)
                    }
                    if let dir = st?.models_dir, !dir.isEmpty {
                        Button {
                            store.revealInFinder(dir)
                        } label: {
                            Image(systemName: "folder")
                        }
                        .help("在 Finder 中打开模型目录")
                    }
                    Spacer()
                    if let disk = st?.disk_total_bytes, disk > 0 {
                        Text(ByteCountFormatter.string(fromByteCount: Int64(disk), countStyle: .file))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }

                if let active = st?.active_model, !active.isEmpty {
                    HStack(spacing: 4) {
                        Text("当前活动模型:")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(active)
                            .font(.caption.monospaced().weight(.semibold))
                            .lineLimit(1)
                        Spacer()
                        if let rss = st?.service?.rss_bytes, rss > 0 {
                            Text("RSS \(ByteCountFormatter.string(fromByteCount: Int64(rss), countStyle: .memory))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color.secondary.opacity(0.05))
            Divider()

            let models = st?.models ?? []
            if models.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "cpu")
                        .font(.largeTitle)
                        .foregroundStyle(.secondary)
                    Text("未检测到本地模型")
                        .foregroundStyle(.secondary)
                    if let err = st?.error, !err.isEmpty {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(models, selection: $store.selectedModelName) { m in
                    HStack(spacing: 8) {
                        Circle()
                            .fill(m.loaded == true ? Color.green : (m.active == true ? Color.blue : Color.gray.opacity(0.5)))
                            .frame(width: 8, height: 8)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 4) {
                                Text(m.name)
                                    .font(.body.weight(.medium))
                                    .lineLimit(1)
                                if let fmt = m.format, !fmt.isEmpty {
                                    Text(fmt.uppercased())
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.14))
                                        .clipShape(Capsule())
                                }
                                if m.loaded == true {
                                    Text("常驻")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.green.opacity(0.18))
                                        .foregroundStyle(Color.green)
                                        .clipShape(Capsule())
                                } else if m.active == true {
                                    Text("活动")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.blue.opacity(0.15))
                                        .foregroundStyle(Color.blue)
                                        .clipShape(Capsule())
                                }
                            }
                            HStack(spacing: 6) {
                                if let fam = m.family, !fam.isEmpty {
                                    Text(fam)
                                }
                                if let p = m.parameter_size, !p.isEmpty {
                                    Text(p)
                                }
                                if let q = m.quantization, !q.isEmpty {
                                    Text(q)
                                }
                                Spacer()
                                if let sz = m.size, sz > 0 {
                                    Text(ByteCountFormatter.string(fromByteCount: Int64(sz), countStyle: .file))
                                        .monospacedDigit()
                                }
                            }
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 3)
                    .tag(m.name)
                }
                .listStyle(.inset)
            }

            Divider()
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    TextField(
                        isMLX ? "HF 仓库 (如 mlx-community/Qwen2.5-7B-Instruct-4bit)" : "Ollama 模型 (如 qwen2.5:7b)",
                        text: $store.modelPullInput
                    )
                    .textFieldStyle(.roundedBorder)
                    Button("下载") {
                        store.startModelPull()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.modelBusy || store.modelPullInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.modelPullLog?.running == true)
                }
                if isMLX && st?.hf_available == true {
                    Toggle("使用 hf-mirror 国内镜像加速", isOn: $store.modelPullUseMirror)
                        .font(.caption)
                }
                if let pl = store.modelPullLog, (pl.running || !(pl.log ?? "").isEmpty) {
                    HStack {
                        Text(pl.running ? "正在下载 \(pl.model ?? "")…" : (pl.ok == true ? "下载完成 \(pl.model ?? "")" : "下载结束"))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(pl.running ? Color.accentColor : (pl.ok == true ? Color.green : Color.orange))
                        Spacer()
                        Button("刷新日志") { store.pollModelPullLog() }
                            .font(.caption2)
                            .buttonStyle(.borderless)
                    }
                    if let logTxt = pl.log, !logTxt.isEmpty {
                        ScrollView {
                            Text(logTxt)
                                .font(.caption2.monospaced())
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                        }
                        .frame(maxHeight: 88)
                        .padding(6)
                        .background(Color.secondary.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                }
            }
            .padding(10)
        }
        .onAppear { store.refreshModelCenter(force: false) }
    }
}

struct ModelCenterDetailView: View {
    @ObservedObject var store: WorkbenchStore

    private var st: ModelCenterStatusPayload? { store.modelStatus }
    private var isMLX: Bool { st?.runtime == "mlx-lm" }
    private var selectedModel: LocalModelRow? {
        guard let name = store.selectedModelName else {
            return st?.models.first
        }
        return st?.models.first(where: { $0.name == name }) ?? st?.models.first
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                runtimeBanner

                if let m = selectedModel {
                    modelHeader(m)
                    modelSpecs(m)
                }

                if let res = st?.resident, !res.isEmpty {
                    residentSection(res)
                }

                if let m = selectedModel {
                    quickTestSection(m)
                    chatSection(m)
                }
            }
            .padding(16)
        }
        .alert(item: $store.modelDeleteConfirmTarget) { target in
            Alert(
                title: Text("删除本地模型 \(target.name)？"),
                message: Text("将永久移除模型文件并释放磁盘空间，此操作不可撤销。"),
                primaryButton: .destructive(Text("确认删除")) {
                    store.deleteLocalModel(name: target.name)
                },
                secondaryButton: .cancel(Text("取消"))
            )
        }
    }

    @ViewBuilder
    private var runtimeBanner: some View {
        GroupBox("运行时与 API 端点") {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Text(st?.runtime == "mlx-lm" ? "MLX-LM + 统一网关" : "Ollama 引擎")
                        .font(.callout.weight(.semibold))
                    if let ver = st?.version, !ver.isEmpty {
                        Text("v\(ver)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if let url = st?.url, !url.isEmpty {
                        Text(url)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        Button {
                            store.copyToPasteboard(url, label: "OpenAI/Ollama API 地址")
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                        .buttonStyle(.borderless)
                        .help("复制 API 基础地址")
                    }
                }
                if let svc = st?.service {
                    HStack(spacing: 12) {
                        if let lbl = svc.label, !lbl.isEmpty {
                            Text("后端: \(lbl)")
                        }
                        if let apiLbl = svc.api_label, !apiLbl.isEmpty {
                            Text("兼容层: \(apiLbl) (\(svc.api_running == true ? "UP" : "DOWN"))")
                        }
                        if let pid = svc.pid, pid > 0 {
                            Text("PID \(pid)")
                        }
                    }
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                }
            }
            .padding(4)
        }
    }

    @ViewBuilder
    private func modelHeader(_ m: LocalModelRow) -> some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(m.name)
                            .font(.title3.weight(.bold))
                        if let path = m.path, !path.isEmpty {
                            Text(path)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    Spacer()
                    HStack(spacing: 6) {
                        if m.switchable == true && m.active != true {
                            Button(st?.running == true ? "切换至此模型" : "切换并启动") {
                                store.switchLocalModel(name: m.name, start: true)
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(store.modelBusy)
                        }
                        if m.loaded == true || (isMLX && st?.running == true && m.active == true) {
                            Button("卸载内存") {
                                store.unloadLocalModel(name: m.name)
                            }
                            .disabled(store.modelBusy)
                        }
                        if let path = m.path, !path.isEmpty {
                            Button {
                                store.revealInFinder(path)
                            } label: {
                                Label("Finder", systemImage: "folder")
                            }
                        }
                        if m.active != true {
                            Button(role: .destructive) {
                                store.modelDeleteConfirmTarget = m
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                            .disabled(store.modelBusy)
                        }
                    }
                }
            }
            .padding(4)
        }
    }

    @ViewBuilder
    private func modelSpecs(_ m: LocalModelRow) -> some View {
        GroupBox("模型规格") {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 18) {
                    specItem("格式", (m.format ?? "unknown").uppercased())
                    specItem("系列", m.family ?? "—")
                    specItem("参数规模", m.parameter_size ?? "—")
                    specItem("量化", m.quantization ?? "—")
                    specItem("上下文", m.context_length.map { "\($0)" } ?? "—")
                    specItem("体积", m.size.map { ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .file) } ?? "—")
                }
                if let caps = m.capabilities, !caps.isEmpty {
                    HStack(spacing: 6) {
                        Text("能力:")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        ForEach(caps, id: \.self) { cap in
                            Text(cap)
                                .font(.caption2)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }
                }
            }
            .padding(4)
        }
    }

    private func specItem(_ k: String, _ v: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(k).font(.caption2).foregroundStyle(.secondary)
            Text(v).font(.callout.monospacedDigit().weight(.medium))
        }
    }

    @ViewBuilder
    private func residentSection(_ res: [ResidentModelRow]) -> some View {
        GroupBox("当前常驻内存") {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(res) { r in
                    HStack {
                        Text(r.name).font(.callout.monospaced().weight(.medium))
                        Spacer()
                        if let vram = r.size_vram ?? r.size, vram > 0 {
                            Text(ByteCountFormatter.string(fromByteCount: Int64(vram), countStyle: .memory))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        if let ctx = r.context_length {
                            Text("ctx \(ctx)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Button("卸载") {
                            store.unloadLocalModel(name: r.name)
                        }
                        .font(.caption)
                        .disabled(store.modelBusy)
                    }
                }
            }
            .padding(4)
        }
    }

    @ViewBuilder
    private func quickTestSection(_ m: LocalModelRow) -> some View {
        let modelID = (isMLX ? st?.active_model : nil) ?? m.name
        GroupBox("快速推理测速（当前激活: \(modelID)）") {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    TextField("输入测试 Prompt", text: $store.modelTestPrompt)
                        .textFieldStyle(.roundedBorder)
                    Picker("生成上限", selection: $store.modelTestNumPredict) {
                        Text("64 tok").tag(64)
                        Text("96 tok").tag(96)
                        Text("192 tok").tag(192)
                        Text("384 tok").tag(384)
                    }
                    .frame(width: 110)
                    Button(store.modelTestBusy ? "测速中…" : "运行测试") {
                        store.runModelTest(model: modelID)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.modelTestBusy || st?.reachable != true)
                }
                if let err = store.modelTestError {
                    Text("❌ \(err)").font(.caption).foregroundStyle(.red)
                }
                if let res = store.modelTestResult {
                    HStack(spacing: 12) {
                        if let dur = res.duration_s {
                            Text(String(format: "耗时 %.1fs", dur)).font(.caption.monospacedDigit().weight(.semibold))
                        }
                        if let tps = res.tokens_per_s, tps > 0 {
                            Text(String(format: "速度 %.1f tok/s", tps)).font(.caption.monospacedDigit().weight(.semibold)).foregroundStyle(.green)
                        }
                    }
                    if let txt = res.response, !txt.isEmpty {
                        Text(txt)
                            .font(.callout)
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    } else if let thk = res.thinking, !thk.isEmpty {
                        Text(thk)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
            .padding(4)
        }
    }

    @ViewBuilder
    private func chatSection(_ m: LocalModelRow) -> some View {
        let modelID = (isMLX ? st?.active_model : nil) ?? m.name
        GroupBox("即时对话验证") {
            VStack(alignment: .leading, spacing: 8) {
                if !store.modelChatMessages.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(store.modelChatMessages) { msg in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(msg.role == "user" ? "你" : modelID)
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(msg.role == "user" ? Color.accentColor : Color.secondary)
                                if let thk = msg.thinking, !thk.isEmpty {
                                    Text(thk)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Text(msg.content)
                                    .font(.callout)
                                    .textSelection(.enabled)
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(msg.role == "user" ? Color.accentColor.opacity(0.1) : Color.secondary.opacity(0.07))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
                HStack(spacing: 8) {
                    TextField("向 \(modelID) 发送消息…", text: $store.modelChatInput)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            if st?.reachable == true && !store.modelChatBusy {
                                store.sendModelChat(model: modelID)
                            }
                        }
                    Button(store.modelChatBusy ? "思考中…" : "发送") {
                        store.sendModelChat(model: modelID)
                    }
                    .disabled(store.modelChatBusy || st?.reachable != true || store.modelChatInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    if !store.modelChatMessages.isEmpty {
                        Button("清空") {
                            store.modelChatMessages.removeAll()
                        }
                    }
                }
            }
            .padding(4)
        }
    }
}
