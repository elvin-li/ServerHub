# ServerHub v4.3.2

[English](README.md) | **简体中文**

专为 **macOS 与 Apple Silicon（M 系列芯片）** 打造的轻量级、低磁盘磨损家庭服务器管理面板 —— 融合 **Unraid** 的存储/共享信息架构、macOS **活动监视器**级硬件遥测、**Apple Container / OrbStack** 双容器引擎管理、原生 **LaunchAgent / Homebrew / Metal GPU** 服务编排，以及零第三方加密依赖的内置安全体系。

**默认监听：** `127.0.0.1:8086`（仅本机回环）。如需局域网访问可设置 `SERVERHUB_HOST=0.0.0.0`。首次初始化完成后强制要求登录认证；请勿将 `8086` 端口直接裸露于公网，建议置于 **Cloudflare Tunnel**、**WireGuard** 或支持 TLS 与身份校验的反向代理之后。

---

## 界面预览

> 以下截图均由真实构建的 Vue 3 前端渲染，数据 **100% 为虚构演示数据**，不包含任何真实主机名、IP、账号、密钥、磁盘序列号或个人路径。

### 系统总览 —— macOS 暗色主题（`简体中文`）

![ServerHub 系统总览（macOS 暗色主题 · 简体中文）](docs/screenshots/dashboard-zh-dark.png)

### 系统总览 —— macOS 浅色主题（`English`）

![ServerHub 系统总览（macOS 浅色主题 · 英文）](docs/screenshots/dashboard-demo.png)

### Apple Container 原生容器引擎与 XiaomiHub 中枢管理

![ServerHub Apple Container 与 XiaomiHub 中枢管理](docs/screenshots/containers-demo.png)

### 文件共享、目录 ACL 权限与 Time Machine 备份配额

![ServerHub SMB 共享与时间机器配额管理](docs/screenshots/shares-demo.png)

### 一键应用商店（macOS 原生加速与容器双形态模板）

![ServerHub 50 款内置模板应用商店](docs/screenshots/apps-demo.png)

---

## 核心特性一览

| 模块 | 核心能力 | 详细文档 |
|---|---|---|
| **仪表盘与遥测** | 仿 macOS 活动监视器双联 **CPU + Apple GPU** 实时曲线、统一内存分层（App / 联动 Wired / 压缩 / 缓存文件）、**NVMe SMART** 寿命磨损与温度监控、UPS 状态胶囊、本地大模型状态胶囊，以及 **1 小时至 1 年** 分层历史曲线（`90s / 5m / 1h`） | [docs/metrics.md](docs/metrics.md) |
| **存储与存储池** | 物理磁盘识别、带设备身份防误操作校验的格式化/挂载/推出、**SMART 自检计划**、**AppleRAID** 阵列、**JBOD 联合存储池**容量规划、**APFS 快照管理**与目录空间占用分析 | — |
| **文件共享与时间机器** | 原生 macOS **SMB 共享**增删改查（访客、只读、强制加密）、**Time Machine 网络备份目标与单共享 GB 配额限制**、按用户文件系统 **ACL** 权限精细控制、**NFS** 导出、屏幕共享/SSH 系统开关 | [docs/time-machine.md](docs/time-machine.md) |
| **容器与应用商店** | 原生支持 **Apple `container`**（Virtualization.framework 轻量微虚拟机）与 **OrbStack / Docker** 双引擎切换、**空闲 `buildkit` 构建虚拟机自动熄火回收**、**XiaomiHub** 中枢网关角色/心跳/镜像重建管理、Dockge 风格 **Compose 编辑器**、**50 款内置一键模板**（含原生 Homebrew/GPU 应用与容器栈）及 SHA-256 校验远程模板源 | [docs/app-catalog.md](docs/app-catalog.md) |
| **全栈服务纳管** | 自动发现 `launchd`、Homebrew、容器、UTM/Orb 虚拟机与监听端口；支持一键**纳管（Adopt）**、日志流查看、全原生无容器 **Immich（Metal/ANE + VideoToolbox 硬编）** 深度体检与 **PhotosHub** 桥接管理 | [docs/app-catalog.md](docs/app-catalog.md) |
| **本地大模型与面板助手** | 内置 **Ollama / `mlx-lm`** 本地模型管理、流式对话测速台，以及支持中/英/日三语的面板内 **「助手 / 解释本页」** 智能运维副驾 | — |
| **网络、网关与内网穿透** | 网卡优先级、DHCP/静态 IP、**虚拟 IP 别名自动绑定**、**有线/Wi-Fi 自动故障切换与节电**、**WireGuard** 节点管理（QR/配置导出、`pf` 转发自愈、`wstunnel` WebSocket 混淆）、**Cloudflare Tunnel**、**Nginx** 网关与 **本机站点自动发现（`/sites`）** | — |
| **计划任务与外置备份** | 内置 **Cron 计划任务**（Shell、`rsync`、Compose 栈备份、APFS 快照）、**`rsync` 试运行（Dry-run）预览**、崩溃自恢复的容器栈冷备、优先落外置盘（零内置 SSD 磨损）的 PostgreSQL 17/18 与配置归档 | [docs/scheduler-and-backups.md](docs/scheduler-and-backups.md) |
| **UPS 断电安全保护** | 原生 USB UPS 监控（`pmset`）、市电断开/低电量告警，以及位于 macOS 强行关机阈值之上的**双层安全关机策略**（按序优雅停服 + 演练模式 + 来电自动恢复） | [docs/ups.md](docs/ups.md) |
| **多渠道告警通知** | 支持 **SMTP、ntfy、Telegram、Discord、Slack、通用 Webhook 与 Home Assistant**，可按渠道独立配置告警级别与连通性测试，全程脱敏存储凭据 | [docs/notifications.md](docs/notifications.md) |
| **多用户与安全审计** | 首次启动强制 Setup Token 绑定、**管理员 / 成员（Member）分权**（成员仅见授权服务与个人安全页）、**TOTP 两步验证 + 恢复码**、**SHA-256 哈希 API Key**、只读追加认证审计日志、SSRF 与 WebSocket Origin 严格防护 | [docs/authentication.md](docs/authentication.md) |
| **运维工具与菜单栏** | 审计级 Web 终端（宿主机 PTY + 容器终端，`xterm.js` 按需懒加载）、一键脱敏诊断包导出、系统日志检索、LaunchAgent 检查器、原生 Swift 菜单栏应用 `ServerHub.app` | [docs/upgrade.md](docs/upgrade.md) |

---

## 针对 Apple Silicon 7×24 运行的低开销与低 SSD 磨损设计

macOS 家庭服务器通常配备不可更换的板载焊死 NVMe SSD。ServerHub 在全链路专门针对常驻内存、空闲 CPU 与磁盘写入放大进行了深度克制：

- **原生 Rust 单二进制后端（`rust/` → `serverhub-rs`）：** 基于 Axum + Tokio + 内置 SQLite WAL（`data/serverhub.db`）构建，配合 `libproc` / `sysctl` 进程内采集，无需外部运行时。
- **零临时文件管道与分层聚合：** 子进程输出通过有界内存管道读取；90s / 5m / 1h 指标、告警、审计日志与进程运行策略统一持久化在 `data/serverhub.db`，静态清单与动态状态解耦，显著减少 SSD 写入放大。
- **首屏 JS 严格控制在 90 KiB 以内：** 所有路由页面（含首页与登录页）、终端组件、二维码库与多语言词典（`English` / `简体中文` / `日本語`）全部按需分包；若首屏入口包超过 **150 KiB**，`vite build` 直接构建失败拦截。

---

## 快速开始

环境要求：**macOS 13+** 与 **Rust 工具链**（仓库 `static/` 已内置预构建前端产物；仅修改 `web/` 源码时才需要 Node.js 20/22+）。

```bash
git clone https://github.com/elvin-li/ServerHub.git
cd ServerHub
./install.sh
open http://localhost:8086
```

1. `./install.sh` 会构建原生 `serverhub-rs`，保留已有的 `services.yaml` 与 `data/`，注册并启动面板 LaunchAgent 与看门狗 `local.serverhub.watchdog`，同时生成权限为 `0600` 的一次性 `data/.setup-token`。
2. 在本机浏览器打开 `http://localhost:8086` 时会自动填入初始化令牌，直接设置管理员账号密码即可；若经由反向代理或 Cloudflare Tunnel 首次访问，请手动粘贴 `data/.setup-token` 内容。
3. 卸载命令：`./uninstall.sh`（附加 `--purge` 可一并清除本地 `services.yaml` 与 `data/` 数据）。

### 常用环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `SERVERHUB_HOST` | `127.0.0.1` | 监听地址（设为 `0.0.0.0` 开启局域网访问） |
| `SERVERHUB_PORT` | `8086` | HTTP 监听端口 |
| `SERVERHUB_STATE_DIR` | 仓库根目录 | 可变配置 `services.yaml` 与 `data/` 所在目录 |
| `SERVERHUB_LOG_DIR` | `~/Library/Logs` | `deploy/run-panel.py` 日志输出目录（支持外置盘软链接跟随与离线自动回退） |
| `SERVERHUB_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | 受信任反向代理网段，用于登录限流与审计日志提取真实客户端 IP |

---

## 原生 macOS 菜单栏应用（`ServerHub.app`）

基于纯原生 Swift / AppKit 编写（`macos/Sources/`），采用无磁盘缓存的 `URLSessionConfiguration.ephemeral`、非模态确认会话与休眠自动暂停机制，长时间运行 **0 KiB 磁盘写入**：

```bash
mkdir -p "$HOME/Applications"
./macos/build_app.sh "$HOME/Applications/ServerHub.app"
open "$HOME/Applications/ServerHub.app"
```

- 自动跟随系统语言显示中文或英文菜单（也可通过 `SERVERHUB_LANGUAGE=zh-Hans` / `en` 指定）。
- 顶部直观展示健康汇总与异常服务置顶提醒，支持一键打开 WebUI、启停/重启服务及触发常用维护任务。

---

## 开发、测试与升级

详细升级与版本回滚流程请参见 **[docs/upgrade.md](docs/upgrade.md)**。在仓库根目录执行开发校验：

```bash
# Rust 编译期静态检查与集成 / 契约测试
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml

# 前端测试（含无障碍、对比度、三语词典一致性）、死代码检查与生产构建
npm --prefix web test
npm --prefix web run check:dead-code
npm --prefix web run build
```

重启当前机器已加载的面板 LaunchAgent：

```bash
DOMAIN="gui/$(id -u)"
for label in local.serverhub.panel local.serverhub com.elvin.serverhub; do
  if launchctl print "$DOMAIN/$label" >/dev/null 2>&1; then
    launchctl kickstart -k "$DOMAIN/$label" && echo "restarted $label"
    break
  fi
done
```
