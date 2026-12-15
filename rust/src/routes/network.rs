use crate::audit;
use crate::auth::AuthContext;
use crate::config::default_route_interface;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::native::macos::collect_system_stats;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::net::IpAddr;

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct NetManualBody {
    ip: String,
    subnet: String,
    router: String,
}

#[derive(Deserialize)]
pub struct NetDnsBody {
    #[serde(default)]
    servers: Vec<String>,
}

#[derive(Deserialize)]
pub struct NetEnableBody {
    enabled: bool,
}

#[derive(Deserialize)]
pub struct NetOrderBody {
    #[serde(default)]
    services: Vec<String>,
}

#[derive(Deserialize)]
pub struct NetProfileBody {
    profile: String,
}

#[derive(Deserialize)]
pub struct NetAliasBody {
    device: String,
    ip: String,
    #[serde(default = "default_netmask")]
    netmask: String,
}
fn default_netmask() -> String {
    "255.255.255.0".to_string()
}

#[derive(Deserialize)]
pub struct NetAliasAutoConfig {
    auto_bind: Option<bool>,
    ips: Option<Vec<String>>,
    netmask: Option<String>,
    interval: Option<u64>,
}

#[derive(Deserialize)]
pub struct DnsLookupQuery {
    host: String,
}

#[derive(Deserialize)]
pub struct DockerNetBody {
    network: String,
    container: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct DockerPortsBody {
    #[serde(default)]
    ports: Vec<Value>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/system/host", get(host_info))
        .route("/api/system/network", get(system_network))
        .route("/api/system/network/services", get(network_services))
        .route(
            "/api/system/network/services/{service_name}/dhcp",
            post(network_set_dhcp),
        )
        .route(
            "/api/system/network/services/{service_name}/manual",
            post(network_set_manual),
        )
        .route(
            "/api/system/network/services/{service_name}/dns",
            post(network_set_dns),
        )
        .route(
            "/api/system/network/wifi/{state}",
            post(network_wifi),
        )
        .route(
            "/api/system/network/services/{service_name}/enabled",
            post(network_service_enabled),
        )
        .route("/api/system/network/order", post(network_set_order))
        .route("/api/system/network/profile", post(network_switch_profile))
        .route("/api/system/network/addresses", get(network_addresses))
        .route("/api/system/network/alias/add", post(network_alias_add))
        .route("/api/system/network/alias/remove", post(network_alias_remove))
        .route(
            "/api/system/network/alias/auto",
            get(network_alias_auto_status).put(network_alias_auto_config),
        )
        .route("/api/system/network/alias/auto/run", post(network_alias_auto_run))
        .route("/api/system/network/failover", get(network_failover_status))
        .route("/api/system/network/failover/run", post(network_failover_run))
        .route("/api/system/network/dns-lookup", get(network_dns_lookup))
        .route("/api/system/network/docker-ports", get(network_docker_ports))
        .route("/api/system/network/docker/connect", post(network_docker_connect))
        .route(
            "/api/system/network/docker/disconnect",
            post(network_docker_disconnect),
        )
        .route(
            "/api/system/network/docker/ports/{container}",
            post(network_docker_set_ports),
        )
}

async fn list_ns_services() -> Vec<Value> {
    let (rc, out, _) = run_cmd_raw("/usr/sbin/networksetup", &["-listnetworkserviceorder"], 8).await;
    if rc != 0 {
        return Vec::new();
    }
    let mut services = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_disabled = false;
    for ln in out.lines() {
        let s = ln.trim();
        if s.starts_with('(') && s.contains(')') {
            let after = s.split_once(')').map(|(_, r)| r).unwrap_or("").trim();
            if let Some(rest) = after.strip_prefix('*') {
                cur_disabled = true;
                cur_name = Some(rest.trim().to_string());
            } else if !after.is_empty() {
                cur_disabled = false;
                cur_name = Some(after.to_string());
            }
        } else if s.starts_with("(Hardware Port:") {
            let Some(name) = cur_name.take() else { continue };
            let hw_port = s
                .strip_prefix("(Hardware Port:")
                .and_then(|x| x.split(", Device:").next())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let dev = s
                .split("Device:")
                .nth(1)
                .map(|x| x.trim_end_matches(')').trim())
                .unwrap_or("")
                .to_string();
            let info_args = ["-getinfo", &name];
            let dns_args = ["-getdnsservers", &name];
            let sd_args = ["-getsearchdomains", &name];
            let ((_, info_out, _), (_, dns_srv, _), (_, sd_srv, _)) = tokio::join!(
                run_cmd_raw("/usr/sbin/networksetup", &info_args, 4),
                run_cmd_raw("/usr/sbin/networksetup", &dns_args, 4),
                run_cmd_raw("/usr/sbin/networksetup", &sd_args, 4),
            );
            let mut ip = String::new();
            let mut subnet = String::new();
            let mut router_ip = String::new();
            let mut mode = "unknown";
            for iln in info_out.lines() {
                if iln.contains("DHCP Configuration") {
                    mode = "dhcp";
                } else if iln.contains("Manual Configuration") {
                    mode = "manual";
                } else if let Some(v) = iln.strip_prefix("IP address:") {
                    ip = v.trim().to_string();
                } else if let Some(v) = iln.strip_prefix("Subnet mask:") {
                    subnet = v.trim().to_string();
                } else if let Some(v) = iln.strip_prefix("Router:") {
                    router_ip = v.trim().to_string();
                }
            }
            let dns: Vec<String> = dns_srv
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.contains("There aren't any DNS"))
                .map(str::to_string)
                .collect();
            let search_domains: Vec<String> = sd_srv
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.contains("There aren't any Search"))
                .map(str::to_string)
                .collect();
            services.push(json!({
                "name": name,
                "device": dev,
                "hardware_port": hw_port,
                "enabled": !cur_disabled,
                "disabled": cur_disabled,
                "mode": mode,
                "ip": ip,
                "subnet": subnet,
                "router": router_ip,
                "dns": dns,
                "search_domains": search_domains,
            }));
        }
    }
    services
}

async fn collect_ifconfig_details() -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let (_, out, _) = run_cmd_raw("/sbin/ifconfig", &["-a"], 6).await;
    let mut flat_addrs = Vec::new();
    let mut iface_addrs = Vec::new();
    let mut ifaces = Vec::new();
    let mut cur_iface = String::new();
    let mut cur_up = false;
    let mut cur_mtu: Option<u64> = None;
    let mut cur_mac = String::new();
    let mut cur_media = String::new();
    let mut cur_status = String::new();
    let mut cur_v4: Vec<Value> = Vec::new();

    let flush_iface = |iface_addrs: &mut Vec<Value>,
                       ifaces: &mut Vec<Value>,
                       name: &str,
                       up: bool,
                       mtu: Option<u64>,
                       mac: &str,
                       media: &str,
                       status: &str,
                       v4: Vec<Value>| {
        if name.is_empty() {
            return;
        }
        if !v4.is_empty() {
            iface_addrs.push(json!({ "device": name, "up": up, "addresses": v4.clone() }));
        }
        ifaces.push(json!({
            "device": name,
            "name": name,
            "up": up,
            "status": if !status.is_empty() { status } else if up { "active" } else { "down" },
            "mtu": mtu,
            "mac": mac,
            "media": media,
            "ipv4": v4,
        }));
    };

    for ln in out.lines() {
        if !ln.starts_with('\t') && !ln.starts_with(' ') && ln.contains(':') {
            flush_iface(&mut iface_addrs, &mut ifaces, &cur_iface, cur_up, cur_mtu, &cur_mac, &cur_media, &cur_status, std::mem::take(&mut cur_v4));
            let (name_part, rest) = ln.split_once(':').unwrap_or((ln, ""));
            cur_iface = name_part.trim().to_string();
            cur_up = rest.contains("UP");
            cur_mtu = rest.split("mtu ").nth(1).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<u64>().ok());
            cur_mac.clear();
            cur_media.clear();
            cur_status.clear();
            continue;
        }
        let s = ln.trim();
        if let Some(rest) = s.strip_prefix("inet ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if let Some(ip) = parts.first() {
                if *ip != "127.0.0.1" {
                    let netmask = parts.windows(2).find(|w| w[0] == "netmask").map(|w| w[1]).unwrap_or("");
                    let alias = !cur_v4.is_empty();
                    flat_addrs.push(json!({ "iface": cur_iface, "family": "inet", "ip": ip, "netmask": netmask }));
                    cur_v4.push(json!({ "ip": ip, "netmask": netmask, "alias": alias }));
                }
            }
        } else if let Some(rest) = s.strip_prefix("ether ") {
            cur_mac = rest.trim().to_string();
        } else if let Some(rest) = s.strip_prefix("media:") {
            cur_media = rest.trim().to_string();
        } else if let Some(rest) = s.strip_prefix("status:") {
            cur_status = rest.trim().to_string();
        }
    }
    flush_iface(&mut iface_addrs, &mut ifaces, &cur_iface, cur_up, cur_mtu, &cur_mac, &cur_media, &cur_status, cur_v4);
    (flat_addrs, iface_addrs, ifaces)
}

async fn list_ifconfig_addresses() -> Vec<Value> {
    collect_ifconfig_details().await.0
}

async fn host_info(State(state): State<AppState>, _auth: AuthContext, Query(_q): Query<ForceQuery>) -> Json<Value> {
    let sys = collect_system_stats();
    let def_if = default_route_interface().unwrap_or_default();
    let ((_, model, _), addrs) = tokio::join!(
        run_cmd_raw("/usr/sbin/sysctl", &["-n", "hw.model"], 3),
        list_ifconfig_addresses(),
    );
    let hip = state.config.host_ip();
    let orbstack = std::path::Path::new("/usr/local/bin/orb").is_file()
        || std::path::Path::new("/opt/homebrew/bin/orb").is_file();
    let docker_cli = ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("");
    let orb_cli = ["/opt/homebrew/bin/orb", "/usr/local/bin/orb"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("");
    Json(json!({
        "hostname": sys.hostname,
        "platform": format!("macOS {} ({})", sys.os_version, sys.arch),
        "os": sys.os,
        "arch": sys.arch,
        "os_version": sys.os_version,
        "cpu": if sys.cpu.is_empty() { model.trim().to_string() } else { sys.cpu.clone() },
        "model": model.trim(),
        "cpus": sys.cpus,
        "ncpu": sys.ncpu,
        "mem_total_bytes": sys.mem_total_bytes,
        "mem_used_bytes": sys.mem_used_bytes,
        "mem_total_gb": sys.mem_total_gb,
        "uptime_sec": sys.uptime_sec,
        "host_ip": hip,
        "lan_ip": hip,
        "default_interface": def_if,
        "interfaces": addrs,
        "orbstack": orbstack,
        "docker_cli": docker_cli,
        "orb_cli": orb_cli,
    }))
}

async fn system_network(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(_q): Query<ForceQuery>,
) -> Json<Value> {
    let (svcs, if_details, (_, dns_out, _), (_, route_out, _), (_, lsof_out, _), (_, netstat_out, _)) = tokio::join!(
        list_ns_services(),
        collect_ifconfig_details(),
        run_cmd_raw("/usr/sbin/scutil", &["--dns"], 5),
        run_cmd_raw("/sbin/route", &["-n", "get", "default"], 4),
        run_cmd_raw("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"], 5),
        run_cmd_raw("/usr/sbin/netstat", &["-rn", "-f", "inet"], 5),
    );
    let (addrs, iface_addrs, ifaces) = if_details;
    let def_if = default_route_interface();
    let gateway = route_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway:").map(|v| v.trim().to_string()));
    let mut listening = Vec::new();
    let mut seen_listen = std::collections::HashSet::new();
    for ln in lsof_out.lines().skip(1) {
        let cols: Vec<&str> = ln.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let proc_name = cols[0];
        let pid = cols[1].parse::<u64>().unwrap_or(0);
        let user = cols[2];
        let name_col = cols.get(8).copied().unwrap_or("");
        let (addr_part, port_str) = name_col.rsplit_once(':').unwrap_or((name_col, ""));
        let port = port_str.parse::<u16>().unwrap_or(0);
        if port == 0 || !seen_listen.insert((addr_part.to_string(), port, pid)) {
            continue;
        }
        listening.push(json!({
            "process": proc_name,
            "pid": pid,
            "user": user,
            "address": addr_part,
            "port": port,
            "proto": "tcp",
        }));
    }
    let mut routes = Vec::new();
    for ln in netstat_out.lines() {
        let cols: Vec<&str> = ln.split_whitespace().collect();
        if cols.len() >= 4 && !ln.starts_with("Destination") && !ln.starts_with("Routing") && !ln.starts_with("Internet") {
            routes.push(json!({
                "destination": cols[0],
                "gateway": cols[1],
                "flags": cols[2],
                "interface": cols.get(3).copied().unwrap_or(""),
            }));
        }
    }
    let engine_up = state.workloads.apple.inventory("containers", false).await.is_some();
    let alias_cfg = alias_cfg_value(&state);
    Json(json!({
        "host_ip": state.config.host_ip(),
        "default_interface": def_if,
        "default_route": { "gateway": gateway, "interface": def_if },
        "services": svcs,
        "addresses": addrs,
        "interface_addresses": iface_addrs,
        "interfaces": ifaces,
        "listening": listening,
        "routes": routes,
        "engine_up": engine_up,
        "docker_ports": [],
        "docker_networks": [],
        "network_failover": { "config": { "enabled": false }, "state": { "mode": "wired" } },
        "wstunnel": { "configured": false, "running": false },
        "alias_auto": { "preferred": def_if, "config": alias_cfg, "ips": alias_cfg.get("ips").cloned().unwrap_or(json!([])) },
        "wifi_power": { "on": Value::Null },
        "dns_raw": dns_out.chars().take(4000).collect::<String>(),
        "route_default": route_out.trim(),
    }))
}

async fn network_services(_auth: AuthContext) -> Json<Value> {
    Json(json!({ "services": list_ns_services().await }))
}

async fn network_set_dhcp(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(service_name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &["-setdhcp", &service_name], 12).await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("dhcp")), ("service", json!(service_name))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_set_manual(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(service_name): Path<String>,
    Json(body): Json<NetManualBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if body.ip.parse::<IpAddr>().is_err() || body.subnet.parse::<IpAddr>().is_err() || body.router.parse::<IpAddr>().is_err() {
        return Err(ApiError::from_code("network.bad_ip"));
    }
    let (rc, out, err) = run_cmd_raw(
        "/usr/sbin/networksetup",
        &["-setmanual", &service_name, &body.ip, &body.subnet, &body.router],
        12,
    )
    .await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("manual")), ("service", json!(service_name))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_set_dns(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(service_name): Path<String>,
    Json(body): Json<NetDnsBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut args = vec!["-setdnsservers", &service_name];
    let clean: Vec<String> = body
        .servers
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.parse::<IpAddr>().is_ok())
        .collect();
    if clean.is_empty() {
        args.push("Empty");
    } else {
        for s in &clean {
            args.push(s);
        }
    }
    let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &args, 10).await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("dns")), ("service", json!(service_name))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_wifi(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(wifi_state): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !matches!(wifi_state.as_str(), "on" | "off") {
        return Err(ApiError::from_code("network.bad_state"));
    }
    let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &["-setairportpower", "Wi-Fi", &wifi_state], 10).await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("wifi")), ("state", json!(wifi_state))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_service_enabled(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(service_name): Path<String>,
    Json(body): Json<NetEnableBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let val = if body.enabled { "on" } else { "off" };
    let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &["-setnetworkserviceenabled", &service_name, val], 10).await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("enabled")), ("service", json!(service_name))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_set_order(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<NetOrderBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut args = vec!["-ordernetworkservices"];
    for s in &body.services {
        args.push(s);
    }
    let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &args, 10).await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("order"))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_switch_profile(
    auth: AuthContext,
    Json(body): Json<NetProfileBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut steps = Vec::new();
    let ok = match body.profile.as_str() {
        "ethernet" | "ethernet_only" | "wifi" | "wifi_only" => {
            let prefer_eth = body.profile.starts_with("ethernet");
            let svcs = list_ns_services().await;
            let mut order: Vec<String> = Vec::new();
            let mut rest: Vec<String> = Vec::new();
            for s in svcs {
                let Some(n) = s.get("name").and_then(|v| v.as_str()) else { continue };
                let is_wifi = n.to_ascii_lowercase().contains("wi-fi") || n.to_ascii_lowercase().contains("airport");
                if (prefer_eth && !is_wifi) || (!prefer_eth && is_wifi) {
                    order.push(n.to_string());
                } else {
                    rest.push(n.to_string());
                }
            }
            order.extend(rest);
            let refs: Vec<&str> = std::iter::once("-ordernetworkservices").chain(order.iter().map(String::as_str)).collect();
            let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &refs, 10).await;
            steps.push(json!({ "action": "ordernetworkservices", "ok": rc == 0, "message": format!("{out}{err}").trim() }));
            rc == 0
        }
        other => {
            let (rc, out, err) = run_cmd_raw("/usr/sbin/networksetup", &["-switchtolocation", other], 8).await;
            steps.push(json!({ "action": "switchtolocation", "ok": rc == 0, "message": format!("{out}{err}").trim() }));
            rc == 0
        }
    };
    Ok(Json(json!({ "ok": ok, "profile": body.profile, "steps": steps })))
}

async fn network_addresses(_auth: AuthContext) -> Json<Value> {
    Json(json!({ "addresses": list_ifconfig_addresses().await }))
}

async fn network_alias_add(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<NetAliasBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if body.ip.parse::<IpAddr>().is_err() {
        return Err(ApiError::from_code("network.bad_ip"));
    }
    let (rc, out, err) = run_cmd_raw(
        "/usr/bin/sudo",
        &["-n", "/sbin/ifconfig", &body.device, "alias", &body.ip, "netmask", &body.netmask],
        10,
    )
    .await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("alias_add")), ("ip", json!(body.ip))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn network_alias_remove(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<NetAliasBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if body.ip.parse::<IpAddr>().is_err() {
        return Err(ApiError::from_code("network.bad_ip"));
    }
    let (rc, out, err) = run_cmd_raw(
        "/usr/bin/sudo",
        &["-n", "/sbin/ifconfig", &body.device, "-alias", &body.ip],
        10,
    )
    .await;
    audit::record(&state.paths, "network_changed", &auth.username, &auth.client_id, &[("action", json!("alias_remove")), ("ip", json!(body.ip))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

fn alias_cfg_value(state: &AppState) -> Value {
    let al = state
        .config
        .settings()
        .get("ip_aliases")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    json!({
        "auto_bind": al.get("auto_bind").and_then(|v| v.as_bool()).unwrap_or(false),
        "ips": al.get("ips").cloned().unwrap_or_else(|| json!([])),
        "netmask": al.get("netmask").and_then(|v| v.as_str()).unwrap_or("255.255.255.0"),
        "interval": al.get("interval").and_then(|v| v.as_u64()).unwrap_or(60),
    })
}

async fn network_alias_auto_status(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let mut val = alias_cfg_value(&state);
    let addrs = list_ifconfig_addresses().await;
    if let Some(m) = val.as_object_mut() {
        m.insert("addresses".to_string(), json!(addrs));
    }
    Json(val)
}

async fn network_alias_auto_run(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cfg = alias_cfg_value(&state);
    let target_if = default_route_interface().unwrap_or_else(|| "en0".to_string());
    let mask = cfg.get("netmask").and_then(|v| v.as_str()).unwrap_or("255.255.255.0").to_string();
    let ips: Vec<String> = cfg
        .get("ips")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let mut results = Vec::new();
    for ip in ips {
        if ip.parse::<IpAddr>().is_ok() {
            let (rc, _, _) = run_cmd_raw("/usr/bin/sudo", &["-n", "/sbin/ifconfig", &target_if, "alias", &ip, "netmask", &mask], 8).await;
            results.push(json!({ "ip": ip, "ok": rc == 0 }));
        }
    }
    Ok(Json(json!({ "ok": true, "results": results })))
}

async fn network_alias_auto_config(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<NetAliasAutoConfig>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state
        .config
        .mutate(move |doc| {
            let settings = doc
                .as_object_mut()
                .expect("root")
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            let al = settings
                .entry("ip_aliases")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("ip_aliases");
            if let Some(ab) = body.auto_bind {
                al.insert("auto_bind".to_string(), json!(ab));
            }
            if let Some(ips) = body.ips {
                let valid: Vec<Value> = ips
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.parse::<IpAddr>().is_ok())
                    .map(|s| json!(s))
                    .collect();
                al.insert("ips".to_string(), Value::Array(valid));
            }
            if let Some(nm) = body.netmask {
                if nm.trim().parse::<IpAddr>().is_ok() {
                    al.insert("netmask".to_string(), json!(nm.trim()));
                }
            }
            if let Some(iv) = body.interval {
                al.insert("interval".to_string(), json!(iv.clamp(30, 600)));
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    let cfg = alias_cfg_value(&state);
    Ok(Json(json!({
        "ok": true,
        "preferred": default_route_interface(),
        "config": cfg,
        "ips": cfg.get("ips").cloned().unwrap_or(json!([])),
    })))
}

async fn network_failover_status(_auth: AuthContext) -> Json<Value> {
    let def = default_route_interface();
    Json(json!({
        "enabled": false,
        "default_interface": def,
        "healthy": def.is_some(),
    }))
}

async fn network_failover_run(_auth: AuthContext) -> Json<Value> {
    let def = default_route_interface();
    let mode = match def.as_deref() {
        Some("en0") | None => "wired",
        _ => "wifi",
    };
    Json(json!({
        "ok": true,
        "checked": true,
        "mode": mode,
        "default_interface": def,
    }))
}

async fn network_dns_lookup(_auth: AuthContext, Query(q): Query<DnsLookupQuery>) -> Json<Value> {
    let host = q.host.trim();
    if host.is_empty() || host.len() > 253 || host.contains(char::is_whitespace) {
        return Json(json!({ "ok": false, "host": host, "answers": [], "error": "invalid hostname", "message": "invalid hostname" }));
    }
    let (rc, out, err) = run_cmd_raw("/usr/bin/dig", &["+short", host], 6).await;
    let records: Vec<&str> = out.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    Json(json!({
        "ok": rc == 0,
        "host": host,
        "answers": records,
        "records": records,
        "raw": format!("{out}{err}").trim(),
        "message": format!("{out}{err}").trim(),
    }))
}

async fn network_docker_ports(_auth: AuthContext) -> Json<Value> {
    Json(json!({ "ports": [], "containers": [] }))
}

async fn network_docker_connect(auth: AuthContext, Json(body): Json<DockerNetBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let _ = (body.network, body.container, body.force);
    Ok(Json(json!({ "ok": false, "message": "Docker daemon not active (using Apple Container)" })))
}

async fn network_docker_disconnect(auth: AuthContext, Json(body): Json<DockerNetBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let _ = (body.network, body.container);
    Ok(Json(json!({ "ok": false, "message": "Docker daemon not active (using Apple Container)" })))
}

async fn network_docker_set_ports(
    auth: AuthContext,
    Path(container): Path<String>,
    Json(body): Json<DockerPortsBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let _ = (container, body.ports);
    Ok(Json(json!({ "ok": false, "message": "Docker daemon not active (using Apple Container)" })))
}
