use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::process::Command;

const PORTS_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct ListeningPort {
    pub pid: i32,
    pub process: String,
    pub port: u16,
    pub loopback: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PortSnapshot {
    pub by_pid: HashMap<i32, Vec<u16>>,
    pub all: Vec<ListeningPort>,
    pub open_ports: HashSet<u16>,
}

struct CachedPorts {
    at: Instant,
    snap: PortSnapshot,
}

pub struct PortScanner {
    cache: Mutex<Option<CachedPorts>>,
}

impl Default for PortScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl PortScanner {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(None),
        }
    }

    pub async fn snapshot(&self, force: bool) -> PortSnapshot {
        if !force {
            if let Ok(g) = self.cache.lock() {
                if let Some(hit) = &*g {
                    if hit.at.elapsed() < PORTS_TTL {
                        return hit.snap.clone();
                    }
                }
            }
        }

        let snap = scan_lsof().await.unwrap_or_default();
        if let Ok(mut g) = self.cache.lock() {
            *g = Some(CachedPorts {
                at: Instant::now(),
                snap: snap.clone(),
            });
        }
        snap
    }
}

async fn scan_lsof() -> Option<PortSnapshot> {
    let mut cmd = Command::new("/usr/sbin/lsof");
    cmd.args(["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(4), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut by_pid: HashMap<i32, Vec<u16>> = HashMap::new();
    let mut open_ports = HashSet::new();
    let mut all = Vec::new();
    let mut cur_pid: Option<i32> = None;
    let mut cur_proc = String::new();
    let mut seen_pair: HashSet<(i32, u16)> = HashSet::new();

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            cur_pid = rest.parse::<i32>().ok();
            cur_proc.clear();
        } else if let Some(rest) = line.strip_prefix('c') {
            cur_proc = rest.to_string();
        } else if let Some(rest) = line.strip_prefix('n') {
            if let (Some(pid), Some(port_s)) = (cur_pid, rest.rsplit(':').next()) {
                if let Ok(port) = port_s.parse::<u16>() {
                    if seen_pair.insert((pid, port)) {
                        let loopback = rest.starts_with("127.")
                            || rest.starts_with("[::1]:")
                            || rest.starts_with("localhost:");
                        by_pid.entry(pid).or_default().push(port);
                        open_ports.insert(port);
                        all.push(ListeningPort {
                            pid,
                            process: cur_proc.clone(),
                            port,
                            loopback,
                        });
                    }
                }
            }
        }
    }
    for ports in by_pid.values_mut() {
        ports.sort_unstable();
        ports.dedup();
    }
    Some(PortSnapshot {
        by_pid,
        all,
        open_ports,
    })
}
