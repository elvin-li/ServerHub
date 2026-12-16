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

        let snap = collect_ports_snapshot().await.unwrap_or_default();
        if let Ok(mut g) = self.cache.lock() {
            *g = Some(CachedPorts {
                at: Instant::now(),
                snap: snap.clone(),
            });
        }
        snap
    }
}

async fn collect_ports_snapshot() -> Option<PortSnapshot> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(Some(snap)) = tokio::task::spawn_blocking(scan_libproc).await {
            return Some(snap);
        }
    }
    scan_lsof().await
}

#[cfg(target_os = "macos")]
fn scan_libproc() -> Option<PortSnapshot> {
    use std::ffi::CStr;

    const PROC_PIDLISTFDS: libc::c_int = 1;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_TCP: i32 = 2;
    const TSI_S_LISTEN: i32 = 1;
    const INI_IPV4: u8 = 1;
    const INI_IPV6: u8 = 2;
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_LPORT: usize = 268;
    const OFF_INSI_VFLAG: usize = 288;
    const OFF_INA_6: usize = 312;
    const OFF_INA_4: usize = 324;
    const OFF_TCPSI_STATE: usize = 344;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    extern "C" {
        fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            size: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidfdinfo(
            pid: libc::c_int,
            fd: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
            size: libc::c_int,
        ) -> libc::c_int;
        fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    }

    fn read_i32(buf: &[u8], off: usize) -> i32 {
        i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
    }

    let est_pids = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if est_pids <= 0 {
        return None;
    }
    let mut pids = vec![0i32; (est_pids as usize) + 128];
    let filled_count = unsafe {
        proc_listallpids(
            pids.as_mut_ptr().cast::<libc::c_void>(),
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if filled_count <= 0 {
        return None;
    }
    let pid_count = (filled_count as usize).min(pids.len());

    let mut by_pid: HashMap<i32, Vec<u16>> = HashMap::new();
    let mut open_ports = HashSet::new();
    let mut all = Vec::new();
    let mut seen_pair: HashSet<(i32, u16)> = HashSet::new();
    let mut fds: Vec<ProcFdInfo> = Vec::with_capacity(128);
    let mut sock_buf = [0u8; SOCKET_FDINFO_SIZE];
    let mut name_buf = [0u8; 64];

    for &pid in &pids[..pid_count] {
        if pid <= 0 {
            continue;
        }
        let fd_bytes = unsafe {
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        if fd_bytes <= 0 {
            continue;
        }
        let fd_slots = (fd_bytes as usize / std::mem::size_of::<ProcFdInfo>()) + 16;
        fds.resize(fd_slots, ProcFdInfo { proc_fd: 0, proc_fdtype: 0 });
        let actual_fd_bytes = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<libc::c_void>(),
                (fds.len() * std::mem::size_of::<ProcFdInfo>()) as libc::c_int,
            )
        };
        if actual_fd_bytes <= 0 {
            continue;
        }
        let actual_fds = (actual_fd_bytes as usize) / std::mem::size_of::<ProcFdInfo>();
        let mut proc_label: Option<String> = None;

        for fd in &fds[..actual_fds] {
            if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            let rc = unsafe {
                proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    sock_buf.as_mut_ptr().cast::<libc::c_void>(),
                    SOCKET_FDINFO_SIZE as libc::c_int,
                )
            };
            if rc != SOCKET_FDINFO_SIZE as libc::c_int {
                continue;
            }
            if read_i32(&sock_buf, OFF_SOI_KIND) != SOCKINFO_TCP {
                continue;
            }
            if read_i32(&sock_buf, OFF_TCPSI_STATE) != TSI_S_LISTEN {
                continue;
            }
            let lport_raw = read_i32(&sock_buf, OFF_INSI_LPORT);
            let port = u16::from_be((lport_raw & 0xFFFF) as u16);
            if port == 0 || !seen_pair.insert((pid, port)) {
                continue;
            }

            let vflag = sock_buf[OFF_INSI_VFLAG];
            let loopback = if (vflag & INI_IPV4) != 0 {
                sock_buf[OFF_INA_4] == 127
            } else if (vflag & INI_IPV6) != 0 {
                let addr6 = &sock_buf[OFF_INA_6..OFF_INA_6 + 16];
                addr6 == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                    || (addr6[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]
                        && addr6[12] == 127)
            } else {
                false
            };

            let pname = proc_label.get_or_insert_with(|| {
                name_buf.fill(0);
                let n = unsafe {
                    proc_name(
                        pid,
                        name_buf.as_mut_ptr().cast::<libc::c_void>(),
                        (name_buf.len() - 1) as u32,
                    )
                };
                if n > 0 {
                    CStr::from_bytes_until_nul(&name_buf)
                        .ok()
                        .and_then(|s| s.to_str().ok())
                        .unwrap_or("")
                        .to_string()
                } else {
                    String::new()
                }
            });

            by_pid.entry(pid).or_default().push(port);
            open_ports.insert(port);
            all.push(ListeningPort {
                pid,
                process: pname.clone(),
                port,
                loopback,
            });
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

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn libproc_detects_local_tcp_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let pid = std::process::id() as i32;

        let snap = scan_libproc().expect("scan_libproc");
        assert!(snap.open_ports.contains(&port), "open_ports missing {port}");
        let pid_ports = snap.by_pid.get(&pid).expect("current pid missing");
        assert!(pid_ports.contains(&port), "by_pid missing {port}");
        let row = snap
            .all
            .iter()
            .find(|r| r.pid == pid && r.port == port)
            .expect("listening port entry missing");
        assert!(row.loopback, "expected loopback=true for 127.0.0.1 listener");
    }
}
