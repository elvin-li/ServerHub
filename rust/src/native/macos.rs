use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct HostSystemStats {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub os_version: String,
    pub cpu: String,
    pub cpus: usize,
    pub ncpu: usize,
    pub uptime_sec: u64,
    pub uptime_hours: f64,
    pub uptime: String,
    pub load: String,
    pub load_1: f64,
    pub load_5: f64,
    pub load_15: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub load_pct: f64,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub mem_free_bytes: u64,
    pub mem_total_gb: f64,
    pub mem_used_gb: f64,
    pub mem_free_gb: f64,
    pub mem_pct: f64,
    pub mem_used_pct: f64,
    pub mem_free_pct: f64,
    pub disk_pct: Option<f64>,
    pub disk_used_gb: Option<f64>,
    pub disk_total_gb: Option<f64>,
    pub disk_free_gb: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MemoryBreakdown {
    pub total_gb: f64,
    pub used_pct: f64,
    pub free_pct: f64,
    pub used_gb: f64,
    pub free_gb: f64,
    pub available_gb: f64,
    pub pressure_free_pct: f64,
    pub pressure_used_pct: f64,
    pub app_gb: f64,
    pub wired_gb: f64,
    pub compressor_gb: f64,
    pub cache_gb: f64,
    pub cached_files_gb: f64,
    pub swap_used_gb: f64,
    pub phys_used_gb: f64,
    pub phys_unused_gb: f64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessTaskStats {
    pub rss_bytes: u64,
    pub cpu_ns: u64,
    pub threads: u32,
}

#[cfg(target_os = "macos")]
fn mach_timebase_ratio() -> (u64, u64) {
    static TIMEBASE: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();
    *TIMEBASE.get_or_init(|| {
        #[repr(C)]
        #[derive(Default)]
        struct MachTimebaseInfo {
            numer: u32,
            denom: u32,
        }
        extern "C" {
            fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
        }
        let mut tb = MachTimebaseInfo::default();
        if unsafe { mach_timebase_info(&mut tb) } == 0 && tb.denom > 0 && tb.numer > 0 {
            (u64::from(tb.numer), u64::from(tb.denom))
        } else {
            (1, 1)
        }
    })
}

#[cfg(target_os = "macos")]
pub fn process_task_stats(pid: i32) -> Option<ProcessTaskStats> {
    if pid <= 0 {
        return None;
    }
    #[repr(C)]
    #[derive(Default)]
    struct ProcTaskInfo {
        pti_virtual_size: u64,
        pti_resident_size: u64,
        pti_total_user: u64,
        pti_total_system: u64,
        pti_threads_user: u64,
        pti_threads_system: u64,
        pti_policy: i32,
        pti_faults: i32,
        pti_pageins: i32,
        pti_cow_faults: i32,
        pti_messages_sent: i32,
        pti_messages_received: i32,
        pti_syscalls_mach: i32,
        pti_syscalls_unix: i32,
        pti_csw: i32,
        pti_threadnum: i32,
        pti_numrunning: i32,
        pti_priority: i32,
    }
    extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            size: libc::c_int,
        ) -> libc::c_int;
    }
    const PROC_PIDTASKINFO: libc::c_int = 4;
    let mut info = ProcTaskInfo::default();
    let expected = std::mem::size_of::<ProcTaskInfo>() as libc::c_int;
    let ret = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDTASKINFO,
            0,
            (&mut info as *mut ProcTaskInfo).cast::<libc::c_void>(),
            expected,
        )
    };
    if ret == expected {
        let (numer, denom) = mach_timebase_ratio();
        let ticks = info.pti_total_user.saturating_add(info.pti_total_system);
        let cpu_ns = ((u128::from(ticks) * u128::from(numer)) / u128::from(denom.max(1))) as u64;
        Some(ProcessTaskStats {
            rss_bytes: info.pti_resident_size,
            cpu_ns,
            threads: info.pti_threadnum.max(0) as u32,
        })
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
pub fn process_rss_bytes(pid: i32) -> Option<u64> {
    process_task_stats(pid).map(|s| s.rss_bytes)
}

#[cfg(not(target_os = "macos"))]
pub fn process_task_stats(pid: i32) -> Option<ProcessTaskStats> {
    if pid <= 0 {
        return None;
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut rss_bytes = None;
    let mut threads = 0u32;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                rss_bytes = Some(kb * 1024);
            }
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            if let Some(t) = rest.split_whitespace().next().and_then(|v| v.parse::<u32>().ok()) {
                threads = t;
            }
        }
    }
    let rss = rss_bytes?;
    let mut cpu_ns = 0u64;
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(end_comm) = stat.rfind(')') {
            let tail: Vec<&str> = stat[end_comm + 1..].split_whitespace().collect();
            if tail.len() >= 13 {
                let utime = tail[11].parse::<u64>().unwrap_or(0);
                let stime = tail[12].parse::<u64>().unwrap_or(0);
                let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
                cpu_ns = utime.saturating_add(stime).saturating_mul(1_000_000_000) / hz;
            }
        }
    }
    Some(ProcessTaskStats {
        rss_bytes: rss,
        cpu_ns,
        threads,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn process_rss_bytes(pid: i32) -> Option<u64> {
    process_task_stats(pid).map(|s| s.rss_bytes)
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > 4096 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf).ok()
}

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &str) -> Option<u64> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut val: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            (&mut val as *mut u64).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Some(val)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn uptime_seconds() -> u64 {
    let Ok(c_name) = std::ffi::CString::new("kern.boottime") else {
        return 0;
    };
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = std::mem::size_of::<libc::timeval>();
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            (&mut tv as *mut libc::timeval).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || tv.tv_sec <= 0 {
        return 0;
    }
    let now = chrono::Utc::now().timestamp();
    (now - tv.tv_sec).max(0) as u64
}

#[cfg(target_os = "macos")]
pub fn collect_memory_breakdown(total: u64) -> MemoryBreakdown {
    #[repr(C)]
    #[derive(Default)]
    struct VmStatistics64 {
        free_count: u32,
        active_count: u32,
        inactive_count: u32,
        wire_count: u32,
        zero_fill_count: u64,
        reactivations: u64,
        pageins: u64,
        pageouts: u64,
        faults: u64,
        cow_faults: u64,
        lookups: u64,
        hits: u64,
        purges: u64,
        purgeable_count: u32,
        speculative_count: u32,
        decompressions: u64,
        compressions: u64,
        swapins: u64,
        swapouts: u64,
        compressor_page_count: u32,
        throttled_count: u32,
        external_page_count: u32,
        internal_page_count: u32,
        total_uncompressed_pages_in_compressor: u64,
    }
    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics64(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_out_cnt: *mut u32,
        ) -> i32;
    }
    const HOST_VM_INFO64: i32 = 4;
    let total_gb = ((total as f64 / 1_073_741_824.0) * 10.0).round() / 10.0;
    let mut vm = VmStatistics64::default();
    let mut count = (std::mem::size_of::<VmStatistics64>() / 4) as u32;
    let rc = unsafe {
        host_statistics64(
            mach_host_self(),
            HOST_VM_INFO64,
            (&mut vm as *mut VmStatistics64).cast::<i32>(),
            &mut count,
        )
    };
    let swap_used_gb = macos_swap_used_gb();
    if rc != 0 || total == 0 {
        return MemoryBreakdown {
            total_gb,
            used_pct: 0.0,
            free_pct: 100.0,
            used_gb: 0.0,
            free_gb: total_gb,
            available_gb: total_gb,
            pressure_free_pct: 100.0,
            pressure_used_pct: 0.0,
            app_gb: 0.0,
            wired_gb: 0.0,
            compressor_gb: 0.0,
            cache_gb: 0.0,
            cached_files_gb: 0.0,
            swap_used_gb,
            phys_used_gb: 0.0,
            phys_unused_gb: total_gb,
        };
    }
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE).max(4096) as u64 };
    let to_gb = |pages: u64| -> f64 {
        ((pages.saturating_mul(page_size) as f64 / 1_073_741_824.0) * 100.0).round() / 100.0
    };
    let app_pages = (vm.internal_page_count as u64).saturating_sub(vm.purgeable_count as u64);
    let wired_pages = vm.wire_count as u64;
    let comp_pages = vm.compressor_page_count as u64;
    let cache_pages = (vm.external_page_count as u64).saturating_add(vm.purgeable_count as u64);
    let app_gb = to_gb(app_pages);
    let wired_gb = to_gb(wired_pages);
    let compressor_gb = to_gb(comp_pages);
    let cached_files_gb = to_gb(cache_pages);
    let used_bytes = app_pages
        .saturating_add(wired_pages)
        .saturating_add(comp_pages)
        .saturating_mul(page_size)
        .min(total);
    let used_gb = ((used_bytes as f64 / 1_073_741_824.0) * 10.0).round() / 10.0;
    let free_gb = ((total.saturating_sub(used_bytes) as f64 / 1_073_741_824.0) * 10.0).round() / 10.0;
    let used_pct = (((used_bytes as f64 / total as f64) * 1000.0).round() / 10.0).clamp(0.0, 100.0);
    let free_pct = ((100.0 - used_pct) * 10.0).round() / 10.0;
    let phys_used_gb = (((app_gb + wired_gb + compressor_gb + cached_files_gb) * 10.0).round() / 10.0).min(total_gb);
    let phys_unused_gb = (((total_gb - phys_used_gb).max(0.0)) * 10.0).round() / 10.0;

    MemoryBreakdown {
        total_gb,
        used_pct,
        free_pct,
        used_gb,
        free_gb,
        available_gb: free_gb,
        pressure_free_pct: free_pct,
        pressure_used_pct: used_pct,
        app_gb,
        wired_gb,
        compressor_gb,
        cache_gb: cached_files_gb,
        cached_files_gb,
        swap_used_gb,
        phys_used_gb,
        phys_unused_gb,
    }
}

#[cfg(target_os = "macos")]
fn macos_swap_used_gb() -> f64 {
    #[repr(C)]
    #[derive(Default)]
    struct XswUsage {
        xsu_total: u64,
        xsu_avail: u64,
        xsu_used: u64,
        xsu_pagesize: u32,
        xsu_encrypted: libc::c_int,
    }
    let Ok(c_name) = std::ffi::CString::new("vm.swapusage") else {
        return 0.0;
    };
    let mut xsw = XswUsage::default();
    let mut len = std::mem::size_of::<XswUsage>();
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            (&mut xsw as *mut XswUsage).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        ((xsw.xsu_used as f64 / 1_073_741_824.0) * 100.0).round() / 100.0
    } else {
        0.0
    }
}

#[cfg(not(target_os = "macos"))]
pub fn collect_memory_breakdown(_total: u64) -> MemoryBreakdown {
    MemoryBreakdown {
        total_gb: 0.0,
        used_pct: 0.0,
        free_pct: 100.0,
        used_gb: 0.0,
        free_gb: 0.0,
        available_gb: 0.0,
        pressure_free_pct: 100.0,
        pressure_used_pct: 0.0,
        app_gb: 0.0,
        wired_gb: 0.0,
        compressor_gb: 0.0,
        cache_gb: 0.0,
        cached_files_gb: 0.0,
        swap_used_gb: 0.0,
        phys_used_gb: 0.0,
        phys_unused_gb: 0.0,
    }
}

#[cfg(target_os = "macos")]
pub fn cpu_brand_string() -> String {
    sysctl_string("machdep.cpu.brand_string")
        .or_else(|| sysctl_string("hw.model"))
        .unwrap_or_else(|| "Apple Silicon".to_string())
}

#[cfg(not(target_os = "macos"))]
pub fn cpu_brand_string() -> String {
    "CPU".to_string()
}

pub fn format_uptime_short(sec: u64) -> String {
    if sec < 60 {
        return format!("{sec}s");
    }
    let m = sec / 60;
    let h = m / 60;
    let d = h / 24;
    if d > 0 {
        format!("{d}d {}h", h % 24)
    } else if h > 0 {
        format!("{h}h {}m", m % 60)
    } else {
        format!("{m}m")
    }
}

#[cfg(target_os = "macos")]
pub fn cpu_usage_ticks() -> Option<(f64, f64, f64, f64)> {
    static PREV: std::sync::Mutex<Option<[u64; 4]>> = std::sync::Mutex::new(None);
    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_out_cnt: *mut u32,
        ) -> i32;
    }
    const HOST_CPU_LOAD_INFO: i32 = 3;
    let read_ticks = || -> Option<[u64; 4]> {
        let mut ticks = [0u32; 4];
        let mut count = 4u32;
        let rc = unsafe {
            host_statistics(
                mach_host_self(),
                HOST_CPU_LOAD_INFO,
                ticks.as_mut_ptr().cast::<i32>(),
                &mut count,
            )
        };
        if rc == 0 {
            Some([
                ticks[0] as u64,
                ticks[1] as u64,
                ticks[2] as u64,
                ticks[3] as u64,
            ])
        } else {
            None
        }
    };
    let cur = read_ticks()?;
    let prev_opt = PREV.lock().ok().and_then(|mut g| g.replace(cur));
    let prev = match prev_opt {
        Some(p) => p,
        None => {
            std::thread::sleep(std::time::Duration::from_millis(80));
            let next = read_ticks()?;
            if let Ok(mut g) = PREV.lock() {
                *g = Some(next);
            }
            return cpu_delta_pct(cur, next);
        }
    };
    cpu_delta_pct(prev, cur)
}

fn cpu_delta_pct(prev: [u64; 4], cur: [u64; 4]) -> Option<(f64, f64, f64, f64)> {
    let du = cur[0].wrapping_sub(prev[0]).saturating_add(cur[3].wrapping_sub(prev[3])) as f64;
    let ds = cur[1].wrapping_sub(prev[1]) as f64;
    let di = cur[2].wrapping_sub(prev[2]) as f64;
    let tot = du + ds + di;
    if tot <= 0.0 {
        return None;
    }
    let user = ((du / tot) * 1000.0).round() / 10.0;
    let sys = ((ds / tot) * 1000.0).round() / 10.0;
    let idle = ((di / tot) * 1000.0).round() / 10.0;
    let used = ((100.0 - idle).max(0.0) * 10.0).round() / 10.0;
    Some((user, sys, idle, used))
}

#[cfg(not(target_os = "macos"))]
pub fn cpu_usage_ticks() -> Option<(f64, f64, f64, f64)> {
    None
}

#[cfg(target_os = "macos")]
fn macos_mem_used(total: u64) -> (u64, u64) {
    let bd = collect_memory_breakdown(total);
    let used = (bd.used_gb * 1_073_741_824.0) as u64;
    let used = used.min(total);
    (used, total.saturating_sub(used))
}

pub fn collect_system_stats() -> HostSystemStats {
    let hostname = hostname_string();
    let mut loads = [0.0f64; 3];
    let nloads = unsafe { libc::getloadavg(loads.as_mut_ptr(), 3) };
    let (l1, l5, l15) = if nloads == 3 {
        (
            (loads[0] * 100.0).round() / 100.0,
            (loads[1] * 100.0).round() / 100.0,
            (loads[2] * 100.0).round() / 100.0,
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let load_pct = if cpus > 0 {
        (((l1 / cpus as f64) * 1000.0).round() / 10.0).min(200.0)
    } else {
        0.0
    };
    let disk = root_disk_details();
    let disk_pct = disk.map(|d| d.0);
    let disk_used_gb = disk.map(|d| d.1);
    let disk_total_gb = disk.map(|d| d.2);
    let disk_free_gb = disk.map(|d| d.3);

    #[cfg(target_os = "macos")]
    {
        let total = sysctl_u64("hw.memsize").unwrap_or(0);
        let (used, free) = macos_mem_used(total);
        let bd = collect_memory_breakdown(total);
        let up_sec = uptime_seconds();
        HostSystemStats {
            hostname,
            os: "Darwin".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            os_version: sysctl_string("kern.osproductversion").unwrap_or_default(),
            cpu: cpu_brand_string(),
            cpus,
            ncpu: cpus,
            uptime_sec: up_sec,
            uptime_hours: ((up_sec as f64 / 3600.0) * 10.0).round() / 10.0,
            uptime: format_uptime_short(up_sec),
            load: format!("{l1:.2} / {l5:.2} / {l15:.2}"),
            load_1: l1,
            load_5: l5,
            load_15: l15,
            load1: l1,
            load5: l5,
            load15: l15,
            load_pct,
            mem_total_bytes: total,
            mem_used_bytes: used,
            mem_free_bytes: free,
            mem_total_gb: bd.total_gb,
            mem_used_gb: bd.used_gb,
            mem_free_gb: bd.free_gb,
            mem_pct: bd.used_pct,
            mem_used_pct: bd.used_pct,
            mem_free_pct: bd.free_pct,
            disk_pct,
            disk_used_gb,
            disk_total_gb,
            disk_free_gb,
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        HostSystemStats {
            hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            os_version: String::new(),
            cpu: "CPU".to_string(),
            cpus,
            ncpu: cpus,
            uptime_sec: 0,
            uptime_hours: 0.0,
            uptime: "0s".to_string(),
            load: format!("{l1:.2} / {l5:.2} / {l15:.2}"),
            load_1: l1,
            load_5: l5,
            load_15: l15,
            load1: l1,
            load5: l5,
            load15: l15,
            load_pct,
            mem_total_bytes: 0,
            mem_used_bytes: 0,
            mem_free_bytes: 0,
            mem_total_gb: 0.0,
            mem_used_gb: 0.0,
            mem_free_gb: 0.0,
            mem_pct: 0.0,
            mem_used_pct: 0.0,
            mem_free_pct: 100.0,
            disk_pct,
            disk_used_gb,
            disk_total_gb,
            disk_free_gb,
        }
    }
}

pub fn root_disk_details() -> Option<(f64, f64, f64, f64)> {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c"/".as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let bsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let blocks = st.f_blocks as u64;
    if blocks == 0 || bsize == 0 {
        return None;
    }
    let total = blocks.saturating_mul(bsize);
    let avail = (st.f_bavail as u64).saturating_mul(bsize);
    let used = total.saturating_sub(avail);
    let pct = ((used as f64 / total as f64) * 1000.0).round() / 10.0;
    let to_gb = |b: u64| ((b as f64 / 1_073_741_824.0) * 10.0).round() / 10.0;
    Some((pct.clamp(0.0, 100.0), to_gb(used), to_gb(total), to_gb(avail)))
}

pub fn root_disk_usage() -> Option<(f64, f64)> {
    let (pct, used_gb, _, _) = root_disk_details()?;
    Some((pct, used_gb))
}

#[cfg(target_os = "macos")]
pub fn host_net_bytes() -> (u64, u64) {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > 4 * 1024 * 1024 {
        return (0, 0);
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return (0, 0);
    }

    let limit = len.min(buf.len());
    let mut offset = 0usize;
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let hdr_size = std::mem::size_of::<libc::if_msghdr2>();

    while offset + hdr_size <= limit {
        let hdr = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<libc::if_msghdr2>()) };
        let msglen = hdr.ifm_msglen as usize;
        if msglen == 0 || offset + msglen > limit {
            break;
        }
        if hdr.ifm_type as i32 == libc::RTM_IFINFO2
            && (hdr.ifm_flags & libc::IFF_UP) != 0
            && (hdr.ifm_flags & libc::IFF_LOOPBACK) == 0
        {
            let mut name_buf = [0i8; libc::IF_NAMESIZE + 1];
            let p = unsafe { libc::if_indextoname(hdr.ifm_index as libc::c_uint, name_buf.as_mut_ptr()) };
            if !p.is_null() {
                let cstr = unsafe { std::ffi::CStr::from_ptr(name_buf.as_ptr()) };
                let if_name = cstr.to_string_lossy();
                // Count physical/tunnel LAN interfaces while skipping virtual Apple AWDL/loopback noise.
                if if_name.starts_with("en") || if_name.starts_with("bridge") || if_name.starts_with("utun") {
                    rx_total = rx_total.saturating_add(hdr.ifm_data.ifi_ibytes);
                    tx_total = tx_total.saturating_add(hdr.ifm_data.ifi_obytes);
                }
            }
        }
        offset += msglen;
    }
    (rx_total, tx_total)
}

#[cfg(not(target_os = "macos"))]
pub fn host_net_bytes() -> (u64, u64) {
    (0, 0)
}

fn hostname_string() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    "localhost".to_string()
}
