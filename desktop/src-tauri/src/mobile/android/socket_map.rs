//! Live Android socket-to-PID attribution tracker for transparent TUN capture.
//!
//! When an Android emulator routes traffic through host `utun`, the host OS sees every
//! connection as belonging to `qemu-system-*` / `netsimd` / `emulator`. This tracker
//! polls `ss -tunap` + `ps -A -o PID,NAME` over `adb shell` while mobile capture is active
//! (and accepts instant hints from eBPF `ecapture` events) so HTTP, TCP, and UDP entries
//! are attributed to the real Android-internal PID and full package name.

use super::adb;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(450);
const POLL_TIMEOUT: Duration = Duration::from_secs(2);
const ON_DEMAND_TIMEOUT: Duration = Duration::from_millis(450);
const ON_DEMAND_MIN_GAP: Duration = Duration::from_millis(100);
const SNAPSHOT_CMD: &str = r#"ss -tunap 2>/dev/null; echo "---PS---"; ps -A -o PID,NAME 2>/dev/null"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[derive(Default)]
struct SocketCache {
    endpoints: HashMap<(SocketProto, String, u16), (u32, String, Instant)>,
    pid_names: HashMap<u32, String>,
}

impl SocketCache {
    fn prune(&mut self, now: Instant) {
        self.endpoints
            .retain(|_, (_, _, ts)| now.saturating_duration_since(*ts) < CACHE_TTL);
    }

    fn apply_snapshot(
        &mut self,
        pid_names: HashMap<u32, String>,
        rows: Vec<(SocketProto, String, u16, u32, String)>,
    ) {
        let now = Instant::now();
        self.prune(now);
        if !pid_names.is_empty() {
            self.pid_names = pid_names;
        }
        for (proto, ip, port, pid, name) in rows {
            self.endpoints.insert((proto, ip, port), (pid, name, now));
        }
    }

    fn clear(&mut self) {
        self.endpoints.clear();
        self.pid_names.clear();
    }
}

pub struct AndroidSocketTracker {
    active_target: Mutex<Option<(String, String)>>, // (adb_bin, serial)
    stop_flag: Mutex<Option<Arc<AtomicBool>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    cache: Arc<RwLock<SocketCache>>,
    refresh_gate: Mutex<Option<Instant>>,
}

impl Default for AndroidSocketTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AndroidSocketTracker {
    pub fn new() -> Self {
        Self {
            active_target: Mutex::new(None),
            stop_flag: Mutex::new(None),
            worker: Mutex::new(None),
            cache: Arc::new(RwLock::new(SocketCache::default())),
            refresh_gate: Mutex::new(None),
        }
    }

    pub fn active_serial(&self) -> Option<String> {
        self.active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, s)| s.clone())
    }

    pub fn active_target(&self) -> Option<(String, String)> {
        self.active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn clear_cache(&self) {
        self.cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        *self.refresh_gate.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn activate(&self, adb_bin: String, serial: String) {
        self.deactivate();

        let stop = Arc::new(AtomicBool::new(false));
        *self
            .active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((adb_bin.clone(), serial.clone()));
        *self.stop_flag.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&stop));

        // Perform an immediate snapshot so the very first connection hits warm cache.
        self.run_snapshot_into_cache(&adb_bin, &serial, POLL_TIMEOUT);

        let cache = Arc::clone(&self.cache);
        let handle = thread::Builder::new()
            .name("rustsuite-android-sockmap".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if let Some((pid_names, rows)) = fetch_snapshot(&adb_bin, &serial, POLL_TIMEOUT)
                    {
                        cache
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .apply_snapshot(pid_names, rows);
                    }
                    let deadline = Instant::now() + POLL_INTERVAL;
                    while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            })
            .ok();
        *self.worker.lock().unwrap_or_else(|e| e.into_inner()) = handle;
    }

    pub fn deactivate(&self) {
        if let Some(flag) = self
            .stop_flag
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            flag.store(true, Ordering::Relaxed);
        }
        *self
            .active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(handle) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
        self.cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        *self.refresh_gate.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn record_ebpf_hint(&self, pid: u32, pname: Option<&str>, remote: Option<&str>) {
        if pid == 0 {
            return;
        }
        let Some(remote_raw) = remote.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        let Some((ip, port)) = normalize_peer_ip_port(remote_raw) else {
            return;
        };
        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let best_name = cache
            .pid_names
            .get(&pid)
            .cloned()
            .or_else(|| pname.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
            .unwrap_or_else(|| format!("pid-{pid}"));
        cache
            .endpoints
            .insert((SocketProto::Tcp, ip, port), (pid, best_name, Instant::now()));
    }

    pub fn resolve_pid_name(&self, pid: u32) -> Option<String> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .pid_names
            .get(&pid)
            .cloned()
    }

    pub fn resolve_tcp(&self, dst_ip: &str, dst_port: u16) -> Option<(u32, String)> {
        let (adb_bin, serial) = self
            .active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        let norm_ip = normalize_ip_only(dst_ip)?;

        if let Some(hit) = self.lookup_cached(SocketProto::Tcp, &norm_ip, dst_port) {
            return Some(hit);
        }

        // Coalesced on-demand refresh on cache miss so bursts of new connections
        // never spawn parallel `adb shell` processes.
        let should_refresh = {
            let mut gate = self.refresh_gate.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if gate.is_none_or(|prev| now.saturating_duration_since(prev) >= ON_DEMAND_MIN_GAP) {
                *gate = Some(now);
                true
            } else {
                false
            }
        };
        if should_refresh {
            self.run_snapshot_into_cache(&adb_bin, &serial, ON_DEMAND_TIMEOUT);
        }

        self.lookup_cached(SocketProto::Tcp, &norm_ip, dst_port)
    }

    pub fn resolve_udp_cached(&self, dst_ip: &str, dst_port: u16) -> Option<(u32, String)> {
        let norm_ip = normalize_ip_only(dst_ip)?;
        self.lookup_cached(SocketProto::Udp, &norm_ip, dst_port)
    }

    fn lookup_cached(&self, proto: SocketProto, norm_ip: &str, port: u16) -> Option<(u32, String)> {
        let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
        let (pid, name, ts) = cache
            .endpoints
            .get(&(proto, norm_ip.to_string(), port))?;
        if ts.elapsed() >= CACHE_TTL {
            return None;
        }
        let best_name = cache
            .pid_names
            .get(pid)
            .cloned()
            .unwrap_or_else(|| name.clone());
        Some((*pid, best_name))
    }

    fn run_snapshot_into_cache(&self, adb_bin: &str, serial: &str, timeout: Duration) {
        if let Some((pid_names, rows)) = fetch_snapshot(adb_bin, serial, timeout) {
            self.cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .apply_snapshot(pid_names, rows);
        }
    }
}

pub fn is_emulator_host_process(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower == "emulator" || lower.contains("qemu-system") || lower.contains("netsimd")
}

fn normalize_ip_only(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(stripped) = s.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        s = stripped;
    }
    if let Some((ip_part, _iface)) = s.split_once('%') {
        s = ip_part;
    }
    let lower = s.to_ascii_lowercase();
    let ip = lower.strip_prefix("::ffff:").unwrap_or(&lower);
    if matches!(ip, "*" | "0.0.0.0" | "::" | "127.0.0.1" | "::1" | "") {
        return None;
    }
    Some(ip.to_string())
}

pub fn normalize_peer_ip_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*:*" {
        return None;
    }
    let (host_raw, port_raw) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let p = tail.strip_prefix(':')?;
        (h, p)
    } else {
        trimmed.rsplit_once(':')?
    };
    let port: u16 = port_raw.parse().ok()?;
    if port == 0 {
        return None;
    }
    let ip = normalize_ip_only(host_raw)?;
    Some((ip, port))
}

fn extract_ss_user_process(line: &str) -> Option<(u32, String)> {
    let users_idx = line.find("users:((")?;
    let rest = &line[users_idx + "users:((".len()..];
    let comm = if let Some(q) = rest.strip_prefix('"') {
        let end_q = q.find('"')?;
        q[..end_q].trim().to_string()
    } else {
        String::new()
    };
    let pid_idx = rest.find("pid=")?;
    let pid_tail = &rest[pid_idx + 4..];
    let pid_digits: String = pid_tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    let pid: u32 = pid_digits.parse().ok()?;
    if pid == 0 {
        return None;
    }
    Some((pid, comm))
}

pub fn parse_ss_and_ps_snapshot(
    text: &str,
) -> (HashMap<u32, String>, Vec<(SocketProto, String, u16, u32, String)>) {
    let (ss_section, ps_section) = match text.split_once("---PS---") {
        Some((a, b)) => (a, b),
        None => (text, ""),
    };

    let mut pid_names: HashMap<u32, String> = HashMap::new();
    for line in ps_section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("PID") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid_s) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        let Some(name) = parts.next() else {
            continue;
        };
        if pid > 0 && !name.is_empty() {
            pid_names.insert(pid, name.to_string());
        }
    }

    let mut rows = Vec::new();
    for line in ss_section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Netid") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(netid) = parts.next() else {
            continue;
        };
        let proto = if netid.starts_with("tcp") {
            SocketProto::Tcp
        } else if netid.starts_with("udp") {
            SocketProto::Udp
        } else {
            continue;
        };
        let Some(_state) = parts.next() else {
            continue;
        };
        let Some(_recv_q) = parts.next() else {
            continue;
        };
        let Some(_send_q) = parts.next() else {
            continue;
        };
        let Some(_local) = parts.next() else {
            continue;
        };
        let Some(peer) = parts.next() else {
            continue;
        };
        let Some((ip, port)) = normalize_peer_ip_port(peer) else {
            continue;
        };
        let Some((pid, comm)) = extract_ss_user_process(trimmed) else {
            continue;
        };
        let full_name = pid_names
            .get(&pid)
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if !comm.is_empty() {
                    comm
                } else {
                    format!("pid-{pid}")
                }
            });
        rows.push((proto, ip, port, pid, full_name));
    }

    (pid_names, rows)
}

fn fetch_snapshot(
    adb_bin: &str,
    serial: &str,
    timeout: Duration,
) -> Option<(HashMap<u32, String>, Vec<(SocketProto, String, u16, u32, String)>)> {
    let out = adb::adb_exec(adb_bin, &["-s", serial, "shell", SNAPSHOT_CMD], timeout).ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_ss_and_ps_snapshot(&out.stdout_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_tunap_ipv4_and_v4mapped_ipv6_with_full_package_names() {
        let sample = r#"Netid  State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
udp    ESTAB      0      0      10.0.2.16%wlan0:40123             8.8.8.8:53                   users:((".android.chrome",pid=20527,fd=90))
tcp    ESTAB      0      0      127.0.0.1:50462                  127.0.0.1:59195              users:(("ecapture",pid=22314,fd=3))
tcp    ESTAB      0      0      [::ffff:10.0.2.16]:45268         [::ffff:172.217.117.4]:443   users:((".gms.persistent",pid=1109,fd=193))
tcp    ESTAB      0      0      10.0.2.16:51234                  93.184.216.34:443            users:((".android.chrome",pid=20527,fd=132))
tcp    LISTEN     0      4      *:8080                           *:*                          users:(("adbd",pid=1669,fd=50))
---PS---
  PID NAME
 1109 com.google.android.gms.persistent
20527 com.android.chrome
22314 ecapture
"#;

        let (pid_names, rows) = parse_ss_and_ps_snapshot(sample);
        assert_eq!(pid_names.get(&20527).map(String::as_str), Some("com.android.chrome"));
        assert_eq!(
            pid_names.get(&1109).map(String::as_str),
            Some("com.google.android.gms.persistent")
        );
        // Loopback 127.0.0.1 and wildcard LISTEN *:* must be excluded.
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[0],
            (SocketProto::Udp, "8.8.8.8".to_string(), 53, 20527, "com.android.chrome".to_string())
        );
        assert_eq!(
            rows[1],
            (
                SocketProto::Tcp,
                "172.217.117.4".to_string(),
                443,
                1109,
                "com.google.android.gms.persistent".to_string()
            )
        );
        assert_eq!(
            rows[2],
            (
                SocketProto::Tcp,
                "93.184.216.34".to_string(),
                443,
                20527,
                "com.android.chrome".to_string()
            )
        );
        assert!(is_emulator_host_process("qemu-system-aarch64"));
        assert!(is_emulator_host_process("netsimd"));
        assert!(is_emulator_host_process("emulator"));
        assert!(!is_emulator_host_process("Google Chrome"));
    }
}
