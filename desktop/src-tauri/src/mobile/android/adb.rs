//! Safe, timeout-bounded ADB command wrapper.

use super::super::types::{
    validate_adb_serial, validate_keyevent, validate_log_tag, validate_package_name,
    validate_safe_input_text, MobileDeviceCapabilitiesDto, MobileLogEntryDto,
    MobileScreenshotResultDto, ProbeBackendKind,
};
use base64::Engine as _;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_ADB_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_SCREENSHOT_BYTES: usize = 12 * 1024 * 1024;
const MAX_UI_DUMP_BYTES: usize = 512 * 1024;
const MAX_CMD_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

#[derive(Clone, Debug)]
pub struct ConnectedAdbDevice {
    pub serial: String,
    pub state: String, // "device" | "offline" | "unauthorized" | ...
    pub model: Option<String>,
    pub device_name: Option<String>,
    pub is_emulator: bool,
}

#[derive(Debug)]
pub struct CmdOutput {
    pub status_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        self.status_code == Some(0)
    }

    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).to_string()
    }
}

fn read_bounded<R: Read + Send + 'static>(mut reader: R, limit: usize) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        while out.len() < limit {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(limit - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
                Err(_) => break,
            }
        }
        out
    })
}

pub fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout: usize,
) -> Result<CmdOutput, String> {
    let mut child = super::sdk_command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn '{}': {}", program, e))?;

    let stdout_handle = child
        .stdout
        .take()
        .map(|r| read_bounded(r, max_stdout));
    let stderr_handle = child
        .stderr
        .take()
        .map(|r| read_bounded(r, 256 * 1024));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "Command '{} {}' timed out after {}s.",
                        program,
                        args.join(" "),
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("Failed waiting for '{}': {}", program, e));
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(CmdOutput {
        status_code: status.code(),
        stdout,
        stderr,
    })
}

pub fn adb_exec(adb: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, String> {
    run_command_with_timeout(adb, args, timeout, MAX_CMD_OUTPUT_BYTES)
}

pub fn ensure_adb_root(adb: &str, serial: &str) -> Result<bool, String> {
    let serial = validate_adb_serial(serial)?;
    if let Ok(out) = adb_shell(adb, &serial, &["id"], Duration::from_secs(4)) {
        if out.success() && out.stdout_lossy().contains("uid=0") {
            return Ok(true);
        }
    }
    let root_out = adb_exec(adb, &["-s", &serial, "root"], Duration::from_secs(10))?;
    let combined = format!("{} {}", root_out.stdout_lossy(), root_out.stderr_lossy());
    if !root_out.success() || combined.to_ascii_lowercase().contains("cannot run as root") {
        return Ok(false);
    }
    // Wait for adbd restart after `adb root`
    thread::sleep(Duration::from_millis(600));
    let _ = adb_exec(adb, &["-s", &serial, "wait-for-device"], Duration::from_secs(15));
    for _ in 0..5 {
        if let Ok(out) = adb_shell(adb, &serial, &["id"], Duration::from_secs(4)) {
            if out.success() && out.stdout_lossy().contains("uid=0") {
                return Ok(true);
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    Ok(false)
}

pub fn adb_shell(adb: &str, serial: &str, shell_args: &[&str], timeout: Duration) -> Result<CmdOutput, String> {
    let serial = validate_adb_serial(serial)?;
    let mut args = Vec::with_capacity(3 + shell_args.len());
    args.push("-s");
    args.push(&serial);
    args.push("shell");
    args.extend_from_slice(shell_args);
    adb_exec(adb, &args, timeout)
}

pub fn parse_adb_devices_output(text: &str) -> Vec<ConnectedAdbDevice> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with("List of devices")
            || line.starts_with('*')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        // On Linux a device without a matching udev rule is listed as "no permissions".
        let state = if state == "no" && parts.clone().next() == Some("permissions") {
            "no_permissions"
        } else {
            state
        };
        let mut model = None;
        let mut device_name = None;
        for kv in parts {
            if let Some(v) = kv.strip_prefix("model:") {
                model = Some(v.replace('_', " "));
            } else if let Some(v) = kv.strip_prefix("device:") {
                device_name = Some(v.to_string());
            }
        }
        let is_emulator = serial.starts_with("emulator-");
        out.push(ConnectedAdbDevice {
            serial: serial.to_string(),
            state: state.to_string(),
            model,
            device_name,
            is_emulator,
        });
    }
    out
}

pub fn list_connected_devices(adb: &str) -> Result<Vec<ConnectedAdbDevice>, String> {
    let out = adb_exec(adb, &["devices", "-l"], DEFAULT_ADB_TIMEOUT)?;
    if !out.success() {
        return Err(format!("adb devices failed: {}", out.stderr_lossy().trim()));
    }
    Ok(parse_adb_devices_output(&out.stdout_lossy()))
}

pub fn query_avd_name(adb: &str, serial: &str) -> Option<String> {
    let out = adb_exec(
        adb,
        &["-s", serial, "emu", "avd", "name"],
        Duration::from_secs(3),
    )
    .ok()?;
    if !out.success() {
        return None;
    }
    out.stdout_lossy()
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.eq_ignore_ascii_case("ok"))
        .map(|s| s.to_string())
}

pub fn inspect_device_capabilities(adb: &str, serial: &str) -> MobileDeviceCapabilitiesDto {
    let get_prop = |prop: &str| -> Option<String> {
        let out = adb_shell(adb, serial, &["getprop", prop], Duration::from_secs(4)).ok()?;
        if !out.success() {
            return None;
        }
        let s = out.stdout_lossy().trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    };

    let api_level = get_prop("ro.build.version.sdk").and_then(|s| s.parse::<u32>().ok());
    let abi = get_prop("ro.product.cpu.abi");
    let build_type = get_prop("ro.build.type").unwrap_or_default();
    let debuggable_prop = get_prop("ro.debuggable").unwrap_or_default();
    let debuggable_build = debuggable_prop == "1" || build_type == "userdebug" || build_type == "eng";
    let root_capable = debuggable_build;
    let global_jdwp_enabled = get_prop("persist.debug.dalvik.vm.jdwp.enabled").as_deref() == Some("1");

    let kernel_version = adb_shell(adb, serial, &["uname", "-r"], Duration::from_secs(4))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_lossy().trim().to_string())
        .filter(|s| !s.is_empty());

    let btf_available = adb_shell(
        adb,
        serial,
        &["test", "-f", "/sys/kernel/btf/vmlinux"],
        Duration::from_secs(4),
    )
    .map(|o| o.success())
    .unwrap_or(false);

    let atrace_available = adb_shell(adb, serial, &["which", "atrace"], Duration::from_secs(4))
        .map(|o| o.success() && !o.stdout_lossy().trim().is_empty())
        .unwrap_or(false);

    let mut supported_backends = vec![ProbeBackendKind::JdwpArt];
    if kernel_at_least(kernel_version.as_deref(), 5, 10) && root_capable {
        supported_backends.push(ProbeBackendKind::EbpfUprobe);
    }
    supported_backends.push(ProbeBackendKind::LldbNative);
    if atrace_available {
        supported_backends.push(ProbeBackendKind::AndroidTrace);
    }

    MobileDeviceCapabilitiesDto {
        api_level,
        abi,
        kernel_version,
        btf_available,
        root_capable,
        debuggable_build,
        global_jdwp_enabled,
        atrace_available,
        supported_backends,
    }
}

pub fn kernel_at_least(kernel: Option<&str>, min_major: u32, min_minor: u32) -> bool {
    let Some(k) = kernel else {
        return false;
    };
    let mut parts = k
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let Some(major) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor) >= (min_major, min_minor)
}

pub fn list_packages(adb: &str, serial: &str, filter: Option<&str>) -> Result<Vec<String>, String> {
    let out = adb_shell(adb, serial, &["pm", "list", "packages"], DEFAULT_ADB_TIMEOUT)?;
    if !out.success() {
        return Err(format!("pm list packages failed: {}", out.stderr_lossy().trim()));
    }
    let needle = filter.map(|f| f.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut pkgs: Vec<String> = out
        .stdout_lossy()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:"))
        .filter(|p| needle.is_empty() || p.to_ascii_lowercase().contains(&needle))
        .map(|p| p.to_string())
        .collect();
    pkgs.sort();
    Ok(pkgs)
}

pub fn list_user_apps(adb: &str, serial: &str, filter: Option<&str>) -> Result<Vec<String>, String> {
    const WELL_KNOWN: &[&str] = &[
        "com.android.chrome",
        "com.android.settings",
        "com.android.vending",
        "com.google.android.apps.maps",
        "com.google.android.youtube",
    ];
    let needle = filter.map(|f| f.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut user_pkgs = Vec::new();
    if let Ok(out) = adb_shell(adb, serial, &["pm", "list", "packages", "-3"], DEFAULT_ADB_TIMEOUT) {
        if out.success() {
            for line in out.stdout_lossy().lines() {
                if let Some(p) = line.trim().strip_prefix("package:") {
                    if needle.is_empty() || p.to_ascii_lowercase().contains(&needle) {
                        user_pkgs.push(p.to_string());
                    }
                }
            }
        }
    }
    user_pkgs.sort();
    user_pkgs.dedup();

    let mut seen: std::collections::HashSet<String> = user_pkgs.iter().cloned().collect();
    if let Ok(all_out) = adb_shell(adb, serial, &["pm", "list", "packages"], DEFAULT_ADB_TIMEOUT) {
        if all_out.success() {
            let installed: std::collections::HashSet<String> = all_out
                .stdout_lossy()
                .lines()
                .filter_map(|l| l.trim().strip_prefix("package:").map(str::to_string))
                .collect();
            for &pkg in WELL_KNOWN {
                if installed.contains(pkg)
                    && !seen.contains(pkg)
                    && (needle.is_empty() || pkg.contains(&needle))
                {
                    seen.insert(pkg.to_string());
                    user_pkgs.push(pkg.to_string());
                }
            }
        }
    }
    Ok(user_pkgs)
}

pub fn check_network_wired(adb: &str, serial: &str, ca_hash: Option<&str>) -> (bool, bool) {
    let valid_hash = ca_hash.and_then(|h| {
        let trimmed = h.trim();
        if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(trimmed)
        } else {
            None
        }
    });
    let cmd = match valid_hash {
        Some(h) => format!(
            "echo PROXY=$(settings get global http_proxy 2>/dev/null); if test -r /apex/com.android.conscrypt/cacerts/{h}.0 -o -r /system/etc/security/cacerts/{h}.0; then echo CA=1; else echo CA=0; fi"
        ),
        None => "echo PROXY=$(settings get global http_proxy 2>/dev/null); echo CA=0".to_string(),
    };
    let Ok(out) = adb_exec(adb, &["-s", serial, "shell", &cmd], Duration::from_secs(4)) else {
        return (false, false);
    };
    if !out.success() {
        return (false, false);
    }
    let mut proxy_wired = false;
    let mut ca_installed = false;
    for line in out.stdout_lossy().lines() {
        let t = line.trim();
        if let Some(p) = t.strip_prefix("PROXY=") {
            let pv = p.trim();
            proxy_wired = !pv.is_empty() && pv != ":0" && pv != "null";
        } else if t == "CA=1" {
            ca_installed = true;
        }
    }
    (proxy_wired, ca_installed)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidProcessRow {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub uid: u32,
    pub name: String,
}

pub fn parse_android_ps_rows(text: &str) -> Vec<AndroidProcessRow> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("PID") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid_s) = parts.next() else {
            continue;
        };
        let Some(ppid_s) = parts.next() else {
            continue;
        };
        let Some(uid_s) = parts.next() else {
            continue;
        };
        let Some(name_s) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        let ppid = ppid_s.parse::<u32>().ok().filter(|&v| v > 0);
        let uid = uid_s.parse::<u32>().unwrap_or(0);
        if pid == 0 || name_s.is_empty() {
            continue;
        }
        rows.push(AndroidProcessRow {
            pid,
            ppid,
            uid,
            name: name_s.to_string(),
        });
    }
    rows
}

fn base_android_package_name(name: &str) -> &str {
    let before_colon = name.split(':').next().unwrap_or(name);
    before_colon.strip_suffix("_zygote").unwrap_or(before_colon)
}

/// Resolves all Android PIDs belonging to `root_pid` and its child/companion processes.
///
/// For Android app UIDs (`10_000..90_000`), sibling processes (`:privileged_process0`,
/// `_zygote`, sandboxed renderers) are forked from `zygote64` rather than directly from
/// the main app PID, so we seed matching UID and `<base_pkg>:*` / `<base_pkg>_*` companions
/// and union all POSIX PPID descendants using `process_tree`.
pub fn resolve_android_related_pids(root_pid: u32, rows: &[AndroidProcessRow]) -> Vec<u32> {
    let edges: Vec<(u32, Option<u32>)> = rows.iter().map(|r| (r.pid, r.ppid)).collect();
    let children_map = crate::process_tree::build_children_map(&edges);

    let mut seeds: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    seeds.insert(root_pid);

    if let Some(root_row) = rows.iter().find(|r| r.pid == root_pid) {
        if (10_000..90_000).contains(&root_row.uid) {
            let base_pkg = base_android_package_name(&root_row.name);
            let colon_prefix = format!("{base_pkg}:");
            let under_prefix = format!("{base_pkg}_");
            for r in rows {
                let same_uid = r.uid == root_row.uid;
                let same_pkg = !base_pkg.is_empty()
                    && (r.name == base_pkg
                        || r.name.starts_with(&colon_prefix)
                        || r.name.starts_with(&under_prefix));
                if same_uid || same_pkg {
                    seeds.insert(r.pid);
                }
            }
        }
    }

    let mut all: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for seed in seeds {
        for p in crate::process_tree::collect_descendant_pids(seed, &children_map) {
            all.insert(p);
        }
    }
    all.into_iter().collect()
}

pub fn list_android_processes_tree(
    adb: &str,
    serial: &str,
) -> Result<Vec<crate::process_tree::RunningProcessDto>, String> {
    let out = adb_shell(
        adb,
        serial,
        &["ps", "-A", "-o", "PID,PPID,UID,NAME"],
        DEFAULT_ADB_TIMEOUT,
    )?;
    if !out.success() {
        return Err(format!("ps failed: {}", out.stderr_lossy().trim()));
    }
    let rows = parse_android_ps_rows(&out.stdout_lossy());
    let mut ranked: Vec<(u8, u8, String, u32, crate::process_tree::RunningProcessDto)> =
        Vec::new();

    for r in &rows {
        if r.name.starts_with('[') && r.name.ends_with(']') {
            continue;
        }
        let child_count = resolve_android_related_pids(r.pid, &rows)
            .len()
            .saturating_sub(1);
        let group = if (10_000..90_000).contains(&r.uid) {
            0
        } else if r.uid < 10_000 {
            1
        } else {
            2
        };
        let is_sub = if r.name.contains(':') || r.name.ends_with("_zygote") {
            1
        } else {
            0
        };
        ranked.push((
            group,
            is_sub,
            r.name.to_ascii_lowercase(),
            r.pid,
            crate::process_tree::RunningProcessDto {
                pid: r.pid,
                ppid: r.ppid,
                name: r.name.clone(),
                child_count,
            },
        ));
    }

    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    Ok(ranked.into_iter().map(|(_, _, _, _, dto)| dto).collect())
}

pub fn resolve_android_process_tree(
    adb: &str,
    serial: &str,
    root_pid: u32,
    include_children: bool,
) -> Result<crate::process_tree::ProcessTreeSnapshotDto, String> {
    let out = adb_shell(
        adb,
        serial,
        &["ps", "-A", "-o", "PID,PPID,UID,NAME"],
        DEFAULT_ADB_TIMEOUT,
    )?;
    if !out.success() {
        return Err(format!("ps failed: {}", out.stderr_lossy().trim()));
    }
    let rows = parse_android_ps_rows(&out.stdout_lossy());
    let root_row = rows.iter().find(|r| r.pid == root_pid);
    let alive = root_row.is_some();
    let root_name = root_row.map(|r| r.name.clone());
    let pids = if include_children {
        resolve_android_related_pids(root_pid, &rows)
    } else {
        vec![root_pid]
    };
    let child_count = pids.len().saturating_sub(1);
    Ok(crate::process_tree::ProcessTreeSnapshotDto {
        root_pid,
        root_name,
        alive,
        include_children,
        pids,
        child_count,
    })
}

pub fn list_processes(adb: &str, serial: &str, filter: Option<&str>) -> Result<Vec<String>, String> {
    let out = adb_shell(adb, serial, &["ps", "-A", "-o", "PID,NAME"], DEFAULT_ADB_TIMEOUT)?;
    if !out.success() {
        return Err(format!("ps failed: {}", out.stderr_lossy().trim()));
    }
    let needle = filter.map(|f| f.trim().to_ascii_lowercase()).unwrap_or_default();
    let items: Vec<String> = out
        .stdout_lossy()
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| needle.is_empty() || l.to_ascii_lowercase().contains(&needle))
        .map(|l| l.to_string())
        .collect();
    Ok(items)
}

pub fn is_boot_completed(adb: &str, serial: &str) -> bool {
    adb_shell(adb, serial, &["getprop", "sys.boot_completed"], Duration::from_secs(3))
        .ok()
        .filter(|o| o.success())
        .is_some_and(|o| o.stdout_lossy().trim() == "1")
}

pub fn is_confirmed_emulator(adb: &str, serial: &str) -> bool {
    if serial.starts_with("emulator-") {
        if query_avd_name(adb, serial).is_some() {
            return true;
        }
    }
    adb_shell(adb, serial, &["getprop", "ro.kernel.qemu"], Duration::from_secs(3))
        .ok()
        .filter(|o| o.success())
        .is_some_and(|o| o.stdout_lossy().trim() == "1")
}

pub fn verify_pid_belongs_to_package(adb: &str, serial: &str, pid: u32, package: &str) -> Result<bool, String> {
    let pkg = validate_package_name(package)?;
    let out = adb_shell(adb, serial, &["pidof", &pkg], Duration::from_secs(5))?;
    if out.success() {
        if out.stdout_lossy().split_whitespace().any(|tok| tok.parse::<u32>().ok() == Some(pid)) {
            return Ok(true);
        }
    }
    let cmdline_path = format!("/proc/{pid}/cmdline");
    if let Ok(cmd) = adb_shell(adb, serial, &["cat", &cmdline_path], Duration::from_secs(4)) {
        if cmd.success() {
            let text = String::from_utf8_lossy(&cmd.stdout);
            let name = text.split('\0').next().unwrap_or("").trim();
            if name == pkg || name.starts_with(&format!("{pkg}:")) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn clear_logcat(adb: &str, serial: &str) -> Result<(), String> {
    let serial = validate_adb_serial(serial)?;
    let out = adb_exec(adb, &["-s", &serial, "logcat", "-c"], Duration::from_secs(6))?;
    if !out.success() {
        return Err(format!("logcat -c failed: {}", out.stderr_lossy().trim()));
    }
    Ok(())
}

pub fn pidof_package(adb: &str, serial: &str, package: &str) -> Result<Option<u32>, String> {
    let pkg = validate_package_name(package)?;
    let out = adb_shell(adb, serial, &["pidof", &pkg], Duration::from_secs(5))?;
    if !out.success() {
        return Ok(None);
    }
    Ok(out
        .stdout_lossy()
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u32>().ok()))
}

pub fn list_jdwp_pids(adb: &str, serial: &str) -> Result<Vec<u32>, String> {
    let serial = validate_adb_serial(serial)?;
    // `adb jdwp` is a continuous stream that never exits on its own; capture briefly then terminate.
    let mut child = super::sdk_command(adb)
        .args(["-s", &serial, "jdwp"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed spawning adb jdwp: {e}"))?;
    let stdout_handle = child
        .stdout
        .take()
        .map(|r| read_bounded(r, 128 * 1024));
    thread::sleep(Duration::from_millis(450));
    let _ = child.kill();
    let _ = child.wait();
    let raw = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let mut pids = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&raw).lines() {
        if let Ok(pid) = line.trim().parse::<u32>() {
            pids.insert(pid);
        }
    }
    Ok(pids.into_iter().collect())
}

pub fn install_apk(adb: &str, serial: &str, apk_path: &str) -> Result<String, String> {
    let serial = validate_adb_serial(serial)?;
    let path = Path::new(apk_path.trim());
    if !path.is_file() {
        return Err(format!("APK file not found: '{}'.", path.display()));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext != "apk" {
        return Err("Only .apk files are supported for Android install.".to_string());
    }
    let path_str = path.to_string_lossy().to_string();
    let out = adb_exec(
        adb,
        &["-s", &serial, "install", "-r", &path_str],
        Duration::from_secs(90),
    )?;
    if !out.success() {
        return Err(format!(
            "adb install failed: {} {}",
            out.stdout_lossy().trim(),
            out.stderr_lossy().trim()
        ));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

pub fn launch_app(adb: &str, serial: &str, package: &str) -> Result<String, String> {
    let pkg = validate_package_name(package)?;
    let out = adb_shell(
        adb,
        serial,
        &["monkey", "-p", &pkg, "-c", "android.intent.category.LAUNCHER", "1"],
        Duration::from_secs(12),
    )?;
    if !out.success() {
        return Err(format!(
            "Failed to launch '{}': {} {}",
            pkg,
            out.stdout_lossy().trim(),
            out.stderr_lossy().trim()
        ));
    }
    Ok(format!("Launched {pkg}."))
}

pub fn stop_app(adb: &str, serial: &str, package: &str) -> Result<String, String> {
    let pkg = validate_package_name(package)?;
    let out = adb_shell(adb, serial, &["am", "force-stop", &pkg], Duration::from_secs(8))?;
    if !out.success() {
        return Err(format!("Failed to stop '{}': {}", pkg, out.stderr_lossy().trim()));
    }
    Ok(format!("Stopped {pkg}."))
}

pub fn restart_app(
    adb: &str,
    serial: &str,
    package: &str,
    open_url: Option<&str>,
) -> Result<String, String> {
    let pkg = validate_package_name(package)?;
    let _ = stop_app(adb, serial, &pkg);
    thread::sleep(Duration::from_millis(300));
    if let Some(raw_url) = open_url.map(str::trim).filter(|u| !u.is_empty()) {
        let safe_scheme = raw_url.starts_with("https://") || raw_url.starts_with("http://");
        let safe_chars = raw_url
            .chars()
            .all(|c| !c.is_whitespace() && !matches!(c, ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\''));
        if safe_scheme && safe_chars {
            let out = adb_shell(
                adb,
                serial,
                &["am", "start", "-a", "android.intent.action.VIEW", "-d", raw_url, "-p", &pkg],
                Duration::from_secs(12),
            )?;
            if !out.success() {
                return Err(format!(
                    "Failed to open '{}' in '{}': {} {}",
                    raw_url,
                    pkg,
                    out.stdout_lossy().trim(),
                    out.stderr_lossy().trim()
                ));
            }
            return Ok(format!("Restarted {pkg} and opened {raw_url}."));
        }
    }
    launch_app(adb, serial, &pkg)?;
    Ok(format!("Restarted {pkg}."))
}

pub fn read_proc_maps_modules(adb: &str, serial: &str, pid: u32) -> Result<Vec<String>, String> {
    let maps_path = format!("/proc/{pid}/maps");
    let out = adb_shell(adb, serial, &["cat", &maps_path], Duration::from_secs(6))?;
    if !out.success() {
        return Err(format!(
            "Could not read {} (may require root/userdebug build): {}",
            maps_path,
            out.stderr_lossy().trim()
        ));
    }
    let mut modules = std::collections::BTreeSet::new();
    for line in out.stdout_lossy().lines() {
        if let Some(path) = line.split_whitespace().nth(5) {
            if path.ends_with(".so") || path.ends_with(".oat") || path.ends_with(".odex") {
                modules.insert(path.to_string());
            }
        }
    }
    Ok(modules.into_iter().collect())
}

pub fn discover_process_tls_libraries(adb: &str, serial: &str, pid: u32) -> Result<Vec<String>, String> {
    let all = read_proc_maps_modules(adb, serial, pid)?;
    const TLS_HINTS: &[&str] = &[
        "libssl",
        "libboringssl",
        "libcronet",
        "libmonochrome",
        "libwebviewchromium",
        "libflutter",
        "libconscrypt",
    ];
    let mut hits: Vec<String> = all
        .into_iter()
        .filter(|p| {
            let lower = p.to_ascii_lowercase();
            lower.ends_with(".so") && TLS_HINTS.iter().any(|h| lower.contains(h))
        })
        .collect();
    hits.sort_by_key(|p| {
        let rank = if p.starts_with("/data/app/") {
            0
        } else if p.starts_with("/product/") || p.starts_with("/vendor/") {
            1
        } else if p.contains("conscrypt/lib64/libssl.so") {
            2
        } else {
            3
        };
        (rank, p.clone())
    });
    Ok(hits)
}

pub fn detect_active_net_interface(adb: &str, serial: &str) -> Option<String> {
    if let Ok(out) = adb_shell(adb, serial, &["ip", "route", "get", "1.1.1.1"], Duration::from_secs(5)) {
        if out.success() {
            let text = out.stdout_lossy();
            let mut it = text.split_whitespace();
            while let Some(tok) = it.next() {
                if tok == "dev" {
                    if let Some(iface) = it.next() {
                        if !iface.is_empty()
                            && iface
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                        {
                            return Some(iface.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Ok(out) = adb_shell(adb, serial, &["ip", "-o", "link", "show"], Duration::from_secs(5)) {
        let text = out.stdout_lossy();
        for cand in ["wlan0", "eth0"] {
            if text.contains(&format!(" {cand}:")) || text.contains(&format!(" {cand}@")) {
                return Some(cand.to_string());
            }
        }
    }
    None
}

pub fn enable_global_jdwp(adb: &str, serial: &str, restart_zygote: bool) -> Result<String, String> {
    let serial = validate_adb_serial(serial)?;
    let rooted = ensure_adb_root(adb, &serial)?;
    if !rooted {
        return Err("enable_global_jdwp requires a root-capable userdebug/eng Android build.".to_string());
    }
    let out = adb_shell(
        adb,
        &serial,
        &["setprop", "persist.debug.dalvik.vm.jdwp.enabled", "1"],
        Duration::from_secs(6),
    )?;
    if !out.success() {
        return Err(format!(
            "Failed setting persist.debug.dalvik.vm.jdwp.enabled=1: {}",
            out.stderr_lossy().trim()
        ));
    }
    if !restart_zygote {
        return Ok("Set persist.debug.dalvik.vm.jdwp.enabled=1 (Zygote restart skipped).".to_string());
    }
    let old_zygote = adb_shell(adb, &serial, &["pidof", "zygote64"], Duration::from_secs(4))
        .ok()
        .map(|o| o.stdout_lossy().trim().to_string())
        .unwrap_or_default();
    let _ = adb_exec(adb, &["-s", &serial, "shell", "stop && start"], Duration::from_secs(10));
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        let cur_zygote = adb_shell(adb, &serial, &["pidof", "zygote64"], Duration::from_secs(4))
            .ok()
            .map(|o| o.stdout_lossy().trim().to_string())
            .unwrap_or_default();
        if !cur_zygote.is_empty() && cur_zygote != old_zygote {
            if let Ok(b) = adb_shell(adb, &serial, &["getprop", "sys.boot_completed"], Duration::from_secs(4)) {
                if b.stdout_lossy().trim() == "1" {
                    thread::sleep(Duration::from_millis(1200));
                    return Ok("Enabled global JDWP (persist.debug.dalvik.vm.jdwp.enabled=1) and restarted Zygote.".to_string());
                }
            }
        }
        thread::sleep(Duration::from_millis(1000));
    }
    Err("Timed out waiting for Android Zygote soft restart after enabling global JDWP.".to_string())
}

pub fn parse_png_dimensions(bytes: &[u8]) -> (Option<u32>, Option<u32>) {
    if bytes.len() >= 24 && &bytes[..8] == PNG_SIGNATURE && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        (Some(w), Some(h))
    } else {
        (None, None)
    }
}

pub fn screencap_png(adb: &str, serial: &str, device_id: &str) -> Result<MobileScreenshotResultDto, String> {
    let serial = validate_adb_serial(serial)?;
    let out = run_command_with_timeout(
        adb,
        &["-s", &serial, "exec-out", "screencap", "-p"],
        Duration::from_secs(15),
        MAX_SCREENSHOT_BYTES,
    )?;
    if !out.success() {
        return Err(format!("screencap failed: {}", out.stderr_lossy().trim()));
    }
    if out.stdout.len() < 24 || &out.stdout[..8] != PNG_SIGNATURE {
        return Err("screencap did not return a valid PNG image.".to_string());
    }
    let (width, height) = parse_png_dimensions(&out.stdout);
    let byte_len = out.stdout.len();
    let base64_data = base64::engine::general_purpose::STANDARD.encode(&out.stdout);
    Ok(MobileScreenshotResultDto {
        device_id: device_id.to_string(),
        mime_type: "image/png".to_string(),
        base64_data,
        byte_len,
        width,
        height,
    })
}

pub fn parse_logcat_threadtime_line(line: &str) -> MobileLogEntryDto {
    // Example: "12-22 10:15:30.123  1234  5678 I TagName : message text"
    let trimmed = line.trim_end();
    let mut parts = trimmed.split_whitespace();
    if let (Some(date), Some(clock), Some(pid_s), Some(tid_s), Some(level)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        if pid_s.chars().all(|c| c.is_ascii_digit())
            && tid_s.chars().all(|c| c.is_ascii_digit())
            && level.len() == 1
            && matches!(level, "V" | "D" | "I" | "W" | "E" | "F" | "A" | "S")
        {
            let rest = trimmed
                .find(&format!(" {} ", level))
                .map(|idx| trimmed[idx + 3..].trim_start())
                .unwrap_or("");
            let (tag, message) = match rest.split_once(':') {
                Some((t, m)) => (t.trim().to_string(), m.trim_start().to_string()),
                None => (String::new(), rest.to_string()),
            };
            return MobileLogEntryDto {
                raw: trimmed.to_string(),
                time: format!("{date} {clock}"),
                pid: pid_s.parse().ok(),
                tid: tid_s.parse().ok(),
                level: level.to_string(),
                tag,
                message,
            };
        }
    }
    MobileLogEntryDto {
        raw: trimmed.to_string(),
        time: String::new(),
        pid: None,
        tid: None,
        level: "I".to_string(),
        tag: String::new(),
        message: trimmed.to_string(),
    }
}

fn level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_uppercase().as_str() {
        "V" => 0,
        "D" => 1,
        "I" => 2,
        "W" => 3,
        "E" => 4,
        "F" | "A" => 5,
        _ => 0,
    }
}

pub fn read_logcat(
    adb: &str,
    serial: &str,
    pid: Option<u32>,
    tag: Option<&str>,
    min_level: Option<&str>,
    limit: usize,
) -> Result<Vec<MobileLogEntryDto>, String> {
    let serial = validate_adb_serial(serial)?;
    let clamped_limit = limit.clamp(1, 2_000);
    let count_arg = clamped_limit.to_string();
    let mut args = vec!["-s", &serial, "logcat", "-d", "-v", "threadtime", "-t", &count_arg];
    let pid_arg;
    if let Some(p) = pid {
        pid_arg = p.to_string();
        args.push("--pid");
        args.push(&pid_arg);
    }
    let tag_filter = match tag.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => Some(validate_log_tag(t)?),
        None => None,
    };
    let min_rank = min_level.map(level_rank).unwrap_or(0);

    let out = adb_exec(adb, &args, Duration::from_secs(12))?;
    if !out.success() {
        return Err(format!("logcat failed: {}", out.stderr_lossy().trim()));
    }
    let entries: Vec<MobileLogEntryDto> = out
        .stdout_lossy()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with("--------- beginning of"))
        .map(parse_logcat_threadtime_line)
        .filter(|e| level_rank(&e.level) >= min_rank)
        .filter(|e| match &tag_filter {
            Some(tf) => e.tag.to_ascii_lowercase().contains(&tf.to_ascii_lowercase()),
            None => true,
        })
        .collect();
    Ok(entries)
}

pub fn ui_interact(
    adb: &str,
    serial: &str,
    action: &str,
    x: Option<i32>,
    y: Option<i32>,
    x2: Option<i32>,
    y2: Option<i32>,
    duration_ms: Option<u32>,
    text: Option<&str>,
    keyevent: Option<&str>,
) -> Result<String, String> {
    let act = action.trim().to_ascii_lowercase();
    match act.as_str() {
        "tap" => {
            let px = x.ok_or_else(|| "Missing 'x' coordinate for tap.".to_string())?.clamp(0, 10_000);
            let py = y.ok_or_else(|| "Missing 'y' coordinate for tap.".to_string())?.clamp(0, 10_000);
            let xs = px.to_string();
            let ys = py.to_string();
            let out = adb_shell(adb, serial, &["input", "tap", &xs, &ys], Duration::from_secs(8))?;
            if !out.success() {
                return Err(format!("input tap failed: {}", out.stderr_lossy().trim()));
            }
            Ok(format!("Tapped ({px}, {py})."))
        }
        "swipe" => {
            let px1 = x.ok_or_else(|| "Missing 'x' for swipe.".to_string())?.clamp(0, 10_000);
            let py1 = y.ok_or_else(|| "Missing 'y' for swipe.".to_string())?.clamp(0, 10_000);
            let px2 = x2.ok_or_else(|| "Missing 'x2' for swipe.".to_string())?.clamp(0, 10_000);
            let py2 = y2.ok_or_else(|| "Missing 'y2' for swipe.".to_string())?.clamp(0, 10_000);
            let dur = duration_ms.unwrap_or(250).clamp(50, 5_000);
            let (s1, s2, s3, s4, sd) = (
                px1.to_string(),
                py1.to_string(),
                px2.to_string(),
                py2.to_string(),
                dur.to_string(),
            );
            let out = adb_shell(
                adb,
                serial,
                &["input", "swipe", &s1, &s2, &s3, &s4, &sd],
                Duration::from_secs(10),
            )?;
            if !out.success() {
                return Err(format!("input swipe failed: {}", out.stderr_lossy().trim()));
            }
            Ok(format!("Swiped ({px1}, {py1}) -> ({px2}, {py2}) in {dur}ms."))
        }
        "text" => {
            let raw = text.ok_or_else(|| "Missing 'text' for text input.".to_string())?;
            let safe = validate_safe_input_text(raw)?;
            let encoded = safe.replace(' ', "%s");
            let out = adb_shell(adb, serial, &["input", "text", &encoded], Duration::from_secs(8))?;
            if !out.success() {
                return Err(format!("input text failed: {}", out.stderr_lossy().trim()));
            }
            Ok(format!("Sent {} chars of text input.", safe.len()))
        }
        "keyevent" => {
            let raw = keyevent.ok_or_else(|| "Missing 'keyevent'.".to_string())?;
            let key = validate_keyevent(raw)?;
            let out = adb_shell(adb, serial, &["input", "keyevent", &key], Duration::from_secs(8))?;
            if !out.success() {
                return Err(format!("input keyevent failed: {}", out.stderr_lossy().trim()));
            }
            Ok(format!("Sent keyevent {key}."))
        }
        "ui_dump" => {
            let serial = validate_adb_serial(serial)?;
            let _ = adb_exec(
                adb,
                &["-s", &serial, "shell", "rm", "-f", "/data/local/tmp/rs-uidump.xml"],
                Duration::from_secs(5),
            );
            let dump_out = adb_exec(
                adb,
                &["-s", &serial, "shell", "uiautomator", "dump", "/data/local/tmp/rs-uidump.xml"],
                Duration::from_secs(12),
            )?;
            if !dump_out.success() {
                return Err(format!("uiautomator dump failed: {}", dump_out.stderr_lossy().trim()));
            }
            let out = run_command_with_timeout(
                adb,
                &["-s", &serial, "shell", "cat", "/data/local/tmp/rs-uidump.xml"],
                Duration::from_secs(8),
                MAX_UI_DUMP_BYTES,
            )?;
            let _ = adb_exec(
                adb,
                &["-s", &serial, "shell", "rm", "-f", "/data/local/tmp/rs-uidump.xml"],
                Duration::from_secs(5),
            );
            if !out.success() {
                return Err(format!("reading uiautomator XML failed: {}", out.stderr_lossy().trim()));
            }
            Ok(out.stdout_lossy())
        }
        _ => Err(format!(
            "Unsupported UI action '{}'. Expected tap | swipe | text | keyevent | ui_dump.",
            action
        )),
    }
}

pub fn forward_tcp(adb: &str, serial: &str, local_port: u16, remote_spec: &str) -> Result<(), String> {
    let serial = validate_adb_serial(serial)?;
    let local_spec = format!("tcp:{local_port}");
    let out = adb_exec(
        adb,
        &["-s", &serial, "forward", &local_spec, remote_spec],
        Duration::from_secs(6),
    )?;
    if !out.success() {
        return Err(format!(
            "adb forward {} {} failed: {}",
            local_spec,
            remote_spec,
            out.stderr_lossy().trim()
        ));
    }
    Ok(())
}

pub fn remove_forward(adb: &str, serial: &str, local_port: u16) {
    if let Ok(serial) = validate_adb_serial(serial) {
        let local_spec = format!("tcp:{local_port}");
        let _ = adb_exec(
            adb,
            &["-s", &serial, "forward", "--remove", &local_spec],
            Duration::from_secs(4),
        );
    }
}

pub fn reverse_tcp(adb: &str, serial: &str, remote_port: u16, local_port: u16) -> Result<(), String> {
    let serial = validate_adb_serial(serial)?;
    let r = format!("tcp:{remote_port}");
    let l = format!("tcp:{local_port}");
    let out = adb_exec(adb, &["-s", &serial, "reverse", &r, &l], Duration::from_secs(6))?;
    if !out.success() {
        return Err(format!(
            "adb reverse {} {} failed: {}",
            r,
            l,
            out.stderr_lossy().trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adb_devices_and_logcat() {
        let text = "List of devices attached\nemulator-5554\tdevice product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64a transport_id:1\n192.168.1.5:5555\toffline\n";
        let devs = parse_adb_devices_output(text);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].serial, "emulator-5554");
        assert!(devs[0].is_emulator);
        assert_eq!(devs[0].state, "device");
        assert_eq!(devs[1].state, "offline");
        assert!(!devs[1].is_emulator);
        let usb = parse_adb_devices_output(
            "List of devices attached\r\nABC123\tno permissions (missing udev rules?)\r\nDEF456\tunauthorized usb:1-2\r\n",
        );
        assert_eq!(usb[0].state, "no_permissions");
        assert_eq!(usb[1].state, "unauthorized");

        let entry = parse_logcat_threadtime_line(
            "12-22 10:15:30.123  1234  5678 I OkHttp : GET https://example.com/api",
        );
        assert_eq!(entry.pid, Some(1234));
        assert_eq!(entry.tid, Some(5678));
        assert_eq!(entry.level, "I");
        assert_eq!(entry.tag, "OkHttp");
        assert_eq!(entry.message, "GET https://example.com/api");
    }

    #[test]
    fn checks_kernel_versions() {
        assert!(kernel_at_least(Some("5.10.177-android13-4-00001"), 5, 10));
        assert!(kernel_at_least(Some("6.1.75-android14"), 5, 10));
        assert!(!kernel_at_least(Some("5.4.210-android12"), 5, 10));
        assert!(!kernel_at_least(None, 5, 10));
    }

    #[test]
    fn parses_android_ps_and_resolves_app_companions_and_descendants() {
        let sample = r#"  PID  PPID   UID NAME
    1     0     0 init
  374     1     0 zygote64
  572   374  1000 system_server
 4520   374 10145 com.android.chrome_zygote
16357   374 10167 com.android.youtube
20527   374 10145 com.android.chrome
20569  4520 90006 com.android.chrome:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0
20603   374 10145 com.android.chrome:privileged_process0
20667  4520 90007 com.android.chrome:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:1
22314 22312     0 ecapture
22312     1     0 sh
"#;
        let rows = parse_android_ps_rows(sample);
        assert_eq!(rows.len(), 11);

        let chrome_pids = resolve_android_related_pids(20527, &rows);
        assert_eq!(chrome_pids, vec![4520, 20527, 20569, 20603, 20667]);

        let yt_pids = resolve_android_related_pids(16357, &rows);
        assert_eq!(yt_pids, vec![16357]);

        let sh_pids = resolve_android_related_pids(22312, &rows);
        assert_eq!(sh_pids, vec![22312, 22314]);
    }
}
