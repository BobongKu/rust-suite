pub mod dotfiles;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod watchdog;
#[cfg(target_os = "windows")]
pub mod windows;

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::State;

use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

use crate::mcp::active_proxy_listener_port;
use crate::{sync_effective_tls_passthrough, user_home, AppState};

use self::dotfiles::{
    build_no_proxy_value, cleanup_cli_bridge_files, detect_curl_tls_backend,
    sync_cli_bridge_files, write_file_atomic, CurlTlsBackend,
};
use self::watchdog::{
    load_capture_state, restore_from_persisted_state, save_capture_state, PersistedCaptureState,
    WatchdogHandle, CAPTURE_STATE_FILE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureMode {
    Off,
    Cli,
    System,
}

impl CaptureMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            CaptureMode::Off => "off",
            CaptureMode::Cli => "cli",
            CaptureMode::System => "system",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureDiagnoseDto {
    pub ok: bool,
    pub capture_mode: String,
    pub tun_control_ok: Option<bool>,
    pub tun_last_heartbeat_ms: Option<u64>,
    pub proxy_listening: bool,
    pub proxy_url: Option<String>,
    pub intercept_active: bool,
    pub ca_pem_exists: bool,
    pub ca_bundle_exists: bool,
    pub ca_trusted_in_os: bool,
    pub os_ca_trust_supported: bool,
    pub cli_bridge_active: bool,
    pub system_proxy_active: bool,
    pub system_socks_active: bool,
    pub watchdog_active: bool,
    pub curl_tls_backend: String,
    pub auto_bypassed_hosts: Vec<String>,
    pub live_probe_ok: bool,
    pub live_probe_detail: String,
    pub socks5_listening: bool,
    pub socks5_url: Option<String>,
    pub socks5_probe_ok: bool,
    pub socks5_probe_detail: String,
    pub plugins_connected_count: usize,
    pub plugins_out_of_sync_count: usize,
    pub plugins_out_of_sync_names: Vec<String>,
    pub hints: Vec<String>,
}

#[derive(Default)]
struct CaptureRuntimeState {
    system_proxy_enabled: bool,
    system_socks_enabled: bool,
    cli_bridge_active: bool,
    last_error: Option<String>,
    managed_dotfiles: Vec<PathBuf>,
    watchdog: Option<WatchdogHandle>,
    #[cfg(target_os = "macos")]
    mac_backups: Vec<macos::MacProxyBackup>,
    #[cfg(target_os = "windows")]
    win_backup: Option<windows::WinProxyBackup>,
    #[cfg(target_os = "linux")]
    linux_backup: Option<linux::LinuxProxyBackup>,
}

pub struct CaptureBridgeManager {
    inner: Mutex<CaptureRuntimeState>,
    ca_trust_lock: Mutex<()>,
    ca_trusted_in_os: AtomicBool,
    cleanup_done: AtomicBool,
}

impl Default for CaptureBridgeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureBridgeManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CaptureRuntimeState::default()),
            ca_trust_lock: Mutex::new(()),
            ca_trusted_in_os: AtomicBool::new(false),
            cleanup_done: AtomicBool::new(false),
        }
    }

    pub fn lock_ca_trust(&self) -> std::sync::MutexGuard<'_, ()> {
        self.ca_trust_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn system_proxy_status(&self) -> (bool, Option<String>) {
        let g = self.inner.lock().unwrap();
        (g.system_proxy_enabled, g.last_error.clone())
    }

    pub fn system_socks_enabled(&self) -> bool {
        self.inner.lock().unwrap().system_socks_enabled
    }

    pub fn watchdog_active(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        match g.watchdog.as_mut() {
            Some(w) => w.is_alive(),
            None => false,
        }
    }

    pub fn ca_trusted_cached(&self) -> bool {
        self.ca_trusted_in_os.load(Ordering::SeqCst)
    }

    pub fn set_ca_trusted_cached(&self, val: bool) {
        self.ca_trusted_in_os.store(val, Ordering::SeqCst);
    }

    pub fn mark_cleanup_once(&self) -> bool {
        self.cleanup_done.swap(true, Ordering::SeqCst)
    }
}

pub fn ca_sha1_uppercase_hex(der: &[u8]) -> String {
    use sha1::{Digest as _, Sha1};
    let digest = Sha1::digest(der);
    let mut out = String::with_capacity(40);
    for b in digest {
        out.push_str(&format!("{:02X}", b));
    }
    out
}

pub fn system_proxy_supported() -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        true
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_proxy_supported()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

pub fn os_ca_trust_supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

pub fn runtime_base_dir(state: &AppState) -> PathBuf {
    let store = state.proxy.ca().store_path();
    let ca_dir = store.parent().unwrap_or_else(|| Path::new("."));
    if ca_dir.file_name().and_then(|n| n.to_str()) == Some("ca") {
        ca_dir.parent().unwrap_or(ca_dir).to_path_buf()
    } else {
        ca_dir.to_path_buf()
    }
}

/// Returns the real user `$HOME` ONLY when running against the live `~/.rustsuite` directory,
/// ensuring isolated unit-test states never touch user dotfiles, OS proxy, or spawn watchdogs.
pub fn live_home_for_dotfiles(state: &AppState) -> Option<PathBuf> {
    let base = runtime_base_dir(state);
    let real_home = user_home();
    let expected = real_home.join(".rustsuite");
    #[cfg(target_os = "windows")]
    let is_live = base
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .eq_ignore_ascii_case(expected.to_string_lossy().trim_end_matches(['\\', '/']));
    #[cfg(not(target_os = "windows"))]
    let is_live = base == expected;
    if is_live {
        Some(real_home)
    } else {
        None
    }
}

pub fn capture_state_path(state: &AppState) -> PathBuf {
    runtime_base_dir(state).join(CAPTURE_STATE_FILE)
}

fn known_proxy_listener_ports(state: &AppState) -> Vec<i32> {
    let mut ports: Vec<i32> = state
        .proxy
        .listeners()
        .lock()
        .unwrap()
        .iter()
        .map(|l| l.lock().unwrap().port)
        .collect();
    if !ports.contains(&8080) {
        ports.push(8080);
    }
    ports
}

/// Active SOCKS5 port for TCP capture.
/// Under the unified single-port architecture, the primary HTTP proxy listener (`:8080`)
/// natively multiplexes HTTP + HTTPS CONNECT + SOCKS5 + SOCKS4 + Direct TLS and routes
/// HTTP/WebSocket -> Proxy tab and non-HTTP -> TCP tab. Any explicit user-created custom
/// SOCKS5 listener is honored first; otherwise the unified proxy port is returned whenever
/// TCP capture is enabled.
pub(crate) fn active_socks5_listener_port(state: &AppState) -> Option<u16> {
    if let Some(custom) = crate::tcp_proxy::list_tcp_listeners(state)
        .into_iter()
        .find(|l| l.running && l.mode == "socks5")
    {
        return Some(custom.listen_port);
    }
    if state.mcp.config.read().unwrap().tcp_capture_enabled {
        return active_proxy_listener_port(state).and_then(|p| u16::try_from(p).ok());
    }
    None
}

pub(crate) fn active_socks5_listener_url(state: &AppState) -> Option<String> {
    if let Some(custom) = crate::tcp_proxy::list_tcp_listeners(state)
        .into_iter()
        .find(|l| l.running && l.mode == "socks5")
    {
        return Some(format!("socks5h://{}:{}", custom.bind_host, custom.listen_port));
    }
    if state.mcp.config.read().unwrap().tcp_capture_enabled {
        return active_proxy_listener_port(state).map(|p| format!("socks5h://127.0.0.1:{}", p));
    }
    None
}

fn known_socks_listener_ports(state: &AppState) -> Vec<i32> {
    let mut ports: Vec<i32> = known_proxy_listener_ports(state);
    for l in crate::tcp_proxy::list_tcp_listeners(state) {
        if l.mode == "socks5" && !ports.contains(&(l.listen_port as i32)) {
            ports.push(l.listen_port as i32);
        }
    }
    // Keep legacy :1080 in recovery list so orphaned OS proxy entries from older versions are cleaned up
    if !ports.contains(&1080) {
        ports.push(1080);
    }
    ports
}

pub fn current_capture_mode(state: &AppState) -> CaptureMode {
    let sys_on = state.mcp.capture.system_proxy_status().0;
    if sys_on {
        return CaptureMode::System;
    }
    if state.mcp.config.read().unwrap().agent_proxy_enabled {
        return CaptureMode::Cli;
    }
    CaptureMode::Off
}

pub fn compute_auto_bypassed_hosts(state: &AppState) -> Vec<String> {
    let mut expected: HashSet<String> = HashSet::new();
    for r in state.tls_passthrough.read().unwrap().iter() {
        if !r.enabled || r.host.trim().is_empty() {
            continue;
        }
        let entry = if r.port.trim().is_empty() {
            r.host.trim().to_string()
        } else {
            format!("{}:{}", r.host.trim(), r.port.trim())
        };
        expected.insert(entry.to_ascii_lowercase());
    }
    if state.browser_noise_enabled.load(Ordering::SeqCst) {
        for h in state.browser_noise_hosts.read().unwrap().iter() {
            let clean = h.trim();
            if !clean.is_empty() {
                expected.insert(clean.to_ascii_lowercase());
            }
        }
    }
    if state.mcp.config.read().unwrap().bypass_llm_apis {
        for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            expected.insert(h.to_ascii_lowercase());
        }
    }
    let current = TlsPassThrough::entries(&state.ctx.settings());
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in current {
        let lower = entry.to_ascii_lowercase();
        if !expected.contains(&lower) && seen.insert(lower) {
            out.push(entry);
        }
    }
    for (proc_name, host) in state.proxy.auto_tls_passthrough_entries() {
        let label = format!("{} ({})", host, proc_name);
        let lower = label.to_ascii_lowercase();
        if seen.insert(lower) {
            out.push(label);
        }
    }
    out
}

/// Strictly read-only OS CA trust check; never mutates Keychain state.
pub fn refresh_os_ca_trust(state: &AppState) -> bool {
    let _guard = state.mcp.capture.lock_ca_trust();
    refresh_os_ca_trust_locked(state)
}

pub(crate) fn refresh_os_ca_trust_locked(state: &AppState) -> bool {
    if live_home_for_dotfiles(state).is_none() {
        state.mcp.capture.set_ca_trusted_cached(false);
        state.proxy.set_os_ca_trusted(true);
        return false;
    }
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_der = state.proxy.ca().ca_certificate();
    let trusted = {
        #[cfg(target_os = "macos")]
        {
            macos::detect_os_ca_trusted(&ca_pem_path, &ca_der)
        }
        #[cfg(target_os = "windows")]
        {
            windows::detect_os_ca_trusted(&ca_pem_path, &ca_der)
        }
        #[cfg(target_os = "linux")]
        {
            linux::detect_os_ca_trusted(&ca_pem_path, &ca_der)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (&ca_pem_path, &ca_der);
            false
        }
    };
    state.mcp.capture.set_ca_trusted_cached(trusted);
    state.proxy.set_os_ca_trusted(trusted);
    trusted
}

pub fn set_os_ca_trust(state: &AppState, trusted: bool) -> Result<(), String> {
    let _guard = state.mcp.capture.lock_ca_trust();
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_der = state.proxy.ca().ca_certificate();
    #[cfg(target_os = "macos")]
    {
        macos::set_os_ca_trust(&user_home(), &ca_pem_path, &ca_der, trusted)?;
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_os_ca_trust(&ca_pem_path, &ca_der, trusted)?;
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (&ca_pem_path, &ca_der, trusted);
        return Err("Automatic OS CA trust toggle is supported on macOS and Windows. On Linux, CLI & AI Agents mode uses ca-bundle.pem automatically, or install ca.pem with update-ca-certificates.".to_string());
    }
    let _ = refresh_os_ca_trust_locked(state);
    if trusted {
        #[cfg(target_os = "macos")]
        {
            let leaf_der = state
                .proxy
                .ca()
                .mint_leaf_der("example.com")
                .map_err(|e| format!("Failed to mint verification leaf certificate: {e}"))?;
            macos::verify_minted_leaf_trusted(&leaf_der, &ca_der, "example.com")?;
        }
        // Clear any hosts that were auto-bypassed before CA trust was installed
        sync_effective_tls_passthrough(state);
    }
    Ok(())
}

/// Explicitly re-applies OS trust settings (firing `kSecTrustSettingsChangedEvent` on macOS)
/// without racing against CA regeneration.
pub fn reapply_os_ca_trust(
    state: &AppState,
    expected_ca_sha256: Option<&str>,
) -> Result<String, String> {
    let _guard = state.mcp.capture.lock_ca_trust();
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_der = state.proxy.ca().ca_certificate();
    if let Some(expected) = expected_ca_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        use sha2::{Digest as _, Sha256};
        let actual_hex = Sha256::digest(&ca_der)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();
        if !actual_hex.eq_ignore_ascii_case(expected) {
            return Err("Active CA changed while re-applying trust. Refresh and try again.".to_string());
        }
    }
    #[cfg(target_os = "macos")]
    let msg = {
        let m = macos::reapply_os_ca_trust(&user_home(), &ca_pem_path, &ca_der)?;
        let _ = refresh_os_ca_trust_locked(state);
        let leaf_der = state
            .proxy
            .ca()
            .mint_leaf_der("example.com")
            .map_err(|e| format!("Failed to mint verification leaf certificate: {e}"))?;
        macos::verify_minted_leaf_trusted(&leaf_der, &ca_der, "example.com")?;
        sync_effective_tls_passthrough(state);
        m
    };
    #[cfg(target_os = "windows")]
    let msg = {
        windows::set_os_ca_trust(&ca_pem_path, &ca_der, true)?;
        let _ = refresh_os_ca_trust_locked(state);
        sync_effective_tls_passthrough(state);
        "Re-applied Windows Root Store trust.".to_string()
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let msg: String = {
        let _ = (&ca_pem_path, &ca_der);
        return Err("Automatic OS CA trust re-apply is supported on macOS and Windows.".to_string());
    };
    Ok(msg)
}

fn build_persisted_state_locked(
    g: &CaptureRuntimeState,
    state: &AppState,
    proxy_port: i32,
    socks_port: Option<u16>,
) -> PersistedCaptureState {
    PersistedCaptureState {
        pid: std::process::id(),
        proxy_port,
        socks_port,
        runtime_dir: runtime_base_dir(state),
        home_dir: live_home_for_dotfiles(state),
        managed_dotfiles: g.managed_dotfiles.clone(),
        system_proxy_active: g.system_proxy_enabled,
        #[cfg(target_os = "macos")]
        mac_backups: g.mac_backups.clone(),
        #[cfg(target_os = "windows")]
        win_backup: g.win_backup.clone(),
        #[cfg(target_os = "linux")]
        linux_backup: g.linux_backup.clone(),
    }
}

pub(crate) fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            let _ = CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        false
    }
}

fn sync_watchdog_locked(
    g: &mut CaptureRuntimeState,
    state: &AppState,
    proxy_port: i32,
    socks_port: Option<u16>,
) {
    let state_path = capture_state_path(state);
    let any_external_state =
        g.system_proxy_enabled || g.cli_bridge_active || !g.managed_dotfiles.is_empty();
    let is_live = live_home_for_dotfiles(state).is_some();

    if any_external_state && is_live {
        let persisted = build_persisted_state_locked(g, state, proxy_port, socks_port);
        let _ = save_capture_state(&state_path, &persisted);
        let need_spawn = match g.watchdog.as_mut() {
            Some(w) => !w.is_alive(),
            None => true,
        };
        if need_spawn {
            g.watchdog = WatchdogHandle::spawn(&state_path);
        }
    } else {
        if let Some(w) = g.watchdog.take() {
            w.disarm_clean();
        }
        let _ = fs::remove_file(&state_path);
    }
}

pub fn sync_live_agent_files(state: &AppState) {
    let base = runtime_base_dir(state);
    let cfg = state.mcp.config.read().unwrap().clone();
    let (mcp_running, bound_addr) = state.mcp.running_binding(&cfg);
    let proxy_port = active_proxy_listener_port(state);
    let proxy_url = proxy_port.map(|p| format!("http://127.0.0.1:{}", p));
    let socks5_url = active_socks5_listener_url(state);
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_bundle_path = state.proxy.ca().public_ca_bundle_path();
    let ca_spki = state.proxy.ca().spki_fingerprint().unwrap_or_default();
    let env_path = base.join("proxy-active.env");
    let token_path = base.join("mcp.token");
    let runtime_path = base.join("runtime.json");
    let no_proxy = build_no_proxy_value(cfg.bypass_llm_apis);
    let pid = std::process::id();
    let curl_backend = detect_curl_tls_backend();

    let _ = write_file_atomic(&token_path, format!("{}\n", cfg.auth_token).as_bytes(), true);

    let home = live_home_for_dotfiles(state);
    let touched = sync_cli_bridge_files(
        &base,
        home.as_deref(),
        cfg.agent_proxy_enabled,
        proxy_url.as_deref(),
        socks5_url.as_deref(),
        &no_proxy,
        &ca_pem_path,
        &ca_bundle_path,
        pid,
        curl_backend,
    );

    let (sys_proxy_on, sys_socks_on, capture_mode, watchdog_active) = {
        let mut g = state.mcp.capture.inner.lock().unwrap();
        g.managed_dotfiles = touched;
        g.cli_bridge_active = cfg.agent_proxy_enabled && proxy_url.is_some();
        sync_watchdog_locked(
            &mut g,
            state,
            proxy_port.unwrap_or(8080),
            active_socks5_listener_port(state),
        );
        let mode = if g.system_proxy_enabled {
            CaptureMode::System
        } else if cfg.agent_proxy_enabled && proxy_url.is_some() {
            CaptureMode::Cli
        } else {
            CaptureMode::Off
        };
        let wd = g.watchdog.as_mut().map(|w| w.is_alive()).unwrap_or(false);
        (g.system_proxy_enabled, g.system_socks_enabled, mode, wd)
    };

    let runtime = serde_json::json!({
        "pid": pid,
        "version": crate::mcp::MCP_SERVER_VERSION,
        "mcpRunning": mcp_running,
        "mcpUrl": format!("http://{}/mcp", bound_addr),
        "sseUrl": format!("http://{}/sse", bound_addr),
        "proxyUrl": proxy_url,
        "socks5Url": socks5_url,
        "captureMode": capture_mode.as_str(),
        "agentProxyEnabled": cfg.agent_proxy_enabled,
        "tcpCaptureEnabled": cfg.tcp_capture_enabled || socks5_url.is_some(),
        "systemProxyEnabled": sys_proxy_on,
        "systemSocksEnabled": sys_socks_on,
        "watchdogActive": watchdog_active,
        "caTrustedInOs": state.mcp.capture.ca_trusted_cached(),
        "bypassLlmApis": cfg.bypass_llm_apis,
        "defaultProfile": cfg.default_profile,
        "requireAuth": cfg.require_auth,
        "readOnly": cfg.read_only,
        "redactSecrets": cfg.redact_secrets,
        "caPemPath": ca_pem_path.to_string_lossy(),
        "caBundlePath": ca_bundle_path.to_string_lossy(),
        "caSpki": ca_spki,
        "proxyEnvPath": env_path.to_string_lossy(),
        "proxychainsConfPath": base.join("proxychains.conf").to_string_lossy(),
        "tcpWrapperPath": base.join("bin").join("rustsuite-tcp").to_string_lossy(),
        "tokenPath": token_path.to_string_lossy(),
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&runtime) {
        let _ = write_file_atomic(&runtime_path, &bytes, true);
    }
}

pub fn apply_system_proxy(state: &Arc<AppState>, enabled: bool) -> Result<crate::mcp::McpStatusDto, String> {
    let proxy_port = if enabled {
        match active_proxy_listener_port(state) {
            Some(p) => p,
            None => {
                let msg = "No HTTP proxy listener is currently running. Start a proxy listener in Proxy > Settings first.".to_string();
                state.mcp.capture.inner.lock().unwrap().last_error = Some(msg.clone());
                let st = crate::mcp::current_status_dto(state);
                state.mcp.emit_event("mcp-status-changed", st);
                return Err(msg);
            }
        }
    } else {
        active_proxy_listener_port(state).unwrap_or(8080)
    };

    let bypass_llm = state.mcp.config.read().unwrap().bypass_llm_apis;
    let our_ports = known_proxy_listener_ports(state);
    let our_socks_ports = known_socks_listener_ports(state);
    let socks_port = if enabled {
        active_socks5_listener_port(state)
    } else {
        None
    };
    let state_path = capture_state_path(state);
    let is_live = live_home_for_dotfiles(state).is_some();

    let res: Result<(), String> = {
        let mut g = state.mcp.capture.inner.lock().unwrap();
        if !is_live {
            // Isolated unit-test environment: never mutate host OS network settings
            g.system_proxy_enabled = enabled;
            g.system_socks_enabled = enabled && socks_port.is_some();
            g.last_error = None;
            Ok(())
        } else if enabled {
            let apply_res: Result<(), String> = (|| {
                #[cfg(target_os = "macos")]
                {
                    if g.mac_backups.is_empty() {
                        g.mac_backups = macos::capture_current_backups(&our_ports, &our_socks_ports)?;
                    }
                    // Persist backup + arm watchdog BEFORE modifying OS settings
                    g.system_proxy_enabled = true;
                    g.system_socks_enabled = socks_port.is_some();
                    sync_watchdog_locked(&mut g, state, proxy_port, socks_port);
                    if let Err(e) =
                        macos::apply_system_proxy(&g.mac_backups, proxy_port, socks_port, bypass_llm)
                    {
                        g.system_proxy_enabled = false;
                        g.system_socks_enabled = false;
                        g.mac_backups.clear();
                        sync_watchdog_locked(&mut g, state, proxy_port, None);
                        return Err(e);
                    }
                    Ok(())
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = &our_socks_ports;
                    if g.win_backup.is_none() {
                        g.win_backup = Some(windows::capture_current_backup(&our_ports));
                    }
                    g.system_proxy_enabled = true;
                    g.system_socks_enabled = socks_port.is_some();
                    sync_watchdog_locked(&mut g, state, proxy_port, socks_port);
                    if let Some(ref b) = g.win_backup {
                        if let Err(e) =
                            windows::apply_system_proxy(b, proxy_port, socks_port, bypass_llm)
                        {
                            g.system_proxy_enabled = false;
                            g.system_socks_enabled = false;
                            g.win_backup = None;
                            sync_watchdog_locked(&mut g, state, proxy_port, None);
                            return Err(e);
                        }
                    }
                    Ok(())
                }
                #[cfg(target_os = "linux")]
                {
                    let _ = &our_socks_ports;
                    if g.linux_backup.is_none() {
                        g.linux_backup = Some(linux::capture_current_backup(&our_ports)?);
                    }
                    g.system_proxy_enabled = true;
                    g.system_socks_enabled = socks_port.is_some();
                    sync_watchdog_locked(&mut g, state, proxy_port, socks_port);
                    if let Some(ref b) = g.linux_backup {
                        if let Err(e) =
                            linux::apply_system_proxy(b, proxy_port, socks_port, bypass_llm)
                        {
                            g.system_proxy_enabled = false;
                            g.system_socks_enabled = false;
                            g.linux_backup = None;
                            sync_watchdog_locked(&mut g, state, proxy_port, None);
                            return Err(e);
                        }
                    }
                    Ok(())
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
                {
                    let _ = (&our_ports, &our_socks_ports, proxy_port, socks_port, bypass_llm);
                    Err("Automatic OS system proxy is not supported on this platform.".to_string())
                }
            })();
            if let Err(ref e) = apply_res {
                g.last_error = Some(e.clone());
            } else {
                g.last_error = None;
            }
            apply_res
        } else {
            #[cfg(target_os = "macos")]
            {
                let backups = if !g.mac_backups.is_empty() {
                    std::mem::take(&mut g.mac_backups)
                } else if let Some(p) = load_capture_state(&state_path) {
                    p.mac_backups
                } else {
                    Vec::new()
                };
                if !backups.is_empty() {
                    macos::restore_system_proxy(&backups);
                } else if g.system_proxy_enabled {
                    let _ = macos::recover_orphaned_system_proxy(&our_ports, &our_socks_ports);
                }
            }
            #[cfg(target_os = "windows")]
            {
                let _ = &our_socks_ports;
                let backup = g
                    .win_backup
                    .take()
                    .or_else(|| load_capture_state(&state_path).and_then(|p| p.win_backup));
                if g.system_proxy_enabled || backup.is_some() {
                    windows::restore_system_proxy(backup.as_ref());
                }
            }
            #[cfg(target_os = "linux")]
            {
                let _ = &our_socks_ports;
                let backup = g
                    .linux_backup
                    .take()
                    .or_else(|| load_capture_state(&state_path).and_then(|p| p.linux_backup));
                if let Some(ref b) = backup {
                    linux::restore_system_proxy(b);
                } else if g.system_proxy_enabled {
                    let _ = linux::recover_orphaned_system_proxy(&our_ports);
                }
            }
            g.system_proxy_enabled = false;
            g.system_socks_enabled = false;
            g.last_error = None;
            Ok(())
        }
    };

    sync_effective_tls_passthrough(state);
    sync_live_agent_files(state);
    let st = crate::mcp::current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    res.map(|_| st)
}

/// Unified single-control mode transition:
/// - `Off`: disables OS system proxy + CLI dotfiles + disarms watchdog
/// - `Cli`: disables OS system proxy, enables CLI & AI Agents live bridge + arms watchdog
/// - `System`: enables BOTH OS system proxy AND CLI & AI Agents live bridge + arms watchdog
#[cfg(test)]
pub fn set_capture_mode(
    state: &Arc<AppState>,
    mode: CaptureMode,
) -> Result<crate::mcp::McpStatusDto, String> {
    if mode != CaptureMode::Off && active_proxy_listener_port(state).is_none() {
        let msg = "No HTTP proxy listener is currently running. Start a proxy listener in Proxy > Settings first.".to_string();
        state.mcp.capture.inner.lock().unwrap().last_error = Some(msg.clone());
        let st = crate::mcp::current_status_dto(state);
        state.mcp.emit_event("mcp-status-changed", st);
        return Err(msg);
    }

    let want_cli = matches!(mode, CaptureMode::Cli | CaptureMode::System);
    let want_sys = matches!(mode, CaptureMode::System);
    let prev_agent_proxy_enabled = {
        let mut cfg = state.mcp.config.write().unwrap();
        let prev = cfg.agent_proxy_enabled;
        cfg.agent_proxy_enabled = want_cli;
        let cloned = cfg.clone();
        drop(cfg);
        crate::mcp::persist_mcp_config(state, &cloned);
        prev
    };

    // Retire any legacy separate :1080 listener — the unified :8080 listener handles HTTP + SOCKS5
    crate::tcp_proxy::stop_managed_socks5_listener(state);
    if want_sys {
        // Start System Proxy mode with a clean TLS passthrough table (no stale auto-bypassed hosts)
        sync_effective_tls_passthrough(state);
    }

    // Apply OS system proxy transition; if enabling system proxy fails, roll back CLI bridge state cleanly
    let sys_res = apply_system_proxy(state, want_sys);
    if let Err(err) = sys_res {
        {
            let mut cfg = state.mcp.config.write().unwrap();
            cfg.agent_proxy_enabled = prev_agent_proxy_enabled;
            let cloned = cfg.clone();
            drop(cfg);
            crate::mcp::persist_mcp_config(state, &cloned);
        }
        sync_live_agent_files(state);
        let st = crate::mcp::current_status_dto(state);
        state.mcp.emit_event("mcp-status-changed", st);
        return Err(err);
    }
    let _ = refresh_os_ca_trust(state);
    let st = crate::mcp::current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    Ok(st)
}

/// One-click toggle for turnkey non-HTTP TCP / SOCKS5 traffic capture on the unified proxy port
/// (`127.0.0.1:8080`, Auto-TLS SNI MITM + content-driven HTTP/WS vs TCP routing)
/// and immediately syncs `proxychains.conf`, `rustsuite-tcp` (which sets `ALL_PROXY` per-command),
/// and OS System SOCKS5 proxy.
pub fn set_tcp_capture_enabled(
    state: &Arc<AppState>,
    enabled: bool,
) -> Result<crate::mcp::McpStatusDto, String> {
    if enabled && active_proxy_listener_port(state).is_none() {
        return Err(
            "No proxy listener is currently running. Start a proxy listener in Proxy > Settings first."
                .to_string(),
        );
    }
    // Always retire any legacy separate :1080 managed listener so one unified port serves all traffic
    crate::tcp_proxy::stop_managed_socks5_listener(state);
    {
        let mut cfg = state.mcp.config.write().unwrap();
        cfg.tcp_capture_enabled = enabled;
        let cloned = cfg.clone();
        drop(cfg);
        crate::mcp::persist_mcp_config(state, &cloned);
    }
    crate::mcp::notify_proxy_topology_changed(state);
    Ok(crate::mcp::current_status_dto(state))
}

pub fn recover_stale_proxy_state_on_startup(state: &Arc<AppState>) {
    if live_home_for_dotfiles(state).is_none() {
        return;
    }
    let state_path = capture_state_path(state);
    let legacy_backup_path = runtime_base_dir(state).join("system-proxy-backup.json");

    let recovered = if let Some(persisted) = load_capture_state(&state_path) {
        if persisted.pid != 0
            && persisted.pid != std::process::id()
            && is_pid_alive(persisted.pid)
        {
            // Another live Rust Suite instance currently owns this persisted capture state.
            false
        } else {
            restore_from_persisted_state(&persisted, &state_path);
            true
        }
    } else {
        if legacy_backup_path.exists() {
            let _ = fs::remove_file(&legacy_backup_path);
        }
        let our_ports = known_proxy_listener_ports(state);
        let our_socks_ports = known_socks_listener_ports(state);
        #[cfg(target_os = "macos")]
        {
            macos::recover_orphaned_system_proxy(&our_ports, &our_socks_ports)
        }
        #[cfg(target_os = "windows")]
        {
            let _ = our_socks_ports;
            windows::recover_orphaned_system_proxy(&our_ports)
        }
        #[cfg(target_os = "linux")]
        {
            let _ = our_socks_ports;
            linux::recover_orphaned_system_proxy(&our_ports)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (our_ports, our_socks_ports);
            false
        }
    };

    if recovered {
        state.ctx.alert(
            Some("proxy"),
            Some("Recovered OS proxy and shell settings left active by an earlier unexpected exit."),
        );
    }
    let _ = refresh_os_ca_trust(state);
}

pub fn cleanup_on_exit(state: &Arc<AppState>) {
    if state.mcp.capture.mark_cleanup_once() {
        return;
    }
    let _ = apply_system_proxy(state, false);
    let base = runtime_base_dir(state);
    let home = live_home_for_dotfiles(state);
    let state_path = capture_state_path(state);
    let (managed, wd) = {
        let mut g = state.mcp.capture.inner.lock().unwrap();
        g.cli_bridge_active = false;
        let m = std::mem::take(&mut g.managed_dotfiles);
        let w = g.watchdog.take();
        (m, w)
    };
    cleanup_cli_bridge_files(&base, home.as_deref(), &managed);
    let _ = fs::remove_file(base.join("runtime.json"));
    let _ = fs::remove_file(&state_path);
    if let Some(w) = wd {
        w.disarm_clean();
    }
}

pub fn launch_proxy_terminal(state: &AppState) -> Result<String, String> {
    let Some(port) = active_proxy_listener_port(state) else {
        return Err("No HTTP proxy listener is currently running. Start a proxy listener in Proxy > Settings first.".to_string());
    };
    let proxy_url = format!("http://127.0.0.1:{}", port);
    let socks5_url = active_socks5_listener_url(state);
    let bypass_llm = state.mcp.config.read().unwrap().bypass_llm_apis;
    let no_proxy = build_no_proxy_value(bypass_llm);
    let runtime_dir = runtime_base_dir(state);
    let ca_pem = state.proxy.ca().public_ca_pem_path();
    let ca_bundle = state.proxy.ca().public_ca_bundle_path();

    #[cfg(target_os = "macos")]
    {
        macos::launch_proxy_terminal(
            &runtime_dir,
            &proxy_url,
            socks5_url.as_deref(),
            &no_proxy,
            &ca_pem,
            &ca_bundle,
        )
    }
    #[cfg(target_os = "windows")]
    {
        windows::launch_proxy_terminal(
            &runtime_dir,
            &proxy_url,
            socks5_url.as_deref(),
            &no_proxy,
            &ca_pem,
            &ca_bundle,
        )
    }
    #[cfg(target_os = "linux")]
    {
        linux::launch_proxy_terminal(
            &runtime_dir,
            &proxy_url,
            socks5_url.as_deref(),
            &no_proxy,
            &ca_pem,
            &ca_bundle,
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (&runtime_dir, &proxy_url, &socks5_url, &no_proxy, &ca_pem, &ca_bundle);
        Err("Proxy Terminal launcher is supported on macOS, Windows, and Linux.".to_string())
    }
}

fn probe_socks5_roundtrip(socks_port: u16) -> (bool, String) {
    let echo_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => return (false, format!("Failed to bind local echo probe: {}", e)),
    };
    let echo_port = match echo_listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => return (false, format!("Failed to read echo port: {}", e)),
    };
    let _ = echo_listener.set_nonblocking(false);
    let echo_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = echo_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    let addr = format!("127.0.0.1:{}", socks_port);
    let res = (|| -> Result<String, String> {
        let mut c = TcpStream::connect_timeout(
            &addr.parse().map_err(|e| format!("Invalid SOCKS5 addr: {}", e))?,
            Duration::from_millis(800),
        )
        .map_err(|e| format!("Could not connect to SOCKS5 {}: {}", addr, e))?;
        let _ = c.set_read_timeout(Some(Duration::from_millis(900)));
        let _ = c.set_write_timeout(Some(Duration::from_millis(900)));
        // RFC 1928 greeting (NO AUTH)
        c.write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("SOCKS5 greeting failed: {}", e))?;
        let mut r1 = [0u8; 2];
        c.read_exact(&mut r1)
            .map_err(|e| format!("SOCKS5 greeting reply failed: {}", e))?;
        if r1 != [0x05, 0x00] {
            return Err(format!("Unexpected SOCKS5 auth reply {:02x?}", r1));
        }
        // RFC 1928 CONNECT 127.0.0.1:echo_port
        let pb = echo_port.to_be_bytes();
        c.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
            .map_err(|e| format!("SOCKS5 CONNECT failed: {}", e))?;
        let mut r2 = [0u8; 10];
        c.read_exact(&mut r2)
            .map_err(|e| format!("SOCKS5 CONNECT reply failed: {}", e))?;
        if r2[0] != 0x05 || r2[1] != 0x00 {
            return Err(format!("SOCKS5 CONNECT refused (REP=0x{:02x})", r2[1]));
        }
        let payload = b"RUSTSUITE-TCP-PROBE";
        c.write_all(payload)
            .map_err(|e| format!("SOCKS5 payload write failed: {}", e))?;
        let mut echoed = vec![0u8; payload.len()];
        c.read_exact(&mut echoed)
            .map_err(|e| format!("SOCKS5 echo read failed: {}", e))?;
        if echoed != payload {
            return Err("SOCKS5 roundtrip payload mismatch".to_string());
        }
        Ok(format!(
            "SOCKS5 {} relayed TCP roundtrip ({}B echo OK)",
            addr,
            payload.len()
        ))
    })();
    // Wake echo thread if connect failed before reaching it
    if res.is_err() {
        let _ = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], echo_port)),
            Duration::from_millis(100),
        );
    }
    let _ = echo_thread.join();
    match res {
        Ok(msg) => (true, msg),
        Err(err) => (false, err),
    }
}

pub fn diagnose_capture(state: &AppState) -> CaptureDiagnoseDto {
    let tun = crate::tun_capture::current_tun_status(state);
    let port = if tun.running {
        crate::mcp::active_tun_listener(state).map(|addr| i32::from(addr.port()))
    } else {
        active_proxy_listener_port(state)
    };
    let proxy_listening = port.is_some();
    let proxy_url = port.map(|p| format!("http://127.0.0.1:{}", p));
    let socks5_port = active_socks5_listener_port(state);
    let socks5_listening = socks5_port.is_some();
    let socks5_url = active_socks5_listener_url(state);
    let mode = current_capture_mode(state);
    let intercept_active = state.proxy.intercepting_enabled.load(Ordering::SeqCst)
        && (state.proxy.intercept_requests.load(Ordering::SeqCst)
            || state.proxy.intercept_responses.load(Ordering::SeqCst));
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_bundle_path = state.proxy.ca().public_ca_bundle_path();
    let ca_pem_exists = ca_pem_path.exists();
    let ca_bundle_exists = ca_bundle_path.exists();
    let ca_trusted = refresh_os_ca_trust(state);
    let cli_bridge_active = runtime_base_dir(state).join("proxy-active.env").exists();
    let system_proxy_active = state.mcp.capture.system_proxy_status().0;
    let system_socks_active = state.mcp.capture.system_socks_enabled();
    let watchdog_active = state.mcp.capture.watchdog_active();
    let auto_bypassed_hosts = compute_auto_bypassed_hosts(state);
    let curl_backend = detect_curl_tls_backend();
    let curl_backend_label = match curl_backend {
        CurlTlsBackend::WindowsSchannel => "Schannel (Windows Root Store)".to_string(),
        CurlTlsBackend::OpenSslOrLibreSsl => "OpenSSL / LibreSSL (CA bundle)".to_string(),
    };

    // 1. Live HTTP Proxy probe
    let (live_probe_ok, live_probe_detail) = if let Some(p) = port {
        let addr = format!("127.0.0.1:{}", p);
        match TcpStream::connect_timeout(
            &addr.parse().unwrap(),
            Duration::from_millis(800),
        ) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
                let req = format!(
                    "GET /cert/spki HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    p
                );
                if stream.write_all(req.as_bytes()).is_ok() {
                    let mut resp = String::new();
                    let _ = stream.read_to_string(&mut resp);
                    if resp.starts_with("HTTP/1.1 200") {
                        (true, format!("HTTP proxy {} responded 200 OK (/cert/spki)", addr))
                    } else {
                        (false, format!("Unexpected response from {}: {}", addr, resp.lines().next().unwrap_or("")))
                    }
                } else {
                    (false, format!("Failed writing probe request to {}", addr))
                }
            }
            Err(e) => (false, format!("Could not connect to {}: {}", addr, e)),
        }
    } else {
        (false, "No HTTP proxy listener running.".to_string())
    };

    // 2. Live TCP / SOCKS5 roundtrip probe
    let (socks5_probe_ok, socks5_probe_detail) = if let Some(sp) = socks5_port {
        probe_socks5_roundtrip(sp)
    } else {
        (
            false,
            "TCP (SOCKS5) capture is OFF — enable TCP capture to route raw TCP/gRPC/MQTT/DB traffic.".to_string(),
        )
    };

    // 3. Installed AI plugins config file sync check
    let ai_clients = if live_home_for_dotfiles(state).is_some() {
        crate::ai_clients::list_clients_for_state(state)
    } else {
        Vec::new()
    };
    let plugins_connected_count = ai_clients.iter().filter(|c| c.connected).count();
    let plugins_out_of_sync_names: Vec<String> = ai_clients
        .iter()
        .filter(|c| c.connected && !c.in_sync)
        .map(|c| c.name.clone())
        .collect();
    let plugins_out_of_sync_count = plugins_out_of_sync_names.len();

    let mut hints = Vec::new();
    if !proxy_listening {
        hints.push("Start an HTTP proxy listener in Proxy > Settings first.".to_string());
    }
    if intercept_active {
        hints.push("Proxy Intercept is ON — captured requests will pause in Proxy > Intercept until forwarded.".to_string());
    }
    let tun_running = tun.running;
    let tun_control_ok = if tun_running {
        let now = crate::project::now_epoch_ms().max(0) as u64;
        Some(tun.last_heartbeat_ms.is_some_and(|last| now.saturating_sub(last) < 15_000)
            && tun.interface_name.is_some() && tun.outbound_interface.is_some() && port.is_some())
    } else {
        tun.last_error.as_ref().map(|_| false)
    };
    if let Some(message) = &tun.last_error {
        hints.push(format!("TUN: {message}"));
    }
    if (tun_running || mode == CaptureMode::System) && !ca_trusted && os_ca_trust_supported() {
        hints.push(if tun_running {
            "Transparent TUN capture is active, but Rust Suite CA is not yet trusted by the OS. Click Trust CA for browser/app HTTPS capture.".to_string()
        } else {
            "System capture is active, but Rust Suite CA is not yet trusted by the OS. Click Trust CA for browser/app HTTPS capture.".to_string()
        });
    }
    #[cfg(target_os = "macos")]
    if ca_trusted {
        let ca_der = state.proxy.ca().ca_certificate();
        if ca_pem_exists && !macos::ca_pem_matches_der(&ca_pem_path, &ca_der) {
            hints.push("Exported public ca.pem does not match the active in-memory Rust Suite CA. Restart Rust Suite or regenerate CA.".to_string());
        }
        match state.proxy.ca().mint_leaf_der("example.com") {
            Ok(leaf_der) => {
                if let Err(err) = macos::verify_minted_leaf_trusted(&leaf_der, &ca_der, "example.com") {
                    hints.push(format!("macOS SecTrust leaf verification failed: {err}"));
                }
            }
            Err(err) => hints.push(format!("Could not mint diagnostic leaf certificate: {err}")),
        }
    }
    if mode == CaptureMode::Cli && curl_backend == CurlTlsBackend::WindowsSchannel && !ca_trusted {
        hints.push("Windows built-in curl.exe uses Schannel (Windows Root Store). Click Trust CA so curl.exe verifies HTTPS cleanly.".to_string());
    }
    if socks5_listening && !socks5_probe_ok {
        hints.push(format!("SOCKS5 TCP probe failed: {}", socks5_probe_detail));
    }
    if plugins_out_of_sync_count > 0 {
        hints.push(format!(
            "Plugin config out of sync for {} — click Sync in Plugins tab to update port/token.",
            plugins_out_of_sync_names.join(", ")
        ));
    }
    if !auto_bypassed_hosts.is_empty() {
        hints.push(format!(
            "{} host(s) were auto-bypassed after TLS handshake failures; click Clear & re-capture if any target is missing.",
            auto_bypassed_hosts.len()
        ));
    }
    #[cfg(target_os = "windows")]
    if ca_bundle_exists {
        if let Ok(bundle_txt) = fs::read_to_string(&ca_bundle_path) {
            if bundle_txt.matches("-----BEGIN CERTIFICATE-----").count() < 2 {
                hints.push("ca-bundle.pem is missing Windows Root Store certificates; restart Rust Suite or regenerate CA to refresh the bundle.".to_string());
            }
        }
    }

    let ok = proxy_listening
        && live_probe_ok
        && ca_pem_exists
        && ca_bundle_exists
        && (!socks5_listening || socks5_probe_ok)
        && plugins_out_of_sync_count == 0
        && tun_control_ok.unwrap_or(true);

    CaptureDiagnoseDto {
        ok,
        capture_mode: if tun_running { "tun" } else { mode.as_str() }.to_string(),
        tun_control_ok,
        tun_last_heartbeat_ms: tun.last_heartbeat_ms,
        proxy_listening,
        proxy_url,
        intercept_active,
        ca_pem_exists,
        ca_bundle_exists,
        ca_trusted_in_os: ca_trusted,
        os_ca_trust_supported: os_ca_trust_supported(),
        cli_bridge_active,
        system_proxy_active,
        system_socks_active,
        watchdog_active,
        curl_tls_backend: curl_backend_label,
        auto_bypassed_hosts,
        live_probe_ok,
        live_probe_detail,
        socks5_listening,
        socks5_url,
        socks5_probe_ok,
        socks5_probe_detail,
        plugins_connected_count,
        plugins_out_of_sync_count,
        plugins_out_of_sync_names,
        hints,
    }
}

// ---- Tauri Commands ----

#[tauri::command]
pub fn proxy_launch_terminal(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    launch_proxy_terminal(&state)
}

#[tauri::command]
pub async fn proxy_capture_diagnose(
    state: State<'_, Arc<AppState>>,
) -> Result<CaptureDiagnoseDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || diagnose_capture(&st))
        .await
        .map_err(|e| format!("Capture diagnostics failed: {}", e))
}

#[cfg(test)]
mod platform_proxy_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn watchdog_loop_restores_dotfiles_on_eof_and_skips_on_clean_shutdown() {
        let base = crate::project::unique_test_temp_dir("rustsuite-watchdog-test");
        let runtime_dir = base.join(".rustsuite");
        let home_dir = base.join("home");
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();

        let curlrc = home_dir.join(if cfg!(target_os = "windows") { "_curlrc" } else { ".curlrc" });
        // Pre-seed a legacy managed block to verify Phase 1 actively cleans it up instead of injecting!
        fs::write(
            &curlrc,
            "silent\n# >>> rust-suite-live-proxy >>>\nproxy = \"http://127.0.0.1:8080\"\n# <<< rust-suite-live-proxy <<<\n",
        )
        .unwrap();
        let fake_pem = runtime_dir.join("ca.pem");
        let fake_bundle = runtime_dir.join("ca-bundle.pem");
        fs::write(&fake_pem, "CERT").unwrap();
        fs::write(&fake_bundle, "BUNDLE").unwrap();

        let managed = sync_cli_bridge_files(
            &runtime_dir,
            Some(&home_dir),
            true,
            Some("http://127.0.0.1:8080"),
            Some("socks5h://127.0.0.1:8080"),
            "127.0.0.1:8080,localhost:8080",
            &fake_pem,
            &fake_bundle,
            std::process::id(),
            CurlTlsBackend::OpenSslOrLibreSsl,
        );
        assert!(runtime_dir.join("proxy-active.env").exists());
        let env_txt = fs::read_to_string(runtime_dir.join("proxy-active.env")).unwrap();
        assert!(!env_txt.contains("ALL_PROXY=socks5h://"), "global ALL_PROXY=socks5h:// must be omitted: {}", env_txt);
        assert!(env_txt.contains("GIT_SSL_CAINFO="), "Proxy Terminal env must include GIT_SSL_CAINFO");
        assert!(
            env_txt.contains("unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO AWS_CA_BUNDLE PIP_CERT DENO_CERT"),
            "proxy-active.env unset must clean up GIT_SSL_CAINFO/AWS_CA_BUNDLE/PIP_CERT/DENO_CERT"
        );
        assert!(managed.is_empty(), "home dotfiles must not be mutated");
        assert!(!fs::read_to_string(&curlrc).unwrap().contains("rust-suite-live-proxy"));

        // Re-inject a legacy managed block to verify watchdog crash recovery still cleans up legacy blocks
        let legacy_managed = dotfiles::sync_shell_dotfiles_in_home(
            &home_dir,
            true,
            Some("http://127.0.0.1:8080"),
            "127.0.0.1:8080,localhost:8080",
            &fake_bundle,
            CurlTlsBackend::OpenSslOrLibreSsl,
        );
        assert!(fs::read_to_string(&curlrc).unwrap().contains("rust-suite-live-proxy"));

        let state_file = runtime_dir.join(CAPTURE_STATE_FILE);
        let persisted = PersistedCaptureState {
            pid: std::process::id(),
            proxy_port: 8080,
            socks_port: Some(8080),
            runtime_dir: runtime_dir.clone(),
            home_dir: Some(home_dir.clone()),
            managed_dotfiles: legacy_managed,
            system_proxy_active: false,
            #[cfg(target_os = "macos")]
            mac_backups: Vec::new(),
            #[cfg(target_os = "windows")]
            win_backup: None,
            #[cfg(target_os = "linux")]
            linux_backup: None,
        };
        save_capture_state(&state_file, &persisted).unwrap();

        // 1. Clean shutdown message ("CLEAN\n") must NOT restore or touch files
        let ran_clean = watchdog::run_watchdog_loop(Cursor::new(b"CLEAN\n".to_vec()), &state_file);
        assert!(!ran_clean);
        assert!(state_file.exists());
        assert!(runtime_dir.join("proxy-active.env").exists());

        // 2. Sudden EOF (simulating SIGKILL / crash) MUST restore dotfiles & remove runtime files
        let ran_crash = watchdog::run_watchdog_loop(Cursor::new(Vec::<u8>::new()), &state_file);
        assert!(ran_crash);
        assert!(!state_file.exists());
        assert!(!runtime_dir.join("proxy-active.env").exists());
        assert!(!runtime_dir.join("bash-env.sh").exists());
        let after_curlrc = fs::read_to_string(&curlrc).unwrap();
        assert_eq!(after_curlrc.trim(), "silent");
        assert!(!after_curlrc.contains("rust-suite-live-proxy"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_schannel_curlrc_omits_cacert_while_openssl_includes_ca_bundle() {
        let base = crate::project::unique_test_temp_dir("rustsuite-curlrc-backend-test");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let bundle = base.join("ca-bundle.pem");
        let curlrc = base.join(if cfg!(target_os = "windows") { "_curlrc" } else { ".curlrc" });

        dotfiles::sync_shell_dotfiles_in_home(
            &base,
            true,
            Some("http://127.0.0.1:8080"),
            "localhost,127.0.0.1",
            &bundle,
            CurlTlsBackend::WindowsSchannel,
        );
        let schannel_txt = fs::read_to_string(&curlrc).unwrap();
        assert!(schannel_txt.contains("proxy = \"http://127.0.0.1:8080\""));
        assert!(!schannel_txt.contains("cacert ="), "Schannel _curlrc must omit cacert: {}", schannel_txt);

        dotfiles::sync_shell_dotfiles_in_home(
            &base,
            true,
            Some("http://127.0.0.1:8080"),
            "localhost,127.0.0.1",
            &bundle,
            CurlTlsBackend::OpenSslOrLibreSsl,
        );
        let openssl_txt = fs::read_to_string(&curlrc).unwrap();
        assert!(openssl_txt.contains("cacert ="), "OpenSSL .curlrc must include cacert: {}", openssl_txt);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tcp_helper_files_generated_and_cleaned_with_socks5_lifecycle() {
        let base = crate::project::unique_test_temp_dir("rustsuite-tcp-helper-test");
        fs::create_dir_all(&base).unwrap();
        let pem = base.join("ca.pem");
        let bundle = base.join("ca-bundle.pem");
        fs::write(&pem, "CERT").unwrap();
        fs::write(&bundle, "BUNDLE").unwrap();

        dotfiles::sync_tcp_helper_files(
            &base,
            Some("socks5h://127.0.0.1:1089"),
            "localhost,127.0.0.1,opencode.ai",
            &pem,
            &bundle,
        );
        let pc = fs::read_to_string(base.join("proxychains.conf")).unwrap();
        assert!(pc.contains("socks5 127.0.0.1 1089"));
        #[cfg(unix)]
        {
            let wrapper = fs::read_to_string(base.join("bin").join("rustsuite-tcp")).unwrap();
            assert!(wrapper.contains("socks5h://127.0.0.1:1089"));
            assert!(wrapper.contains("NO_PROXY='localhost,127.0.0.1,opencode.ai'"));
            assert!(wrapper.contains("NODE_USE_ENV_PROXY='1'"));
            assert!(wrapper.contains("proxychains4"));
        }

        dotfiles::sync_tcp_helper_files(&base, None, "localhost,127.0.0.1", &pem, &bundle);
        assert!(!base.join("proxychains.conf").exists());
        assert!(!base.join("bin").join("rustsuite-tcp").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn is_pid_alive_checks_current_and_zero_pids() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));
    }
}
