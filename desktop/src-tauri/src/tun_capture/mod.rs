//! Cross-platform Transparent TUN Capture manager, opt-in Install/Uninstall flow,
//! privileged `--tun-helper` entry point, and Tauri commands.

pub mod driver;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod stack;
mod udp;
#[cfg(target_os = "windows")]
pub mod windows;

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use rustsuite_core::core::outbound_bind::{self, OutboundInterface};
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

use crate::platform_proxy::{live_home_for_dotfiles, runtime_base_dir};
use crate::AppState;

use self::driver::{detect_default_outbound_interface, TunDriver};
pub use self::stack::TunCaptureScope;
use self::stack::{TunStack, TunStackConfig};

const TUN_INSTALLED_KEY: &str = "tun.transparent.installed";
// Reject PC UDP:443 (QUIC / HTTP/3) with ICMPv4 Port Unreachable by default when capturing PC
// traffic (All or Host scope) so desktop browsers (Chrome, Safari, Edge, Brave, Arc, Firefox)
// fall back to TCP:443 and appear in Proxy History while logging PolicyDrop in UDP History.
// Emulator QUIC fallback is controlled independently via Android iptables (`mobile_set_quic_fallback`).
const DROP_UDP_443_BY_DEFAULT: bool = true;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunStatusDto {
    #[serde(default)]
    pub history_epoch: u64,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub last_heartbeat_ms: Option<u64>,
    pub supported: bool,
    pub platform: String,
    pub install_summary: String,
    pub installed: bool,
    pub running: bool,
    #[serde(default)]
    pub capture_scope: TunCaptureScope,
    pub interface_name: Option<String>,
    pub outbound_interface: Option<String>,
    pub active_flows: usize,
    pub total_tcp_flows: u64,
    pub dropped_quic_packets: u64,
    #[serde(default)]
    pub udp_latest: u64,
    pub dns_cached_hosts: usize,
    pub bypassed_llm_flows: u64,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TunHelperSessionConfig {
    #[serde(default)]
    history_epoch: u64,
    ctrl_port: u16,
    handoff_token: String,
    proxy_port: u16,
    parent_pid: u32,
    outbound_iface_name: Option<String>,
    outbound_iface_index: Option<u32>,
    bypass_hosts: Vec<String>,
    #[serde(default)]
    bypass_llm_apis: bool,
    #[serde(default)]
    capture_scope: TunCaptureScope,
    drop_quic_udp_443: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HelperHeartbeat {
    #[serde(default)]
    history_epoch: u64,
    iface: String,
    active_flows: usize,
    total_tcp_flows: u64,
    dropped_quic: u64,
    dns_cached: usize,
    bypassed_llm: u64,
    #[serde(default)]
    udp: VecDeque<udp::UdpEvent>,
}

fn append_heartbeat(buf: &mut Vec<u8>, iface: &str, stack: &mut TunStack, history_epoch: u64) -> serde_json::Result<()> {
    let st = stack.stats();
    let mut udp_count = 0;
    let mut udp_bytes = 0;
    for row in &stack.udp_log.rows {
        let size = serde_json::to_vec(row)?.len() + 1;
        if udp_bytes + size > 350_000 { break; }
        udp_count += 1;
        udp_bytes += size;
    }
    let hb = HelperHeartbeat {
        history_epoch,
        iface: iface.to_owned(),
        active_flows: st.active_flows,
        total_tcp_flows: st.total_tcp_flows,
        dropped_quic: st.dropped_quic_packets,
        dns_cached: st.dns_cached_hosts,
        bypassed_llm: st.bypassed_llm_flows,
        udp: stack.udp_log.rows.drain(..udp_count).collect(),
    };
    serde_json::to_writer(&mut *buf, &hb)?;
    buf.push(b'\n');
    Ok(())
}

fn append_final_heartbeats(buf: &mut Vec<u8>, iface: &str, stack: &mut TunStack, epoch: u64) -> serde_json::Result<()> {
    loop {
        append_heartbeat(buf, iface, stack, epoch)?;
        if stack.udp_log.rows.is_empty() {
            break;
        }
    }
    buf.extend_from_slice(b"{\"stopped\":true}\n");
    Ok(())
}

#[derive(Default)]
struct TunRuntimeInner {
    revision: u64,
    last_heartbeat_ms: Option<u64>,
    history_epoch: u64,
    session_path: Option<PathBuf>,
    udp: udp::UdpLog,
    installed: bool,
    starting: bool,
    running: bool,
    capture_scope: TunCaptureScope,
    session_id: u64,
    interface_name: Option<String>,
    outbound_interface: Option<String>,
    active_flows: usize,
    total_tcp_flows: u64,
    dropped_quic_packets: u64,
    dns_cached_hosts: usize,
    bypassed_llm_flows: u64,
    last_error: Option<String>,
    stopping: bool,
    monitor_done: Option<std::sync::mpsc::Receiver<()>>,
    ctrl_writer: Option<Arc<TcpStream>>,
}

pub struct TunManager {
    inner: Mutex<TunRuntimeInner>,
    // Installation and stop own this gate. Start takes it only to register,
    // leaving stop free to cancel while the OS elevation prompt is open.
    lifecycle: Mutex<()>,
    startup: Mutex<()>,
    control_write: Mutex<()>,
    app_handle: Mutex<Option<AppHandle>>,
}

impl TunManager {
    pub fn new(initial_installed: bool) -> Self {
        Self {
            lifecycle: Mutex::new(()),
            startup: Mutex::new(()),
            control_write: Mutex::new(()),
            inner: Mutex::new(TunRuntimeInner {
                installed: initial_installed,
                ..TunRuntimeInner::default()
            }),
            app_handle: Mutex::new(None),
        }
    }

    pub fn bind_app(&self, app: AppHandle) {
        *self.app_handle.lock().unwrap() = Some(app);
    }

    pub fn emit_status(&self, dto: &TunStatusDto) {
        if let Some(app) = self.app_handle.lock().unwrap().as_ref() {
            let _ = app.emit("tun-status-changed", dto.clone());
        }
    }
}

pub fn load_initial_tun_installed(ctx: &rustsuite_core::core::suite_context::SuiteContext) -> bool {
    ctx.settings().get_bool(TUN_INSTALLED_KEY, false)
}

pub fn tun_supported_on_platform() -> bool {
    cfg!(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows"
    ))
}

pub fn tun_platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "unsupported"
    }
}

pub fn tun_install_summary() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        macos::platform_install_summary()
    }
    #[cfg(target_os = "linux")]
    {
        linux::platform_install_summary()
    }
    #[cfg(target_os = "windows")]
    {
        windows::platform_install_summary()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "Transparent TUN capture is supported on macOS, Windows, and Linux."
    }
}

pub fn current_tun_status(state: &AppState) -> TunStatusDto {
    let mut g = state.tun.inner.lock().unwrap();
    g.revision = g.revision.saturating_add(1);
    TunStatusDto {
        history_epoch: g.history_epoch,
        revision: g.revision,
        last_heartbeat_ms: g.last_heartbeat_ms,
        supported: tun_supported_on_platform(),
        platform: tun_platform_name().to_string(),
        install_summary: tun_install_summary().to_string(),
        installed: g.installed,
        running: g.running,
        capture_scope: g.capture_scope,
        interface_name: g.interface_name.clone(),
        outbound_interface: g.outbound_interface.clone(),
        active_flows: g.active_flows,
        total_tcp_flows: g.total_tcp_flows,
        dropped_quic_packets: g.dropped_quic_packets,
        udp_latest: g.udp.rows.back().map_or(0, |row| row.id),
        dns_cached_hosts: g.dns_cached_hosts,
        bypassed_llm_flows: g.bypassed_llm_flows,
        last_error: g.last_error.clone(),
    }
}

fn generate_handoff_token() -> String {
    let mut bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(48);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

pub fn install_tun(state: &Arc<AppState>) -> Result<TunStatusDto, String> {
    let _operation = state.tun.lifecycle.lock().unwrap();
    if !tun_supported_on_platform() {
        return Err("Transparent TUN capture is not supported on this OS.".to_string());
    }
    let base = runtime_base_dir(state);
    let is_live = live_home_for_dotfiles(state).is_some();
    if is_live {
        #[cfg(target_os = "macos")]
        {
            macos::install_tun_prerequisites(&base)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::install_tun_prerequisites(&base)?;
        }
        #[cfg(target_os = "windows")]
        {
            windows::install_tun_prerequisites(&base)?;
        }
    }
    state.ctx.settings().set(TUN_INSTALLED_KEY, "true");
    {
        let mut g = state.tun.inner.lock().unwrap();
        g.installed = true;
        g.last_error = None;
    }
    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    Ok(st)
}

pub fn uninstall_tun(state: &Arc<AppState>) -> Result<TunStatusDto, String> {
    let _operation = state.tun.lifecycle.lock().unwrap();
    stop_tun_locked(state);
    let _start = state.tun.startup.try_lock().map_err(|_| {
        "TUN startup is being cancelled. Close the elevation prompt and retry uninstall.".to_string()
    })?;
    let base = runtime_base_dir(state);
    let is_live = live_home_for_dotfiles(state).is_some();
    if is_live {
        #[cfg(target_os = "macos")]
        {
            macos::uninstall_tun_prerequisites(&base)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::uninstall_tun_prerequisites(&base)?;
        }
        #[cfg(target_os = "windows")]
        {
            windows::uninstall_tun_prerequisites(&base)?;
        }
    }
    state.ctx.settings().set(TUN_INSTALLED_KEY, "false");
    {
        let mut g = state.tun.inner.lock().unwrap();
        g.installed = false;
        g.running = false;
        g.interface_name = None;
        g.last_error = None;
    }
    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    Ok(st)
}

fn build_tun_bypass_config(state: &AppState) -> (bool, Vec<String>) {
    let bypass_llm_apis = state.mcp.config.read().unwrap().bypass_llm_apis;
    let mut bypass_hosts: Vec<String> = Vec::new();
    if bypass_llm_apis {
        for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            bypass_hosts.push((*h).to_string());
        }
    }
    // User-configured TLS pass-through rules and auto-added pinned hosts stay routed to `:8080`
    // so `proxy_server.rs` + `tcp_proxy.rs` relay them untouched (zero MITM) while still showing
    // them in TCP History with the `TlsPassThrough` badge.
    (bypass_llm_apis, bypass_hosts)
}

/// Pushes updated `bypass_llm_apis` & `bypass_hosts` settings to a live `--tun-helper`
/// over the authenticated loopback control channel without restarting TUN or re-prompting UAC.
pub fn sync_live_tun_bypass(state: &AppState) {
    let _write = state.tun.control_write.lock().unwrap();
    let Some(writer) = active_control_writer(state) else { return };
    let (bypass_llm_apis, bypass_hosts) = build_tun_bypass_config(state);
    let port = crate::mcp::active_tun_listener(state).map(|addr| addr.port());
    let (epoch, capture_scope) = {
        let g = state.tun.inner.lock().unwrap();
        (g.history_epoch, g.capture_scope)
    };
    let msg = serde_json::json!({
        "cmd": "update_bypass",
        "proxyPort": port,
        "historyEpoch": epoch,
        "bypassLlmApis": bypass_llm_apis,
        "bypassHosts": bypass_hosts,
        "captureScope": capture_scope,
    });
    send_control(writer, &msg);
}

pub fn set_tun_capture_scope(state: &AppState, capture_scope: TunCaptureScope) -> TunStatusDto {
    let running = {
        let mut g = state.tun.inner.lock().unwrap();
        g.capture_scope = capture_scope;
        g.running
    };
    if running {
        crate::sync_effective_tls_passthrough(state);
    }
    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    st
}

fn active_control_writer(state: &AppState) -> Option<Arc<TcpStream>> {
    let g = state.tun.inner.lock().unwrap();
    g.ctrl_writer.clone()
}

// A partial JSON command cannot safely be followed by another command.
fn send_control(writer: Arc<TcpStream>, msg: &serde_json::Value) {
    let mut frame = msg.to_string().into_bytes();
    frame.push(b'\n');
    if writer.as_ref().write_all(&frame).is_err() {
        let _ = writer.shutdown(std::net::Shutdown::Both);
    }
}

pub fn clear_project_udp_history(state: &AppState) {
    let _write = state.tun.control_write.lock().unwrap();
    let epoch = {
        let mut g = state.tun.inner.lock().unwrap();
        g.udp = udp::UdpLog::default();
        g.history_epoch = g.history_epoch.wrapping_add(1);
        g.history_epoch
    };
    if let Some(writer) = active_control_writer(state) {
        send_control(writer, &serde_json::json!({ "cmd": "clear_history", "historyEpoch": epoch }));
    }
    state.tun.emit_status(&current_tun_status(state));
}

fn reap_child_in_background(mut child: Child, terminate_first: bool) {
    let _ = thread::Builder::new()
        .name("rustsuite-tun-reaper".to_string())
        .spawn(move || {
            if terminate_first {
                let _ = child.kill();
            }
            let _ = child.wait();
        });
}

struct StartSessionGuard<'a> {
    state: &'a Arc<AppState>,
    session_id: u64,
    session_path: Option<PathBuf>,
    outbound_armed: bool,
    token_armed: bool,
    helper_child: Option<Child>,
    committed: bool,
}

impl<'a> Drop for StartSessionGuard<'a> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        {
            let mut g = self.state.tun.inner.lock().unwrap();
            if g.session_id == self.session_id {
                g.starting = false;
                g.session_path = None;
                if self.outbound_armed {
                    outbound_bind::set_outbound_interface(None);
                }
                if self.token_armed {
                    self.state.proxy.set_tun_handoff_token(None);
                }
            }
        }
        if let Some(ref path) = self.session_path {
            let _ = fs::remove_file(path);
        }
        if let Some(child) = self.helper_child.take() {
            reap_child_in_background(child, true);
        }
    }
}

#[allow(dead_code)]
pub fn start_tun(state: &Arc<AppState>) -> Result<TunStatusDto, String> {
    start_tun_with_scope(state, None)
}

pub fn start_tun_with_scope(
    state: &Arc<AppState>,
    capture_scope: Option<TunCaptureScope>,
) -> Result<TunStatusDto, String> {
    let operation = state.tun.lifecycle.lock().unwrap();
    let _start = state.tun.startup.try_lock()
        .map_err(|_| "A previous TUN startup is still finishing. Try again shortly.".to_string())?;
    if !tun_supported_on_platform() {
        return Err("Transparent TUN capture is not supported on this OS.".to_string());
    }
    let requested_scope = capture_scope.unwrap_or(TunCaptureScope::All);
    let my_session_id = {
        let mut g = state.tun.inner.lock().unwrap();
        if !g.installed {
            return Err("Transparent TUN capture is not installed yet.".to_string());
        }
        if g.stopping {
            return Err("TUN is stopping. Try again after shutdown finishes.".to_string());
        }
        if g.running {
            g.capture_scope = requested_scope;
            drop(g);
            if live_home_for_dotfiles(state).is_some() {
                let _ = crate::platform_proxy::refresh_os_ca_trust(state);
            }
            sync_live_tun_bypass(state);
            let st = current_tun_status(state);
            state.tun.emit_status(&st);
            return Ok(st);
        }
        if g.starting {
            return Err("Transparent TUN capture is already starting.".to_string());
        }
        g.starting = true;
        g.capture_scope = requested_scope;
        g.last_heartbeat_ms = None;
        g.session_id = g.session_id.wrapping_add(1).max(1);
        g.session_id
    };
    drop(operation);

    let mut guard = StartSessionGuard {
        state,
        session_id: my_session_id,
        session_path: None,
        outbound_armed: false,
        token_armed: false,
        helper_child: None,
        committed: false,
    };

    let proxy_port = crate::mcp::active_tun_listener(state)
        .map(|addr| addr.port())
        .ok_or_else(|| {
            "TUN needs a running Rust Suite IPv4 proxy listener reachable on 127.0.0.1. Check Proxy > Settings."
                .to_string()
        })?;

    let is_live = live_home_for_dotfiles(state).is_some();
    if !is_live {
        // Isolated unit-test environment: never mutate host routes or prompt OS password dialog
        {
            let mut g = state.tun.inner.lock().unwrap();
            if g.session_id != my_session_id {
                return Err("TUN startup was cancelled.".into());
            }
            g.starting = false;
            g.running = true;
            g.udp = udp::UdpLog::default();
            g.interface_name = Some("utun-test".to_string());
            g.outbound_interface = Some("en0".to_string());
            g.last_error = None;
        }
        guard.committed = true;
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Ok(st);
    }

    // 1. Detect physical default interface BEFORE enabling TUN so outbound sockets never loop!
    let outbound = detect_default_outbound_interface().ok_or_else(|| {
        "Could not detect active physical network interface (Wi-Fi/Ethernet) for TUN loop prevention."
            .to_string()
    })?;

    // 2. Bind local loopback control listener and mint authenticated RS-TUN/1 token
    let ctrl_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind TUN control socket: {}", e))?;
    let ctrl_port = ctrl_listener
        .local_addr()
        .map_err(|e| format!("Failed to read TUN control port: {}", e))?
        .port();
    ctrl_listener.set_nonblocking(true)
        .map_err(|e| format!("Failed to configure TUN control listener: {e}"))?;

    let token = generate_handoff_token();

    let (bypass_llm_apis, bypass_hosts) = build_tun_bypass_config(state);

    let session_cfg = TunHelperSessionConfig {
        history_epoch: state.tun.inner.lock().unwrap().history_epoch,
        ctrl_port,
        handoff_token: token.clone(),
        proxy_port,
        parent_pid: std::process::id(),
        outbound_iface_name: Some(outbound.name.clone()),
        outbound_iface_index: Some(outbound.index),
        bypass_hosts,
        bypass_llm_apis,
        capture_scope: requested_scope,
        drop_quic_udp_443: DROP_UDP_443_BY_DEFAULT,
    };
    let base = runtime_base_dir(state);
    let session_path = base.join("tun").join(format!("tun-session-{}-{}.json", std::process::id(), generate_handoff_token()));
    let json_bytes = serde_json::to_vec_pretty(&session_cfg)
        .map_err(|e| format!("Failed to serialize TUN session: {}", e))?;
    {
        let mut g = state.tun.inner.lock().unwrap();
        if g.session_id != my_session_id {
            return Err("TUN startup was cancelled.".into());
        }
        write_session_file(&session_path, &json_bytes)?;
        guard.session_path = Some(session_path.clone());
        g.session_path = Some(session_path.clone());
        outbound_bind::set_outbound_interface(Some(outbound.clone()));
        guard.outbound_armed = true;
        state.proxy.set_tun_handoff_token(Some(token.clone()));
        guard.token_armed = true;
    }

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to resolve Rust Suite executable path: {}", e))?;

    // Read-only OS CA trust refresh before launching TUN (never mutates Keychain).
    let _ = crate::platform_proxy::refresh_os_ca_trust(state);

    // Clear stale auto-bypassed hosts before starting transparent capture
    crate::sync_effective_tls_passthrough(state);

    let spawn_res = {
        #[cfg(target_os = "macos")]
        {
            macos::spawn_elevated_helper(&exe_path, &session_path)
        }
        #[cfg(target_os = "linux")]
        {
            linux::spawn_elevated_helper(&exe_path, &session_path)
        }
        #[cfg(target_os = "windows")]
        {
            windows::spawn_elevated_helper(&exe_path, &session_path)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Err("Unsupported OS".to_string())
        }
    };
    match spawn_res {
        Ok(child_opt) => {
            guard.helper_child = child_opt;
        }
        Err(err) => {
            record_start_error(state, my_session_id, &err);
            drop(guard);
            let st = current_tun_status(state);
            state.tun.emit_status(&st);
            return Err(err);
        }
    }

    // 3. Wait for elevated `--tun-helper` to connect back on ctrl_port and authenticate.
    //    - On Linux (`pkexec`), `helper_child` runs asynchronously while the polkit dialog is open,
    //      so allow 60s and poll `child.try_wait()` to detect cancellation immediately.
    //    - On Windows, first-time Wintun NDIS driver installation after UAC approval can take 15-25s,
    //      so allow 30s (breaks immediately as soon as the helper connects or reports an error).
    //    - If an unauthenticated loopback peer connects to `ctrl_port`, ignore it and keep accepting
    //      until `deadline`.
    let wait_secs = if guard.helper_child.is_some() {
        60
    } else if cfg!(target_os = "windows") {
        30
    } else {
        10
    };
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut authed_handshake: Option<(BufReader<TcpStream>, TcpStream, Option<String>)> = None;
    let mut helper_error: Option<String> = None;

    while Instant::now() < deadline {
        if state.tun.inner.lock().unwrap().session_id != my_session_id {
            return Err("TUN startup was cancelled.".into());
        }
        if let Some(ref mut child) = guard.helper_child {
            if let Ok(Some(exit_status)) = child.try_wait() {
                guard.helper_child = None;
                let code = exit_status.code();
                helper_error = Some(if code == Some(126) || code == Some(127) {
                    "관리자 인증이 취소되었거나 권한이 거부되었습니다.".to_string()
                } else {
                    format!("TUN 헬퍼가 조기 종료되었습니다 ({}).", exit_status)
                });
                break;
            }
        }
        match ctrl_listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let max_handshake_read = if cfg!(target_os = "windows") {
                    Duration::from_secs(25)
                } else {
                    Duration::from_secs(3)
                };
                let remaining = deadline
                    .saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(200), max_handshake_read);
                let _ = stream.set_read_timeout(Some(remaining));
                let Ok(writer) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(stream);
                let mut first_line = String::new();
                let _ = reader.by_ref().take(8192).read_line(&mut first_line);
                let first_json: serde_json::Value =
                    serde_json::from_str(first_line.trim()).unwrap_or_default();
                if first_json.get("token").and_then(|v| v.as_str()) != Some(token.as_str()) {
                    // Reject unauthenticated loopback connection and keep waiting for the real helper
                    continue;
                }
                if let Some(err) = first_json.get("error").and_then(|v| v.as_str()) {
                    helper_error = Some(err.to_string());
                    break;
                }
                let iface_name = first_json
                    .get("iface")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                authed_handshake = Some((reader, writer, iface_name));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30));
            }
            Err(e) => {
                helper_error = Some(format!("TUN control accept failed: {}", e));
                break;
            }
        }
    }

    if let Some(msg) = helper_error {
        record_start_error(state, my_session_id, &msg);
        drop(guard);
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(msg);
    }

    let Some((reader, writer, iface_name)) = authed_handshake else {
        let msg = "TUN 헬퍼 응답 시간 초과 — 권한 인증 또는 가상 인터페이스 초기화를 확인하세요.".to_string();
        record_start_error(state, my_session_id, &msg);
        drop(guard);
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(msg);
    };

    let (monitor_done, wait_for_monitor) = std::sync::mpsc::channel();
    writer.set_write_timeout(Some(Duration::from_millis(200)))
        .map_err(|err| format!("Cannot bound TUN control writes: {err}"))?;
    let mut writer_opt = Some(writer);
    let still_current = {
        let mut g = state.tun.inner.lock().unwrap();
        if g.session_id != my_session_id {
            false
        } else {
            g.starting = false;
            g.running = true;
            g.interface_name = iface_name;
            g.outbound_interface = Some(outbound.name.clone());
            g.active_flows = 0;
            g.total_tcp_flows = 0;
            g.dropped_quic_packets = 0;
            g.udp = udp::UdpLog::default();
            g.dns_cached_hosts = 0;
            g.bypassed_llm_flows = 0;
            g.last_error = None;
            g.monitor_done = Some(wait_for_monitor);
            g.ctrl_writer = writer_opt.take().map(Arc::new);
            true
        }
    };
    if !still_current {
        // `stop_tun` superseded this startup while waiting for elevation
        if let Some(mut w) = writer_opt.take() {
            let _ = w.write_all(b"{\"cmd\":\"stop\"}\n");
            let _ = w.flush();
            let _ = w.shutdown(std::net::Shutdown::Both);
        }
        drop(guard);
        return Err("TUN startup was cancelled.".to_string());
    }

    // Transfer child ownership only after the monitor thread exists.
    let (child_sender, child_receiver) = std::sync::mpsc::channel::<Child>();
    let st_bg = Arc::clone(state);
    let sess_bg = session_path.clone();
    let monitor = thread::Builder::new()
        .name("rustsuite-tun-monitor".to_string())
        .spawn(move || {
            let error = receive_heartbeats(reader, &st_bg, my_session_id);
            if let Some(message) = error {
                finish_failed_session(&st_bg, my_session_id, &sess_bg, message);
            } else if !st_bg.tun.inner.lock().unwrap().stopping {
                finish_failed_session(&st_bg, my_session_id, &sess_bg, "TUN helper stopped unexpectedly.".into());
            }
            let _ = monitor_done.send(());
            if let Ok(mut child) = child_receiver.recv() {
                let _ = child.wait();
            }
        });
    guard.committed = true;
    if let Err(err) = monitor {
        let message = format!("Failed to start TUN status monitor: {err}");
        finish_failed_session(state, my_session_id, &session_path, message.clone());
        if let Some(child) = guard.helper_child.take() {
            reap_child_in_background(child, false);
        }
        return Err(message);
    }
    if let Some(child) = guard.helper_child.take() {
        if let Err(err) = child_sender.send(child) {
            reap_child_in_background(err.0, false);
        }
    }

    sync_live_tun_bypass(state);
    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    Ok(st)
}

fn record_start_error(state: &AppState, session: u64, message: &str) {
    let mut g = state.tun.inner.lock().unwrap();
    if g.session_id == session {
        g.last_error = Some(message.to_owned());
    }
}

fn finish_failed_session(state: &Arc<AppState>, session: u64, path: &Path, message: String) {
    let mut g = state.tun.inner.lock().unwrap();
    if g.session_id != session {
        return;
    }
    if g.stopping {
        g.last_error = Some(message);
        return;
    }
    if let Some(writer) = g.ctrl_writer.take() {
        let _ = writer.shutdown(std::net::Shutdown::Both);
    }
    outbound_bind::set_outbound_interface(None);
    state.proxy.set_tun_handoff_token(None);
    let _ = fs::remove_file(path);
    g.session_path = None;
    g.last_error = Some(message);
    g.running = false;
    g.outbound_interface = None;
    g.interface_name = None;
    g.active_flows = 0;
    g.monitor_done = None;
    drop(g);
    state.tun.emit_status(&current_tun_status(state));
}

// Preserve incomplete heartbeats across read timeouts with a bounded buffer.
const MAX_HEARTBEAT: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(untagged)]
enum MonitorMessage {
    DeviceError { #[serde(rename = "deviceError")] message: String },
    Stopped { stopped: bool },
    Status(HelperHeartbeat),
}

fn receive_heartbeats(mut reader: BufReader<TcpStream>, state: &Arc<AppState>, session: u64) -> Option<String> {
    let _ = reader.get_ref().set_read_timeout(Some(Duration::from_secs(3)));
    let mut line = Vec::new();
    let mut last_status = Instant::now();
    loop {
        if last_status.elapsed() >= Duration::from_secs(15) {
            return Some("TUN helper stopped responding.".to_string());
        }
        let remaining = MAX_HEARTBEAT - line.len();
        match reader.by_ref().take(remaining as u64).read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) if line.last() != Some(&b'\n') => break,
            Ok(_) => {
                let message = serde_json::from_slice::<MonitorMessage>(&line);
                line.clear();
                let hb = match message {
                    Ok(MonitorMessage::DeviceError { message }) => return Some(message),
                    Ok(MonitorMessage::Stopped { stopped: true }) => return None,
                    Ok(MonitorMessage::Stopped { stopped: false }) => continue,
                    Ok(MonitorMessage::Status(hb)) => hb,
                    Err(_) => continue,
                };
                let mut g = state.tun.inner.lock().unwrap();
                if g.session_id != session {
                    break;
                }
                last_status = Instant::now();
                g.last_heartbeat_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .ok().map(|elapsed| elapsed.as_millis() as u64);
                g.total_tcp_flows = hb.total_tcp_flows;
                g.dropped_quic_packets = hb.dropped_quic;
                g.dns_cached_hosts = hb.dns_cached;
                g.bypassed_llm_flows = hb.bypassed_llm;
                if hb.history_epoch == g.history_epoch {
                    let scope = g.capture_scope;
                    for mut row in hb.udp {
                        let is_emu = row
                            .process
                            .as_ref()
                            .is_some_and(|p| crate::mobile::android::socket_map::is_emulator_host_process(&p.name));
                        match scope {
                            TunCaptureScope::All => {}
                            TunCaptureScope::Host if is_emu => continue,
                            TunCaptureScope::Mobile if !is_emu => continue,
                            TunCaptureScope::Host | TunCaptureScope::Mobile => {}
                        }
                        if is_emu {
                            if let (Some(rip), Some(rport)) = (row.remote_ip.as_deref(), row.remote_port) {
                                if let Some((android_pid, android_name)) =
                                    state.mobile.socket_tracker.resolve_udp_cached(rip, rport)
                                {
                                    row.process = Some(rustsuite_core::core::process_lookup::ClientProcess {
                                        pid: android_pid,
                                        name: format!("Android · {android_name}"),
                                    });
                                }
                            }
                        }
                        g.udp.push(row);
                    }
                }
                if !g.stopping {
                    g.active_flows = hb.active_flows;
                    drop(g);
                    state.tun.emit_status(&current_tun_status(state));
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if state.tun.inner.lock().unwrap().session_id != session {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Some("TUN helper disconnected before all final records were received.".into())
}

pub fn stop_tun(state: &Arc<AppState>) -> TunStatusDto {
    let _operation = state.tun.lifecycle.lock().unwrap();
    stop_tun_locked(state)
}

fn stop_tun_locked(state: &Arc<AppState>) -> TunStatusDto {
    let write_guard = state.tun.control_write.lock().unwrap();
    let (writer, monitor_done, path) = {
        let mut g = state.tun.inner.lock().unwrap();
        if g.stopping {
            drop(g);
            return current_tun_status(state);
        }
        g.stopping = true;
        // Cancel a pending start immediately. A running helper keeps its session
        // until the reader consumes its last heartbeat or the deadline expires.
        if g.starting {
            g.session_id = g.session_id.wrapping_add(1).max(1);
        }
        g.starting = false;
        g.running = false;
        g.interface_name = None;
        g.outbound_interface = None;
        g.active_flows = 0;
        g.last_error = None;
        (g.ctrl_writer.take(), g.monitor_done.take(), g.session_path.take())
    };
    if let Some(w) = writer {
        let _ = w.set_write_timeout(Some(Duration::from_millis(100)));
        let _ = w.as_ref().write_all(b"{\"cmd\":\"stop\"}\n");
        let _ = w.shutdown(std::net::Shutdown::Write);
        drop(write_guard);
        if let Some(done) = monitor_done {
            if done.recv_timeout(Duration::from_millis(1200)).is_err() {
                state.tun.inner.lock().unwrap().last_error = Some(
                    "TUN shutdown timed out. Recent UDP history may be incomplete.".into()
                );
            }
        }
        let _ = w.shutdown(std::net::Shutdown::Both);
    }
    outbound_bind::set_outbound_interface(None);
    state.proxy.set_tun_handoff_token(None);
    if let Some(path) = path {
        let _ = fs::remove_file(path);
    }
    {
        let mut g = state.tun.inner.lock().unwrap();
        g.session_id = g.session_id.wrapping_add(1).max(1);
        g.stopping = false;
    }
    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    st
}

// =========================================================================
// Privileged `--tun-helper <session.json>` Entry Point (Runs in Elevated Subprocess)
// =========================================================================

#[cfg(any(unix, target_os = "windows"))]
static HELPER_TERMINATE: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_helper_signal(_sig: libc::c_int) {
    HELPER_TERMINATE.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_helper_signal_handlers() {
    HELPER_TERMINATE.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_helper_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_helper_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            handle_helper_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(target_os = "windows")]
extern "system" fn handle_windows_helper_ctrl(ctrl_type: u32) -> i32 {
    match ctrl_type {
        0 | 1 | 2 | 5 | 6 => {
            HELPER_TERMINATE.store(true, Ordering::SeqCst);
            1
        }
        _ => 0,
    }
}

#[cfg(target_os = "windows")]
fn install_helper_signal_handlers() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }
    HELPER_TERMINATE.store(false, Ordering::SeqCst);
    unsafe {
        SetConsoleCtrlHandler(Some(handle_windows_helper_ctrl), 1);
    }
}

fn helper_terminated() -> bool {
    #[cfg(any(unix, target_os = "windows"))]
    {
        HELPER_TERMINATE.load(Ordering::SeqCst)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        false
    }
}

#[cfg(unix)]
fn process_owner_uid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(format!("/proc/{}", pid)).ok().map(|m| m.uid())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("/bin/ps")
            .args(["-o", "uid=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()
    }
}

fn write_session_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(windows)]
    let result = windows::write_session_file(path, bytes);
    #[cfg(not(windows))]
    let result = crate::platform_proxy::dotfiles::write_file_atomic(path, bytes, true);
    result.map_err(|e| format!("Failed to write TUN session config: {e}"))
}

fn read_and_consume_session_file(session_path: &Path) -> Result<TunHelperSessionConfig, String> {
    const MAX_SESSION_BYTES: u64 = 256 * 1024;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let lmeta = fs::symlink_metadata(session_path)
            .map_err(|e| format!("Failed to stat TUN session file: {}", e))?;
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return Err("Refusing non-regular or symlinked TUN session file.".to_string());
        }
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(session_path)
            .map_err(|e| format!("Failed to open TUN session file: {}", e))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed to fstat TUN session file: {}", e))?;
        if !meta.file_type().is_file() {
            return Err("TUN session path is not a regular file.".to_string());
        }
        if (meta.mode() & 0o777) != 0o600 {
            return Err(format!(
                "Refusing TUN session file with unsafe mode {:o} (expected 0600).",
                meta.mode() & 0o777
            ));
        }
        if meta.len() > MAX_SESSION_BYTES {
            return Err("TUN session file exceeds maximum allowed size.".to_string());
        }
        let file_uid = meta.uid();
        let invoking_uid = std::env::var("PKEXEC_UID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| {
                std::env::var("SUDO_UID")
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
            })
            .or_else(|| {
                let ruid = unsafe { libc::getuid() };
                if ruid != 0 { Some(ruid) } else { None }
            });
        if let Some(expected_uid) = invoking_uid {
            if file_uid != 0 && file_uid != expected_uid {
                return Err(format!(
                    "Refusing TUN session file owned by uid {} (expected {} or root).",
                    file_uid, expected_uid
                ));
            }
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| format!("Failed to read TUN session file: {}", e))?;
        let cfg: TunHelperSessionConfig = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid TUN session JSON: {}", e))?;
        if invoking_uid.is_none() && file_uid != 0 {
            let parent_uid = process_owner_uid(cfg.parent_pid);
            if parent_uid != Some(file_uid) {
                return Err(format!(
                    "Refusing TUN session file owned by uid {} (parent pid {} owner {:?}).",
                    file_uid, cfg.parent_pid, parent_uid
                ));
            }
        }
        let _ = fs::remove_file(session_path);
        Ok(cfg)
    }
    #[cfg(windows)]
    {
        let (file, raw) = windows::read_session_file(session_path, MAX_SESSION_BYTES)
            .map_err(|e| format!("Failed to open private TUN session: {e}"))?;
        let cfg: TunHelperSessionConfig = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid TUN session JSON: {e}"))?;
        windows::verify_session_owner(&file, cfg.parent_pid)
            .map_err(|e| format!("Invalid TUN session owner: {e}"))?;
        Ok(cfg)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = fs::symlink_metadata(session_path)
            .map_err(|e| format!("Failed to stat TUN session file: {}", e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("Refusing non-regular or symlinked TUN session file.".to_string());
        }
        if meta.len() > MAX_SESSION_BYTES {
            return Err("TUN session file exceeds maximum allowed size.".to_string());
        }
        let raw = fs::read_to_string(session_path)
            .map_err(|e| format!("Failed to read TUN session file: {}", e))?;
        let cfg: TunHelperSessionConfig = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid TUN session JSON: {}", e))?;
        let _ = fs::remove_file(session_path);
        Ok(cfg)
    }
}

fn parent_alive(pid: u32) -> bool {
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
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            let _ = CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        true
    }
}

pub fn maybe_run_tun_helper_from_args() -> bool {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 || args[1] != "--tun-helper" {
        return false;
    }
    let session_path = Path::new(&args[2]);
    run_tun_helper(session_path);
    true
}

fn open_os_tun_driver(
    outbound_iface_hint: Option<&str>,
    runtime_tun_dir: Option<&Path>,
) -> Result<Box<dyn TunDriver>, String> {
    #[cfg(target_os = "macos")]
    {
        let _ = runtime_tun_dir;
        macos::MacUtunDriver::open_and_configure(outbound_iface_hint)
            .map(|d| Box::new(d) as Box<dyn TunDriver>)
            .map_err(|e| format!("Failed to open macOS utun: {}", e))
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (outbound_iface_hint, runtime_tun_dir);
        linux::LinuxTunDriver::open_and_configure()
            .map(|d| Box::new(d) as Box<dyn TunDriver>)
            .map_err(|e| format!("Failed to open Linux /dev/net/tun: {}", e))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = outbound_iface_hint;
        windows::WinTunDriver::open_and_configure(runtime_tun_dir)
            .map(|d| Box::new(d) as Box<dyn TunDriver>)
            .map_err(|e| format!("Failed to open Windows Wintun adapter: {}", e))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (outbound_iface_hint, runtime_tun_dir);
        Err("Unsupported platform for TUN driver.".to_string())
    }
}

#[cfg(target_os = "windows")]
struct WindowsHighResTimerGuard(bool);

#[cfg(target_os = "windows")]
impl WindowsHighResTimerGuard {
    fn acquire() -> Self {
        #[link(name = "winmm")]
        extern "system" {
            fn timeBeginPeriod(u_period: u32) -> u32;
        }
        let ok = unsafe { timeBeginPeriod(1) } == 0;
        Self(ok)
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsHighResTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            #[link(name = "winmm")]
            extern "system" {
                fn timeEndPeriod(u_period: u32) -> u32;
            }
            unsafe {
                timeEndPeriod(1);
            }
        }
    }
}

fn run_tun_helper(session_path: &Path) {
    #[cfg(any(unix, target_os = "windows"))]
    install_helper_signal_handlers();
    #[cfg(target_os = "windows")]
    let _timer_guard = WindowsHighResTimerGuard::acquire();

    let runtime_tun_dir = session_path.parent().map(Path::to_path_buf);
    let cfg = match read_and_consume_session_file(session_path) {
        Ok(c) => c,
        Err(_) => return,
    };
    if helper_terminated() {
        return;
    }
    let ctrl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, cfg.ctrl_port));
    let mut ctrl = match TcpStream::connect_timeout(&ctrl_addr, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut driver = match open_os_tun_driver(
        cfg.outbound_iface_name.as_deref(),
        runtime_tun_dir.as_deref(),
    ) {
        Ok(d) => driver::MonitoredDriver::new(d),
        Err(err) => {
            let msg = serde_json::json!({ "token": cfg.handoff_token, "error": err });
            let _ = writeln!(ctrl, "{}", msg);
            let _ = ctrl.flush();
            return;
        }
    };

    let ready = serde_json::json!({
        "token": cfg.handoff_token,
        "iface": driver.name(),
    });
    if writeln!(ctrl, "{}", ready).is_err() || ctrl.flush().is_err() {
        driver.teardown();
        return;
    }

    let _ = ctrl.set_nonblocking(true);
    let outbound_iface = match (cfg.outbound_iface_name.clone(), cfg.outbound_iface_index) {
        (Some(name), Some(index)) => Some(OutboundInterface { name, index }),
        _ => detect_default_outbound_interface(),
    };
    if let Some(iface) = outbound_iface.as_ref() {
        driver.watch_outbound(iface.clone());
    }
    let mut stack = TunStack::new(
        TunStackConfig {
            proxy_port: cfg.proxy_port,
            handoff_token: cfg.handoff_token.clone(),
            parent_pid: cfg.parent_pid,
            outbound_iface,
            bypass_hosts: cfg.bypass_hosts.clone(),
            bypass_llm_apis: cfg.bypass_llm_apis,
            drop_quic_udp_443: cfg.drop_quic_udp_443,
        },
        driver.mtu(),
    );
    stack.set_capture_scope(cfg.capture_scope, &mut driver);
    let mut current_scope = cfg.capture_scope;

    let mut last_heartbeat = Instant::now();
    let mut history_epoch = cfg.history_epoch;
    let mut pending = Vec::new();
    let mut written = 0;
    let mut graceful_stop = false;
    let mut ctrl_buf = [0u8; 4096];
    let mut ctrl_pending: Vec<u8> = Vec::new();
    const MAX_CTRL_PENDING: usize = 256 * 1024;

    loop {
        if helper_terminated() {
            break;
        }
        // Check control channel for live commands (`stop`, `update_bypass`) or GUI disconnect
        let mut stop_requested = false;
        loop {
            match ctrl.read(&mut ctrl_buf) {
                Ok(0) => {
                    stop_requested = true; // GUI exited or closed control socket!
                    break;
                }
                Ok(n) => {
                    if ctrl_pending.len().saturating_add(n) > MAX_CTRL_PENDING {
                        ctrl_pending.clear();
                    }
                    ctrl_pending.extend_from_slice(&ctrl_buf[..n]);
                    while let Some(pos) = ctrl_pending.iter().position(|&b| b == b'\n') {
                        let line_bytes: Vec<u8> = ctrl_pending.drain(..=pos).collect();
                        let line = String::from_utf8_lossy(&line_bytes);
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                            match v.get("cmd").and_then(|c| c.as_str()) {
                                Some("stop") => {
                                    graceful_stop = true;
                                    stop_requested = true;
                                    break;
                                }
                                Some("clear_history") | Some("update_bypass") => {
                                    if let Some(epoch) = v.get("historyEpoch").and_then(|v| v.as_u64()) {
                                        if epoch != history_epoch {
                                            stack.udp_log.rows.clear();
                                            history_epoch = epoch;
                                        }
                                    }
                                    if v["cmd"] == "clear_history" {
                                        continue;
                                    }
                                    if let Some(port) = v.get("proxyPort") {
                                        let Some(port) = port.as_u64().and_then(|v| u16::try_from(v).ok()).filter(|v| *v > 0) else {
                                            driver.failure = Some("TUN stopped because its local proxy listener closed. Start a loopback proxy listener and restart TUN.".into());
                                            stop_requested = true;
                                            break;
                                        };
                                        stack.update_proxy_port(port);
                                    }
                                    let bypass_llm_apis = v
                                        .get("bypassLlmApis")
                                        .and_then(|b| b.as_bool())
                                        .unwrap_or(false);
                                    let bypass_hosts = v
                                        .get("bypassHosts")
                                        .and_then(|arr| arr.as_array())
                                        .map(|items| {
                                            items
                                                .iter()
                                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                                .collect::<Vec<String>>()
                                        })
                                        .unwrap_or_default();
                                    if let Some(scope_val) = v.get("captureScope") {
                                        if let Ok(parsed_scope) = serde_json::from_value::<TunCaptureScope>(scope_val.clone()) {
                                            current_scope = parsed_scope;
                                        }
                                    }
                                    stack.update_capture_policy(
                                        bypass_llm_apis,
                                        bypass_hosts,
                                        current_scope,
                                        &mut driver,
                                    );
                                }
                                _ => {}
                            }
                        } else if trimmed.contains("stop") {
                            stop_requested = true;
                            break;
                        }
                    }
                    if stop_requested {
                        break;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    break;
                }
                Err(_) => {
                    stop_requested = true;
                    break;
                }
            }
        }
        if stop_requested {
            break;
        }

        let did_work = stack.step(&mut driver);
        if driver.failure.is_some() {
            break;
        }

        if last_heartbeat.elapsed() >= Duration::from_millis(900) {
            last_heartbeat = Instant::now();
            if !parent_alive(cfg.parent_pid) {
                break;
            }
            if pending.is_empty() && append_heartbeat(&mut pending, driver.name(), &mut stack, history_epoch).is_err() {
                break;
            }
        }

        // A busy UI must not block the relay or cause a partial heartbeat to stop TUN.
        if !pending.is_empty() {
            match ctrl.write(&pending[written..]) {
                Ok(0) => break,
                Ok(n) => {
                    written += n;
                    if written == pending.len() {
                        pending.clear();
                        written = 0;
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {}
                Err(_) => break,
            }
        }

        if !did_work {
            thread::sleep(Duration::from_millis(1));
        }
    }

    // Restore the host network first. Preserve a partially sent heartbeat
    // before reporting any diagnostics generated since the last 900 ms tick.
    driver.teardown();
    if let Some(error) = driver.failure.take() {
        let _ = serde_json::to_writer(&mut pending, &serde_json::json!({ "deviceError": error }));
        pending.push(b'\n');
    } else if graceful_stop {
        let _ = append_final_heartbeats(&mut pending, driver.name(), &mut stack, history_epoch);
    }
    if !pending.is_empty() {
        let deadline = Instant::now() + Duration::from_millis(900);
        while written < pending.len() && Instant::now() < deadline {
            match ctrl.write(&pending[written..]) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    }
}

// =========================================================================
// Tauri Commands
// =========================================================================

#[tauri::command]
pub fn tun_udp_history(state: State<'_, Arc<AppState>>, from_id: Option<u64>, from_time_ms: Option<u64>) -> Vec<udp::UdpEvent> {
    state.tun.inner.lock().unwrap().udp.history_from(from_id.zip(from_time_ms))
}

#[tauri::command]
pub fn tun_udp_history_clear(state: State<'_, Arc<AppState>>) -> TunStatusDto {
    clear_project_udp_history(&state);
    current_tun_status(&state)
}

fn exchange_udp_demo(payload: &[u8]) -> std::io::Result<(u16, u16)> {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let local = client.local_addr()?;
    let remote = echo.local_addr()?;
    client.connect(remote)?;
    echo.connect(local)?;
    let mut buffer = [0; 128];
    for (sender, receiver) in [(&client, &echo), (&echo, &client)] {
        receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
        sender.send(payload)?;
        let received = receiver.recv(&mut buffer)?;
        if &buffer[..received] != payload {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "UDP loopback payload mismatch"));
        }
    }
    Ok((local.port(), remote.port()))
}

fn send_udp_demo_packet(state: &AppState) -> Result<TunStatusDto, String> {
    let epoch = state.tun.inner.lock().unwrap().history_epoch;
    let payload = b"Rust Suite UDP demo";
    let (local, remote) = exchange_udp_demo(payload).map_err(|e| format!("UDP loopback: {e}"))?;
    let mut g = state.tun.inner.lock().unwrap();
    if g.history_epoch == epoch {
        let process = rustsuite_core::core::process_lookup::ClientProcess {
            name: "Rust Suite".into(),
            pid: std::process::id(),
        };
        for (inbound, outcome) in [(false, udp::Outcome::Sent), (true, udp::Outcome::Received)] {
            g.udp.record_datagram(inbound, local, remote, Ipv4Addr::LOCALHOST, payload, outcome, Some(process.clone()));
        }
    }
    drop(g);
    let status = current_tun_status(state);
    state.tun.emit_status(&status);
    Ok(status)
}

#[tauri::command]
pub async fn udp_send_demo_packet(state: State<'_, Arc<AppState>>) -> Result<TunStatusDto, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || send_udp_demo_packet(&state))
        .await
        .map_err(|e| format!("UDP loopback task failed: {e}"))?
}

#[tauri::command]
pub fn tun_status(state: State<'_, Arc<AppState>>) -> TunStatusDto {
    current_tun_status(&state)
}

#[tauri::command]
pub async fn tun_install(state: State<'_, Arc<AppState>>) -> Result<TunStatusDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || install_tun(&st))
        .await
        .map_err(|e| format!("TUN install task failed: {}", e))?
}

#[tauri::command]
pub async fn tun_uninstall(state: State<'_, Arc<AppState>>) -> Result<TunStatusDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || uninstall_tun(&st))
        .await
        .map_err(|e| format!("TUN uninstall task failed: {}", e))?
}

#[tauri::command]
pub async fn tun_start(
    state: State<'_, Arc<AppState>>,
    capture_scope: Option<TunCaptureScope>,
) -> Result<TunStatusDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || start_tun_with_scope(&st, capture_scope))
        .await
        .map_err(|e| format!("TUN start task failed: {}", e))?
}

#[tauri::command]
pub fn tun_set_capture_scope(
    state: State<'_, Arc<AppState>>,
    capture_scope: TunCaptureScope,
) -> TunStatusDto {
    set_tun_capture_scope(&state, capture_scope)
}

#[tauri::command]
pub async fn tun_stop(state: State<'_, Arc<AppState>>) -> Result<TunStatusDto, String> {
    let st = Arc::clone(&state);
    Ok(tauri::async_runtime::spawn_blocking(move || stop_tun(&st))
        .await
        .map_err(|e| format!("TUN stop task failed: {}", e))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_failure_reaches_monitor_after_a_completed_heartbeat() {
        let state = crate::project::project_tests::make_test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut helper = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (parent, _) = listener.accept().unwrap();
        helper.write_all(b"{\"iface\":\"test\",\"activeFlows\":0,\"totalTcpFlows\":1,\"droppedQuic\":0,\"dnsCached\":0,\"bypassedLlm\":0}\n").unwrap();
        helper.write_all(b"{\"deviceError\":\"TUN test read: disconnected\"}\n").unwrap();
        helper.shutdown(std::net::Shutdown::Write).unwrap();
        let session = state.tun.inner.lock().unwrap().session_id;
        let failure = receive_heartbeats(BufReader::new(parent), &state, session).unwrap();
        assert_eq!(failure, "TUN test read: disconnected");
        state.tun.inner.lock().unwrap().running = true;
        let path = crate::project::unique_test_temp_dir("tun-failure").join("session");
        finish_failed_session(&state, session.wrapping_add(1), &path, failure.clone());
        assert!(current_tun_status(&state).running);
        finish_failed_session(&state, session, &path, failure.clone());
        let status = current_tun_status(&state);
        assert_eq!(status.total_tcp_flows, 1);
        assert!(!status.running);
        assert_eq!(status.last_error, Some(failure));
    }

    #[test]
    fn payload_rich_udp_heartbeat_stays_below_control_limit() {
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port: 8080, handoff_token: String::new(), parent_pid: 0,
                outbound_iface: None, bypass_hosts: vec![], bypass_llm_apis: false,
                drop_quic_udp_443: true,
            }, driver::TUN_MTU,
        );
        for _ in 0..2_000 {
            stack.udp_log.record_datagram(false, 51000, 53, Ipv4Addr::new(8, 8, 8, 8), &[42; 96], udp::Outcome::Sent,
                Some(rustsuite_core::core::process_lookup::ClientProcess { pid: 321, name: "example".into() }));
        }
        let mut heartbeat = Vec::new();
        append_final_heartbeats(&mut heartbeat, "test", &mut stack, 4).unwrap();
        let mut lines = heartbeat.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect::<Vec<_>>();
        assert_eq!(lines.pop().unwrap(), b"{\"stopped\":true}");
        assert!(lines.len() > 1);
        let mut ids = Vec::new();
        for line in lines {
            assert!(line.len() < MAX_HEARTBEAT);
            let hb: HelperHeartbeat = serde_json::from_slice(line).unwrap();
            assert_eq!(hb.history_epoch, 4);
            ids.extend(hb.udp.into_iter().map(|row| row.id));
        }
        assert_eq!(ids, (1..=2_000).collect::<Vec<_>>());
        assert!(stack.udp_log.rows.is_empty());
    }

    #[test]
    fn stop_does_not_wait_indefinitely_for_a_stalled_helper() {
        let state = crate::project::project_tests::make_test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _silent_peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (parent, _) = listener.accept().unwrap();
        let (_sender, wait) = std::sync::mpsc::channel();
        {
            let mut g = state.tun.inner.lock().unwrap();
            g.running = true;
            g.session_id = 42;
            g.ctrl_writer = Some(Arc::new(parent));
            g.monitor_done = Some(wait);
        }
        let start = Instant::now();
        let status = stop_tun(&state);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!status.running);
        let g = state.tun.inner.lock().unwrap();
        assert!(!g.stopping);
        assert_ne!(g.session_id, 42);
        assert!(g.ctrl_writer.is_none());
    }

    #[test]
    fn normal_stop_reads_partial_and_final_heartbeats_without_reopening_session() {
        let state = crate::project::project_tests::make_test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut helper = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        helper.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (parent, _) = listener.accept().unwrap();
        let reader = BufReader::new(parent.try_clone().unwrap());
        let (done, wait) = std::sync::mpsc::channel();
        {
            let mut g = state.tun.inner.lock().unwrap();
            g.running = true;
            g.session_id = 42;
            g.ctrl_writer = Some(Arc::new(parent));
            g.monitor_done = Some(wait);
        }
        let monitor_state = Arc::clone(&state);
        let monitor = thread::spawn(move || {
            receive_heartbeats(reader, &monitor_state, 42);
            done.send(()).unwrap();
        });
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port: 8080,
                handoff_token: String::new(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: vec![],
                bypass_llm_apis: false,
                drop_quic_udp_443: true,
            },
            driver::TUN_MTU,
        );
        let mut pending = Vec::new();
        for _ in 0..2_000 {
            stack.udp_log.record(false, Some(51000), Some(53), Some(0), udp::Outcome::Sent);
        }
        append_heartbeat(&mut pending, "mock", &mut stack, 0).unwrap();
        assert!(pending.len() < MAX_HEARTBEAT);
        helper.write_all(&pending[..32]).unwrap();
        stack.udp_log.record(true, Some(51000), Some(53), Some(32), udp::Outcome::WriteError);
        append_final_heartbeats(&mut pending, "mock", &mut stack, 0).unwrap();
        let child = thread::spawn(move || {
            let mut cmd = String::new();
            helper.read_to_string(&mut cmd).unwrap();
            assert_eq!(cmd.trim(), r#"{"cmd":"stop"}"#);
            helper.write_all(&pending[32..]).unwrap();
        });
        let status = stop_tun(&state);
        child.join().unwrap();
        monitor.join().unwrap();
        assert!(!status.running);
        assert_eq!(status.active_flows, 0);
        assert_eq!(status.udp_latest, 2_001);
        let g = state.tun.inner.lock().unwrap();
        assert_eq!(g.udp.rows.len(), 2_000);
        assert_eq!(g.udp.rows.front().unwrap().id, 2);
        assert_eq!(g.udp.rows.back().unwrap().outcome, udp::Outcome::WriteError);
    }

    #[test]
    fn loopback_udp_demo_records_both_directions_and_clears() {
        let state = crate::project::project_tests::make_test_state();
        let status = send_udp_demo_packet(&state).unwrap();
        assert_eq!(status.udp_latest, 2);
        {
            let mut g = state.tun.inner.lock().unwrap();
            let rows = g.udp.history_from(None);
            assert_eq!(rows[0].outcome, udp::Outcome::Received);
            assert_eq!(rows[1].outcome, udp::Outcome::Sent);
            assert_eq!(rows[0].local_port, rows[1].local_port);
            assert_eq!(rows[0].process.as_ref().unwrap().pid, std::process::id());
            assert_eq!(rows[0].remote_ip.as_deref(), Some("127.0.0.1"));
            assert_eq!(rows[0].payload_base64, rows[1].payload_base64);
            // The helper has its own sequence and can deliver an earlier ID after a demo.
            g.udp.push(rows[1].clone());
            assert_eq!(g.udp.history_from(Some((2, rows[0].time_ms)))[0].id, 3);
        }
        clear_project_udp_history(&state);
        assert_eq!(current_tun_status(&state).udp_latest, 0);
    }

    #[test]
    fn late_heartbeats_from_old_project_cannot_refill_history() {
        let state = crate::project::project_tests::make_test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut helper = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (parent, _) = listener.accept().unwrap();
        let session = state.tun.inner.lock().unwrap().session_id;
        clear_project_udp_history(&state);
        for (epoch, id) in [(0, 1), (1, 2)] {
            let mut udp = udp::UdpLog::default();
            udp.record(false, Some(23456), Some(53), None, udp::Outcome::Sent);
            udp.rows.back_mut().unwrap().id = id;
            let hb = HelperHeartbeat {
                history_epoch: epoch, iface: "test".into(), active_flows: 0, total_tcp_flows: 0,
                dropped_quic: 0, dns_cached: 0, bypassed_llm: 0, udp: udp.rows,
            };
            serde_json::to_writer(&helper, &hb).unwrap();
            helper.write_all(b"\n").unwrap();
        }
        helper.write_all(b"{\"stopped\":true}\n").unwrap();
        assert!(receive_heartbeats(BufReader::new(parent), &state, session).is_none());
        let g = state.tun.inner.lock().unwrap();
        assert_eq!(g.udp.rows.len(), 1);
        assert_eq!(g.udp.rows.front().unwrap().id, 2);
    }

    #[test]
    fn superseded_start_cannot_release_another_sessions_resources() {
        let state = crate::project::project_tests::make_test_state();
        let dir = crate::project::unique_test_temp_dir("tun-superseded-start");
        fs::create_dir_all(&dir).unwrap();
        let old_path = dir.join("old.json");
        let current_path = dir.join("current.json");
        fs::write(&old_path, b"old").unwrap();
        fs::write(&current_path, b"current").unwrap();
        {
            let mut g = state.tun.inner.lock().unwrap();
            g.session_id = 2;
            g.starting = true;
            g.session_path = Some(current_path.clone());
        }
        drop(StartSessionGuard { state: &state, session_id: 1, session_path: Some(old_path.clone()),
            outbound_armed: false, token_armed: false, helper_child: None, committed: false });
        record_start_error(&state, 1, "interrupted");
        let g = state.tun.inner.lock().unwrap();
        assert!(g.starting);
        assert!(g.last_error.is_none());
        assert_eq!(g.session_path.as_ref(), Some(&current_path));
        assert!(current_path.exists());
        assert!(!old_path.exists());
        drop(g);
        fs::remove_file(current_path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn tun_bypass_config_only_bypasses_llm_hosts_when_enabled() {
        let state = crate::project::project_tests::make_test_state();
        state.tls_passthrough.write().unwrap().push(crate::TlsPassthroughRuleDto {
            id: "r1".to_string(),
            enabled: true,
            host: "pinned.game.example".to_string(),
            port: "443".to_string(),
            comment: String::new(),
        });
        state.mcp.config.write().unwrap().bypass_llm_apis = true;
        let (on, hosts_on) = build_tun_bypass_config(&state);
        assert!(on);
        assert!(hosts_on.iter().any(|h| h == "daily-cloudcode-pa.googleapis.com"));
        assert!(
            !hosts_on.iter().any(|h| h.contains("pinned.game.example")),
            "user TLS pass-through rules must reach :8080 so they still appear as TlsPassThrough in TCP history"
        );

        state.mcp.config.write().unwrap().bypass_llm_apis = false;
        let (off, hosts_off) = build_tun_bypass_config(&state);
        assert!(!off);
        assert!(hosts_off.is_empty());
    }

    #[test]
    fn read_and_consume_session_file_enforces_mode_symlink_and_unlinks() {
        let dir = crate::project::unique_test_temp_dir("rustsuite-tun-sess-test");
        fs::create_dir_all(&dir).unwrap();
        let cfg = TunHelperSessionConfig {
            history_epoch: 0,
            ctrl_port: 12345,
            handoff_token: "tok123".to_string(),
            proxy_port: 8080,
            parent_pid: std::process::id(),
            outbound_iface_name: Some("en0".to_string()),
            outbound_iface_index: Some(1),
            bypass_hosts: vec!["example.com:443".to_string()],
            bypass_llm_apis: true,
            capture_scope: TunCaptureScope::All,
            drop_quic_udp_443: true,
        };
        let bytes = serde_json::to_vec(&cfg).unwrap();

        // 1. Valid 0600 file succeeds and is unlinked immediately
        let good = dir.join("good.json");
        write_session_file(&good, &bytes).unwrap();
        let parsed = read_and_consume_session_file(&good).expect("0600 regular file must succeed");
        assert_eq!(parsed.ctrl_port, 12345);
        assert_eq!(parsed.handoff_token, "tok123");
        assert!(!good.exists(), "session file must be unlinked after reading");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            // 2. Mode 0644 file must be rejected and NOT unlinked
            let wide = dir.join("wide.json");
            fs::write(&wide, &bytes).unwrap();
            fs::set_permissions(&wide, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_and_consume_session_file(&wide).is_err());
            assert!(wide.exists(), "rejected wide-mode file must not be unlinked");

            // 3. Symlink to a valid 0600 file must be rejected and target NOT unlinked
            let target = dir.join("target.json");
            crate::platform_proxy::dotfiles::write_file_atomic(&target, &bytes, true).unwrap();
            let link = dir.join("link.json");
            symlink(&target, &link).unwrap();
            assert!(read_and_consume_session_file(&link).is_err());
            assert!(target.exists(), "symlink target must not be unlinked");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
