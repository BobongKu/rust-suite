//! Cross-platform Transparent TUN Capture manager, opt-in Install/Uninstall flow,
//! privileged `--tun-helper` entry point, and Tauri commands.

pub mod driver;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod stack;
#[cfg(target_os = "windows")]
pub mod windows;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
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
use self::stack::{TunStack, TunStackConfig};

const TUN_INSTALLED_KEY: &str = "tun.transparent.installed";
const TUN_SESSION_FILE: &str = "tun-session.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunStatusDto {
    pub supported: bool,
    pub platform: String,
    pub install_summary: String,
    pub installed: bool,
    pub running: bool,
    pub interface_name: Option<String>,
    pub outbound_interface: Option<String>,
    pub active_flows: usize,
    pub total_tcp_flows: u64,
    pub dropped_quic_packets: u64,
    pub dns_cached_hosts: usize,
    pub bypassed_llm_flows: u64,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TunHelperSessionConfig {
    ctrl_port: u16,
    handoff_token: String,
    proxy_port: u16,
    parent_pid: u32,
    outbound_iface_name: Option<String>,
    outbound_iface_index: Option<u32>,
    bypass_hosts: Vec<String>,
    #[serde(default)]
    bypass_llm_apis: bool,
    drop_quic_udp_443: bool,
}

#[derive(Default)]
struct TunRuntimeInner {
    installed: bool,
    starting: bool,
    running: bool,
    session_id: u64,
    interface_name: Option<String>,
    outbound_interface: Option<String>,
    active_flows: usize,
    total_tcp_flows: u64,
    dropped_quic_packets: u64,
    dns_cached_hosts: usize,
    bypassed_llm_flows: u64,
    last_error: Option<String>,
    stop_flag: Option<Arc<AtomicBool>>,
    ctrl_writer: Option<TcpStream>,
}

pub struct TunManager {
    inner: Mutex<TunRuntimeInner>,
    app_handle: Mutex<Option<AppHandle>>,
}

impl TunManager {
    pub fn new(initial_installed: bool) -> Self {
        Self {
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
    let g = state.tun.inner.lock().unwrap();
    TunStatusDto {
        supported: tun_supported_on_platform(),
        platform: tun_platform_name().to_string(),
        install_summary: tun_install_summary().to_string(),
        installed: g.installed,
        running: g.running,
        interface_name: g.interface_name.clone(),
        outbound_interface: g.outbound_interface.clone(),
        active_flows: g.active_flows,
        total_tcp_flows: g.total_tcp_flows,
        dropped_quic_packets: g.dropped_quic_packets,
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
    let _ = stop_tun(state);
    let base = runtime_base_dir(state);
    let is_live = live_home_for_dotfiles(state).is_some();
    if is_live {
        #[cfg(target_os = "macos")]
        {
            let _ = macos::uninstall_tun_prerequisites(&base);
        }
        #[cfg(target_os = "linux")]
        {
            let _ = linux::uninstall_tun_prerequisites(&base);
        }
        #[cfg(target_os = "windows")]
        {
            let _ = windows::uninstall_tun_prerequisites(&base);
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
    let (bypass_llm_apis, bypass_hosts) = build_tun_bypass_config(state);
    let msg = serde_json::json!({
        "cmd": "update_bypass",
        "bypassLlmApis": bypass_llm_apis,
        "bypassHosts": bypass_hosts,
    });
    let line = format!("{}\n", msg);
    let mut g = state.tun.inner.lock().unwrap();
    if !g.running {
        return;
    }
    if let Some(ref mut w) = g.ctrl_writer {
        let _ = w.write_all(line.as_bytes());
        let _ = w.flush();
    }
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
        let still_mine = {
            let mut g = self.state.tun.inner.lock().unwrap();
            if g.session_id == self.session_id {
                g.starting = false;
                true
            } else {
                false
            }
        };
        if still_mine {
            if self.outbound_armed {
                outbound_bind::set_outbound_interface(None);
            }
            if self.token_armed {
                self.state.proxy.set_tun_handoff_token(None);
            }
            if let Some(ref p) = self.session_path {
                let _ = fs::remove_file(p);
            }
        }
        if let Some(child) = self.helper_child.take() {
            reap_child_in_background(child, true);
        }
    }
}

pub fn start_tun(state: &Arc<AppState>) -> Result<TunStatusDto, String> {
    if !tun_supported_on_platform() {
        return Err("Transparent TUN capture is not supported on this OS.".to_string());
    }
    let my_session_id = {
        let mut g = state.tun.inner.lock().unwrap();
        if !g.installed {
            return Err("Transparent TUN capture is not installed yet.".to_string());
        }
        if g.running {
            drop(g);
            return Ok(current_tun_status(state));
        }
        if g.starting {
            return Err("Transparent TUN capture is already starting.".to_string());
        }
        g.starting = true;
        g.session_id = g.session_id.wrapping_add(1).max(1);
        g.session_id
    };

    let mut guard = StartSessionGuard {
        state,
        session_id: my_session_id,
        session_path: None,
        outbound_armed: false,
        token_armed: false,
        helper_child: None,
        committed: false,
    };

    let proxy_port = crate::mcp::active_proxy_listener_port(state)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| {
            "No proxy listener is running. Start a proxy listener in Proxy > Settings first."
                .to_string()
        })?;

    let is_live = live_home_for_dotfiles(state).is_some();
    if !is_live {
        // Isolated unit-test environment: never mutate host routes or prompt OS password dialog
        {
            let mut g = state.tun.inner.lock().unwrap();
            g.starting = false;
            g.running = true;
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
    outbound_bind::set_outbound_interface(Some(outbound.clone()));
    guard.outbound_armed = true;

    // 2. Bind local loopback control listener and mint authenticated RS-TUN/1 token
    let ctrl_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind TUN control socket: {}", e))?;
    let ctrl_port = ctrl_listener
        .local_addr()
        .map_err(|e| format!("Failed to read TUN control port: {}", e))?
        .port();
    let _ = ctrl_listener.set_nonblocking(true);

    let token = generate_handoff_token();
    state.proxy.set_tun_handoff_token(Some(token.clone()));
    guard.token_armed = true;

    let (bypass_llm_apis, bypass_hosts) = build_tun_bypass_config(state);

    let session_cfg = TunHelperSessionConfig {
        ctrl_port,
        handoff_token: token.clone(),
        proxy_port,
        parent_pid: std::process::id(),
        outbound_iface_name: Some(outbound.name.clone()),
        outbound_iface_index: Some(outbound.index),
        bypass_hosts,
        bypass_llm_apis,
        drop_quic_udp_443: true,
    };
    let base = runtime_base_dir(state);
    let session_path = base.join("tun").join(TUN_SESSION_FILE);
    let json_bytes = serde_json::to_vec_pretty(&session_cfg)
        .map_err(|e| format!("Failed to serialize TUN session: {}", e))?;
    crate::platform_proxy::dotfiles::write_file_atomic(&session_path, &json_bytes, true)
        .map_err(|e| format!("Failed to write TUN session config: {}", e))?;
    guard.session_path = Some(session_path.clone());

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to resolve Rust Suite executable path: {}", e))?;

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
            drop(guard);
            state.tun.inner.lock().unwrap().last_error = Some(err.clone());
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
        drop(guard);
        state.tun.inner.lock().unwrap().last_error = Some(msg.clone());
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(msg);
    }

    let Some((mut reader, writer, iface_name)) = authed_handshake else {
        drop(guard);
        let msg = "TUN 헬퍼 응답 시간 초과 — 권한 인증 또는 가상 인터페이스 초기화를 확인하세요.".to_string();
        state.tun.inner.lock().unwrap().last_error = Some(msg.clone());
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(msg);
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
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
            g.dns_cached_hosts = 0;
            g.bypassed_llm_flows = 0;
            g.last_error = None;
            g.stop_flag = Some(Arc::clone(&stop_flag));
            g.ctrl_writer = writer_opt.take();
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

    let child_for_monitor = guard.helper_child.take();
    guard.committed = true;

    // 4. Background status monitor thread (reads helper JSON heartbeats; cleans up if helper exits)
    let st_bg = Arc::clone(state);
    let stop_bg = Arc::clone(&stop_flag);
    let sess_bg = session_path.clone();
    let _ = thread::Builder::new()
        .name("rustsuite-tun-monitor".to_string())
        .spawn(move || {
            let _ = reader
                .get_ref()
                .set_read_timeout(Some(Duration::from_secs(3)));
            let mut line = String::new();
            while !stop_bg.load(Ordering::SeqCst) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                            let mut g = st_bg.tun.inner.lock().unwrap();
                            if g.session_id != my_session_id {
                                break;
                            }
                            if let Some(n) = v.get("activeFlows").and_then(|x| x.as_u64()) {
                                g.active_flows = n as usize;
                            }
                            if let Some(n) = v.get("totalTcpFlows").and_then(|x| x.as_u64()) {
                                g.total_tcp_flows = n;
                            }
                            if let Some(n) = v.get("droppedQuic").and_then(|x| x.as_u64()) {
                                g.dropped_quic_packets = n;
                            }
                            if let Some(n) = v.get("dnsCached").and_then(|x| x.as_u64()) {
                                g.dns_cached_hosts = n as usize;
                            }
                            if let Some(n) = v.get("bypassedLlm").and_then(|x| x.as_u64()) {
                                g.bypassed_llm_flows = n;
                            }
                            drop(g);
                            let dto = current_tun_status(&st_bg);
                            st_bg.tun.emit_status(&dto);
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            // Helper disconnected: only tear down shared state if this session is still active!
            let should_teardown = {
                let mut g = st_bg.tun.inner.lock().unwrap();
                if g.session_id == my_session_id {
                    g.running = false;
                    g.interface_name = None;
                    g.active_flows = 0;
                    g.stop_flag = None;
                    g.ctrl_writer = None;
                    true
                } else {
                    false
                }
            };
            if should_teardown {
                outbound_bind::set_outbound_interface(None);
                st_bg.proxy.set_tun_handoff_token(None);
                let _ = fs::remove_file(&sess_bg);
                let dto = current_tun_status(&st_bg);
                st_bg.tun.emit_status(&dto);
            }
            // Reap elevated child process (e.g. Linux pkexec) so no zombie leaks
            if let Some(mut child) = child_for_monitor {
                let _ = child.wait();
            }
        });

    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    Ok(st)
}

pub fn stop_tun(state: &Arc<AppState>) -> TunStatusDto {
    let writer = {
        let mut g = state.tun.inner.lock().unwrap();
        g.session_id = g.session_id.wrapping_add(1).max(1);
        if let Some(sf) = g.stop_flag.take() {
            sf.store(true, Ordering::SeqCst);
        }
        g.starting = false;
        g.running = false;
        g.interface_name = None;
        g.active_flows = 0;
        g.last_error = None;
        g.ctrl_writer.take()
    };
    if let Some(mut w) = writer {
        let _ = w.write_all(b"{\"cmd\":\"stop\"}\n");
        let _ = w.flush();
        let _ = w.shutdown(std::net::Shutdown::Both);
    }
    outbound_bind::set_outbound_interface(None);
    state.proxy.set_tun_handoff_token(None);
    let _ = fs::remove_file(runtime_base_dir(state).join("tun").join(TUN_SESSION_FILE));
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
    #[cfg(not(unix))]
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
        Ok(d) => d,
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

    let mut last_heartbeat = Instant::now();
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
                                    stop_requested = true;
                                    break;
                                }
                                Some("update_bypass") => {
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
                                    stack.update_bypass(
                                        bypass_llm_apis,
                                        bypass_hosts,
                                        driver.as_mut(),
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

        let did_work = stack.step(driver.as_mut());

        if last_heartbeat.elapsed() >= Duration::from_millis(900) {
            last_heartbeat = Instant::now();
            if !parent_alive(cfg.parent_pid) {
                break;
            }
            let st = stack.stats();
            let hb = serde_json::json!({
                "iface": driver.name(),
                "activeFlows": st.active_flows,
                "totalTcpFlows": st.total_tcp_flows,
                "droppedQuic": st.dropped_quic_packets,
                "dnsCached": st.dns_cached_hosts,
                "bypassedLlm": st.bypassed_llm_flows,
            });
            if writeln!(ctrl, "{}", hb).is_err() {
                break;
            }
        }

        if !did_work {
            thread::sleep(Duration::from_millis(1));
        }
    }

    driver.teardown();
}

// =========================================================================
// Tauri Commands
// =========================================================================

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
pub async fn tun_start(state: State<'_, Arc<AppState>>) -> Result<TunStatusDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || start_tun(&st))
        .await
        .map_err(|e| format!("TUN start task failed: {}", e))?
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
        let dir = std::env::temp_dir().join(format!(
            "rustsuite-tun-sess-test-{}-{}",
            std::process::id(),
            crate::project::now_epoch_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        let cfg = TunHelperSessionConfig {
            ctrl_port: 12345,
            handoff_token: "tok123".to_string(),
            proxy_port: 8080,
            parent_pid: std::process::id(),
            outbound_iface_name: Some("en0".to_string()),
            outbound_iface_index: Some(1),
            bypass_hosts: vec!["example.com:443".to_string()],
            bypass_llm_apis: true,
            drop_quic_udp_443: true,
        };
        let bytes = serde_json::to_vec(&cfg).unwrap();

        // 1. Valid 0600 file succeeds and is unlinked immediately
        let good = dir.join("good.json");
        crate::platform_proxy::dotfiles::write_file_atomic(&good, &bytes, true).unwrap();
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
