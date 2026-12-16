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
use std::path::Path;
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
    drop_quic_udp_443: bool,
}

#[derive(Default)]
struct TunRuntimeInner {
    installed: bool,
    running: bool,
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
    cfg!(any(target_os = "macos", target_os = "linux", target_os = "windows"))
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

pub fn start_tun(state: &Arc<AppState>) -> Result<TunStatusDto, String> {
    if !tun_supported_on_platform() {
        return Err("Transparent TUN capture is not supported on this OS.".to_string());
    }
    {
        let g = state.tun.inner.lock().unwrap();
        if !g.installed {
            return Err("Transparent TUN capture is not installed yet.".to_string());
        }
        if g.running {
            return Ok(current_tun_status(state));
        }
    }

    let proxy_port = crate::mcp::active_proxy_listener_port(state)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| {
            "No proxy listener is running. Start a proxy listener in Proxy > Settings first."
                .to_string()
        })?;

    let is_live = live_home_for_dotfiles(state).is_some();
    if !is_live {
        // Isolated unit-test environment: never mutate host routes or prompt OS password dialog
        let mut g = state.tun.inner.lock().unwrap();
        g.running = true;
        g.interface_name = Some("utun-test".to_string());
        g.outbound_interface = Some("en0".to_string());
        g.last_error = None;
        drop(g);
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

    let mut bypass_hosts: Vec<String> = Vec::new();
    if state.mcp.config.read().unwrap().bypass_llm_apis {
        for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            bypass_hosts.push((*h).to_string());
        }
    }
    for r in state.tls_passthrough.read().unwrap().iter() {
        if r.enabled && !r.host.trim().is_empty() {
            bypass_hosts.push(r.host.trim().to_string());
        }
    }

    let session_cfg = TunHelperSessionConfig {
        ctrl_port,
        handoff_token: token.clone(),
        proxy_port,
        parent_pid: std::process::id(),
        outbound_iface_name: Some(outbound.name.clone()),
        outbound_iface_index: Some(outbound.index),
        bypass_hosts,
        drop_quic_udp_443: true,
    };
    let base = runtime_base_dir(state);
    let session_path = base.join("tun").join(TUN_SESSION_FILE);
    let json_bytes = serde_json::to_vec_pretty(&session_cfg)
        .map_err(|e| format!("Failed to serialize TUN session: {}", e))?;
    crate::platform_proxy::dotfiles::write_file_atomic(&session_path, &json_bytes, true)
        .map_err(|e| format!("Failed to write TUN session config: {}", e))?;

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
    if let Err(err) = spawn_res {
        outbound_bind::set_outbound_interface(None);
        state.proxy.set_tun_handoff_token(None);
        let _ = fs::remove_file(&session_path);
        let mut g = state.tun.inner.lock().unwrap();
        g.last_error = Some(err.clone());
        drop(g);
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(err);
    }

    // 3. Wait up to 8s for elevated `--tun-helper` to connect back on ctrl_port and report `ready`
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut ctrl_stream: Option<TcpStream> = None;
    while Instant::now() < deadline {
        match ctrl_listener.accept() {
            Ok((s, _)) => {
                ctrl_stream = Some(s);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30));
            }
            Err(_) => break,
        }
    }
    let Some(stream) = ctrl_stream else {
        outbound_bind::set_outbound_interface(None);
        state.proxy.set_tun_handoff_token(None);
        let _ = fs::remove_file(&session_path);
        let msg = "TUN 헬퍼 응답 시간 초과 — 권한 인증 또는 가상 인터페이스 초기화를 확인하세요.".to_string();
        state.tun.inner.lock().unwrap().last_error = Some(msg.clone());
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(msg);
    };

    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let writer = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone TUN control socket: {}", e))?;
    let mut reader = BufReader::new(stream);
    let mut first_line = String::new();
    let _ = reader.read_line(&mut first_line);
    let first_json: serde_json::Value = serde_json::from_str(first_line.trim()).unwrap_or_default();
    if first_json.get("token").and_then(|v| v.as_str()) != Some(token.as_str()) {
        outbound_bind::set_outbound_interface(None);
        state.proxy.set_tun_handoff_token(None);
        return Err("TUN helper authentication mismatch.".to_string());
    }
    if let Some(err) = first_json.get("error").and_then(|v| v.as_str()) {
        outbound_bind::set_outbound_interface(None);
        state.proxy.set_tun_handoff_token(None);
        let msg = err.to_string();
        state.tun.inner.lock().unwrap().last_error = Some(msg.clone());
        let st = current_tun_status(state);
        state.tun.emit_status(&st);
        return Err(msg);
    }

    let iface_name = first_json
        .get("iface")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let stop_flag = Arc::new(AtomicBool::new(false));
    {
        let mut g = state.tun.inner.lock().unwrap();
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
        g.ctrl_writer = Some(writer);
    }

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
            // Helper disconnected: reset GUI state & release outbound interface binding
            outbound_bind::set_outbound_interface(None);
            st_bg.proxy.set_tun_handoff_token(None);
            let _ = fs::remove_file(&sess_bg);
            {
                let mut g = st_bg.tun.inner.lock().unwrap();
                g.running = false;
                g.interface_name = None;
                g.active_flows = 0;
                g.stop_flag = None;
                g.ctrl_writer = None;
            }
            let dto = current_tun_status(&st_bg);
            st_bg.tun.emit_status(&dto);
        });

    let st = current_tun_status(state);
    state.tun.emit_status(&st);
    Ok(st)
}

pub fn stop_tun(state: &Arc<AppState>) -> TunStatusDto {
    let writer = {
        let mut g = state.tun.inner.lock().unwrap();
        if let Some(sf) = g.stop_flag.take() {
            sf.store(true, Ordering::SeqCst);
        }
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

fn parent_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(not(unix))]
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

fn open_os_tun_driver(outbound_iface_hint: Option<&str>) -> Result<Box<dyn TunDriver>, String> {
    #[cfg(target_os = "macos")]
    {
        macos::MacUtunDriver::open_and_configure(outbound_iface_hint)
            .map(|d| Box::new(d) as Box<dyn TunDriver>)
            .map_err(|e| format!("Failed to open macOS utun: {}", e))
    }
    #[cfg(target_os = "linux")]
    {
        let _ = outbound_iface_hint;
        linux::LinuxTunDriver::open_and_configure()
            .map(|d| Box::new(d) as Box<dyn TunDriver>)
            .map_err(|e| format!("Failed to open Linux /dev/net/tun: {}", e))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = outbound_iface_hint;
        Err("Windows Wintun runtime loop requires signed wintun.dll adapter binding.".to_string())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = outbound_iface_hint;
        Err("Unsupported platform for TUN driver.".to_string())
    }
}

fn run_tun_helper(session_path: &Path) {
    let raw = match fs::read_to_string(session_path) {
        Ok(r) => r,
        Err(_) => return,
    };
    let cfg: TunHelperSessionConfig = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(_) => return,
    };
    let ctrl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, cfg.ctrl_port));
    let mut ctrl = match TcpStream::connect_timeout(&ctrl_addr, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut driver = match open_os_tun_driver(cfg.outbound_iface_name.as_deref()) {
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
            drop_quic_udp_443: cfg.drop_quic_udp_443,
        },
        driver.mtu(),
    );

    let mut last_heartbeat = Instant::now();
    let mut ctrl_buf = [0u8; 256];

    loop {
        // Check control channel for stop command or GUI disconnect
        match ctrl.read(&mut ctrl_buf) {
            Ok(0) => break, // GUI exited or closed control socket!
            Ok(n) => {
                let s = String::from_utf8_lossy(&ctrl_buf[..n]);
                if s.contains("stop") {
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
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
