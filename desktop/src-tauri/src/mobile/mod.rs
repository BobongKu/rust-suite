//! Android-first mobile emulator orchestration & Non-Frida probe subsystem.
//!
//! Architecture boundaries (`MobilePlatform`, `DeviceRuntimeProvider`, `ProbeEngine`)
//! allow future runtimes such as iOS `vphone` to plug in without breaking Tauri/MCP contracts.

pub mod android;
pub mod commands;
pub mod correlator;
pub mod probe;
pub mod types;

use self::android::{adb, avd, network, sdk};
use self::probe::{android_trace, ebpf, jdwp, lldb, resolve_backend, ActiveProbeHandle, EventCallback};
use self::types::{
    validate_avd_name, validate_package_name, validate_probe_spec, ActiveProbeDto,
    AndroidSdkStatusDto, DeclarativeProbeSpec, MobileAppControlRequest,
    MobileAppControlResultDto, MobileCapturePolicyDto, MobileCaptureSessionDto,
    MobileCreateAvdRequest, MobileCreateAvdResultDto, MobileDeviceDto, MobileEventQuery,
    MobileFirewallStateDto, MobileLaunchRequest, MobileLaunchResultDto, MobileLogEntryDto,
    MobileNetworkConfigReportDto, MobilePlatform, MobileScreenshotResultDto, MobileSnapshotDto,
    MobileStatusDto, MobileSymbolItemDto, MobileSymbolsResultDto, MobileUiInteractRequest,
    MobileUiInteractResultDto, ProbeBackendKind, ProbeStatusState, RuntimeProbeEventDto,
    MAX_BUFFERED_MOBILE_EVENTS,
};
use crate::AppState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::process::Child;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct TrackedEmulator {
    #[allow(dead_code)]
    avd_name: String,
    child: Child,
    serial: Option<String>,
    #[allow(dead_code)]
    proxy_port: Option<u16>,
    stderr_tail: Arc<Mutex<String>>,
}

pub struct MobileManager {
    tracked_emulators: Mutex<HashMap<String, TrackedEmulator>>,
    last_launch_errors: Mutex<HashMap<String, String>>,
    active_probes: Mutex<HashMap<String, ActiveProbeHandle>>,
    events: Mutex<VecDeque<RuntimeProbeEventDto>>,
    next_event_id: AtomicU64,
    next_probe_id: AtomicU64,
    total_dropped_events: AtomicU64,
    network_wired: Mutex<HashMap<String, (bool, bool)>>, // serial -> (proxy_wired, ca_installed)
    firewall_prefs: Mutex<HashMap<String, MobileCapturePolicyDto>>, // serial -> user policy prefs
    lifecycle_lock: Mutex<()>,
    capture_session: Mutex<Option<MobileCaptureSessionDto>>,
    capture_revision: AtomicU64,
    project_generation: AtomicU64,
    app_handle: std::sync::RwLock<Option<tauri::AppHandle>>,
    pub(crate) ebpf_reassembler: Mutex<correlator::EbpfHttpReassembler>,
    pub(crate) socket_tracker: Arc<android::socket_map::AndroidSocketTracker>,
}

impl Default for MobileManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MobileManager {
    pub fn new() -> Self {
        Self {
            tracked_emulators: Mutex::new(HashMap::new()),
            last_launch_errors: Mutex::new(HashMap::new()),
            active_probes: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::new()),
            next_event_id: AtomicU64::new(1),
            next_probe_id: AtomicU64::new(1),
            total_dropped_events: AtomicU64::new(0),
            network_wired: Mutex::new(HashMap::new()),
            firewall_prefs: Mutex::new(HashMap::new()),
            lifecycle_lock: Mutex::new(()),
            capture_session: Mutex::new(None),
            capture_revision: AtomicU64::new(1),
            project_generation: AtomicU64::new(1),
            app_handle: std::sync::RwLock::new(None),
            ebpf_reassembler: Mutex::new(correlator::EbpfHttpReassembler::default()),
            socket_tracker: Arc::new(android::socket_map::AndroidSocketTracker::new()),
        }
    }

    pub fn project_generation(&self) -> u64 {
        self.project_generation.load(Ordering::SeqCst)
    }

    pub fn on_project_reset(&self) {
        self.project_generation.fetch_add(1, Ordering::SeqCst);
        self.clear_events();
        self.ebpf_reassembler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.socket_tracker.clear_cache();
    }

    pub fn bind_app(&self, app: tauri::AppHandle) {
        *self.app_handle.write().unwrap_or_else(|e| e.into_inner()) = Some(app);
    }

    pub fn app_handle(&self) -> Option<tauri::AppHandle> {
        self.app_handle
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn push_event(&self, mut ev: RuntimeProbeEventDto) -> u64 {
        let id = self.next_event_id.fetch_add(1, Ordering::Relaxed);
        ev.id = id;
        let mut ring = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= MAX_BUFFERED_MOBILE_EVENTS {
            ring.pop_front();
            self.total_dropped_events.fetch_add(1, Ordering::Relaxed);
        }
        ring.push_back(ev);
        id
    }

    pub fn clear_events(&self) -> usize {
        let mut ring = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let n = ring.len();
        ring.clear();
        n
    }

    pub fn query_events(&self, q: &MobileEventQuery) -> Vec<RuntimeProbeEventDto> {
        let limit = q.limit.unwrap_or(100).clamp(1, 500);
        let ring = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let sym_needle = q.symbol.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let backend_needle = q.backend.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let app_needle = q.app_id.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

        ring.iter()
            .rev()
            .filter(|ev| {
                if let Some(ref dev) = q.device_id {
                    if !dev.is_empty() && ev.device_id != *dev {
                        return false;
                    }
                }
                if let Some(ref pid) = q.probe_id {
                    if !pid.is_empty() && ev.probe_id != *pid {
                        return false;
                    }
                }
                if let Some(ref app) = app_needle {
                    if !ev.app_id.as_deref().unwrap_or("").to_ascii_lowercase().contains(app) {
                        return false;
                    }
                }
                if let Some(ref b) = backend_needle {
                    if ev.backend.as_str() != b {
                        return false;
                    }
                }
                if let Some(ref sym) = sym_needle {
                    let hay = format!("{} {}", ev.symbol, ev.summary).to_ascii_lowercase();
                    if !hay.contains(sym) {
                        return false;
                    }
                }
                if let Some(http_id) = q.correlated_http_id {
                    if !ev.correlated_http_ids.contains(&http_id) {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get_event(&self, event_id: u64) -> Option<RuntimeProbeEventDto> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|e| e.id == event_id)
            .cloned()
    }

    pub fn list_probes(&self) -> Vec<ActiveProbeDto> {
        let mut probes = self.active_probes.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ActiveProbeDto> = probes
            .values_mut()
            .map(|h| {
                // Auto-reap finished worker threads while keeping terminal DTO until removed.
                if h.join.as_ref().is_some_and(|j| j.is_finished()) {
                    if let Some(j) = h.join.take() {
                        let _ = j.join();
                    }
                    let mut st = h.state.lock().unwrap_or_else(|e| e.into_inner());
                    if *st == ProbeStatusState::Running {
                        *st = ProbeStatusState::Stopped;
                    }
                }
                let mut dto = h.initial_dto.clone();
                dto.event_count = h.event_count.load(Ordering::Relaxed);
                dto.dropped_count = h.dropped_count.load(Ordering::Relaxed);
                dto.state = *h.state.lock().unwrap_or_else(|e| e.into_inner());
                dto.last_error = h.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone();
                dto
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn remove_probe(&self, probe_id: &str) -> Result<(), String> {
        let mut probes = self.active_probes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(handle) = probes.get(probe_id) else {
            return Err(format!("Probe '{probe_id}' not found."));
        };
        let state = *handle.state.lock().unwrap_or_else(|e| e.into_inner());
        if state == ProbeStatusState::Running {
            return Err(format!("Probe '{probe_id}' is still running. Stop it before removing."));
        }
        probes.remove(probe_id);
        Ok(())
    }

    pub fn detach_probe(&self, probe_id: &str) -> Result<ActiveProbeDto, String> {
        let mut handle = self
            .active_probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(probe_id)
            .ok_or_else(|| format!("Probe '{probe_id}' not found."))?;
        handle.stop_flag.store(true, Ordering::SeqCst);
        if let Some(cancel) = handle.cancel.take() {
            cancel();
        }
        if let Some(join) = handle.join.take() {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while !join.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(25));
            }
            if join.is_finished() {
                let _ = join.join();
            }
        }
        let mut dto = handle.initial_dto;
        dto.event_count = handle.event_count.load(Ordering::Relaxed);
        dto.dropped_count = handle.dropped_count.load(Ordering::Relaxed);
        dto.state = ProbeStatusState::Stopped;
        dto.last_error = handle.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(dto)
    }

    pub fn shutdown_all(&self) {
        if let Some((adb_bin, serial)) = self.socket_tracker.active_target() {
            let _ = network::clear_android_firewall_policy(&adb_bin, &serial);
        }
        self.socket_tracker.deactivate();
        *self.capture_session.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let ids: Vec<String> = self
            .active_probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        for id in ids {
            let _ = self.detach_probe(&id);
        }

        let adb_bin = sdk::discover_android_sdk().adb_path;
        let emus: Vec<TrackedEmulator> = self
            .tracked_emulators
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, v)| v)
            .collect();
        for emu in emus {
            let _ = avd::stop_emulator(adb_bin.as_deref(), emu.serial.as_deref(), Some(emu.child));
        }
    }

    #[cfg(test)]
    pub fn register_probe_handle_for_test(&self, id: String, handle: ActiveProbeHandle) {
        self.active_probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, handle);
    }

    pub fn prune_dead_emulators(&self) {
        let mut dead: Vec<(String, String)> = Vec::new();
        {
            let mut map = self.tracked_emulators.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|name, emu| match emu.child.try_wait() {
                Ok(None) => true,
                Ok(Some(st)) => {
                    let tail = emu.stderr_tail.lock().unwrap_or_else(|e| e.into_inner()).trim().to_string();
                    if !st.success() || !tail.is_empty() {
                        let msg = if tail.is_empty() {
                            format!("Emulator exited early with status {st}.")
                        } else {
                            tail.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ")
                        };
                        dead.push((name.clone(), msg));
                    }
                    false
                }
                Err(_) => false,
            });
        }
        if !dead.is_empty() {
            let mut errs = self.last_launch_errors.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in dead {
                errs.insert(k, v);
            }
        }
    }
}

fn build_status_from_devices(
    state: &AppState,
    sdk_info: AndroidSdkStatusDto,
    devices: &[MobileDeviceDto],
) -> MobileStatusDto {
    let running_emulators = devices
        .iter()
        .filter(|d| d.is_emulator && (d.state == "running" || d.state == "booting"))
        .count();
    let active_probes = state
        .mobile
        .list_probes()
        .iter()
        .filter(|p| p.state == ProbeStatusState::Running)
        .count();
    let buffered_events = state
        .mobile
        .events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len();
    let dropped_events = state
        .mobile
        .total_dropped_events
        .load(Ordering::Relaxed);
    let proxy_port = crate::mcp::active_proxy_listener_port(state).map(|p| p as u16);
    let ca_path = state.proxy.ca().public_ca_pem_path();
    let ca_hash = network::compute_ca_file_hash(&ca_path);

    MobileStatusDto {
        sdk: sdk_info,
        devices_count: devices.len(),
        running_emulators,
        active_probes,
        buffered_events,
        dropped_events,
        proxy_port,
        ca_pem_path: ca_path.to_string_lossy().to_string(),
        ca_subject_hash_old: ca_hash,
    }
}

pub fn get_status(state: &AppState) -> MobileStatusDto {
    let sdk_info = sdk::discover_android_sdk();
    let devices = list_devices_with_sdk(state, &sdk_info);
    build_status_from_devices(state, sdk_info, &devices)
}

pub fn get_snapshot(state: &AppState) -> MobileSnapshotDto {
    let sdk_info = sdk::discover_android_sdk();
    let devices = list_devices_with_sdk(state, &sdk_info);
    let status = build_status_from_devices(state, sdk_info.clone(), &devices);
    let probes = state.mobile.list_probes();
    let capture_session = state
        .mobile
        .capture_session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let firewall = capture_session
        .as_ref()
        .map(|s| s.device_id.as_str())
        .or_else(|| devices.iter().find(|d| d.state == "running" && d.is_emulator).map(|d| d.id.as_str()))
        .and_then(|dev_id| {
            let (adb_bin, serial) = resolve_adb_serial(state, dev_id).ok()?;
            Some(network::query_android_firewall_state(&adb_bin, &serial))
        });

    MobileSnapshotDto {
        status,
        devices,
        probes,
        capture_session,
        firewall,
    }
}

pub fn list_devices(state: &AppState) -> Vec<MobileDeviceDto> {
    let sdk_info = sdk::discover_android_sdk();
    list_devices_with_sdk(state, &sdk_info)
}

fn list_devices_with_sdk(state: &AppState, sdk_info: &AndroidSdkStatusDto) -> Vec<MobileDeviceDto> {
    state.mobile.prune_dead_emulators();
    let mut devices = Vec::new();
    let mut running_avds = HashSet::new();
    let launch_errors = state
        .mobile
        .last_launch_errors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if let Some(ref adb_bin) = sdk_info.adb_path {
        if let Ok(connected) = adb::list_connected_devices(adb_bin) {
            let wired_map = state
                .mobile
                .network_wired
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let ca_hash = network::compute_ca_file_hash(&state.proxy.ca().public_ca_pem_path());
            let active_tracker_serial = state.mobile.socket_tracker.active_serial();
            let running_ebpf_devices: HashSet<String> = state
                .mobile
                .list_probes()
                .into_iter()
                .filter(|p| p.backend == ProbeBackendKind::EbpfUprobe && p.state == ProbeStatusState::Running)
                .map(|p| p.device_id)
                .collect();

            for d in connected {
                let boot_completed = if d.state == "device" {
                    adb::is_boot_completed(adb_bin, &d.serial)
                } else {
                    false
                };
                let mapped_state = match d.state.as_str() {
                    "device" if boot_completed => "running",
                    "device" => "booting",
                    "offline" => "offline",
                    other => other,
                };
                let avd_name = if d.is_emulator && (mapped_state == "running" || mapped_state == "booting") {
                    adb::query_avd_name(adb_bin, &d.serial)
                } else {
                    None
                };
                if let Some(ref n) = avd_name {
                    running_avds.insert(n.clone());
                    // Reconcile tracked emulator serial once discovered.
                    if let Some(emu) = state
                        .mobile
                        .tracked_emulators
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_mut(n)
                    {
                        if emu.serial.is_none() {
                            emu.serial = Some(d.serial.clone());
                        }
                    }
                    if boot_completed {
                        state
                            .mobile
                            .last_launch_errors
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(n);
                    }
                }
                let capabilities = if mapped_state == "running" {
                    adb::inspect_device_capabilities(adb_bin, &d.serial)
                } else {
                    Default::default()
                };
                let (cached_proxy, cached_ca) =
                    wired_map.get(&d.serial).copied().unwrap_or((false, false));
                let (proxy_wired, ca_installed) = if mapped_state == "running" {
                    adb::check_network_wired(adb_bin, &d.serial, ca_hash.as_deref())
                } else {
                    (cached_proxy, cached_ca)
                };
                let display_name = avd_name
                    .clone()
                    .or(d.model.clone())
                    .or(d.device_name.clone())
                    .unwrap_or_else(|| d.serial.clone());
                let device_id = format!("adb:{}", d.serial);
                let capture_active = active_tracker_serial.as_deref() == Some(d.serial.as_str())
                    || running_ebpf_devices.contains(&device_id);
                let device_kind = if d.is_emulator { "avd" } else { "physical" }.to_string();
                devices.push(MobileDeviceDto {
                    id: device_id,
                    platform: MobilePlatform::Android,
                    name: display_name,
                    serial: Some(d.serial),
                    avd_name,
                    state: mapped_state.to_string(),
                    is_emulator: d.is_emulator,
                    boot_completed,
                    device_kind,
                    last_error: None,
                    proxy_wired,
                    ca_installed,
                    capture_active,
                    capabilities,
                });
            }
        }
    }

    let tracked_avds: HashSet<String> = state
        .mobile
        .tracked_emulators
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect();

    for avd_name in avd::list_avds(sdk_info.emulator_path.as_deref()) {
        if running_avds.contains(&avd_name) {
            continue;
        }
        let st = if tracked_avds.contains(&avd_name) {
            "booting"
        } else {
            "stopped"
        };
        devices.push(MobileDeviceDto {
            id: format!("avd:{avd_name}"),
            platform: MobilePlatform::Android,
            name: avd_name.clone(),
            serial: None,
            avd_name: Some(avd_name.clone()),
            state: st.to_string(),
            is_emulator: true,
            boot_completed: false,
            device_kind: "avd".to_string(),
            last_error: launch_errors.get(&avd_name).cloned(),
            proxy_wired: false,
            ca_installed: false,
            capture_active: false,
            capabilities: Default::default(),
        });
    }

    devices
}

pub fn resolve_adb_serial(state: &AppState, device_id: &str) -> Result<(String, String), String> {
    let sdk_info = sdk::discover_android_sdk();
    let adb_bin = sdk_info
        .adb_path
        .ok_or_else(|| "adb not found in PATH or ANDROID_HOME/platform-tools.".to_string())?;
    let trimmed = device_id.trim();
    if let Some(serial) = trimmed.strip_prefix("adb:") {
        let valid = types::validate_adb_serial(serial)?;
        return Ok((adb_bin, valid));
    }
    if let Some(avd_name) = trimmed.strip_prefix("avd:") {
        let devs = list_devices(state);
        if let Some(found) = devs
            .into_iter()
            .find(|d| d.avd_name.as_deref() == Some(avd_name) && d.serial.is_some())
        {
            return Ok((adb_bin, found.serial.unwrap()));
        }
        return Err(format!("AVD '{avd_name}' is not currently running under adb."));
    }
    let valid = types::validate_adb_serial(trimmed)?;
    Ok((adb_bin, valid))
}

pub fn launch_emulator(
    state: &AppState,
    req: &MobileLaunchRequest,
) -> Result<MobileLaunchResultDto, String> {
    let avd_name = validate_avd_name(&req.avd_name)?;
    // Prevent duplicate launches when already booting or running.
    let existing_devs = list_devices(state);
    if existing_devs.iter().any(|d| {
        d.avd_name.as_deref() == Some(avd_name.as_str())
            && (d.state == "running" || d.state == "booting")
    }) {
        return Err(format!("AVD '{avd_name}' is already running or booting."));
    }
    let sdk_info = sdk::discover_android_sdk();
    let emu_bin = sdk_info.emulator_path.ok_or_else(|| {
        "Android emulator binary was not found. Install Android Emulator in ANDROID_HOME/emulator."
            .to_string()
    })?;
    // Default AVD launches stay proxy-free (TUN + CA + eBPF handles capture).
    let proxy_port = req.proxy_port;

    let (result, mut child) = avd::launch_avd(&emu_bin, sdk_info.adb_path.as_deref(), req, proxy_port)?;
    let stderr_tail = Arc::new(Mutex::new(String::new()));
    if let Some(err_stream) = child.stderr.take() {
        let slot = Arc::clone(&stderr_tail);
        let _ = std::thread::Builder::new()
            .name(format!("rustsuite-emu-err-{avd_name}"))
            .spawn(move || {
                use std::io::Read;
                let mut reader = err_stream;
                let mut buf = [0u8; 1024];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push_str(&chunk);
                    if guard.len() > 16 * 1024 {
                        let trim = guard.len() - 8 * 1024;
                        let mut cut = trim;
                        while cut < guard.len() && !guard.is_char_boundary(cut) {
                            cut += 1;
                        }
                        guard.drain(..cut);
                    }
                }
            });
    }
    state
        .mobile
        .last_launch_errors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&avd_name);
    state
        .mobile
        .tracked_emulators
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            avd_name.clone(),
            TrackedEmulator {
                avd_name,
                child,
                serial: result.serial.clone(),
                proxy_port,
                stderr_tail,
            },
        );
    Ok(result)
}

pub fn create_avd(
    state: &AppState,
    req: &MobileCreateAvdRequest,
) -> Result<MobileCreateAvdResultDto, String> {
    let images = avd::list_installed_system_images();
    let avd_home = sdk::resolve_avd_home();
    let mut created = avd::create_avd_in_home(&avd_home, &images, req)?;
    if req.launch_after_create {
        let launch_req = MobileLaunchRequest {
            avd_name: created.avd_name.clone(),
            proxy_port: None,
            headless: false,
            writable_system: true,
            wait_boot: false,
        };
        if let Ok(res) = launch_emulator(state, &launch_req) {
            created.device_id = res.device_id;
            created.launched = true;
        }
    }
    Ok(created)
}

pub fn delete_avd(state: &AppState, avd_name: &str) -> Result<(), String> {
    let valid_name = validate_avd_name(avd_name)?;
    state.mobile.prune_dead_emulators();
    let devs = list_devices(state);
    if devs.iter().any(|d| {
        d.avd_name.as_deref() == Some(valid_name.as_str())
            && (d.state == "running" || d.state == "booting")
    }) {
        return Err(format!("Stop AVD '{valid_name}' before deleting it."));
    }
    let tracked = state
        .mobile
        .tracked_emulators
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&valid_name);
    if tracked {
        return Err(format!("AVD '{valid_name}' is currently running or booting."));
    }
    let avd_home = sdk::resolve_avd_home();
    avd::delete_avd_in_home(&avd_home, &valid_name)?;
    state
        .mobile
        .last_launch_errors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&valid_name);
    Ok(())
}

pub fn clear_device_logs(state: &AppState, device_id: &str) -> Result<(), String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    adb::clear_logcat(&adb_bin, &serial)
}

pub fn stop_emulator(state: &AppState, device_id: &str) -> Result<(), String> {
    let sdk_info = sdk::discover_android_sdk();
    let mut tracked_child = None;
    let mut serial = None;
    let mut target_ids: Vec<String> = vec![device_id.trim().to_string()];

    if let Some(avd_name) = device_id.trim().strip_prefix("avd:") {
        if let Some(emu) = state
            .mobile
            .tracked_emulators
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(avd_name)
        {
            serial = emu.serial;
            tracked_child = Some(emu.child);
        }
        if serial.is_none() {
            serial = list_devices(state)
                .into_iter()
                .find(|d| d.avd_name.as_deref() == Some(avd_name) && d.serial.is_some())
                .and_then(|d| d.serial);
        }
    } else if let Some(ser) = device_id.trim().strip_prefix("adb:") {
        serial = Some(ser.to_string());
        let mut map = state
            .mobile
            .tracked_emulators
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = map
            .iter()
            .find(|(_, v)| v.serial.as_deref() == Some(ser))
            .map(|(k, _)| k.clone());
        if let Some(k) = key {
            target_ids.push(format!("avd:{k}"));
            if let Some(emu) = map.remove(&k) {
                tracked_child = Some(emu.child);
            }
        }
    } else {
        serial = Some(device_id.trim().to_string());
    }

    if let Some(ref ser) = serial {
        target_ids.push(format!("adb:{ser}"));
    }

    if serial.is_none() && tracked_child.is_none() {
        return Err(format!("Device '{device_id}' is not running."));
    }

    // Clean up any managed capture session and running probes for this device before shutdown.
    let matches_target = |id: &str| target_ids.iter().any(|t| t == id);
    let session_match = state
        .mobile
        .capture_session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|s| matches_target(&s.device_id));
    if session_match {
        if let (Some(ref adb_bin), Some(ref ser)) = (&sdk_info.adb_path, &serial) {
            let _ = network::clear_android_firewall_policy(adb_bin, ser);
        }
        state.mobile.socket_tracker.deactivate();
        *state.mobile.capture_session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    let probe_ids_to_stop: Vec<String> = state
        .mobile
        .list_probes()
        .into_iter()
        .filter(|p| p.state == ProbeStatusState::Running && matches_target(&p.device_id))
        .map(|p| p.id)
        .collect();
    for pid in probe_ids_to_stop {
        let _ = state.mobile.detach_probe(&pid);
    }

    avd::stop_emulator(sdk_info.adb_path.as_deref(), serial.as_deref(), tracked_child)?;
    if let Some(ref ser) = serial {
        state
            .mobile
            .network_wired
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ser);
    }
    Ok(())
}

pub fn configure_network(
    state: &AppState,
    device_id: &str,
    proxy_port_override: Option<u16>,
    install_system_ca: bool,
    clear_proxy: bool,
) -> Result<MobileNetworkConfigReportDto, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    let proxy_port = proxy_port_override
        .or_else(|| crate::mcp::active_proxy_listener_port(state).map(|p| p as u16));
    let ca_path = state.proxy.ca().public_ca_pem_path();
    let report = network::configure_android_network(
        &adb_bin,
        &serial,
        device_id,
        proxy_port,
        &ca_path,
        install_system_ca,
        clear_proxy,
    )?;
    if install_system_ca || !clear_proxy {
        // Clear any hosts previously auto-added to TLS pass-through before the CA was trusted.
        crate::sync_effective_tls_passthrough(state);
    }
    state
        .mobile
        .network_wired
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            serial,
            (
                report.adb_reverse_ok && report.global_proxy_set,
                report.system_ca_installed,
            ),
        );
    Ok(report)
}

fn stop_managed_capture_locked(
    state: &AppState,
    device_id: Option<&str>,
) -> Option<MobileCaptureSessionDto> {
    let existing = state
        .mobile
        .capture_session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(ref req_dev) = device_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(ref s) = existing {
            if s.device_id != *req_dev {
                return existing;
            }
        }
    }

    if let Some(session) = existing {
        for pid in &session.owned_probe_ids {
            let _ = state.mobile.detach_probe(pid);
        }
        if let Ok((adb_bin, serial)) = resolve_adb_serial(state, &session.device_id) {
            let _ = network::clear_android_firewall_policy(&adb_bin, &serial);
        }
    } else if let Some((adb_bin, serial)) = state.mobile.socket_tracker.active_target() {
        let _ = network::clear_android_firewall_policy(&adb_bin, &serial);
    }
    state.mobile.socket_tracker.deactivate();
    *state.mobile.capture_session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    None
}

pub fn stop_managed_capture(
    state: &AppState,
    device_id: Option<&str>,
) -> Result<Option<MobileCaptureSessionDto>, String> {
    let _guard = state.mobile.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
    Ok(stop_managed_capture_locked(state, device_id))
}

pub fn start_managed_capture(
    state: &Arc<AppState>,
    device_id: &str,
    quic_fallback_opt: Option<bool>,
    ipv6_tcp_block_opt: Option<bool>,
) -> Result<MobileCaptureSessionDto, String> {
    let _guard = state.mobile.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
    let dev_id = device_id.trim();
    if dev_id.is_empty() {
        return Err("Missing deviceId for mobile capture.".to_string());
    }

    // Stop any previous managed session on another device first (never leaves orphaned rules).
    let prev = state
        .mobile
        .capture_session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(ref s) = prev {
        if s.device_id != dev_id {
            stop_managed_capture_locked(state, Some(&s.device_id));
        }
    }

    let (adb_bin, serial) = resolve_adb_serial(state, dev_id)?;
    let confirmed_emulator = adb::is_confirmed_emulator(&adb_bin, &serial);
    let caps = adb::inspect_device_capabilities(&adb_bin, &serial);
    let mut warnings = Vec::new();

    if !confirmed_emulator {
        warnings.push("Physical Android device detected — host TUN capture applies to emulators only; firewall rules were not modified.".to_string());
    }

    // 1. Install CA (proxy-free) and capture honest verification report.
    let ca_report = configure_network(state, dev_id, None, true, true)?;
    let ca_status = ca_report
        .ca_report
        .as_ref()
        .map(|r| r.status.clone())
        .unwrap_or_else(|| if ca_report.system_ca_installed { "verified" } else { "failed" }.to_string());
    if ca_status != "verified" {
        warnings.push(format!("Android CA status: {ca_status}"));
    }

    // 2. Apply dedicated firewall chains ONLY on confirmed emulators using preserved user prefs.
    let prefs = {
        let mut map = state.mobile.firewall_prefs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(serial.clone()).or_default();
        if let Some(q) = quic_fallback_opt {
            entry.quic_fallback = q;
        }
        if let Some(v6) = ipv6_tcp_block_opt {
            entry.ipv6_tcp_block = v6;
        }
        entry.clone()
    };

    if confirmed_emulator {
        let _ = adb::ensure_adb_root(&adb_bin, &serial);
        match network::apply_android_firewall_policy(
            &adb_bin,
            &serial,
            prefs.quic_fallback,
            prefs.ipv6_tcp_block,
        ) {
            Ok(fw) => {
                if !fw.verified {
                    if let Some(err) = fw.error {
                        warnings.push(err);
                    }
                }
            }
            Err(e) => warnings.push(e),
        }
    }

    // 3. Activate Android socket-to-PID tracker.
    let pid_tracking_status = if confirmed_emulator || caps.root_capable {
        state.mobile.socket_tracker.activate(adb_bin.clone(), serial.clone());
        "enabled".to_string()
    } else {
        "unsupported".to_string()
    };

    // 4. Attach managed device-wide eBPF probe when supported (reusing already-owned probe).
    let mut owned_probe_ids: Vec<String> = prev
        .as_ref()
        .filter(|s| s.device_id == dev_id)
        .map(|s| s.owned_probe_ids.clone())
        .unwrap_or_default();
    let existing_probes = state.mobile.list_probes();
    owned_probe_ids.retain(|id| {
        existing_probes
            .iter()
            .any(|p| p.id == *id && p.state == ProbeStatusState::Running)
    });

    let has_ebpf_agent = sdk::find_ebpf_agent_for_abi(caps.abi.as_deref()).is_some();
    let can_ebpf = caps.supported_backends.contains(&ProbeBackendKind::EbpfUprobe) && has_ebpf_agent;
    let ebpf_status = if !owned_probe_ids.is_empty() {
        "running".to_string()
    } else if can_ebpf {
        let spec = DeclarativeProbeSpec {
            device_id: dev_id.to_string(),
            app_id: None,
            pid: None,
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: types::ProbeType::TlsPlaintext,
            class_filter: None,
            module_filter: Some("auto".to_string()),
            capture_mode: Some("hook".to_string()),
            symbols: vec!["SSL_read".to_string(), "SSL_write".to_string()],
            categories: Vec::new(),
            return_override: None,
            max_bytes_per_event: types::DEFAULT_PROBE_MAX_BYTES,
            rate_limit_per_sec: types::DEFAULT_PROBE_RATE_LIMIT,
            capture_backtrace: false,
            correlate_with_proxy: true,
        };
        match attach_probe(state, &spec) {
            Ok(dto) => {
                owned_probe_ids.push(dto.id);
                "running".to_string()
            }
            Err(e) => {
                warnings.push(format!("eBPF attach failed: {e}"));
                "error".to_string()
            }
        }
    } else {
        warnings.push("eBPF TLS agent unavailable or unsupported on this device.".to_string());
        "unsupported".to_string()
    };

    let tun_st = crate::tun_capture::current_tun_status(state);
    let tun_scope = tun_st
        .running
        .then(|| match tun_st.capture_scope {
            crate::tun_capture::TunCaptureScope::All => "all",
            crate::tun_capture::TunCaptureScope::Host => "host",
            crate::tun_capture::TunCaptureScope::Mobile => "mobile",
        })
        .map(str::to_string);

    let session_state = if !confirmed_emulator || ca_status != "verified" || ebpf_status != "running" {
        "degraded"
    } else {
        "running"
    }
    .to_string();

    let rev = state.mobile.capture_revision.fetch_add(1, Ordering::SeqCst);
    let session = MobileCaptureSessionDto {
        session_id: format!("cap-{rev}"),
        device_id: dev_id.to_string(),
        revision: rev,
        state: session_state,
        tun_scope,
        ca_status,
        ebpf_status,
        pid_tracking_status,
        quic_fallback: prefs.quic_fallback,
        ipv6_tcp_block: prefs.ipv6_tcp_block,
        owned_probe_ids,
        warnings,
        last_error: None,
    };
    *state.mobile.capture_session.lock().unwrap_or_else(|e| e.into_inner()) = Some(session.clone());
    Ok(session)
}

pub fn set_firewall_policy(
    state: &AppState,
    device_id: &str,
    quic_fallback: bool,
    ipv6_tcp_block: bool,
) -> Result<MobileFirewallStateDto, String> {
    let _guard = state.mobile.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    if !adb::is_confirmed_emulator(&adb_bin, &serial) {
        return Err("Firewall capture rules are only applied to Android emulators.".to_string());
    }
    let _ = adb::ensure_adb_root(&adb_bin, &serial);
    let fw = network::apply_android_firewall_policy(&adb_bin, &serial, quic_fallback, ipv6_tcp_block)?;
    state
        .mobile
        .firewall_prefs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            serial,
            MobileCapturePolicyDto {
                quic_fallback,
                ipv6_tcp_block,
            },
        );
    if let Some(ref mut s) = *state.mobile.capture_session.lock().unwrap_or_else(|e| e.into_inner()) {
        if s.device_id == device_id.trim() {
            s.quic_fallback = quic_fallback;
            s.ipv6_tcp_block = ipv6_tcp_block;
            s.revision = state.mobile.capture_revision.fetch_add(1, Ordering::SeqCst);
        }
    }
    Ok(fw)
}

pub fn set_capture_active(
    state: &AppState,
    device_id: Option<&str>,
    active: bool,
) -> Result<bool, String> {
    let _guard = state.mobile.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
    if !active {
        stop_managed_capture_locked(state, device_id);
        return Ok(false);
    }
    let dev_id = device_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing device_id to activate mobile capture tracking.".to_string())?;
    let (adb_bin, serial) = resolve_adb_serial(state, dev_id)?;
    if adb::is_confirmed_emulator(&adb_bin, &serial) {
        let _ = adb::ensure_adb_root(&adb_bin, &serial);
        let prefs = state
            .mobile
            .firewall_prefs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&serial)
            .cloned()
            .unwrap_or_default();
        let _ = network::apply_android_firewall_policy(
            &adb_bin,
            &serial,
            prefs.quic_fallback,
            prefs.ipv6_tcp_block,
        );
    }
    state.mobile.socket_tracker.activate(adb_bin, serial);
    Ok(true)
}

pub fn set_quic_fallback(
    state: &AppState,
    device_id: &str,
    enabled: bool,
) -> Result<bool, String> {
    let ipv6_pref = {
        let (_, serial) = resolve_adb_serial(state, device_id)?;
        state
            .mobile
            .firewall_prefs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&serial)
            .map(|p| p.ipv6_tcp_block)
            .unwrap_or(true)
    };
    let fw = set_firewall_policy(state, device_id, enabled, ipv6_pref)?;
    Ok(fw.quic_fallback == "enabled")
}

pub fn list_device_processes(
    state: &AppState,
    device_id: &str,
) -> Result<Vec<crate::process_tree::RunningProcessDto>, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    adb::list_android_processes_tree(&adb_bin, &serial)
}

pub fn resolve_device_process_tree(
    state: &AppState,
    device_id: &str,
    root_pid: u32,
    include_children: bool,
) -> Result<crate::process_tree::ProcessTreeSnapshotDto, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    adb::resolve_android_process_tree(&adb_bin, &serial, root_pid, include_children)
}

pub fn app_control(
    state: &AppState,
    req: &MobileAppControlRequest,
) -> Result<MobileAppControlResultDto, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, &req.device_id)?;
    let action = req.action.trim().to_ascii_lowercase();
    match action.as_str() {
        "list_packages" => {
            let pkgs = adb::list_packages(&adb_bin, &serial, req.filter.as_deref())?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: format!("Listed {} packages.", pkgs.len()),
                items: pkgs,
            })
        }
        "list_user_apps" => {
            let pkgs = adb::list_user_apps(&adb_bin, &serial, req.filter.as_deref())?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: format!("Listed {} apps.", pkgs.len()),
                items: pkgs,
            })
        }
        "list_processes" => {
            let procs = adb::list_processes(&adb_bin, &serial, req.filter.as_deref())?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: format!("Listed {} processes.", procs.len()),
                items: procs,
            })
        }
        "install" => {
            let apk = req
                .apk_path
                .as_deref()
                .ok_or_else(|| "Missing 'apkPath' for install action.".to_string())?;
            let msg = adb::install_apk(&adb_bin, &serial, apk)?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: msg,
                items: Vec::new(),
            })
        }
        "launch" => {
            let pkg = req
                .app_id
                .as_deref()
                .ok_or_else(|| "Missing 'appId' for launch action.".to_string())?;
            let msg = adb::launch_app(&adb_bin, &serial, pkg)?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: msg,
                items: Vec::new(),
            })
        }
        "stop" => {
            let pkg = req
                .app_id
                .as_deref()
                .ok_or_else(|| "Missing 'appId' for stop action.".to_string())?;
            let msg = adb::stop_app(&adb_bin, &serial, pkg)?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: msg,
                items: Vec::new(),
            })
        }
        "restart" => {
            let pkg = req
                .app_id
                .as_deref()
                .ok_or_else(|| "Missing 'appId' for restart action.".to_string())?;
            let msg = adb::restart_app(&adb_bin, &serial, pkg, req.filter.as_deref())?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: msg,
                items: Vec::new(),
            })
        }
        "enable_global_jdwp" => {
            let msg = adb::enable_global_jdwp(&adb_bin, &serial, true)?;
            Ok(MobileAppControlResultDto {
                device_id: req.device_id.clone(),
                action,
                ok: true,
                message: msg,
                items: Vec::new(),
            })
        }
        _ => Err(format!(
            "Unsupported app action '{}'. Expected list_packages | list_user_apps | list_processes | install | launch | stop | restart | enable_global_jdwp.",
            req.action
        )),
    }
}

pub fn screenshot_png(state: &AppState, device_id: &str) -> Result<MobileScreenshotResultDto, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    adb::screencap_png(&adb_bin, &serial, device_id)
}

pub fn read_logs(
    state: &AppState,
    device_id: &str,
    app_id: Option<&str>,
    pid: Option<u32>,
    tag: Option<&str>,
    min_level: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<MobileLogEntryDto>, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    let resolved_pid = match (pid, app_id.map(str::trim).filter(|s| !s.is_empty())) {
        (Some(0), _) => return Err("PID must be a positive integer (>= 1).".to_string()),
        (Some(p), Some(pkg)) => {
            if !adb::verify_pid_belongs_to_package(&adb_bin, &serial, p, pkg)? {
                return Err(format!("PID {p} does not belong to package '{pkg}'."));
            }
            Some(p)
        }
        (Some(p), None) => Some(p),
        (None, Some(pkg)) => match adb::pidof_package(&adb_bin, &serial, pkg)? {
            Some(p) => Some(p),
            None => {
                return Err(format!(
                    "App '{pkg}' is not currently running on device '{device_id}'. Launch it first or clear the app filter."
                ));
            }
        },
        (None, None) => None,
    };
    adb::read_logcat(&adb_bin, &serial, resolved_pid, tag, min_level, limit.unwrap_or(200))
}

pub fn ui_interact(
    state: &AppState,
    req: &MobileUiInteractRequest,
) -> Result<MobileUiInteractResultDto, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, &req.device_id)?;
    let output = adb::ui_interact(
        &adb_bin,
        &serial,
        &req.action,
        req.x,
        req.y,
        req.x2,
        req.y2,
        req.duration_ms,
        req.text.as_deref(),
        req.keyevent.as_deref(),
    )?;
    Ok(MobileUiInteractResultDto {
        device_id: req.device_id.clone(),
        action: req.action.clone(),
        ok: true,
        output,
    })
}

pub fn list_symbols(
    state: &AppState,
    device_id: &str,
    app_id: Option<&str>,
    pid: Option<u32>,
    filter: Option<&str>,
    source: Option<&str>,
    limit: Option<usize>,
) -> Result<MobileSymbolsResultDto, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    let max_items = limit.unwrap_or(150).clamp(1, 500);
    let resolved_pid = match (pid, app_id.map(str::trim).filter(|s| !s.is_empty())) {
        (Some(0), _) => return Err("PID must be a positive integer (>= 1).".to_string()),
        (Some(p), Some(pkg)) => {
            if !adb::verify_pid_belongs_to_package(&adb_bin, &serial, p, pkg)? {
                return Err(format!("PID {p} does not belong to package '{pkg}'."));
            }
            Some(p)
        }
        (Some(p), None) => Some(p),
        (None, Some(pkg)) => match adb::pidof_package(&adb_bin, &serial, pkg)? {
            Some(p) => Some(p),
            None => {
                return Err(format!(
                    "App '{pkg}' is not currently running on device '{device_id}'. Launch it first or clear the app filter."
                ));
            }
        },
        (None, None) => None,
    };
    let target_pid = resolved_pid.ok_or_else(|| {
        "Specify 'pid' or a running 'appId' to inspect symbols/modules.".to_string()
    })?;

    let src = source.unwrap_or("auto").trim().to_ascii_lowercase();
    let use_jdwp = if src == "jdwp" {
        true
    } else if src == "proc_maps" || src == "native" {
        false
    } else {
        adb::list_jdwp_pids(&adb_bin, &serial)
            .map(|p| p.contains(&target_pid))
            .unwrap_or(false)
    };

    if use_jdwp {
        let items = jdwp::list_symbols_via_jdwp(&adb_bin, &serial, target_pid, filter, max_items)?;
        let total = items.len();
        return Ok(MobileSymbolsResultDto {
            device_id: device_id.to_string(),
            source: "jdwp".to_string(),
            pid: Some(target_pid),
            items,
            total,
            truncated: total >= max_items,
        });
    }

    let modules = adb::read_proc_maps_modules(&adb_bin, &serial, target_pid)?;
    let needle = filter.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let filtered: Vec<MobileSymbolItemDto> = modules
        .into_iter()
        .filter(|m| needle.is_empty() || m.to_ascii_lowercase().contains(&needle))
        .map(|m| {
            let name = m.rsplit('/').next().unwrap_or(&m).to_string();
            MobileSymbolItemDto {
                kind: "module".to_string(),
                owner: m.clone(),
                name,
                signature: m,
            }
        })
        .collect();
    let total = filtered.len();
    let truncated = total > max_items;
    let items = filtered.into_iter().take(max_items).collect();
    Ok(MobileSymbolsResultDto {
        device_id: device_id.to_string(),
        source: "proc_maps".to_string(),
        pid: Some(target_pid),
        items,
        total,
        truncated,
    })
}

pub fn attach_probe(
    state: &Arc<AppState>,
    raw_spec: &DeclarativeProbeSpec,
) -> Result<ActiveProbeDto, String> {
    let mut spec = validate_probe_spec(raw_spec)?;
    let (adb_bin, serial) = resolve_adb_serial(state, &spec.device_id)?;
    let caps = adb::inspect_device_capabilities(&adb_bin, &serial);

    match (spec.pid, spec.app_id.as_deref()) {
        (Some(p), Some(pkg)) => {
            let valid_pkg = validate_package_name(pkg)?;
            if !adb::verify_pid_belongs_to_package(&adb_bin, &serial, p, &valid_pkg)? {
                return Err(format!("PID {p} does not belong to package '{valid_pkg}'."));
            }
        }
        (None, Some(pkg)) => {
            let valid_pkg = validate_package_name(pkg)?;
            match adb::pidof_package(&adb_bin, &serial, &valid_pkg)? {
                Some(p) => spec.pid = Some(p),
                None => {
                    return Err(format!(
                        "Package '{valid_pkg}' is not currently running on device '{}'. Launch the app first or select All Apps explicitly.",
                        spec.device_id
                    ));
                }
            }
        }
        _ => {}
    }

    let backend = resolve_backend(&spec, &caps);
    let probe_seq = state.mobile.next_probe_id.fetch_add(1, Ordering::Relaxed);
    let probe_id = format!("probe-{probe_seq}");

    let state_clone = Arc::clone(state);
    let correlate = spec.correlate_with_proxy;
    let emit: EventCallback = Arc::new(move |mut ev| {
        if correlate {
            correlator::ingest_ebpf_event(&state_clone, &mut ev);
        }
        state_clone.mobile.push_event(ev);
    });

    let handle = match backend {
        ProbeBackendKind::JdwpArt => {
            let pid = spec.pid.ok_or_else(|| {
                "JDWP probe requires a running debuggable app 'pid' or 'appId'.".to_string()
            })?;
            jdwp::attach_jdwp_probe(probe_id.clone(), adb_bin, serial, pid, &spec, emit).map_err(|e| {
                if !caps.global_jdwp_enabled && e.to_ascii_lowercase().contains("handshake") {
                    format!(
                        "{e}. Note: persist.debug.dalvik.vm.jdwp.enabled is not '1' on this Android build. Run mobile_app_control(action='enable_global_jdwp') (userdebug/eng) to enable JDWP for non-debuggable apps."
                    )
                } else {
                    e
                }
            })?
        }
        ProbeBackendKind::EbpfUprobe => {
            ebpf::attach_ebpf_probe(probe_id.clone(), adb_bin, serial, &caps, &spec, emit)?
        }
        ProbeBackendKind::LldbNative => {
            let pid = spec.pid.ok_or_else(|| {
                "LLDB native probe requires a running 'pid' or 'appId'.".to_string()
            })?;
            lldb::attach_lldb_probe(probe_id.clone(), adb_bin, serial, pid, &spec, emit)?
        }
        ProbeBackendKind::AndroidTrace => {
            android_trace::attach_atrace_probe(probe_id.clone(), adb_bin, serial, &spec, emit)?
        }
        ProbeBackendKind::Auto => unreachable!("resolve_backend never returns Auto"),
    };

    let dto = handle.initial_dto.clone();
    state
        .mobile
        .active_probes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(probe_id, handle);
    Ok(dto)
}

pub fn debug_eval(
    state: &AppState,
    device_id: &str,
    pid: Option<u32>,
    app_id: Option<&str>,
    expression: &str,
) -> Result<String, String> {
    let (adb_bin, serial) = resolve_adb_serial(state, device_id)?;
    let target_pid = match (pid, app_id) {
        (Some(p), _) => Some(p),
        (None, Some(pkg)) if !pkg.trim().is_empty() => {
            adb::pidof_package(&adb_bin, &serial, pkg)?
        }
        _ => None,
    }
    .ok_or_else(|| "Specify 'pid' or a running 'appId' for mobile_debug_eval.".to_string())?;
    let _ = Duration::from_secs(1);
    lldb::eval_lldb_expression(&adb_bin, &serial, target_pid, expression)
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::mobile::types::{ActiveProbeDto, ProbeStatusState, ProbeType};
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    fn make_test_probe_dto(id: &str, state: ProbeStatusState) -> ActiveProbeDto {
        ActiveProbeDto {
            id: id.to_string(),
            device_id: "emulator-5554".to_string(),
            app_id: Some("com.example.app".to_string()),
            pid: Some(1234),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            state,
            started_at: "2026-12-22T00:00:00Z".to_string(),
            event_count: 0,
            dropped_count: 0,
            last_error: None,
            summary: "test probe".to_string(),
        }
    }

    #[test]
    fn bounded_detach_and_remove_probe_contract() {
        let mobile = MobileManager::new();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let tx = Arc::new(Mutex::new(tx));
        let worker = std::thread::spawn(move || {
            let _ = rx.recv();
        });
        let handle = ActiveProbeHandle {
            stop_flag: Arc::new(AtomicBool::new(false)),
            cancel: Some(Arc::new(move || {
                let _ = tx.lock().unwrap_or_else(|e| e.into_inner()).send(());
            })),
            join: Some(worker),
            local_forward_port: None,
            event_count: Arc::new(AtomicU64::new(0)),
            dropped_count: Arc::new(AtomicU64::new(0)),
            state: Arc::new(Mutex::new(ProbeStatusState::Running)),
            last_error: Arc::new(Mutex::new(None)),
            initial_dto: make_test_probe_dto("probe_cancel_test", ProbeStatusState::Running),
        };
        mobile.register_probe_handle_for_test("probe_cancel_test".to_string(), handle);

        assert!(
            mobile.remove_probe("probe_cancel_test").is_err(),
            "remove_probe must reject a running probe"
        );

        let started = Instant::now();
        let dto = mobile.detach_probe("probe_cancel_test").expect("detach_probe should succeed");
        let elapsed = started.elapsed();
        assert_eq!(dto.state, ProbeStatusState::Stopped);
        assert!(
            elapsed < Duration::from_secs(1),
            "detach_probe should cancel blocked worker quickly, took {elapsed:?}"
        );
        assert!(mobile.list_probes().is_empty());

        // Verify terminal Stopped probes can be removed cleanly via remove_probe.
        let stopped_handle = ActiveProbeHandle {
            stop_flag: Arc::new(AtomicBool::new(true)),
            cancel: None,
            join: None,
            local_forward_port: None,
            event_count: Arc::new(AtomicU64::new(2)),
            dropped_count: Arc::new(AtomicU64::new(0)),
            state: Arc::new(Mutex::new(ProbeStatusState::Stopped)),
            last_error: Arc::new(Mutex::new(None)),
            initial_dto: make_test_probe_dto("probe_stopped_test", ProbeStatusState::Stopped),
        };
        mobile.register_probe_handle_for_test("probe_stopped_test".to_string(), stopped_handle);
        assert_eq!(mobile.list_probes().len(), 1);
        mobile.remove_probe("probe_stopped_test").expect("remove_probe should remove stopped probe");
        assert!(mobile.list_probes().is_empty());
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::mobile::types::{DeclarativeProbeSpec, ProbeType};
    use rustsuite_core::core::log_entry::LogEntry;
    use rustsuite_core::proxy::proxy_listener::ProxyListener;
    use rustsuite_core::proxy::proxy_server::Observer as ProxyObserver;
    use std::time::Instant;

    struct CaptureObserver {
        state: Arc<AppState>,
    }
    impl ProxyObserver for CaptureObserver {
        fn exchange_logged(&self, entry: &LogEntry) {
            let id = self.state.next_id.fetch_add(1, Ordering::Relaxed);
            self.state.entry_index.lock().unwrap().push((id, entry.clone()));
        }
        fn status_changed(&self, _status: &str) {}
    }

    #[test]
    #[ignore = "Requires a live booted Android emulator (e.g. rustsuite_api35_arm64) + /data/local/tmp/liveprobe.dex"]
    fn live_android_emulator_full_hooking_and_capture_audit() {
        let state = crate::mcp::mcp_tests::make_mcp_test_state();

        // Start real Rust Suite ProxyServer on an ephemeral loopback port
        let proxy_port = crate::browser_cdp::pick_ephemeral_loopback_port().expect("ephemeral proxy port");
        {
            let mut list = state.proxy.listeners().lock().unwrap();
            list.clear();
            let mut l = ProxyListener::new_with_port(proxy_port as i32);
            l.bind = rustsuite_core::proxy::proxy_listener::Bind::Loopback;
            list.push(Arc::new(Mutex::new(l)));
        }
        state.proxy.set_observer(Some(Arc::new(CaptureObserver {
            state: Arc::clone(&state),
        })));
        state.proxy.start_all();
        std::thread::sleep(Duration::from_millis(250));

        // === TEST A: SDK status, device caps, screenshot, logcat, ui_dump ===
        let st = get_status(&state);
        eprintln!(
            "[AUDIT-A] status adb={:?} emu={:?} ebpf_agents={:?} caHash={:?} proxyPort={:?}",
            st.sdk.adb_path,
            st.sdk.emulator_path,
            st.sdk.available_ebpf_agents,
            st.ca_subject_hash_old,
            st.proxy_port
        );
        let devs = list_devices(&state);
        let dev = devs
            .iter()
            .find(|d| d.state == "running")
            .expect("Expected a running Android emulator");
        let device_id = dev.id.clone();
        let (adb_bin, serial) = resolve_adb_serial(&state, &device_id).expect("resolve adb");
        eprintln!(
            "[AUDIT-A] device={} api={:?} abi={:?} kernel={:?} btf={} root={} backends={:?}",
            device_id,
            dev.capabilities.api_level,
            dev.capabilities.abi,
            dev.capabilities.kernel_version,
            dev.capabilities.btf_available,
            dev.capabilities.root_capable,
            dev.capabilities.supported_backends
        );

        let shot = screenshot_png(&state, &device_id).expect("live screencap");
        assert!(shot.byte_len > 1000 && shot.width.is_some() && shot.height.is_some());
        eprintln!("[AUDIT-A] screenshot {}x{} ({}B)", shot.width.unwrap(), shot.height.unwrap(), shot.byte_len);

        let logs = read_logs(&state, &device_id, None, None, None, Some("I"), Some(30)).expect("live logcat");
        assert!(!logs.is_empty(), "expected non-empty live logcat");
        eprintln!("[AUDIT-A] logcat count={} sample={}", logs.len(), logs[0].tag);

        let ui = ui_interact(
            &state,
            &MobileUiInteractRequest {
                device_id: device_id.clone(),
                action: "ui_dump".to_string(),
                x: None, y: None, x2: None, y2: None, duration_ms: None, text: None, keyevent: None,
            },
        )
        .expect("live ui_dump");
        assert!(ui.output.contains("<hierarchy"), "expected XML hierarchy from uiautomator dump");
        eprintln!("[AUDIT-A] ui_dump bytes={}", ui.output.len());

        // === TEST B: Real Android 15 System CA + Proxy MITM Capture ===
        let net_rep = configure_network(&state, &device_id, Some(proxy_port), true, false)
            .expect("configure_network");
        eprintln!("[AUDIT-B] net_report={:?}", net_rep);
        assert!(net_rep.adb_reverse_ok, "adb reverse must succeed");
        assert!(net_rep.global_proxy_set, "global http_proxy must succeed");
        assert!(net_rep.system_ca_installed, "system CA tmpfs overlay must succeed");

        if let Some(ref hash) = net_rep.ca_subject_hash_old {
            let zcheck = adb::adb_exec(
                &adb_bin,
                &[
                    "-s",
                    &serial,
                    "shell",
                    &format!(
                        "Z=$(pidof zygote64); test -n \"$Z\" && nsenter --mount=/proc/$Z/ns/mnt -- test -r /apex/com.android.conscrypt/cacerts/{hash}.0"
                    ),
                ],
                Duration::from_secs(6),
            )
            .expect("zygote64 nsenter check");
            eprintln!("[AUDIT-B] zygote64 mount namespace sees {hash}.0: {}", zcheck.success());
            assert!(
                zcheck.success(),
                "zygote64 mount namespace must see overlaid CA cert /apex/com.android.conscrypt/cacerts/{hash}.0"
            );
        }

        let https_out = adb::adb_shell(
            &adb_bin,
            &serial,
            &[
                "env",
                "CLASSPATH=/data/local/tmp/liveprobe.dex",
                "app_process",
                "/",
                "LiveProbe",
                "https",
                "https://example.com/",
                "127.0.0.1",
                &proxy_port.to_string(),
            ],
            Duration::from_secs(20),
        )
        .expect("run LiveProbe https via proxy");
        eprintln!(
            "[AUDIT-B] LiveProbe via MITM proxy exit={:?} stdout={} stderr={}",
            https_out.status_code,
            https_out.stdout_lossy().trim(),
            https_out.stderr_lossy().trim()
        );
        let http_count = state.entry_index.lock().unwrap().len();
        eprintln!("[AUDIT-B] ProxyServer captured HTTP entries={http_count}");
        assert!(https_out.stdout_lossy().contains("STATUS=200"), "Expected HTTPS 200 through Rust Suite MITM CA!");
        assert!(http_count >= 1, "Expected ProxyServer to capture example.com HTTPS exchange!");

        // === TEST C: Real Zero-MITM eBPF TLS Plaintext Hooking + Auto-Ingestion into Proxy History ===
        let _ = configure_network(&state, &device_id, Some(proxy_port), false, true);
        state.entry_index.lock().unwrap().clear();
        let ebpf_spec = DeclarativeProbeSpec {
            device_id: device_id.clone(),
            app_id: None,
            pid: None,
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            class_filter: None,
            module_filter: Some("auto".to_string()),
            capture_mode: Some("hook".to_string()),
            symbols: vec!["SSL_read".to_string(), "SSL_write".to_string()],
            categories: Vec::new(),
            return_override: None,
            max_bytes_per_event: 4096,
            rate_limit_per_sec: 100,
            capture_backtrace: false,
            correlate_with_proxy: true,
        };
        let ebpf_probe = attach_probe(&state, &ebpf_spec).expect("attach live ecapture probe");
        std::thread::sleep(Duration::from_millis(1200));

        // Direct HTTPS request with NO proxy!
        let direct_out = adb::adb_shell(
            &adb_bin,
            &serial,
            &[
                "env",
                "CLASSPATH=/data/local/tmp/liveprobe.dex",
                "app_process",
                "/",
                "LiveProbe",
                "https",
                "https://example.com/",
            ],
            Duration::from_secs(20),
        )
        .expect("run direct LiveProbe https");
        eprintln!(
            "[AUDIT-C] LiveProbe DIRECT (zero-MITM) stdout={} stderr={}",
            direct_out.stdout_lossy().trim(),
            direct_out.stderr_lossy().trim()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let evs = state.mobile.query_events(&MobileEventQuery {
                backend: Some("ebpf_uprobe".to_string()),
                limit: Some(50),
                ..Default::default()
            });
            if evs.iter().any(|e| {
                e.payload_utf8
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("example.com")
            }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let ebpf_evs = state.mobile.query_events(&MobileEventQuery {
            backend: Some("ebpf_uprobe".to_string()),
            limit: Some(50),
            ..Default::default()
        });
        let example_hit = ebpf_evs.iter().find(|e| {
            e.payload_utf8
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("example.com")
        });
        let ingested_entries = state.entry_index.lock().unwrap().len();
        let ingested_ebpf = state
            .entry_index
            .lock()
            .unwrap()
            .iter()
            .find(|(_, e)| e.tool() == "Mobile-eBPF")
            .map(|(id, e)| (*id, e.service().host().to_string(), e.status()));
        eprintln!(
            "[AUDIT-C] eBPF captured {} total events; example.com hit={}; auto-ingested Proxy entries={} Mobile-eBPF={:?}",
            ebpf_evs.len(),
            example_hit.is_some(),
            ingested_entries,
            ingested_ebpf
        );
        if let Some(hit) = example_hit {
            eprintln!("[AUDIT-C] sample hit: {} | {} | links={:?}", hit.symbol, hit.summary, hit.correlated_http_ids);
        }
        let detached_ebpf = state.mobile.detach_probe(&ebpf_probe.id).expect("detach ebpf");
        eprintln!(
            "[AUDIT-C] detached {} events={} dropped={} err={:?}",
            detached_ebpf.id, detached_ebpf.event_count, detached_ebpf.dropped_count, detached_ebpf.last_error
        );
        assert!(!ebpf_evs.is_empty(), "Expected ecapture v2.12.2 to capture real BoringSSL plaintext events!");
        assert!(ingested_ebpf.is_some(), "Expected Zero-MITM eBPF event to auto-ingest as Mobile-eBPF in Proxy History!");

        // === BREAKTHROUGH 2: Dynamic /proc/<pid>/maps TLS library discovery + pcapng mode ===
        let settings_pid = adb::pidof_package(&adb_bin, &serial, "com.android.settings")
            .ok()
            .flatten()
            .unwrap_or(0);
        if settings_pid > 0 {
            let discovered_libs = adb::discover_process_tls_libraries(&adb_bin, &serial, settings_pid)
                .unwrap_or_default();
            eprintln!("[AUDIT-C2] discover_process_tls_libraries(settings pid={settings_pid}) = {:?}", discovered_libs);
            assert!(!discovered_libs.is_empty(), "Expected TLS libraries discovered from /proc/<pid>/maps");
        }
        let pcapng_spec = DeclarativeProbeSpec {
            device_id: device_id.clone(),
            app_id: None,
            pid: None,
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            class_filter: None,
            module_filter: Some("auto".to_string()),
            capture_mode: Some("pcapng".to_string()),
            symbols: Vec::new(),
            categories: Vec::new(),
            return_override: None,
            max_bytes_per_event: 4096,
            rate_limit_per_sec: 100,
            capture_backtrace: false,
            correlate_with_proxy: false,
        };
        let pcapng_probe = attach_probe(&state, &pcapng_spec).expect("attach ecapture pcapng probe");
        std::thread::sleep(Duration::from_millis(1200));
        let _ = adb::adb_shell(
            &adb_bin,
            &serial,
            &["env", "CLASSPATH=/data/local/tmp/liveprobe.dex", "app_process", "/", "LiveProbe", "https", "https://example.com/"],
            Duration::from_secs(15),
        );
        std::thread::sleep(Duration::from_millis(1200));
        let pcapng_det = state.mobile.detach_probe(&pcapng_probe.id).expect("detach pcapng");
        eprintln!(
            "[AUDIT-C2] ecapture pcapng mode events={} dropped={} err={:?}",
            pcapng_det.event_count, pcapng_det.dropped_count, pcapng_det.last_error
        );
        assert!(pcapng_det.event_count >= 1, "Expected ecapture pcapng --text-http-events to capture live TLS!");

        // === TEST D: BREAKTHROUGH 1 — Real Unmodified App (com.android.settings) Global JDWP ===
        let jdwp_pids = adb::list_jdwp_pids(&adb_bin, &serial).expect("list_jdwp_pids");
        eprintln!(
            "[AUDIT-D] global JDWP pids count={} contains com.android.settings({})={}",
            jdwp_pids.len(),
            settings_pid,
            jdwp_pids.contains(&settings_pid)
        );
        assert!(
            settings_pid > 0 && jdwp_pids.contains(&settings_pid),
            "Unmodified com.android.settings must appear in adb jdwp with persist.debug.dalvik.vm.jdwp.enabled=1!"
        );
        let syms = list_symbols(
            &state,
            &device_id,
            Some("com.android.settings"),
            None,
            Some("com.android.settings"),
            Some("jdwp"),
            Some(25),
        )
        .expect("live JDWP list_symbols on unmodified com.android.settings");
        eprintln!("[AUDIT-D] unmodified com.android.settings JDWP symbols={}", syms.items.len());
        assert!(!syms.items.is_empty(), "Expected live JDWP classes/methods from unmodified com.android.settings!");

        let jdwp_spec = DeclarativeProbeSpec {
            device_id: device_id.clone(),
            app_id: Some("com.android.settings".to_string()),
            pid: Some(settings_pid),
            backend: ProbeBackendKind::JdwpArt,
            probe_type: ProbeType::ArtMethodTrace,
            class_filter: Some("com.android.settings.*".to_string()),
            module_filter: None,
            capture_mode: None,
            symbols: Vec::new(),
            categories: Vec::new(),
            return_override: None,
            max_bytes_per_event: 4096,
            rate_limit_per_sec: 100,
            capture_backtrace: false,
            correlate_with_proxy: false,
        };
        let jdwp_probe = attach_probe(&state, &jdwp_spec).expect("attach JDWP to unmodified com.android.settings");
        // Trigger UI activity inside com.android.settings
        let _ = ui_interact(
            &state,
            &MobileUiInteractRequest {
                device_id: device_id.clone(),
                action: "keyevent".to_string(),
                keyevent: Some("KEYCODE_DPAD_DOWN".to_string()),
                x: None, y: None, x2: None, y2: None, duration_ms: None, text: None,
            },
        );
        let _ = ui_interact(
            &state,
            &MobileUiInteractRequest {
                device_id: device_id.clone(),
                action: "swipe".to_string(),
                x: Some(540), y: Some(1500), x2: Some(540), y2: Some(700), duration_ms: Some(250),
                text: None, keyevent: None,
            },
        );

        let jdwp_deadline = Instant::now() + Duration::from_secs(5);
        while state
            .mobile
            .query_events(&MobileEventQuery {
                backend: Some("jdwp_art".to_string()),
                ..Default::default()
            })
            .is_empty()
            && Instant::now() < jdwp_deadline
        {
            std::thread::sleep(Duration::from_millis(150));
        }
        let jdwp_evs = state.mobile.query_events(&MobileEventQuery {
            backend: Some("jdwp_art".to_string()),
            limit: Some(10),
            ..Default::default()
        });
        let _ = state.mobile.detach_probe(&jdwp_probe.id);
        eprintln!("[AUDIT-D] Live unmodified com.android.settings JDWP captured {} events", jdwp_evs.len());
        if let Some(first) = jdwp_evs.first() {
            eprintln!("[AUDIT-D] sample: {} | {}", first.symbol, first.summary);
        }
        assert!(!jdwp_evs.is_empty(), "Expected live JDWP METHOD_ENTRY events from unmodified com.android.settings!");

        // === TEST E: Real continuous atrace streaming ===
        let atrace_spec = DeclarativeProbeSpec {
            device_id: device_id.clone(),
            app_id: None,
            pid: None,
            backend: ProbeBackendKind::AndroidTrace,
            probe_type: ProbeType::SystemTrace,
            class_filter: None,
            module_filter: None,
            capture_mode: None,
            symbols: Vec::new(),
            categories: vec!["binder_driver".to_string(), "dalvik".to_string()],
            return_override: None,
            max_bytes_per_event: 4096,
            rate_limit_per_sec: 100,
            capture_backtrace: false,
            correlate_with_proxy: false,
        };
        let atrace_probe = attach_probe(&state, &atrace_spec).expect("attach atrace");
        let at_deadline = Instant::now() + Duration::from_secs(6);
        while state
            .mobile
            .query_events(&MobileEventQuery {
                backend: Some("android_trace".to_string()),
                ..Default::default()
            })
            .is_empty()
            && Instant::now() < at_deadline
        {
            std::thread::sleep(Duration::from_millis(200));
        }
        let at_evs = state.mobile.query_events(&MobileEventQuery {
            backend: Some("android_trace".to_string()),
            limit: Some(10),
            ..Default::default()
        });
        let _ = state.mobile.detach_probe(&atrace_probe.id);
        eprintln!("[AUDIT-E] Live Android 15 atrace captured {} events", at_evs.len());
        if let Some(first) = at_evs.first() {
            eprintln!("[AUDIT-E] sample: {} | {}", first.symbol, first.summary);
        }
        assert!(!at_evs.is_empty(), "Expected live Android 15 atrace events!");

        state.proxy.stop_all();
    }
}
