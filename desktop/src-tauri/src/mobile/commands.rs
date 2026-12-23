//! Tauri IPC commands for Android mobile emulation and Non-Frida probes.

use super::types::{
    ActiveProbeDto, DeclarativeProbeSpec, MobileAppControlRequest, MobileAppControlResultDto,
    MobileCaptureSessionDto, MobileCreateAvdRequest, MobileCreateAvdResultDto, MobileDeviceDto,
    MobileEventQuery, MobileFirewallStateDto, MobileHardwareProfileDto, MobileLaunchRequest,
    MobileLaunchResultDto, MobileLogEntryDto, MobileNetworkConfigReportDto,
    MobileScreenshotResultDto, MobileSnapshotDto, MobileStatusDto, MobileSymbolsResultDto,
    MobileSystemImageDto, MobileUiInteractRequest, MobileUiInteractResultDto,
    RuntimeProbeEventDto,
};
use crate::AppState;
use super::android::env::{self, EnvInstallResult, EnvProgress, EnvSetupPlan};
use super::android::images::{self, Catalog, Progress};
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub async fn mobile_status(state: State<'_, Arc<AppState>>) -> Result<MobileStatusDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::get_status(&st))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_list_devices(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<MobileDeviceDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::list_devices(&st))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_launch_emulator(
    state: State<'_, Arc<AppState>>,
    req: MobileLaunchRequest,
) -> Result<MobileLaunchResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::launch_emulator(&st, &req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_stop_emulator(
    state: State<'_, Arc<AppState>>,
    device_id: String,
) -> Result<(), String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::stop_emulator(&st, &device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_configure_network(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    proxy_port: Option<u16>,
    install_system_ca: bool,
    clear_proxy: bool,
) -> Result<MobileNetworkConfigReportDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::configure_network(&st, &device_id, proxy_port, install_system_ca, clear_proxy)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_app_control(
    state: State<'_, Arc<AppState>>,
    req: MobileAppControlRequest,
) -> Result<MobileAppControlResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::app_control(&st, &req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_screenshot(
    state: State<'_, Arc<AppState>>,
    device_id: String,
) -> Result<MobileScreenshotResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::screenshot_png(&st, &device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_read_logs(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    app_id: Option<String>,
    pid: Option<u32>,
    tag: Option<String>,
    min_level: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<MobileLogEntryDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::read_logs(
            &st,
            &device_id,
            app_id.as_deref(),
            pid,
            tag.as_deref(),
            min_level.as_deref(),
            limit,
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_ui_interact(
    state: State<'_, Arc<AppState>>,
    req: MobileUiInteractRequest,
) -> Result<MobileUiInteractResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::ui_interact(&st, &req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_list_symbols(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    app_id: Option<String>,
    pid: Option<u32>,
    filter: Option<String>,
    source: Option<String>,
    limit: Option<usize>,
) -> Result<MobileSymbolsResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::list_symbols(
            &st,
            &device_id,
            app_id.as_deref(),
            pid,
            filter.as_deref(),
            source.as_deref(),
            limit,
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn mobile_list_probes(state: State<'_, Arc<AppState>>) -> Vec<ActiveProbeDto> {
    state.mobile.list_probes()
}

#[tauri::command]
pub async fn mobile_attach_probe(
    state: State<'_, Arc<AppState>>,
    spec: DeclarativeProbeSpec,
) -> Result<ActiveProbeDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::attach_probe(&st, &spec))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_detach_probe(
    state: State<'_, Arc<AppState>>,
    probe_id: String,
) -> Result<ActiveProbeDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.mobile.detach_probe(&probe_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn mobile_query_events(
    state: State<'_, Arc<AppState>>,
    query: MobileEventQuery,
) -> Vec<RuntimeProbeEventDto> {
    state.mobile.query_events(&query)
}

#[tauri::command]
pub fn mobile_clear_events(state: State<'_, Arc<AppState>>) -> usize {
    state.mobile.clear_events()
}

#[tauri::command]
pub async fn mobile_set_capture_active(
    state: State<'_, Arc<AppState>>,
    device_id: Option<String>,
    active: bool,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::set_capture_active(&st, device_id.as_deref(), active)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_set_quic_fallback(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    enabled: bool,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::set_quic_fallback(&st, &device_id, enabled)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_list_processes(
    state: State<'_, Arc<AppState>>,
    device_id: String,
) -> Result<Vec<crate::process_tree::RunningProcessDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::list_device_processes(&st, &device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_get_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<MobileSnapshotDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::get_snapshot(&st))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_start_capture(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    quic_fallback: Option<bool>,
    ipv6_tcp_block: Option<bool>,
) -> Result<MobileCaptureSessionDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::start_managed_capture(&st, &device_id, quic_fallback, ipv6_tcp_block)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_stop_capture(
    state: State<'_, Arc<AppState>>,
    device_id: Option<String>,
) -> Result<Option<MobileCaptureSessionDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::stop_managed_capture(&st, device_id.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_set_firewall_policy(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    quic_fallback: bool,
    ipv6_tcp_block: bool,
) -> Result<MobileFirewallStateDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::set_firewall_policy(&st, &device_id, quic_fallback, ipv6_tcp_block)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn mobile_remove_probe(
    state: State<'_, Arc<AppState>>,
    probe_id: String,
) -> Result<(), String> {
    state.mobile.remove_probe(&probe_id)
}

#[tauri::command]
pub async fn mobile_list_system_images() -> Result<Vec<MobileSystemImageDto>, String> {
    tauri::async_runtime::spawn_blocking(super::android::avd::list_installed_system_images)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_list_downloadable_images() -> Result<Catalog, String> {
    tauri::async_runtime::spawn_blocking(images::catalog)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_install_system_image(
    state: State<'_, Arc<AppState>>,
    request_id: String,
    package_id: String,
    sdk_root: String,
    progress: tauri::ipc::Channel<Progress>,
) -> Result<Option<MobileSystemImageDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.mobile.image_installer.install(request_id, &package_id, &sdk_root, |update| {
            progress.send(update).map_err(|e| e.to_string())
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn mobile_image_install_action(
    state: State<'_, Arc<AppState>>,
    request_id: String,
    license: Option<String>,
) -> Result<(), String> {
    state.mobile.image_installer.action(&request_id, license)
}

#[tauri::command]
pub async fn mobile_inspect_env_plan() -> Result<EnvSetupPlan, String> {
    tauri::async_runtime::spawn_blocking(env::inspect_plan)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_install_android_env(
    state: State<'_, Arc<AppState>>,
    request_id: String,
    sdk_root: String,
    progress: tauri::ipc::Channel<EnvProgress>,
) -> Result<Option<EnvInstallResult>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.mobile
            .env_installer
            .install(request_id, &sdk_root, |update| {
                progress.send(update).map_err(|e| e.to_string())
            })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn mobile_env_install_action(
    state: State<'_, Arc<AppState>>,
    request_id: String,
    license: Option<String>,
) -> Result<(), String> {
    state.mobile.env_installer.action(&request_id, license)
}

#[tauri::command]
pub fn mobile_list_hardware_profiles() -> Vec<MobileHardwareProfileDto> {
    super::android::avd::list_hardware_profiles()
}

#[tauri::command]
pub async fn mobile_create_avd(
    state: State<'_, Arc<AppState>>,
    req: MobileCreateAvdRequest,
) -> Result<MobileCreateAvdResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::create_avd(&st, &req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_delete_avd(
    state: State<'_, Arc<AppState>>,
    avd_name: String,
) -> Result<(), String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::delete_avd(&st, &avd_name))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn mobile_clear_logs(
    state: State<'_, Arc<AppState>>,
    device_id: String,
) -> Result<(), String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || super::clear_device_logs(&st, &device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub async fn mobile_pick_apk_file(window: tauri::Window) -> Result<Option<String>, String> {
    // GTK objects must stay on the UI thread. Await the response without blocking IPC.
    let (send, mut receive) = tauri::async_runtime::channel(1);
    let parent = window.clone();
    window
        .run_on_main_thread(move || {
            gtk::glib::MainContext::default().spawn_local(async move {
                let _ = send.send(pick_linux_apk(&parent).await).await;
            });
        })
        .map_err(|e| e.to_string())?;
    receive.recv().await.ok_or("APK picker closed unexpectedly.")?
}

#[cfg(target_os = "linux")]
async fn pick_linux_apk(window: &tauri::Window) -> Result<Option<String>, String> {
    use gtk::prelude::*;

    let parent = window.gtk_window().map_err(|e| e.to_string())?;
    let dialog = gtk::FileChooserNative::new(
        Some("Select Android APK"),
        Some(&parent),
        gtk::FileChooserAction::Open,
        None,
        None,
    );
    let filter = gtk::FileFilter::new();
    filter.set_name(Some("Android Package (*.apk)"));
    filter.add_pattern("*.[aA][pP][kK]");
    dialog.add_filter(filter);
    dialog.set_modal(true);
    if dialog.run_future().await != gtk::ResponseType::Accept {
        return Ok(None);
    }
    dialog
        .filename()
        .and_then(|p| p.into_os_string().into_string().ok())
        .map(Some)
        .ok_or_else(|| "Select a local APK with a UTF-8 path.".to_string())
}

#[cfg(not(target_os = "linux"))]
#[tauri::command]
pub async fn mobile_pick_apk_file() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(pick_apk_file_blocking)
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(not(target_os = "linux"))]
fn pick_apk_file_blocking() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "POSIX path of (choose file with prompt \"Select Android APK\" of type {\"apk\"})",
            ])
            .output()
            .map_err(|e| format!("Failed to open file picker: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("-128") || err.to_lowercase().contains("cancel") {
                return Ok(None);
            }
            return Err(err.trim().to_string());
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if chosen.is_empty() { None } else { Some(chosen) });
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-STA",
                "-Command",
                "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Title='Select Android APK'; $d.Filter='Android Package (*.apk)|*.apk|All files (*.*)|*.*'; if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){[Console]::Write($d.FileName)}",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to open file picker: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if chosen.is_empty() { None } else { Some(chosen) });
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Ok(None)
    }
}

#[tauri::command]
pub async fn mobile_resolve_process_tree(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    root_pid: u32,
    include_children: bool,
) -> Result<crate::process_tree::ProcessTreeSnapshotDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        super::resolve_device_process_tree(&st, &device_id, root_pid, include_children)
    })
    .await
    .map_err(|e| e.to_string())?
}
