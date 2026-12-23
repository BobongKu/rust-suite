//! Shared DTOs, traits, and strict validators for Rust Suite Mobile.
//!
//! Designed with extensible platform/backend enums (`MobilePlatform`, `ProbeBackendKind`)
//! so future runtimes (such as iOS `vphone`) can plug in without breaking Tauri commands,
//! MCP schemas, or UI types.

use serde::{Deserialize, Serialize};
use std::path::Path;

pub const MAX_BUFFERED_MOBILE_EVENTS: usize = 5_000;
pub const DEFAULT_PROBE_MAX_BYTES: usize = 4_096;
pub const MIN_PROBE_MAX_BYTES: usize = 64;
pub const MAX_PROBE_MAX_BYTES: usize = 65_536;
pub const DEFAULT_PROBE_RATE_LIMIT: u32 = 200;
pub const MIN_PROBE_RATE_LIMIT: u32 = 1;
pub const MAX_PROBE_RATE_LIMIT: u32 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobilePlatform {
    Android,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProbeBackendKind {
    #[default]
    Auto,
    EbpfUprobe,
    JdwpArt,
    LldbNative,
    AndroidTrace,
}

impl ProbeBackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProbeBackendKind::Auto => "auto",
            ProbeBackendKind::EbpfUprobe => "ebpf_uprobe",
            ProbeBackendKind::JdwpArt => "jdwp_art",
            ProbeBackendKind::LldbNative => "lldb_native",
            ProbeBackendKind::AndroidTrace => "android_trace",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeType {
    TlsPlaintext,
    NativeUprobe,
    ArtMethodTrace,
    ArtClassLoad,
    NativeBreakpoint,
    SystemTrace,
}

impl ProbeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProbeType::TlsPlaintext => "tls_plaintext",
            ProbeType::NativeUprobe => "native_uprobe",
            ProbeType::ArtMethodTrace => "art_method_trace",
            ProbeType::ArtClassLoad => "art_class_load",
            ProbeType::NativeBreakpoint => "native_breakpoint",
            ProbeType::SystemTrace => "system_trace",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatusState {
    Running,
    Stopped,
    Error,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidSdkStatusDto {
    pub adb_path: Option<String>,
    pub emulator_path: Option<String>,
    #[serde(default)]
    pub linux_kvm_missing: bool,
    pub avdmanager_path: Option<String>,
    #[serde(default)]
    pub sdkmanager_path: Option<String>,
    pub sdk_root: Option<String>,
    #[serde(default)]
    pub sdk_roots: Vec<String>,
    #[serde(default)]
    pub avd_home: String,
    pub lldb_path: Option<String>,
    pub ebpf_agent_dir: String,
    pub available_ebpf_agents: Vec<String>,
    #[serde(default)]
    pub java_available: bool,
    #[serde(default)]
    pub can_create_avd: bool,
    #[serde(default)]
    pub can_download_images: bool,
    #[serde(default)]
    pub can_setup_env: bool,
    #[serde(default)]
    pub installed_images_count: usize,
    pub ready: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileDeviceCapabilitiesDto {
    pub api_level: Option<u32>,
    pub abi: Option<String>,
    pub kernel_version: Option<String>,
    pub btf_available: bool,
    pub root_capable: bool,
    pub debuggable_build: bool,
    #[serde(default)]
    pub global_jdwp_enabled: bool,
    pub atrace_available: bool,
    pub supported_backends: Vec<ProbeBackendKind>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileDeviceDto {
    pub id: String,
    pub platform: MobilePlatform,
    pub name: String,
    pub serial: Option<String>,
    pub avd_name: Option<String>,
    pub state: String, // "running" | "stopped" | "booting" | "offline"
    pub is_emulator: bool,
    #[serde(default)]
    pub boot_completed: bool,
    #[serde(default)]
    pub device_kind: String, // "avd" | "physical"
    #[serde(default)]
    pub last_error: Option<String>,
    pub proxy_wired: bool,
    pub ca_installed: bool,
    #[serde(default)]
    pub capture_active: bool,
    pub capabilities: MobileDeviceCapabilitiesDto,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCapturePolicyDto {
    pub quic_fallback: bool,
    pub ipv6_tcp_block: bool,
}

impl Default for MobileCapturePolicyDto {
    fn default() -> Self {
        Self {
            quic_fallback: true,
            ipv6_tcp_block: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileFirewallStateDto {
    pub quic_fallback: String,   // "enabled" | "disabled" | "unsupported" | "unknown" | "error"
    pub ipv6_tcp_block: String,  // "enabled" | "disabled" | "unsupported" | "unknown" | "error"
    pub chain_installed: bool,
    pub verified: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCaTrustReportDto {
    pub system_installed: bool,
    pub apex_installed: bool,
    pub user_installed: bool,
    pub zygote_verified: bool,
    pub status: String, // "verified" | "partial" | "unsupported" | "failed"
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCaptureSessionDto {
    pub session_id: String,
    pub device_id: String,
    pub revision: u64,
    pub state: String, // "idle" | "starting" | "running" | "degraded" | "stopping" | "failed"
    #[serde(default)]
    pub tun_scope: Option<String>,
    pub ca_status: String,
    pub ebpf_status: String,
    pub pid_tracking_status: String,
    pub quic_fallback: bool,
    pub ipv6_tcp_block: bool,
    #[serde(default)]
    pub owned_probe_ids: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSnapshotDto {
    pub status: MobileStatusDto,
    pub devices: Vec<MobileDeviceDto>,
    pub probes: Vec<ActiveProbeDto>,
    #[serde(default)]
    pub capture_session: Option<MobileCaptureSessionDto>,
    #[serde(default)]
    pub firewall: Option<MobileFirewallStateDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSystemImageDto {
    pub id: String,
    pub api_level: u32,
    pub tag: String,
    pub tag_display: String,
    pub abi: String,
    #[serde(default)]
    pub revision: Option<String>,
    pub sdk_root: String,
    pub rel_path: String,
    pub host_compatible: bool,
    pub recommended_for_capture: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileHardwareProfileDto {
    pub id: String,
    pub name: String,
    pub manufacturer: String,
    pub width: u32,
    pub height: u32,
    pub density: u32,
    pub ram_mb: u32,
    pub data_partition_gb: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCreateAvdRequest {
    pub name: String,
    pub image_id: String,
    pub profile_id: String,
    #[serde(default)]
    pub ram_mb: Option<u32>,
    #[serde(default)]
    pub data_partition_gb: Option<u32>,
    #[serde(default)]
    pub cpu_cores: Option<u32>,
    #[serde(default)]
    pub launch_after_create: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCreateAvdResultDto {
    pub avd_name: String,
    pub device_id: String,
    pub avd_dir: String,
    pub sdk_root: String,
    pub image_rel_path: String,
    pub launched: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileStatusDto {
    pub sdk: AndroidSdkStatusDto,
    pub devices_count: usize,
    pub running_emulators: usize,
    pub active_probes: usize,
    pub buffered_events: usize,
    pub dropped_events: u64,
    pub proxy_port: Option<u16>,
    pub ca_pem_path: String,
    pub ca_subject_hash_old: Option<String>,
}

fn default_max_bytes() -> usize {
    DEFAULT_PROBE_MAX_BYTES
}

fn default_rate_limit() -> u32 {
    DEFAULT_PROBE_RATE_LIMIT
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclarativeProbeSpec {
    pub device_id: String,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub backend: ProbeBackendKind,
    pub probe_type: ProbeType,
    #[serde(default)]
    pub class_filter: Option<String>,
    #[serde(default)]
    pub module_filter: Option<String>,
    #[serde(default)]
    pub capture_mode: Option<String>, // "auto" | "hook" | "pcapng"
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub return_override: Option<String>,
    #[serde(default = "default_max_bytes")]
    pub max_bytes_per_event: usize,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_sec: u32,
    #[serde(default = "default_true")]
    pub capture_backtrace: bool,
    #[serde(default = "default_true")]
    pub correlate_with_proxy: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveProbeDto {
    pub id: String,
    pub device_id: String,
    pub app_id: Option<String>,
    pub pid: Option<u32>,
    pub backend: ProbeBackendKind,
    pub probe_type: ProbeType,
    pub state: ProbeStatusState,
    pub started_at: String,
    pub event_count: u64,
    pub dropped_count: u64,
    pub last_error: Option<String>,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeProbeEventDto {
    pub id: u64,
    pub timestamp_ms: i64,
    pub time: String,
    pub device_id: String,
    pub probe_id: String,
    pub backend: ProbeBackendKind,
    pub probe_type: ProbeType,
    pub app_id: Option<String>,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub symbol: String,
    pub direction: Option<String>, // "enter" | "exit" | "read" | "write" | "event"
    pub summary: String,
    pub args_json: Option<serde_json::Value>,
    pub payload_utf8: Option<String>,
    pub payload_hex: Option<String>,
    pub payload_bytes: usize,
    pub backtrace: Vec<String>,
    pub correlated_http_ids: Vec<u64>,
    pub correlated_tcp_ids: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileNetworkConfigReportDto {
    pub device_id: String,
    pub serial: String,
    pub proxy_port: Option<u16>,
    pub adb_reverse_ok: bool,
    pub global_proxy_set: bool,
    pub ca_pushed_path: Option<String>,
    pub ca_subject_hash_old: Option<String>,
    pub system_ca_installed: bool,
    #[serde(default)]
    pub ca_report: Option<MobileCaTrustReportDto>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileLaunchRequest {
    pub avd_name: String,
    #[serde(default)]
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub headless: bool,
    #[serde(default)]
    pub software_cpu: bool,
    #[serde(default)]
    pub writable_system: bool,
    #[serde(default)]
    pub wait_boot: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileLaunchResultDto {
    pub device_id: String,
    pub avd_name: String,
    pub pid: Option<u32>,
    pub serial: Option<String>,
    pub state: String,
    pub proxy_port: Option<u16>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileAppControlRequest {
    pub device_id: String,
    pub action: String, // "list_packages" | "list_processes" | "install" | "launch" | "stop"
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub apk_path: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileAppControlResultDto {
    pub device_id: String,
    pub action: String,
    pub ok: bool,
    pub message: String,
    pub items: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileScreenshotResultDto {
    pub device_id: String,
    pub mime_type: String,
    pub base64_data: String,
    pub byte_len: usize,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileLogEntryDto {
    pub raw: String,
    pub time: String,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub level: String,
    pub tag: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileUiInteractRequest {
    pub device_id: String,
    pub action: String, // "tap" | "swipe" | "text" | "keyevent" | "ui_dump"
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub x2: Option<i32>,
    #[serde(default)]
    pub y2: Option<i32>,
    #[serde(default)]
    pub duration_ms: Option<u32>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub keyevent: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileUiInteractResultDto {
    pub device_id: String,
    pub action: String,
    pub ok: bool,
    pub output: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSymbolItemDto {
    pub kind: String, // "class" | "method" | "module"
    pub owner: String,
    pub name: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSymbolsResultDto {
    pub device_id: String,
    pub source: String, // "jdwp" | "proc_maps"
    pub pid: Option<u32>,
    pub items: Vec<MobileSymbolItemDto>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileEventQuery {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub probe_id: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub correlated_http_id: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Extensible runtime abstraction for future mobile platforms (e.g. iOS `vphone`).
#[allow(dead_code)]
pub trait DeviceRuntimeProvider: Send + Sync {
    fn platform(&self) -> MobilePlatform;
    fn list_devices(&self) -> Result<Vec<MobileDeviceDto>, String>;
    fn launch(
        &self,
        req: &MobileLaunchRequest,
        proxy_port: Option<u16>,
    ) -> Result<MobileLaunchResultDto, String>;
    fn stop(&self, device_id: &str) -> Result<(), String>;
    fn configure_network(
        &self,
        device_id: &str,
        proxy_port: Option<u16>,
        ca_pem_path: &Path,
        install_system_ca: bool,
        clear_proxy: bool,
    ) -> Result<MobileNetworkConfigReportDto, String>;
    fn screenshot_png(&self, device_id: &str) -> Result<MobileScreenshotResultDto, String>;
}

pub const ALLOWED_ATRACE_CATEGORIES: &[&str] = &[
    "network",
    "binder_driver",
    "dalvik",
    "am",
    "ss",
    "wm",
    "view",
    "gfx",
    "input",
    "sched",
    "freq",
    "disk",
    "aidl",
    "memory",
];

pub const ALLOWED_KEYEVENTS: &[&str] = &[
    "KEYCODE_HOME",
    "KEYCODE_BACK",
    "KEYCODE_ENTER",
    "KEYCODE_DEL",
    "KEYCODE_TAB",
    "KEYCODE_MENU",
    "KEYCODE_APP_SWITCH",
    "KEYCODE_POWER",
    "KEYCODE_WAKEUP",
    "KEYCODE_SLEEP",
    "KEYCODE_VOLUME_UP",
    "KEYCODE_VOLUME_DOWN",
    "KEYCODE_DPAD_UP",
    "KEYCODE_DPAD_DOWN",
    "KEYCODE_DPAD_LEFT",
    "KEYCODE_DPAD_RIGHT",
    "KEYCODE_DPAD_CENTER",
    "HOME",
    "BACK",
    "ENTER",
    "DEL",
    "TAB",
    "MENU",
    "APP_SWITCH",
    "POWER",
];

fn has_shell_metachars(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            ';' | '|'
                | '&'
                | '$'
                | '`'
                | '\n'
                | '\r'
                | '('
                | ')'
                | '<'
                | '>'
                | '\''
                | '"'
                | '\\'
                | '\0'
        )
    })
}

pub fn validate_avd_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("AVD name must be 1..=128 characters.".to_string());
    }
    if trimmed.contains("..") || has_shell_metachars(trimmed) {
        return Err(format!("Invalid characters in AVD name '{}'.", trimmed));
    }
    #[cfg(windows)]
    {
        let stem = trimmed.split('.').next().unwrap_or_default().to_ascii_uppercase();
        if trimmed.ends_with('.')
            || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || matches!(stem.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9'])
        {
            return Err(format!("Invalid Windows AVD name '{trimmed}'."));
        }
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "AVD name '{}' may only contain ASCII letters, digits, '_', '-', and '.'.",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_adb_serial(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("ADB serial must be 1..=128 characters.".to_string());
    }
    if trimmed.contains("..") || has_shell_metachars(trimmed) {
        return Err(format!("Invalid characters in ADB serial '{}'.", trimmed));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!(
            "ADB serial '{}' contains unsupported characters.",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_package_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Package name must be 1..=256 characters.".to_string());
    }
    if trimmed.contains("..") || has_shell_metachars(trimmed) {
        return Err(format!("Invalid characters in package name '{}'.", trimmed));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':'))
        || !trimmed.contains('.')
    {
        return Err(format!(
            "Invalid Android package name '{}'. Expected dot-separated identifier (e.g. com.example.app).",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_symbol_or_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Symbol/pattern must be 1..=256 characters.".to_string());
    }
    if trimmed.contains("..") || has_shell_metachars(trimmed) || trimmed.contains(' ') {
        return Err(format!(
            "Invalid characters in symbol/pattern '{}'.",
            trimmed
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '*' | ':' | '/' | '$'))
    {
        return Err(format!(
            "Symbol/pattern '{}' contains unsupported characters.",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_log_tag(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Log tag must be 1..=128 characters.".to_string());
    }
    if has_shell_metachars(trimmed) {
        return Err(format!("Invalid characters in log tag '{}'.", trimmed));
    }
    Ok(trimmed.to_string())
}

pub fn validate_keyevent(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Keyevent cannot be empty.".to_string());
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let code: u32 = trimmed
            .parse()
            .map_err(|_| format!("Invalid numeric keyevent '{}'.", trimmed))?;
        if code > 400 {
            return Err(format!("Keyevent code {} out of range (0..=400).", code));
        }
        return Ok(trimmed.to_string());
    }
    let upper = trimmed.to_ascii_uppercase();
    if ALLOWED_KEYEVENTS.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(format!(
            "Unsupported keyevent '{}'. Allowed names: {} or numeric keycode 0..=400.",
            trimmed,
            ALLOWED_KEYEVENTS.join(", ")
        ))
    }
}

pub fn validate_atrace_category(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if ALLOWED_ATRACE_CATEGORIES.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(format!(
            "Unsupported atrace category '{}'. Allowed: {}.",
            raw,
            ALLOWED_ATRACE_CATEGORIES.join(", ")
        ))
    }
}

pub fn validate_safe_input_text(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 512 {
        return Err("Input text must be 1..=512 bytes.".to_string());
    }
    if has_shell_metachars(raw) {
        return Err("Input text contains disallowed shell metacharacters.".to_string());
    }
    Ok(raw.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JdwpReturnOverride {
    Bool(bool),
    Int(i32),
    Long(i64),
    Null,
    StringVal(String),
}

pub fn parse_return_override(raw: &str) -> Result<JdwpReturnOverride, String> {
    if let Some(s) = raw.strip_prefix("string:") {
        if s.len() > 1024 {
            return Err("returnOverride string value exceeds 1024 bytes.".to_string());
        }
        return Ok(JdwpReturnOverride::StringVal(s.to_string()));
    }
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("false") {
        return Ok(JdwpReturnOverride::Bool(false));
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return Ok(JdwpReturnOverride::Bool(true));
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Ok(JdwpReturnOverride::Null);
    }
    if let Some(v) = trimmed.strip_prefix("int:") {
        let parsed = v
            .trim()
            .parse::<i32>()
            .map_err(|_| format!("Invalid int returnOverride '{}'.", raw))?;
        return Ok(JdwpReturnOverride::Int(parsed));
    }
    if let Some(v) = trimmed.strip_prefix("long:") {
        let parsed = v
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("Invalid long returnOverride '{}'.", raw))?;
        return Ok(JdwpReturnOverride::Long(parsed));
    }
    Err(format!(
        "Unsupported returnOverride '{}'. Expected false | true | int:<i32> | long:<i64> | null | string:<text>.",
        raw
    ))
}

pub fn validate_probe_spec(spec: &DeclarativeProbeSpec) -> Result<DeclarativeProbeSpec, String> {
    let mut out = spec.clone();
    out.device_id = out.device_id.trim().to_string();
    if out.device_id.is_empty() || has_shell_metachars(&out.device_id) || out.device_id.contains("..") {
        return Err(format!("Invalid deviceId '{}'.", spec.device_id));
    }

    if out.pid == Some(0) {
        return Err("PID must be a positive integer (>= 1).".to_string());
    }

    if out.backend != ProbeBackendKind::Auto {
        let compatible = matches!(
            (out.backend, out.probe_type),
            (ProbeBackendKind::EbpfUprobe, ProbeType::TlsPlaintext | ProbeType::NativeUprobe)
                | (ProbeBackendKind::JdwpArt, ProbeType::ArtMethodTrace | ProbeType::ArtClassLoad)
                | (ProbeBackendKind::LldbNative, ProbeType::NativeBreakpoint)
                | (ProbeBackendKind::AndroidTrace, ProbeType::SystemTrace)
        );
        if !compatible {
            return Err(format!(
                "Backend '{}' is incompatible with probeType '{}'.",
                out.backend.as_str(),
                out.probe_type.as_str()
            ));
        }
    }

    if let Some(ref pkg) = out.app_id {
        let trimmed = pkg.trim();
        if trimmed.is_empty() {
            out.app_id = None;
        } else {
            out.app_id = Some(validate_package_name(trimmed)?);
        }
    }

    if let Some(ref cls) = out.class_filter {
        let trimmed = cls.trim();
        if trimmed.is_empty() {
            out.class_filter = None;
        } else {
            out.class_filter = Some(validate_symbol_or_pattern(trimmed)?);
        }
    }

    if let Some(ref module) = out.module_filter {
        let trimmed = module.trim();
        if trimmed.is_empty() {
            out.module_filter = None;
        } else if trimmed.eq_ignore_ascii_case("auto") {
            out.module_filter = Some("auto".to_string());
        } else {
            let safe = validate_symbol_or_pattern(trimmed)?;
            if safe.contains('/') {
                const ALLOWED_PREFIXES: &[&str] = &[
                    "/apex/",
                    "/system/",
                    "/vendor/",
                    "/product/",
                    "/data/app/",
                    "/data/local/tmp/",
                ];
                if !ALLOWED_PREFIXES.iter().any(|p| safe.starts_with(p)) || !safe.ends_with(".so") {
                    return Err(format!(
                        "moduleFilter path '{}' must start with an allowlisted Android library directory and end with .so.",
                        trimmed
                    ));
                }
            }
            out.module_filter = Some(safe);
        }
    }

    if let Some(ref mode) = out.capture_mode {
        let lower = mode.trim().to_ascii_lowercase();
        if lower.is_empty() {
            out.capture_mode = None;
        } else if matches!(lower.as_str(), "auto" | "hook" | "pcapng") {
            out.capture_mode = Some(lower);
        } else {
            return Err(format!(
                "Unsupported captureMode '{}'. Expected auto | hook | pcapng.",
                mode
            ));
        }
    }

    let mut clean_symbols = Vec::with_capacity(out.symbols.len());
    for sym in &out.symbols {
        let trimmed = sym.trim();
        if !trimmed.is_empty() {
            clean_symbols.push(validate_symbol_or_pattern(trimmed)?);
        }
    }
    if clean_symbols.len() > 64 {
        return Err("Too many symbols in probe spec (max 64).".to_string());
    }
    out.symbols = clean_symbols;

    let mut clean_cats = Vec::with_capacity(out.categories.len());
    for cat in &out.categories {
        let trimmed = cat.trim();
        if !trimmed.is_empty() {
            clean_cats.push(validate_atrace_category(trimmed)?);
        }
    }
    out.categories = clean_cats;

    if let Some(ref raw_ov) = out.return_override {
        let check_trimmed = raw_ov.trim();
        if check_trimmed.is_empty() && !raw_ov.starts_with("string:") {
            out.return_override = None;
        } else {
            if out.backend != ProbeBackendKind::JdwpArt {
                return Err(
                    "returnOverride is only supported when backend='jdwp_art'.".to_string(),
                );
            }
            if out.class_filter.is_none() || out.symbols.is_empty() {
                return Err(
                    "returnOverride requires both 'classFilter' and non-empty 'symbols' to avoid VM-wide overrides."
                        .to_string(),
                );
            }
            let _ = parse_return_override(raw_ov)?;
            out.return_override = Some(if raw_ov.starts_with("string:") {
                raw_ov.clone()
            } else {
                check_trimmed.to_string()
            });
        }
    }

    out.max_bytes_per_event = out
        .max_bytes_per_event
        .clamp(MIN_PROBE_MAX_BYTES, MAX_PROBE_MAX_BYTES);
    out.rate_limit_per_sec = out
        .rate_limit_per_sec
        .clamp(MIN_PROBE_RATE_LIMIT, MAX_PROBE_RATE_LIMIT);

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_avd_serial_and_package_names() {
        assert_eq!(validate_avd_name("Pixel_8_API_35").unwrap(), "Pixel_8_API_35");
        assert!(validate_avd_name("bad;rm -rf /").is_err());
        assert!(validate_avd_name("../escape").is_err());
        assert!(validate_avd_name("").is_err());
        #[cfg(windows)]
        for name in ["CON", "nul", "COM1.test", "LPT9", "Pixel."] {
            assert!(validate_avd_name(name).is_err());
        }

        assert_eq!(validate_adb_serial("emulator-5554").unwrap(), "emulator-5554");
        assert_eq!(validate_adb_serial("127.0.0.1:5555").unwrap(), "127.0.0.1:5555");
        assert!(validate_adb_serial("emu;id").is_err());
        assert!(validate_adb_serial("a$(whoami)").is_err());

        assert_eq!(
            validate_package_name("com.example.demo_app").unwrap(),
            "com.example.demo_app"
        );
        assert!(validate_package_name("notapackage").is_err());
        assert!(validate_package_name("com.example.app;id").is_err());
        assert!(validate_package_name("com.example..app").is_err());
    }

    #[test]
    fn validates_and_clamps_declarative_probe_spec() {
        let spec = DeclarativeProbeSpec {
            device_id: "adb:emulator-5554".to_string(),
            app_id: Some("com.example.app".to_string()),
            pid: Some(1234),
            backend: ProbeBackendKind::Auto,
            probe_type: ProbeType::TlsPlaintext,
            class_filter: Some("com.example.*".to_string()),
            module_filter: Some("libssl.so".to_string()),
            capture_mode: None,
            symbols: vec!["SSL_read".to_string(), "SSL_write".to_string()],
            categories: vec!["network".to_string(), "binder_driver".to_string()],
            return_override: None,
            max_bytes_per_event: 999_999,
            rate_limit_per_sec: 999_999,
            capture_backtrace: true,
            correlate_with_proxy: true,
        };
        let valid = validate_probe_spec(&spec).unwrap();
        assert_eq!(valid.max_bytes_per_event, MAX_PROBE_MAX_BYTES);
        assert_eq!(valid.rate_limit_per_sec, MAX_PROBE_RATE_LIMIT);

        let mut bad_sym = spec.clone();
        bad_sym.symbols = vec!["SSL_read;cat /etc/passwd".to_string()];
        assert!(validate_probe_spec(&bad_sym).is_err());

        let mut bad_mod = spec.clone();
        bad_mod.module_filter = Some("/etc/passwd".to_string());
        assert!(validate_probe_spec(&bad_mod).is_err());

        let mut allowed_apex = spec.clone();
        allowed_apex.module_filter = Some("/apex/com.android.conscrypt/lib64/libssl.so".to_string());
        assert!(validate_probe_spec(&allowed_apex).is_ok());

        let mut bad_mode = spec.clone();
        bad_mode.capture_mode = Some("invalid".to_string());
        assert!(validate_probe_spec(&bad_mode).is_err());

        let mut bad_cat = spec.clone();
        bad_cat.categories = vec!["invalid_cat".to_string()];
        assert!(validate_probe_spec(&bad_cat).is_err());

        let mut zero_pid = spec.clone();
        zero_pid.pid = Some(0);
        assert!(validate_probe_spec(&zero_pid).is_err());

        let mut incompatible = spec.clone();
        incompatible.backend = ProbeBackendKind::JdwpArt;
        incompatible.probe_type = ProbeType::TlsPlaintext;
        assert!(validate_probe_spec(&incompatible).is_err());

        let mut compat_ebpf = spec.clone();
        compat_ebpf.backend = ProbeBackendKind::EbpfUprobe;
        compat_ebpf.probe_type = ProbeType::TlsPlaintext;
        assert!(validate_probe_spec(&compat_ebpf).is_ok());
    }
}
