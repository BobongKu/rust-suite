#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone, Utc};
use encoding_rs::Encoding;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha224, Sha256, Sha384, Sha512};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tauri::{AppHandle, Emitter, Manager, State};

use rustsuite_core::comparer::diff::{Diff, Kind as DiffKind};
use rustsuite_core::core::alert::Alert;
use rustsuite_core::core::http_client::{self, HttpClient, Options as HttpOptions};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::network_config;
use rustsuite_core::core::scope::Rule as ScopeRule;
use rustsuite_core::core::suite_context::{AlertListener, SuiteContext};
use rustsuite_core::core::upstream_proxy::Type as UpstreamProxyType;
use rustsuite_core::core::web_socket_message::{Direction as WsDirection, Op as WsOp, WebSocketMessage};
use rustsuite_core::core::web_socket_store::Listener as WsListener;
use rustsuite_core::decoder::transforms;
use rustsuite_core::intruder::sqli::sql_catalogue::SqlCatalogue;
use rustsuite_core::oast::collaborator::Listener as OastListener;
use rustsuite_core::oast::interaction::Interaction;
use rustsuite_core::organizer::organizer_item::OrganizerItem;
use rustsuite_core::proxy::browser_flags::BrowserFlags;
use rustsuite_core::proxy::certificate_authority::{CertificateAuthority, Pair as CaPair};
use rustsuite_core::proxy::embedded_browser::EmbeddedBrowser;
use rustsuite_core::proxy::intercept_queue::{Action as InterceptAction, Pending, Presenter};
use rustsuite_core::proxy::local_addresses::LocalAddresses;
use rustsuite_core::proxy::match_replace_rule::MatchReplaceRule;
use rustsuite_core::proxy::proxy_listener::{Bind as ListenerBind, Cert as ListenerCert, ProxyListener};
use rustsuite_core::proxy::proxy_rule::ProxyRule;
use rustsuite_core::proxy::proxy_server::{Observer as ProxyObserver, ProxyServer};
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

mod ai_clients;
mod attack_surface;
mod browser_cdp;
mod browser_home;
mod mcp;
mod platform_proxy;
mod project;
mod project_db;
mod protocols;
mod tcp_codec;
mod tcp_proxy;
mod tun_capture;

type HmacSha224 = Hmac<Sha224>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

// ---- Shared App State ----

struct AppState {
    ctx: SuiteContext,
    proxy: Arc<ProxyServer>,
    next_id: AtomicU64,
    entry_index: Mutex<Vec<(u64, LogEntry)>>,
    ws_index: Mutex<Vec<(u64, WebSocketMessage)>>,
    pending_index: Mutex<Vec<(u64, Arc<Pending>)>>,
    organizer_index: Mutex<Vec<(u64, Arc<OrganizerItem>)>>,
    active_attacks: Mutex<HashMap<u64, Arc<AtomicBool>>>,
    logging_enabled: AtomicBool,
    highlights: RwLock<HashMap<u64, Option<String>>>,
    deleted_ids: RwLock<HashSet<u64>>,
    tls_passthrough: RwLock<Vec<TlsPassthroughRuleDto>>,
    tls_passthrough_auto_add: AtomicBool,
    logger_config: RwLock<LoggerConfigDto>,
    listener_ids: Mutex<Vec<u64>>,
    listener_meta: RwLock<HashMap<u64, ProxyListenerMetaDto>>,
    organizer_collections: RwLock<Vec<String>>,
    organizer_item_collection: RwLock<HashMap<u64, String>>,
    sni_override_lock: Mutex<()>,
    browser_noise_enabled: AtomicBool,
    browser_noise_hosts: RwLock<Vec<String>>,
    browser_start_url: RwLock<String>,
    browser_cdp: Arc<browser_cdp::BrowserCdpState>,
    suppressed_noise_count: AtomicU64,
    project: RwLock<project::ProjectSessionState>,
    project_db: Arc<project_db::ProjectDbManager>,
    workspace_state: RwLock<serde_json::Value>,
    mcp: Arc<mcp::McpManager>,
    tcp: Arc<tcp_proxy::TcpProxyManager>,
    attack_surface: Arc<attack_surface::AttackSurfaceManager>,
    tun: Arc<tun_capture::TunManager>,
}

fn default_true() -> bool {
    true
}

fn default_memory_limit_mb() -> u32 {
    100
}

fn default_max_kb() -> u32 {
    1024
}

fn default_logger_tools() -> Vec<String> {
    vec![
        "Target".to_string(),
        "Proxy".to_string(),
        "Intruder".to_string(),
        "Repeater".to_string(),
        "Sequencer".to_string(),
        "Extensions".to_string(),
    ]
}

fn default_mime_types() -> Vec<String> {
    vec![
        "HTML".to_string(),
        "Script".to_string(),
        "XML".to_string(),
        "CSS".to_string(),
        "Other text".to_string(),
        "Images".to_string(),
        "Flash".to_string(),
        "Other binary".to_string(),
    ]
}

fn default_status_classes() -> Vec<String> {
    vec![
        "2xx".to_string(),
        "3xx".to_string(),
        "4xx".to_string(),
        "5xx".to_string(),
    ]
}

fn default_follow_redirects() -> String {
    "never".to_string()
}

fn default_extract_max_len() -> usize {
    100
}

fn deserialize_string_or_port<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(s)) => Ok(s),
        Some(serde_json::Value::Number(n)) => Ok(n.to_string()),
        Some(other) => Ok(other.to_string()),
    }
}

// ---- Wire DTOs matching desktop/web/src/bridge/types.ts ----

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpEntryDto {
    id: u64,
    tool: String,
    host: String,
    port: i32,
    secure: bool,
    method: String,
    url: String,
    path: String,
    query: String,
    has_params: bool,
    param_count: usize,
    edited: bool,
    status_code: i32,
    length: i32,
    mime_type: String,
    extension: String,
    title: String,
    notes: String,
    tls: String,
    ip: String,
    time: String,
    listener_port: u16,
    client_pid: Option<u32>,
    client_process: Option<String>,
    response_time_ms: i64,
    start_response_ms: u64,
    protocol: String,
    in_scope: bool,
    detected_charset: String,
    highlight: Option<String>,
    original_request_raw: Option<String>,
    cookies: String,
    request_raw: String,
    response_raw: String,
    request_truncated: bool,
    response_truncated: bool,
    request_total_bytes: usize,
    response_total_bytes: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpEntryDetailDto {
    id: u64,
    detected_charset: String,
    protocol: String,
    original_request_raw: Option<String>,
    request_raw: String,
    response_raw: String,
    request_truncated: bool,
    response_truncated: bool,
    request_total_bytes: usize,
    response_total_bytes: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct WsFrameDto {
    id: u64,
    connection_id: i32,
    host: String,
    url: String,
    direction: String,
    opcode: String,
    length: usize,
    edited: bool,
    time: String,
    payload: String,
    preview: String,
    notes: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct InterceptItemDto {
    id: u64,
    held_at: String,
    kind: String,
    direction: String,
    method: String,
    host: String,
    port: i32,
    secure: bool,
    url: String,
    status_code: i32,
    length: usize,
    raw: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MatchReplaceRuleDto {
    id: String,
    enabled: bool,
    scope: String,
    item: String,
    name: String,
    #[serde(rename = "match")]
    match_pat: String,
    replace: String,
    rule_type: String,
    comment: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyRuleDto {
    id: String,
    enabled: bool,
    boolean_op: String,
    match_item: String,
    relationship: String,
    condition: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyListenerMetaDto {
    id: u64,
    #[serde(default)]
    redirect_host: String,
    #[serde(default)]
    redirect_port: u16,
    #[serde(default)]
    force_tls: bool,
    #[serde(default)]
    invisible: bool,
    #[serde(default = "default_cert_mode")]
    cert_mode: String,
    #[serde(default)]
    cert_hostname: String,
    #[serde(default)]
    cert_file: String,
    #[serde(default)]
    tls_protocols: Vec<String>,
}

fn default_cert_mode() -> String {
    "per_host".to_string()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyListenerUpdateDto {
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    bind_mode: Option<String>,
    #[serde(default)]
    bind_address: Option<String>,
    #[serde(default)]
    redirect_host: Option<String>,
    #[serde(default)]
    redirect_port: Option<u16>,
    #[serde(default)]
    force_tls: Option<bool>,
    #[serde(default)]
    invisible: Option<bool>,
    #[serde(default)]
    cert_mode: Option<String>,
    #[serde(default)]
    cert_hostname: Option<String>,
    #[serde(default)]
    cert_file: Option<String>,
    #[serde(default)]
    cert_password: Option<String>,
    #[serde(default)]
    tls_protocols: Option<Vec<String>>,
    #[serde(default)]
    http2: Option<bool>,
    #[serde(default)]
    running: Option<bool>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyListenerDto {
    id: u64,
    index: usize,
    running: bool,
    bind: String,
    bind_mode: String,
    bind_address: String,
    port: i32,
    interface_label: String,
    http2: bool,
    redirect_host: String,
    redirect_port: u16,
    force_tls: bool,
    invisible: bool,
    cert_mode: String,
    cert_hostname: String,
    cert_file: String,
    tls_protocols: Vec<String>,
    redirect_label: String,
    cert_label: String,
    tls_label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlsPassthroughRuleDto {
    #[serde(default)]
    id: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    host: String,
    #[serde(default, deserialize_with = "deserialize_string_or_port")]
    port: String,
    #[serde(default)]
    comment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlsPassthroughConfigDto {
    rules: Vec<TlsPassthroughRuleDto>,
    auto_add: bool,
}

fn default_logger_enabled() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoggerConfigDto {
    #[serde(default = "default_logger_enabled")]
    enabled: bool,
    #[serde(default = "default_memory_limit_mb")]
    memory_limit_mb: u32,
    #[serde(default = "default_max_kb")]
    max_request_kb: u32,
    #[serde(default = "default_max_kb")]
    max_response_kb: u32,
    #[serde(default = "default_logger_tools")]
    tools: Vec<String>,
    #[serde(default)]
    ignore_session_handling: bool,
    #[serde(default)]
    in_scope_only: bool,
    #[serde(default)]
    discard_no_response: bool,
    #[serde(default)]
    parameterized_only: bool,
    #[serde(default = "default_mime_types")]
    mime_types: Vec<String>,
    #[serde(default = "default_status_classes")]
    status_classes: Vec<String>,
    #[serde(default)]
    search_term: String,
    #[serde(default)]
    search_regex: bool,
    #[serde(default)]
    search_case: bool,
    #[serde(default)]
    search_negative: bool,
}

impl Default for LoggerConfigDto {
    fn default() -> Self {
        Self {
            enabled: true,
            memory_limit_mb: default_memory_limit_mb(),
            max_request_kb: default_max_kb(),
            max_response_kb: default_max_kb(),
            tools: default_logger_tools(),
            ignore_session_handling: false,
            in_scope_only: false,
            discard_no_response: false,
            parameterized_only: false,
            mime_types: default_mime_types(),
            status_classes: default_status_classes(),
            search_term: String::new(),
            search_regex: false,
            search_case: false,
            search_negative: false,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyOptionsDto {
    intercept_requests: bool,
    intercept_responses: bool,
    fix_request_newlines: bool,
    update_content_length_requests: bool,
    update_content_length_responses: bool,
    unpack_gzip: bool,
    unpack_requests: bool,
    unhide_hidden_fields: bool,
    highlight_unhidden: bool,
    enable_disabled_fields: bool,
    remove_length_limits: bool,
    remove_js_validation: bool,
    remove_all_java_script: bool,
    remove_object_tags: bool,
    https_links_to_http: bool,
    remove_secure_flag: bool,
    strip_security_headers: bool,
    http10: bool,
    http10_responses: bool,
    close_requests: bool,
    close_responses: bool,
    strip_proxy_headers: bool,
    remove_unsupported_encodings: bool,
    strip_ws_extensions: bool,
    disable_web_interface: bool,
    suppress_errors: bool,
    dont_log: bool,
    log_out_of_scope: bool,
    match_replace_in_scope_only: bool,
    ws_match_replace_in_scope_only: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserNoiseConfigDto {
    enabled: bool,
    start_url: String,
    hosts: Vec<String>,
    default_hosts: Vec<String>,
    suppressed_count: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeRuleDto {
    id: String,
    enabled: bool,
    kind: String,
    prefix: String,
    include_subdomains: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RepeaterSendOptionsDto {
    #[serde(default = "default_true")]
    update_content_length: bool,
    #[serde(default = "default_true")]
    unpack_compressed: bool,
    #[serde(default = "default_follow_redirects")]
    follow_redirects: String,
    #[serde(default = "default_true")]
    process_cookies: bool,
    #[serde(default)]
    enforce_protocol: bool,
    #[serde(default = "default_true")]
    normalize_crlf: bool,
    #[serde(default)]
    reuse_h1: bool,
    #[serde(default = "default_true")]
    reuse_h2: bool,
    #[serde(default = "default_true")]
    strip_connection_h2: bool,
    #[serde(default)]
    alpn_override: bool,
    #[serde(default)]
    sni_override: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RepeaterSendRequest {
    host: String,
    port: i32,
    secure: bool,
    http2: bool,
    raw_request: String,
    follow_redirects: Option<bool>,
    redirect_mode: Option<String>,
    cookies_in_redirects: Option<bool>,
    mode_across_hosts: Option<bool>,
    update_content_length: Option<bool>,
    unpack_gzip: Option<bool>,
    normalize_line_endings: Option<bool>,
    keep_alive: Option<bool>,
    h2_strip_connection: Option<bool>,
    request_charset: Option<String>,
    #[serde(default)]
    options: Option<RepeaterSendOptionsDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RepeaterSendResponse {
    status_code: i32,
    length: usize,
    response_bytes: usize,
    elapsed_ms: i64,
    protocol: String,
    detected_charset: String,
    raw_response: String,
    raw_response_base64: String,
    error: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpstreamProxyRuleDto {
    enabled: bool,
    proxy_type: String,
    host_pattern: String,
    proxy_host: String,
    proxy_port: i32,
    username: String,
    password: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkOptionsDto {
    connect_timeout_sec: i32,
    read_timeout_sec: i32,
    keep_alive: bool,
    upstream_proxies: Vec<UpstreamProxyRuleDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemFontsDto {
    ui: Vec<String>,
    mono: Vec<String>,
    all: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecodedMessageDto {
    text: String,
    charset: String,
    total_bytes: usize,
    truncated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunScriptRequest {
    host: String,
    port: i32,
    secure: bool,
    request_raw: String,
    response_raw: Option<String>,
    script: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunScriptResponse {
    status: String,
    log: Vec<String>,
    error: Option<String>,
    millis: i64,
    new_request: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PayloadPresetDto {
    name: String,
    items: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayloadProcessingRuleDto {
    #[serde(default = "default_true")]
    enabled: bool,
    rule_type: String,
    #[serde(default)]
    param1: String,
    #[serde(default)]
    param2: String,
    #[serde(default)]
    is_regex: bool,
    #[serde(default)]
    case_sensitive: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrepMatchRuleDto {
    #[serde(default = "default_true")]
    enabled: bool,
    pattern: String,
    #[serde(default)]
    is_regex: bool,
    #[serde(default)]
    case_sensitive: bool,
    #[serde(default)]
    exclude_headers: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrepExtractRuleDto {
    #[serde(default = "default_true")]
    enabled: bool,
    name: String,
    #[serde(default)]
    start_delim: String,
    #[serde(default)]
    end_delim: String,
    #[serde(default)]
    regex: String,
    #[serde(default = "default_extract_max_len")]
    max_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AutoPauseConfigDto {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    pattern: String,
    #[serde(default)]
    is_regex: bool,
    #[serde(default)]
    case_sensitive: bool,
    #[serde(default)]
    pause_when_missing: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntruderAttackRequest {
    tab_id: String,
    attack_type: String,
    target: String,
    update_host_header: bool,
    http2: bool,
    marked_request: String,
    #[serde(default)]
    payloads: Vec<String>,
    threads: usize,
    delay_ms: u64,
    grep_regex: Option<String>,
    #[serde(default)]
    payload_sets: Option<Vec<Vec<String>>>,
    #[serde(default)]
    processing_rules: Option<Vec<PayloadProcessingRuleDto>>,
    #[serde(default)]
    url_encode_chars: Option<String>,
    #[serde(default)]
    delay_random_jitter_ms: Option<u64>,
    #[serde(default)]
    delay_increment_ms: Option<u64>,
    #[serde(default)]
    auto_throttle_codes: Option<Vec<u16>>,
    #[serde(default)]
    retries: Option<u32>,
    #[serde(default)]
    retry_pause_ms: Option<u64>,
    #[serde(default)]
    make_baseline: Option<bool>,
    #[serde(default)]
    update_content_length: Option<bool>,
    #[serde(default)]
    set_connection_close: Option<bool>,
    #[serde(default)]
    grep_match: Option<Vec<GrepMatchRuleDto>>,
    #[serde(default)]
    grep_extract: Option<Vec<GrepExtractRuleDto>>,
    #[serde(default)]
    grep_payloads: Option<bool>,
    #[serde(default)]
    auto_pause: Option<AutoPauseConfigDto>,
    #[serde(default)]
    follow_redirects: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IntruderAttackStarted {
    attack_id: u64,
    total_requests: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IntruderResultDto {
    attack_id: u64,
    tab_id: String,
    index: usize,
    position: usize,
    payload: String,
    is_baseline: bool,
    status_code: i32,
    length: usize,
    elapsed_ms: i64,
    grep_matched: bool,
    grep_hits: Vec<String>,
    extracted: HashMap<String, String>,
    payload_reflected: bool,
    auto_paused: bool,
    error: Option<String>,
    request_raw: String,
    response_raw: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IntruderFinishedDto {
    attack_id: u64,
    tab_id: String,
    completed: usize,
    total: usize,
    stopped: bool,
    auto_paused: bool,
}

fn deserialize_opt_string_lossy<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        Some(serde_json::Value::Bool(b)) => Some(b.to_string()),
        Some(other) => Some(other.to_string()),
    })
}

fn deserialize_opt_u32_lossy<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u32>().ok(),
        _ => None,
    })
}

fn deserialize_opt_i32_lossy<'de, D>(deserializer: D) -> Result<Option<i32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_i64().and_then(|x| i32::try_from(x).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse::<i32>().ok(),
        _ => None,
    })
}

fn deserialize_opt_usize_lossy<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|x| usize::try_from(x).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse::<usize>().ok(),
        _ => None,
    })
}

fn deserialize_opt_bool_lossy<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Bool(b)) => Some(b),
        Some(serde_json::Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecoderStepDto {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    params: Option<serde_json::Value>,
    #[serde(default)]
    alphabet: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_bool_lossy")]
    plus_as_space: Option<bool>,
    #[serde(default)]
    from_charset: Option<String>,
    #[serde(default)]
    to_charset: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    iv: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    jwt_header: Option<String>,
    #[serde(default)]
    jwt_payload: Option<String>,
    #[serde(default)]
    jwt_alg: Option<String>,
    #[serde(default)]
    jwt_secret: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u32_lossy")]
    radix: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_opt_bool_lossy")]
    wrap_tags: Option<bool>,
    #[serde(default)]
    delimiter: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_bool_lossy")]
    padding: Option<bool>,
    #[serde(default)]
    key_encoding: Option<String>,
    #[serde(default)]
    output_encoding: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    crib: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_i32_lossy")]
    shift: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_opt_usize_lossy")]
    rails: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_usize_lossy")]
    offset: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    bits: Option<String>,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u32_lossy")]
    iterations: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_opt_usize_lossy")]
    key_len: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_usize_lossy")]
    min_len: Option<usize>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_bool_lossy")]
    case_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_bool_lossy")]
    unique: Option<bool>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    find: Option<String>,
    #[serde(default)]
    replace: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_bool_lossy")]
    is_regex: Option<bool>,
    #[serde(default)]
    split_delim: Option<String>,
    #[serde(default)]
    join_delim: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_i32_lossy")]
    start: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_opt_usize_lossy")]
    length: Option<usize>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u32_lossy")]
    from_radix: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_opt_u32_lossy")]
    to_radix: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecoderAnalysisDto {
    byte_count: usize,
    char_count: usize,
    bits_per_byte: f64,
    entropy_assessment: String,
    printable_ascii_percent: f64,
    valid_utf8: bool,
    recognized_encoding: Vec<String>,
    suggested_steps: Vec<DecoderStepDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmartDecodeDto {
    output: String,
    format: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiffBlockDto {
    kind: String,
    left: String,
    right: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SequencerCaptureRequest {
    host: String,
    port: i32,
    secure: bool,
    raw_request: String,
    count: usize,
    source: String,
    pattern: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SequencerCaptureResponse {
    tokens: Vec<String>,
    attempted: usize,
    errors: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CharBucketDto {
    label: String,
    count: usize,
    percent: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SequencerAnalysisDto {
    count: usize,
    unique_count: usize,
    duplicate_count: usize,
    min_len: usize,
    max_len: usize,
    avg_len: f64,
    shannon_per_char: f64,
    effective_bits: f64,
    monobit_ones_ratio: f64,
    longest_bit_run: usize,
    verdict: String,
    summary: String,
    buckets: Vec<CharBucketDto>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct OastStatusDto {
    running: bool,
    server: String,
    status: String,
    correlation_id: String,
    payload_host: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct OastInteractionDto {
    id: u64,
    protocol: String,
    full_id: String,
    nonce: String,
    remote_address: String,
    query_type: String,
    timestamp: String,
    raw_request: String,
    raw_response: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizerItemDto {
    id: u64,
    collection: String,
    tool: String,
    status: String,
    host: String,
    method: String,
    url: String,
    status_code: i32,
    length: usize,
    notes: String,
    request_raw: String,
    response_raw: String,
    time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct NewOrganizerItemDto {
    collection: String,
    tool: String,
    status: String,
    host: String,
    method: String,
    url: String,
    status_code: i32,
    length: usize,
    notes: String,
    request_raw: String,
    response_raw: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AlertItem {
    id: u64,
    time: String,
    source: String,
    message: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueItemDto {
    id: u64,
    time: String,
    severity: String,
    confidence: String,
    name: String,
    host: String,
    path: String,
    detail: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyStatusDto {
    listening: bool,
    address: String,
    port: i32,
    intercept_enabled: bool,
    ca_fingerprint: String,
    browser_available: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct MemoryStatsDto {
    used_mb: f64,
    total_gb: f64,
    fraction: f64,
}

// ---- Helpers ----

fn format_system_time(st: SystemTime) -> String {
    let dt: DateTime<Local> = st.into();
    dt.format("%H:%M:%S %d %b %Y").to_string()
}

fn format_time_hms(st: SystemTime) -> String {
    let dt: DateTime<Local> = st.into();
    dt.format("%H:%M:%S").to_string()
}

fn format_millis(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%H:%M:%S %d %b %Y").to_string(),
        None => String::new(),
    }
}

fn bytes_to_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn bytes_to_latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn split_http_head_body(raw: &[u8]) -> (usize, usize) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return (pos, pos + 4);
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return (pos, pos + 2);
    }
    (raw.len(), raw.len())
}

fn lookup_encoding(label: &str) -> Option<&'static Encoding> {
    let trimmed = label.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "cp949" | "ms949" | "ks_c_5601-1987" | "ksc5601" | "euc-kr" | "euckr" => {
            Some(encoding_rs::EUC_KR)
        }
        "utf-8" | "utf8" => Some(encoding_rs::UTF_8),
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" => Some(encoding_rs::WINDOWS_1252),
        "shift_jis" | "shift-jis" | "sjis" | "cp932" => Some(encoding_rs::SHIFT_JIS),
        "gbk" | "gb2312" => Some(encoding_rs::GBK),
        "gb18030" => Some(encoding_rs::GB18030),
        "big5" => Some(encoding_rs::BIG5),
        "euc-jp" => Some(encoding_rs::EUC_JP),
        "utf-16le" => Some(encoding_rs::UTF_16LE),
        "utf-16be" => Some(encoding_rs::UTF_16BE),
        other => Encoding::for_label(other.as_bytes()),
    }
}

fn detect_charset_from_http(head_bytes: &[u8], body_bytes: &[u8]) -> &'static Encoding {
    // 1. Check Content-Type header charset=
    let head_str = bytes_to_latin1(head_bytes);
    for line in head_str.lines() {
        if line.to_ascii_lowercase().starts_with("content-type:") {
            let lower = line.to_ascii_lowercase();
            if let Some(idx) = lower.find("charset=") {
                let after = &line[idx + 8..];
                let token = after
                    .split(|c: char| c == ';' || c.is_whitespace())
                    .next()
                    .unwrap_or("");
                if let Some(enc) = lookup_encoding(token) {
                    return enc;
                }
            }
        }
    }
    // 2. Check BOM
    if let Some((enc, _)) = Encoding::for_bom(body_bytes) {
        return enc;
    }
    // 3. Check HTML <meta charset=...> in first 4KB
    let probe = &body_bytes[..body_bytes.len().min(4096)];
    let probe_str = bytes_to_latin1(probe);
    if let Ok(re) = Regex::new(r#"(?i)charset\s*=\s*["']?([A-Za-z0-9_\-]+)"#) {
        if let Some(cap) = re.captures(&probe_str) {
            if let Some(m) = cap.get(1) {
                if let Some(enc) = lookup_encoding(m.as_str()) {
                    return enc;
                }
            }
        }
    }
    // 4. Valid UTF-8 stays UTF-8; non-UTF-8 byte sequences with Hangul EUC-KR high-byte pairs fall back to EUC-KR
    if std::str::from_utf8(body_bytes).is_ok() {
        return encoding_rs::UTF_8;
    }
    let (_, _, had_euckr_errors) = encoding_rs::EUC_KR.decode(body_bytes);
    if !had_euckr_errors {
        return encoding_rs::EUC_KR;
    }
    encoding_rs::UTF_8
}

fn decode_http_bytes_explicit(raw: &[u8], charset: &str) -> (String, String) {
    if raw.is_empty() {
        return (String::new(), "UTF-8".to_string());
    }
    let trimmed = charset.trim();
    if trimmed.eq_ignore_ascii_case("raw") || trimmed.eq_ignore_ascii_case("iso-8859-1") {
        return (bytes_to_latin1(raw), "ISO-8859-1".to_string());
    }
    let (head_end, body_start) = split_http_head_body(raw);
    let head_bytes = &raw[..head_end];
    let sep_bytes = &raw[head_end..body_start];
    let body_bytes = &raw[body_start..];

    let enc = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        detect_charset_from_http(head_bytes, body_bytes)
    } else {
        lookup_encoding(trimmed).unwrap_or(encoding_rs::UTF_8)
    };

    let head_text = if std::str::from_utf8(head_bytes).is_ok() {
        String::from_utf8_lossy(head_bytes).into_owned()
    } else {
        let (h, _, _) = enc.decode(head_bytes);
        h.into_owned()
    };
    let (body_text, _, _) = enc.decode(body_bytes);
    let mut out = String::with_capacity(head_text.len() + sep_bytes.len() + body_text.len());
    out.push_str(&head_text);
    out.push_str(&bytes_to_latin1(sep_bytes));
    out.push_str(&body_text);
    (out, enc.name().to_string())
}

fn decode_http_bytes_for_ctx(ctx: &SuiteContext, raw: &[u8]) -> (String, String) {
    let settings = ctx.settings();
    let mode = settings.get("ui.charset.mode", "auto");
    match mode.as_str() {
        "utf8" => decode_http_bytes_explicit(raw, "UTF-8"),
        "raw" => decode_http_bytes_explicit(raw, "raw"),
        "specific" => {
            let spec = settings.get("ui.charset.specific", "UTF-8");
            decode_http_bytes_explicit(raw, &spec)
        }
        _ => decode_http_bytes_explicit(raw, "auto"),
    }
}

fn encode_http_request_with_charset(raw: &str, charset: Option<&str>) -> Vec<u8> {
    let Some(cs) = charset.map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("utf-8")) else {
        return raw.as_bytes().to_vec();
    };
    if cs.eq_ignore_ascii_case("iso-8859-1") || cs.eq_ignore_ascii_case("raw") {
        return raw.chars().map(|c| (c as u32 & 0xff) as u8).collect();
    }
    let Some(enc) = lookup_encoding(cs) else {
        return raw.as_bytes().to_vec();
    };
    let norm = raw.replace("\r\n", "\n");
    if let Some(split) = norm.find("\n\n") {
        let head = norm[..split].replace('\n', "\r\n");
        let body = &norm[split + 2..];
        let (encoded_body, _, _) = enc.encode(body);
        let mut out = head.into_bytes();
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(&encoded_body);
        out
    } else {
        let (encoded, _, _) = enc.encode(raw);
        encoded.into_owned()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_target_service(target: &str) -> Option<HttpService> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(svc) = HttpService::parse(trimmed) {
        return Some(svc);
    }
    if trimmed.contains("://") {
        return HttpService::parse(trimmed);
    }
    HttpService::parse(&format!("https://{}", trimmed))
}

fn decode_html_entities_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let max_end = (i + 16).min(bytes.len());
            if let Some(rel) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let end = i + 1 + rel;
                let entity = &input[i + 1..end];
                if let Some(decoded_char) = decode_one_html_entity(entity) {
                    out.push(decoded_char);
                    i = end + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_one_html_entity(entity: &str) -> Option<char> {
    if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
        let cp = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(cp);
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let cp = dec.parse::<u32>().ok()?;
        return char::from_u32(cp);
    }
    match entity {
        "amp" | "AMP" => Some('&'),
        "lt" | "LT" => Some('<'),
        "gt" | "GT" => Some('>'),
        "quot" | "QUOT" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        "copy" | "COPY" => Some('\u{00A9}'),
        "reg" | "REG" => Some('\u{00AE}'),
        "trade" | "TRADE" => Some('\u{2122}'),
        "hellip" => Some('\u{2026}'),
        "mdash" => Some('\u{2014}'),
        "ndash" => Some('\u{2013}'),
        "lsquo" => Some('\u{2018}'),
        "rsquo" => Some('\u{2019}'),
        "ldquo" => Some('\u{201C}'),
        "rdquo" => Some('\u{201D}'),
        "laquo" => Some('\u{00AB}'),
        "raquo" => Some('\u{00BB}'),
        "middot" => Some('\u{00B7}'),
        "bull" => Some('\u{2022}'),
        "times" => Some('\u{00D7}'),
        "divide" => Some('\u{00F7}'),
        "euro" => Some('\u{20AC}'),
        "pound" => Some('\u{00A3}'),
        "yen" => Some('\u{00A5}'),
        "cent" => Some('\u{00A2}'),
        "deg" => Some('\u{00B0}'),
        _ => None,
    }
}

fn extract_html_title_from_decoded(resp_raw: &str, mime_type: &str) -> String {
    if resp_raw.is_empty() {
        return String::new();
    }
    let body = if let Some(pos) = resp_raw.find("\r\n\r\n") {
        &resp_raw[pos + 4..]
    } else if let Some(pos) = resp_raw.find("\n\n") {
        &resp_raw[pos + 2..]
    } else {
        resp_raw
    };
    if body.is_empty() {
        return String::new();
    }
    let ml = mime_type.to_ascii_lowercase();
    let looks_html = ml.contains("html")
        || ml.contains("xml")
        || body
            .trim_start()
            .get(..16)
            .map(|s| {
                let low = s.to_ascii_lowercase();
                low.starts_with("<!doctype") || low.starts_with("<html") || low.starts_with("<head")
            })
            .unwrap_or(false);
    if !looks_html {
        return String::new();
    }
    // Linear case-insensitive ASCII search on UTF-8 bytes so we never slice mid-char.
    let bytes = body.as_bytes();
    let search_cap = bytes.len().min(512 * 1024);
    let hay = &bytes[..search_cap];
    let Some(open_pos) = find_ascii_ignore_case(hay, b"<title", 0) else {
        return String::new();
    };
    let after_tag = open_pos + 6;
    if after_tag < hay.len() {
        let next = hay[after_tag];
        if next != b'>' && !next.is_ascii_whitespace() {
            return String::new();
        }
    }
    let Some(gt_rel) = hay[after_tag..].iter().position(|&b| b == b'>') else {
        return String::new();
    };
    let content_start = after_tag + gt_rel + 1;
    let Some(close_pos) = find_ascii_ignore_case(hay, b"</title", content_start) else {
        return String::new();
    };
    if close_pos <= content_start {
        return String::new();
    }
    let raw_title = match std::str::from_utf8(&hay[content_start..close_pos]) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    let decoded = decode_html_entities_str(raw_title);
    let mut collapsed = String::with_capacity(decoded.len());
    let mut prev_ws = false;
    for ch in decoded.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                collapsed.push(' ');
                prev_ws = true;
            }
        } else {
            collapsed.push(ch);
            prev_ws = false;
        }
    }
    collapsed.trim().chars().take(240).collect()
}

fn find_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8], from: usize) -> Option<usize> {
    if needle_lower.is_empty() || from + needle_lower.len() > haystack.len() {
        return None;
    }
    let last = haystack.len() - needle_lower.len();
    for i in from..=last {
        if haystack[i..i + needle_lower.len()]
            .iter()
            .zip(needle_lower.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        {
            return Some(i);
        }
    }
    None
}

fn extract_url_extension(path: &str) -> String {
    let clean = path.split('?').next().unwrap_or(path);
    let seg = clean.rsplit('/').next().unwrap_or("");
    let Some(dot) = seg.rfind('.') else {
        return String::new();
    };
    if dot == 0 || dot + 1 >= seg.len() {
        return String::new();
    }
    let ext = &seg[dot + 1..];
    if ext.len() <= 12 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        ext.to_ascii_lowercase()
    } else {
        String::new()
    }
}

fn count_request_params(req_raw: &str, query: &str) -> usize {
    let mut count = if query.is_empty() {
        0
    } else {
        query.split('&').filter(|s| !s.is_empty()).count()
    };
    let (head, body) = if let Some(pos) = req_raw.find("\r\n\r\n") {
        (&req_raw[..pos], req_raw[pos + 4..].trim())
    } else if let Some(pos) = req_raw.find("\n\n") {
        (&req_raw[..pos], req_raw[pos + 2..].trim())
    } else {
        (req_raw, "")
    };
    if body.is_empty() {
        return count;
    }
    let mut ct = String::new();
    for line in head.lines().skip(1) {
        if let Some(rest) = line.strip_prefix("Content-Type:").or_else(|| {
            if line.len() >= 13 && line[..13].eq_ignore_ascii_case("content-type:") {
                Some(&line[13..])
            } else {
                None
            }
        }) {
            ct = rest.trim().to_ascii_lowercase();
            break;
        }
    }
    if ct.contains("application/x-www-form-urlencoded") {
        count += body.split('&').filter(|s| !s.is_empty()).count();
    } else if ct.contains("json") || body.starts_with('{') || body.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
            match val {
                serde_json::Value::Object(map) => count += map.len(),
                serde_json::Value::Array(arr) => count += arr.len(),
                _ => {}
            }
        }
    } else if ct.contains("multipart/form-data") {
        let lower = body.to_ascii_lowercase();
        count += lower.matches("content-disposition:").count();
    } else if body.contains('=') && !body.contains('<') {
        count += body.split('&').filter(|s| s.contains('=')).count();
    }
    count
}

fn normalize_highlight_color(color: Option<String>) -> Option<String> {
    let raw = color?.trim().to_ascii_lowercase();
    match raw.as_str() {
        "red" | "orange" | "yellow" | "green" | "cyan" | "blue" | "pink" | "magenta" | "gray" => {
            Some(raw)
        }
        _ => None,
    }
}

fn active_listener_port(proxy: &ProxyServer) -> u16 {
    let listeners = proxy.listeners().lock().unwrap().clone();
    for l in listeners {
        let g = l.lock().unwrap();
        if g.running && g.port > 0 && g.port <= 65535 {
            return g.port as u16;
        }
    }
    8080
}

const HTTP_DTO_PREVIEW_MAX_BYTES: usize = 256 * 1024;

fn slice_bytes_for_preview(raw: &[u8], max_bytes: usize) -> (&[u8], bool) {
    if raw.len() <= max_bytes {
        return (raw, false);
    }
    let mut end = max_bytes;
    while end > 0 && (raw[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    if end == 0 {
        end = max_bytes;
    }
    (&raw[..end], true)
}

fn entry_to_dto(id: u64, state: &AppState, e: &LogEntry) -> HttpEntryDto {
    let ctx = &state.ctx;
    let svc = e.service();
    let req_msg = e.request();
    let req_total_bytes = req_msg.as_ref().map(|m| m.raw().len()).unwrap_or(0);
    let (req_raw, req_cs, request_truncated) = req_msg
        .as_ref()
        .map(|m| {
            let (slice, trunc) = slice_bytes_for_preview(m.raw(), HTTP_DTO_PREVIEW_MAX_BYTES);
            let (text, cs) = decode_http_bytes_for_ctx(ctx, slice);
            (text, cs, trunc)
        })
        .unwrap_or_else(|| (String::new(), "UTF-8".to_string(), false));
    let resp_msg = e.response();
    let resp_total_bytes = resp_msg.as_ref().map(|m| m.raw().len()).unwrap_or(0);
    let (resp_raw, resp_cs, response_truncated) = resp_msg
        .as_ref()
        .map(|m| {
            let (slice, trunc) = slice_bytes_for_preview(m.raw(), HTTP_DTO_PREVIEW_MAX_BYTES);
            let (text, cs) = decode_http_bytes_for_ctx(ctx, slice);
            (text, cs, trunc)
        })
        .unwrap_or_else(|| (String::new(), req_cs.clone(), false));
    let detected_charset = if resp_msg.is_some() { resp_cs } else { req_cs };
    let proto = req_raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .unwrap_or("HTTP/1.1")
        .to_string();
    let q = e.request_query().trim_start_matches('?').to_string();
    let param_count = count_request_params(&req_raw, &q);
    let has_params = e.has_parameters() || param_count > 0 || !q.is_empty();
    let mime_type = e.mime_type();
    let parsed_title = extract_html_title_from_decoded(&resp_raw, &mime_type);
    let title = if !parsed_title.is_empty() {
        parsed_title
    } else {
        let fallback = e.title();
        if fallback.is_empty() {
            String::new()
        } else {
            decode_html_entities_str(&fallback)
        }
    };
    let ext_raw = e.file_extension().trim_start_matches('.').to_ascii_lowercase();
    let extension = if !ext_raw.is_empty() {
        ext_raw
    } else {
        extract_url_extension(&e.request_path())
    };
    let listener_port = if e.listener_port() > 0 && e.listener_port() <= 65535 {
        e.listener_port() as u16
    } else {
        active_listener_port(&state.proxy)
    };
    let duration_ms = e.duration_millis();
    let start_response_ms = duration_ms.max(0) as u64;
    let highlight = state
        .highlights
        .read()
        .unwrap()
        .get(&id)
        .cloned()
        .flatten()
        .or_else(|| normalize_highlight_color(Some(e.highlight())));
    let original_request_raw = e.original_request().map(|m| {
        let (slice, _) = slice_bytes_for_preview(m.raw(), HTTP_DTO_PREVIEW_MAX_BYTES);
        decode_http_bytes_for_ctx(ctx, slice).0
    });
    let edited = e.edited() || original_request_raw.is_some();
    let in_scope = ctx.scope().is_empty() || ctx.scope().is_in_scope_entry(Some(e));
    HttpEntryDto {
        id,
        tool: e.tool().to_string(),
        host: svc.url(),
        port: svc.port(),
        secure: svc.secure(),
        method: e.method(),
        url: e.path_and_query(),
        path: e.request_path(),
        query: q,
        has_params,
        param_count,
        edited,
        status_code: e.status(),
        length: e.response_len(),
        mime_type,
        extension,
        title,
        notes: e.notes(),
        tls: if svc.secure() {
            "TLS".to_string()
        } else {
            String::new()
        },
        ip: e.remote_ip(),
        time: format_system_time(e.time()),
        listener_port,
        client_pid: e.client_pid(),
        client_process: {
            let p = e.client_process();
            if p.is_empty() { None } else { Some(p) }
        },
        response_time_ms: duration_ms,
        start_response_ms,
        protocol: proto,
        in_scope,
        detected_charset,
        highlight,
        original_request_raw,
        cookies: e.cookies(),
        request_raw: req_raw,
        response_raw: resp_raw,
        request_truncated,
        response_truncated,
        request_total_bytes: req_total_bytes,
        response_total_bytes: resp_total_bytes,
    }
}

/// Zero-disk-I/O summary DTO for history lists and real-time `traffic-added` events.
/// Raw request/response bodies are fetched lazily on demand via `proxy_entry_detail(id)`
/// from `redb` + LZ4 (<0.3ms), keeping IPC payloads tiny (~400B vs up to 512KB per row).
fn entry_to_summary_dto(id: u64, state: &AppState, e: &LogEntry) -> HttpEntryDto {
    let ctx = &state.ctx;
    let svc = e.service();
    let req_total_bytes = e.request_total_bytes();
    let resp_total_bytes = e.response_total_bytes();
    let q = e.request_query().trim_start_matches('?').to_string();
    let query_param_count = if q.is_empty() {
        0
    } else {
        q.split('&').filter(|s| !s.is_empty()).count()
    };
    let has_params = e.has_parameters() || query_param_count > 0;
    let param_count = if query_param_count > 0 {
        query_param_count
    } else if has_params {
        1
    } else {
        0
    };
    let mime_type = e.mime_type();
    let title = {
        let fallback = e.title();
        if fallback.is_empty() {
            String::new()
        } else {
            decode_html_entities_str(&fallback)
        }
    };
    let ext_raw = e.file_extension().trim_start_matches('.').to_ascii_lowercase();
    let extension = if !ext_raw.is_empty() {
        ext_raw
    } else {
        extract_url_extension(&e.request_path())
    };
    let listener_port = if e.listener_port() > 0 && e.listener_port() <= 65535 {
        e.listener_port() as u16
    } else {
        active_listener_port(&state.proxy)
    };
    let duration_ms = e.duration_millis();
    let start_response_ms = duration_ms.max(0) as u64;
    let highlight = state
        .highlights
        .read()
        .unwrap()
        .get(&id)
        .cloned()
        .flatten()
        .or_else(|| normalize_highlight_color(Some(e.highlight())));
    let edited = e.edited() || e.has_original_request();
    let in_scope = ctx.scope().is_empty() || ctx.scope().is_in_scope_entry(Some(e));
    HttpEntryDto {
        id,
        tool: e.tool().to_string(),
        host: svc.url(),
        port: svc.port(),
        secure: svc.secure(),
        method: e.method(),
        url: e.path_and_query(),
        path: e.request_path(),
        query: q,
        has_params,
        param_count,
        edited,
        status_code: e.status(),
        length: e.response_len(),
        mime_type,
        extension,
        title,
        notes: e.notes(),
        tls: if svc.secure() {
            "TLS".to_string()
        } else {
            String::new()
        },
        ip: e.remote_ip(),
        time: format_system_time(e.time()),
        listener_port,
        client_pid: e.client_pid(),
        client_process: {
            let p = e.client_process();
            if p.is_empty() { None } else { Some(p) }
        },
        response_time_ms: duration_ms,
        start_response_ms,
        protocol: "HTTP/1.1".to_string(),
        in_scope,
        detected_charset: "UTF-8".to_string(),
        highlight,
        original_request_raw: None,
        cookies: e.cookies(),
        request_raw: String::new(),
        response_raw: String::new(),
        request_truncated: req_total_bytes > HTTP_DTO_PREVIEW_MAX_BYTES,
        response_truncated: resp_total_bytes > HTTP_DTO_PREVIEW_MAX_BYTES,
        request_total_bytes: req_total_bytes,
        response_total_bytes: resp_total_bytes,
    }
}

fn entry_to_detail_dto(id: u64, state: &AppState, e: &LogEntry) -> HttpEntryDetailDto {
    let ctx = &state.ctx;
    let req_msg = e.request();
    let req_total_bytes = req_msg
        .as_ref()
        .map(|m| m.raw().len())
        .unwrap_or_else(|| e.request_total_bytes());
    let (req_raw, req_cs, request_truncated) = req_msg
        .as_ref()
        .map(|m| {
            let (slice, trunc) = slice_bytes_for_preview(m.raw(), HTTP_DTO_PREVIEW_MAX_BYTES);
            let (text, cs) = decode_http_bytes_for_ctx(ctx, slice);
            (text, cs, trunc)
        })
        .unwrap_or_else(|| (String::new(), "UTF-8".to_string(), false));
    let resp_msg = e.response();
    let resp_total_bytes = resp_msg
        .as_ref()
        .map(|m| m.raw().len())
        .unwrap_or_else(|| e.response_total_bytes());
    let (resp_raw, resp_cs, response_truncated) = resp_msg
        .as_ref()
        .map(|m| {
            let (slice, trunc) = slice_bytes_for_preview(m.raw(), HTTP_DTO_PREVIEW_MAX_BYTES);
            let (text, cs) = decode_http_bytes_for_ctx(ctx, slice);
            (text, cs, trunc)
        })
        .unwrap_or_else(|| (String::new(), req_cs.clone(), false));
    let detected_charset = if resp_msg.is_some() { resp_cs } else { req_cs };
    let protocol = req_raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .unwrap_or("HTTP/1.1")
        .to_string();
    let original_request_raw = e.original_request().map(|m| {
        let (slice, _) = slice_bytes_for_preview(m.raw(), HTTP_DTO_PREVIEW_MAX_BYTES);
        decode_http_bytes_for_ctx(ctx, slice).0
    });
    HttpEntryDetailDto {
        id,
        detected_charset,
        protocol,
        original_request_raw,
        request_raw: req_raw,
        response_raw: resp_raw,
        request_truncated,
        response_truncated,
        request_total_bytes: req_total_bytes,
        response_total_bytes: resp_total_bytes,
    }
}

fn ws_to_dto(id: u64, m: &WebSocketMessage) -> WsFrameDto {
    let payload_bytes = m.payload();
    let payload = bytes_to_text(&payload_bytes);
    let preview: String = payload
        .chars()
        .take(120)
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    WsFrameDto {
        id,
        connection_id: m.connection_id,
        host: m.host.clone(),
        url: m.url(),
        direction: match m.direction {
            WsDirection::C2s => "To server",
            WsDirection::S2c => "To client",
        }
        .to_string(),
        opcode: match m.op {
            WsOp::Text => "Text",
            WsOp::Binary => "Binary",
            WsOp::Continuation => "Continuation",
            WsOp::Close => "Close",
            WsOp::Ping => "Ping",
            WsOp::Pong => "Pong",
            WsOp::Other => "Other",
        }
        .to_string(),
        length: payload_bytes.len(),
        edited: m.edited,
        time: format_millis(m.time),
        payload,
        preview,
        notes: m.notes(),
    }
}

fn pending_to_dto(id: u64, p: &Pending) -> InterceptItemDto {
    let msg = p.message.lock().unwrap();
    let raw = bytes_to_text(msg.raw());
    let len = msg.raw().len();
    let is_ws = p.frame.is_some();
    let method = if is_ws {
        String::new()
    } else if p.is_request {
        msg.method()
    } else {
        p.related_request
            .as_ref()
            .map(|r| r.lock().unwrap().method())
            .unwrap_or_default()
    };
    let (host, port, secure, url) = if let Some(ref svc) = p.service {
        let pq = if p.is_request {
            msg.request_target()
        } else {
            p.related_request
                .as_ref()
                .map(|r| r.lock().unwrap().request_target())
                .unwrap_or_else(|| "/".to_string())
        };
        (
            svc.url(),
            svc.port(),
            svc.secure(),
            format!("{}{}", svc.url().trim_end_matches('/'), pq),
        )
    } else {
        (
            String::new(),
            0,
            false,
            p.web_socket_url.clone().unwrap_or_default(),
        )
    };
    let status_code = if is_ws || p.is_request {
        0
    } else {
        msg.status_code()
    };
    InterceptItemDto {
        id,
        held_at: format_millis(p.held_at),
        kind: if is_ws { "WS" } else { "HTTP" }.to_string(),
        direction: if is_ws {
            if p.is_request {
                "To server"
            } else {
                "To client"
            }
        } else if p.is_request {
            "Request"
        } else {
            "Response"
        }
        .to_string(),
        method,
        host,
        port,
        secure,
        url,
        status_code,
        length: len,
        raw,
    }
}

fn current_proxy_status(proxy: &ProxyServer) -> ProxyStatusDto {
    let mut listening = false;
    let mut address = "127.0.0.1:8080".to_string();
    let mut port = 8080;
    let listeners = proxy.listeners().lock().unwrap().clone();
    for l in listeners {
        let g = l.lock().unwrap();
        if g.running {
            listening = true;
            port = g.port;
            address = g.interface_label();
            break;
        }
    }
    let ca_fingerprint = proxy.ca().spki_fingerprint().unwrap_or_default();
    ProxyStatusDto {
        listening,
        address,
        port,
        intercept_enabled: proxy.intercepting_enabled.load(Ordering::SeqCst),
        ca_fingerprint,
        browser_available: EmbeddedBrowser::available(),
    }
}

fn cert_to_mode(c: ListenerCert) -> String {
    match c {
        ListenerCert::SelfSigned => "self_signed",
        ListenerCert::PerHost => "per_host",
        ListenerCert::SpecificHostname => "specific_host",
        ListenerCert::Custom => "custom_p12",
    }
    .to_string()
}

fn mode_to_cert(mode: &str) -> ListenerCert {
    match mode.trim().to_ascii_lowercase().as_str() {
        "self_signed" | "self-signed" => ListenerCert::SelfSigned,
        "specific_host" | "specific_hostname" | "specific" => ListenerCert::SpecificHostname,
        "custom_p12" | "custom" => ListenerCert::Custom,
        _ => ListenerCert::PerHost,
    }
}

fn parse_tls_protocols_vec(raw: &str) -> Vec<String> {
    raw.split([',', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn list_proxy_listeners(state: &AppState) -> Vec<ProxyListenerDto> {
    let listeners = state.proxy.listeners().lock().unwrap().clone();
    let mut ids = state.listener_ids.lock().unwrap();
    while ids.len() < listeners.len() {
        let next = if ids.is_empty() {
            0
        } else {
            state.next_id.fetch_add(1, Ordering::SeqCst)
        };
        ids.push(next);
    }
    let meta_map = state.listener_meta.read().unwrap();
    listeners
        .iter()
        .enumerate()
        .map(|(index, l)| {
            let id = ids.get(index).copied().unwrap_or(index as u64);
            let g = l.lock().unwrap();
            let bind_str = match g.bind {
                ListenerBind::Loopback => "loopback",
                ListenerBind::All => "all",
                ListenerBind::Specific => "specific",
            }
            .to_string();
            let meta = meta_map.get(&id);
            let redirect_host = meta
                .map(|m| m.redirect_host.clone())
                .unwrap_or_else(|| g.redirect_host.clone());
            let redirect_port = meta
                .map(|m| m.redirect_port)
                .unwrap_or_else(|| g.redirect_port.max(0) as u16);
            let force_tls = meta.map(|m| m.force_tls).unwrap_or(g.force_tls);
            let invisible = meta.map(|m| m.invisible).unwrap_or(g.invisible);
            let cert_mode = meta
                .map(|m| m.cert_mode.clone())
                .unwrap_or_else(|| cert_to_mode(g.cert));
            let cert_hostname = meta
                .map(|m| m.cert_hostname.clone())
                .unwrap_or_else(|| g.cert_hostname.clone());
            let cert_file = meta
                .map(|m| m.cert_file.clone())
                .unwrap_or_else(|| g.cert_file.clone());
            let tls_protocols = meta
                .map(|m| m.tls_protocols.clone())
                .unwrap_or_else(|| parse_tls_protocols_vec(&g.tls_protocols));
            ProxyListenerDto {
                id,
                index,
                running: g.running,
                bind: bind_str.clone(),
                bind_mode: bind_str,
                bind_address: g.bind_host(),
                port: g.port,
                interface_label: g.interface_label(),
                http2: g.http2,
                redirect_host,
                redirect_port,
                force_tls,
                invisible,
                cert_mode,
                cert_hostname,
                cert_file,
                tls_protocols,
                redirect_label: g.redirect_label(),
                cert_label: g.cert_label(),
                tls_label: g.tls_label(),
            }
        })
        .collect()
}

fn organizer_item_to_dto(id: u64, state: &AppState, it: &OrganizerItem) -> OrganizerItemDto {
    let collection = state
        .organizer_item_collection
        .read()
        .unwrap()
        .get(&id)
        .cloned()
        .or_else(|| it.collection.clone())
        .filter(|c| !c.trim().is_empty())
        .unwrap_or_else(|| "Inbox".to_string());
    OrganizerItemDto {
        id,
        collection,
        tool: it.source_tool.clone(),
        status: it.status.clone().unwrap_or_else(|| "New".to_string()),
        host: it
            .service
            .as_ref()
            .map(|s| s.url())
            .unwrap_or_default(),
        method: it
            .request
            .as_ref()
            .map(|r| r.method())
            .unwrap_or_default(),
        url: it
            .request
            .as_ref()
            .map(|r| r.request_target())
            .unwrap_or_default(),
        status_code: it
            .response
            .as_ref()
            .map(|r| r.status_code())
            .unwrap_or(0),
        length: it
            .response
            .as_ref()
            .map(|r| r.raw().len())
            .unwrap_or(0),
        notes: it.notes.clone(),
        request_raw: it
            .request
            .as_ref()
            .map(|r| bytes_to_text(r.raw()))
            .unwrap_or_default(),
        response_raw: it
            .response
            .as_ref()
            .map(|r| bytes_to_text(r.raw()))
            .unwrap_or_default(),
        time: format_millis(it.time),
    }
}

fn interaction_to_dto(id: u64, corr: &str, i: &Interaction) -> OastInteractionDto {
    OastInteractionDto {
        id,
        protocol: i.protocol().to_string(),
        full_id: i.full_id().to_string(),
        nonce: i.nonce(if corr.is_empty() { None } else { Some(corr) }),
        remote_address: i.remote_address().to_string(),
        query_type: i.query_type().to_string(),
        timestamp: if i.timestamp().is_empty() {
            format_millis(i.received_at())
        } else {
            i.timestamp().to_string()
        },
        raw_request: i.raw_request().to_string(),
        raw_response: i.raw_response().to_string(),
    }
}

fn record_and_emit(app: &AppHandle, state: &Arc<AppState>, entry: LogEntry) {
    if !state.logging_enabled.load(Ordering::SeqCst) {
        return;
    }
    if entry.tool().eq_ignore_ascii_case("proxy")
        && state.browser_noise_enabled.load(Ordering::SeqCst)
    {
        let svc = entry.service();
        let patterns = state.browser_noise_hosts.read().unwrap();
        if is_noise_host_match(&patterns, svc.host(), svc.port()) {
            state.suppressed_noise_count.fetch_add(1, Ordering::SeqCst);
            return;
        }
    }
    let id = state.next_id.fetch_add(1, Ordering::SeqCst);
    // Persist incrementally to single-file redb + LZ4 on the background writer thread (<0.01ms).
    state.project_db.put_http_entry(id, None, &entry);
    let dto = entry_to_summary_dto(id, state, &entry);
    let mem_limit_bytes = {
        let cfg = state.logger_config.read().unwrap();
        (cfg.memory_limit_mb as usize).saturating_mul(1024 * 1024)
    };
    {
        let mut idx = state.entry_index.lock().unwrap();
        idx.push((id, entry));
        // Lossless body offloading: keep all metadata in RAM for instant scroll/filter,
        // and offload oldest resident raw bodies to `redb` once RAM exceeds `mem_limit_bytes`
        // (preserving at least the 64 newest exchanges hot in RAM for 0ms clicks).
        if mem_limit_bytes > 0 && idx.len() > 64 {
            let mut resident_total: usize = idx.iter().map(|(_, e)| e.resident_bytes()).sum();
            if resident_total > mem_limit_bytes {
                let target_bytes = mem_limit_bytes.saturating_mul(3) / 4;
                let loader: Arc<dyn rustsuite_core::core::log_entry::ExternalBodyLoader> =
                    state.project_db.loader();
                let offloadable_len = idx.len().saturating_sub(64);
                for (old_id, old_entry) in idx.iter().take(offloadable_len) {
                    if resident_total <= target_bytes {
                        break;
                    }
                    let rb = old_entry.resident_bytes();
                    if rb > 0 {
                        if !state.project_db.active().has_http_entry(*old_id) {
                            let hl = state
                                .highlights
                                .read()
                                .unwrap()
                                .get(old_id)
                                .cloned()
                                .flatten();
                            state.project_db.put_http_entry(*old_id, hl, old_entry);
                        }
                        old_entry.detach_bodies_for_external(*old_id, Arc::clone(&loader));
                        resident_total = resident_total.saturating_sub(rb);
                    }
                }
            }
        }
    }
    let _ = app.emit("traffic-added", dto);
}

// ---- Live Observers & Listeners ----

struct TauriNonHttpTunnelHandler {
    state: std::sync::Weak<AppState>,
}

impl rustsuite_core::proxy::proxy_server::NonHttpTunnelHandler for TauriNonHttpTunnelHandler {
    fn handle_tunnel(&self, tunnel: rustsuite_core::proxy::proxy_server::NonHttpTunnel) {
        if let Some(state) = self.state.upgrade() {
            tcp_proxy::handle_unified_tunnel(state, tunnel);
        }
    }
}

pub(crate) fn bind_unified_non_http_handler(state: &Arc<AppState>) {
    state
        .proxy
        .set_non_http_handler(Some(Arc::new(TauriNonHttpTunnelHandler {
            state: Arc::downgrade(state),
        })));
}

struct TauriProxyObserver {
    app: AppHandle,
}

impl ProxyObserver for TauriProxyObserver {
    fn exchange_logged(&self, entry: &LogEntry) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            record_and_emit(&self.app, &state, entry.clone());
        }
    }

    fn status_changed(&self, _text: &str) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            let _ = self
                .app
                .emit("proxy-status-changed", current_proxy_status(&state.proxy));
        }
    }
}

struct TauriInterceptPresenter {
    app: AppHandle,
}

impl Presenter for TauriInterceptPresenter {
    fn held_changed(&self, held: Vec<Arc<Pending>>) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            let suppress_noise = state.browser_noise_enabled.load(Ordering::SeqCst);
            let noise_patterns = if suppress_noise {
                state.browser_noise_hosts.read().unwrap().clone()
            } else {
                Vec::new()
            };
            let mut auto_forward: Vec<Arc<Pending>> = Vec::new();
            let mut map = state.pending_index.lock().unwrap();
            let mut next_entries: Vec<(u64, Arc<Pending>)> = Vec::with_capacity(held.len());
            let mut dtos = Vec::with_capacity(held.len());
            for p in held {
                if suppress_noise && p.frame.is_none() {
                    if let Some(ref svc) = p.service {
                        if is_noise_host_match(&noise_patterns, svc.host(), svc.port()) {
                            auto_forward.push(p);
                            continue;
                        }
                    }
                }
                let id = map
                    .iter()
                    .find(|(_, existing)| Arc::ptr_eq(existing, &p))
                    .map(|(id, _)| *id)
                    .unwrap_or_else(|| state.next_id.fetch_add(1, Ordering::SeqCst));
                dtos.push(pending_to_dto(id, &p));
                next_entries.push((id, p));
            }
            *map = next_entries;
            drop(map);
            if !auto_forward.is_empty() {
                state
                    .suppressed_noise_count
                    .fetch_add(auto_forward.len() as u64, Ordering::SeqCst);
                let proxy = Arc::clone(&state.proxy);
                let _ = thread::Builder::new()
                    .name("rust-suite-noise-autoforward".to_string())
                    .spawn(move || {
                        let queue = proxy.intercept_queue();
                        for item in auto_forward {
                            item.resolve(InterceptAction::Forward, None);
                            queue.completed(item);
                        }
                    });
            }
            let _ = self.app.emit("intercept-updated", dtos);
        }
    }
}

struct TauriWsListener {
    app: AppHandle,
}

impl WsListener for TauriWsListener {
    fn message_added(&self, m: &WebSocketMessage) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            let id = state.next_id.fetch_add(1, Ordering::SeqCst);
            state.project_db.put_ws_frame(id, m);
            let dto = ws_to_dto(id, m);
            {
                let mut idx = state.ws_index.lock().unwrap();
                idx.push((id, m.clone()));
                // Keep newest 128 WS frames hot in RAM; offload older payloads past 32 MiB to redb.
                const WS_HOT_CAP: usize = 32 * 1024 * 1024;
                if idx.len() > 128 {
                    let mut total: usize = idx.iter().map(|(_, f)| f.resident_bytes()).sum();
                    if total > WS_HOT_CAP {
                        let loader: Arc<
                            dyn rustsuite_core::core::web_socket_message::ExternalWsPayloadLoader,
                        > = state.project_db.loader();
                        let limit = idx.len().saturating_sub(128);
                        for (old_id, old_frame) in idx.iter().take(limit) {
                            if total <= WS_HOT_CAP * 3 / 4 {
                                break;
                            }
                            let rb = old_frame.resident_bytes();
                            if rb > 0 {
                                old_frame.detach_payload_for_external(*old_id, Arc::clone(&loader));
                                total = total.saturating_sub(rb);
                            }
                        }
                    }
                }
            }
            project::mark_project_dirty(&state);
            let _ = self.app.emit("ws-added", dto);
        }
    }
}

struct TauriAlertListener {
    app: AppHandle,
}

impl AlertListener for TauriAlertListener {
    fn alert_raised(&self, a: &Alert) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            let id = state.next_id.fetch_add(1, Ordering::SeqCst);
            let dto = AlertItem {
                id,
                time: format_time_hms(a.time),
                source: a.tool.clone(),
                message: a.message.clone(),
            };
            let _ = self.app.emit("alert-added", dto);
            if a.tool == "proxy" && a.message.contains("pass-through") {
                let _ = self
                    .app
                    .emit("mcp-status-changed", mcp::current_status_dto(&state));
            }
        }
    }
}

struct TauriOastListener {
    app: AppHandle,
}

impl OastListener for TauriOastListener {
    fn interactions_added(&self, added: &[Interaction]) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            let corr = state.ctx.collaborator().correlation_id();
            for item in added {
                let id = state.next_id.fetch_add(1, Ordering::SeqCst);
                let dto = interaction_to_dto(id, &corr, item);
                let _ = self.app.emit("oast-interaction", dto);
            }
        }
    }

    fn status_changed(&self, _status: &str) {
        if let Some(state) = self.app.try_state::<Arc<AppState>>() {
            let col = state.ctx.collaborator();
            let dto = OastStatusDto {
                running: col.is_running(),
                server: col.server_url(),
                status: col.status(),
                correlation_id: col.correlation_id(),
                payload_host: col.payload_host(),
            };
            let _ = self.app.emit("oast-status", dto);
        }
    }
}

// ---- Proxy & Listeners IPC Commands ----

#[tauri::command]
fn proxy_status(state: State<'_, Arc<AppState>>) -> ProxyStatusDto {
    current_proxy_status(&state.proxy)
}

#[tauri::command]
fn proxy_set_intercept(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> ProxyStatusDto {
    state
        .proxy
        .intercepting_enabled
        .store(enabled, Ordering::SeqCst);
    if !enabled {
        state.proxy.intercept_queue().release_all();
    }
    let st = current_proxy_status(&state.proxy);
    let _ = app.emit("proxy-status-changed", st.clone());
    st
}

#[tauri::command]
fn proxy_listeners_list(state: State<'_, Arc<AppState>>) -> Vec<ProxyListenerDto> {
    list_proxy_listeners(&state)
}

#[tauri::command]
fn proxy_listener_add(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    bind: String,
    bind_address: String,
    port: i32,
    http2: bool,
) -> Result<Vec<ProxyListenerDto>, String> {
    if !(1..=65535).contains(&port) {
        return Err("Port must be between 1 and 65535".to_string());
    }
    let mut listener = ProxyListener::new_with_port(port);
    listener.bind = match bind.as_str() {
        "all" => ListenerBind::All,
        "specific" => ListenerBind::Specific,
        _ => ListenerBind::Loopback,
    };
    listener.bind_address = bind_address;
    listener.http2 = http2;
    let handle = Arc::new(Mutex::new(listener));
    let new_id = state.next_id.fetch_add(1, Ordering::SeqCst);
    {
        state
            .proxy
            .listeners()
            .lock()
            .unwrap()
            .push(Arc::clone(&handle));
        state.listener_ids.lock().unwrap().push(new_id);
        state.listener_meta.write().unwrap().insert(
            new_id,
            ProxyListenerMetaDto {
                id: new_id,
                redirect_host: String::new(),
                redirect_port: 0,
                force_tls: false,
                invisible: false,
                cert_mode: "per_host".to_string(),
                cert_hostname: String::new(),
                cert_file: String::new(),
                tls_protocols: Vec::new(),
            },
        );
    }
    let started = state.proxy.start(&handle);
    let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
    mcp::notify_proxy_topology_changed(&state);
    if !started {
        return Err(format!("Could not bind port {}", port));
    }
    Ok(list_proxy_listeners(&state))
}

#[tauri::command]
fn proxy_listener_update(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    id: u64,
    cfg: ProxyListenerUpdateDto,
) -> Result<Vec<ProxyListenerDto>, String> {
    if let Some(p) = cfg.port {
        if p == 0 {
            return Err("Port must be between 1 and 65535".to_string());
        }
    }
    let (index, listener, resolved_id) = {
        let list = state.proxy.listeners().lock().unwrap();
        let mut ids = state.listener_ids.lock().unwrap();
        while ids.len() < list.len() {
            let next = if ids.is_empty() {
                0
            } else {
                state.next_id.fetch_add(1, Ordering::SeqCst)
            };
            ids.push(next);
        }
        let pos = ids
            .iter()
            .position(|&lid| lid == id)
            .or_else(|| {
                let idx = id as usize;
                if idx < list.len() {
                    Some(idx)
                } else {
                    None
                }
            })
            .ok_or_else(|| "Listener not found".to_string())?;
        (pos, Arc::clone(&list[pos]), ids[pos])
    };
    let _ = index;

    let (was_running, old_port, old_bind, old_addr) = {
        let g = listener.lock().unwrap();
        (g.running, g.port, g.bind, g.bind_address.clone())
    };
    let target_running = cfg.running.unwrap_or(was_running);
    let new_port = cfg.port.map(|p| p as i32).unwrap_or(old_port);
    let new_bind = cfg
        .bind_mode
        .as_deref()
        .map(|m| match m.trim().to_ascii_lowercase().as_str() {
            "all" => ListenerBind::All,
            "specific" => ListenerBind::Specific,
            _ => ListenerBind::Loopback,
        })
        .unwrap_or(old_bind);
    let new_addr = cfg.bind_address.clone().unwrap_or(old_addr.clone());
    let bind_changed = new_port != old_port || new_bind != old_bind || new_addr != old_addr;

    if was_running && (bind_changed || !target_running) {
        state.proxy.stop(&listener);
    }

    let meta_snapshot = {
        let mut g = listener.lock().unwrap();
        g.port = new_port;
        g.bind = new_bind;
        g.bind_address = new_addr;
        if let Some(ref rh) = cfg.redirect_host {
            g.redirect_host = rh.trim().to_string();
        }
        if let Some(rp) = cfg.redirect_port {
            g.redirect_port = rp as i32;
        }
        if let Some(ft) = cfg.force_tls {
            g.force_tls = ft;
        }
        if let Some(inv) = cfg.invisible {
            g.invisible = inv;
        }
        if let Some(ref cm) = cfg.cert_mode {
            g.cert = mode_to_cert(cm);
        }
        if let Some(ref ch) = cfg.cert_hostname {
            g.cert_hostname = ch.trim().to_string();
        }
        if let Some(ref cf) = cfg.cert_file {
            g.cert_file = cf.trim().to_string();
        }
        if let Some(ref cp) = cfg.cert_password {
            g.cert_password = cp.clone();
        }
        if let Some(ref protos) = cfg.tls_protocols {
            let clean: Vec<String> = protos
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            g.tls_protocols = clean.join(", ");
        }
        if let Some(h2) = cfg.http2 {
            g.http2 = h2;
        }
        ProxyListenerMetaDto {
            id: resolved_id,
            redirect_host: g.redirect_host.clone(),
            redirect_port: g.redirect_port.max(0) as u16,
            force_tls: g.force_tls,
            invisible: g.invisible,
            cert_mode: cert_to_mode(g.cert),
            cert_hostname: g.cert_hostname.clone(),
            cert_file: g.cert_file.clone(),
            tls_protocols: parse_tls_protocols_vec(&g.tls_protocols),
        }
    };
    state
        .listener_meta
        .write()
        .unwrap()
        .insert(resolved_id, meta_snapshot);

    if target_running && (!was_running || bind_changed) {
        if !state.proxy.start(&listener) {
            let iface = listener.lock().unwrap().interface_label();
            let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
            return Err(format!("Could not bind listener on {}", iface));
        }
    }
    let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
    mcp::notify_proxy_topology_changed(&state);
    Ok(list_proxy_listeners(&state))
}

#[tauri::command]
fn proxy_listener_toggle(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    index: usize,
    running: bool,
) -> Result<Vec<ProxyListenerDto>, String> {
    let target = {
        let list = state.proxy.listeners().lock().unwrap();
        list.get(index).cloned()
    };
    let Some(listener) = target else {
        return Err("Listener not found".to_string());
    };
    if running {
        if !state.proxy.start(&listener) {
            let port = listener.lock().unwrap().port;
            let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
            return Err(format!("Port {} is already in use", port));
        }
    } else {
        state.proxy.stop(&listener);
    }
    let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
    mcp::notify_proxy_topology_changed(&state);
    Ok(list_proxy_listeners(&state))
}

#[tauri::command]
fn proxy_listener_remove(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    index: usize,
) -> Vec<ProxyListenerDto> {
    let (removed, removed_id) = {
        let mut list = state.proxy.listeners().lock().unwrap();
        let mut ids = state.listener_ids.lock().unwrap();
        if index < list.len() {
            let l = list.remove(index);
            let lid = if index < ids.len() {
                Some(ids.remove(index))
            } else {
                None
            };
            (Some(l), lid)
        } else {
            (None, None)
        }
    };
    if let Some(lid) = removed_id {
        state.listener_meta.write().unwrap().remove(&lid);
    }
    if let Some(l) = removed {
        state.proxy.stop(&l);
    }
    let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
    mcp::notify_proxy_topology_changed(&state);
    list_proxy_listeners(&state)
}

#[tauri::command]
fn proxy_network_interfaces() -> Vec<String> {
    LocalAddresses::all()
}

#[tauri::command]
fn proxy_tls_passthrough_list(state: State<'_, Arc<AppState>>) -> TlsPassthroughConfigDto {
    let rules = state.tls_passthrough.read().unwrap().clone();
    let auto_add = state.tls_passthrough_auto_add.load(Ordering::SeqCst);
    TlsPassthroughConfigDto { rules, auto_add }
}

#[tauri::command]
fn proxy_tls_passthrough_save(
    state: State<'_, Arc<AppState>>,
    rules: Vec<TlsPassthroughRuleDto>,
    auto_add: bool,
) -> TlsPassthroughConfigDto {
    let mut normalized = Vec::with_capacity(rules.len());
    let mut active_entries = Vec::new();
    for (idx, mut r) in rules.into_iter().enumerate() {
        if r.id.trim().is_empty() {
            r.id = format!("tls-pt-{}", idx + 1);
        }
        r.host = r.host.trim().to_string();
        r.port = r.port.trim().to_string();
        if r.enabled && !r.host.is_empty() {
            if r.port.is_empty() {
                active_entries.push(r.host.clone());
            } else {
                active_entries.push(format!("{}:{}", r.host, r.port));
            }
        }
        normalized.push(r);
    }
    *state.tls_passthrough.write().unwrap() = normalized.clone();
    state
        .tls_passthrough_auto_add
        .store(auto_add, Ordering::SeqCst);
    let settings = state.ctx.settings();
    settings.set(
        TlsPassThrough::AUTO_ADD_KEY,
        if auto_add { "true" } else { "false" },
    );
    if let Ok(json) = serde_json::to_string(&normalized) {
        settings.set("proxy.tls.passthrough.rules.json", &json);
    }
    sync_effective_tls_passthrough(&state);
    mcp::sync_live_agent_files(&state);
    TlsPassthroughConfigDto {
        rules: normalized,
        auto_add,
    }
}

#[tauri::command]
fn proxy_ca_pem(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    state
        .proxy
        .ca()
        .ca_certificate_pem()
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn proxy_ca_regenerate(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        static CA_REGEN_SEQ: AtomicU64 = AtomicU64::new(1);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = CA_REGEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_dir = std::env::temp_dir().join(format!(
            "rust-suite-ca-regen-{}-{}-{}",
            std::process::id(),
            stamp,
            seq
        ));
        let fresh = CertificateAuthority::new(&tmp_dir).map_err(|e| e.to_string())?;
        let pair = CaPair {
            cert: fresh.ca_certificate(),
            key: fresh.ca_key_der(),
        };
        let adopt_res = state.proxy.ca().adopt(pair).map_err(|e| e.to_string());
        let _ = fs::remove_dir_all(&tmp_dir);
        adopt_res?;
        let fingerprint = state
            .proxy
            .ca()
            .spki_fingerprint()
            .map_err(|e| e.to_string())?;
        let _ = mcp::refresh_os_ca_trust(&state);
        mcp::sync_live_agent_files(&state);
        let _ = app.emit("proxy-status-changed", current_proxy_status(&state.proxy));
        let _ = app.emit("mcp-status-changed", mcp::current_status_dto(&state));
        Ok(fingerprint)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn proxy_options_get(state: State<'_, Arc<AppState>>) -> ProxyOptionsDto {
    let p = &state.proxy;
    ProxyOptionsDto {
        intercept_requests: p.intercept_requests.load(Ordering::SeqCst),
        intercept_responses: p.intercept_responses.load(Ordering::SeqCst),
        fix_request_newlines: p.fix_request_newlines.load(Ordering::SeqCst),
        update_content_length_requests: p.update_content_length_requests.load(Ordering::SeqCst),
        update_content_length_responses: p.update_content_length_responses.load(Ordering::SeqCst),
        unpack_gzip: p.unpack_gzip.load(Ordering::SeqCst),
        unpack_requests: p.unpack_requests.load(Ordering::SeqCst),
        unhide_hidden_fields: p.unhide_hidden_fields.load(Ordering::SeqCst),
        highlight_unhidden: p.highlight_unhidden.load(Ordering::SeqCst),
        enable_disabled_fields: p.enable_disabled_fields.load(Ordering::SeqCst),
        remove_length_limits: p.remove_length_limits.load(Ordering::SeqCst),
        remove_js_validation: p.remove_js_validation.load(Ordering::SeqCst),
        remove_all_java_script: p.remove_all_java_script.load(Ordering::SeqCst),
        remove_object_tags: p.remove_object_tags.load(Ordering::SeqCst),
        https_links_to_http: p.https_links_to_http.load(Ordering::SeqCst),
        remove_secure_flag: p.remove_secure_flag.load(Ordering::SeqCst),
        strip_security_headers: p.strip_security_headers.load(Ordering::SeqCst),
        http10: p.http10.load(Ordering::SeqCst),
        http10_responses: p.http10_responses.load(Ordering::SeqCst),
        close_requests: p.close_requests.load(Ordering::SeqCst),
        close_responses: p.close_responses.load(Ordering::SeqCst),
        strip_proxy_headers: p.strip_proxy_headers.load(Ordering::SeqCst),
        remove_unsupported_encodings: p.remove_unsupported_encodings.load(Ordering::SeqCst),
        strip_ws_extensions: p.strip_ws_extensions.load(Ordering::SeqCst),
        disable_web_interface: p.disable_web_interface.load(Ordering::SeqCst),
        suppress_errors: p.suppress_errors.load(Ordering::SeqCst),
        dont_log: p.dont_log.load(Ordering::SeqCst),
        log_out_of_scope: p.log_out_of_scope.load(Ordering::SeqCst),
        match_replace_in_scope_only: p.match_replace_in_scope_only.load(Ordering::SeqCst),
        ws_match_replace_in_scope_only: p.ws_match_replace_in_scope_only.load(Ordering::SeqCst),
    }
}

#[tauri::command]
fn proxy_options_set(state: State<'_, Arc<AppState>>, opts: ProxyOptionsDto) -> ProxyOptionsDto {
    let p = &state.proxy;
    p.intercept_requests
        .store(opts.intercept_requests, Ordering::SeqCst);
    p.intercept_responses
        .store(opts.intercept_responses, Ordering::SeqCst);
    p.fix_request_newlines
        .store(opts.fix_request_newlines, Ordering::SeqCst);
    p.update_content_length_requests
        .store(opts.update_content_length_requests, Ordering::SeqCst);
    p.update_content_length_responses
        .store(opts.update_content_length_responses, Ordering::SeqCst);
    p.unpack_gzip.store(opts.unpack_gzip, Ordering::SeqCst);
    p.unpack_requests
        .store(opts.unpack_requests, Ordering::SeqCst);
    p.unhide_hidden_fields
        .store(opts.unhide_hidden_fields, Ordering::SeqCst);
    p.highlight_unhidden
        .store(opts.highlight_unhidden, Ordering::SeqCst);
    p.enable_disabled_fields
        .store(opts.enable_disabled_fields, Ordering::SeqCst);
    p.remove_length_limits
        .store(opts.remove_length_limits, Ordering::SeqCst);
    p.remove_js_validation
        .store(opts.remove_js_validation, Ordering::SeqCst);
    p.remove_all_java_script
        .store(opts.remove_all_java_script, Ordering::SeqCst);
    p.remove_object_tags
        .store(opts.remove_object_tags, Ordering::SeqCst);
    p.https_links_to_http
        .store(opts.https_links_to_http, Ordering::SeqCst);
    p.remove_secure_flag
        .store(opts.remove_secure_flag, Ordering::SeqCst);
    p.strip_security_headers
        .store(opts.strip_security_headers, Ordering::SeqCst);
    p.http10.store(opts.http10, Ordering::SeqCst);
    p.http10_responses
        .store(opts.http10_responses, Ordering::SeqCst);
    p.close_requests
        .store(opts.close_requests, Ordering::SeqCst);
    p.close_responses
        .store(opts.close_responses, Ordering::SeqCst);
    p.strip_proxy_headers
        .store(opts.strip_proxy_headers, Ordering::SeqCst);
    p.remove_unsupported_encodings
        .store(opts.remove_unsupported_encodings, Ordering::SeqCst);
    p.strip_ws_extensions
        .store(opts.strip_ws_extensions, Ordering::SeqCst);
    p.disable_web_interface
        .store(opts.disable_web_interface, Ordering::SeqCst);
    p.suppress_errors
        .store(opts.suppress_errors, Ordering::SeqCst);
    p.dont_log.store(opts.dont_log, Ordering::SeqCst);
    p.log_out_of_scope
        .store(opts.log_out_of_scope, Ordering::SeqCst);
    p.match_replace_in_scope_only
        .store(opts.match_replace_in_scope_only, Ordering::SeqCst);
    p.ws_match_replace_in_scope_only
        .store(opts.ws_match_replace_in_scope_only, Ordering::SeqCst);
    opts
}

#[tauri::command]
fn proxy_response_rules_list(state: State<'_, Arc<AppState>>) -> Vec<ProxyRuleDto> {
    state
        .proxy
        .response_rules
        .read()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, r)| ProxyRuleDto {
            id: format!("prr-{}", i),
            enabled: r.enabled,
            boolean_op: r.boolean_op.clone(),
            match_item: r.match_item.clone(),
            relationship: r.relationship.clone(),
            condition: r.condition.clone(),
        })
        .collect()
}

#[tauri::command]
fn proxy_response_rules_save(state: State<'_, Arc<AppState>>, rules: Vec<ProxyRuleDto>) {
    let mapped: Vec<ProxyRule> = rules
        .into_iter()
        .map(|r| ProxyRule::of(r.enabled, &r.boolean_op, &r.match_item, &r.relationship, &r.condition))
        .collect();
    *state.proxy.response_rules.write().unwrap() = mapped;
}

#[tauri::command]
fn proxy_rules_list(state: State<'_, Arc<AppState>>) -> Vec<ProxyRuleDto> {
    state
        .proxy
        .request_rules
        .read()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, r)| ProxyRuleDto {
            id: format!("pr-{}", i),
            enabled: r.enabled,
            boolean_op: r.boolean_op.clone(),
            match_item: r.match_item.clone(),
            relationship: r.relationship.clone(),
            condition: r.condition.clone(),
        })
        .collect()
}

#[tauri::command]
fn proxy_rules_save(state: State<'_, Arc<AppState>>, rules: Vec<ProxyRuleDto>) {
    let mapped: Vec<ProxyRule> = rules
        .into_iter()
        .map(|r| ProxyRule::of(r.enabled, &r.boolean_op, &r.match_item, &r.relationship, &r.condition))
        .collect();
    *state.proxy.request_rules.write().unwrap() = mapped;
}

const BROWSER_NOISE_ENABLED_KEY: &str = "browser.suppressNoise";
const BROWSER_NOISE_HOSTS_KEY: &str = "browser.noiseHosts";
const BROWSER_START_URL_KEY: &str = "browser.startUrl";
const BROWSER_START_URL_MIGRATED_KEY: &str = "browser.startUrlMigratedStartPage";

/// Pure browser-plumbing telemetry, update, Safe Browsing, Autofill, Optimization Guide,
/// OCSP/CRL, and captive-portal host patterns. Intentionally excludes real web-app hosts
/// such as `accounts.google.com`, `www.google.com`, `oauth2.googleapis.com`, `fonts.googleapis.com`,
/// and `localhost`/`127.0.0.1`.
const DEFAULT_BROWSER_NOISE_HOSTS: &[&str] = &[
    // Chromium / Google Chrome background plumbing
    "update.googleapis.com",
    "clients1.google.com",
    "clients2.google.com",
    "clients3.google.com",
    "clients4.google.com",
    "clients5.google.com",
    "clients6.google.com",
    "clients2.googleusercontent.com",
    "clientservices.googleapis.com",
    "safebrowsing.googleapis.com",
    "safebrowsing-cache.google.com",
    "sb-ssl.google.com",
    "optimizationguide-pa.googleapis.com",
    "content-autofill.googleapis.com",
    "chromewebstore.googleapis.com",
    "chromefeedcontentsuggestions-pa.googleapis.com",
    "chromesyncpasswords-pa.googleapis.com",
    "oauthaccountmanager.googleapis.com",
    "peoplestack-pa.googleapis.com",
    "chromiumdash.appspot.com",
    "translate.googleapis.com",
    "translate-pa.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "*.gvt1.com",
    "*.gvt2.com",
    "mtalk.google.com",
    "*.mtalk.google.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "chrome.cloudflare-dns.com",
    "dns.google",
    // PKI / OCSP / CRL certificate status noise
    "pki.goog",
    "*.pki.goog",
    "ocsp.*",
    "ocsp2.*",
    "crl.*",
    "crl3.*",
    "crl4.*",
    "crls.*",
    // External browser probes (Firefox / Safari / Apple / Edge)
    "detectportal.firefox.com",
    "firefox.settings.services.mozilla.com",
    "incoming.telemetry.mozilla.org",
    "push.services.mozilla.com",
    "aus5.mozilla.org",
    "shavar.services.mozilla.com",
    "contile.services.mozilla.com",
    "merino.services.mozilla.com",
    "location.services.mozilla.com",
    "snippets.cdn.mozilla.net",
    "normandy.cdn.mozilla.net",
    "captive.apple.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "gsp-ssl.ls.apple.com",
    "gspe1-ssl.ls.apple.com",
    "configuration.apple.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "config.edge.skype.com",
    "edge.microsoft.com",
    "smartscreen.microsoft.com",
    "nav-edge.smartscreen.microsoft.com",
    "arc.msn.com",
    "ntp.msn.com",
    "events.data.microsoft.com",
];

fn default_browser_noise_hosts() -> Vec<String> {
    DEFAULT_BROWSER_NOISE_HOSTS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn normalize_noise_host(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.starts_with('#') {
        return String::new();
    }
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    if let Some(idx) = s.find('/') {
        s = s[..idx].to_string();
    }
    if let Some(idx) = s.find('?') {
        s = s[..idx].to_string();
    }
    s.trim().trim_end_matches('.').to_string()
}

fn normalize_noise_hosts(hosts: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for h in hosts {
        let norm = normalize_noise_host(&h);
        if norm.is_empty() {
            continue;
        }
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

pub(crate) fn is_noise_host_match(patterns: &[String], host: &str, port: i32) -> bool {
    let clean = host.trim();
    if clean.is_empty() {
        return false;
    }
    TlsPassThrough::matches(patterns, clean, port)
}

fn build_chromium_proxy_bypass_list(suppress_noise: bool, noise_hosts: &[String]) -> String {
    let mut parts = vec!["<-loopback>".to_string()];
    if suppress_noise {
        for raw in noise_hosts {
            let norm = normalize_noise_host(raw);
            if !norm.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(&norm)) {
                parts.push(norm);
            }
        }
    }
    parts.join(";")
}

fn json_deep_merge(target: &mut serde_json::Value, patch: serde_json::Value) {
    match (target, patch) {
        (serde_json::Value::Object(t_map), serde_json::Value::Object(p_map)) => {
            for (k, v) in p_map {
                json_deep_merge(t_map.entry(k).or_insert(serde_json::Value::Null), v);
            }
        }
        (slot, val) => *slot = val,
    }
}

/// Resets Chromium's crash flag in `Default/Preferences` so force-closing the browser
/// never triggers a "Restore pages?" bubble on the next launch.
fn seed_chromium_crash_clean_state(profile: &Path) {
    let default_dir = profile.join("Default");
    if fs::create_dir_all(&default_dir).is_err() {
        return;
    }
    let prefs_path = default_dir.join("Preferences");
    let mut root = fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

    let patch = serde_json::json!({
        "profile": {
            "exit_type": "Normal",
            "exited_cleanly": true
        }
    });
    json_deep_merge(&mut root, patch);
    if let Ok(serialized) = serde_json::to_string_pretty(&root) {
        let _ = fs::write(&prefs_path, serialized);
    }
}

/// Seeds Chromium `Default/Preferences` cleanly (deep-merging into existing preferences
/// when profile persistence is enabled) to silence Google sign-in/sync prompts, password
/// manager bubbles, Safe Browsing, Omnibox search suggest, Autofill crowdsourcing,
/// Optimization Guide, DNS prefetching, Translate, Media Router, and Privacy Sandbox.
fn seed_chromium_clean_preferences(profile: &Path) {
    let default_dir = profile.join("Default");
    if fs::create_dir_all(&default_dir).is_err() {
        return;
    }
    let prefs_path = default_dir.join("Preferences");
    let mut root = fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

    let patch = serde_json::json!({
        "browser": {
            "has_seen_welcome_page": true,
            "check_default_browser": false,
            "enable_spellchecking": false
        },
        "safebrowsing": {
            "enabled": false,
            "enhanced": false,
            "scout_reporting_enabled": false
        },
        "search": {
            "suggest_enabled": false
        },
        "alternate_error_pages": {
            "enabled": false
        },
        "autofill": {
            "enabled": false,
            "profile_enabled": false,
            "credit_card_enabled": false,
            "iban_enabled": false
        },
        "translate": {
            "enabled": false
        },
        "dns_prefetching": {
            "enabled": false
        },
        "net": {
            "network_prediction_options": 2
        },
        "signin": {
            "allowed": false,
            "allowed_on_next_startup": false
        },
        "account_consistency": 0,
        "sync_disabled": true,
        "optimization_guide": {
            "hints_fetcher_enabled": false
        },
        "media_router": {
            "enable_media_router": false
        },
        "privacy_sandbox": {
            "m1": {
                "topics_enabled": false,
                "fledge_enabled": false,
                "ad_measurement_enabled": false
            }
        },
        "credentials_enable_service": false,
        "credentials_enable_autosignin": false,
        "profile": {
            "password_manager_enabled": false,
            "password_manager_leak_detection": false,
            "exit_type": "Normal",
            "exited_cleanly": true
        }
    });

    json_deep_merge(&mut root, patch);
    if let Ok(serialized) = serde_json::to_string_pretty(&root) {
        let _ = fs::write(&prefs_path, serialized);
    }
}

fn seed_chromium_homepage_preference(profile: &Path, home_url: &str) {
    let default_dir = profile.join("Default");
    if fs::create_dir_all(&default_dir).is_err() {
        return;
    }
    let prefs_path = default_dir.join("Preferences");
    let mut root = fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

    let patch = serde_json::json!({
        "homepage": home_url,
        "homepage_is_newtabpage": false,
        "browser": {
            "show_home_button": true
        }
    });
    json_deep_merge(&mut root, patch);
    if let Ok(serialized) = serde_json::to_string_pretty(&root) {
        let _ = fs::write(&prefs_path, serialized);
    }
}

pub(crate) fn sync_effective_tls_passthrough(state: &AppState) {
    let mut effective: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for r in state.tls_passthrough.read().unwrap().iter() {
        if !r.enabled || r.host.trim().is_empty() {
            continue;
        }
        let entry = if r.port.trim().is_empty() {
            r.host.trim().to_string()
        } else {
            format!("{}:{}", r.host.trim(), r.port.trim())
        };
        if seen.insert(entry.to_ascii_lowercase()) {
            effective.push(entry);
        }
    }

    if state.browser_noise_enabled.load(Ordering::SeqCst) {
        for h in state.browser_noise_hosts.read().unwrap().iter() {
            let clean = h.trim();
            if !clean.is_empty() && seen.insert(clean.to_ascii_lowercase()) {
                effective.push(clean.to_string());
            }
        }
    }

    if state.mcp.config.read().unwrap().bypass_llm_apis {
        for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            if seen.insert(h.to_ascii_lowercase()) {
                effective.push((*h).to_string());
            }
        }
    }

    let settings = state.ctx.settings();
    if settings
        .get("proxy.tls.passthrough.rules.json", "")
        .trim()
        .is_empty()
    {
        if let Ok(serialized) = serde_json::to_string(&*state.tls_passthrough.read().unwrap()) {
            settings.set("proxy.tls.passthrough.rules.json", &serialized);
        }
    }
    TlsPassThrough::set_entries(&settings, &effective);
    tun_capture::sync_live_tun_bypass(state);
}

fn current_browser_noise_dto(state: &AppState) -> BrowserNoiseConfigDto {
    BrowserNoiseConfigDto {
        enabled: state.browser_noise_enabled.load(Ordering::SeqCst),
        start_url: state.browser_start_url.read().unwrap().clone(),
        hosts: state.browser_noise_hosts.read().unwrap().clone(),
        default_hosts: default_browser_noise_hosts(),
        suppressed_count: state.suppressed_noise_count.load(Ordering::SeqCst),
    }
}

#[tauri::command]
fn browser_noise_config_get(state: State<'_, Arc<AppState>>) -> BrowserNoiseConfigDto {
    current_browser_noise_dto(&state)
}

#[tauri::command]
fn browser_noise_config_save(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
    start_url: String,
    hosts: Vec<String>,
) -> BrowserNoiseConfigDto {
    let cleaned_hosts = normalize_noise_hosts(hosts);
    let cleaned_url = if start_url.trim().is_empty() {
        browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
    } else {
        start_url.trim().to_string()
    };

    state.browser_noise_enabled.store(enabled, Ordering::SeqCst);
    *state.browser_noise_hosts.write().unwrap() = cleaned_hosts.clone();
    *state.browser_start_url.write().unwrap() = cleaned_url.clone();

    let settings = state.ctx.settings();
    settings.set(
        BROWSER_NOISE_ENABLED_KEY,
        if enabled { "true" } else { "false" },
    );
    settings.set(BROWSER_NOISE_HOSTS_KEY, &cleaned_hosts.join("\n"));
    settings.set(BROWSER_START_URL_KEY, &cleaned_url);
    settings.set(BROWSER_START_URL_MIGRATED_KEY, "true");

    sync_effective_tls_passthrough(&state);
    mcp::sync_live_agent_files(&state);
    current_browser_noise_dto(&state)
}

#[tauri::command]
fn browser_noise_config_reset(state: State<'_, Arc<AppState>>) -> BrowserNoiseConfigDto {
    let defaults = default_browser_noise_hosts();
    state.browser_noise_enabled.store(true, Ordering::SeqCst);
    *state.browser_noise_hosts.write().unwrap() = defaults.clone();
    *state.browser_start_url.write().unwrap() = browser_home::BUILTIN_START_PAGE_TOKEN.to_string();

    let settings = state.ctx.settings();
    settings.set(BROWSER_NOISE_ENABLED_KEY, "true");
    settings.set(BROWSER_NOISE_HOSTS_KEY, &defaults.join("\n"));
    settings.set(BROWSER_START_URL_KEY, browser_home::BUILTIN_START_PAGE_TOKEN);
    settings.set(BROWSER_START_URL_MIGRATED_KEY, "true");

    sync_effective_tls_passthrough(&state);
    mcp::sync_live_agent_files(&state);
    current_browser_noise_dto(&state)
}

#[tauri::command]
fn browser_noise_add_host(
    state: State<'_, Arc<AppState>>,
    host: String,
) -> BrowserNoiseConfigDto {
    let norm = normalize_noise_host(&host);
    if !norm.is_empty() {
        let mut guard = state.browser_noise_hosts.write().unwrap();
        if !guard.iter().any(|h| h.eq_ignore_ascii_case(&norm)) {
            guard.push(norm);
            let joined = guard.join("\n");
            drop(guard);
            state.ctx.settings().set(BROWSER_NOISE_HOSTS_KEY, &joined);
        }
        state.browser_noise_enabled.store(true, Ordering::SeqCst);
        state.ctx.settings().set(BROWSER_NOISE_ENABLED_KEY, "true");
        sync_effective_tls_passthrough(&state);
    mcp::sync_live_agent_files(&state);
    }
    current_browser_noise_dto(&state)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DetectedBrowserDto {
    kind: String,
    label: String,
    path: String,
    degoogled: bool,
    active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserEngineInfoDto {
    active_path: Option<String>,
    active_label: String,
    active_degoogled: bool,
    configured_path: String,
    configured_valid: bool,
    detected: Vec<DetectedBrowserDto>,
    ungoogled_install_hint: String,
    platform: String,
}

#[tauri::command]
fn browser_engine_info(state: State<'_, Arc<AppState>>) -> BrowserEngineInfoDto {
    let settings = state.ctx.settings();
    let configured_path = BrowserFlags::binary_path(Some(&settings));
    let configured_valid =
        !configured_path.is_empty() && EmbeddedBrowser::runnable(Path::new(&configured_path));
    let active_path = EmbeddedBrowser::resolve_binary(Some(&configured_path));
    let (active_label, active_degoogled) = match active_path.as_deref() {
        Some(p) => {
            let (_, label, degoogled) = EmbeddedBrowser::classify_browser_path(p);
            (label.to_string(), degoogled)
        }
        None => ("Not found".to_string(), false),
    };
    let detected = EmbeddedBrowser::detect_installed_browsers()
        .into_iter()
        .map(|b| {
            let active = active_path
                .as_deref()
                .map(|a| {
                    if cfg!(target_os = "windows") {
                        a.eq_ignore_ascii_case(&b.path)
                    } else {
                        a == b.path
                    }
                })
                .unwrap_or(false);
            DetectedBrowserDto {
                kind: b.kind,
                label: b.label,
                path: b.path,
                degoogled: b.degoogled,
                active,
            }
        })
        .collect();
    let (platform, ungoogled_install_hint) = if cfg!(target_os = "macos") {
        ("macos", "brew install --cask ungoogled-chromium")
    } else if cfg!(target_os = "windows") {
        (
            "windows",
            "https://github.com/ungoogled-software/ungoogled-chromium-windows/releases",
        )
    } else {
        (
            "linux",
            "https://ungoogled-software.github.io/ungoogled-chromium-binaries/",
        )
    };
    BrowserEngineInfoDto {
        active_path,
        active_label,
        active_degoogled,
        configured_path,
        configured_valid,
        detected,
        ungoogled_install_hint: ungoogled_install_hint.to_string(),
        platform: platform.to_string(),
    }
}

struct ChromiumLaunchOptions<'a> {
    profile: &'a Path,
    port: i32,
    spki: &'a str,
    bypass_list: &'a str,
    suppress_noise: bool,
    relax_security: bool,
    stealth_mode: bool,
    guest_mode: bool,
    cdp_port: Option<u16>,
}

fn build_chromium_launch_args(opts: &ChromiumLaunchOptions<'_>) -> Vec<String> {
    let mut disable_features = vec![
        "ChromeWhatsNewUI",
        "HttpsUpgrades",
        "TrackingProtection3pcd",
        "HttpsFirstModeV2",
        "HttpsFirstBalancedMode",
        "HttpsFirstBalancedModeAutoEnable",
        "Translate",
        // Disable browser-level Google sign-in promos, account consistency, FedCM One Tap,
        // and password manager popups while preserving standard web OAuth 2.0 / OIDC flows.
        "AccountConsistency",
        "FedCm",
        "FedCmAutoSelectedFlag",
        "FedCmIdPRegistration",
        "UnoDesktop",
        "SignInProfileCreation",
        "SyncPromoAfterSigninIntercept",
        "PasswordManagerOnboarding",
        "PasswordLeakDetection",
    ];
    if opts.suppress_noise {
        disable_features.extend([
            "OptimizationHints",
            "OptimizationGuideModelDownloading",
            "OptimizationHintsFetching",
            "OptimizationTargetPrediction",
            "OptimizationGuideFetchingForSRP",
            "MediaRouter",
            "DialMediaRouteProvider",
            "GlobalMediaControls",
            "AutofillServerCommunication",
            "AutofillEnableAccountWalletStorage",
            "InterestFeedContentSuggestions",
            "FeedPositionStudy",
            "SafeBrowsingEnhancedProtection",
            "SafeBrowsingAsyncRealTimeCheck",
            "HashPrefixRealTimeLookups",
            "PrivacySandboxSettings4",
            "PrivacySandboxAdsAPIsOverride",
            "BrowsingTopics",
            "AttributionReportingCrossAppWeb",
            "CertificateTransparencyComponentUpdater",
            "SCTAuditing",
            "DnsOverHttps",
            "AsyncDns",
            "PreloadMediaEngagementData",
            "NetworkTimeServiceQuerying",
            "LensOverlay",
            "SidePanelPinning",
            "TabOrganization",
            "Compose",
        ]);
    }

    let mut args = vec![
        format!("--user-data-dir={}", opts.profile.display()),
        format!("--proxy-server=http://127.0.0.1:{}", opts.port),
        format!("--proxy-bypass-list={}", opts.bypass_list),
        format!("--ignore-certificate-errors-spki-list={}", opts.spki),
        "--test-type".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--hide-crash-restore-bubble".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-sync".to_string(),
        "--disable-signin-promo".to_string(),
        "--disable-signin-scoped-device-id".to_string(),
        "--disable-component-update".to_string(),
        "--disable-quic".to_string(),
        "--disk-cache-size=0".to_string(),
        "--password-store=basic".to_string(),
    ];

    if opts.guest_mode {
        args.push("--guest".to_string());
    }

    if let Some(cdp_port) = opts.cdp_port {
        args.push(format!("--remote-debugging-port={}", cdp_port));
        args.push("--remote-debugging-address=127.0.0.1".to_string());
    }

    // In stealth mode (nodriver-inspired), avoid blanket --ignore-certificate-errors,
    // --deny-permission-prompts (which flips Notification.permission to 'denied'), and
    // --disable-extensions (redundant in an isolated profile and a classic automation tell).
    if opts.relax_security || !opts.stealth_mode {
        args.push("--ignore-certificate-errors".to_string());
    }

    if opts.suppress_noise {
        args.extend([
            "--disable-client-side-phishing-detection".to_string(),
            "--disable-domain-reliability".to_string(),
            "--disable-default-apps".to_string(),
            "--disable-component-extensions-with-background-pages".to_string(),
            "--disable-breakpad".to_string(),
            "--disable-crash-reporter".to_string(),
            "--metrics-recording-only".to_string(),
            "--no-pings".to_string(),
            "--homepage=about:blank".to_string(),
        ]);
        if !opts.stealth_mode {
            args.extend([
                "--disable-extensions".to_string(),
                "--deny-permission-prompts".to_string(),
                "--disable-notifications".to_string(),
            ]);
        }
    }

    if opts.relax_security {
        args.push("--disable-web-security".to_string());
        args.push("--allow-running-insecure-content".to_string());
        args.push("--allow-insecure-localhost".to_string());
        args.push("--disable-popup-blocking".to_string());
        args.push("--disable-site-isolation-trials".to_string());
        disable_features.extend([
            "BlockInsecurePrivateNetworkRequests",
            "PrivateNetworkAccessSendPreflights",
            "PrivateNetworkAccessRespectPreflightResults",
            "AutoupgradeMixedContent",
            "CrossOriginOpenerPolicy",
            "CrossOriginEmbedderPolicy",
        ]);
    }
    args.push(format!("--disable-features={}", disable_features.join(",")));
    args
}

fn launch_proxy_browser(
    state: &AppState,
    start_url: Option<&str>,
    relax_security: bool,
    force_cdp: bool,
) -> Option<String> {
    let server = &state.proxy;
    let settings = server.settings();
    let custom_bin = BrowserFlags::binary_path(Some(&settings));
    let Some(binary) = EmbeddedBrowser::resolve_binary(Some(&custom_bin)) else {
        return Some(EmbeddedBrowser::NO_BROWSER.to_string());
    };
    let port = {
        let listeners = server.listeners().lock().unwrap().clone();
        let mut found = -1;
        for l in listeners {
            let g = l.lock().unwrap();
            if g.running {
                found = g.port;
                break;
            }
        }
        found
    };
    if port < 0 {
        return Some(
            "No proxy listener is running. Enable one on the proxy options tab first.".to_string(),
        );
    }
    let spki = match server.ca().spki_fingerprint() {
        Ok(s) => s,
        Err(e) => return Some(format!("Could not read the CA fingerprint: {}", e)),
    };
    let stealth_mode = BrowserFlags::stealth_mode(Some(&settings));
    let guest_mode = BrowserFlags::guest_mode(Some(&settings));
    let cdp_enabled = force_cdp || BrowserFlags::cdp_enabled(Some(&settings));
    let cdp_port = if cdp_enabled {
        browser_cdp::pick_ephemeral_loopback_port().ok()
    } else {
        None
    };
    let keep = !guest_mode && BrowserFlags::stores_data(Some(&settings));
    let profile = if keep {
        let configured = settings.get(BrowserFlags::DATA_FOLDER, "");
        if configured.trim().is_empty() {
            user_home().join(".rustsuite").join("browser")
        } else {
            PathBuf::from(configured.trim())
        }
    } else {
        static BROWSER_PROFILE_SEQ: AtomicU64 = AtomicU64::new(1);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = BROWSER_PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rust-suite-browser-{}-{}-{}",
            std::process::id(),
            stamp,
            seq
        ))
    };
    if let Err(e) = fs::create_dir_all(&profile) {
        return Some(format!("Could not create browser profile directory: {}", e));
    }
    for sub in [
        "Default/Cache",
        "Default/Code Cache",
        "Default/GPUCache",
        "Default/Service Worker/CacheStorage",
        "Cache",
        "GPUCache",
    ] {
        let p = profile.join(sub);
        if p.exists() {
            let _ = fs::remove_dir_all(&p);
        }
    }

    let suppress_noise = state.browser_noise_enabled.load(Ordering::SeqCst);
    let noise_hosts = state.browser_noise_hosts.read().unwrap().clone();
    if suppress_noise {
        seed_chromium_clean_preferences(&profile);
    } else {
        seed_chromium_crash_clean_state(&profile);
    }

    let bypass_list = build_chromium_proxy_bypass_list(suppress_noise, &noise_hosts);
    let mut args = build_chromium_launch_args(&ChromiumLaunchOptions {
        profile: &profile,
        port,
        spki: &spki,
        bypass_list: &bypass_list,
        suppress_noise,
        relax_security,
        stealth_mode,
        guest_mode,
        cdp_port,
    });
    args.extend(BrowserFlags::from_settings(Some(&settings)));
    #[cfg(target_os = "macos")]
    {
        args.push("--use-mock-keychain".to_string());
    }
    args.push("--new-window".to_string());
    let raw_start = match start_url {
        Some(u) if !u.trim().is_empty() => u.trim().to_string(),
        _ => {
            let default_start = state.browser_start_url.read().unwrap().clone();
            if default_start.trim().is_empty() {
                browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
            } else {
                default_start
            }
        }
    };

    let home_file_url = {
        let proj = state.project.read().unwrap().clone();
        let mcp_st = mcp::current_status_dto(state);
        let ca_pem = server.ca().ca_certificate_pem().unwrap_or_default();

        let ctx = browser_home::BrowserHomeContext {
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: port,
            intercept_enabled: server.intercepting_enabled.load(Ordering::SeqCst),
            noise_filter_enabled: suppress_noise,
            noise_host_count: noise_hosts.len(),
            project_name: proj.name,
            mcp_running: mcp_st.running,
            ca_pem,
        };
        browser_home::write_browser_home_page(&profile, &ctx).ok()
    };

    let target_url = if raw_start.eq_ignore_ascii_case(browser_home::BUILTIN_START_PAGE_TOKEN) {
        home_file_url.clone().unwrap_or_else(|| "about:blank".to_string())
    } else {
        raw_start
    };
    if let Some(ref home_url) = home_file_url {
        seed_chromium_homepage_preference(&profile, home_url);
        args.retain(|a| !a.starts_with("--homepage="));
        args.push(format!("--homepage={}", home_url));
    }
    args.push(target_url);

    let child = match Command::new(&binary)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Some(format!("Failed to launch the browser: {}", e)),
    };
    let child_arc = Arc::new(Mutex::new(child));
    let cleanup_profile = if keep { None } else { Some(profile.clone()) };
    EmbeddedBrowser::track(Some(Arc::clone(&child_arc)), cleanup_profile);
    state.browser_cdp.set_port(cdp_port);
    let cdp_state_for_cleanup = Arc::clone(&state.browser_cdp);
    let _ = thread::Builder::new()
        .name("rust-suite-browser-cleanup".to_string())
        .spawn(move || {
            loop {
                let done = matches!(
                    child_arc.lock().unwrap_or_else(|e| e.into_inner()).try_wait(),
                    Ok(Some(_)) | Err(_)
                );
                if done {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
            if cdp_port.is_some() && cdp_state_for_cleanup.port() == cdp_port {
                cdp_state_for_cleanup.set_port(None);
            }
            if !keep {
                let _ = fs::remove_dir_all(&profile);
            }
        });
    None
}

#[tauri::command]
fn launch_browser(state: State<'_, Arc<AppState>>, start_url: Option<String>) -> Option<String> {
    let relax = state
        .ctx
        .settings()
        .get(BrowserFlags::RELAX_KEY, "false")
        == "true";
    launch_proxy_browser(&state, start_url.as_deref(), relax, false)
}

#[tauri::command]
fn proxy_history(state: State<'_, Arc<AppState>>) -> Vec<HttpEntryDto> {
    let deleted = state.deleted_ids.read().unwrap().clone();
    let snap: Vec<(u64, LogEntry)> = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter()
            .rev()
            .filter(|(id, _)| !deleted.contains(id))
            .cloned()
            .collect()
    };
    snap.iter()
        .map(|(id, e)| entry_to_summary_dto(*id, &state, e))
        .collect()
}

#[tauri::command]
fn proxy_entry_detail(
    state: State<'_, Arc<AppState>>,
    id: u64,
) -> Result<HttpEntryDetailDto, String> {
    let entry = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter()
            .find(|(eid, _)| *eid == id)
            .map(|(_, e)| e.clone())
            .ok_or_else(|| format!("Entry {} not found", id))?
    };
    Ok(entry_to_detail_dto(id, &state, &entry))
}

#[tauri::command]
fn proxy_search_entry_ids(
    state: State<'_, Arc<AppState>>,
    query: String,
    regex: bool,
    case_sensitive: bool,
) -> Result<Vec<u64>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let compiled = if regex {
        Some(
            regex::RegexBuilder::new(q)
                .case_insensitive(!case_sensitive)
                .size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|e| format!("Invalid regex: {}", e))?,
        )
    } else {
        None
    };
    let needle_lower = q.to_lowercase();
    let deleted = state.deleted_ids.read().unwrap().clone();
    let snap: Vec<(u64, LogEntry)> = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter()
            .rev()
            .filter(|(id, _)| !deleted.contains(id))
            .cloned()
            .collect()
    };

    let mut matched_ids = Vec::new();
    for (id, entry) in &snap {
        // 1. Cheap metadata check (0 disk I/O)
        let svc = entry.service();
        let meta_hay = format!(
            "{} {} {} {} {} {}",
            entry.method(),
            svc.url(),
            entry.path_and_query(),
            entry.title(),
            entry.notes(),
            entry.cookies(),
        );
        let meta_hit = match &compiled {
            Some(re) => re.is_match(&meta_hay),
            None => {
                if case_sensitive {
                    meta_hay.contains(q)
                } else {
                    meta_hay.to_lowercase().contains(&needle_lower)
                }
            }
        };
        if meta_hit {
            matched_ids.push(*id);
            continue;
        }
        // 2. For literal searches >= 3 bytes, consult 64-byte trigram Bloom filter first (skips 95%+ without touching redb).
        if !regex && !state.project_db.bloom_might_contain(*id, q) {
            continue;
        }
        // 3. Hydrate raw bodies on demand from redb + LZ4 for Bloom candidates / regex queries.
        let detail = entry_to_detail_dto(*id, &state, entry);
        let body_hit = match &compiled {
            Some(re) => re.is_match(&detail.request_raw) || re.is_match(&detail.response_raw),
            None => {
                if case_sensitive {
                    detail.request_raw.contains(q) || detail.response_raw.contains(q)
                } else {
                    detail.request_raw.to_lowercase().contains(&needle_lower)
                        || detail.response_raw.to_lowercase().contains(&needle_lower)
                }
            }
        };
        if body_hit {
            matched_ids.push(*id);
        }
    }
    Ok(matched_ids)
}

#[tauri::command]
fn proxy_delete_item(state: State<'_, Arc<AppState>>, id: u64) {
    state.deleted_ids.write().unwrap().insert(id);
    state.project_db.delete_http_entry(id);
    state.attack_surface.bump_and_emit("entry_deleted");
}

#[tauri::command]
fn update_entry_highlight(state: State<'_, Arc<AppState>>, id: u64, color: Option<String>) {
    let normalized = normalize_highlight_color(color);
    state
        .highlights
        .write()
        .unwrap()
        .insert(id, normalized.clone());
    let entry_opt = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter().find(|(eid, _)| *eid == id).map(|(_, e)| e.clone())
    };
    if let Some(entry) = entry_opt {
        entry.set_highlight(normalized.clone());
        state.project_db.update_http_meta(id, normalized, &entry);
    }
}

#[tauri::command]
fn proxy_clear_history(state: State<'_, Arc<AppState>>) {
    state.entry_index.lock().unwrap().clear();
    state.deleted_ids.write().unwrap().clear();
    state.highlights.write().unwrap().clear();
    state.ctx.store().clear();
    state.project_db.clear_http_history();
    state.attack_surface.bump_and_emit("history_cleared");
}

#[tauri::command]
fn logger_set_enabled(state: State<'_, Arc<AppState>>, enabled: bool) -> bool {
    state.logging_enabled.store(enabled, Ordering::SeqCst);
    enabled
}

#[tauri::command]
fn logger_config_get(state: State<'_, Arc<AppState>>) -> LoggerConfigDto {
    let mut cfg = state.logger_config.read().unwrap().clone();
    cfg.enabled = state.logging_enabled.load(Ordering::SeqCst);
    cfg
}

#[tauri::command]
fn logger_config_set(state: State<'_, Arc<AppState>>, mut cfg: LoggerConfigDto) -> LoggerConfigDto {
    cfg.enabled = state.logging_enabled.load(Ordering::SeqCst);
    *state.logger_config.write().unwrap() = cfg.clone();
    if let Ok(json) = serde_json::to_string(&cfg) {
        state.ctx.settings().set("logger.config.json", &json);
    }
    cfg
}

#[tauri::command]
fn ws_history(state: State<'_, Arc<AppState>>) -> Vec<WsFrameDto> {
    let idx = state.ws_index.lock().unwrap();
    idx.iter().rev().map(|(id, m)| ws_to_dto(*id, m)).collect()
}

#[tauri::command]
fn proxy_intercept_queue(state: State<'_, Arc<AppState>>) -> Vec<InterceptItemDto> {
    let map = state.pending_index.lock().unwrap();
    map.iter().map(|(id, p)| pending_to_dto(*id, p)).collect()
}

#[tauri::command]
fn proxy_intercept_resolve(
    state: State<'_, Arc<AppState>>,
    id: u64,
    action: String,
    edited_raw: Option<String>,
) {
    let target = {
        let map = state.pending_index.lock().unwrap();
        map.iter()
            .find(|(eid, _)| *eid == id)
            .map(|(_, p)| Arc::clone(p))
    };
    if let Some(p) = target {
        let act = if action == "drop" {
            InterceptAction::Drop
        } else {
            InterceptAction::Forward
        };
        let edited = edited_raw.map(|s| s.into_bytes());
        p.resolve(act, edited);
        state.proxy.intercept_queue().completed(p);
    }
}

#[tauri::command]
fn proxy_intercept_resolve_all(state: State<'_, Arc<AppState>>, action: String) {
    if action == "drop" {
        state
            .proxy
            .intercept_queue()
            .resolve_all(InterceptAction::Drop);
    } else {
        state.proxy.intercept_queue().release_all();
    }
}

#[tauri::command]
fn update_entry_note(state: State<'_, Arc<AppState>>, id: u64, notes: String) {
    let entry_opt = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter().find(|(eid, _)| *eid == id).map(|(_, e)| e.clone())
    };
    if let Some(entry) = entry_opt {
        entry.set_notes(Some(notes));
        let hl = state
            .highlights
            .read()
            .unwrap()
            .get(&id)
            .cloned()
            .flatten()
            .or_else(|| normalize_highlight_color(Some(entry.highlight())));
        state.project_db.update_http_meta(id, hl, &entry);
        project::mark_project_dirty(&state);
    }
}

#[tauri::command]
fn match_replace_list(state: State<'_, Arc<AppState>>) -> Vec<MatchReplaceRuleDto> {
    let mut out = Vec::new();
    for (i, r) in state.proxy.match_replace.read().unwrap().iter().enumerate() {
        out.push(MatchReplaceRuleDto {
            id: format!("http-{}", i),
            enabled: r.enabled,
            scope: "http".to_string(),
            item: r.r#type.clone(),
            name: r.name.clone(),
            match_pat: r.r#match.clone(),
            replace: r.replace.clone(),
            rule_type: if r.literal { "Literal" } else { "Regex" }.to_string(),
            comment: r.comment.clone(),
        });
    }
    for (i, r) in state
        .proxy
        .ws_match_replace
        .read()
        .unwrap()
        .iter()
        .enumerate()
    {
        out.push(MatchReplaceRuleDto {
            id: format!("ws-{}", i),
            enabled: r.enabled,
            scope: "ws".to_string(),
            item: r.r#type.clone(),
            name: r.name.clone(),
            match_pat: r.r#match.clone(),
            replace: r.replace.clone(),
            rule_type: if r.literal { "Literal" } else { "Regex" }.to_string(),
            comment: r.comment.clone(),
        });
    }
    out
}

#[tauri::command]
fn match_replace_save(state: State<'_, Arc<AppState>>, rules: Vec<MatchReplaceRuleDto>) {
    let mut http_rules = Vec::new();
    let mut ws_rules = Vec::new();
    for r in rules {
        let mapped = MatchReplaceRule {
            enabled: r.enabled,
            r#type: r.item,
            r#match: r.match_pat,
            replace: r.replace,
            comment: r.comment,
            name: r.name,
            literal: r.rule_type.eq_ignore_ascii_case("literal"),
        };
        if r.scope == "ws" {
            ws_rules.push(mapped);
        } else {
            http_rules.push(mapped);
        }
    }
    *state.proxy.match_replace.write().unwrap() = http_rules;
    *state.proxy.ws_match_replace.write().unwrap() = ws_rules;
}

#[tauri::command]
fn scope_list(state: State<'_, Arc<AppState>>) -> Vec<ScopeRuleDto> {
    let scope = state.ctx.scope();
    let mut out = Vec::new();
    for (i, r) in scope.include().read().unwrap().iter().enumerate() {
        out.push(ScopeRuleDto {
            id: format!("inc-{}", i),
            enabled: r.enabled,
            kind: "include".to_string(),
            prefix: r.describe(),
            include_subdomains: true,
        });
    }
    for (i, r) in scope.exclude().read().unwrap().iter().enumerate() {
        out.push(ScopeRuleDto {
            id: format!("exc-{}", i),
            enabled: r.enabled,
            kind: "exclude".to_string(),
            prefix: r.describe(),
            include_subdomains: true,
        });
    }
    out
}

#[tauri::command]
fn scope_save(state: State<'_, Arc<AppState>>, rules: Vec<ScopeRuleDto>) {
    let scope = state.ctx.scope();
    let mut inc = Vec::new();
    let mut exc = Vec::new();
    for r in rules {
        if let Some(mut rule) = ScopeRule::prefix(&r.prefix, r.include_subdomains) {
            rule.enabled = r.enabled;
            if r.kind == "exclude" {
                exc.push(rule);
            } else {
                inc.push(rule);
            }
        }
    }
    *scope.include().write().unwrap() = inc;
    *scope.exclude().write().unwrap() = exc;
    state.ctx.scope_changed();
    project::mark_project_dirty(&state);
    state.attack_surface.bump_and_emit("scope_changed");
}

// ---- Repeater & Rhai Custom Actions ----

struct DnsOverrideRestoreGuard {
    settings: Arc<rustsuite_core::core::settings::Settings>,
    previous: String,
}

impl Drop for DnsOverrideRestoreGuard {
    fn drop(&mut self) {
        self.settings
            .set(network_config::DNS_OVERRIDES, &self.previous);
    }
}

fn configure_redirect_options(
    opts: &mut HttpOptions,
    redir_mode: &str,
    scope: Arc<rustsuite_core::core::scope::Scope>,
) {
    match redir_mode.trim().to_ascii_lowercase().as_str() {
        "always" => {
            opts.follow_redirects = true;
            opts.redirect_filter = None;
        }
        "on_site" | "on-site" => {
            opts.follow_redirects = true;
            opts.redirect_filter = Some(Arc::new(|from: &HttpService, to: &HttpService| {
                from.host().eq_ignore_ascii_case(to.host())
                    && from.port() == to.port()
                    && from.secure() == to.secure()
            }));
        }
        "in_scope" | "in-scope" => {
            opts.follow_redirects = true;
            opts.redirect_filter = Some(Arc::new(move |_from: &HttpService, to: &HttpService| {
                scope.is_empty() || scope.is_in_scope(Some(to), None)
            }));
        }
        _ => {
            opts.follow_redirects = false;
            opts.redirect_filter = None;
        }
    }
}

#[tauri::command]
async fn repeater_send(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    req: RepeaterSendRequest,
) -> Result<RepeaterSendResponse, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let svc = HttpService::new(req.host.clone(), req.port, req.secure);
        let opt_cfg = req.options.as_ref();

        let normalize_crlf = opt_cfg
            .map(|o| o.normalize_crlf)
            .unwrap_or_else(|| req.normalize_line_endings.unwrap_or(true));
        let raw_text = if normalize_crlf {
            ensure_crlf(&req.raw_request)
        } else {
            req.raw_request.clone()
        };
        let raw_bytes =
            encode_http_request_with_charset(&raw_text, req.request_charset.as_deref());
        let msg = HttpMessage::new(raw_bytes);

        let mut opts = HttpOptions::default();
        let alpn_override = opt_cfg.map(|o| o.alpn_override).unwrap_or(false);
        opts.mode = if req.http2 {
            if alpn_override {
                HttpMode::Http2IgnoreAlpn
            } else {
                HttpMode::Http2
            }
        } else {
            HttpMode::Http1
        };
        opts.update_content_length = opt_cfg
            .map(|o| o.update_content_length)
            .unwrap_or_else(|| req.update_content_length.unwrap_or(true));
        opts.unpack_gzip = opt_cfg
            .map(|o| o.unpack_compressed)
            .unwrap_or_else(|| req.unpack_gzip.unwrap_or(true));
        opts.cookies_in_redirects = opt_cfg
            .map(|o| o.process_cookies)
            .unwrap_or_else(|| req.cookies_in_redirects.unwrap_or(true));
        opts.mode_across_hosts = opt_cfg
            .map(|o| o.enforce_protocol)
            .unwrap_or_else(|| req.mode_across_hosts.unwrap_or(false));
        if let Some(o) = opt_cfg {
            opts.keep_alive = o.reuse_h1;
            opts.h2_reuse = o.reuse_h2;
            opts.h2_strip_connection = o.strip_connection_h2;
            if let Some(ms) = o.timeout_ms {
                if ms > 0 {
                    let clamped = ms.min(i32::MAX as u64) as i32;
                    opts.read_timeout_ms = clamped;
                    opts.stream_timeout_ms = clamped;
                }
            }
        } else {
            if let Some(ka) = req.keep_alive {
                opts.keep_alive = ka;
            }
            if let Some(strip) = req.h2_strip_connection {
                opts.h2_strip_connection = strip;
            }
        }

        let redir_mode = opt_cfg
            .map(|o| o.follow_redirects.as_str())
            .or(req.redirect_mode.as_deref())
            .unwrap_or(if req.follow_redirects.unwrap_or(false) {
                "always"
            } else {
                "never"
            });
        configure_redirect_options(&mut opts, redir_mode, state.ctx.scope());
        opts.upstream = state.ctx.upstream_proxies().proxy_for(&svc);

        let sni_override = opt_cfg
            .and_then(|o| o.sni_override.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(svc.host()));

        let client = HttpClient;
        let res = if let (true, Some(sni)) = (svc.secure(), sni_override) {
            let _lock = state.sni_override_lock.lock().unwrap();
            match network_config::resolve(svc.host()) {
                Ok(resolved) => {
                    let settings = state.ctx.settings();
                    let previous = settings.get(network_config::DNS_OVERRIDES, "");
                    let injected = if previous.is_empty() {
                        format!("true\t{}\t{}", sni, resolved.addr)
                    } else {
                        format!("true\t{}\t{}\n{}", sni, resolved.addr, previous)
                    };
                    settings.set(network_config::DNS_OVERRIDES, &injected);
                    let _guard = DnsOverrideRestoreGuard { settings, previous };
                    let sni_svc = HttpService::new(sni.to_string(), svc.port(), true);
                    client.send(&sni_svc, &msg, &opts)
                }
                Err(_) => client.send(&svc, &msg, &opts),
            }
        } else {
            client.send(&svc, &msg, &opts)
        };

        let entry = state.ctx.record("repeater", svc, Some(msg));
        if let Some(ref resp) = res.response {
            entry.set_response(Some(resp.copy()));
            entry.set_duration_millis(res.millis);
        }
        record_and_emit(&app, &state, entry);

        let (status_code, raw_response, raw_response_base64, detected_charset, length) =
            match res.response {
                Some(ref resp) => {
                    let raw_bytes = resp.raw();
                    let (decoded, cs) = decode_http_bytes_for_ctx(&state.ctx, raw_bytes);
                    let b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
                    (resp.status_code(), decoded, b64, cs, raw_bytes.len())
                }
                None => (0, String::new(), String::new(), "UTF-8".to_string(), 0),
            };
        RepeaterSendResponse {
            status_code,
            length,
            response_bytes: length,
            elapsed_ms: res.millis,
            protocol: if req.http2 { "HTTP/2" } else { "HTTP/1.1" }.to_string(),
            detected_charset,
            raw_response,
            raw_response_base64,
            error: if res.error.is_empty() {
                None
            } else {
                Some(res.error)
            },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn repeater_run_script(
    state: State<'_, Arc<AppState>>,
    req: RunScriptRequest,
) -> Result<RunScriptResponse, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let svc = HttpService::new(req.host, req.port, req.secure);
        let request = HttpMessage::new(req.request_raw.into_bytes());
        let response = req
            .response_raw
            .filter(|s| !s.is_empty())
            .map(|s| HttpMessage::new(s.into_bytes()));
        let stop = AtomicBool::new(false);
        let run = state.ctx.scripts().run_custom_action(
            &req.script,
            svc,
            request,
            response,
            Box::new(|_clip| {}),
            &stop,
        );
        RunScriptResponse {
            status: format!("{:?}", run.status),
            log: run.log,
            error: run.error,
            millis: run.millis,
            new_request: run.new_request.map(|m| bytes_to_text(m.raw())),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

// ---- Intruder (Real Live Attack Engine) ----

fn parse_intruder_positions(template: &str) -> (Vec<String>, Vec<String>) {
    let mut parts = Vec::new();
    let mut defaults = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('§') {
        parts.push(rest[..start].to_string());
        let after_start = &rest[start + '§'.len_utf8()..];
        if let Some(end) = after_start.find('§') {
            defaults.push(after_start[..end].to_string());
            rest = &after_start[end + '§'.len_utf8()..];
        } else {
            parts.push(rest[start..].to_string());
            rest = "";
            break;
        }
    }
    parts.push(rest.to_string());
    (parts, defaults)
}

struct IntruderJob {
    index: usize,
    position: usize,
    payload_label: String,
    submitted_payloads: Vec<String>,
    is_baseline: bool,
    raw_request: String,
}

fn proper_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out: String = first.to_uppercase().collect();
            out.push_str(&chars.as_str().to_lowercase());
            out
        }
    }
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let pat = format!("(?i){}", regex::escape(needle));
    Regex::new(&pat)
        .map(|re| re.replace_all(haystack, replacement).into_owned())
        .unwrap_or_else(|_| haystack.to_string())
}

fn url_encode_key_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        let is_key = matches!(
            b,
            b' ' | b'!'
                | b'"'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b'/'
                | b':'
                | b';'
                | b'<'
                | b'='
                | b'>'
                | b'?'
                | b'@'
                | b'['
                | b'\\'
                | b']'
                | b'^'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
        ) || b < 0x20
            || b >= 0x7f;
        if is_key {
            out.push_str(&format!("%{:02X}", b));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn url_encode_all_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("%{:02X}", b));
    }
    out
}

fn url_encode_selected_chars(input: &str, chars_to_encode: &str) -> String {
    if chars_to_encode.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        if chars_to_encode.contains(ch) {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{:02X}", b));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn html_encode_key_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn html_encode_all_hex(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 6);
    for ch in input.chars() {
        out.push_str(&format!("&#x{:02x};", ch as u32));
    }
    out
}

fn compute_hash_hex(algo: &str, data: &[u8]) -> Result<String, String> {
    let norm = algo.trim().to_ascii_lowercase().replace(['-', '_', ' '], "");
    match norm.as_str() {
        "md5" => transforms::apply("hash", "MD5", data)
            .map(|b| hex_lower(&b))
            .map_err(|e| e.to_string()),
        "sha1" => transforms::apply("hash", "SHA-1", data)
            .map(|b| hex_lower(&b))
            .map_err(|e| e.to_string()),
        "sha224" => Ok(hex_lower(&Sha224::digest(data))),
        "sha256" => Ok(hex_lower(&Sha256::digest(data))),
        "sha384" => Ok(hex_lower(&Sha384::digest(data))),
        "sha512" => Ok(hex_lower(&Sha512::digest(data))),
        _ => Err(format!("Unsupported hash algorithm: {}", algo)),
    }
}

fn apply_payload_processing_rules(
    raw_payload: &str,
    base_value: &str,
    rules: &[PayloadProcessingRuleDto],
    url_encode_chars: Option<&str>,
) -> Option<String> {
    let mut val = raw_payload.to_string();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        match rule.rule_type.trim().to_ascii_lowercase().as_str() {
            "add_prefix" => {
                val = format!("{}{}", rule.param1, val);
            }
            "add_suffix" => {
                val.push_str(&rule.param1);
            }
            "match_replace" => {
                if !rule.param1.is_empty() {
                    if rule.is_regex {
                        let pat = if rule.case_sensitive {
                            rule.param1.clone()
                        } else {
                            format!("(?i){}", rule.param1)
                        };
                        if let Ok(re) = Regex::new(&pat) {
                            val = re.replace_all(&val, rule.param2.as_str()).into_owned();
                        }
                    } else if rule.case_sensitive {
                        val = val.replace(&rule.param1, &rule.param2);
                    } else {
                        val = replace_case_insensitive(&val, &rule.param1, &rule.param2);
                    }
                }
            }
            "substring" => {
                let start = rule.param1.trim().parse::<usize>().unwrap_or(0);
                let len = rule.param2.trim().parse::<usize>().unwrap_or(usize::MAX);
                val = val.chars().skip(start).take(len).collect();
            }
            "reverse_substring" => {
                let from_end = rule.param1.trim().parse::<usize>().unwrap_or(0);
                let len = rule.param2.trim().parse::<usize>().unwrap_or(usize::MAX);
                let chars: Vec<char> = val.chars().collect();
                let end = chars.len().saturating_sub(from_end);
                let start = end.saturating_sub(len);
                val = chars[start..end].iter().collect();
            }
            "modify_case" => {
                val = match rule.param1.trim().to_ascii_lowercase().as_str() {
                    "lower" | "lowercase" => val.to_lowercase(),
                    "upper" | "uppercase" => val.to_uppercase(),
                    "proper" | "proper_name" => proper_case(&val),
                    "proper_if_lower" => {
                        if val.chars().any(|c| c.is_alphabetic())
                            && !val.chars().any(|c| c.is_uppercase())
                        {
                            proper_case(&val)
                        } else {
                            val
                        }
                    }
                    "proper_if_upper" => {
                        if val.chars().any(|c| c.is_alphabetic())
                            && !val.chars().any(|c| c.is_lowercase())
                        {
                            proper_case(&val)
                        } else {
                            val
                        }
                    }
                    _ => val,
                };
            }
            "encode" => {
                val = match rule.param1.trim().to_ascii_lowercase().as_str() {
                    "url_key" | "url" => url_encode_key_chars(&val),
                    "url_all" => url_encode_all_bytes(val.as_bytes()),
                    "html_key" | "html" => html_encode_key_chars(&val),
                    "html_all" => html_encode_all_hex(&val),
                    "base64" => base64::engine::general_purpose::STANDARD.encode(val.as_bytes()),
                    "base64url" => {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(val.as_bytes())
                    }
                    "ascii_hex" | "hex" => hex_lower(val.as_bytes()),
                    _ => val,
                };
            }
            "decode" => {
                val = match rule.param1.trim().to_ascii_lowercase().as_str() {
                    "url" => bytes_to_text(&url_decode_raw_bytes(val.as_bytes())),
                    "html" => decode_html_entities_str(&val),
                    "base64" => transforms::decode("base64", val.as_bytes())
                        .map(|b| bytes_to_text(&b))
                        .unwrap_or(val),
                    "ascii_hex" | "hex" => transforms::decode("ascii hex", val.as_bytes())
                        .map(|b| bytes_to_text(&b))
                        .unwrap_or(val),
                    _ => val,
                };
            }
            "hash" => {
                if let Ok(hashed) = compute_hash_hex(&rule.param1, val.as_bytes()) {
                    val = hashed;
                }
            }
            "add_raw" => {
                if rule.param1.trim().eq_ignore_ascii_case("prefix") {
                    val = format!("{}{}", raw_payload, val);
                } else {
                    val.push_str(raw_payload);
                }
            }
            "skip_regex" => {
                if !rule.param1.is_empty() {
                    let pat = if rule.case_sensitive {
                        rule.param1.clone()
                    } else {
                        format!("(?i){}", rule.param1)
                    };
                    if let Ok(re) = Regex::new(&pat) {
                        if re.is_match(&val) {
                            return None;
                        }
                    }
                }
            }
            "replace_placeholder" => {
                let placeholder = if rule.param1.is_empty() {
                    "{base}"
                } else {
                    rule.param1.as_str()
                };
                val = val.replace(placeholder, base_value);
            }
            _ => {}
        }
    }
    if let Some(chars) = url_encode_chars {
        if !chars.is_empty() {
            val = url_encode_selected_chars(&val, chars);
        }
    }
    Some(val)
}

fn build_intruder_jobs(
    attack_type: &str,
    template: &str,
    payloads: &[String],
    payload_sets: Option<&[Vec<String>]>,
    processing_rules: &[PayloadProcessingRuleDto],
    url_encode_chars: Option<&str>,
    make_baseline: bool,
) -> Vec<IntruderJob> {
    let (parts, defaults) = parse_intruder_positions(template);
    let pos_count = defaults.len();
    if pos_count == 0 {
        return Vec::new();
    }

    let sets: Vec<Vec<String>> = match payload_sets {
        Some(ps) if !ps.is_empty() => ps.to_vec(),
        _ => vec![payloads.to_vec()],
    };
    let primary_set = sets.first().map(|v| v.as_slice()).unwrap_or(&[]);

    let assemble = |vals: &[String]| -> String {
        let mut out = String::new();
        for (i, part) in parts.iter().enumerate() {
            out.push_str(part);
            if i < vals.len() {
                out.push_str(&vals[i]);
            }
        }
        out
    };

    let mut jobs = Vec::new();
    let mut seq = 1usize;

    if make_baseline {
        jobs.push(IntruderJob {
            index: 0,
            position: 0,
            payload_label: "(baseline)".to_string(),
            submitted_payloads: Vec::new(),
            is_baseline: true,
            raw_request: assemble(&defaults),
        });
    }

    match attack_type {
        "Battering ram" => {
            let base = defaults.first().map(|s| s.as_str()).unwrap_or("");
            for p in primary_set {
                let Some(processed) =
                    apply_payload_processing_rules(p, base, processing_rules, url_encode_chars)
                else {
                    continue;
                };
                let vals = vec![processed.clone(); pos_count];
                jobs.push(IntruderJob {
                    index: seq,
                    position: 0,
                    payload_label: processed.clone(),
                    submitted_payloads: vec![processed],
                    is_baseline: false,
                    raw_request: assemble(&vals),
                });
                seq += 1;
            }
        }
        "Pitchfork" => {
            let mut per_pos: Vec<Vec<String>> = Vec::with_capacity(pos_count);
            for pos in 0..pos_count {
                let raw_set = sets.get(pos).unwrap_or(&sets[0]);
                per_pos.push(raw_set.clone());
            }
            let min_len = per_pos.iter().map(|s| s.len()).min().unwrap_or(0);
            for row in 0..min_len {
                let mut vals = Vec::with_capacity(pos_count);
                let mut skipped = false;
                for pos in 0..pos_count {
                    let raw_p = &per_pos[pos][row];
                    match apply_payload_processing_rules(
                        raw_p,
                        &defaults[pos],
                        processing_rules,
                        url_encode_chars,
                    ) {
                        Some(v) => vals.push(v),
                        None => {
                            skipped = true;
                            break;
                        }
                    }
                }
                if skipped {
                    continue;
                }
                let label = vals.join(" | ");
                jobs.push(IntruderJob {
                    index: seq,
                    position: 0,
                    payload_label: label,
                    submitted_payloads: vals.clone(),
                    is_baseline: false,
                    raw_request: assemble(&vals),
                });
                seq += 1;
            }
        }
        "Cluster bomb" => {
            let max_jobs = 5000usize;
            let mut per_pos: Vec<Vec<String>> = Vec::with_capacity(pos_count);
            for pos in 0..pos_count {
                let raw_set = sets.get(pos).unwrap_or(&sets[0]);
                let processed_set: Vec<String> = raw_set
                    .iter()
                    .filter_map(|p| {
                        apply_payload_processing_rules(
                            p,
                            &defaults[pos],
                            processing_rules,
                            url_encode_chars,
                        )
                    })
                    .collect();
                if processed_set.is_empty() {
                    return jobs;
                }
                per_pos.push(processed_set);
            }
            fn cartesian_sets(
                depth: usize,
                per_pos: &[Vec<String>],
                cur: &mut Vec<String>,
                out: &mut Vec<Vec<String>>,
                max_jobs: usize,
            ) {
                if out.len() >= max_jobs {
                    return;
                }
                if depth == per_pos.len() {
                    out.push(cur.clone());
                    return;
                }
                for item in &per_pos[depth] {
                    cur.push(item.clone());
                    cartesian_sets(depth + 1, per_pos, cur, out, max_jobs);
                    cur.pop();
                    if out.len() >= max_jobs {
                        return;
                    }
                }
            }
            let mut combos = Vec::new();
            let mut cur = Vec::new();
            cartesian_sets(0, &per_pos, &mut cur, &mut combos, max_jobs);
            for vals in combos {
                let label = vals.join(" | ");
                jobs.push(IntruderJob {
                    index: seq,
                    position: 0,
                    payload_label: label,
                    submitted_payloads: vals.clone(),
                    is_baseline: false,
                    raw_request: assemble(&vals),
                });
                seq += 1;
            }
        }
        _ => {
            // Sniper (default)
            for pos in 0..pos_count {
                for p in primary_set {
                    let Some(processed) = apply_payload_processing_rules(
                        p,
                        &defaults[pos],
                        processing_rules,
                        url_encode_chars,
                    ) else {
                        continue;
                    };
                    let mut vals = defaults.clone();
                    vals[pos] = processed.clone();
                    jobs.push(IntruderJob {
                        index: seq,
                        position: pos + 1,
                        payload_label: processed.clone(),
                        submitted_payloads: vec![processed],
                        is_baseline: false,
                        raw_request: assemble(&vals),
                    });
                    seq += 1;
                }
            }
        }
    }
    jobs
}

fn ensure_crlf(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn rewrite_host_header(raw: &str, svc: &HttpService) -> String {
    let default_port = if svc.secure() { 443 } else { 80 };
    let host_val = if svc.port() == default_port {
        svc.host().to_string()
    } else {
        format!("{}:{}", svc.host(), svc.port())
    };
    let mut lines: Vec<String> = raw.split("\r\n").map(|s| s.to_string()).collect();
    let mut replaced = false;
    for line in lines.iter_mut().skip(1) {
        if line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().starts_with("host:") {
            *line = format!("Host: {}", host_val);
            replaced = true;
            break;
        }
    }
    if !replaced && lines.len() > 1 {
        lines.insert(1, format!("Host: {}", host_val));
    }
    lines.join("\r\n")
}

fn set_connection_close_header(raw: &str) -> String {
    let mut lines: Vec<String> = raw.split("\r\n").map(|s| s.to_string()).collect();
    let mut replaced = false;
    let mut insert_at = lines.len();
    for (i, line) in lines.iter_mut().enumerate().skip(1) {
        if line.is_empty() {
            insert_at = i;
            break;
        }
        if line.to_ascii_lowercase().starts_with("connection:") {
            *line = "Connection: close".to_string();
            replaced = true;
            break;
        }
    }
    if !replaced && lines.len() > 1 {
        lines.insert(insert_at.min(lines.len()), "Connection: close".to_string());
    }
    lines.join("\r\n")
}

struct CompiledGrepMatch {
    pattern: String,
    regex: Option<Regex>,
    case_sensitive: bool,
    exclude_headers: bool,
}

struct CompiledGrepExtract {
    name: String,
    start_delim: String,
    end_delim: String,
    regex: Option<Regex>,
    max_len: usize,
}

struct CompiledAutoPause {
    pattern: String,
    regex: Option<Regex>,
    case_sensitive: bool,
    pause_when_missing: bool,
}

fn response_body_slice(resp_raw: &str) -> &str {
    if let Some(pos) = resp_raw.find("\r\n\r\n") {
        &resp_raw[pos + 4..]
    } else if let Some(pos) = resp_raw.find("\n\n") {
        &resp_raw[pos + 2..]
    } else {
        resp_raw
    }
}

fn matches_pattern(haystack: &str, pattern: &str, re: Option<&Regex>, case_sensitive: bool) -> bool {
    if let Some(rx) = re {
        return rx.is_match(haystack);
    }
    if case_sensitive {
        haystack.contains(pattern)
    } else {
        haystack
            .to_ascii_lowercase()
            .contains(&pattern.to_ascii_lowercase())
    }
}

fn eval_grep_extract(resp_raw: &str, rules: &[CompiledGrepExtract]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for r in rules {
        let max_len = r.max_len.max(1);
        let extracted = if let Some(ref rx) = r.regex {
            rx.captures(resp_raw)
                .and_then(|c| c.get(1).or_else(|| c.get(0)))
                .map(|m| m.as_str().chars().take(max_len).collect::<String>())
        } else if !r.start_delim.is_empty() {
            resp_raw.find(&r.start_delim).map(|start_idx| {
                let after = &resp_raw[start_idx + r.start_delim.len()..];
                let slice = if !r.end_delim.is_empty() {
                    after
                        .find(&r.end_delim)
                        .map(|end_idx| &after[..end_idx])
                        .unwrap_or(after)
                } else {
                    after
                };
                slice.chars().take(max_len).collect::<String>()
            })
        } else {
            None
        };
        if let Some(val) = extracted {
            out.insert(r.name.clone(), val);
        }
    }
    out
}

#[tauri::command]
fn intruder_sqli_lists() -> Vec<PayloadPresetDto> {
    SqlCatalogue::standard()
        .lists()
        .into_iter()
        .map(|l| PayloadPresetDto {
            name: l.name.clone(),
            items: l.items(),
        })
        .collect()
}

#[tauri::command]
fn intruder_start_attack(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    req: IntruderAttackRequest,
) -> Result<IntruderAttackStarted, String> {
    let svc = parse_target_service(&req.target)
        .ok_or_else(|| format!("Invalid target URL: {}", req.target))?;
    let processing_rules = req.processing_rules.unwrap_or_default();
    let make_baseline = req.make_baseline.unwrap_or(false);
    let jobs = build_intruder_jobs(
        &req.attack_type,
        &req.marked_request,
        &req.payloads,
        req.payload_sets.as_deref(),
        &processing_rules,
        req.url_encode_chars.as_deref(),
        make_baseline,
    );
    if jobs.is_empty() {
        return Err(
            "Add at least one §position§ marker and at least one payload item before starting."
                .to_string(),
        );
    }
    let grep_re = match req.grep_regex.as_deref().map(str::trim) {
        Some(pat) if !pat.is_empty() => {
            Some(Regex::new(pat).map_err(|e| format!("Invalid grep regex: {}", e))?)
        }
        _ => None,
    };
    let mut compiled_grep_match = Vec::new();
    for rule in req.grep_match.unwrap_or_default() {
        if !rule.enabled || rule.pattern.is_empty() {
            continue;
        }
        let regex = if rule.is_regex {
            let pat = if rule.case_sensitive {
                rule.pattern.clone()
            } else {
                format!("(?i){}", rule.pattern)
            };
            Some(Regex::new(&pat).map_err(|e| format!("Invalid grep-match regex: {}", e))?)
        } else {
            None
        };
        compiled_grep_match.push(CompiledGrepMatch {
            pattern: rule.pattern,
            regex,
            case_sensitive: rule.case_sensitive,
            exclude_headers: rule.exclude_headers,
        });
    }
    let mut compiled_grep_extract = Vec::new();
    for rule in req.grep_extract.unwrap_or_default() {
        if !rule.enabled || rule.name.trim().is_empty() {
            continue;
        }
        let regex = if !rule.regex.trim().is_empty() {
            Some(
                Regex::new(rule.regex.trim())
                    .map_err(|e| format!("Invalid grep-extract regex: {}", e))?,
            )
        } else {
            None
        };
        compiled_grep_extract.push(CompiledGrepExtract {
            name: rule.name.trim().to_string(),
            start_delim: rule.start_delim,
            end_delim: rule.end_delim,
            regex,
            max_len: rule.max_len.clamp(1, 4096),
        });
    }
    let compiled_auto_pause = match req.auto_pause {
        Some(ap) if ap.enabled && !ap.pattern.is_empty() => {
            let regex = if ap.is_regex {
                let pat = if ap.case_sensitive {
                    ap.pattern.clone()
                } else {
                    format!("(?i){}", ap.pattern)
                };
                Some(Regex::new(&pat).map_err(|e| format!("Invalid auto-pause regex: {}", e))?)
            } else {
                None
            };
            Some(CompiledAutoPause {
                pattern: ap.pattern,
                regex,
                case_sensitive: ap.case_sensitive,
                pause_when_missing: ap.pause_when_missing,
            })
        }
        _ => None,
    };

    let attack_id = state.next_id.fetch_add(1, Ordering::SeqCst);
    let total = jobs.len();
    let cancel = Arc::new(AtomicBool::new(false));
    state
        .active_attacks
        .lock()
        .unwrap()
        .insert(attack_id, Arc::clone(&cancel));

    let threads = req.threads.clamp(1, 32).min(total);
    let dynamic_delay_ms = Arc::new(AtomicU64::new(req.delay_ms.min(30_000)));
    let jitter_ms = req.delay_random_jitter_ms.unwrap_or(0).min(10_000);
    let increment_ms = req.delay_increment_ms.unwrap_or(0).min(5_000);
    let auto_throttle_codes = Arc::new(req.auto_throttle_codes.unwrap_or_default());
    let retries = req.retries.unwrap_or(0).min(5);
    let retry_pause_ms = req.retry_pause_ms.unwrap_or(2000).min(15_000);
    let update_content_length = req.update_content_length.unwrap_or(true);
    let set_connection_close = req.set_connection_close.unwrap_or(false);
    let grep_payloads = req.grep_payloads.unwrap_or(false);
    let follow_redirects = req
        .follow_redirects
        .unwrap_or_else(|| "never".to_string());
    let tab_id = req.tab_id;
    let update_host = req.update_host_header;
    let http2 = req.http2;
    let state_arc = Arc::clone(&state);

    thread::Builder::new()
        .name(format!("intruder-{}", attack_id))
        .spawn(move || {
            let jobs = Arc::new(jobs);
            let cursor = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let auto_paused_flag = Arc::new(AtomicBool::new(false));
            let grep_re = Arc::new(grep_re);
            let grep_match_rules = Arc::new(compiled_grep_match);
            let grep_extract_rules = Arc::new(compiled_grep_extract);
            let auto_pause_rule = Arc::new(compiled_auto_pause);
            let follow_redirects = Arc::new(follow_redirects);
            let mut handles = Vec::with_capacity(threads);

            for _ in 0..threads {
                let jobs = Arc::clone(&jobs);
                let cursor = Arc::clone(&cursor);
                let completed = Arc::clone(&completed);
                let cancel = Arc::clone(&cancel);
                let auto_paused_flag = Arc::clone(&auto_paused_flag);
                let dynamic_delay_ms = Arc::clone(&dynamic_delay_ms);
                let auto_throttle_codes = Arc::clone(&auto_throttle_codes);
                let grep_re = Arc::clone(&grep_re);
                let grep_match_rules = Arc::clone(&grep_match_rules);
                let grep_extract_rules = Arc::clone(&grep_extract_rules);
                let auto_pause_rule = Arc::clone(&auto_pause_rule);
                let follow_redirects = Arc::clone(&follow_redirects);
                let svc = svc.clone();
                let app = app.clone();
                let state = Arc::clone(&state_arc);
                let tab_id = tab_id.clone();

                handles.push(thread::spawn(move || {
                    let client = HttpClient;
                    loop {
                        if cancel.load(Ordering::SeqCst) {
                            break;
                        }
                        let idx = cursor.fetch_add(1, Ordering::SeqCst);
                        if idx >= jobs.len() {
                            break;
                        }
                        let job = &jobs[idx];
                        let mut raw_req = ensure_crlf(&job.raw_request);
                        if update_host {
                            raw_req = rewrite_host_header(&raw_req, &svc);
                        }
                        if set_connection_close {
                            raw_req = set_connection_close_header(&raw_req);
                        }
                        let mut opts = HttpOptions::default();
                        opts.mode = if http2 {
                            HttpMode::Http2
                        } else {
                            HttpMode::Http1
                        };
                        opts.update_content_length = update_content_length;
                        if set_connection_close {
                            opts.keep_alive = false;
                        }
                        configure_redirect_options(
                            &mut opts,
                            follow_redirects.as_str(),
                            state.ctx.scope(),
                        );
                        opts.upstream = state.ctx.upstream_proxies().proxy_for(&svc);

                        let msg = HttpMessage::new(raw_req.as_bytes().to_vec());
                        let mut res = client.send(&svc, &msg, &opts);
                        let mut attempt = 0u32;
                        while res.response.is_none()
                            && attempt < retries
                            && !cancel.load(Ordering::SeqCst)
                        {
                            attempt += 1;
                            if retry_pause_ms > 0 {
                                thread::sleep(Duration::from_millis(retry_pause_ms));
                            }
                            if cancel.load(Ordering::SeqCst) {
                                break;
                            }
                            res = client.send(&svc, &msg, &opts);
                        }

                        let entry = state.ctx.record("intruder", svc.clone(), Some(msg));
                        if let Some(ref resp) = res.response {
                            entry.set_response(Some(resp.copy()));
                            entry.set_duration_millis(res.millis);
                        }
                        record_and_emit(&app, &state, entry);

                        let (status_code, response_raw, length) = match res.response {
                            Some(ref resp) => (
                                resp.status_code(),
                                decode_http_bytes_for_ctx(&state.ctx, resp.raw()).0,
                                resp.raw().len(),
                            ),
                            None => (0, String::new(), 0),
                        };

                        if status_code > 0
                            && auto_throttle_codes.contains(&(status_code as u16))
                        {
                            let cur = dynamic_delay_ms.load(Ordering::SeqCst);
                            let next = (cur.max(250).saturating_mul(2)).min(15_000);
                            dynamic_delay_ms.store(next, Ordering::SeqCst);
                        }

                        let legacy_grep = grep_re
                            .as_ref()
                            .as_ref()
                            .map(|re| re.is_match(&response_raw))
                            .unwrap_or(false);
                        let body_only = response_body_slice(&response_raw);
                        let mut grep_hits = Vec::new();
                        for gm in grep_match_rules.iter() {
                            let target_text = if gm.exclude_headers {
                                body_only
                            } else {
                                response_raw.as_str()
                            };
                            if matches_pattern(
                                target_text,
                                &gm.pattern,
                                gm.regex.as_ref(),
                                gm.case_sensitive,
                            ) {
                                grep_hits.push(gm.pattern.clone());
                            }
                        }
                        let grep_matched = legacy_grep || !grep_hits.is_empty();
                        let extracted = eval_grep_extract(&response_raw, &grep_extract_rules);
                        let payload_reflected = if grep_payloads && !job.is_baseline {
                            job.submitted_payloads
                                .iter()
                                .any(|p| !p.is_empty() && response_raw.contains(p.as_str()))
                        } else {
                            false
                        };

                        let mut triggered_pause = false;
                        if let Some(ref ap) = *auto_pause_rule {
                            let hit = matches_pattern(
                                &response_raw,
                                &ap.pattern,
                                ap.regex.as_ref(),
                                ap.case_sensitive,
                            );
                            if (!ap.pause_when_missing && hit)
                                || (ap.pause_when_missing && !hit)
                            {
                                triggered_pause = true;
                                auto_paused_flag.store(true, Ordering::SeqCst);
                                cancel.store(true, Ordering::SeqCst);
                            }
                        }

                        let dto = IntruderResultDto {
                            attack_id,
                            tab_id: tab_id.clone(),
                            index: job.index,
                            position: job.position,
                            payload: job.payload_label.clone(),
                            is_baseline: job.is_baseline,
                            status_code,
                            length,
                            elapsed_ms: res.millis,
                            grep_matched,
                            grep_hits,
                            extracted,
                            payload_reflected,
                            auto_paused: triggered_pause,
                            error: if res.error.is_empty() {
                                None
                            } else {
                                Some(res.error)
                            },
                            request_raw: raw_req,
                            response_raw,
                        };
                        completed.fetch_add(1, Ordering::SeqCst);
                        let _ = app.emit("intruder-result", dto);

                        let base_ms = dynamic_delay_ms.load(Ordering::SeqCst);
                        if increment_ms > 0 {
                            let bumped = base_ms.saturating_add(increment_ms).min(30_000);
                            dynamic_delay_ms.store(bumped, Ordering::SeqCst);
                        }
                        let jitter_add = if jitter_ms > 0 {
                            let nanos = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .subsec_nanos() as u64;
                            nanos.wrapping_mul(2654435761).wrapping_add(idx as u64)
                                % (jitter_ms + 1)
                        } else {
                            0
                        };
                        let total_sleep = base_ms.saturating_add(jitter_add).min(30_000);
                        if total_sleep > 0 && !cancel.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(total_sleep));
                        }
                    }
                }));
            }

            for h in handles {
                let _ = h.join();
            }
            state_arc.active_attacks.lock().unwrap().remove(&attack_id);
            let _ = app.emit(
                "intruder-finished",
                IntruderFinishedDto {
                    attack_id,
                    tab_id,
                    completed: completed.load(Ordering::SeqCst),
                    total,
                    stopped: cancel.load(Ordering::SeqCst),
                    auto_paused: auto_paused_flag.load(Ordering::SeqCst),
                },
            );
        })
        .map_err(|e| e.to_string())?;

    Ok(IntruderAttackStarted {
        attack_id,
        total_requests: total,
    })
}

#[tauri::command]
fn intruder_stop_attack(state: State<'_, Arc<AppState>>, attack_id: u64) {
    if let Some(flag) = state.active_attacks.lock().unwrap().get(&attack_id) {
        flag.store(true, Ordering::SeqCst);
    }
}

// ---- Decoder & Crypto ----

fn url_decode_raw_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if input[i] == b'%' && i + 2 < input.len() {
            let h1 = (input[i + 1] as char).to_digit(16);
            let h2 = (input[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
            out.push(input[i]);
            i += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn url_encode_bytes_percent(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn base32_encode_with_padding(data: &[u8], padding: bool) -> String {
    const ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut bits = 0u32;
    let mut buf = 0u32;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHA[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHA[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    if padding {
        while out.len() % 8 != 0 {
            out.push('=');
        }
    }
    out
}

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '=' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return Err(format!("invalid base32 character '{}'", ch)),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn step_param_str(step: &DecoderStepDto, direct: Option<&str>, keys: &[&str]) -> Option<String> {
    if let Some(v) = direct.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(v.to_string());
    }
    let params = step.params.as_ref()?;
    for &key in keys {
        if let Some(v) = params.get(key) {
            match v {
                serde_json::Value::String(s) => {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
                serde_json::Value::Number(n) => return Some(n.to_string()),
                serde_json::Value::Bool(b) => return Some(b.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn step_param_raw_str(step: &DecoderStepDto, direct: Option<&str>, keys: &[&str]) -> Option<String> {
    if let Some(v) = direct {
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    let params = step.params.as_ref()?;
    for &key in keys {
        if let Some(v) = params.get(key) {
            if let Some(s) = v.as_str() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn step_param_bool(step: &DecoderStepDto, direct: Option<bool>, keys: &[&str]) -> Option<bool> {
    if direct.is_some() {
        return direct;
    }
    let params = step.params.as_ref()?;
    for &key in keys {
        if let Some(v) = params.get(key) {
            if let Some(b) = v.as_bool() {
                return Some(b);
            }
            if let Some(s) = v.as_str() {
                match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => return Some(true),
                    "false" | "0" | "no" => return Some(false),
                    _ => {}
                }
            }
        }
    }
    None
}

fn step_param_u32(step: &DecoderStepDto, direct: Option<u32>, keys: &[&str]) -> Option<u32> {
    if direct.is_some() {
        return direct;
    }
    let params = step.params.as_ref()?;
    for &key in keys {
        if let Some(v) = params.get(key) {
            match v {
                serde_json::Value::Number(n) => {
                    if let Some(x) = n.as_u64().and_then(|u| u32::try_from(u).ok()) {
                        return Some(x);
                    }
                }
                serde_json::Value::String(s) => {
                    if let Ok(x) = s.trim().parse::<u32>() {
                        return Some(x);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn step_param_i32(step: &DecoderStepDto, direct: Option<i32>, keys: &[&str]) -> Option<i32> {
    if direct.is_some() {
        return direct;
    }
    let params = step.params.as_ref()?;
    for &key in keys {
        if let Some(v) = params.get(key) {
            match v {
                serde_json::Value::Number(n) => {
                    if let Some(x) = n.as_i64().and_then(|i| i32::try_from(i).ok()) {
                        return Some(x);
                    }
                }
                serde_json::Value::String(s) => {
                    if let Ok(x) = s.trim().parse::<i32>() {
                        return Some(x);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn step_param_usize(step: &DecoderStepDto, direct: Option<usize>, keys: &[&str]) -> Option<usize> {
    if direct.is_some() {
        return direct;
    }
    let params = step.params.as_ref()?;
    for &key in keys {
        if let Some(v) = params.get(key) {
            match v {
                serde_json::Value::Number(n) => {
                    if let Some(x) = n.as_u64().and_then(|u| usize::try_from(u).ok()) {
                        return Some(x);
                    }
                }
                serde_json::Value::String(s) => {
                    if let Ok(x) = s.trim().parse::<usize>() {
                        return Some(x);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn step_is_decode(step: &DecoderStepDto, kind: &str) -> bool {
    if let Some(dir) = step_param_str(step, step.direction.as_deref(), &["direction", "dir"]) {
        let dl = dir.to_ascii_lowercase();
        if matches!(
            dl.as_str(),
            "decode" | "decrypt" | "decompress" | "refang" | "unescape" | "reveal" | "from_unix"
        ) {
            return true;
        }
        if matches!(
            dl.as_str(),
            "encode" | "encrypt" | "compress" | "defang" | "escape" | "hide" | "to_unix"
        ) {
            return false;
        }
    }
    matches!(kind, "decode" | "decrypt" | "decompress")
}

fn url_decode_with_options(input: &[u8], plus_as_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if plus_as_space && input[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if input[i] == b'%'
            && i + 5 < input.len()
            && (input[i + 1] == b'u' || input[i + 1] == b'U')
        {
            if let Ok(hex_str) = std::str::from_utf8(&input[i + 2..i + 6]) {
                if let Ok(cp) = u32::from_str_radix(hex_str, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                        continue;
                    }
                }
            }
            out.push(input[i]);
            i += 1;
        } else if input[i] == b'%' && i + 2 < input.len() {
            let h1 = (input[i + 1] as char).to_digit(16);
            let h2 = (input[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
            out.push(input[i]);
            i += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn url_encode_with_options(data: &[u8], mode: &str, plus_as_space: bool) -> String {
    let mode_l = mode.trim().to_ascii_lowercase();
    if mode_l == "all" {
        return url_encode_all_bytes(data);
    }
    if mode_l == "unicode" {
        let txt = String::from_utf8_lossy(data);
        let mut out = String::with_capacity(txt.len() * 6);
        for ch in txt.chars() {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                out.push_str(&format!("%u{:04X}", unit));
            }
        }
        return out;
    }
    let mut out = String::with_capacity(data.len() * 3);
    for &b in data {
        if b == b' ' && plus_as_space {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn invisible_unicode_encode(input: &str, wrap_tags: bool) -> String {
    let mut out = String::new();
    if wrap_tags {
        out.push('\u{E0001}');
    }
    for ch in input.chars() {
        let cp = ch as u32;
        if (0x20..=0x7E).contains(&cp) {
            if let Some(tag) = char::from_u32(0xE0000 + cp) {
                out.push(tag);
                continue;
            }
        }
        out.push(ch);
    }
    if wrap_tags {
        out.push('\u{E007F}');
    }
    out
}

fn invisible_unicode_decode(input: &str) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        let cp = ch as u32;
        if cp == 0xE0001 || cp == 0xE007F {
            continue;
        }
        if (0xE0020..=0xE007E).contains(&cp) {
            out.push(((cp - 0xE0000) as u8) as char);
        } else {
            out.push(ch);
        }
    }
    out
}

fn string_escape_encode(input: &str, mode: &str) -> String {
    let unicode_all = mode.eq_ignore_ascii_case("unicode_all") || mode.eq_ignore_ascii_case("all");
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        if unicode_all {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{:04x}", unit));
            }
            continue;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            c if c.is_ascii() && !c.is_control() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out
}

fn string_escape_decode(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                '\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                '"' => {
                    out.push('"');
                    i += 2;
                    continue;
                }
                '\'' => {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                '/' => {
                    out.push('/');
                    i += 2;
                    continue;
                }
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                'b' => {
                    out.push('\x08');
                    i += 2;
                    continue;
                }
                'f' => {
                    out.push('\x0C');
                    i += 2;
                    continue;
                }
                'x' if i + 3 < chars.len() => {
                    let hex: String = chars[i + 2..i + 4].iter().collect();
                    if let Ok(v) = u8::from_str_radix(&hex, 16) {
                        out.push(v as char);
                        i += 4;
                        continue;
                    }
                }
                'u' if i + 2 < chars.len() && chars[i + 2] == '{' => {
                    if let Some(rel_close) = chars[i + 3..].iter().position(|&c| c == '}') {
                        let hex: String = chars[i + 3..i + 3 + rel_close].iter().collect();
                        if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i += 4 + rel_close;
                                continue;
                            }
                        }
                    }
                }
                'u' if i + 5 < chars.len() => {
                    let hex: String = chars[i + 2..i + 6].iter().collect();
                    if let Ok(u1) = u16::from_str_radix(&hex, 16) {
                        // Handle UTF-16 surrogate pair
                        if (0xD800..=0xDBFF).contains(&u1)
                            && i + 11 < chars.len()
                            && chars[i + 6] == '\\'
                            && chars[i + 7] == 'u'
                        {
                            let hex2: String = chars[i + 8..i + 12].iter().collect();
                            if let Ok(u2) = u16::from_str_radix(&hex2, 16) {
                                if (0xDC00..=0xDFFF).contains(&u2) {
                                    let cp = 0x10000
                                        + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                        i += 12;
                                        continue;
                                    }
                                }
                            }
                        }
                        if let Some(ch) = char::from_u32(u1 as u32) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn format_u128_radix(mut n: u128, radix: u32) -> Result<String, String> {
    if !(2..=36).contains(&radix) {
        return Err(format!("Radix must be between 2 and 36 (got {})", radix));
    }
    if n == 0 {
        return Ok("0".to_string());
    }
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut chars = Vec::new();
    let base = radix as u128;
    while n > 0 {
        let rem = (n % base) as usize;
        chars.push(DIGITS[rem] as char);
        n /= base;
    }
    chars.reverse();
    Ok(chars.into_iter().collect())
}

fn convert_number_base(
    input: &str,
    kind: &str,
    radix: Option<u32>,
    explicit_from: Option<u32>,
    explicit_to: Option<u32>,
    mode: &str,
) -> Result<String, String> {
    let mode_l = mode.trim().to_ascii_lowercase();
    let has_explicit_pair = explicit_from.is_some() || explicit_to.is_some();
    let (from_radix, to_radix): (u32, u32) = if has_explicit_pair {
        (
            explicit_from.unwrap_or(10),
            explicit_to.unwrap_or_else(|| radix.unwrap_or(16)),
        )
    } else {
        match mode_l.as_str() {
            "dec_to_hex" => (10, 16),
            "hex_to_dec" => (16, 10),
            "dec_to_bin" => (10, 2),
            "bin_to_dec" => (2, 10),
            "dec_to_oct" => (10, 8),
            "oct_to_dec" => (8, 10),
            "hex" => if kind == "decode" { (16, 10) } else { (10, 16) },
            "oct" | "octal" => if kind == "decode" { (8, 10) } else { (10, 8) },
            "bin" | "binary" => if kind == "decode" { (2, 10) } else { (10, 2) },
            "dec" | "decimal" => (radix.unwrap_or(16), 10),
            _ => {
                let r = radix.unwrap_or(16);
                if kind == "decode" {
                    (r, 10)
                } else {
                    (10, r)
                }
            }
        }
    };
    if !(2..=36).contains(&from_radix) {
        return Err(format!("Source radix must be between 2 and 36 (got {})", from_radix));
    }
    if !(2..=36).contains(&to_radix) {
        return Err(format!("Target radix must be between 2 and 36 (got {})", to_radix));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut results = Vec::new();
    for tok in trimmed.split_whitespace() {
        let neg = tok.starts_with('-');
        let unsigned_tok = tok.strip_prefix('-').unwrap_or(tok);
        let (eff_from, digits) = if !has_explicit_pair || from_radix == 16 {
            if let Some(h) = unsigned_tok
                .strip_prefix("0x")
                .or_else(|| unsigned_tok.strip_prefix("0X"))
            {
                (16, h)
            } else if (!has_explicit_pair || from_radix == 2)
                && (unsigned_tok.starts_with("0b") || unsigned_tok.starts_with("0B"))
            {
                (2, &unsigned_tok[2..])
            } else if (!has_explicit_pair || from_radix == 8)
                && (unsigned_tok.starts_with("0o") || unsigned_tok.starts_with("0O"))
            {
                (8, &unsigned_tok[2..])
            } else {
                (from_radix, unsigned_tok)
            }
        } else if from_radix == 2
            && (unsigned_tok.starts_with("0b") || unsigned_tok.starts_with("0B"))
        {
            (2, &unsigned_tok[2..])
        } else if from_radix == 8
            && (unsigned_tok.starts_with("0o") || unsigned_tok.starts_with("0O"))
        {
            (8, &unsigned_tok[2..])
        } else {
            (from_radix, unsigned_tok)
        };
        let n = u128::from_str_radix(digits, eff_from)
            .map_err(|_| format!("'{}' is not a valid base-{} number", tok, eff_from))?;
        let formatted = format_u128_radix(n, to_radix)?;
        if neg {
            results.push(format!("-{}", formatted));
        } else {
            results.push(formatted);
        }
    }
    Ok(results.join(" "))
}

fn compute_hmac_bytes(algo: &str, key: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let norm = algo.trim().to_ascii_lowercase().replace(['-', '_', ' '], "");
    match norm.as_str() {
        "sha256" | "hs256" | "" => {
            let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "sha512" | "hs512" => {
            let mut mac = HmacSha512::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "sha384" | "hs384" => {
            let mut mac = HmacSha384::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "sha224" => {
            let mut mac = HmacSha224::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "sha1" | "md5" => {
            // RFC 2104 HMAC with 64-byte block size over rustsuite_core::decoder::transforms hash.
            let hash_name = if norm == "sha1" { "SHA-1" } else { "MD5" };
            let mut k_block = [0u8; 64];
            if key.len() > 64 {
                let kh = transforms::apply("hash", hash_name, key).map_err(|e| e.to_string())?;
                k_block[..kh.len()].copy_from_slice(&kh);
            } else {
                k_block[..key.len()].copy_from_slice(key);
            }
            let mut inner = Vec::with_capacity(64 + msg.len());
            for b in k_block {
                inner.push(b ^ 0x36);
            }
            inner.extend_from_slice(msg);
            let inner_hash =
                transforms::apply("hash", hash_name, &inner).map_err(|e| e.to_string())?;
            let mut outer = Vec::with_capacity(64 + inner_hash.len());
            for b in k_block {
                outer.push(b ^ 0x5c);
            }
            outer.extend_from_slice(&inner_hash);
            transforms::apply("hash", hash_name, &outer).map_err(|e| e.to_string())
        }
        _ => Err(format!("Unsupported HMAC algorithm: {}", algo)),
    }
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim())
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if clean.len() % 2 != 0 {
        return Err("Hex input must have an even number of digits".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| format!("Invalid hex byte '{}'", &clean[i..i + 2]))?;
        out.push(b);
    }
    Ok(out)
}

fn parse_key_or_iv_bytes(raw: &str, valid_lens: &[usize]) -> Vec<u8> {
    let trimmed = raw.trim();
    if let Some(hex_body) = trimmed.strip_prefix("hex:") {
        if let Ok(b) = parse_hex_bytes(hex_body) {
            return fit_bytes_to_valid_len(&b, valid_lens);
        }
    }
    if trimmed.len() % 2 == 0
        && valid_lens.contains(&(trimmed.len() / 2))
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(b) = parse_hex_bytes(trimmed) {
            return b;
        }
    }
    fit_bytes_to_valid_len(raw.as_bytes(), valid_lens)
}

fn fit_bytes_to_valid_len(src: &[u8], valid_lens: &[usize]) -> Vec<u8> {
    for &len in valid_lens {
        if src.len() == len {
            return src.to_vec();
        }
    }
    let target = valid_lens
        .iter()
        .copied()
        .find(|&l| l >= src.len())
        .unwrap_or_else(|| *valid_lens.last().unwrap_or(&16));
    let mut out = vec![0u8; target];
    let n = src.len().min(target);
    out[..n].copy_from_slice(&src[..n]);
    out
}

// ---- Pure-Rust FIPS-197 AES-128 / AES-192 / AES-256 (CBC / CTR / ECB) ----

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

struct AesKey {
    nr: usize,
    round_keys: Vec<[u8; 16]>,
}

impl AesKey {
    fn new(key: &[u8]) -> Result<Self, String> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            n => return Err(format!("AES key must be 16, 24, or 32 bytes (got {})", n)),
        };
        let total_words = 4 * (nr + 1);
        let mut w = vec![[0u8; 4]; total_words];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    AES_SBOX[temp[1] as usize] ^ AES_RCON[i / nk - 1],
                    AES_SBOX[temp[2] as usize],
                    AES_SBOX[temp[3] as usize],
                    AES_SBOX[temp[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                for b in &mut temp {
                    *b = AES_SBOX[*b as usize];
                }
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }
        let mut round_keys = Vec::with_capacity(nr + 1);
        for r in 0..=nr {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
            round_keys.push(rk);
        }
        Ok(Self { nr, round_keys })
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        for r in 1..self.nr {
            for b in &mut s {
                *b = AES_SBOX[*b as usize];
            }
            // ShiftRows (column-major: index = 4*col + row)
            s = [
                s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
                s[1], s[6], s[11],
            ];
            // MixColumns
            for c in 0..4 {
                let i = 4 * c;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
                s[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
                s[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
                s[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
        }
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        s = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        for i in 0..16 {
            s[i] ^= self.round_keys[self.nr][i];
        }
        s
    }

    fn decrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[self.nr][i];
        }
        for r in (1..self.nr).rev() {
            // InvShiftRows
            s = [
                s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12],
                s[9], s[6], s[3],
            ];
            for b in &mut s {
                *b = AES_INV_SBOX[*b as usize];
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
            // InvMixColumns
            for c in 0..4 {
                let i = 4 * c;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09);
                s[i + 1] =
                    gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d);
                s[i + 2] =
                    gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b);
                s[i + 3] =
                    gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e);
            }
        }
        s = [
            s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12],
            s[9], s[6], s[3],
        ];
        for b in &mut s {
            *b = AES_INV_SBOX[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        s
    }
}

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(data.len() + pad, pad as u8);
    out
}

fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("Invalid AES block length".to_string());
    }
    let pad = *data.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return Err("Invalid PKCS#7 padding".to_string());
    }
    if !data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err("Invalid PKCS#7 padding bytes".to_string());
    }
    Ok(data[..data.len() - pad].to_vec())
}

fn aes_crypt(mode: &str, encrypt: bool, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    let aes = AesKey::new(key)?;
    match mode.trim().to_ascii_lowercase().as_str() {
        "ctr" => {
            let mut counter = *iv;
            let mut out = Vec::with_capacity(data.len());
            for chunk in data.chunks(16) {
                let ks = aes.encrypt_block(&counter);
                for (b, k) in chunk.iter().zip(ks.iter()) {
                    out.push(b ^ k);
                }
                // Increment 128-bit big-endian counter
                for byte in counter.iter_mut().rev() {
                    let (next, carry) = byte.overflowing_add(1);
                    *byte = next;
                    if !carry {
                        break;
                    }
                }
            }
            Ok(out)
        }
        "ecb" => {
            if encrypt {
                let padded = pkcs7_pad(data);
                let mut out = Vec::with_capacity(padded.len());
                for chunk in padded.chunks_exact(16) {
                    let block: [u8; 16] = chunk.try_into().unwrap();
                    out.extend_from_slice(&aes.encrypt_block(&block));
                }
                Ok(out)
            } else {
                if data.len() % 16 != 0 {
                    return Err("ECB ciphertext must be a multiple of 16 bytes".to_string());
                }
                let mut out = Vec::with_capacity(data.len());
                for chunk in data.chunks_exact(16) {
                    let block: [u8; 16] = chunk.try_into().unwrap();
                    out.extend_from_slice(&aes.decrypt_block(&block));
                }
                pkcs7_unpad(&out)
            }
        }
        _ => {
            // CBC default
            if encrypt {
                let padded = pkcs7_pad(data);
                let mut prev = *iv;
                let mut out = Vec::with_capacity(padded.len());
                for chunk in padded.chunks_exact(16) {
                    let mut block = [0u8; 16];
                    for i in 0..16 {
                        block[i] = chunk[i] ^ prev[i];
                    }
                    let enc = aes.encrypt_block(&block);
                    out.extend_from_slice(&enc);
                    prev = enc;
                }
                Ok(out)
            } else {
                if data.len() % 16 != 0 {
                    return Err("CBC ciphertext must be a multiple of 16 bytes".to_string());
                }
                let mut prev = *iv;
                let mut out = Vec::with_capacity(data.len());
                for chunk in data.chunks_exact(16) {
                    let block: [u8; 16] = chunk.try_into().unwrap();
                    let dec = aes.decrypt_block(&block);
                    for i in 0..16 {
                        out.push(dec[i] ^ prev[i]);
                    }
                    prev = block;
                }
                pkcs7_unpad(&out)
            }
        }
    }
}

fn format_relative_duration(delta_secs: i64) -> String {
    let abs = delta_secs.unsigned_abs();
    let (val, unit) = if abs < 60 {
        (abs, if abs == 1 { "second" } else { "seconds" })
    } else if abs < 3600 {
        let m = abs / 60;
        (m, if m == 1 { "minute" } else { "minutes" })
    } else if abs < 86_400 {
        let h = abs / 3600;
        (h, if h == 1 { "hour" } else { "hours" })
    } else if abs < 86_400 * 365 {
        let d = abs / 86_400;
        (d, if d == 1 { "day" } else { "days" })
    } else {
        let y = abs / (86_400 * 365);
        (y, if y == 1 { "year" } else { "years" })
    };
    if delta_secs < 0 {
        format!("{} {} ago", val, unit)
    } else if delta_secs > 0 {
        format!("in {} {}", val, unit)
    } else {
        "now".to_string()
    }
}

fn decode_jwt_pretty(txt: &str) -> Result<String, String> {
    let parts: Vec<&str> = txt.trim().split('.').collect();
    if parts.len() < 2 {
        return Err("expected header.payload.signature".to_string());
    }
    let hdr_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0].trim_end_matches('='))
        .map_err(|e| format!("invalid JWT header: {}", e))?;
    let pay_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1].trim_end_matches('='))
        .map_err(|e| format!("invalid JWT payload: {}", e))?;
    let hdr = String::from_utf8_lossy(&hdr_bytes).into_owned();
    let pay = String::from_utf8_lossy(&pay_bytes).into_owned();
    let hdr_json = serde_json::from_str::<serde_json::Value>(&hdr).ok();
    let pay_json = serde_json::from_str::<serde_json::Value>(&pay).ok();
    let pretty_hdr = hdr_json
        .as_ref()
        .and_then(|v| serde_json::to_string_pretty(v).ok())
        .unwrap_or(hdr);
    let pretty_pay = pay_json
        .as_ref()
        .and_then(|v| serde_json::to_string_pretty(v).ok())
        .unwrap_or(pay);
    let sig = parts.get(2).copied().unwrap_or("");
    let sig_bytes_len = if sig.is_empty() {
        0
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig.trim_end_matches('='))
            .map(|v| v.len())
            .unwrap_or(0)
    };
    let alg = hdr_json
        .as_ref()
        .and_then(|v| v.get("alg"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let mut meta = Vec::new();
    meta.push(format!(
        "Algorithm: {} | Signature: {} ({} bytes)",
        alg,
        if sig.is_empty() { "unsigned" } else { "present" },
        sig_bytes_len
    ));

    let now_ts = Utc::now().timestamp();
    if let Some(obj) = pay_json.as_ref().and_then(|v| v.as_object()) {
        if let Some(iat) = obj.get("iat").and_then(|v| v.as_i64()) {
            if let Some(dt) = DateTime::<Utc>::from_timestamp(iat, 0) {
                meta.push(format!(
                    "Issued (iat): {} ({})",
                    dt.format("%Y-%m-%dT%H:%M:%SZ"),
                    format_relative_duration(iat - now_ts)
                ));
            }
        }
        if let Some(nbf) = obj.get("nbf").and_then(|v| v.as_i64()) {
            if let Some(dt) = DateTime::<Utc>::from_timestamp(nbf, 0) {
                let state = if now_ts < nbf { "NOT YET VALID" } else { "active" };
                meta.push(format!(
                    "Not Before (nbf): {} [{}]",
                    dt.format("%Y-%m-%dT%H:%M:%SZ"),
                    state
                ));
            }
        }
        if let Some(exp) = obj.get("exp").and_then(|v| v.as_i64()) {
            if let Some(dt) = DateTime::<Utc>::from_timestamp(exp, 0) {
                let status = if now_ts >= exp { "EXPIRED" } else { "VALID" };
                meta.push(format!(
                    "Expires (exp): {} [{} - {}]",
                    dt.format("%Y-%m-%dT%H:%M:%SZ"),
                    status,
                    format_relative_duration(exp - now_ts)
                ));
            }
        }
    }

    Ok(format!(
        "// Header\n{}\n\n// Payload\n{}\n\n// Signature\n{}\n\n// Metadata\n{}",
        pretty_hdr,
        pretty_pay,
        if sig.is_empty() { "(unsigned)" } else { sig },
        meta.join("\n")
    ))
}

fn modify_jwt(
    txt: &str,
    header_override: Option<String>,
    payload_override: Option<String>,
    alg_override: Option<String>,
    secret: Option<String>,
) -> Result<String, String> {
    let parts: Vec<&str> = txt.trim().split('.').collect();
    let has_existing_jwt = parts.len() >= 2;
    let existing_hdr = if has_existing_jwt {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0].trim_end_matches('='))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| r#"{"alg":"HS256","typ":"JWT"}"#.to_string())
    } else {
        r#"{"alg":"HS256","typ":"JWT"}"#.to_string()
    };
    let existing_pay = if has_existing_jwt {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1].trim_end_matches('='))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| "{}".to_string())
    } else {
        let trimmed = txt.trim();
        if trimmed.starts_with('{') {
            trimmed.to_string()
        } else {
            "{}".to_string()
        }
    };
    let existing_sig = parts.get(2).copied().unwrap_or("").to_string();

    let hdr_src = header_override.unwrap_or(existing_hdr);
    let mut hdr_val: serde_json::Value = serde_json::from_str(&hdr_src)
        .map_err(|e| format!("Invalid JWT header JSON: {}", e))?;

    let mut pay_val: serde_json::Value = serde_json::from_str(&existing_pay)
        .unwrap_or_else(|_| serde_json::json!({}));
    if let Some(patch_str) = payload_override {
        let patch_val: serde_json::Value = serde_json::from_str(&patch_str)
            .map_err(|e| format!("Invalid JWT payload JSON: {}", e))?;
        if has_existing_jwt {
            if let (Some(base_obj), Some(patch_obj)) = (pay_val.as_object_mut(), patch_val.as_object()) {
                for (k, v) in patch_obj {
                    base_obj.insert(k.clone(), v.clone());
                }
            } else {
                pay_val = patch_val;
            }
        } else {
            pay_val = patch_val;
        }
    }

    let effective_alg = if let Some(ref a) = alg_override {
        if let Some(obj) = hdr_val.as_object_mut() {
            obj.insert("alg".to_string(), serde_json::Value::String(a.clone()));
        }
        a.clone()
    } else {
        hdr_val
            .get("alg")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .to_string()
    };

    let hdr_compact = serde_json::to_string(&hdr_val).map_err(|e| e.to_string())?;
    let pay_compact = serde_json::to_string(&pay_val).map_err(|e| e.to_string())?;
    let b64_hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hdr_compact.as_bytes());
    let b64_pay = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pay_compact.as_bytes());
    let signing_input = format!("{}.{}", b64_hdr, b64_pay);

    let alg_lower = effective_alg.trim().to_ascii_lowercase();
    if alg_lower == "none" {
        return Ok(format!("{}.", signing_input));
    }
    let key_str = secret.unwrap_or_default();
    if matches!(alg_lower.as_str(), "hs256" | "hs384" | "hs512") {
        let sig_bytes = compute_hmac_bytes(&alg_lower, key_str.as_bytes(), signing_input.as_bytes())?;
        let b64_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sig_bytes);
        return Ok(format!("{}.{}", signing_input, b64_sig));
    }
    Ok(format!("{}.{}", signing_input, existing_sig))
}

// ---- Extended Decoder Engine Helpers ----

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits = vec![0u8; data.len() * 138 / 100 + 1];
    let mut length = 0usize;
    for &byte in &data[leading_zeros..] {
        let mut carry = byte as u32;
        let mut i = 0usize;
        for d in digits.iter_mut() {
            if carry == 0 && i >= length {
                break;
            }
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        length = i;
    }
    let mut out = String::with_capacity(leading_zeros + length);
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits[..length].iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

fn base58_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let leading_ones = cleaned.bytes().take_while(|&b| b == b'1').count();
    let mut bytes = vec![0u8; cleaned.len() * 733 / 1000 + 1];
    let mut length = 0usize;
    for ch in cleaned.chars() {
        let val = BASE58_ALPHABET
            .iter()
            .position(|&c| c as char == ch)
            .ok_or_else(|| format!("invalid Base58 character '{}'", ch))? as u32;
        let mut carry = val;
        let mut i = 0usize;
        for b in bytes.iter_mut() {
            if carry == 0 && i >= length {
                break;
            }
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
            i += 1;
        }
        length = i;
    }
    let mut out = vec![0u8; leading_ones];
    for &b in bytes[..length].iter().rev() {
        out.push(b);
    }
    Ok(out)
}

const RFC1924_ALPHABET: &[u8; 85] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

fn ascii85_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 5) / 4 + 5);
    for chunk in data.chunks(4) {
        if chunk.len() == 4 && chunk == [0, 0, 0, 0] {
            out.push('z');
            continue;
        }
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        let mut v = u32::from_be_bytes(buf);
        let mut enc = [0u8; 5];
        for i in (0..5).rev() {
            enc[i] = (v % 85) as u8 + 33;
            v /= 85;
        }
        let emit = if chunk.len() == 4 { 5 } else { chunk.len() + 1 };
        for &c in &enc[..emit] {
            out.push(c as char);
        }
    }
    out
}

fn ascii85_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut s = input.trim();
    if let Some(rest) = s.strip_prefix("<~") {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix("~>") {
        s = rest;
    }
    let mut out = Vec::with_capacity((s.len() * 4) / 5 + 4);
    let mut group: Vec<u8> = Vec::with_capacity(5);
    for ch in s.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == 'z' {
            if !group.is_empty() {
                return Err("'z' cannot appear inside an ASCII85 5-character group".to_string());
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        let code = ch as u32;
        if !(33..=117).contains(&code) {
            return Err(format!("invalid ASCII85 character '{}'", ch));
        }
        group.push((code - 33) as u8);
        if group.len() == 5 {
            let mut v: u64 = 0;
            for &d in &group {
                v = v * 85 + d as u64;
            }
            if v > u32::MAX as u64 {
                return Err("ASCII85 group overflows 32 bits".to_string());
            }
            out.extend_from_slice(&(v as u32).to_be_bytes());
            group.clear();
        }
    }
    if group.len() == 1 {
        return Err("truncated final ASCII85 group of length 1".to_string());
    }
    if !group.is_empty() {
        let count = group.len();
        while group.len() < 5 {
            group.push(84);
        }
        let mut v: u64 = 0;
        for &d in &group {
            v = v * 85 + d as u64;
        }
        if v > u32::MAX as u64 {
            return Err("ASCII85 final group overflows 32 bits".to_string());
        }
        let bytes = (v as u32).to_be_bytes();
        out.extend_from_slice(&bytes[..(count - 1)]);
    }
    Ok(out)
}

fn rfc1924_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 5) / 4 + 5);
    for chunk in data.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        let mut v = u32::from_be_bytes(buf);
        let mut enc = [0u8; 5];
        for i in (0..5).rev() {
            enc[i] = RFC1924_ALPHABET[(v % 85) as usize];
            v /= 85;
        }
        let emit = if chunk.len() == 4 { 5 } else { chunk.len() + 1 };
        for &c in &enc[..emit] {
            out.push(c as char);
        }
    }
    out
}

fn rfc1924_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 4) / 5 + 4);
    let mut group: Vec<u8> = Vec::with_capacity(5);
    for ch in input.chars() {
        if ch.is_whitespace() {
            continue;
        }
        let val = RFC1924_ALPHABET
            .iter()
            .position(|&c| c as char == ch)
            .ok_or_else(|| format!("invalid RFC 1924 Base85 character '{}'", ch))? as u8;
        group.push(val);
        if group.len() == 5 {
            let mut v: u64 = 0;
            for &d in &group {
                v = v * 85 + d as u64;
            }
            if v > u32::MAX as u64 {
                return Err("RFC 1924 Base85 group overflows 32 bits".to_string());
            }
            out.extend_from_slice(&(v as u32).to_be_bytes());
            group.clear();
        }
    }
    if group.len() == 1 {
        return Err("truncated final RFC 1924 Base85 group of length 1".to_string());
    }
    if !group.is_empty() {
        let count = group.len();
        while group.len() < 5 {
            group.push(84);
        }
        let mut v: u64 = 0;
        for &d in &group {
            v = v * 85 + d as u64;
        }
        if v > u32::MAX as u64 {
            return Err("RFC 1924 Base85 final group overflows 32 bits".to_string());
        }
        let bytes = (v as u32).to_be_bytes();
        out.extend_from_slice(&bytes[..(count - 1)]);
    }
    Ok(out)
}

fn format_hex_with_delimiter(data: &[u8], delim: &str) -> String {
    match delim.trim().to_ascii_lowercase().as_str() {
        "space" | "spaced" | " " => data
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" "),
        "colon" | ":" => data
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":"),
        "comma" | "," => data
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(","),
        "slash_x" | "\\x" => data.iter().map(|b| format!("\\x{:02x}", b)).collect(),
        "0x" => data
            .iter()
            .map(|b| format!("0x{:02x}", b))
            .collect::<Vec<_>>()
            .join(" "),
        _ => hex_lower(data),
    }
}

fn parse_hex_bytes_flexible(s: &str) -> Result<Vec<u8>, String> {
    let mut digits = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '0' && i + 1 < chars.len() && (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
            i += 2;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() && (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
            i += 2;
            continue;
        }
        if c.is_whitespace() || matches!(c, ':' | ',' | ';' | '-') {
            i += 1;
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return Err(format!("Invalid hex character '{}'", c));
        }
        digits.push(c);
        i += 1;
    }
    if digits.len() % 2 != 0 {
        return Err("Hex input must have an even number of digits".to_string());
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for idx in (0..digits.len()).step_by(2) {
        let b = u8::from_str_radix(&digits[idx..idx + 2], 16)
            .map_err(|_| format!("Invalid hex byte '{}'", &digits[idx..idx + 2]))?;
        out.push(b);
    }
    Ok(out)
}

fn binary_encode(data: &[u8], delim: &str) -> String {
    let sep = match delim.trim().to_ascii_lowercase().as_str() {
        "none" => "",
        "colon" | ":" => ":",
        "comma" | "," => ",",
        _ => " ",
    };
    data.iter()
        .map(|b| format!("{:08b}", b))
        .collect::<Vec<_>>()
        .join(sep)
}

fn binary_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut bits = String::with_capacity(trimmed.len());
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '0' && i + 1 < chars.len() && (chars[i + 1] == 'b' || chars[i + 1] == 'B') {
            i += 2;
            continue;
        }
        if c.is_whitespace() || matches!(c, ',' | ':' | ';') {
            i += 1;
            continue;
        }
        if c != '0' && c != '1' {
            return Err(format!("invalid binary character '{}'", c));
        }
        bits.push(c);
        i += 1;
    }
    if bits.len() % 8 != 0 {
        return Err(format!("binary bit count ({}) must be a multiple of 8", bits.len()));
    }
    let mut out = Vec::with_capacity(bits.len() / 8);
    for chunk in bits.as_bytes().chunks_exact(8) {
        let s = std::str::from_utf8(chunk).unwrap_or("");
        let b = u8::from_str_radix(s, 2).map_err(|e| e.to_string())?;
        out.push(b);
    }
    Ok(out)
}

fn octal_encode(data: &[u8], delim: &str) -> String {
    match delim.trim().to_ascii_lowercase().as_str() {
        "slash" | "escaped" | "\\" => data.iter().map(|b| format!("\\{:03o}", b)).collect(),
        "none" => data.iter().map(|b| format!("{:03o}", b)).collect(),
        "colon" | ":" => data
            .iter()
            .map(|b| format!("{:03o}", b))
            .collect::<Vec<_>>()
            .join(":"),
        "comma" | "," => data
            .iter()
            .map(|b| format!("{:03o}", b))
            .collect::<Vec<_>>()
            .join(","),
        _ => data
            .iter()
            .map(|b| format!("{:03o}", b))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn octal_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let has_delim = trimmed
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\\' | ',' | ':' | ';'));
    if has_delim {
        for tok in trimmed.split(|c: char| c.is_whitespace() || matches!(c, '\\' | ',' | ':' | ';'))
        {
            if tok.is_empty() {
                continue;
            }
            let clean = tok.strip_prefix("0o").or_else(|| tok.strip_prefix("0O")).unwrap_or(tok);
            let v = u16::from_str_radix(clean, 8)
                .map_err(|_| format!("invalid octal byte '{}'", tok))?;
            if v > 255 {
                return Err(format!("octal value '{}' exceeds 255", tok));
            }
            out.push(v as u8);
        }
    } else {
        let chars: Vec<char> = trimmed.chars().collect();
        if chars.len() % 3 != 0 {
            return Err("unseparated octal input must have length divisible by 3".to_string());
        }
        for chunk in chars.chunks_exact(3) {
            let s: String = chunk.iter().collect();
            let v = u16::from_str_radix(&s, 8).map_err(|_| format!("invalid octal byte '{}'", s))?;
            if v > 255 {
                return Err(format!("octal value '{}' exceeds 255", s));
            }
            out.push(v as u8);
        }
    }
    Ok(out)
}

fn decimal_encode(data: &[u8], delim: &str) -> String {
    let sep = match delim.trim().to_ascii_lowercase().as_str() {
        "comma" | "," => ",",
        "colon" | ":" => ":",
        "newline" | "\\n" => "\n",
        _ => " ",
    };
    data.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

fn decimal_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tok in trimmed.split(|c: char| c.is_whitespace() || matches!(c, ',' | ':' | ';')) {
        if tok.is_empty() {
            continue;
        }
        let v: u16 = tok
            .parse()
            .map_err(|_| format!("invalid decimal byte '{}'", tok))?;
        if v > 255 {
            return Err(format!("decimal byte '{}' exceeds 255", tok));
        }
        out.push(v as u8);
    }
    Ok(out)
}

fn unicode_escape_encode(input: &str, mode: &str) -> String {
    let mode_l = mode.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(input.len() * 6);
    for ch in input.chars() {
        if mode_l == "non_ascii" && ch.is_ascii() && !ch.is_control() {
            out.push(ch);
            continue;
        }
        match mode_l.as_str() {
            "braces" | "es6" => {
                out.push_str(&format!("\\u{{{:x}}}", ch as u32));
            }
            "percent" | "percent_u" | "%u" => {
                let mut units = [0u16; 2];
                for u in ch.encode_utf16(&mut units) {
                    out.push_str(&format!("%u{:04X}", u));
                }
            }
            "hex" | "slash_x" | "\\x" => {
                let mut buf = [0u8; 4];
                for &b in ch.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("\\x{:02x}", b));
                }
            }
            _ => {
                let mut units = [0u16; 2];
                for u in ch.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
        }
    }
    out
}

fn unicode_escape_decode(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%'
            && i + 5 < chars.len()
            && (chars[i + 1] == 'u' || chars[i + 1] == 'U')
        {
            let hex: String = chars[i + 2..i + 6].iter().collect();
            if let Ok(u1) = u16::from_str_radix(&hex, 16) {
                if (0xD800..=0xDBFF).contains(&u1)
                    && i + 11 < chars.len()
                    && chars[i + 6] == '%'
                    && (chars[i + 7] == 'u' || chars[i + 7] == 'U')
                {
                    let hex2: String = chars[i + 8..i + 12].iter().collect();
                    if let Ok(u2) = u16::from_str_radix(&hex2, 16) {
                        if (0xDC00..=0xDFFF).contains(&u2) {
                            let cp = 0x10000
                                + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i += 12;
                                continue;
                            }
                        }
                    }
                }
                if let Some(ch) = char::from_u32(u1 as u32) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'x' | 'X' if i + 3 < chars.len() => {
                    let hex: String = chars[i + 2..i + 4].iter().collect();
                    if let Ok(v) = u8::from_str_radix(&hex, 16) {
                        out.push(v as char);
                        i += 4;
                        continue;
                    }
                }
                'u' | 'U' if i + 2 < chars.len() && chars[i + 2] == '{' => {
                    if let Some(rel_close) = chars[i + 3..].iter().position(|&c| c == '}') {
                        let hex: String = chars[i + 3..i + 3 + rel_close].iter().collect();
                        if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i += 4 + rel_close;
                                continue;
                            }
                        }
                    }
                }
                'u' | 'U' if i + 5 < chars.len() => {
                    let hex: String = chars[i + 2..i + 6].iter().collect();
                    if let Ok(u1) = u16::from_str_radix(&hex, 16) {
                        if (0xD800..=0xDBFF).contains(&u1)
                            && i + 11 < chars.len()
                            && chars[i + 6] == '\\'
                            && (chars[i + 7] == 'u' || chars[i + 7] == 'U')
                        {
                            let hex2: String = chars[i + 8..i + 12].iter().collect();
                            if let Ok(u2) = u16::from_str_radix(&hex2, 16) {
                                if (0xDC00..=0xDFFF).contains(&u2) {
                                    let cp = 0x10000
                                        + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                        i += 12;
                                        continue;
                                    }
                                }
                            }
                        }
                        if let Some(ch) = char::from_u32(u1 as u32) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

// ---- RFC 3492 Punycode / IDNA ----

fn punycode_adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / 700 } else { delta >> 1 };
    delta += delta / num_points;
    let mut k = 0u32;
    while delta > ((36 - 1) * 26) / 2 {
        delta /= 36 - 1;
        k += 36;
    }
    k + ((36 - 1 + 1) * delta) / (delta + 38)
}

fn punycode_encode_digit(d: u32) -> char {
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

fn punycode_decode_digit(c: char) -> Option<u32> {
    match c {
        'a'..='z' => Some((c as u32) - ('a' as u32)),
        'A'..='Z' => Some((c as u32) - ('A' as u32)),
        '0'..='9' => Some((c as u32) - ('0' as u32) + 26),
        _ => None,
    }
}

fn punycode_encode_label(input: &str) -> Result<String, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut output = String::new();
    for &c in &chars {
        if (c as u32) < 0x80 {
            output.push(c);
        }
    }
    let basic_len = output.len() as u32;
    let mut h = basic_len;
    if basic_len > 0 {
        output.push('-');
    }
    let mut n = 128u32;
    let mut delta = 0u32;
    let mut bias = 72u32;
    let total = chars.len() as u32;
    while h < total {
        let m = chars
            .iter()
            .map(|&c| c as u32)
            .filter(|&cp| cp >= n)
            .min()
            .ok_or_else(|| "punycode encode internal error".to_string())?;
        delta = delta
            .checked_add(
                (m - n)
                    .checked_mul(h + 1)
                    .ok_or_else(|| "punycode overflow".to_string())?,
            )
            .ok_or_else(|| "punycode overflow".to_string())?;
        n = m;
        for &c in &chars {
            let cp = c as u32;
            if cp < n {
                delta = delta.checked_add(1).ok_or_else(|| "punycode overflow".to_string())?;
            } else if cp == n {
                let mut q = delta;
                let mut k = 36u32;
                loop {
                    let t = if k <= bias {
                        1
                    } else if k >= bias + 26 {
                        26
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + (q - t) % (36 - t);
                    output.push(punycode_encode_digit(digit));
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                output.push(punycode_encode_digit(q));
                bias = punycode_adapt(delta, h + 1, h == basic_len);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1).ok_or_else(|| "punycode overflow".to_string())?;
        n = n.checked_add(1).ok_or_else(|| "punycode overflow".to_string())?;
    }
    Ok(output)
}

fn punycode_decode_label(input: &str) -> Result<String, String> {
    let mut output: Vec<char> = Vec::new();
    let (basic_part, extended_part) = match input.rfind('-') {
        Some(pos) => (&input[..pos], &input[pos + 1..]),
        None => ("", input),
    };
    for c in basic_part.chars() {
        if (c as u32) >= 0x80 {
            return Err("non-ASCII character in Punycode basic section".to_string());
        }
        output.push(c);
    }
    let mut n = 128u32;
    let mut i = 0u32;
    let mut bias = 72u32;
    let ext_chars: Vec<char> = extended_part.chars().collect();
    let mut idx = 0usize;
    while idx < ext_chars.len() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = 36u32;
        loop {
            if idx >= ext_chars.len() {
                return Err("truncated Punycode sequence".to_string());
            }
            let digit = punycode_decode_digit(ext_chars[idx])
                .ok_or_else(|| format!("invalid Punycode character '{}'", ext_chars[idx]))?;
            idx += 1;
            i = i
                .checked_add(
                    digit
                        .checked_mul(w)
                        .ok_or_else(|| "punycode overflow".to_string())?,
                )
                .ok_or_else(|| "punycode overflow".to_string())?;
            let t = if k <= bias {
                1
            } else if k >= bias + 26 {
                26
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w
                .checked_mul(36 - t)
                .ok_or_else(|| "punycode overflow".to_string())?;
            k += 36;
        }
        let out_len = (output.len() + 1) as u32;
        bias = punycode_adapt(i - old_i, out_len, old_i == 0);
        n = n
            .checked_add(i / out_len)
            .ok_or_else(|| "punycode overflow".to_string())?;
        i %= out_len;
        let ch = char::from_u32(n)
            .ok_or_else(|| format!("invalid Unicode scalar value U+{:X}", n))?;
        output.insert(i as usize, ch);
        i += 1;
    }
    Ok(output.into_iter().collect())
}

fn punycode_domain_encode(input: &str, raw: bool) -> Result<String, String> {
    let trimmed = input.trim();
    if raw {
        return punycode_encode_label(trimmed);
    }
    let mut labels = Vec::new();
    for label in trimmed.split('.') {
        if label.is_ascii() {
            labels.push(label.to_string());
        } else {
            let lower = label.to_lowercase();
            let enc = punycode_encode_label(&lower)?;
            labels.push(format!("xn--{}", enc));
        }
    }
    Ok(labels.join("."))
}

fn punycode_domain_decode(input: &str, raw: bool) -> Result<String, String> {
    let trimmed = input.trim();
    if raw {
        return punycode_decode_label(trimmed);
    }
    let mut labels = Vec::new();
    for label in trimmed.split('.') {
        if label.len() >= 4 && label[..4].eq_ignore_ascii_case("xn--") {
            labels.push(punycode_decode_label(&label[4..])?);
        } else {
            labels.push(label.to_string());
        }
    }
    Ok(labels.join("."))
}

// ---- International Morse Code ----

const MORSE_TABLE: &[(char, &str)] = &[
    ('A', ".-"),
    ('B', "-..."),
    ('C', "-.-."),
    ('D', "-.."),
    ('E', "."),
    ('F', "..-."),
    ('G', "--."),
    ('H', "...."),
    ('I', ".."),
    ('J', ".---"),
    ('K', "-.-"),
    ('L', ".-.."),
    ('M', "--"),
    ('N', "-."),
    ('O', "---"),
    ('P', ".--."),
    ('Q', "--.-"),
    ('R', ".-."),
    ('S', "..."),
    ('T', "-"),
    ('U', "..-"),
    ('V', "...-"),
    ('W', ".--"),
    ('X', "-..-"),
    ('Y', "-.--"),
    ('Z', "--.."),
    ('0', "-----"),
    ('1', ".----"),
    ('2', "..---"),
    ('3', "...--"),
    ('4', "....-"),
    ('5', "....."),
    ('6', "-...."),
    ('7', "--..."),
    ('8', "---.."),
    ('9', "----."),
    ('.', ".-.-.-"),
    (',', "--..--"),
    ('?', "..--.."),
    ('\'', ".----."),
    ('!', "-.-.--"),
    ('/', "-..-."),
    ('(', "-.--."),
    (')', "-.--.-"),
    ('&', ".-..."),
    (':', "---..."),
    (';', "-.-.-."),
    ('=', "-...-"),
    ('+', ".-.-."),
    ('-', "-....-"),
    ('_', "..--.-"),
    ('"', ".-..-."),
    ('$', "...-..-"),
    ('@', ".--.-."),
];

fn morse_encode(input: &str) -> String {
    let mut lines_out = Vec::new();
    for line in input.split('\n') {
        let mut words_out = Vec::new();
        for word in line.split_whitespace() {
            let mut letters = Vec::new();
            for ch in word.chars() {
                let up = ch.to_ascii_uppercase();
                if let Some(&(_, code)) = MORSE_TABLE.iter().find(|&&(c, _)| c == up) {
                    letters.push(code.to_string());
                }
            }
            if !letters.is_empty() {
                words_out.push(letters.join(" "));
            }
        }
        lines_out.push(words_out.join(" / "));
    }
    lines_out.join("\n")
}

fn morse_decode(input: &str) -> String {
    let mut lines_out = Vec::new();
    for line in input.split('\n') {
        let normalized: String = line
            .chars()
            .map(|c| match c {
                '\u{00B7}' | '\u{2022}' => '.',
                '_' | '\u{2014}' | '\u{2013}' => '-',
                other => other,
            })
            .collect();
        let word_parts: Vec<&str> = if normalized.contains('/') {
            normalized.split('/').collect()
        } else {
            normalized.split("  ").collect()
        };
        let mut decoded_words = Vec::new();
        for w in word_parts {
            let mut word = String::new();
            for tok in w.split_whitespace() {
                if let Some(&(ch, _)) = MORSE_TABLE.iter().find(|&&(_, code)| code == tok) {
                    word.push(ch);
                } else {
                    word.push('?');
                }
            }
            if !word.is_empty() {
                decoded_words.push(word);
            }
        }
        lines_out.push(decoded_words.join(" "));
    }
    lines_out.join("\n")
}

// ---- Encryption & Classical Ciphers ----

fn parse_encoded_key(key: &str, key_encoding: &str) -> Result<Vec<u8>, String> {
    if key.is_empty() {
        return Ok(Vec::new());
    }
    match key_encoding.trim().to_ascii_lowercase().as_str() {
        "hex" => parse_hex_bytes_flexible(key),
        "decimal" | "dec" => decimal_decode(key),
        _ => {
            if let Some(hex_body) = key.strip_prefix("hex:") {
                parse_hex_bytes_flexible(hex_body)
            } else {
                Ok(key.as_bytes().to_vec())
            }
        }
    }
}

fn xor_bytes(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

fn score_plaintext_bytes(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut score = 0.0f64;
    if std::str::from_utf8(bytes).is_ok() {
        score += 15.0;
    }
    for &b in bytes {
        match b {
            b' ' => score += 3.5,
            b'e' | b'E' | b't' | b'T' | b'a' | b'A' | b'o' | b'O' | b'i' | b'I' | b'n' | b'N' => {
                score += 3.0;
            }
            b's' | b'S' | b'h' | b'H' | b'r' | b'R' | b'd' | b'D' | b'l' | b'L' | b'u' | b'U' => {
                score += 2.2;
            }
            b'a'..=b'z' | b'A'..=b'Z' => score += 1.6,
            b'0'..=b'9' => score += 1.0,
            b'\n' | b'\r' | b'\t' | b'.' | b',' | b':' | b';' | b'-' | b'_' | b'/' | b'{' | b'}'
            | b'"' | b'\'' | b'=' | b'?' | b'!' => score += 0.8,
            0x20..=0x7E => score += 0.2,
            0x00 => score -= 8.0,
            _ => score -= 4.0,
        }
    }
    score / (bytes.len() as f64)
}

fn format_single_line_preview(bytes: &[u8], max_chars: usize) -> String {
    let txt = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for ch in txt.chars().take(max_chars) {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('.'),
            c => out.push(c),
        }
    }
    if txt.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn xor_brute_force(data: &[u8], crib: Option<&str>) -> String {
    if data.is_empty() {
        return String::new();
    }
    let crib_lower = crib
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let mut candidates: Vec<(f64, u8, Vec<u8>)> = Vec::with_capacity(256);
    for key in 0u8..=255u8 {
        let dec: Vec<u8> = data.iter().map(|&b| b ^ key).collect();
        if let Some(ref c) = crib_lower {
            let txt_lower = String::from_utf8_lossy(&dec).to_ascii_lowercase();
            if !txt_lower.contains(c.as_str()) {
                continue;
            }
        }
        let sc = score_plaintext_bytes(&dec);
        candidates.push((sc, key, dec));
    }
    if candidates.is_empty() {
        if let Some(c) = crib_lower {
            return format!("No single-byte XOR candidates matched crib '{}'", c);
        }
        return String::new();
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates
        .into_iter()
        .take(15)
        .map(|(_, key, dec)| {
            let key_ch = if (0x20..=0x7E).contains(&key) {
                key as char
            } else {
                '.'
            };
            format!(
                "0x{:02x} ('{}'): {}",
                key,
                key_ch,
                format_single_line_preview(&dec, 120)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn caesar_transform(input: &str, shift: i32) -> String {
    let s = shift.rem_euclid(26) as u8;
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_uppercase() {
                (b'A' + (ch as u8 - b'A' + s) % 26) as char
            } else if ch.is_ascii_lowercase() {
                (b'a' + (ch as u8 - b'a' + s) % 26) as char
            } else {
                ch
            }
        })
        .collect()
}

fn rot47_transform(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            let cp = ch as u32;
            if (33..=126).contains(&cp) {
                char::from_u32(33 + ((cp - 33 + 47) % 94)).unwrap_or(ch)
            } else {
                ch
            }
        })
        .collect()
}

fn atbash_transform(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_uppercase() {
                (b'Z' - (ch as u8 - b'A')) as char
            } else if ch.is_ascii_lowercase() {
                (b'z' - (ch as u8 - b'a')) as char
            } else {
                ch
            }
        })
        .collect()
}

fn vigenere_transform(input: &str, key: &str, decode: bool) -> String {
    let shifts: Vec<u8> = key
        .bytes()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_uppercase() - b'A')
        .collect();
    if shifts.is_empty() {
        return input.to_string();
    }
    let mut ki = 0usize;
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_uppercase() {
                let k = shifts[ki % shifts.len()];
                ki += 1;
                let base = ch as u8 - b'A';
                let next = if decode { (base + 26 - k) % 26 } else { (base + k) % 26 };
                (b'A' + next) as char
            } else if ch.is_ascii_lowercase() {
                let k = shifts[ki % shifts.len()];
                ki += 1;
                let base = ch as u8 - b'a';
                let next = if decode { (base + 26 - k) % 26 } else { (base + k) % 26 };
                (b'a' + next) as char
            } else {
                ch
            }
        })
        .collect()
}

fn rail_fence_encode(input: &str, rails: usize, offset: usize) -> String {
    let rails = rails.clamp(2, 20);
    let offset = offset.min(10);
    let chars: Vec<char> = input.chars().collect();
    if chars.len() <= 1 {
        return input.to_string();
    }
    let period = 2 * (rails - 1);
    let mut rows: Vec<String> = vec![String::new(); rails];
    for (i, &ch) in chars.iter().enumerate() {
        let pos = (i + offset) % period;
        let rail = if pos < rails { pos } else { period - pos };
        rows[rail].push(ch);
    }
    rows.concat()
}

fn rail_fence_decode(input: &str, rails: usize, offset: usize) -> String {
    let rails = rails.clamp(2, 20);
    let offset = offset.min(10);
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    if n <= 1 {
        return input.to_string();
    }
    let period = 2 * (rails - 1);
    let mut rail_for_pos = Vec::with_capacity(n);
    let mut counts = vec![0usize; rails];
    for i in 0..n {
        let pos = (i + offset) % period;
        let rail = if pos < rails { pos } else { period - pos };
        rail_for_pos.push(rail);
        counts[rail] += 1;
    }
    let mut slices: Vec<std::slice::Iter<'_, char>> = Vec::with_capacity(rails);
    let mut cursor = 0usize;
    for &c in &counts {
        slices.push(chars[cursor..cursor + c].iter());
        cursor += c;
    }
    let mut out = String::with_capacity(input.len());
    for rail in rail_for_pos {
        if let Some(&ch) = slices[rail].next() {
            out.push(ch);
        }
    }
    out
}

fn rc4_crypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if key.is_empty() {
        return Err("RC4 key cannot be empty".to_string());
    }
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256usize {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i = 0u8;
    let mut j = 0u8;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(b ^ k);
    }
    Ok(out)
}

// ---- Hashing, Checksums & PBKDF2 ----

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32_checksum(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Result<Vec<u8>, String> {
    let iters = iterations.clamp(1, 200_000);
    let dk_len = key_len.clamp(1, 1024);
    let hlen = 32usize;
    let blocks = dk_len.div_ceil(hlen);
    let mut dk = Vec::with_capacity(blocks * hlen);
    for block_idx in 1..=(blocks as u32) {
        let mut mac = HmacSha256::new_from_slice(password).map_err(|e| e.to_string())?;
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iters {
            let mut m = HmacSha256::new_from_slice(password).map_err(|e| e.to_string())?;
            m.update(&u);
            u = m.finalize().into_bytes();
            for j in 0..hlen {
                t[j] ^= u[j];
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(dk_len);
    Ok(dk)
}

// ---- Compression Auto-Decode Helper ----

fn decompress_with_auto_decode(alg: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let run_one = |bytes: &[u8]| -> Result<Vec<u8>, String> {
        match alg {
            "gzip" => transforms::decode("gzip", bytes).map_err(|e| e.to_string()),
            "zlib" | "deflate" | "raw_deflate" => {
                transforms::decode("deflate", bytes).map_err(|e| e.to_string())
            }
            "brotli" | "br" => transforms::decode("brotli", bytes).map_err(|e| e.to_string()),
            other => Err(format!("Unsupported compression algorithm: {}", other)),
        }
    };
    match run_one(data) {
        Ok(plain) => Ok(plain),
        Err(orig_err) => {
            if let Ok(txt) = std::str::from_utf8(data) {
                let trimmed = txt.trim();
                if let Ok(hex_bytes) = parse_hex_bytes_flexible(trimmed) {
                    if !hex_bytes.is_empty() {
                        if let Ok(plain) = run_one(&hex_bytes) {
                            return Ok(plain);
                        }
                    }
                }
                let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
                if cleaned.len() >= 4 {
                    if let Ok(b64_bytes) = transforms::decode("base64", cleaned.as_bytes()) {
                        if !b64_bytes.is_empty() {
                            if let Ok(plain) = run_one(&b64_bytes) {
                                return Ok(plain);
                            }
                        }
                    }
                }
            }
            Err(orig_err)
        }
    }
}

// ---- Web & Networking Helpers ----

fn parse_url_to_json(input: &str) -> Result<String, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("URL input is empty".to_string());
    }
    let (scheme, rest) = match raw.find("://") {
        Some(pos) => (&raw[..pos], &raw[pos + 3..]),
        None => return Err("URL must contain a scheme (e.g. https://...)".to_string()),
    };
    let (before_frag, fragment) = match rest.find('#') {
        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
        None => (rest, ""),
    };
    let (before_query, query) = match before_frag.find('?') {
        Some(pos) => (&before_frag[..pos], &before_frag[pos + 1..]),
        None => (before_frag, ""),
    };
    let (authority, path) = match before_query.find('/') {
        Some(pos) => (&before_query[..pos], &before_query[pos..]),
        None => (before_query, "/"),
    };
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(pos) => (&authority[..pos], &authority[pos + 1..]),
        None => ("", authority),
    };
    let username = userinfo.split(':').next().unwrap_or("");
    let (host, port): (String, Option<u16>) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(end) => {
                let h = hostport[..=end].to_string();
                let after = &hostport[end + 1..];
                let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
                (h, p)
            }
            None => (hostport.to_string(), None),
        }
    } else if let Some(colon) = hostport.rfind(':') {
        match hostport[colon + 1..].parse::<u16>() {
            Ok(p) => (hostport[..colon].to_string(), Some(p)),
            Err(_) => (hostport.to_string(), None),
        }
    } else {
        (hostport.to_string(), None)
    };

    let mut qmap: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    if !query.is_empty() {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k_raw, v_raw) = match pair.find('=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, ""),
            };
            let k = String::from_utf8_lossy(&url_decode_with_options(k_raw.as_bytes(), true))
                .into_owned();
            let v = String::from_utf8_lossy(&url_decode_with_options(v_raw.as_bytes(), true))
                .into_owned();
            match qmap.get_mut(&k) {
                Some(serde_json::Value::Array(arr)) => arr.push(serde_json::Value::String(v)),
                Some(existing) => {
                    let prev = existing.clone();
                    *existing = serde_json::Value::Array(vec![prev, serde_json::Value::String(v)]);
                }
                None => {
                    qmap.insert(k, serde_json::Value::String(v));
                }
            }
        }
    }

    let obj = serde_json::json!({
        "scheme": scheme.to_ascii_lowercase(),
        "username": username,
        "host": host,
        "port": port,
        "path": path,
        "queryParams": qmap,
        "fragment": fragment,
    });
    serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())
}

fn parse_cookie_to_json(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok("{}".to_string());
    }
    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let looks_set_cookie = lines.iter().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("set-cookie:")
            || low.contains("; httponly")
            || low.contains("; secure")
            || low.contains("; samesite=")
            || low.contains("; path=")
            || low.contains("; max-age=")
            || low.contains("; expires=")
            || low.contains("; domain=")
    });

    if looks_set_cookie {
        let mut items = Vec::new();
        for line in &lines {
            let body = if line.len() >= 11 && line[..11].eq_ignore_ascii_case("set-cookie:") {
                line[11..].trim()
            } else {
                *line
            };
            let mut segs = body.split(';');
            let first = segs.next().unwrap_or("").trim();
            let (name, value) = match first.find('=') {
                Some(eq) => (first[..eq].trim(), first[eq + 1..].trim()),
                None => (first, ""),
            };
            let mut attrs = serde_json::Map::new();
            for seg in segs {
                let s = seg.trim();
                if s.is_empty() {
                    continue;
                }
                if let Some(eq) = s.find('=') {
                    attrs.insert(
                        s[..eq].trim().to_string(),
                        serde_json::Value::String(s[eq + 1..].trim().to_string()),
                    );
                } else {
                    attrs.insert(s.to_string(), serde_json::Value::Bool(true));
                }
            }
            items.push(serde_json::json!({
                "name": name,
                "value": value,
                "attributes": attrs,
            }));
        }
        let val = if items.len() == 1 {
            items.into_iter().next().unwrap()
        } else {
            serde_json::Value::Array(items)
        };
        return serde_json::to_string_pretty(&val).map_err(|e| e.to_string());
    }

    let mut map = serde_json::Map::new();
    for line in &lines {
        let body = if line.len() >= 7 && line[..7].eq_ignore_ascii_case("cookie:") {
            line[7..].trim()
        } else {
            *line
        };
        for pair in body.split(';') {
            let p = pair.trim();
            if p.is_empty() {
                continue;
            }
            let (k, v) = match p.find('=') {
                Some(eq) => (p[..eq].trim(), p[eq + 1..].trim()),
                None => (p, ""),
            };
            map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
        }
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(map)).map_err(|e| e.to_string())
}

fn defang_url_str(input: &str) -> String {
    let step1 = input.replace("://", "[://]");
    let re_http = Regex::new(r"(?i)\bhttp(s?)\[://\]").unwrap();
    let step2 = re_http.replace_all(&step1, "hxxp$1[://]");
    step2.replace('.', "[.]")
}

fn refang_url_str(input: &str) -> String {
    let s = input
        .replace("[://]", "://")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("{.}", ".")
        .replace("[dot]", ".")
        .replace("[DOT]", ".")
        .replace("[:]", ":")
        .replace("[@]", "@")
        .replace("[at]", "@");
    let re_hxxp = Regex::new(r"(?i)\bhxxp(s?)://").unwrap();
    let s = re_hxxp.replace_all(&s, "http$1://");
    let re_fxp = Regex::new(r"(?i)\bfxp://").unwrap();
    re_fxp.replace_all(&s, "ftp://").into_owned()
}

fn ip_convert_to_json(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("IP input is empty".to_string());
    }
    let (ip_part, prefix_opt) = match trimmed.split_once('/') {
        Some((a, b)) => {
            let p: u32 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix '/{}'", b))?;
            if p > 32 {
                return Err(format!("CIDR prefix /{} must be 0..=32", p));
            }
            (a.trim(), Some(p))
        }
        None => (trimmed, None),
    };
    let ip_u32: u32 = if let Ok(addr) = ip_part.parse::<std::net::Ipv4Addr>() {
        u32::from(addr)
    } else if let Some(hex_s) = ip_part.strip_prefix("0x").or_else(|| ip_part.strip_prefix("0X")) {
        u32::from_str_radix(hex_s, 16).map_err(|_| format!("invalid hex IP '{}'", ip_part))?
    } else {
        ip_part
            .parse::<u32>()
            .map_err(|_| format!("invalid IPv4 address or 32-bit integer '{}'", ip_part))?
    };

    let prefix = prefix_opt.unwrap_or(32);
    let mask_u32: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let network_u32 = ip_u32 & mask_u32;
    let broadcast_u32 = network_u32 | !mask_u32;
    let hosts: u64 = match prefix {
        32 => 1,
        31 => 2,
        p => (1u64 << (32 - p)) - 2,
    };
    let octets = ip_u32.to_be_bytes();
    let binary = format!(
        "{:08b}.{:08b}.{:08b}.{:08b}",
        octets[0], octets[1], octets[2], octets[3]
    );
    let obj = serde_json::json!({
        "ipv4": std::net::Ipv4Addr::from(ip_u32).to_string(),
        "int32": ip_u32,
        "hex": format!("0x{:08x}", ip_u32),
        "binary": binary,
        "network": std::net::Ipv4Addr::from(network_u32).to_string(),
        "broadcast": std::net::Ipv4Addr::from(broadcast_u32).to_string(),
        "mask": std::net::Ipv4Addr::from(mask_u32).to_string(),
        "hosts": hosts,
    });
    serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())
}

fn basic_auth_encode(data: &[u8], mode: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    match mode.trim().to_ascii_lowercase().as_str() {
        "raw" | "token" => encoded,
        "value" => format!("Basic {}", encoded),
        _ => format!("Authorization: Basic {}", encoded),
    }
}

fn basic_auth_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut s = input.trim();
    if s.len() >= 14 && s[..14].eq_ignore_ascii_case("authorization:") {
        s = s[14..].trim();
    }
    if s.len() >= 6 && s[..6].eq_ignore_ascii_case("basic ") {
        s = s[6..].trim();
    } else if s.eq_ignore_ascii_case("basic") {
        return Ok(Vec::new());
    }
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    transforms::decode("base64", cleaned.as_bytes()).map_err(|e| e.to_string())
}

// ---- Extractors ----

fn extract_urls_str(input: &str) -> String {
    let re = Regex::new(r#"https?://[^\s<>"'`)\]}]+"#).unwrap();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        let cleaned = m.as_str().trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':'));
        if !cleaned.is_empty() && seen.insert(cleaned.to_string()) {
            out.push(cleaned.to_string());
        }
    }
    out.join("\n")
}

fn extract_ips_str(input: &str) -> String {
    let re_v4 = Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").unwrap();
    let re_v6 = Regex::new(r"[0-9a-fA-F:]{2,39}(?:\d{1,3}(?:\.\d{1,3}){3})?").unwrap();
    let mut matches: Vec<(usize, String)> = Vec::new();
    let bytes = input.as_bytes();
    for m in re_v4.find_iter(input) {
        let before_dot = m.start() > 0 && bytes[m.start() - 1] == b'.';
        let after_dot = m.end() < bytes.len() && bytes[m.end()] == b'.';
        if before_dot || after_dot {
            continue;
        }
        if m.as_str().parse::<std::net::Ipv4Addr>().is_ok() {
            matches.push((m.start(), m.as_str().to_string()));
        }
    }
    for m in re_v6.find_iter(input) {
        let cand = m.as_str().trim_matches(':');
        let raw_cand = m.as_str();
        if raw_cand.matches(':').count() < 2 {
            continue;
        }
        if raw_cand.parse::<std::net::Ipv6Addr>().is_ok() {
            matches.push((m.start(), raw_cand.to_string()));
        } else if cand.matches(':').count() >= 2 && cand.parse::<std::net::Ipv6Addr>().is_ok() {
            matches.push((m.start(), cand.to_string()));
        }
    }
    matches.sort_by_key(|(pos, _)| *pos);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, ip) in matches {
        if seen.insert(ip.clone()) {
            out.push(ip);
        }
    }
    out.join("\n")
}

fn extract_emails_str(input: &str) -> String {
    let re = Regex::new(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,63}").unwrap();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        let s = m.as_str().to_string();
        if seen.insert(s.to_ascii_lowercase()) {
            out.push(s);
        }
    }
    out.join("\n")
}

fn extract_domains_str(input: &str) -> String {
    let re = Regex::new(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b")
        .unwrap();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        let dom = m.as_str().to_ascii_lowercase();
        if dom.parse::<std::net::Ipv4Addr>().is_ok() {
            continue;
        }
        if seen.insert(dom.clone()) {
            out.push(dom);
        }
    }
    out.join("\n")
}

fn extract_strings_bytes(data: &[u8], min_len: usize) -> String {
    let min_l = min_len.max(1);
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in data {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= min_l {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= min_l {
        out.push(cur);
    }
    out.join("\n")
}

fn regex_extract_str(
    input: &str,
    pattern: &str,
    case_sensitive: bool,
    unique: bool,
) -> Result<String, String> {
    if pattern.is_empty() {
        return Ok(input.to_string());
    }
    let expr = if case_sensitive {
        pattern.to_string()
    } else {
        format!("(?i){}", pattern)
    };
    let re = Regex::new(&expr).map_err(|e| format!("Invalid regex: {}", e))?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for caps in re.captures_iter(input) {
        let val = caps
            .get(1)
            .or_else(|| caps.get(0))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        if unique {
            if seen.insert(val.clone()) {
                out.push(val);
            }
        } else {
            out.push(val);
        }
    }
    Ok(out.join("\n"))
}

// ---- Text, Format & Transform Helpers ----

#[derive(Debug)]
enum JsonPathToken {
    Key(String),
    Index(usize),
    Wildcard,
}

fn parse_json_path_tokens(path: &str) -> Result<Vec<JsonPathToken>, String> {
    let mut p = path.trim();
    if let Some(rest) = p.strip_prefix('$') {
        p = rest;
    }
    if let Some(rest) = p.strip_prefix('.') {
        p = rest;
    }
    let chars: Vec<char> = p.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '.' {
            i += 1;
            continue;
        }
        if chars[i] == '[' {
            i += 1;
            if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
                let quote = chars[i];
                i += 1;
                let mut key = String::new();
                while i < chars.len() && chars[i] != quote {
                    key.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() || chars[i] != quote {
                    return Err("unterminated quoted key in JSON path".to_string());
                }
                i += 1;
                if i >= chars.len() || chars[i] != ']' {
                    return Err("expected ']' after quoted key in JSON path".to_string());
                }
                i += 1;
                tokens.push(JsonPathToken::Key(key));
            } else {
                let start = i;
                while i < chars.len() && chars[i] != ']' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err("unterminated '[' in JSON path".to_string());
                }
                let inner: String = chars[start..i].iter().collect();
                i += 1;
                let inner_t = inner.trim();
                if inner_t == "*" {
                    tokens.push(JsonPathToken::Wildcard);
                } else {
                    let idx: usize = inner_t
                        .parse()
                        .map_err(|_| format!("invalid array index '[{}]'", inner_t))?;
                    tokens.push(JsonPathToken::Index(idx));
                }
            }
        } else {
            let start = i;
            while i < chars.len() && chars[i] != '.' && chars[i] != '[' {
                i += 1;
            }
            let seg: String = chars[start..i].iter().collect();
            if seg == "*" {
                tokens.push(JsonPathToken::Wildcard);
            } else if !seg.is_empty() {
                tokens.push(JsonPathToken::Key(seg));
            }
        }
    }
    Ok(tokens)
}

fn format_json_value_output(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => "null".to_string(),
        other => serde_json::to_string_pretty(other).unwrap_or_default(),
    }
}

fn json_path_query(input: &str, path: &str) -> Result<String, String> {
    let root: serde_json::Value =
        serde_json::from_str(input.trim()).map_err(|e| format!("Invalid JSON: {}", e))?;
    let tokens = parse_json_path_tokens(path)?;
    if tokens.is_empty() {
        return serde_json::to_string_pretty(&root).map_err(|e| e.to_string());
    }
    let mut current: Vec<&serde_json::Value> = vec![&root];
    let mut wildcard_used = false;
    for tok in &tokens {
        let mut next = Vec::new();
        for node in current {
            match tok {
                JsonPathToken::Key(k) => {
                    if let Some(v) = node.get(k) {
                        next.push(v);
                    }
                }
                JsonPathToken::Index(idx) => {
                    if let Some(v) = node.get(*idx) {
                        next.push(v);
                    }
                }
                JsonPathToken::Wildcard => {
                    wildcard_used = true;
                    if let Some(arr) = node.as_array() {
                        next.extend(arr.iter());
                    } else if let Some(obj) = node.as_object() {
                        next.extend(obj.values());
                    }
                }
            }
        }
        current = next;
        if current.is_empty() {
            return Err(format!("path '{}' not found", path));
        }
    }
    if wildcard_used {
        let arr: Vec<serde_json::Value> = current.into_iter().cloned().collect();
        serde_json::to_string_pretty(&serde_json::Value::Array(arr)).map_err(|e| e.to_string())
    } else {
        Ok(format_json_value_output(current[0]))
    }
}

fn xml_format_str(input: &str, minify: bool) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if minify {
        let re = Regex::new(r">\s+<").unwrap();
        return re.replace_all(trimmed, "><").into_owned();
    }
    let void_tags = [
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr",
    ];
    let mut tokens: Vec<String> = Vec::new();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '<' {
            let start = i;
            if i + 3 < chars.len()
                && chars[i + 1] == '!'
                && chars[i + 2] == '-'
                && chars[i + 3] == '-'
            {
                i += 4;
                while i + 2 < chars.len()
                    && !(chars[i] == '-' && chars[i + 1] == '-' && chars[i + 2] == '>')
                {
                    i += 1;
                }
                i = (i + 3).min(chars.len());
            } else if i + 8 < chars.len() && chars[i..i + 9].iter().collect::<String>() == "<![CDATA[" {
                i += 9;
                while i + 2 < chars.len()
                    && !(chars[i] == ']' && chars[i + 1] == ']' && chars[i + 2] == '>')
                {
                    i += 1;
                }
                i = (i + 3).min(chars.len());
            } else {
                while i < chars.len() && chars[i] != '>' {
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
            }
            tokens.push(chars[start..i].iter().collect());
        } else {
            let start = i;
            while i < chars.len() && chars[i] != '<' {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            let t = text.trim();
            if !t.is_empty() {
                tokens.push(t.to_string());
            }
        }
    }

    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok.starts_with("</") {
            depth = depth.saturating_sub(1);
            out.push(format!("{}{}", "  ".repeat(depth), tok));
            idx += 1;
        } else if tok.starts_with("<?")
            || tok.starts_with("<!")
            || tok.ends_with("/>")
        {
            out.push(format!("{}{}", "  ".repeat(depth), tok));
            idx += 1;
        } else if tok.starts_with('<') {
            let tag_name = tok[1..]
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_void = void_tags.contains(&tag_name.as_str());
            if !is_void
                && idx + 2 < tokens.len()
                && !tokens[idx + 1].starts_with('<')
                && tokens[idx + 2].starts_with("</")
            {
                out.push(format!(
                    "{}{}{}{}",
                    "  ".repeat(depth),
                    tok,
                    tokens[idx + 1],
                    tokens[idx + 2]
                ));
                idx += 3;
            } else {
                out.push(format!("{}{}", "  ".repeat(depth), tok));
                if !is_void {
                    depth += 1;
                }
                idx += 1;
            }
        } else {
            out.push(format!("{}{}", "  ".repeat(depth), tok));
            idx += 1;
        }
    }
    out.join("\n")
}

fn reverse_transform(data: &[u8], mode: &str) -> Vec<u8> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "bytes" => {
            let mut v = data.to_vec();
            v.reverse();
            v
        }
        "lines" => {
            let txt = String::from_utf8_lossy(data);
            let mut lines: Vec<&str> = txt.split('\n').collect();
            lines.reverse();
            lines.join("\n").into_bytes()
        }
        _ => {
            let txt = String::from_utf8_lossy(data);
            txt.chars().rev().collect::<String>().into_bytes()
        }
    }
}

fn split_identifier_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = line.chars().collect();
    for i in 0..chars.len() {
        let ch = chars[i];
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if !cur.is_empty() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).map(|c| c.is_lowercase()).unwrap_or(false);
            if (prev.is_lowercase() && ch.is_uppercase())
                || (prev.is_uppercase() && ch.is_uppercase() && next_is_lower)
                || (prev.is_alphabetic() && ch.is_numeric())
                || (prev.is_numeric() && ch.is_alphabetic())
            {
                words.push(std::mem::take(&mut cur));
            }
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn capitalize_word(w: &str) -> String {
    let mut chars = w.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut s: String = first.to_uppercase().collect();
            s.push_str(&chars.as_str().to_lowercase());
            s
        }
    }
}

fn case_transform_str(input: &str, mode: &str) -> String {
    match mode.trim().to_ascii_lowercase().as_str() {
        "lower" | "lowercase" => input.to_lowercase(),
        "title" => {
            let mut out = String::with_capacity(input.len());
            let mut start_word = true;
            for ch in input.chars() {
                if ch.is_whitespace() {
                    start_word = true;
                    out.push(ch);
                } else if start_word {
                    out.extend(ch.to_uppercase());
                    start_word = false;
                } else {
                    out.extend(ch.to_lowercase());
                }
            }
            out
        }
        "camel" => input
            .split('\n')
            .map(|line| {
                let words = split_identifier_words(line);
                let mut s = String::new();
                for (i, w) in words.iter().enumerate() {
                    if i == 0 {
                        s.push_str(&w.to_lowercase());
                    } else {
                        s.push_str(&capitalize_word(w));
                    }
                }
                s
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "snake" => input
            .split('\n')
            .map(|line| {
                split_identifier_words(line)
                    .into_iter()
                    .map(|w| w.to_lowercase())
                    .collect::<Vec<_>>()
                    .join("_")
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "kebab" => input
            .split('\n')
            .map(|line| {
                split_identifier_words(line)
                    .into_iter()
                    .map(|w| w.to_lowercase())
                    .collect::<Vec<_>>()
                    .join("-")
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "swap" => input
            .chars()
            .flat_map(|ch| {
                if ch.is_uppercase() {
                    ch.to_lowercase().collect::<Vec<_>>()
                } else if ch.is_lowercase() {
                    ch.to_uppercase().collect::<Vec<_>>()
                } else {
                    vec![ch]
                }
            })
            .collect(),
        _ => input.to_uppercase(),
    }
}

fn find_replace_str(
    input: &str,
    find: &str,
    replace: &str,
    is_regex: bool,
    case_sensitive: bool,
) -> Result<String, String> {
    if find.is_empty() {
        return Ok(input.to_string());
    }
    if is_regex {
        let expr = if case_sensitive {
            find.to_string()
        } else {
            format!("(?i){}", find)
        };
        let re = Regex::new(&expr).map_err(|e| format!("Invalid regex: {}", e))?;
        Ok(re.replace_all(input, replace).into_owned())
    } else if case_sensitive {
        Ok(input.replace(find, replace))
    } else {
        let expr = format!("(?i){}", regex::escape(find));
        let re = Regex::new(&expr).map_err(|e| e.to_string())?;
        Ok(re.replace_all(input, regex::NoExpand(replace)).into_owned())
    }
}

fn unescape_delim(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                '\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn split_join_str(input: &str, split_delim: &str, join_delim: &str) -> String {
    let sd = unescape_delim(split_delim);
    let jd = unescape_delim(join_delim);
    if sd.is_empty() {
        return input
            .chars()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(&jd);
    }
    input.split(&sd).collect::<Vec<_>>().join(&jd)
}

fn sort_unique_str(input: &str, mode: &str) -> String {
    match mode.trim().to_ascii_lowercase().as_str() {
        "line_count" => {
            if input.is_empty() {
                "0".to_string()
            } else {
                input.lines().count().to_string()
            }
        }
        "word_count" => input.split_whitespace().count().to_string(),
        "char_count" => input.chars().count().to_string(),
        "sort_desc" => {
            let mut lines: Vec<&str> = input.split('\n').collect();
            lines.sort_by(|a, b| b.cmp(a));
            lines.join("\n")
        }
        "unique" | "dedupe" => {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for line in input.split('\n') {
                if seen.insert(line) {
                    out.push(line);
                }
            }
            out.join("\n")
        }
        _ => {
            let mut lines: Vec<&str> = input.split('\n').collect();
            lines.sort();
            lines.join("\n")
        }
    }
}

fn slice_transform(data: &[u8], start: i32, length: Option<usize>, unit: &str) -> Vec<u8> {
    let resolve_start = |total: usize| -> usize {
        if start >= 0 {
            (start as usize).min(total)
        } else {
            let back = start.unsigned_abs() as usize;
            total.saturating_sub(back)
        }
    };
    match unit.trim().to_ascii_lowercase().as_str() {
        "lines" => {
            let txt = String::from_utf8_lossy(data);
            let lines: Vec<&str> = txt.split('\n').collect();
            let s = resolve_start(lines.len());
            let end = match length {
                Some(len) => s.saturating_add(len).min(lines.len()),
                None => lines.len(),
            };
            lines[s..end].join("\n").into_bytes()
        }
        "bytes" => {
            let s = resolve_start(data.len());
            let end = match length {
                Some(len) => s.saturating_add(len).min(data.len()),
                None => data.len(),
            };
            data[s..end].to_vec()
        }
        _ => {
            let txt = String::from_utf8_lossy(data);
            let chars: Vec<char> = txt.chars().collect();
            let s = resolve_start(chars.len());
            let end = match length {
                Some(len) => s.saturating_add(len).min(chars.len()),
                None => chars.len(),
            };
            chars[s..end].iter().collect::<String>().into_bytes()
        }
    }
}

// ---- Forensics: File Magic & Byte Frequency ----

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn match_binary_magic(bytes: &[u8], from_encoded: bool) -> Option<(&'static str, &'static str, String)> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("PNG", "image/png", "PNG image".to_string()));
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("JPEG", "image/jpeg", "JPEG image".to_string()));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        let ver = std::str::from_utf8(&bytes[..6]).unwrap_or("GIF");
        return Some(("GIF", "image/gif", format!("GIF image ({})", ver)));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("WebP", "image/webp", "WebP image".to_string()));
    }
    if bytes.starts_with(b"%PDF-") {
        let ver: String = bytes
            .iter()
            .skip(5)
            .take(4)
            .take_while(|&&b| b.is_ascii_digit() || b == b'.')
            .map(|&b| b as char)
            .collect();
        let desc = if ver.is_empty() {
            "PDF document".to_string()
        } else {
            format!("PDF document (v{})", ver)
        };
        return Some(("PDF", "application/pdf", desc));
    }
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || bytes.starts_with(&[0x50, 0x4B, 0x07, 0x08])
    {
        let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]);
        if preview.contains("word/") {
            return Some((
                "DOCX",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "ZIP / Microsoft Word DOCX archive".to_string(),
            ));
        }
        if preview.contains("xl/") {
            return Some((
                "XLSX",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "ZIP / Microsoft Excel XLSX archive".to_string(),
            ));
        }
        if preview.contains("ppt/") {
            return Some((
                "PPTX",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "ZIP / Microsoft PowerPoint PPTX archive".to_string(),
            ));
        }
        if preview.contains("META-INF/MANIFEST.MF") {
            return Some((
                "JAR",
                "application/java-archive",
                "ZIP / Java JAR archive".to_string(),
            ));
        }
        return Some(("ZIP", "application/zip", "ZIP / JAR / DOCX archive".to_string()));
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return Some(("GZIP", "application/gzip", "GZIP compressed data".to_string()));
    }
    if bytes.starts_with(&[0x42, 0x5A, 0x68]) {
        return Some(("BZIP2", "application/x-bzip2", "BZIP2 compressed data".to_string()));
    }
    if bytes.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some(("XZ", "application/x-xz", "XZ compressed data".to_string()));
    }
    if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(("7z", "application/x-7z-compressed", "7-Zip archive".to_string()));
    }
    if bytes.starts_with(&[0x7F, 0x45, 0x4C, 0x46]) {
        let bits = match bytes.get(4) {
            Some(1) => "32-bit",
            Some(2) => "64-bit",
            _ => "unknown-bit",
        };
        let endian = match bytes.get(5) {
            Some(1) => "LE",
            Some(2) => "BE",
            _ => "",
        };
        return Some((
            "ELF",
            "application/x-elf",
            format!("ELF executable ({} {})", bits, endian).trim().to_string(),
        ));
    }
    if bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]) {
        return Some(("Mach-O", "application/x-mach-binary", "Mach-O 64-bit LE binary".to_string()));
    }
    if bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF]) {
        return Some(("Mach-O", "application/x-mach-binary", "Mach-O 64-bit BE binary".to_string()));
    }
    if bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE]) {
        return Some(("Mach-O", "application/x-mach-binary", "Mach-O 32-bit LE binary".to_string()));
    }
    if bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE]) {
        return Some(("Mach-O", "application/x-mach-binary", "Mach-O 32-bit BE binary".to_string()));
    }
    if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let nfat = if bytes.len() >= 8 {
            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
        } else {
            0
        };
        if nfat > 0 && nfat < 20 {
            return Some(("Mach-O", "application/x-mach-binary", "Mach-O Universal/Fat binary".to_string()));
        }
        return Some(("Mach-O/Java", "application/x-mach-binary", "Mach-O Fat binary / Java class".to_string()));
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return Some(("SQLite3", "application/vnd.sqlite3", "SQLite 3 database".to_string()));
    }
    if bytes.starts_with(&[0x00, 0x61, 0x73, 0x6D]) {
        return Some(("WebAssembly", "application/wasm", "WebAssembly binary module".to_string()));
    }
    if bytes.starts_with(&[0x4D, 0x5A])
        && (from_encoded
            || bytes.len() >= 64
            || bytes
                .iter()
                .skip(2)
                .take(16)
                .any(|&b| b == 0 || b >= 0x80))
    {
        return Some((
            "PE/MZ",
            "application/vnd.microsoft.portable-executable",
            "PE / DOS MZ executable".to_string(),
        ));
    }
    if bytes.len() >= 2
        && bytes[0] == 0x78
        && matches!(bytes[1], 0x01 | 0x5E | 0x9C | 0xDA)
        && ((bytes[0] as u16) * 256 + bytes[1] as u16) % 31 == 0
        && (from_encoded
            || transforms::decode("deflate", bytes).is_ok()
            || bytes.iter().any(|&b| b < 0x09 || (b > 0x0D && b < 0x20) || b >= 0x7F))
    {
        return Some(("ZLIB", "application/zlib", "ZLIB compressed stream".to_string()));
    }
    None
}

fn detect_file_magic_binary_or_pem(
    data: &[u8],
) -> Option<(&'static str, &'static str, String, Vec<u8>, &'static str)> {
    if let Some((tag, mime, desc)) = match_binary_magic(data, false) {
        return Some((tag, mime, desc, data.to_vec(), "Raw bytes"));
    }
    if let Ok(txt) = std::str::from_utf8(data) {
        let trimmed = txt.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(end) = rest.find("-----") {
                let label = rest[..end].trim();
                return Some((
                    "PEM",
                    "application/x-pem-file",
                    format!("PEM encoded {}", label),
                    data.to_vec(),
                    "Raw text",
                ));
            }
        }
        if trimmed.len() >= 4 {
            if let Ok(hex_bytes) = parse_hex_bytes_flexible(trimmed) {
                if let Some((tag, mime, desc)) = match_binary_magic(&hex_bytes, true) {
                    return Some((tag, mime, desc, hex_bytes, "Auto-decoded from Hex"));
                }
            }
            let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if cleaned.len() >= 4
                && cleaned
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            {
                if let Ok(b64_bytes) = transforms::decode("base64", cleaned.as_bytes()) {
                    if let Some((tag, mime, desc)) = match_binary_magic(&b64_bytes, true) {
                        return Some((tag, mime, desc, b64_bytes, "Auto-decoded from Base64"));
                    }
                }
            }
        }
    }
    None
}

fn file_magic_report(data: &[u8]) -> String {
    if data.is_empty() {
        return "Type: Empty input\nSize: 0 bytes".to_string();
    }
    let (tag, mime, desc, inspected, source) =
        if let Some(hit) = detect_file_magic_binary_or_pem(data) {
            hit
        } else if let Ok(txt) = std::str::from_utf8(data) {
            let trimmed = txt.trim();
            if trimmed.split('.').count() == 3 && decode_jwt_pretty(trimmed).is_ok() {
                (
                    "JWT",
                    "application/jwt",
                    "JSON Web Token (JWT)".to_string(),
                    data.to_vec(),
                    "Raw text",
                )
            } else if (trimmed.starts_with('{') || trimmed.starts_with('['))
                && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
            {
                (
                    "JSON",
                    "application/json",
                    "JSON document".to_string(),
                    data.to_vec(),
                    "Raw text",
                )
            } else if trimmed.starts_with("<?xml") {
                (
                    "XML",
                    "application/xml",
                    "XML document".to_string(),
                    data.to_vec(),
                    "Raw text",
                )
            } else if trimmed.to_ascii_lowercase().starts_with("<!doctype html")
                || trimmed.to_ascii_lowercase().starts_with("<html")
            {
                (
                    "HTML",
                    "text/html",
                    "HTML document".to_string(),
                    data.to_vec(),
                    "Raw text",
                )
            } else if trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() >= 3 {
                (
                    "XML/HTML",
                    "application/xml",
                    "XML / HTML markup".to_string(),
                    data.to_vec(),
                    "Raw text",
                )
            } else {
                (
                    "TEXT",
                    "text/plain",
                    "Plain text (UTF-8)".to_string(),
                    data.to_vec(),
                    "Raw text",
                )
            }
        } else {
            (
                "BINARY",
                "application/octet-stream",
                "Unknown binary data".to_string(),
                data.to_vec(),
                "Raw bytes",
            )
        };

    let header_hex = inspected
        .iter()
        .take(16)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ");
    let ent = shannon_entropy(&inspected);
    format!(
        "Type: {} ({})\nFormat: {}\nSource: {}\nSize: {} bytes\nHeader (hex): {}\nEntropy: {:.2} bits/byte",
        desc,
        mime,
        tag,
        source,
        inspected.len(),
        header_hex,
        ent
    )
}

fn byte_frequency_report(data: &[u8]) -> String {
    if data.is_empty() {
        return "Bytes: 0 | Unique: 0 | Shannon Entropy: 0.00 bits/byte".to_string();
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let unique = freq.iter().filter(|&&c| c > 0).count();
    let ent = shannon_entropy(data);
    let mut pairs: Vec<(u8, usize)> = freq
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c > 0)
        .map(|(b, &c)| (b as u8, c))
        .collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut lines = Vec::with_capacity(17);
    lines.push(format!(
        "Bytes: {} | Unique: {} | Shannon Entropy: {:.2} bits/byte",
        data.len(),
        unique,
        ent
    ));
    for (b, count) in pairs.into_iter().take(16) {
        let pct = (count as f64 / data.len() as f64) * 100.0;
        let label = match b {
            0x20..=0x7E => format!("'{}'", b as char),
            b'\n' => "'\\n'".to_string(),
            b'\r' => "'\\r'".to_string(),
            b'\t' => "'\\t'".to_string(),
            _ => "'.'".to_string(),
        };
        lines.push(format!("0x{:02x} {}: {} ({:.1}%)", b, label, count, pct));
    }
    lines.join("\n")
}

fn normalize_op_name(fmt: &str) -> String {
    fmt.trim()
        .to_ascii_lowercase()
        .replace(['-', ' '], "_")
}

#[tauri::command]
fn decoder_pipeline(input: String, steps: Vec<DecoderStepDto>) -> String {
    let mut data = input.into_bytes();
    for step in steps {
        if !step.enabled {
            continue;
        }
        let kind = step.kind.trim().to_ascii_lowercase();
        let raw_op = step
            .op
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(step.format.trim());
        let fmt = raw_op;
        let op = normalize_op_name(raw_op);
        let is_decode = if matches!(
            op.as_str(),
            "from_base64"
                | "from_base32"
                | "from_base58"
                | "from_base85"
                | "from_hex"
                | "from_binary"
                | "from_octal"
                | "from_decimal"
                | "url_decode"
                | "unescape_unicode"
                | "from_punycode"
                | "from_morse"
                | "aes_decrypt"
                | "refang"
                | "refang_url"
                | "from_unix_timestamp"
        ) {
            true
        } else if matches!(
            op.as_str(),
            "to_base64"
                | "to_base32"
                | "to_base58"
                | "to_base85"
                | "to_hex"
                | "to_binary"
                | "to_octal"
                | "to_decimal"
                | "url_encode"
                | "escape_unicode"
                | "to_punycode"
                | "to_morse"
                | "aes_encrypt"
                | "defang"
                | "to_unix_timestamp"
        ) {
            false
        } else {
            step_is_decode(&step, &kind)
        };

        // Legacy URL (EUC-KR)
        if fmt.eq_ignore_ascii_case("url (euc-kr)") {
            if is_decode {
                let raw = url_decode_raw_bytes(&data);
                let (decoded, _, _) = encoding_rs::EUC_KR.decode(&raw);
                data = decoded.into_owned().into_bytes();
            } else {
                let txt = String::from_utf8_lossy(&data);
                let (encoded, _, _) = encoding_rs::EUC_KR.encode(&txt);
                data = url_encode_bytes_percent(&encoded).into_bytes();
            }
            continue;
        }

        // ---- 1. Data Format & Encoding ----

        // 1.1 Base64 / Base64URL
        if matches!(
            op.as_str(),
            "base64" | "base64url" | "base64_url" | "to_base64" | "from_base64"
        ) {
            let alpha = step_param_str(&step, step.alphabet.as_deref(), &["alphabet"])
                .unwrap_or_else(|| {
                    if op.contains("url") {
                        "base64url".to_string()
                    } else {
                        "standard".to_string()
                    }
                });
            let url_safe = alpha.to_ascii_lowercase().contains("url");
            let pad = step_param_bool(&step, step.padding, &["padding"]);
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                let cleaned: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
                let res = if url_safe {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(cleaned.trim_end_matches('='))
                        .map_err(|e| e.to_string())
                } else {
                    transforms::decode("base64", cleaned.as_bytes()).map_err(|e| e.to_string())
                };
                match res {
                    Ok(next) => data = next,
                    Err(e) => return format!("[decode Base64 error: {}]", e),
                }
            } else if url_safe {
                let encoded = if pad == Some(true) {
                    base64::engine::general_purpose::URL_SAFE.encode(&data)
                } else {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data)
                };
                data = encoded.into_bytes();
            } else {
                let encoded = if pad == Some(false) {
                    base64::engine::general_purpose::STANDARD_NO_PAD.encode(&data)
                } else {
                    base64::engine::general_purpose::STANDARD.encode(&data)
                };
                data = encoded.into_bytes();
            }
            continue;
        }

        // 1.2 Base32
        if matches!(op.as_str(), "base32" | "to_base32" | "from_base32") {
            let pad = step_param_bool(&step, step.padding, &["padding"]).unwrap_or(true);
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match base32_decode(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode Base32 error: {}]", e),
                }
            } else {
                data = base32_encode_with_padding(&data, pad).into_bytes();
            }
            continue;
        }

        // 1.3 Base58 (Bitcoin alphabet)
        if matches!(op.as_str(), "base58" | "to_base58" | "from_base58") {
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match base58_decode(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode Base58 error: {}]", e),
                }
            } else {
                data = base58_encode(&data).into_bytes();
            }
            continue;
        }

        // 1.4 Base85 (ASCII85 / RFC 1924)
        if matches!(
            op.as_str(),
            "base85" | "ascii85" | "rfc1924" | "to_base85" | "from_base85"
        ) {
            let alpha = step_param_str(&step, step.alphabet.as_deref(), &["alphabet", "mode"])
                .or_else(|| step_param_str(&step, step.mode.as_deref(), &["mode"]))
                .unwrap_or_else(|| {
                    if op == "rfc1924" {
                        "rfc1924".to_string()
                    } else {
                        "ascii85".to_string()
                    }
                });
            let is_rfc1924 = alpha.to_ascii_lowercase().contains("1924")
                || alpha.to_ascii_lowercase().contains("rfc");
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                let res = if is_rfc1924 {
                    rfc1924_decode(&txt)
                } else {
                    ascii85_decode(&txt)
                };
                match res {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode Base85 error: {}]", e),
                }
            } else {
                data = if is_rfc1924 {
                    rfc1924_encode(&data).into_bytes()
                } else {
                    ascii85_encode(&data).into_bytes()
                };
            }
            continue;
        }

        // 1.5 ASCII Hex
        if matches!(op.as_str(), "ascii_hex" | "hex" | "to_hex" | "from_hex") {
            let delim = step_param_str(&step, step.delimiter.as_deref(), &["delimiter"])
                .or_else(|| step_param_str(&step, step.mode.as_deref(), &["mode"]))
                .unwrap_or_else(|| "none".to_string());
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match parse_hex_bytes_flexible(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode ASCII hex error: {}]", e),
                }
            } else {
                data = format_hex_with_delimiter(&data, &delim).into_bytes();
            }
            continue;
        }

        // 1.6 Binary
        if matches!(op.as_str(), "binary" | "to_binary" | "from_binary") {
            let delim = step_param_str(&step, step.delimiter.as_deref(), &["delimiter"])
                .unwrap_or_else(|| "space".to_string());
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match binary_decode(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode Binary error: {}]", e),
                }
            } else {
                data = binary_encode(&data, &delim).into_bytes();
            }
            continue;
        }

        // 1.7 Octal
        if matches!(op.as_str(), "octal" | "to_octal" | "from_octal") {
            let delim = step_param_str(&step, step.delimiter.as_deref(), &["delimiter"])
                .or_else(|| step_param_str(&step, step.mode.as_deref(), &["mode"]))
                .unwrap_or_else(|| "space".to_string());
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match octal_decode(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode Octal error: {}]", e),
                }
            } else {
                data = octal_encode(&data, &delim).into_bytes();
            }
            continue;
        }

        // 1.8 Decimal
        if matches!(
            op.as_str(),
            "decimal" | "to_decimal" | "from_decimal" | "charcode"
        ) {
            let delim = step_param_str(&step, step.delimiter.as_deref(), &["delimiter"])
                .unwrap_or_else(|| "space".to_string());
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match decimal_decode(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[decode Decimal error: {}]", e),
                }
            } else {
                data = decimal_encode(&data, &delim).into_bytes();
            }
            continue;
        }

        // 1.9 URL encoding
        if matches!(op.as_str(), "url" | "url_encode" | "url_decode") {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"])
                .unwrap_or_else(|| "key".to_string());
            let plus_as_space = step_param_bool(
                &step,
                step.plus_as_space,
                &["plusAsSpace", "plus_as_space"],
            )
            .unwrap_or(is_decode);
            if is_decode {
                data = url_decode_with_options(&data, plus_as_space);
            } else {
                data = url_encode_with_options(&data, &mode, plus_as_space).into_bytes();
            }
            continue;
        }

        // 1.10 HTML entities
        if matches!(op.as_str(), "html" | "html_entity" | "html_entities") {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"])
                .unwrap_or_else(|| "key".to_string());
            let txt = String::from_utf8_lossy(&data);
            if is_decode {
                data = decode_html_entities_str(&txt).into_bytes();
            } else {
                let encoded = match mode.to_ascii_lowercase().as_str() {
                    "hex" => html_encode_all_hex(&txt),
                    "all" | "numeric" | "decimal" => {
                        let mut out = String::with_capacity(txt.len() * 5);
                        for ch in txt.chars() {
                            out.push_str(&format!("&#{};", ch as u32));
                        }
                        out
                    }
                    _ => html_encode_key_chars(&txt),
                };
                data = encoded.into_bytes();
            }
            continue;
        }

        // 1.11 Unicode Escape (\uXXXX, \u{XXXXX}, %uXXXX, \xNN)
        if matches!(
            op.as_str(),
            "unicode_escape" | "escape_unicode" | "unescape_unicode"
        ) {
            let txt = String::from_utf8_lossy(&data);
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_default();
            if is_decode {
                data = unicode_escape_decode(&txt).into_bytes();
            } else {
                data = unicode_escape_encode(&txt, &mode).into_bytes();
            }
            continue;
        }

        // 1.12 Punycode / IDNA
        if matches!(
            op.as_str(),
            "punycode" | "idna" | "to_punycode" | "from_punycode"
        ) {
            let txt = String::from_utf8_lossy(&data);
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_default();
            let raw = mode.eq_ignore_ascii_case("raw");
            let res = if is_decode {
                punycode_domain_decode(&txt, raw)
            } else {
                punycode_domain_encode(&txt, raw)
            };
            match res {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[punycode error: {}]", e),
            }
            continue;
        }

        // 1.13 Invisible Unicode (U+E0001..U+E007F Tag block)
        if matches!(op.as_str(), "invisible_unicode" | "unicode_tags") {
            let txt = String::from_utf8_lossy(&data);
            let wrap = step_param_bool(&step, step.wrap_tags, &["wrapTags", "wrap_tags"])
                .unwrap_or(false);
            if is_decode {
                data = invisible_unicode_decode(&txt).into_bytes();
            } else {
                data = invisible_unicode_encode(&txt, wrap).into_bytes();
            }
            continue;
        }

        // 1.14 Morse Code
        if matches!(
            op.as_str(),
            "morse_code" | "morse" | "to_morse" | "from_morse"
        ) {
            let txt = String::from_utf8_lossy(&data);
            if is_decode {
                data = morse_decode(&txt).into_bytes();
            } else {
                data = morse_encode(&txt).into_bytes();
            }
            continue;
        }

        // ---- 2. Encryption & Classical Ciphers ----

        // 2.1 XOR (repeating-key)
        if op == "xor" {
            let key_str = step_param_raw_str(&step, step.key.as_deref(), &["key"]).unwrap_or_default();
            if key_str.is_empty() {
                continue;
            }
            let key_enc = step_param_str(
                &step,
                step.key_encoding.as_deref(),
                &["keyEncoding", "key_encoding"],
            )
            .unwrap_or_else(|| "utf8".to_string());
            let key_bytes = match parse_encoded_key(&key_str, &key_enc) {
                Ok(k) => k,
                Err(e) => return format!("[XOR key error: {}]", e),
            };
            let out_enc = step_param_str(
                &step,
                step.output_encoding.as_deref(),
                &["outputEncoding", "output_encoding"],
            )
            .unwrap_or_default();
            let result = xor_bytes(&data, &key_bytes);
            data = match out_enc.to_ascii_lowercase().as_str() {
                "hex" => hex_lower(&result).into_bytes(),
                "base64" => base64::engine::general_purpose::STANDARD
                    .encode(&result)
                    .into_bytes(),
                _ => result,
            };
            continue;
        }

        // 2.2 XOR Brute Force
        if matches!(
            op.as_str(),
            "xor_brute" | "xor_brute_force" | "xor_bruteforce"
        ) {
            let enc = step_param_str(
                &step,
                step.encoding.as_deref(),
                &["encoding", "inputEncoding", "input_encoding", "mode"],
            )
            .or_else(|| step_param_str(&step, step.mode.as_deref(), &["mode"]))
            .unwrap_or_default();
            let input_bytes = match enc.to_ascii_lowercase().as_str() {
                "hex" => {
                    let txt = String::from_utf8_lossy(&data);
                    match parse_hex_bytes_flexible(&txt) {
                        Ok(v) => v,
                        Err(e) => return format!("[XOR brute hex error: {}]", e),
                    }
                }
                "base64" => {
                    let txt = String::from_utf8_lossy(&data);
                    let cleaned: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
                    match transforms::decode("base64", cleaned.as_bytes()) {
                        Ok(v) => v,
                        Err(e) => return format!("[XOR brute base64 error: {}]", e),
                    }
                }
                _ => data.clone(),
            };
            let crib = step_param_raw_str(&step, step.crib.as_deref(), &["crib"]);
            data = xor_brute_force(&input_bytes, crib.as_deref()).into_bytes();
            continue;
        }

        // 2.3 ROT13
        if op == "rot13" {
            let shift = step_param_i32(&step, step.shift, &["shift", "amount"]).unwrap_or(13);
            let txt = String::from_utf8_lossy(&data);
            data = caesar_transform(&txt, shift).into_bytes();
            continue;
        }

        // 2.4 ROT47
        if op == "rot47" {
            let txt = String::from_utf8_lossy(&data);
            data = rot47_transform(&txt).into_bytes();
            continue;
        }

        // 2.5 Caesar Cipher
        if matches!(op.as_str(), "caesar" | "caesar_cipher") {
            let shift = step_param_i32(&step, step.shift, &["shift", "amount"]).unwrap_or(3);
            let eff = if is_decode { -shift } else { shift };
            let txt = String::from_utf8_lossy(&data);
            data = caesar_transform(&txt, eff).into_bytes();
            continue;
        }

        // 2.6 Atbash Cipher
        if matches!(op.as_str(), "atbash" | "atbash_cipher") {
            let txt = String::from_utf8_lossy(&data);
            data = atbash_transform(&txt).into_bytes();
            continue;
        }

        // 2.7 Vigenere Cipher
        if matches!(op.as_str(), "vigenere" | "vigenere_cipher") {
            let key = step_param_raw_str(&step, step.key.as_deref(), &["key"]).unwrap_or_default();
            let txt = String::from_utf8_lossy(&data);
            data = vigenere_transform(&txt, &key, is_decode).into_bytes();
            continue;
        }

        // 2.8 Rail Fence Cipher
        if matches!(op.as_str(), "rail_fence" | "rail_fence_cipher" | "railfence") {
            let rails = step_param_usize(&step, step.rails, &["rails", "key"]).unwrap_or(3);
            let offset = step_param_usize(&step, step.offset, &["offset"]).unwrap_or(0);
            let txt = String::from_utf8_lossy(&data);
            data = if is_decode {
                rail_fence_decode(&txt, rails, offset).into_bytes()
            } else {
                rail_fence_encode(&txt, rails, offset).into_bytes()
            };
            continue;
        }

        // 2.9 AES (FIPS-197 CBC / CTR / ECB)
        if matches!(op.as_str(), "aes" | "aes_encrypt" | "aes_decrypt") {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"])
                .unwrap_or_else(|| "cbc".to_string());
            let key_str =
                step_param_raw_str(&step, step.key.as_deref(), &["key"]).unwrap_or_default();
            let iv_str = step_param_raw_str(&step, step.iv.as_deref(), &["iv"]).unwrap_or_default();
            let enc_fmt = step_param_str(
                &step,
                step.encoding.as_deref(),
                &["encoding", "outputEncoding", "output_encoding"],
            )
            .or_else(|| step_param_str(&step, step.output_encoding.as_deref(), &["outputEncoding"]))
            .or_else(|| step_param_str(&step, step.alphabet.as_deref(), &["alphabet"]))
            .unwrap_or_else(|| "base64".to_string());
            let key_bytes = parse_key_or_iv_bytes(&key_str, &[16, 24, 32]);
            let iv_vec = parse_key_or_iv_bytes(&iv_str, &[16]);
            let iv_arr: [u8; 16] = iv_vec.try_into().unwrap_or([0u8; 16]);
            let encrypt = !is_decode;
            if encrypt {
                match aes_crypt(&mode, true, &key_bytes, &iv_arr, &data) {
                    Ok(ct) => {
                        let out = match enc_fmt.to_ascii_lowercase().as_str() {
                            "hex" => hex_lower(&ct),
                            "raw" => bytes_to_latin1(&ct),
                            _ => base64::engine::general_purpose::STANDARD.encode(&ct),
                        };
                        data = out.into_bytes();
                    }
                    Err(e) => return format!("[AES encrypt error: {}]", e),
                }
            } else {
                let txt = String::from_utf8_lossy(&data);
                let trimmed = txt.trim();
                let ct_bytes = match enc_fmt.to_ascii_lowercase().as_str() {
                    "hex" => parse_hex_bytes_flexible(trimmed),
                    "raw" => Ok(data.clone()),
                    _ => base64::engine::general_purpose::STANDARD
                        .decode(trimmed)
                        .or_else(|_| {
                            base64::engine::general_purpose::URL_SAFE_NO_PAD
                                .decode(trimmed.trim_end_matches('='))
                        })
                        .or_else(|_| {
                            parse_hex_bytes_flexible(trimmed)
                                .map_err(|_| base64::DecodeError::InvalidPadding)
                        })
                        .map_err(|e| e.to_string()),
                };
                match ct_bytes.and_then(|ct| aes_crypt(&mode, false, &key_bytes, &iv_arr, &ct)) {
                    Ok(pt) => data = pt,
                    Err(e) => return format!("[AES decrypt error: {}]", e),
                }
            }
            continue;
        }

        // 2.10 RC4 Stream Cipher
        if matches!(op.as_str(), "rc4" | "arc4") {
            let key_str =
                step_param_raw_str(&step, step.key.as_deref(), &["key"]).unwrap_or_default();
            if key_str.is_empty() {
                continue;
            }
            let key_enc = step_param_str(
                &step,
                step.key_encoding.as_deref(),
                &["keyEncoding", "key_encoding"],
            )
            .unwrap_or_else(|| "utf8".to_string());
            let key_bytes = match parse_encoded_key(&key_str, &key_enc) {
                Ok(k) => k,
                Err(e) => return format!("[RC4 key error: {}]", e),
            };
            let io_enc = step_param_str(
                &step,
                step.output_encoding.as_deref(),
                &["outputEncoding", "output_encoding", "encoding"],
            )
            .or_else(|| step_param_str(&step, step.encoding.as_deref(), &["encoding"]))
            .unwrap_or_else(|| "hex".to_string());
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                let trimmed = txt.trim();
                let ct_bytes = match io_enc.to_ascii_lowercase().as_str() {
                    "base64" => {
                        let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
                        transforms::decode("base64", cleaned.as_bytes()).map_err(|e| e.to_string())
                    }
                    "utf8" | "raw" => Ok(data.clone()),
                    _ => parse_hex_bytes_flexible(trimmed),
                };
                match ct_bytes.and_then(|ct| rc4_crypt(&key_bytes, &ct)) {
                    Ok(pt) => data = pt,
                    Err(e) => return format!("[RC4 decrypt error: {}]", e),
                }
            } else {
                match rc4_crypt(&key_bytes, &data) {
                    Ok(ct) => {
                        data = match io_enc.to_ascii_lowercase().as_str() {
                            "base64" => base64::engine::general_purpose::STANDARD
                                .encode(&ct)
                                .into_bytes(),
                            "utf8" | "raw" => ct,
                            _ => hex_lower(&ct).into_bytes(),
                        };
                    }
                    Err(e) => return format!("[RC4 encrypt error: {}]", e),
                }
            }
            continue;
        }

        // ---- 3. Hashing & Checksums ----

        // 3.1 HMAC (handled before generic hash)
        if op == "hmac" {
            let alg = step_param_str(&step, step.algorithm.as_deref(), &["algorithm"])
                .unwrap_or_else(|| "sha256".to_string());
            let key_str =
                step_param_raw_str(&step, step.key.as_deref(), &["key"]).unwrap_or_default();
            let key_bytes = if let Some(h) = key_str.strip_prefix("hex:") {
                parse_hex_bytes_flexible(h).unwrap_or_else(|_| key_str.as_bytes().to_vec())
            } else {
                key_str.as_bytes().to_vec()
            };
            let out_fmt = step_param_str(&step, step.mode.as_deref(), &["mode"])
                .or_else(|| step_param_str(&step, step.alphabet.as_deref(), &["alphabet"]))
                .or_else(|| {
                    step_param_str(
                        &step,
                        step.output_encoding.as_deref(),
                        &["outputEncoding", "output_encoding"],
                    )
                })
                .unwrap_or_else(|| "hex".to_string());
            match compute_hmac_bytes(&alg, &key_bytes, &data) {
                Ok(mac_bytes) => {
                    let out = match out_fmt.to_ascii_lowercase().as_str() {
                        "base64" => base64::engine::general_purpose::STANDARD.encode(&mac_bytes),
                        "base64url" => {
                            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&mac_bytes)
                        }
                        _ => hex_lower(&mac_bytes),
                    };
                    data = out.into_bytes();
                }
                Err(e) => return format!("[HMAC {} error: {}]", alg, e),
            }
            continue;
        }

        // 3.2 CRC-32 (IEEE)
        if matches!(op.as_str(), "crc32" | "crc_32") {
            data = format!("{:08x}", crc32_ieee(&data)).into_bytes();
            continue;
        }

        // 3.3 Adler-32
        if matches!(op.as_str(), "adler32" | "adler_32") {
            data = format!("{:08x}", adler32_checksum(&data)).into_bytes();
            continue;
        }

        // 3.4 FNV-1a (32 / 64 bit)
        if matches!(op.as_str(), "fnv1a" | "fnv_1a" | "fnv1a_32" | "fnv1a_64") {
            let bits = step_param_str(&step, step.bits.as_deref(), &["bits", "mode"])
                .or_else(|| step_param_str(&step, step.mode.as_deref(), &["mode"]))
                .unwrap_or_else(|| {
                    if op == "fnv1a_64" {
                        "64".to_string()
                    } else {
                        "32".to_string()
                    }
                });
            if bits.trim() == "64" {
                data = format!("{:016x}", fnv1a_64(&data)).into_bytes();
            } else {
                data = format!("{:08x}", fnv1a_32(&data)).into_bytes();
            }
            continue;
        }

        // 3.5 PBKDF2-HMAC-SHA256
        if matches!(
            op.as_str(),
            "pbkdf2" | "pbkdf2_sha256" | "pbkdf2_hmac_sha256"
        ) {
            let salt_str =
                step_param_raw_str(&step, step.salt.as_deref(), &["salt"]).unwrap_or_default();
            let salt_bytes = if let Some(h) = salt_str.strip_prefix("hex:") {
                parse_hex_bytes_flexible(h).unwrap_or_else(|_| salt_str.as_bytes().to_vec())
            } else {
                salt_str.as_bytes().to_vec()
            };
            let iterations =
                step_param_u32(&step, step.iterations, &["iterations", "iters"]).unwrap_or(10_000);
            let key_len = step_param_usize(
                &step,
                step.key_len,
                &["keyLen", "key_len", "dkLen", "dk_len"],
            )
            .unwrap_or(32);
            match pbkdf2_hmac_sha256(&data, &salt_bytes, iterations, key_len) {
                Ok(dk) => data = hex_lower(&dk).into_bytes(),
                Err(e) => return format!("[PBKDF2 error: {}]", e),
            }
            continue;
        }

        // 3.6 Hash (md5 | sha1 | sha224 | sha256 | sha384 | sha512)
        if op == "hash"
            || matches!(
                op.as_str(),
                "md5"
                    | "sha1"
                    | "sha_1"
                    | "sha224"
                    | "sha_224"
                    | "sha256"
                    | "sha_256"
                    | "sha384"
                    | "sha_384"
                    | "sha512"
                    | "sha_512"
            )
        {
            let alg = if op == "hash" {
                step_param_str(&step, step.algorithm.as_deref(), &["algorithm"])
                    .unwrap_or_else(|| "sha256".to_string())
            } else {
                fmt.to_string()
            };
            match compute_hash_hex(&alg, &data) {
                Ok(h) => data = h.into_bytes(),
                Err(e) => return format!("[hash {} error: {}]", alg, e),
            }
            continue;
        }

        // ---- 4. Compression (gzip / zlib / deflate / brotli) ----
        if matches!(
            op.as_str(),
            "compression" | "gzip" | "zlib" | "deflate" | "raw_deflate" | "brotli"
        ) {
            let alg = if op == "compression" {
                step_param_str(&step, step.algorithm.as_deref(), &["algorithm"])
                    .or_else(|| step_param_str(&step, step.mode.as_deref(), &["mode"]))
                    .unwrap_or_else(|| "gzip".to_string())
                    .to_ascii_lowercase()
            } else {
                op.clone()
            };
            let res: Result<Vec<u8>, String> = if is_decode {
                decompress_with_auto_decode(&alg, &data)
            } else {
                match alg.as_str() {
                    "gzip" => transforms::encode("gzip", &data).map_err(|e| e.to_string()),
                    "zlib" => transforms::encode("deflate", &data).map_err(|e| e.to_string()),
                    "deflate" | "raw_deflate" => transforms::encode("deflate", &data)
                        .map(|z| {
                            if z.len() >= 6 {
                                z[2..z.len() - 4].to_vec()
                            } else {
                                z
                            }
                        })
                        .map_err(|e| e.to_string()),
                    "brotli" | "br" => {
                        transforms::encode("brotli", &data).map_err(|e| e.to_string())
                    }
                    other => Err(format!("Unsupported compression algorithm: {}", other)),
                }
            };
            match res {
                Ok(next) => {
                    if !is_decode {
                        let out_enc = step_param_str(
                            &step,
                            step.output_encoding.as_deref(),
                            &["outputEncoding", "output_encoding"],
                        )
                        .unwrap_or_default();
                        data = match out_enc.to_ascii_lowercase().as_str() {
                            "base64" => base64::engine::general_purpose::STANDARD
                                .encode(&next)
                                .into_bytes(),
                            "hex" => hex_lower(&next).into_bytes(),
                            _ => next,
                        };
                    } else {
                        data = next;
                    }
                }
                Err(e) => return format!("[{} {} error: {}]", kind, alg, e),
            }
            continue;
        }

        // ---- 5. Web, JWT & Networking ----

        // 5.1 JWT decode
        if op == "jwt_decode" || (op == "jwt" && is_decode) {
            let txt = String::from_utf8_lossy(&data);
            match decode_jwt_pretty(&txt) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[decode JWT error: {}]", e),
            }
            continue;
        }

        // 5.2 JWT modify
        if op == "jwt_modify" || op == "jwt" {
            let txt = String::from_utf8_lossy(&data);
            let hdr_o = step_param_raw_str(
                &step,
                step.jwt_header.as_deref(),
                &["jwtHeader", "jwt_header", "header"],
            );
            let pay_o = step_param_raw_str(
                &step,
                step.jwt_payload.as_deref(),
                &["jwtPayload", "jwt_payload", "payload", "patch"],
            );
            let alg_o = step_param_str(
                &step,
                step.jwt_alg.as_deref(),
                &["jwtAlg", "jwt_alg", "alg"],
            )
            .or_else(|| step_param_str(&step, step.algorithm.as_deref(), &["algorithm"]));
            let sec_o = step_param_raw_str(
                &step,
                step.jwt_secret.as_deref(),
                &["jwtSecret", "jwt_secret", "secret"],
            )
            .or_else(|| step_param_raw_str(&step, step.key.as_deref(), &["key"]));
            match modify_jwt(&txt, hdr_o, pay_o, alg_o, sec_o) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[JWT modify error: {}]", e),
            }
            continue;
        }

        // 5.3 Parse URL
        if matches!(op.as_str(), "parse_url" | "url_parse") {
            let txt = String::from_utf8_lossy(&data);
            match parse_url_to_json(&txt) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[parse_url error: {}]", e),
            }
            continue;
        }

        // 5.4 Parse Cookie
        if matches!(op.as_str(), "parse_cookie" | "cookie_parse" | "parse_cookies") {
            let txt = String::from_utf8_lossy(&data);
            match parse_cookie_to_json(&txt) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[parse_cookie error: {}]", e),
            }
            continue;
        }

        // 5.5 Defang / Refang URL
        if matches!(op.as_str(), "defang_url" | "defang" | "refang" | "refang_url") {
            let txt = String::from_utf8_lossy(&data);
            data = if is_decode {
                refang_url_str(&txt).into_bytes()
            } else {
                defang_url_str(&txt).into_bytes()
            };
            continue;
        }

        // 5.6 IP Convert / CIDR
        if matches!(op.as_str(), "ip_convert" | "ip" | "cidr" | "parse_ip" | "ipv4") {
            let txt = String::from_utf8_lossy(&data);
            match ip_convert_to_json(&txt) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[ip_convert error: {}]", e),
            }
            continue;
        }

        // 5.7 HTTP Basic Auth
        if matches!(op.as_str(), "basic_auth" | "http_basic_auth") {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_default();
            if is_decode {
                let txt = String::from_utf8_lossy(&data);
                match basic_auth_decode(&txt) {
                    Ok(v) => data = v,
                    Err(e) => return format!("[basic_auth decode error: {}]", e),
                }
            } else {
                data = basic_auth_encode(&data, &mode).into_bytes();
            }
            continue;
        }

        // ---- 6. Extractors ----

        if matches!(op.as_str(), "extract_urls" | "urls") {
            let txt = String::from_utf8_lossy(&data);
            data = extract_urls_str(&txt).into_bytes();
            continue;
        }

        if matches!(op.as_str(), "extract_ips" | "extract_ip_addresses" | "ips") {
            let txt = String::from_utf8_lossy(&data);
            data = extract_ips_str(&txt).into_bytes();
            continue;
        }

        if matches!(
            op.as_str(),
            "extract_emails" | "extract_email_addresses" | "emails"
        ) {
            let txt = String::from_utf8_lossy(&data);
            data = extract_emails_str(&txt).into_bytes();
            continue;
        }

        if matches!(op.as_str(), "extract_domains" | "domains") {
            let txt = String::from_utf8_lossy(&data);
            data = extract_domains_str(&txt).into_bytes();
            continue;
        }

        if matches!(op.as_str(), "extract_strings" | "strings") {
            let min_len = step_param_usize(&step, step.min_len, &["minLen", "min_len"]).unwrap_or(4);
            data = extract_strings_bytes(&data, min_len).into_bytes();
            continue;
        }

        if matches!(op.as_str(), "regex_extract" | "regex" | "regular_expression") {
            let pattern = step_param_raw_str(&step, step.pattern.as_deref(), &["pattern", "regex"])
                .unwrap_or_default();
            let case_sensitive = step_param_bool(
                &step,
                step.case_sensitive,
                &["caseSensitive", "case_sensitive"],
            )
            .unwrap_or(true);
            let unique = step_param_bool(&step, step.unique, &["unique"]).unwrap_or(false);
            let txt = String::from_utf8_lossy(&data);
            match regex_extract_str(&txt, &pattern, case_sensitive, unique) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[regex_extract error: {}]", e),
            }
            continue;
        }

        // ---- 7. Text, Format & Transform ----

        // 7.1 JSON format (pretty / minify)
        if matches!(
            op.as_str(),
            "json_format" | "json_pretty" | "json_minify" | "json"
        ) {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_else(|| {
                if op == "json_minify" || kind == "encode" {
                    "minify".to_string()
                } else {
                    "pretty".to_string()
                }
            });
            let txt = String::from_utf8_lossy(&data);
            match serde_json::from_str::<serde_json::Value>(txt.trim()) {
                Ok(v) => {
                    let out = if mode.eq_ignore_ascii_case("minify") {
                        serde_json::to_string(&v)
                    } else {
                        serde_json::to_string_pretty(&v)
                    };
                    match out {
                        Ok(s) => data = s.into_bytes(),
                        Err(e) => return format!("[JSON format error: {}]", e),
                    }
                }
                Err(e) => return format!("[JSON format error: {}]", e),
            }
            continue;
        }

        // 7.2 JSON Path
        if matches!(op.as_str(), "json_path" | "jsonpath" | "json_query") {
            let path = step_param_raw_str(&step, step.path.as_deref(), &["path", "query", "expr"])
                .or_else(|| step_param_raw_str(&step, step.pattern.as_deref(), &["pattern"]))
                .unwrap_or_default();
            let txt = String::from_utf8_lossy(&data);
            match json_path_query(&txt, &path) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[json_path error: {}]", e),
            }
            continue;
        }

        // 7.3 XML / HTML Pretty / Minify
        if matches!(
            op.as_str(),
            "xml_pretty" | "xml_format" | "xml_minify" | "xml" | "html_pretty"
        ) {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_else(|| {
                if op == "xml_minify" || kind == "encode" {
                    "minify".to_string()
                } else {
                    "pretty".to_string()
                }
            });
            let txt = String::from_utf8_lossy(&data);
            data = xml_format_str(&txt, mode.eq_ignore_ascii_case("minify")).into_bytes();
            continue;
        }

        // 7.4 Convert charset
        if matches!(
            op.as_str(),
            "convert_charset"
                | "charset"
                | "euc_kr"
                | "cp949"
                | "shift_jis"
                | "gbk"
                | "gb18030"
                | "big5"
                | "euc_jp"
                | "utf_16le"
                | "utf_16be"
        ) {
            if matches!(op.as_str(), "convert_charset" | "charset") {
                let from_cs = step_param_str(
                    &step,
                    step.from_charset.as_deref(),
                    &["fromCharset", "from_charset"],
                )
                .unwrap_or_else(|| "UTF-8".to_string());
                let to_cs = step_param_str(
                    &step,
                    step.to_charset.as_deref(),
                    &["toCharset", "to_charset"],
                )
                .unwrap_or_else(|| "UTF-8".to_string());
                let from_enc = lookup_encoding(&from_cs).unwrap_or(encoding_rs::UTF_8);
                let to_enc = lookup_encoding(&to_cs).unwrap_or(encoding_rs::UTF_8);
                let (decoded, _, _) = from_enc.decode(&data);
                let (encoded, _, _) = to_enc.encode(&decoded);
                data = encoded.into_owned();
            } else {
                let enc = lookup_encoding(fmt).unwrap_or(encoding_rs::EUC_KR);
                if is_decode {
                    let (decoded, _, _) = enc.decode(&data);
                    data = decoded.into_owned().into_bytes();
                } else {
                    let txt = String::from_utf8_lossy(&data);
                    let (encoded, _, _) = enc.encode(&txt);
                    data = encoded.into_owned();
                }
            }
            continue;
        }

        // 7.5 String escape (JS/JSON/\uXXXX) & legacy "unicode"
        if matches!(op.as_str(), "string_escape" | "unicode") {
            let txt = String::from_utf8_lossy(&data);
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_default();
            if is_decode {
                data = string_escape_decode(&txt).into_bytes();
            } else {
                data = string_escape_encode(&txt, &mode).into_bytes();
            }
            continue;
        }

        // 7.6 Reverse
        if op == "reverse" {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"])
                .unwrap_or_else(|| "chars".to_string());
            data = reverse_transform(&data, &mode);
            continue;
        }

        // 7.7 Case transform
        if matches!(
            op.as_str(),
            "case_transform" | "change_case" | "case" | "to_upper_case" | "to_lower_case"
        ) {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_else(|| {
                if op == "to_lower_case" {
                    "lower".to_string()
                } else {
                    "upper".to_string()
                }
            });
            let txt = String::from_utf8_lossy(&data);
            data = case_transform_str(&txt, &mode).into_bytes();
            continue;
        }

        // 7.8 Find & Replace
        if matches!(op.as_str(), "find_replace" | "replace" | "find_and_replace") {
            let find = step_param_raw_str(&step, step.find.as_deref(), &["find", "pattern"])
                .unwrap_or_default();
            let replace =
                step_param_raw_str(&step, step.replace.as_deref(), &["replace"]).unwrap_or_default();
            let is_regex =
                step_param_bool(&step, step.is_regex, &["isRegex", "is_regex"]).unwrap_or(false);
            let case_sensitive = step_param_bool(
                &step,
                step.case_sensitive,
                &["caseSensitive", "case_sensitive"],
            )
            .unwrap_or(true);
            let txt = String::from_utf8_lossy(&data);
            match find_replace_str(&txt, &find, &replace, is_regex, case_sensitive) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[find_replace error: {}]", e),
            }
            continue;
        }

        // 7.9 Split & Join
        if matches!(op.as_str(), "split_join" | "split" | "join") {
            let split_delim = step_param_raw_str(
                &step,
                step.split_delim.as_deref(),
                &["splitDelim", "split_delim", "delimiter"],
            )
            .unwrap_or_else(|| ",".to_string());
            let join_delim = step_param_raw_str(
                &step,
                step.join_delim.as_deref(),
                &["joinDelim", "join_delim"],
            )
            .unwrap_or_else(|| "\n".to_string());
            let txt = String::from_utf8_lossy(&data);
            data = split_join_str(&txt, &split_delim, &join_delim).into_bytes();
            continue;
        }

        // 7.10 Sort / Unique / Count
        if matches!(op.as_str(), "sort_unique" | "sort" | "unique" | "count") {
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_else(|| {
                if op == "unique" {
                    "unique".to_string()
                } else if op == "count" {
                    "line_count".to_string()
                } else {
                    "sort_asc".to_string()
                }
            });
            let txt = String::from_utf8_lossy(&data);
            data = sort_unique_str(&txt, &mode).into_bytes();
            continue;
        }

        // 7.11 Slice
        if matches!(op.as_str(), "slice" | "substring" | "head_tail") {
            let start = step_param_i32(&step, step.start, &["start", "offset"]).unwrap_or(0);
            let length = step_param_usize(&step, step.length, &["length", "len"]);
            let unit = step_param_str(&step, step.unit.as_deref(), &["unit", "mode"])
                .unwrap_or_else(|| "chars".to_string());
            data = slice_transform(&data, start, length, &unit);
            continue;
        }

        // ---- 8. Date, Number & Forensics ----

        // 8.1 Unix timestamp (Unix s/ms <-> ISO 8601 UTC + human relative/local)
        if matches!(
            op.as_str(),
            "unix_timestamp" | "timestamp" | "from_unix_timestamp" | "to_unix_timestamp"
        ) {
            let txt_full = String::from_utf8_lossy(&data).trim().to_string();
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_default();
            let to_unix = !is_decode
                || mode.eq_ignore_ascii_case("to_unix")
                || mode.eq_ignore_ascii_case("to_unix_ms")
                || mode.eq_ignore_ascii_case("ms");
            if to_unix {
                let first_line = txt_full
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or("");
                let clean = first_line
                    .strip_prefix("UTC:")
                    .map(str::trim)
                    .unwrap_or(first_line);
                let parsed = DateTime::parse_from_rfc3339(clean)
                    .map(|dt| dt.with_timezone(&Utc))
                    .or_else(|_| {
                        NaiveDateTime::parse_from_str(clean, "%Y-%m-%d %H:%M:%S")
                            .or_else(|_| NaiveDateTime::parse_from_str(clean, "%Y-%m-%dT%H:%M:%S"))
                            .map(|ndt| Utc.from_utc_datetime(&ndt))
                    });
                match parsed {
                    Ok(dt) => {
                        let out = if mode.eq_ignore_ascii_case("to_unix_ms")
                            || mode.eq_ignore_ascii_case("ms")
                        {
                            dt.timestamp_millis().to_string()
                        } else {
                            dt.timestamp().to_string()
                        };
                        data = out.into_bytes();
                    }
                    Err(e) => return format!("[unix_timestamp encode error: {}]", e),
                }
            } else {
                match txt_full.parse::<i64>() {
                    Ok(n) => {
                        let is_ms = n.abs() >= 1_000_000_000_000;
                        let dt_opt = if is_ms {
                            DateTime::<Utc>::from_timestamp_millis(n)
                        } else {
                            DateTime::<Utc>::from_timestamp(n, 0)
                        };
                        match dt_opt {
                            Some(dt) => {
                                let iso = if is_ms {
                                    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
                                } else {
                                    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
                                };
                                if mode.eq_ignore_ascii_case("iso_only")
                                    || mode.eq_ignore_ascii_case("strict")
                                {
                                    data = iso.into_bytes();
                                } else {
                                    let local_dt = dt.with_timezone(&Local);
                                    let rel = format_relative_duration(
                                        dt.timestamp() - Utc::now().timestamp(),
                                    );
                                    let formatted = format!(
                                        "{}\nLocal: {}\nRelative: {}",
                                        iso,
                                        local_dt.format("%Y-%m-%d %H:%M:%S %:z"),
                                        rel
                                    );
                                    data = formatted.into_bytes();
                                }
                            }
                            None => {
                                return "[unix_timestamp decode error: timestamp out of range]"
                                    .to_string()
                            }
                        }
                    }
                    Err(e) => return format!("[unix_timestamp decode error: {}]", e),
                }
            }
            continue;
        }

        // 8.2 Number base (arbitrary radix 2..=36)
        if matches!(op.as_str(), "number_base" | "to_base" | "from_base" | "radix") {
            let txt = String::from_utf8_lossy(&data);
            let radix = step_param_u32(&step, step.radix, &["radix"]);
            let from_radix =
                step_param_u32(&step, step.from_radix, &["fromRadix", "from_radix"]);
            let to_radix = step_param_u32(&step, step.to_radix, &["toRadix", "to_radix"]);
            let mode = step_param_str(&step, step.mode.as_deref(), &["mode"]).unwrap_or_default();
            match convert_number_base(&txt, &kind, radix, from_radix, to_radix, &mode) {
                Ok(out) => data = out.into_bytes(),
                Err(e) => return format!("[number_base error: {}]", e),
            }
            continue;
        }

        // 8.3 File Magic
        if matches!(
            op.as_str(),
            "file_magic" | "detect_file_type" | "magic" | "file_type"
        ) {
            data = file_magic_report(&data).into_bytes();
            continue;
        }

        // 8.4 Byte Frequency & Entropy
        if matches!(
            op.as_str(),
            "byte_frequency" | "frequency" | "entropy" | "byte_histogram"
        ) {
            data = byte_frequency_report(&data).into_bytes();
            continue;
        }

        // Generic hash fallback if kind == "hash"
        if kind == "hash" {
            match compute_hash_hex(fmt, &data) {
                Ok(h) => data = h.into_bytes(),
                Err(e) => return format!("[hash {} error: {}]", fmt, e),
            }
            continue;
        }

        let mapped_name = match fmt {
            "Hex" => "ASCII hex",
            other => other,
        };
        match transforms::apply(&kind, mapped_name, &data) {
            Ok(next) => {
                if kind == "hash" {
                    data = hex_lower(&next).into_bytes();
                } else {
                    data = next;
                }
            }
            Err(e) => return format!("[{} {} error: {}]", kind, fmt, e),
        }
    }
    bytes_to_text(&data)
}

fn is_printable_utf8_text(bytes: &[u8], min_percent: usize) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|&c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        .count();
    (printable * 100 / total) >= min_percent
}

#[tauri::command]
fn decoder_analyze(input: String) -> DecoderAnalysisDto {
    let bytes = input.as_bytes();
    let byte_count = bytes.len();
    let char_count = input.chars().count();

    let mut freq = [0usize; 256];
    let mut printable = 0usize;
    for &b in bytes {
        freq[b as usize] += 1;
        if (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r') {
            printable += 1;
        }
    }
    let mut bits_per_byte = 0.0f64;
    if byte_count > 0 {
        for &c in &freq {
            if c > 0 {
                let p = c as f64 / byte_count as f64;
                bits_per_byte -= p * p.log2();
            }
        }
    }
    let entropy_assessment = if byte_count < 16 {
        "Too short to judge"
    } else if bits_per_byte < 3.5 {
        "Low (structured text)"
    } else if bits_per_byte < 6.0 {
        "Medium"
    } else {
        "High (likely compressed or encrypted)"
    }
    .to_string();

    let printable_ascii_percent = if byte_count > 0 {
        (printable as f64 / byte_count as f64) * 100.0
    } else {
        0.0
    };
    let valid_utf8 = std::str::from_utf8(bytes).is_ok() && !input.contains('\u{FFFD}');

    let mut recognized_encoding = Vec::new();
    let mut suggested_steps = Vec::new();
    let trimmed = input.trim();

    let make_step = |kind: &str, format: &str| DecoderStepDto {
        enabled: true,
        kind: kind.to_string(),
        format: format.to_string(),
        ..Default::default()
    };

    // 1. JWT
    let jwt_parts: Vec<&str> = trimmed.split('.').collect();
    if jwt_parts.len() == 3
        && jwt_parts.iter().take(2).all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && decode_jwt_pretty(trimmed).is_ok()
    {
        recognized_encoding.push("JWT".to_string());
        suggested_steps.push(make_step("decode", "jwt_decode"));
    }

    // 2. Basic Auth
    let lower_trim = trimmed.to_ascii_lowercase();
    if lower_trim.starts_with("authorization: basic ") || lower_trim.starts_with("basic ") {
        if let Ok(dec) = basic_auth_decode(trimmed) {
            if let Ok(dec_str) = std::str::from_utf8(&dec) {
                if dec_str.contains(':') {
                    recognized_encoding.push("Basic Auth".to_string());
                    suggested_steps.push(make_step("decode", "basic_auth"));
                }
            }
        }
    }

    // 3. Defanged URL / IP
    let defang_re = Regex::new(r"(?i)(hxxps?\[?://\]?|\[://\]|\[\.\]|\(\.\)|\[dot\])").unwrap();
    if defang_re.is_match(trimmed) {
        recognized_encoding.push("Defanged URL".to_string());
        suggested_steps.push(make_step("decode", "defang_url"));
    }

    // 4. Punycode
    let puny_re = Regex::new(r"(?i)\bxn--[a-z0-9-]{2,}\b").unwrap();
    if puny_re.is_match(trimmed) {
        recognized_encoding.push("Punycode".to_string());
        suggested_steps.push(make_step("decode", "punycode"));
    }

    // 5. Invisible Unicode Tags
    if input
        .chars()
        .any(|c| (0xE0001..=0xE007F).contains(&(c as u32)))
    {
        recognized_encoding.push("Invisible Unicode".to_string());
        suggested_steps.push(make_step("decode", "invisible_unicode"));
    }

    // 6. URL encoding
    let url_re = Regex::new(r"(?i)(%[0-9a-f]{2}|%u[0-9a-f]{4})").unwrap();
    if url_re.is_match(trimmed) {
        recognized_encoding.push("URL encoding".to_string());
        suggested_steps.push(make_step("decode", "url"));
    }

    // 7. HTML entities
    let html_re = Regex::new(r"&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]{2,10});").unwrap();
    if html_re.is_match(trimmed) {
        recognized_encoding.push("HTML entities".to_string());
        suggested_steps.push(make_step("decode", "html"));
    }

    // 8. String / Unicode escape
    let esc_re = Regex::new(r"\\(u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2})").unwrap();
    if esc_re.is_match(trimmed) {
        recognized_encoding.push("String escape".to_string());
        suggested_steps.push(make_step("decode", "string_escape"));
    }

    // 9. Binary (8-bit groups)
    if !trimmed.is_empty()
        && trimmed.chars().all(|c| c == '0' || c == '1' || c.is_whitespace())
    {
        let bit_count = trimmed.chars().filter(|&c| c == '0' || c == '1').count();
        if bit_count >= 8 && bit_count % 8 == 0 {
            if let Ok(dec) = binary_decode(trimmed) {
                let dec_print = dec
                    .iter()
                    .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
                    .count();
                if !dec.is_empty()
                    && std::str::from_utf8(&dec).is_ok()
                    && (dec_print * 100 / dec.len()) >= 75
                {
                    recognized_encoding.push("Binary".to_string());
                    suggested_steps.push(make_step("decode", "binary"));
                }
            }
        }
    }

    // 10. Morse Code
    if trimmed.len() >= 3
        && trimmed
            .chars()
            .all(|c| matches!(c, '.' | '-' | '/' | ' ' | '\t' | '\n' | '\r'))
        && trimmed.chars().any(|c| c == '.' || c == '-')
        && !trimmed.chars().all(|c| c == '.' || c == ' ')
        && !trimmed.chars().all(|c| c == '-' || c == ' ')
    {
        let decoded_morse = morse_decode(trimmed);
        if !decoded_morse.is_empty()
            && !decoded_morse.contains('?')
            && decoded_morse.chars().any(|c| c.is_ascii_alphanumeric())
        {
            recognized_encoding.push("Morse".to_string());
            suggested_steps.push(make_step("decode", "morse_code"));
        }
    }

    // 11. Base32 (RFC 4648 uppercase A-Z2-7 with optional '=')
    if recognized_encoding.is_empty() && trimmed.len() >= 8 {
        let stripped: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let all_b32 = stripped
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='));
        let has_signal = stripped.contains('=')
            || stripped.bytes().any(|b| (b'2'..=b'7').contains(&b))
            || stripped.len() >= 16;
        if all_b32 && has_signal && stripped.len() >= 8 {
            if let Ok(dec) = base32_decode(&stripped) {
                if is_printable_utf8_text(&dec, 75) {
                    recognized_encoding.push("Base32".to_string());
                    suggested_steps.push(make_step("decode", "base32"));
                }
            }
        }
    }

    // 12. Base64 / Base64URL (skip if already identified as JWT / Binary / Base32)
    if !recognized_encoding
        .iter()
        .any(|r| matches!(r.as_str(), "JWT" | "Binary" | "Base32" | "Basic Auth"))
        && trimmed.len() >= 4
    {
        let stripped: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let is_b64_chars = stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
        if is_b64_chars && stripped.len() >= 4 && stripped.len() % 4 != 1 {
            let is_url_safe = stripped.contains('-') || stripped.contains('_');
            let has_b64_signal = stripped.contains('=')
                || stripped.contains('+')
                || stripped.contains('/')
                || is_url_safe
                || (stripped.len() >= 8
                    && stripped.bytes().any(|b| b.is_ascii_uppercase())
                    && stripped.bytes().any(|b| b.is_ascii_lowercase())
                    && stripped.bytes().any(|b| b.is_ascii_digit()));
            let decoded_opt = if is_url_safe {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(stripped.trim_end_matches('='))
                    .ok()
            } else if stripped.len() % 4 == 0 {
                base64::engine::general_purpose::STANDARD
                    .decode(&stripped)
                    .ok()
            } else if has_b64_signal {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(stripped.trim_end_matches('='))
                    .ok()
            } else {
                None
            };
            if let Some(dec) = decoded_opt {
                if !dec.is_empty() {
                    let is_gzip = dec.len() >= 2 && dec[0] == 0x1f && dec[1] == 0x8b;
                    let mostly_text = is_printable_utf8_text(&dec, 70);
                    if is_gzip || mostly_text {
                        let label = if is_url_safe { "Base64URL" } else { "Base64" };
                        recognized_encoding.push(label.to_string());
                        let mut step = make_step("decode", "base64");
                        if is_url_safe {
                            step.alphabet = Some("base64url".to_string());
                        }
                        suggested_steps.push(step);
                        if is_gzip {
                            recognized_encoding.push("Gzip".to_string());
                            let mut gz = make_step("decode", "compression");
                            gz.algorithm = Some("gzip".to_string());
                            suggested_steps.push(gz);
                        } else if let Ok(dec_str) = std::str::from_utf8(&dec) {
                            let dt = dec_str.trim();
                            if (dt.starts_with('{') || dt.starts_with('['))
                                && serde_json::from_str::<serde_json::Value>(dt).is_ok()
                            {
                                recognized_encoding.push("JSON".to_string());
                                let mut jf = make_step("format", "json_format");
                                jf.mode = Some("pretty".to_string());
                                suggested_steps.push(jf);
                            }
                        }
                    }
                }
            }
        }
    }

    // 13. ASCII Hex
    if recognized_encoding.is_empty() && trimmed.len() >= 4 && trimmed.len() % 2 == 0 {
        if trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(hex_bytes) = parse_hex_bytes(trimmed) {
                if is_printable_utf8_text(&hex_bytes, 75) {
                    recognized_encoding.push("ASCII hex".to_string());
                    suggested_steps.push(make_step("decode", "ascii_hex"));
                }
            }
        }
    }

    // 14. Base58 (Bitcoin alphabet, mixed case/digits, high printable decode ratio)
    if recognized_encoding.is_empty() && trimmed.len() >= 8 {
        let all_b58 = trimmed
            .bytes()
            .all(|b| BASE58_ALPHABET.contains(&b));
        let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        if all_b58 && ((has_upper && has_lower) || (has_digit && (has_upper || has_lower))) {
            if let Ok(dec) = base58_decode(trimmed) {
                if dec.len() >= 4 && is_printable_utf8_text(&dec, 80) {
                    recognized_encoding.push("Base58".to_string());
                    suggested_steps.push(make_step("decode", "base58"));
                }
            }
        }
    }

    // 15. JSON
    if !recognized_encoding.iter().any(|r| r == "JSON")
        && (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
    {
        recognized_encoding.push("JSON".to_string());
        let mut jf = make_step("format", "json_format");
        jf.mode = Some("pretty".to_string());
        suggested_steps.push(jf);
    }

    // 16. Unix timestamp
    if (trimmed.len() == 10 || trimmed.len() == 13)
        && trimmed.bytes().all(|b| b.is_ascii_digit())
    {
        if let Ok(n) = trimmed.parse::<i64>() {
            let secs = if trimmed.len() == 13 { n / 1000 } else { n };
            if (946_684_800..=4_102_444_800).contains(&secs) {
                recognized_encoding.push("Unix timestamp".to_string());
                suggested_steps.push(make_step("decode", "unix_timestamp"));
            }
        }
    }

    // 17. Raw Gzip magic
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        recognized_encoding.push("Gzip".to_string());
        let mut gz = make_step("decode", "compression");
        gz.algorithm = Some("gzip".to_string());
        suggested_steps.push(gz);
    }

    // 18. File Magic (binary headers, PEM, or hex/base64-encoded binary headers)
    if detect_file_magic_binary_or_pem(bytes).is_some() {
        recognized_encoding.push("File Magic".to_string());
        suggested_steps.push(make_step("forensics", "file_magic"));
    }

    DecoderAnalysisDto {
        byte_count,
        char_count,
        bits_per_byte,
        entropy_assessment,
        printable_ascii_percent,
        valid_utf8,
        recognized_encoding,
        suggested_steps,
    }
}

#[tauri::command]
fn decoder_smart_decode(input: String) -> SmartDecodeDto {
    let trimmed = input.trim();
    if trimmed.split('.').count() == 3
        && trimmed
            .split('.')
            .take(2)
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        let out = decoder_pipeline(
            trimmed.to_string(),
            vec![DecoderStepDto {
                enabled: true,
                kind: "decode".to_string(),
                format: "JWT".to_string(),
                ..Default::default()
            }],
        );
        if !out.starts_with("[decode JWT error") {
            return SmartDecodeDto {
                output: out,
                format: "JWT".to_string(),
            };
        }
    }
    let bytes = input.as_bytes();
    if let Some(fmt) = transforms::guess(Some(bytes)) {
        if let Ok(decoded) = transforms::decode(&fmt, bytes) {
            let trimmed_fmt = fmt.trim();
            // Avoid corrupting plain ASCII words when guess() speculatively matches base64/hex
            let safe = !matches!(trimmed_fmt, "base64" | "ascii hex")
                || is_printable_utf8_text(&decoded, 70)
                || (decoded.len() >= 2 && decoded[0] == 0x1f && decoded[1] == 0x8b);
            if safe {
                return SmartDecodeDto {
                    output: bytes_to_text(&decoded),
                    format: trimmed_fmt.to_string(),
                };
            }
        }
    }
    // Fallback to full UTF-8-aware analyzer (handles unpadded Base64/Base64URL, Korean/UTF-8, Base32/58, Unicode escapes)
    let analysis = decoder_analyze(input.clone());
    if let Some(step) = analysis
        .suggested_steps
        .into_iter()
        .find(|s| s.kind == "decode")
    {
        let label = step
            .op
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| step.format.clone());
        let next_out = decoder_pipeline(input.clone(), vec![step]);
        if next_out != input && !next_out.starts_with('[') {
            return SmartDecodeDto {
                output: next_out,
                format: label,
            };
        }
    }
    SmartDecodeDto {
        output: input,
        format: "None".to_string(),
    }
}

// ---- Comparer ----

#[tauri::command]
fn comparer_diff(left: String, right: String, words: bool) -> Vec<DiffBlockDto> {
    Diff::compare(left.as_bytes(), right.as_bytes(), words)
        .into_iter()
        .map(|b| DiffBlockDto {
            kind: match b.kind() {
                DiffKind::SAME => "equal",
                DiffKind::MODIFIED => "modified",
                DiffKind::DELETED => "deleted",
                DiffKind::ADDED => "inserted",
            }
            .to_string(),
            left: b.left().to_string(),
            right: b.right().to_string(),
        })
        .collect()
}

// ---- Sequencer (Live Capture & Real Entropy Analysis) ----

fn extract_token_from_response(resp_raw: &str, source: &str, pattern: &str) -> Option<String> {
    let pat = pattern.trim();
    match source {
        "cookie" => {
            for line in resp_raw.lines() {
                if line.is_empty() {
                    break;
                }
                if line.to_ascii_lowercase().starts_with("set-cookie:") {
                    let val = line[11..].trim();
                    let kv = val.split(';').next().unwrap_or("").trim();
                    if let Some((name, v)) = kv.split_once('=') {
                        if pat.is_empty() || name.trim().eq_ignore_ascii_case(pat) {
                            return Some(v.trim().to_string());
                        }
                    }
                }
            }
            None
        }
        "form" => {
            let field = if pat.is_empty() { "csrf" } else { pat };
            let escaped = regex::escape(field);
            let re_str = format!(
                r#"(?i)name\s*=\s*["']?{}["']?[^>]*value\s*=\s*["']([^"']+)["']"#,
                escaped
            );
            Regex::new(&re_str)
                .ok()
                .and_then(|re| re.captures(resp_raw))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
        }
        _ => {
            if pat.is_empty() {
                return None;
            }
            Regex::new(pat).ok().and_then(|re| {
                re.captures(resp_raw)
                    .and_then(|c| c.get(1).or_else(|| c.get(0)))
                    .map(|m| m.as_str().to_string())
            })
        }
    }
}

#[tauri::command]
async fn sequencer_capture(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    req: SequencerCaptureRequest,
) -> Result<SequencerCaptureResponse, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let count = req.count.clamp(1, 200);
        let svc = HttpService::new(req.host, req.port, req.secure);
        let raw_bytes = ensure_crlf(&req.raw_request).into_bytes();
        let client = HttpClient;
        let mut opts = HttpOptions::default();
        opts.update_content_length = true;
        let mut tokens = Vec::new();
        let mut errors = 0usize;

        for _ in 0..count {
            let msg = HttpMessage::new(raw_bytes.clone());
            let res = client.send(&svc, &msg, &opts);
            let entry = state.ctx.record("sequencer", svc.clone(), Some(msg));
            if let Some(ref resp) = res.response {
                entry.set_response(Some(resp.copy()));
                entry.set_duration_millis(res.millis);
                let text = bytes_to_text(resp.raw());
                if let Some(tok) = extract_token_from_response(&text, &req.source, &req.pattern) {
                    tokens.push(tok);
                }
            } else {
                errors += 1;
            }
            record_and_emit(&app, &state, entry);
        }

        SequencerCaptureResponse {
            tokens,
            attempted: count,
            errors,
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn sequencer_analyze(tokens: Vec<String>) -> SequencerAnalysisDto {
    let clean: Vec<String> = tokens
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if clean.is_empty() {
        return SequencerAnalysisDto {
            count: 0,
            unique_count: 0,
            duplicate_count: 0,
            min_len: 0,
            max_len: 0,
            avg_len: 0.0,
            shannon_per_char: 0.0,
            effective_bits: 0.0,
            monobit_ones_ratio: 0.0,
            longest_bit_run: 0,
            verdict: "No data".to_string(),
            summary: "Load or capture tokens to compute randomness and entropy metrics.".to_string(),
            buckets: Vec::new(),
        };
    }

    let count = clean.len();
    let unique: std::collections::HashSet<&String> = clean.iter().collect();
    let unique_count = unique.len();
    let duplicate_count = count - unique_count;

    let min_len = clean.iter().map(|s| s.len()).min().unwrap_or(0);
    let max_len = clean.iter().map(|s| s.len()).max().unwrap_or(0);
    let total_chars: usize = clean.iter().map(|s| s.len()).sum();
    let avg_len = total_chars as f64 / count as f64;

    let mut freq = [0usize; 256];
    let mut digits = 0usize;
    let mut lower = 0usize;
    let mut upper = 0usize;
    let mut symbols = 0usize;
    let mut ones = 0usize;
    let mut total_bits = 0usize;
    let mut longest_run = 0usize;
    let mut cur_run = 0usize;
    let mut prev_bit: Option<u8> = None;

    for tok in &clean {
        for &b in tok.as_bytes() {
            freq[b as usize] += 1;
            if b.is_ascii_digit() {
                digits += 1;
            } else if b.is_ascii_lowercase() {
                lower += 1;
            } else if b.is_ascii_uppercase() {
                upper += 1;
            } else {
                symbols += 1;
            }
            for shift in (0..8).rev() {
                let bit = (b >> shift) & 1;
                total_bits += 1;
                if bit == 1 {
                    ones += 1;
                }
                if prev_bit == Some(bit) {
                    cur_run += 1;
                } else {
                    cur_run = 1;
                    prev_bit = Some(bit);
                }
                if cur_run > longest_run {
                    longest_run = cur_run;
                }
            }
        }
    }

    let mut shannon_per_char = 0.0f64;
    if total_chars > 0 {
        for &c in &freq {
            if c > 0 {
                let p = c as f64 / total_chars as f64;
                shannon_per_char -= p * p.log2();
            }
        }
    }
    let effective_bits = shannon_per_char * avg_len;
    let monobit_ones_ratio = if total_bits > 0 {
        ones as f64 / total_bits as f64
    } else {
        0.0
    };

    let verdict = if duplicate_count > 0 && count >= 10 {
        "Weak (duplicates observed)"
    } else if effective_bits >= 128.0 {
        "Excellent"
    } else if effective_bits >= 64.0 {
        "Good"
    } else if effective_bits >= 32.0 {
        "Fair"
    } else {
        "Weak"
    }
    .to_string();

    let summary = format!(
        "Estimated {:.1} effective bits ({:.2} bits/char across {} tokens, {} unique).",
        effective_bits, shannon_per_char, count, unique_count
    );

    let denom = total_chars.max(1) as f64;
    let buckets = vec![
        CharBucketDto {
            label: "0-9 digits".to_string(),
            count: digits,
            percent: (digits as f64 / denom) * 100.0,
        },
        CharBucketDto {
            label: "a-z lowercase".to_string(),
            count: lower,
            percent: (lower as f64 / denom) * 100.0,
        },
        CharBucketDto {
            label: "A-Z uppercase".to_string(),
            count: upper,
            percent: (upper as f64 / denom) * 100.0,
        },
        CharBucketDto {
            label: "Symbols / other".to_string(),
            count: symbols,
            percent: (symbols as f64 / denom) * 100.0,
        },
    ];

    SequencerAnalysisDto {
        count,
        unique_count,
        duplicate_count,
        min_len,
        max_len,
        avg_len,
        shannon_per_char,
        effective_bits,
        monobit_ones_ratio,
        longest_bit_run: longest_run,
        verdict,
        summary,
        buckets,
    }
}

// ---- Collaborator (Real OAST Interactsh) ----

#[tauri::command]
fn collaborator_status(state: State<'_, Arc<AppState>>) -> OastStatusDto {
    let col = state.ctx.collaborator();
    OastStatusDto {
        running: col.is_running(),
        server: col.server_url(),
        status: col.status(),
        correlation_id: col.correlation_id(),
        payload_host: col.payload_host(),
    }
}

#[tauri::command]
async fn collaborator_start(state: State<'_, Arc<AppState>>) -> Result<OastStatusDto, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let col = state.ctx.collaborator();
        if let Some(err) = col.start() {
            return Err(err);
        }
        Ok(OastStatusDto {
            running: col.is_running(),
            server: col.server_url(),
            status: col.status(),
            correlation_id: col.correlation_id(),
            payload_host: col.payload_host(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn collaborator_stop(state: State<'_, Arc<AppState>>) -> OastStatusDto {
    let col = state.ctx.collaborator();
    col.stop();
    OastStatusDto {
        running: col.is_running(),
        server: col.server_url(),
        status: col.status(),
        correlation_id: col.correlation_id(),
        payload_host: col.payload_host(),
    }
}

#[tauri::command]
fn collaborator_new_payload(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let col = state.ctx.collaborator();
    col.payload_host()
        .ok_or_else(|| "Collaborator session is not registered yet. Click Start session first.".to_string())
}

#[tauri::command]
fn collaborator_poll(state: State<'_, Arc<AppState>>) {
    state.ctx.collaborator().poll_now();
}

#[tauri::command]
fn collaborator_interactions(state: State<'_, Arc<AppState>>) -> Vec<OastInteractionDto> {
    let col = state.ctx.collaborator();
    let corr = col.correlation_id();
    col.interactions()
        .into_iter()
        .enumerate()
        .rev()
        .map(|(idx, it)| interaction_to_dto((idx + 1) as u64, &corr, &it))
        .collect()
}

#[tauri::command]
fn collaborator_clear(state: State<'_, Arc<AppState>>) {
    state.ctx.collaborator().clear();
}

// ---- Organizer (Full CRUD Persistence & Collections) ----

fn ensure_collection_registered(state: &AppState, name: &str) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut cols = state.organizer_collections.write().unwrap();
    if !cols.iter().any(|c| c.eq_ignore_ascii_case(trimmed)) {
        cols.push(trimmed.to_string());
        if let Ok(json) = serde_json::to_string(&*cols) {
            state
                .ctx
                .settings()
                .set("organizer.collections.json", &json);
        }
    }
}

#[tauri::command]
fn organizer_collections_list(state: State<'_, Arc<AppState>>) -> Vec<String> {
    let cols = state.organizer_collections.read().unwrap().clone();
    if cols.is_empty() {
        vec!["Inbox".to_string()]
    } else {
        cols
    }
}

#[tauri::command]
fn organizer_collection_create(
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<Vec<String>, String> {
    let trimmed = name.trim().to_string();
    if trimmed.is_empty() {
        return Err("Collection name cannot be empty".to_string());
    }
    let mut cols = state.organizer_collections.write().unwrap();
    if !cols.iter().any(|c| c.eq_ignore_ascii_case(&trimmed)) {
        cols.push(trimmed);
        if let Ok(json) = serde_json::to_string(&*cols) {
            state
                .ctx
                .settings()
                .set("organizer.collections.json", &json);
        }
    }
    Ok(cols.clone())
}

#[tauri::command]
fn organizer_collection_delete(
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<Vec<String>, String> {
    let trimmed = name.trim();
    if trimmed.eq_ignore_ascii_case("Inbox") {
        return Err("Cannot delete the default Inbox collection".to_string());
    }
    let updated_cols = {
        let mut cols = state.organizer_collections.write().unwrap();
        cols.retain(|c| !c.eq_ignore_ascii_case(trimmed));
        if !cols.iter().any(|c| c == "Inbox") {
            cols.insert(0, "Inbox".to_string());
        }
        if let Ok(json) = serde_json::to_string(&*cols) {
            state
                .ctx
                .settings()
                .set("organizer.collections.json", &json);
        }
        cols.clone()
    };
    {
        let mut map = state.organizer_item_collection.write().unwrap();
        for val in map.values_mut() {
            if val.eq_ignore_ascii_case(trimmed) {
                *val = "Inbox".to_string();
            }
        }
    }
    {
        let mut idx = state.organizer_index.lock().unwrap();
        for (_, item_arc) in idx.iter_mut() {
            let in_deleted = item_arc
                .collection
                .as_deref()
                .map(|c| c.eq_ignore_ascii_case(trimmed))
                .unwrap_or(false);
            if in_deleted {
                let old = Arc::clone(item_arc);
                let mut updated = OrganizerItem::new();
                updated.collection = Some("Inbox".to_string());
                updated.source_tool = old.source_tool.clone();
                updated.status = old.status.clone();
                updated.notes = old.notes.clone();
                updated.service = old.service.clone();
                updated.request = old.request.as_ref().map(|r| r.copy());
                updated.response = old.response.as_ref().map(|r| r.copy());
                updated.time = old.time;
                let new_arc = Arc::new(updated);
                state.ctx.organizer().remove(&old);
                state.ctx.organizer().add(&new_arc);
                *item_arc = new_arc;
            }
        }
    }
    Ok(updated_cols)
}

#[tauri::command]
fn organizer_item_set_collection(
    state: State<'_, Arc<AppState>>,
    id: u64,
    collection: String,
) -> Option<OrganizerItemDto> {
    let target = if collection.trim().is_empty() {
        "Inbox".to_string()
    } else {
        collection.trim().to_string()
    };
    ensure_collection_registered(&state, &target);
    state
        .organizer_item_collection
        .write()
        .unwrap()
        .insert(id, target.clone());
    let mut idx = state.organizer_index.lock().unwrap();
    let pos = idx.iter().position(|(eid, _)| *eid == id)?;
    let old = Arc::clone(&idx[pos].1);
    let mut updated = OrganizerItem::new();
    updated.collection = Some(target);
    updated.source_tool = old.source_tool.clone();
    updated.status = old.status.clone();
    updated.notes = old.notes.clone();
    updated.service = old.service.clone();
    updated.request = old.request.as_ref().map(|r| r.copy());
    updated.response = old.response.as_ref().map(|r| r.copy());
    updated.time = old.time;
    let new_arc = Arc::new(updated);
    state.ctx.organizer().remove(&old);
    state.ctx.organizer().add(&new_arc);
    idx[pos].1 = Arc::clone(&new_arc);
    Some(organizer_item_to_dto(id, &state, &new_arc))
}

#[tauri::command]
fn organizer_list(state: State<'_, Arc<AppState>>) -> Vec<OrganizerItemDto> {
    let idx = state.organizer_index.lock().unwrap();
    idx.iter()
        .rev()
        .map(|(id, it)| organizer_item_to_dto(*id, &state, it))
        .collect()
}

#[tauri::command]
fn organizer_add(state: State<'_, Arc<AppState>>, item: NewOrganizerItemDto) -> OrganizerItemDto {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let col = if item.collection.trim().is_empty() {
        "Inbox".to_string()
    } else {
        item.collection.trim().to_string()
    };
    ensure_collection_registered(&state, &col);
    let svc = HttpService::parse(&item.host);
    let mut org = OrganizerItem::new();
    org.collection = Some(col.clone());
    org.source_tool = item.tool.clone();
    org.status = Some(item.status.clone());
    org.notes = item.notes.clone();
    org.service = svc;
    org.request = Some(HttpMessage::new(item.request_raw.clone().into_bytes()));
    org.response = Some(HttpMessage::new(item.response_raw.clone().into_bytes()));
    org.time = now_ms;
    let arc = Arc::new(org);
    state.ctx.organizer().add(&arc);
    let id = state.next_id.fetch_add(1, Ordering::SeqCst);
    state
        .organizer_item_collection
        .write()
        .unwrap()
        .insert(id, col);
    state
        .organizer_index
        .lock()
        .unwrap()
        .push((id, Arc::clone(&arc)));
    let rec = project::organizer_item_to_saved_record(&state, id, &arc);
    state.project_db.put_organizer_item(&rec);
    organizer_item_to_dto(id, &state, &arc)
}

#[tauri::command]
fn organizer_update(
    state: State<'_, Arc<AppState>>,
    id: u64,
    collection: Option<String>,
    status: Option<String>,
    notes: Option<String>,
) -> Option<OrganizerItemDto> {
    let next_col = collection.map(|c| {
        if c.trim().is_empty() {
            "Inbox".to_string()
        } else {
            c.trim().to_string()
        }
    });
    if let Some(ref c) = next_col {
        ensure_collection_registered(&state, c);
        state
            .organizer_item_collection
            .write()
            .unwrap()
            .insert(id, c.clone());
    }
    let mut idx = state.organizer_index.lock().unwrap();
    let pos = idx.iter().position(|(eid, _)| *eid == id)?;
    let old = Arc::clone(&idx[pos].1);
    let mut updated = OrganizerItem::new();
    updated.collection = next_col.or_else(|| old.collection.clone());
    updated.source_tool = old.source_tool.clone();
    updated.status = status.or_else(|| old.status.clone());
    updated.notes = notes.unwrap_or_else(|| old.notes.clone());
    updated.service = old.service.clone();
    updated.request = old.request.as_ref().map(|r| r.copy());
    updated.response = old.response.as_ref().map(|r| r.copy());
    updated.time = old.time;
    let new_arc = Arc::new(updated);
    state.ctx.organizer().remove(&old);
    state.ctx.organizer().add(&new_arc);
    idx[pos].1 = Arc::clone(&new_arc);
    drop(idx);
    let rec = project::organizer_item_to_saved_record(&state, id, &new_arc);
    state.project_db.put_organizer_item(&rec);
    Some(organizer_item_to_dto(id, &state, &new_arc))
}

#[tauri::command]
fn organizer_delete(state: State<'_, Arc<AppState>>, id: u64) {
    state.organizer_item_collection.write().unwrap().remove(&id);
    let mut idx = state.organizer_index.lock().unwrap();
    if let Some(pos) = idx.iter().position(|(eid, _)| *eid == id) {
        let (_, old) = idx.remove(pos);
        state.ctx.organizer().remove(&old);
    }
    drop(idx);
    state.project_db.delete_organizer_item(id);
}

// ---- Settings, Alerts, Issues, Memory ----

#[tauri::command]
fn decode_entry_bytes(
    state: State<'_, Arc<AppState>>,
    id: u64,
    part: String,
    charset: String,
    max_bytes: Option<usize>,
) -> Result<DecodedMessageDto, String> {
    let entry = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter()
            .find(|(eid, _)| *eid == id)
            .map(|(_, e)| e.clone())
            .ok_or_else(|| "Entry not found".to_string())?
    };
    let msg_opt = if part == "request" {
        entry.request()
    } else {
        entry.response()
    };
    let (total_bytes, slice_vec, truncated) = match msg_opt {
        Some(m) => {
            let raw = m.raw();
            let total = raw.len();
            let (slice, trunc) = match max_bytes {
                Some(limit) if limit > 0 => slice_bytes_for_preview(raw, limit),
                _ => (raw, false),
            };
            (total, slice.to_vec(), trunc)
        }
        None => (0, Vec::new(), false),
    };
    let (text, cs) = decode_http_bytes_explicit(&slice_vec, &charset);
    Ok(DecodedMessageDto {
        text,
        charset: cs,
        total_bytes,
        truncated,
    })
}

#[tauri::command]
fn decode_base64_with_charset(
    raw_base64: String,
    charset: String,
    max_bytes: Option<usize>,
) -> Result<DecodedMessageDto, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw_base64.trim())
        .map_err(|e| e.to_string())?;
    let total_bytes = bytes.len();
    let (slice, truncated) = match max_bytes {
        Some(limit) if limit > 0 => slice_bytes_for_preview(&bytes, limit),
        _ => (bytes.as_slice(), false),
    };
    let (text, cs) = decode_http_bytes_explicit(slice, &charset);
    Ok(DecodedMessageDto {
        text,
        charset: cs,
        total_bytes,
        truncated,
    })
}

fn read_be_u16(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_exact_at(file: &mut fs::File, offset: u64, len: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    if len == 0 || len > 512 * 1024 {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn decode_opentype_name_bytes(platform_id: u16, encoding_id: u16, raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let decoded = if platform_id == 0 || (platform_id == 3 && matches!(encoding_id, 0 | 1 | 10)) {
        if raw.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()?
    } else if platform_id == 1 && encoding_id == 0 {
        raw.iter()
            .filter(|&&b| b >= 0x20 && b < 0x7f)
            .map(|&b| b as char)
            .collect()
    } else {
        return None;
    };
    let clean = decoded.trim().trim_matches('\0').to_string();
    if clean.is_empty() || clean.starts_with('.') || clean.len() > 64 {
        return None;
    }
    Some(clean)
}

fn parse_sfnt_face_from_file(file: &mut fs::File, face_offset: u64) -> Option<(String, bool)> {
    let hdr = read_exact_at(file, face_offset, 12)?;
    let tag = &hdr[0..4];
    let valid_sfnt = tag == [0x00, 0x01, 0x00, 0x00]
        || tag == b"OTTO"
        || tag == b"true"
        || tag == b"typ1";
    if !valid_sfnt {
        return None;
    }
    let num_tables = read_be_u16(&hdr, 4)? as usize;
    if num_tables == 0 || num_tables > 128 {
        return None;
    }
    let records = read_exact_at(file, face_offset + 12, num_tables * 16)?;
    let mut name_loc: Option<(u64, usize)> = None;
    let mut post_loc: Option<(u64, usize)> = None;
    for i in 0..num_tables {
        let base = i * 16;
        let t = &records[base..base + 4];
        let off = read_be_u32(&records, base + 8)? as u64;
        let len = read_be_u32(&records, base + 12)? as usize;
        if t == b"name" {
            name_loc = Some((off, len));
        } else if t == b"post" {
            post_loc = Some((off, len));
        }
    }

    let is_fixed_pitch = if let Some((post_off, post_len)) = post_loc {
        if post_len >= 16 {
            read_exact_at(file, post_off, 16)
                .and_then(|b| read_be_u32(&b, 12))
                .map(|v| v != 0)
                .unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };

    let (name_off, name_len) = name_loc?;
    let name_buf = read_exact_at(file, name_off, name_len.min(256 * 1024))?;
    if name_buf.len() < 6 {
        return None;
    }
    let count = read_be_u16(&name_buf, 2)? as usize;
    let storage_off = read_be_u16(&name_buf, 4)? as usize;

    // Prefer English Typographic Family (nameID=16) > any Typographic Family >
    // English Font Family (nameID=1) > any Font Family.
    let mut best: Option<(u8, String)> = None;
    for i in 0..count {
        let rec = 6 + i * 12;
        if rec + 12 > name_buf.len() {
            break;
        }
        let platform_id = read_be_u16(&name_buf, rec)?;
        let encoding_id = read_be_u16(&name_buf, rec + 2)?;
        let lang_id = read_be_u16(&name_buf, rec + 4)?;
        let name_id = read_be_u16(&name_buf, rec + 6)?;
        if name_id != 1 && name_id != 16 {
            continue;
        }
        let str_len = read_be_u16(&name_buf, rec + 8)? as usize;
        let str_off = read_be_u16(&name_buf, rec + 10)? as usize;
        let start = storage_off.checked_add(str_off)?;
        let end = start.checked_add(str_len)?;
        if end > name_buf.len() {
            continue;
        }
        if let Some(family) = decode_opentype_name_bytes(platform_id, encoding_id, &name_buf[start..end]) {
            let is_en = (platform_id == 3 && lang_id == 0x0409)
                || (platform_id == 1 && lang_id == 0)
                || platform_id == 0;
            let score = match (name_id, is_en, platform_id == 3) {
                (16, true, true) => 8,
                (16, true, false) => 7,
                (16, false, _) => 6,
                (1, true, true) => 5,
                (1, true, false) => 4,
                _ => 3,
            };
            if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best = Some((score, family));
            }
        }
    }

    best.map(|(_, name)| (name, is_fixed_pitch))
}

fn extract_font_families(path: &Path) -> Vec<(String, bool)> {
    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let Some(magic) = read_exact_at(&mut file, 0, 12) else {
        return Vec::new();
    };
    if &magic[0..4] == b"ttcf" {
        let Some(num_fonts) = read_be_u32(&magic, 8) else {
            return Vec::new();
        };
        let count = (num_fonts as usize).min(24);
        let Some(offs_buf) = read_exact_at(&mut file, 12, count * 4) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for i in 0..count {
            if let Some(off) = read_be_u32(&offs_buf, i * 4) {
                if let Some(face) = parse_sfnt_face_from_file(&mut file, off as u64) {
                    out.push(face);
                }
            }
        }
        return out;
    }
    parse_sfnt_face_from_file(&mut file, 0).into_iter().collect()
}

fn collect_font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = user_home();
    #[cfg(target_os = "windows")]
    {
        if let Some(windir) = std::env::var_os("WINDIR").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(windir).join("Fonts"));
        } else {
            dirs.push(PathBuf::from(r"C:\Windows\Fonts"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(local).join("Microsoft").join("Windows").join("Fonts"));
        }
        dirs.push(home.join("AppData").join("Local").join("Microsoft").join("Windows").join("Fonts"));
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/System/Library/Fonts"));
        dirs.push(PathBuf::from("/System/Library/Fonts/Supplemental"));
        dirs.push(PathBuf::from("/Library/Fonts"));
        dirs.push(home.join("Library/Fonts"));
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        dirs.push(PathBuf::from("/usr/share/fonts"));
        dirs.push(PathBuf::from("/usr/local/share/fonts"));
        dirs.push(home.join(".local/share/fonts"));
        dirs.push(home.join(".fonts"));
    }
    dirs
}

#[tauri::command]
fn system_fonts_list() -> SystemFontsDto {
    let mut discovered_all = std::collections::BTreeMap::<String, (String, bool)>::new();
    let mut scan_queue = collect_font_dirs();
    let mut visited = std::collections::HashSet::<PathBuf>::new();

    while let Some(dir) = scan_queue.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if path.is_dir() {
                if visited.len() < 48 {
                    scan_queue.push(path);
                }
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "ttf" | "otf" | "ttc") {
                let faces = extract_font_families(&path);
                if !faces.is_empty() {
                    for (family, is_fixed) in faces {
                        let key = family.to_ascii_lowercase();
                        discovered_all
                            .entry(key)
                            .and_modify(|e| {
                                e.1 = e.1 || is_fixed;
                            })
                            .or_insert((family, is_fixed));
                    }
                } else if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let clean = stem
                        .split(['-', '_'])
                        .next()
                        .unwrap_or(stem)
                        .trim()
                        .to_string();
                    if !clean.is_empty() && !clean.starts_with('.') && clean.len() <= 36 {
                        let key = clean.to_ascii_lowercase();
                        discovered_all.entry(key).or_insert((clean, false));
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    let ui = vec![
        "System UI".to_string(),
        "Segoe UI".to_string(),
        "Malgun Gothic".to_string(),
        "Pretendard".to_string(),
        "Noto Sans KR".to_string(),
        "Inter".to_string(),
        "NanumGothic".to_string(),
    ];
    #[cfg(not(target_os = "windows"))]
    let ui = vec![
        "System UI".to_string(),
        "Apple SD Gothic Neo".to_string(),
        "Pretendard".to_string(),
        "Inter".to_string(),
        "Geist".to_string(),
        "Noto Sans KR".to_string(),
        "Malgun Gothic".to_string(),
        "Segoe UI".to_string(),
    ];

    #[cfg(target_os = "windows")]
    let mut mono = vec![
        "Cascadia Mono".to_string(),
        "Cascadia Code".to_string(),
        "Consolas".to_string(),
        "D2Coding".to_string(),
        "JetBrains Mono".to_string(),
        "Fira Code".to_string(),
        "NanumGothicCoding".to_string(),
    ];
    #[cfg(not(target_os = "windows"))]
    let mut mono = vec![
        "SF Mono".to_string(),
        "JetBrains Mono".to_string(),
        "D2Coding".to_string(),
        "Menlo".to_string(),
        "Monaco".to_string(),
        "Fira Code".to_string(),
        "NanumGothicCoding".to_string(),
        "Geist Mono".to_string(),
        "Cascadia Mono".to_string(),
        "Consolas".to_string(),
    ];

    for (family, is_fixed) in discovered_all.values() {
        let lower = family.to_ascii_lowercase();
        let name_is_mono = lower.contains("mono")
            || lower.contains("code")
            || lower.contains("coding")
            || lower.contains("consolas")
            || lower.contains("menlo")
            || lower.contains("courier")
            || lower.ends_with("che");
        if (*is_fixed || name_is_mono) && !mono.iter().any(|m| m.eq_ignore_ascii_case(family)) {
            mono.push(family.clone());
        }
    }
    let all: Vec<String> = discovered_all
        .into_values()
        .map(|(family, _)| family)
        .take(240)
        .collect();
    SystemFontsDto { ui, mono, all }
}

#[tauri::command]
fn network_options_get(state: State<'_, Arc<AppState>>) -> NetworkOptionsDto {
    let s = state.ctx.settings();
    let connect_timeout_sec = s
        .get("network.connectTimeoutSec", "15")
        .parse::<i32>()
        .unwrap_or(15);
    let read_timeout_sec = s
        .get("network.readTimeoutSec", "30")
        .parse::<i32>()
        .unwrap_or(30);
    let keep_alive = s.get("network.keepAlive", "false") == "true";
    let upstream_proxies = state
        .ctx
        .upstream_proxies()
        .rules()
        .into_iter()
        .map(|p| UpstreamProxyRuleDto {
            enabled: p.enabled,
            proxy_type: match p.r#type {
                Some(UpstreamProxyType::SOCKS) => "SOCKS".to_string(),
                _ => "HTTP".to_string(),
            },
            host_pattern: p.host_pattern.unwrap_or_else(|| "*".to_string()),
            proxy_host: p.host.unwrap_or_default(),
            proxy_port: p.port,
            username: p.user.unwrap_or_default(),
            password: p.pass.unwrap_or_default(),
        })
        .collect();
    NetworkOptionsDto {
        connect_timeout_sec,
        read_timeout_sec,
        keep_alive,
        upstream_proxies,
    }
}

#[tauri::command]
fn network_options_set(
    state: State<'_, Arc<AppState>>,
    opts: NetworkOptionsDto,
) -> NetworkOptionsDto {
    let s = state.ctx.settings();
    let conn = opts.connect_timeout_sec.clamp(0, 600);
    let read = opts.read_timeout_sec.clamp(0, 600);
    s.set("network.connectTimeoutSec", &conn.to_string());
    s.set("network.readTimeoutSec", &read.to_string());
    s.set(
        "network.keepAlive",
        if opts.keep_alive { "true" } else { "false" },
    );
    http_client::set_default_timeouts(conn, read);
    http_client::set_default_keep_alive(opts.keep_alive);

    let mut sb = String::new();
    for p in &opts.upstream_proxies {
        let user_b64 = base64::engine::general_purpose::STANDARD.encode(p.username.as_bytes());
        let pass_b64 = base64::engine::general_purpose::STANDARD.encode(p.password.as_bytes());
        let ptype = if p.proxy_type.eq_ignore_ascii_case("socks") {
            "SOCKS"
        } else {
            "HTTP"
        };
        sb.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            p.enabled, ptype, p.proxy_host, p.proxy_port, user_b64, pass_b64, p.host_pattern
        ));
    }
    s.set("upstream.proxies", &sb);
    state.ctx.upstream_proxies().load();
    network_options_get(state)
}

#[tauri::command]
fn settings_get_all(state: State<'_, Arc<AppState>>) -> HashMap<String, String> {
    let s = state.ctx.settings();
    let mut out = HashMap::new();
    out.insert(
        BrowserFlags::STORE_DATA.to_string(),
        s.get(BrowserFlags::STORE_DATA, "false"),
    );
    out.insert(
        BrowserFlags::NO_SANDBOX.to_string(),
        s.get(BrowserFlags::NO_SANDBOX, "false"),
    );
    out.insert(
        BrowserFlags::RELAX_KEY.to_string(),
        s.get(BrowserFlags::RELAX_KEY, "false"),
    );
    out.insert(
        BrowserFlags::STEALTH_MODE.to_string(),
        s.get(BrowserFlags::STEALTH_MODE, "true"),
    );
    out.insert(
        BrowserFlags::GUEST_MODE.to_string(),
        s.get(BrowserFlags::GUEST_MODE, "false"),
    );
    out.insert(
        BrowserFlags::CDP_ENABLED.to_string(),
        s.get(BrowserFlags::CDP_ENABLED, "true"),
    );
    out.insert(
        BrowserFlags::BINARY_PATH.to_string(),
        s.get(BrowserFlags::BINARY_PATH, ""),
    );
    out.insert(
        "oast.server".to_string(),
        s.get("oast.server", "https://oast.pro"),
    );
    out.insert("oast.token".to_string(), s.get("oast.token", ""));
    out.insert("ui.charset.mode".to_string(), s.get("ui.charset.mode", "auto"));
    out.insert(
        "ui.charset.specific".to_string(),
        s.get("ui.charset.specific", "UTF-8"),
    );
    for k in s.keys() {
        out.insert(k.clone(), s.get(&k, ""));
    }
    out
}

#[tauri::command]
fn settings_set(state: State<'_, Arc<AppState>>, key: String, value: String) {
    state.ctx.settings().set(&key, &value);
}

#[tauri::command]
fn alerts_list(state: State<'_, Arc<AppState>>) -> Vec<AlertItem> {
    state
        .ctx
        .alerts()
        .into_iter()
        .enumerate()
        .rev()
        .map(|(i, a)| AlertItem {
            id: (i + 1) as u64,
            time: format_time_hms(a.time),
            source: a.tool,
            message: a.message,
        })
        .collect()
}

#[tauri::command]
fn issues_list(state: State<'_, Arc<AppState>>) -> Vec<IssueItemDto> {
    state
        .ctx
        .issues()
        .into_iter()
        .enumerate()
        .map(|(i, iss)| IssueItemDto {
            id: (i + 1) as u64,
            time: format_millis(iss.time()),
            severity: iss.severity_label().to_string(),
            confidence: iss
                .confidence()
                .map(|c| format!("{:?}", c))
                .unwrap_or_else(|| "Firm".to_string()),
            name: iss.detail().lines().next().unwrap_or("Issue").to_string(),
            host: iss.host().to_string(),
            path: iss.path().to_string(),
            detail: iss.detail().to_string(),
        })
        .collect()
}

#[tauri::command]
fn memory_stats() -> MemoryStatsDto {
    let Ok(mut sys) = System::new_all() else {
        return MemoryStatsDto {
            used_mb: 0.0,
            total_gb: 0.0,
            fraction: 0.0,
        };
    };
    let pid = Pid::from_u32(std::process::id());
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    let app_bytes = sys.process(pid).map(|p| p.memory()).unwrap_or(0) as f64;
    let total_bytes = sys.total_memory() as f64;
    let used_mb = app_bytes / (1024.0 * 1024.0);
    let total_gb = total_bytes / (1024.0 * 1024.0 * 1024.0);
    let fraction = if total_bytes > 0.0 {
        app_bytes / total_bytes
    } else {
        0.0
    };
    MemoryStatsDto {
        used_mb,
        total_gb,
        fraction,
    }
}

fn user_home() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

fn builtin_default_passthrough_hosts() -> HashSet<String> {
    default_browser_noise_hosts()
        .into_iter()
        .chain(
            TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS
                .iter()
                .map(|s| (*s).to_string()),
        )
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

/// Heals rule lists poisoned by older builds where `load_initial_tls_passthrough` imported the
/// merged runtime `proxy.tls.passthrough` list (browser noise + LLM bypass defaults) into
/// permanent user rules (and subsequently saved them into `.rsuite` projects).
/// Only triggers when a rule list unmistakably contains bulk uncommented built-in noise AND
/// LLM default entries, preserving explicit user-authored rules.
pub(crate) fn strip_poisoned_builtin_passthrough_rules(
    rules: Vec<TlsPassthroughRuleDto>,
) -> (Vec<TlsPassthroughRuleDto>, bool) {
    let noise_set: HashSet<String> = default_browser_noise_hosts()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let llm_set: HashSet<String> = TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut noise_hits = 0usize;
    let mut llm_hits = 0usize;
    for r in &rules {
        if !r.comment.trim().is_empty() || !r.port.trim().is_empty() {
            continue;
        }
        let h = r.host.trim().to_ascii_lowercase();
        if noise_set.contains(&h) {
            noise_hits += 1;
        }
        if llm_set.contains(&h) {
            llm_hits += 1;
        }
    }
    if noise_hits < 5 || llm_hits < 5 {
        return (rules, false);
    }
    let orig_len = rules.len();
    let cleaned: Vec<TlsPassthroughRuleDto> = rules
        .into_iter()
        .filter(|r| {
            if !r.comment.trim().is_empty() || !r.port.trim().is_empty() {
                return true;
            }
            let h = r.host.trim().to_ascii_lowercase();
            !noise_set.contains(&h) && !llm_set.contains(&h)
        })
        .collect();
    let changed = cleaned.len() != orig_len;
    (cleaned, changed)
}

fn load_initial_tls_passthrough(ctx: &SuiteContext) -> (Vec<TlsPassthroughRuleDto>, bool) {
    let settings = ctx.settings();
    let auto_add = TlsPassThrough::auto_add(&settings);
    let json = settings.get("proxy.tls.passthrough.rules.json", "");
    if !json.trim().is_empty() {
        if let Ok(rules) = serde_json::from_str::<Vec<TlsPassthroughRuleDto>>(&json) {
            let (cleaned, changed) = strip_poisoned_builtin_passthrough_rules(rules);
            if changed {
                if let Ok(serialized) = serde_json::to_string(&cleaned) {
                    settings.set("proxy.tls.passthrough.rules.json", &serialized);
                }
            }
            return (cleaned, auto_add);
        }
    }
    // `proxy.tls.passthrough` stores the merged runtime list (browser noise + LLM bypass +
    // auto-added pinned hosts). If desktop settings already exist while `rules.json` was never
    // explicitly saved, never promote those merged runtime hosts into permanent user rules.
    let has_desktop_merged_config = !settings.get("mcp.config.json", "").trim().is_empty()
        || !settings.get(BROWSER_NOISE_HOSTS_KEY, "").trim().is_empty();
    if has_desktop_merged_config {
        settings.set("proxy.tls.passthrough.rules.json", "[]");
        return (Vec::new(), auto_add);
    }
    let builtin_defaults = builtin_default_passthrough_hosts();
    let entries = TlsPassThrough::entries(&settings);
    let rules: Vec<TlsPassthroughRuleDto> = entries
        .into_iter()
        .filter(|raw| !builtin_defaults.contains(&raw.trim().to_ascii_lowercase()))
        .enumerate()
        .map(|(i, raw)| {
            let (host, port) = if let Some((h, p)) = raw.rsplit_once(':') {
                if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                    (h.to_string(), p.to_string())
                } else {
                    (raw, String::new())
                }
            } else {
                (raw, String::new())
            };
            TlsPassthroughRuleDto {
                id: format!("tls-pt-{}", i + 1),
                enabled: true,
                host,
                port,
                comment: String::new(),
            }
        })
        .collect();
    if let Ok(serialized) = serde_json::to_string(&rules) {
        settings.set("proxy.tls.passthrough.rules.json", &serialized);
    }
    (rules, auto_add)
}

fn load_initial_logger_config(ctx: &SuiteContext) -> LoggerConfigDto {
    let json = ctx.settings().get("logger.config.json", "");
    if !json.trim().is_empty() {
        if let Ok(cfg) = serde_json::from_str::<LoggerConfigDto>(&json) {
            return cfg;
        }
    }
    LoggerConfigDto::default()
}

fn load_initial_organizer_collections(ctx: &SuiteContext) -> Vec<String> {
    let json = ctx.settings().get("organizer.collections.json", "");
    if !json.trim().is_empty() {
        if let Ok(mut cols) = serde_json::from_str::<Vec<String>>(&json) {
            if !cols.iter().any(|c| c == "Inbox") {
                cols.insert(0, "Inbox".to_string());
            }
            return cols;
        }
    }
    vec!["Inbox".to_string()]
}

fn load_initial_browser_noise(ctx: &SuiteContext) -> (bool, Vec<String>, String) {
    let settings = ctx.settings();
    let enabled = settings.get(BROWSER_NOISE_ENABLED_KEY, "true") != "false";
    let raw_hosts = settings.get(BROWSER_NOISE_HOSTS_KEY, "");
    let hosts = if raw_hosts.trim().is_empty() {
        default_browser_noise_hosts()
    } else {
        normalize_noise_hosts(raw_hosts.lines().map(|l| l.to_string()).collect())
    };
    let raw_url = settings.get(BROWSER_START_URL_KEY, "");
    let migrated = settings.get(BROWSER_START_URL_MIGRATED_KEY, "") == "true";
    let start_url = if raw_url.trim().is_empty()
        || (!migrated && raw_url.trim().eq_ignore_ascii_case("about:blank"))
    {
        settings.set(BROWSER_START_URL_KEY, browser_home::BUILTIN_START_PAGE_TOKEN);
        settings.set(BROWSER_START_URL_MIGRATED_KEY, "true");
        browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
    } else {
        raw_url.trim().to_string()
    };
    (enabled, hosts, start_url)
}

fn ensure_rustsuite_ca_dir() -> PathBuf {
    let home = user_home();
    let rs_ca = home.join(".rustsuite").join("ca");
    let legacy_ca = home.join(".opensuite").join("ca");
    if !rs_ca.exists() && legacy_ca.is_dir() && fs::create_dir_all(&rs_ca).is_ok() {
        if let Ok(entries) = fs::read_dir(&legacy_ca) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_file() {
                    if let Some(name) = p.file_name() {
                        let _ = fs::copy(&p, rs_ca.join(name));
                    }
                }
            }
        }
    }
    rs_ca
}

#[cfg(unix)]
mod signal_guard {
    use std::ffi::c_int;
    use std::sync::atomic::{AtomicBool, Ordering};

    static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_terminate_signal(_sig: c_int) {
        TERMINATE_REQUESTED.store(true, Ordering::SeqCst);
    }

    extern "C" {
        fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    }

    pub fn install() {
        const SIGINT: c_int = 2;
        const SIGTERM: c_int = 15;
        unsafe {
            signal(SIGINT, on_terminate_signal);
            signal(SIGTERM, on_terminate_signal);
        }
    }

    pub fn requested() -> bool {
        TERMINATE_REQUESTED.load(Ordering::SeqCst)
    }
}

#[cfg(target_os = "windows")]
mod signal_guard {
    use std::sync::atomic::{AtomicBool, Ordering};

    static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        match ctrl_type {
            0 | 1 | 2 | 5 | 6 => {
                TERMINATE_REQUESTED.store(true, Ordering::SeqCst);
                1
            }
            _ => 0,
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    pub fn install() {
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }
    }

    pub fn requested() -> bool {
        TERMINATE_REQUESTED.load(Ordering::SeqCst)
    }
}

fn run_clean_shutdown(state: &Arc<AppState>) {
    tun_capture::stop_tun(state);
    tcp_proxy::stop_all_tcp_listeners(state);
    mcp::cleanup_on_exit(state);
    project::auto_save_on_exit(state);
    EmbeddedBrowser::shutdown();
    state.ctx.collaborator().stop();
    state.proxy.stop_all();
}

fn main() {
    // Watchdog child fast-path: blocks on stdin pipe (~2MB RAM, 0% CPU) and restores
    // OS proxy + dotfiles within milliseconds if the main app dies via SIGKILL / crash.
    platform_proxy::watchdog::maybe_run_watchdog_from_args();
    // Privileged transparent TUN helper fast-path (`--tun-helper <session.json>`):
    // creates OS utun/tun/wintun + split routes and forwards TCP to loopback `:8080`.
    if tun_capture::maybe_run_tun_helper_from_args() {
        return;
    }

    let ctx = SuiteContext::new();
    network_config::bind(Some(ctx.settings()));
    {
        let s = ctx.settings();
        let conn = s
            .get("network.connectTimeoutSec", "15")
            .parse::<i32>()
            .unwrap_or(15);
        let read = s
            .get("network.readTimeoutSec", "30")
            .parse::<i32>()
            .unwrap_or(30);
        http_client::set_default_timeouts(conn, read);
        http_client::set_default_keep_alive(s.get("network.keepAlive", "false") == "true");
    }
    let ca_dir = ensure_rustsuite_ca_dir();
    let proxy = ProxyServer::new(ctx.clone(), &ca_dir).expect("failed to initialise ProxyServer");
    proxy.start_all();
    ctx.scripts().warm_up();

    let (init_tls_rules, init_tls_auto_add) = load_initial_tls_passthrough(&ctx);
    let (init_noise_enabled, init_noise_hosts, init_start_url) = load_initial_browser_noise(&ctx);
    let init_logger_cfg = load_initial_logger_config(&ctx);
    let init_org_cols = load_initial_organizer_collections(&ctx);
    let init_mcp_cfg = mcp::load_initial_mcp_config(&ctx);
    let mcp_auto_start = init_mcp_cfg.auto_start;
    let init_tcp_codec = tcp_proxy::load_initial_tcp_codec(&ctx);
    let init_tcp_profiles = tcp_proxy::load_initial_tcp_codec_profiles(&ctx);
    let init_tun_installed = tun_capture::load_initial_tun_installed(&ctx);
    let init_listener_count = proxy.listeners().lock().unwrap().len();
    let init_listener_ids: Vec<u64> = (0..init_listener_count).map(|i| i as u64).collect();

    let project_db = Arc::new(
        project_db::ProjectDbManager::new(
            user_home().join(".rustsuite").join("tmp-projects"),
        )
        .unwrap_or_else(|_| project_db::ProjectDbManager::new_ephemeral_for_tests()),
    );

    let state = Arc::new(AppState {
        ctx,
        proxy: Arc::clone(&proxy),
        next_id: AtomicU64::new(100),
        entry_index: Mutex::new(Vec::new()),
        ws_index: Mutex::new(Vec::new()),
        pending_index: Mutex::new(Vec::new()),
        organizer_index: Mutex::new(Vec::new()),
        active_attacks: Mutex::new(HashMap::new()),
        logging_enabled: AtomicBool::new(true),
        highlights: RwLock::new(HashMap::new()),
        deleted_ids: RwLock::new(HashSet::new()),
        tls_passthrough: RwLock::new(init_tls_rules),
        tls_passthrough_auto_add: AtomicBool::new(init_tls_auto_add),
        logger_config: RwLock::new(init_logger_cfg),
        listener_ids: Mutex::new(init_listener_ids),
        listener_meta: RwLock::new(HashMap::new()),
        organizer_collections: RwLock::new(init_org_cols),
        organizer_item_collection: RwLock::new(HashMap::new()),
        sni_override_lock: Mutex::new(()),
        browser_noise_enabled: AtomicBool::new(init_noise_enabled),
        browser_noise_hosts: RwLock::new(init_noise_hosts),
        browser_start_url: RwLock::new(init_start_url),
        browser_cdp: Arc::new(browser_cdp::BrowserCdpState::default()),
        suppressed_noise_count: AtomicU64::new(0),
        project: RwLock::new(project::ProjectSessionState::default()),
        project_db,
        workspace_state: RwLock::new(serde_json::Value::Null),
        mcp: Arc::new(mcp::McpManager::new(init_mcp_cfg)),
        tcp: Arc::new(tcp_proxy::TcpProxyManager::with_initial(
            init_tcp_codec,
            init_tcp_profiles,
        )),
        attack_surface: Arc::new(attack_surface::AttackSurfaceManager::new()),
        tun: Arc::new(tun_capture::TunManager::new(init_tun_installed)),
    });
    bind_unified_non_http_handler(&state);
    sync_effective_tls_passthrough(&state);
    mcp::recover_stale_proxy_state_on_startup(&state);
    tcp_proxy::stop_managed_socks5_listener(&state);
    mcp::sync_live_agent_files(&state);

    let state_for_exit = Arc::clone(&state);

    tauri::Builder::default()
        .manage(Arc::clone(&state))
        .setup(move |app| {
            #[cfg(any(unix, target_os = "windows"))]
            {
                signal_guard::install();
                let st_sig = Arc::clone(&state);
                let _ = thread::Builder::new()
                    .name("rust-suite-signal-guard".to_string())
                    .spawn(move || {
                        while !signal_guard::requested() {
                            thread::sleep(Duration::from_millis(120));
                        }
                        run_clean_shutdown(&st_sig);
                        std::process::exit(0);
                    });
            }
            let handle = app.handle().clone();
            state
                .proxy
                .set_observer(Some(Arc::new(TauriProxyObserver {
                    app: handle.clone(),
                })));
            state
                .proxy
                .intercept_queue()
                .set_presenter(Some(Arc::new(TauriInterceptPresenter {
                    app: handle.clone(),
                })));
            state
                .ctx
                .ws_store()
                .add_listener(Arc::new(TauriWsListener {
                    app: handle.clone(),
                }));
            state
                .ctx
                .add_alert_listener(Arc::new(TauriAlertListener {
                    app: handle.clone(),
                }));
            state
                .ctx
                .collaborator()
                .add_listener(Arc::new(TauriOastListener { app: handle.clone() }));
            state.mcp.bind_app(handle.clone());
            state.tcp.bind_app(handle.clone());
            state.tun.bind_app(handle.clone());
            state.attack_surface.bind_app(handle);
            if let Some(win) = app.get_webview_window("main") {
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = win.set_decorations(false);
                    let _ = win.set_shadow(true);
                }
                let _ = win.show();
            }
            if mcp_auto_start || ai_clients::any_client_connected_in_live_home(&state) {
                let _ = mcp::start_server(&state);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            proxy_status,
            proxy_set_intercept,
            proxy_listeners_list,
            proxy_listener_add,
            proxy_listener_update,
            proxy_listener_toggle,
            proxy_listener_remove,
            proxy_network_interfaces,
            proxy_tls_passthrough_list,
            proxy_tls_passthrough_save,
            proxy_ca_pem,
            proxy_ca_regenerate,
            proxy_options_get,
            proxy_options_set,
            proxy_rules_list,
            proxy_rules_save,
            proxy_response_rules_list,
            proxy_response_rules_save,
            proxy_clear_history,
            proxy_delete_item,
            logger_set_enabled,
            logger_config_get,
            logger_config_set,
            launch_browser,
            browser_engine_info,
            browser_noise_config_get,
            browser_noise_config_save,
            browser_noise_config_reset,
            browser_noise_add_host,
            proxy_history,
            proxy_entry_detail,
            proxy_search_entry_ids,
            ws_history,
            proxy_intercept_queue,
            proxy_intercept_resolve,
            proxy_intercept_resolve_all,
            update_entry_note,
            update_entry_highlight,
            match_replace_list,
            match_replace_save,
            scope_list,
            scope_save,
            repeater_send,
            repeater_run_script,
            intruder_sqli_lists,
            intruder_start_attack,
            intruder_stop_attack,
            decoder_pipeline,
            decoder_analyze,
            decoder_smart_decode,
            comparer_diff,
            sequencer_capture,
            sequencer_analyze,
            collaborator_status,
            collaborator_start,
            collaborator_stop,
            collaborator_new_payload,
            collaborator_poll,
            collaborator_interactions,
            collaborator_clear,
            organizer_list,
            organizer_add,
            organizer_update,
            organizer_delete,
            organizer_collections_list,
            organizer_collection_create,
            organizer_collection_delete,
            organizer_item_set_collection,
            decode_entry_bytes,
            decode_base64_with_charset,
            system_fonts_list,
            network_options_get,
            network_options_set,
            settings_get_all,
            settings_set,
            alerts_list,
            issues_list,
            memory_stats,
            project::project_startup_info,
            project::project_start_temporary,
            project::project_create_disk,
            project::project_open_disk,
            project::project_save,
            project::project_save_as,
            project::project_sync_workspace,
            project::project_remove_recent,
            project::project_pick_file,
            mcp::mcp_status,
            mcp::mcp_start,
            mcp::mcp_stop,
            mcp::mcp_config_save,
            mcp::mcp_set_os_ca_trust,
            mcp::mcp_clear_auto_bypassed_hosts,
            platform_proxy::proxy_launch_terminal,
            platform_proxy::proxy_capture_diagnose,
            tun_capture::tun_status,
            tun_capture::tun_install,
            tun_capture::tun_uninstall,
            tun_capture::tun_start,
            tun_capture::tun_stop,
            ai_clients::ai_clients_list,
            ai_clients::ai_clients_sync_all,
            ai_clients::ai_client_toggle,
            mcp::mcp_rotate_token,
            mcp::mcp_logs_list,
            mcp::mcp_logs_clear,
            tcp_proxy::tcp_status,
            tcp_proxy::tcp_listeners_list,
            tcp_proxy::tcp_listener_add,
            tcp_proxy::tcp_listener_toggle,
            tcp_proxy::tcp_listener_delete,
            tcp_proxy::tcp_send_demo_packet,
            tcp_proxy::tcp_set_intercept,
            tcp_proxy::tcp_history_list,
            tcp_proxy::tcp_history_clear,
            tcp_proxy::tcp_intercept_list,
            tcp_proxy::tcp_intercept_resolve,
            tcp_proxy::tcp_intercept_resolve_all,
            tcp_proxy::tcp_repeater_send,
            tcp_proxy::protocol_build_mqtt_publish,
            tcp_proxy::protocol_build_mqtt_connect,
            tcp_proxy::protocol_build_mqtt_subscribe,
            tcp_proxy::protocol_encode_protobuf,
            tcp_proxy::tcp_codec_get,
            tcp_proxy::tcp_codec_save,
            tcp_proxy::tcp_codec_decrypt_preview,
            tcp_proxy::tcp_codec_encrypt_payload,
            tcp_proxy::tcp_codec_profiles_list,
            tcp_proxy::tcp_codec_profile_save,
            tcp_proxy::tcp_connection_keys_get,
            tcp_proxy::tcp_connection_keys_set,
            attack_surface::attack_surface_snapshot,
            attack_surface::attack_surface_dossier,
            attack_surface::attack_surface_annotate,
            attack_surface::attack_surface_rename_principal,
            attack_surface::attack_surface_toggle_pin,
            attack_surface::attack_surface_ai_export,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Rust Suite desktop application")
        .run(move |_app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                run_clean_shutdown(&state_for_exit);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_nist_fips_197_vectors() {
        let key128 = parse_hex_bytes("000102030405060708090a0b0c0d0e0f").unwrap();
        let pt: [u8; 16] = parse_hex_bytes("00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        let aes128 = AesKey::new(&key128).unwrap();
        let ct128 = aes128.encrypt_block(&pt);
        assert_eq!(hex_lower(&ct128), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes128.decrypt_block(&ct128), pt);

        let key256 =
            parse_hex_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let aes256 = AesKey::new(&key256).unwrap();
        let ct256 = aes256.encrypt_block(&pt);
        assert_eq!(hex_lower(&ct256), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(aes256.decrypt_block(&ct256), pt);

        let iv = [0u8; 16];
        let enc_cbc = aes_crypt("cbc", true, &key128, &iv, b"Rust Suite AES CBC test").unwrap();
        let dec_cbc = aes_crypt("cbc", false, &key128, &iv, &enc_cbc).unwrap();
        assert_eq!(dec_cbc, b"Rust Suite AES CBC test");

        let enc_ctr = aes_crypt("ctr", true, &key256, &iv, b"Rust Suite AES CTR test").unwrap();
        let dec_ctr = aes_crypt("ctr", false, &key256, &iv, &enc_ctr).unwrap();
        assert_eq!(dec_ctr, b"Rust Suite AES CTR test");
    }

    #[test]
    fn html_title_and_entities_korean() {
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>네이버 &amp; 쇼핑블록 &#x27;테스트&#x27;</title></head></html>";
        let title = extract_html_title_from_decoded(resp, "HTML");
        assert_eq!(title, "네이버 & 쇼핑블록 '테스트'");
    }

    #[test]
    fn decoder_recipe_and_analysis() {
        let enc = invisible_unicode_encode("secret", true);
        assert_eq!(invisible_unicode_decode(&enc), "secret");
        let analysis = decoder_analyze(enc);
        assert!(analysis
            .recognized_encoding
            .iter()
            .any(|s| s == "Invisible Unicode"));

        let hmac_sha1 = compute_hmac_bytes("sha1", b"key", b"The quick brown fox jumps over the lazy dog").unwrap();
        assert_eq!(hex_lower(&hmac_sha1), "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");

        let jwt = modify_jwt(
            "",
            Some(r#"{"typ":"JWT"}"#.to_string()),
            Some(r#"{"sub":"admin"}"#.to_string()),
            Some("none".to_string()),
            None,
        )
        .unwrap();
        assert!(jwt.ends_with('.'));
        let decoded = decode_jwt_pretty(&jwt).unwrap();
        assert!(decoded.contains("\"alg\": \"none\""));
    }

    #[test]
    fn intruder_processing_rules_all() {
        let rules = vec![
            PayloadProcessingRuleDto {
                enabled: true,
                rule_type: "replace_placeholder".to_string(),
                param1: "{base}".to_string(),
                param2: String::new(),
                is_regex: false,
                case_sensitive: false,
            },
            PayloadProcessingRuleDto {
                enabled: true,
                rule_type: "add_prefix".to_string(),
                param1: "pre_".to_string(),
                param2: String::new(),
                is_regex: false,
                case_sensitive: false,
            },
            PayloadProcessingRuleDto {
                enabled: true,
                rule_type: "add_suffix".to_string(),
                param1: "_suf".to_string(),
                param2: String::new(),
                is_regex: false,
                case_sensitive: false,
            },
            PayloadProcessingRuleDto {
                enabled: true,
                rule_type: "modify_case".to_string(),
                param1: "upper".to_string(),
                param2: String::new(),
                is_regex: false,
                case_sensitive: false,
            },
        ];
        let out = apply_payload_processing_rules("{base}1", "usr", &rules, None);
        assert_eq!(out.as_deref(), Some("PRE_USR1_SUF"));
    }

    fn mk_step(kind: &str, op: &str, params: serde_json::Value) -> DecoderStepDto {
        DecoderStepDto {
            enabled: true,
            kind: kind.to_string(),
            format: op.to_string(),
            op: Some(op.to_string()),
            params: Some(params),
            ..Default::default()
        }
    }

    #[test]
    fn decoder_extended_encodings_base32_58_85_hex_binary_octal_decimal_unicode() {
        // Base32 with & without padding
        let b32_pad = decoder_pipeline(
            "Hello World".to_string(),
            vec![mk_step("encode", "base32", serde_json::json!({"padding": true}))],
        );
        assert_eq!(b32_pad, "JBSWY3DPEBLW64TMMQ======");
        let b32_nopad = decoder_pipeline(
            "Hello World".to_string(),
            vec![mk_step("encode", "base32", serde_json::json!({"padding": false}))],
        );
        assert_eq!(b32_nopad, "JBSWY3DPEBLW64TMMQ");
        assert_eq!(
            decoder_pipeline(b32_nopad, vec![mk_step("decode", "base32", serde_json::json!({}))]),
            "Hello World"
        );

        // Base58 (Bitcoin alphabet)
        let b58 = decoder_pipeline(
            "Hello World".to_string(),
            vec![mk_step("encode", "base58", serde_json::json!({}))],
        );
        assert_eq!(b58, "JxF12TrwUP45BMd");
        assert_eq!(
            decoder_pipeline(b58, vec![mk_step("decode", "base58", serde_json::json!({}))]),
            "Hello World"
        );

        // Base85 (ASCII85 + RFC 1924)
        let a85 = decoder_pipeline(
            "Hello world!".to_string(),
            vec![mk_step("encode", "base85", serde_json::json!({"alphabet": "ascii85"}))],
        );
        assert_eq!(a85, "87cURD]j7BEbo80");
        assert_eq!(
            decoder_pipeline(
                format!("<~{}~>", a85),
                vec![mk_step("decode", "base85", serde_json::json!({"alphabet": "ascii85"}))]
            ),
            "Hello world!"
        );
        let rfc85 = decoder_pipeline(
            "RustSuite-85".to_string(),
            vec![mk_step("encode", "base85", serde_json::json!({"alphabet": "rfc1924"}))],
        );
        assert_eq!(
            decoder_pipeline(
                rfc85,
                vec![mk_step("decode", "base85", serde_json::json!({"alphabet": "rfc1924"}))]
            ),
            "RustSuite-85"
        );

        // ASCII Hex delimiters
        for (delim, expected) in [
            ("none", "4869"),
            ("space", "48 69"),
            ("colon", "48:69"),
            ("slash_x", "\\x48\\x69"),
            ("0x", "0x48 0x69"),
            ("comma", "48,69"),
        ] {
            let enc = decoder_pipeline(
                "Hi".to_string(),
                vec![mk_step("encode", "ascii_hex", serde_json::json!({"delimiter": delim}))],
            );
            assert_eq!(enc, expected, "delimiter={}", delim);
            let dec = decoder_pipeline(
                enc,
                vec![mk_step("decode", "ascii_hex", serde_json::json!({}))],
            );
            assert_eq!(dec, "Hi");
        }

        // Binary, Octal, Decimal
        assert_eq!(
            decoder_pipeline("Hi".to_string(), vec![mk_step("encode", "binary", serde_json::json!({}))]),
            "01001000 01101001"
        );
        assert_eq!(
            decoder_pipeline(
                "01001000 01101001".to_string(),
                vec![mk_step("decode", "binary", serde_json::json!({}))]
            ),
            "Hi"
        );
        assert_eq!(
            decoder_pipeline("Hi".to_string(), vec![mk_step("encode", "octal", serde_json::json!({}))]),
            "110 151"
        );
        assert_eq!(
            decoder_pipeline("110 151".to_string(), vec![mk_step("decode", "octal", serde_json::json!({}))]),
            "Hi"
        );
        assert_eq!(
            decoder_pipeline("Hi".to_string(), vec![mk_step("encode", "decimal", serde_json::json!({}))]),
            "72 105"
        );
        assert_eq!(
            decoder_pipeline("72 105".to_string(), vec![mk_step("decode", "decimal", serde_json::json!({}))]),
            "Hi"
        );

        // Unicode escape
        assert_eq!(
            decoder_pipeline(
                "\\u0048\\u{69}%u0021\\x3f".to_string(),
                vec![mk_step("decode", "unicode_escape", serde_json::json!({}))]
            ),
            "Hi!?"
        );
        let uesc = decoder_pipeline(
            "AB".to_string(),
            vec![mk_step("encode", "unicode_escape", serde_json::json!({}))],
        );
        assert_eq!(uesc, "\\u0041\\u0042");
    }

    #[test]
    fn decoder_extended_punycode_and_morse() {
        let puny = decoder_pipeline(
            "한글.kr".to_string(),
            vec![mk_step("encode", "punycode", serde_json::json!({}))],
        );
        assert_eq!(puny, "xn--bj0bj06e.kr");
        let uni = decoder_pipeline(
            puny,
            vec![mk_step("decode", "punycode", serde_json::json!({}))],
        );
        assert_eq!(uni, "한글.kr");

        let morse = decoder_pipeline(
            "SOS HELP".to_string(),
            vec![mk_step("encode", "morse_code", serde_json::json!({}))],
        );
        assert_eq!(morse, "... --- ... / .... . .-.. .--.");
        assert_eq!(
            decoder_pipeline(morse, vec![mk_step("decode", "morse_code", serde_json::json!({}))]),
            "SOS HELP"
        );
    }

    #[test]
    fn decoder_extended_ciphers_xor_rc4_vigenere_caesar_rot47_atbash_railfence() {
        // XOR + XOR brute force
        let xored_hex = decoder_pipeline(
            "Flag{rust_suite_xor_test}".to_string(),
            vec![
                mk_step("encode", "xor", serde_json::json!({"key": "42", "keyEncoding": "hex"})),
                mk_step("encode", "ascii_hex", serde_json::json!({})),
            ],
        );
        let brute = decoder_pipeline(
            xored_hex,
            vec![
                mk_step("decode", "ascii_hex", serde_json::json!({})),
                mk_step("decode", "xor_brute", serde_json::json!({"crib": "Flag{"})),
            ],
        );
        assert!(brute.contains("0x42 ('B'): Flag{rust_suite_xor_test}"), "brute={}", brute);

        // RC4 Wikipedia test vector: Key="Key", Plaintext="Plaintext" -> bbf316e8d940af0ad3
        let rc4_ct = decoder_pipeline(
            "Plaintext".to_string(),
            vec![mk_step(
                "encode",
                "rc4",
                serde_json::json!({"key": "Key", "outputEncoding": "hex"}),
            )],
        );
        assert_eq!(rc4_ct, "bbf316e8d940af0ad3");
        let rc4_pt = decoder_pipeline(
            rc4_ct,
            vec![mk_step(
                "decode",
                "rc4",
                serde_json::json!({"key": "Key", "outputEncoding": "hex"}),
            )],
        );
        assert_eq!(rc4_pt, "Plaintext");

        // ROT13, ROT47, Caesar, Atbash
        assert_eq!(
            decoder_pipeline("Hello World!".to_string(), vec![mk_step("encode", "rot13", serde_json::json!({}))]),
            "Uryyb Jbeyq!"
        );
        let r47 = decoder_pipeline("RustSuite! 2026".to_string(), vec![mk_step("encode", "rot47", serde_json::json!({}))]);
        assert_eq!(
            decoder_pipeline(r47, vec![mk_step("decode", "rot47", serde_json::json!({}))]),
            "RustSuite! 2026"
        );
        let caes = decoder_pipeline(
            "Attack at dawn".to_string(),
            vec![mk_step("encode", "caesar", serde_json::json!({"shift": 5}))],
        );
        assert_eq!(caes, "Fyyfhp fy ifbs");
        assert_eq!(
            decoder_pipeline(caes, vec![mk_step("decode", "caesar", serde_json::json!({"shift": 5}))]),
            "Attack at dawn"
        );
        assert_eq!(
            decoder_pipeline("AbC-z".to_string(), vec![mk_step("encode", "atbash", serde_json::json!({}))]),
            "ZyX-a"
        );

        // Vigenere
        let vig = decoder_pipeline(
            "ATTACKATDAWN".to_string(),
            vec![mk_step("encode", "vigenere", serde_json::json!({"key": "LEMON"}))],
        );
        assert_eq!(vig, "LXFOPVEFRNHR");
        assert_eq!(
            decoder_pipeline(vig, vec![mk_step("decode", "vigenere", serde_json::json!({"key": "LEMON"}))]),
            "ATTACKATDAWN"
        );

        // Rail Fence (rails=3, offset=1)
        let rf = decoder_pipeline(
            "WEAREDISCOVEREDFLEEATONCE".to_string(),
            vec![mk_step("encode", "rail_fence", serde_json::json!({"rails": 3, "offset": 1}))],
        );
        assert_eq!(
            decoder_pipeline(rf, vec![mk_step("decode", "rail_fence", serde_json::json!({"rails": 3, "offset": 1}))]),
            "WEAREDISCOVEREDFLEEATONCE"
        );
    }

    #[test]
    fn decoder_extended_hashes_checksums_pbkdf2_and_compression() {
        assert_eq!(
            decoder_pipeline("123456789".to_string(), vec![mk_step("hash", "crc32", serde_json::json!({}))]),
            "cbf43926"
        );
        assert_eq!(
            decoder_pipeline("Wikipedia".to_string(), vec![mk_step("hash", "adler32", serde_json::json!({}))]),
            "11e60398"
        );
        assert_eq!(
            decoder_pipeline("foobar".to_string(), vec![mk_step("hash", "fnv1a", serde_json::json!({"bits": "32"}))]),
            "bf9cf968"
        );
        assert_eq!(
            decoder_pipeline("foobar".to_string(), vec![mk_step("hash", "fnv1a", serde_json::json!({"bits": "64"}))]),
            "85944171f73967e8"
        );
        assert_eq!(
            decoder_pipeline(
                "password".to_string(),
                vec![mk_step(
                    "hash",
                    "pbkdf2",
                    serde_json::json!({"salt": "salt", "iterations": 2, "keyLen": 32})
                )]
            ),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        // Compression round-trips + auto-decode from Base64/Hex
        for alg in ["gzip", "zlib", "deflate", "brotli"] {
            let b64 = decoder_pipeline(
                "RustSuite compression pipeline test payload!".to_string(),
                vec![
                    mk_step("encode", "compression", serde_json::json!({"algorithm": alg})),
                    mk_step("encode", "base64", serde_json::json!({})),
                ],
            );
            // Direct decompress on Base64 string exercises auto-decode!
            let restored = decoder_pipeline(
                b64,
                vec![mk_step("decode", "compression", serde_json::json!({"algorithm": alg}))],
            );
            assert_eq!(restored, "RustSuite compression pipeline test payload!", "alg={}", alg);
        }
    }

    #[test]
    fn decoder_extended_web_networking_extractors_text_and_forensics() {
        // Defang / Refang
        let def = decoder_pipeline(
            "https://evil.example.com/login?ip=10.0.0.1".to_string(),
            vec![mk_step("encode", "defang_url", serde_json::json!({}))],
        );
        assert_eq!(def, "hxxps[://]evil[.]example[.]com/login?ip=10[.]0[.]0[.]1");
        assert_eq!(
            decoder_pipeline(def, vec![mk_step("decode", "defang_url", serde_json::json!({}))]),
            "https://evil.example.com/login?ip=10.0.0.1"
        );

        // IPv4 / CIDR
        let cidr_json: serde_json::Value = serde_json::from_str(&decoder_pipeline(
            "192.168.1.10/24".to_string(),
            vec![mk_step("format", "ip_convert", serde_json::json!({}))],
        ))
        .unwrap();
        assert_eq!(cidr_json["ipv4"], "192.168.1.10");
        assert_eq!(cidr_json["int32"], 3232235786u64);
        assert_eq!(cidr_json["hex"], "0xc0a8010a");
        assert_eq!(cidr_json["network"], "192.168.1.0");
        assert_eq!(cidr_json["broadcast"], "192.168.1.255");
        assert_eq!(cidr_json["mask"], "255.255.255.0");
        assert_eq!(cidr_json["hosts"], 254);

        // Basic Auth
        let auth = decoder_pipeline(
            "admin:secret".to_string(),
            vec![mk_step("encode", "basic_auth", serde_json::json!({}))],
        );
        assert_eq!(auth, "Authorization: Basic YWRtaW46c2VjcmV0");
        assert_eq!(
            decoder_pipeline(auth, vec![mk_step("decode", "basic_auth", serde_json::json!({}))]),
            "admin:secret"
        );

        // Parse URL & Parse Cookie
        let url_json: serde_json::Value = serde_json::from_str(&decoder_pipeline(
            "https://alice@api.example.com:8443/v1/items?tag=a&tag=b#sec".to_string(),
            vec![mk_step("format", "parse_url", serde_json::json!({}))],
        ))
        .unwrap();
        assert_eq!(url_json["scheme"], "https");
        assert_eq!(url_json["username"], "alice");
        assert_eq!(url_json["host"], "api.example.com");
        assert_eq!(url_json["port"], 8443);
        assert_eq!(url_json["path"], "/v1/items");
        assert_eq!(url_json["fragment"], "sec");

        let ck_json: serde_json::Value = serde_json::from_str(&decoder_pipeline(
            "Set-Cookie: sid=abc123; Path=/; HttpOnly; Secure; SameSite=Lax".to_string(),
            vec![mk_step("format", "parse_cookie", serde_json::json!({}))],
        ))
        .unwrap();
        assert_eq!(ck_json["name"], "sid");
        assert_eq!(ck_json["value"], "abc123");
        assert_eq!(ck_json["attributes"]["HttpOnly"], true);

        // Extractors
        let log_sample = "Visit https://a.example.org/x and https://a.example.org/x from 10.20.30.40 or 2001:db8::1 mail sec@example.org at 12:34:56";
        assert_eq!(
            decoder_pipeline(log_sample.to_string(), vec![mk_step("extract", "extract_urls", serde_json::json!({}))]),
            "https://a.example.org/x"
        );
        assert_eq!(
            decoder_pipeline(log_sample.to_string(), vec![mk_step("extract", "extract_ips", serde_json::json!({}))]),
            "10.20.30.40\n2001:db8::1"
        );
        assert_eq!(
            decoder_pipeline(log_sample.to_string(), vec![mk_step("extract", "extract_emails", serde_json::json!({}))]),
            "sec@example.org"
        );
        assert_eq!(
            decoder_pipeline(log_sample.to_string(), vec![mk_step("extract", "extract_domains", serde_json::json!({}))]),
            "a.example.org\nexample.org"
        );
        assert_eq!(
            decoder_pipeline(
                "user=alice; user=bob; user=alice".to_string(),
                vec![mk_step(
                    "extract",
                    "regex_extract",
                    serde_json::json!({"pattern": "user=([a-z]+)", "unique": true})
                )]
            ),
            "alice\nbob"
        );

        // JSON Path & Text transforms
        let json_sample = r#"{"data":{"items":[{"token":"tok_99"},{"token":"tok_42"}]}}"#;
        assert_eq!(
            decoder_pipeline(
                json_sample.to_string(),
                vec![mk_step("format", "json_path", serde_json::json!({"path": "$.data.items[0].token"}))]
            ),
            "tok_99"
        );
        assert_eq!(
            decoder_pipeline(
                "helloWorldTest".to_string(),
                vec![mk_step("transform", "case_transform", serde_json::json!({"mode": "snake"}))]
            ),
            "hello_world_test"
        );
        assert_eq!(
            decoder_pipeline(
                "a,b,c".to_string(),
                vec![mk_step(
                    "transform",
                    "split_join",
                    serde_json::json!({"splitDelim": ",", "joinDelim": "\\n"})
                )]
            ),
            "a\nb\nc"
        );
        assert_eq!(
            decoder_pipeline(
                "z\na\nz\nb".to_string(),
                vec![mk_step("transform", "sort_unique", serde_json::json!({"mode": "dedupe"}))]
            ),
            "z\na\nb"
        );
        assert_eq!(
            decoder_pipeline(
                "abcdef".to_string(),
                vec![mk_step("transform", "slice", serde_json::json!({"start": 1, "length": 3, "unit": "chars"}))]
            ),
            "bcd"
        );
        assert_eq!(
            decoder_pipeline(
                "zz".to_string(),
                vec![mk_step(
                    "format",
                    "number_base",
                    serde_json::json!({"fromRadix": 36, "toRadix": 10})
                )]
            ),
            "1295"
        );

        // File Magic (auto-decodes Hex PNG header and Base64 PDF header) & Byte Frequency
        let png_magic = decoder_pipeline(
            "89504e470d0a1a0a0000000d49484452".to_string(),
            vec![mk_step("forensics", "file_magic", serde_json::json!({}))],
        );
        assert!(png_magic.contains("PNG image (image/png)"), "png={}", png_magic);
        assert!(png_magic.contains("Auto-decoded from Hex"));

        let pdf_magic = decoder_pipeline(
            "JVBERi0xLjcg".to_string(),
            vec![mk_step("forensics", "file_magic", serde_json::json!({}))],
        );
        assert!(pdf_magic.contains("PDF document (v1.7)"), "pdf={}", pdf_magic);

        let freq = decoder_pipeline(
            "aaabbc".to_string(),
            vec![mk_step("forensics", "byte_frequency", serde_json::json!({}))],
        );
        assert!(freq.contains("0x61 'a': 3 (50.0%)"), "freq={}", freq);
    }

    #[test]
    fn decoder_extended_analyzer_detects_new_formats() {
        assert!(decoder_analyze("JBSWY3DPEBLW64TMMQ======".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Base32"));
        assert!(decoder_analyze("JxF12TrwUP45BMd".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Base58"));
        assert!(decoder_analyze("01001000 01101001".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Binary"));
        assert!(decoder_analyze("... --- ...".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Morse"));
        assert!(decoder_analyze("xn--bj0bj06e.kr".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Punycode"));
        assert!(decoder_analyze("hxxps[://]evil[.]example[.]com".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Defanged URL"));
        assert!(decoder_analyze("Authorization: Basic YWRtaW46c2VjcmV0".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "Basic Auth"));
        assert!(decoder_analyze("89504e470d0a1a0a0000000d".to_string())
            .recognized_encoding
            .iter()
            .any(|s| s == "File Magic"));
    }

    #[test]
    fn browser_noise_host_matching_and_no_false_positives() {
        let defaults = default_browser_noise_hosts();
        // Should suppress Chromium, Firefox, Safari, Edge, OCSP/CRL background noise
        for noisy in [
            "update.googleapis.com",
            "optimizationguide-pa.googleapis.com",
            "content-autofill.googleapis.com",
            "clients2.google.com",
            "clientservices.googleapis.com",
            "safebrowsing.googleapis.com",
            "edgedl.me.gvt1.com",
            "beacons.gcp.gvt2.com",
            "mtalk.google.com",
            "connectivitycheck.gstatic.com",
            "ocsp.digicert.com",
            "crl3.digicert.com",
            "ocsp.pki.goog",
            "detectportal.firefox.com",
            "captive.apple.com",
            "config.edge.skype.com",
        ] {
            assert!(
                is_noise_host_match(&defaults, noisy, 443),
                "expected noise host to match: {}",
                noisy
            );
        }
        // Must NEVER suppress real target web apps, OAuth, APIs, CDNs, or loopback
        for legitimate in [
            "accounts.google.com",
            "www.google.com",
            "oauth2.googleapis.com",
            "fonts.googleapis.com",
            "maps.googleapis.com",
            "api.openbank.test",
            "localhost",
            "127.0.0.1",
            "example.com",
        ] {
            assert!(
                !is_noise_host_match(&defaults, legitimate, 443),
                "legitimate host must not be suppressed: {}",
                legitimate
            );
        }
    }

    #[test]
    fn chromium_proxy_bypass_list_keeps_loopback_and_appends_noise() {
        let hosts = vec![
            "update.googleapis.com".to_string(),
            "*.gvt1.com".to_string(),
            "https://ocsp.digicert.com/path".to_string(),
        ];
        let enabled_list = build_chromium_proxy_bypass_list(true, &hosts);
        assert!(enabled_list.starts_with("<-loopback>;"));
        assert!(enabled_list.contains("update.googleapis.com"));
        assert!(enabled_list.contains("*.gvt1.com"));
        assert!(enabled_list.contains("ocsp.digicert.com"));

        let disabled_list = build_chromium_proxy_bypass_list(false, &hosts);
        assert_eq!(disabled_list, "<-loopback>");
    }

    #[test]
    fn chromium_preferences_seeding_preserves_existing_keys() {
        let tmp = project::unique_test_temp_dir("rust-suite-prefs-test");
        let def = tmp.join("Default");
        fs::create_dir_all(&def).unwrap();
        let prefs_file = def.join("Preferences");
        fs::write(
            &prefs_file,
            r#"{"custom_user_key":"keep-me","browser":{"window_placement":{"left":42}}}"#,
        )
        .unwrap();

        seed_chromium_clean_preferences(&tmp);

        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&prefs_file).unwrap()).unwrap();
        assert_eq!(after["custom_user_key"], "keep-me");
        assert_eq!(after["browser"]["window_placement"]["left"], 42);
        assert_eq!(after["safebrowsing"]["enabled"], false);
        assert_eq!(after["search"]["suggest_enabled"], false);
        assert_eq!(after["autofill"]["enabled"], false);
        assert_eq!(after["optimization_guide"]["hints_fetcher_enabled"], false);
        assert_eq!(after["signin"]["allowed"], false);
        assert_eq!(after["account_consistency"], 0);
        assert_eq!(after["credentials_enable_autosignin"], false);
        assert_eq!(after["profile"]["exit_type"], "Normal");
        assert_eq!(after["profile"]["exited_cleanly"], true);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn chromium_stealth_and_guest_launch_flags_suppress_signin_and_avoid_bot_tells() {
        let profile = PathBuf::from("/tmp/rust-suite-flag-test");
        let stealth_args = build_chromium_launch_args(&ChromiumLaunchOptions {
            profile: &profile,
            port: 8081,
            spki: "TESTSPKI==",
            bypass_list: "<-loopback>",
            suppress_noise: true,
            relax_security: false,
            stealth_mode: true,
            guest_mode: false,
            cdp_port: Some(9222),
        });
        assert!(stealth_args.contains(&"--remote-debugging-port=9222".to_string()));
        assert!(stealth_args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(!stealth_args.iter().any(|a| a.starts_with("--remote-allow-origins")));
        assert!(stealth_args.contains(&"--ignore-certificate-errors-spki-list=TESTSPKI==".to_string()));
        assert!(stealth_args.contains(&"--hide-crash-restore-bubble".to_string()));
        assert!(stealth_args.contains(&"--disable-signin-promo".to_string()));
        assert!(stealth_args.contains(&"--disable-signin-scoped-device-id".to_string()));
        assert!(!stealth_args.contains(&"--ignore-certificate-errors".to_string()));
        assert!(!stealth_args.contains(&"--deny-permission-prompts".to_string()));
        assert!(!stealth_args.contains(&"--disable-extensions".to_string()));
        assert!(!stealth_args.contains(&"--enable-automation".to_string()));
        assert!(!stealth_args.contains(&"--guest".to_string()));
        let features = stealth_args
            .iter()
            .find(|a| a.starts_with("--disable-features="))
            .expect("missing --disable-features");
        assert!(features.contains("AccountConsistency"));
        assert!(features.contains("FedCm"));
        assert!(features.contains("UnoDesktop"));
        assert!(features.contains("SignInProfileCreation"));

        let guest_relax_args = build_chromium_launch_args(&ChromiumLaunchOptions {
            profile: &profile,
            port: 8081,
            spki: "TESTSPKI==",
            bypass_list: "<-loopback>",
            suppress_noise: true,
            relax_security: true,
            stealth_mode: false,
            guest_mode: true,
            cdp_port: None,
        });
        assert!(!guest_relax_args.iter().any(|a| a.starts_with("--remote-debugging-port")));
        assert!(guest_relax_args.contains(&"--guest".to_string()));
        assert!(guest_relax_args.contains(&"--disable-web-security".to_string()));
        assert!(guest_relax_args.contains(&"--ignore-certificate-errors".to_string()));
        assert!(guest_relax_args.contains(&"--deny-permission-prompts".to_string()));

        assert_eq!(
            EmbeddedBrowser::classify_browser_path("/Applications/Ungoogled Chromium.app/Contents/MacOS/Chromium"),
            ("ungoogled", "Ungoogled Chromium", true)
        );
        assert_eq!(
            EmbeddedBrowser::classify_browser_path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            ("chromium", "Chromium / Ungoogled", true)
        );
        assert_eq!(
            EmbeddedBrowser::classify_browser_path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("chrome", "Google Chrome", false)
        );
    }

    #[test]
    fn opentype_name_and_fixed_pitch_parser_extracts_family_names() {
        fn build_minimal_ttf(family: &str, fixed_pitch: bool) -> Vec<u8> {
            let utf16_bytes: Vec<u8> = family
                .encode_utf16()
                .flat_map(|u| u.to_be_bytes())
                .collect();
            // Name table: 6-byte header + 12-byte record + utf16 payload
            let mut name_table = Vec::new();
            name_table.extend_from_slice(&0u16.to_be_bytes()); // format
            name_table.extend_from_slice(&1u16.to_be_bytes()); // count
            name_table.extend_from_slice(&18u16.to_be_bytes()); // stringOffset
            name_table.extend_from_slice(&3u16.to_be_bytes()); // platformID=3 (Windows)
            name_table.extend_from_slice(&1u16.to_be_bytes()); // encodingID=1 (Unicode BMP)
            name_table.extend_from_slice(&0x0409u16.to_be_bytes()); // langID=en-US
            name_table.extend_from_slice(&1u16.to_be_bytes()); // nameID=1 (Font Family)
            name_table.extend_from_slice(&(utf16_bytes.len() as u16).to_be_bytes());
            name_table.extend_from_slice(&0u16.to_be_bytes()); // offset
            name_table.extend_from_slice(&utf16_bytes);

            // Post table: 16 bytes with isFixedPitch at offset 12
            let mut post_table = vec![0u8; 16];
            if fixed_pitch {
                post_table[12..16].copy_from_slice(&1u32.to_be_bytes());
            }

            let name_off: u32 = 12 + 2 * 16;
            let post_off: u32 = name_off + name_table.len() as u32;
            let mut ttf = Vec::new();
            ttf.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // TrueType sfntVersion
            ttf.extend_from_slice(&2u16.to_be_bytes()); // numTables
            ttf.extend_from_slice(&[0u8; 6]); // searchRange/entrySelector/rangeShift
            // name record
            ttf.extend_from_slice(b"name");
            ttf.extend_from_slice(&0u32.to_be_bytes());
            ttf.extend_from_slice(&name_off.to_be_bytes());
            ttf.extend_from_slice(&(name_table.len() as u32).to_be_bytes());
            // post record
            ttf.extend_from_slice(b"post");
            ttf.extend_from_slice(&0u32.to_be_bytes());
            ttf.extend_from_slice(&post_off.to_be_bytes());
            ttf.extend_from_slice(&(post_table.len() as u32).to_be_bytes());
            ttf.extend_from_slice(&name_table);
            ttf.extend_from_slice(&post_table);
            ttf
        }

        let tmp = project::unique_test_temp_dir("rust-suite-font-test");
        fs::create_dir_all(&tmp).unwrap();
        let malgun = tmp.join("malgun.ttf");
        let cascadia = tmp.join("CascadiaMono.ttf");
        fs::write(&malgun, build_minimal_ttf("Malgun Gothic", false)).unwrap();
        fs::write(&cascadia, build_minimal_ttf("Cascadia Mono", true)).unwrap();

        assert_eq!(
            extract_font_families(&malgun),
            vec![("Malgun Gothic".to_string(), false)]
        );
        assert_eq!(
            extract_font_families(&cascadia),
            vec![("Cascadia Mono".to_string(), true)]
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn large_25mb_js_preview_cap_is_fast_and_utf8_safe() {
        let header = b"HTTP/2 200 OK\r\ncontent-type: application/javascript; charset=utf-8\r\ncontent-length: 25359100\r\n\r\n";
        let chunk = b"var app=\"\xec\x87\xbc\xed\x95\x91\xeb\xb8\x94\xeb\xa1\x9d_bundle_chunk_0123456789\",n=42;";
        let mut raw = Vec::with_capacity(header.len() + 25_359_100);
        raw.extend_from_slice(header);
        while raw.len() < header.len() + 25_359_100 {
            let rem = header.len() + 25_359_100 - raw.len();
            raw.extend_from_slice(&chunk[..rem.min(chunk.len())]);
        }
        assert_eq!(raw.len(), header.len() + 25_359_100);

        let t0 = std::time::Instant::now();
        let (slice, truncated) = slice_bytes_for_preview(&raw, HTTP_DTO_PREVIEW_MAX_BYTES);
        let (decoded, charset) = decode_http_bytes_explicit(slice, "auto");
        let elapsed = t0.elapsed();

        assert!(truncated);
        assert!(slice.len() <= HTTP_DTO_PREVIEW_MAX_BYTES);
        assert!(std::str::from_utf8(slice).is_ok());
        assert!(decoded.starts_with("HTTP/2 200 OK"));
        assert!(decoded.contains("쇼핑블록"));
        assert_eq!(charset.to_ascii_uppercase(), "UTF-8");
        assert!(
            elapsed.as_millis() < 1500,
            "25.3MB preview slice + decode took too long: {:?}",
            elapsed
        );
    }

    #[test]
    fn load_initial_tls_passthrough_does_not_promote_merged_runtime_hosts_into_user_rules() {
        rustsuite_core::core::settings::Settings::enable_test_store();
        let ctx = SuiteContext::new_isolated();
        let settings = ctx.settings();
        settings.remove("proxy.tls.passthrough.rules.json");
        settings.set("mcp.config.json", r#"{"bypassLlmApis":false}"#);
        settings.set(BROWSER_NOISE_HOSTS_KEY, "update.googleapis.com");
        TlsPassThrough::set_entries(
            &settings,
            &[
                "update.googleapis.com".to_string(),
                "daily-cloudcode-pa.googleapis.com".to_string(),
                "kr1.chat.si.riotgames.com".to_string(),
            ],
        );

        let (rules, _) = load_initial_tls_passthrough(&ctx);
        assert!(
            rules.is_empty(),
            "merged runtime proxy.tls.passthrough hosts must never be promoted into permanent user rules, got {:?}",
            rules
        );
        assert_eq!(settings.get("proxy.tls.passthrough.rules.json", ""), "[]");
    }

    #[test]
    fn strip_poisoned_builtin_passthrough_rules_heals_bulk_dump_but_preserves_manual_rules() {
        // Explicit user-authored rule for an LLM host must stay untouched when not a bulk dump.
        let manual = vec![TlsPassthroughRuleDto {
            id: "u1".to_string(),
            enabled: true,
            host: "api.openai.com".to_string(),
            port: String::new(),
            comment: String::new(),
        }];
        let (kept, changed) = strip_poisoned_builtin_passthrough_rules(manual.clone());
        assert!(!changed);
        assert_eq!(kept.len(), 1);

        // Bulk dump containing >=5 noise + >=5 LLM built-ins is healed while preserving custom hosts.
        let mut poisoned: Vec<TlsPassthroughRuleDto> = default_browser_noise_hosts()
            .into_iter()
            .take(8)
            .chain(
                TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS
                    .iter()
                    .take(8)
                    .map(|s| (*s).to_string()),
            )
            .enumerate()
            .map(|(i, h)| TlsPassthroughRuleDto {
                id: format!("tls-pt-{}", i + 1),
                enabled: true,
                host: h,
                port: String::new(),
                comment: String::new(),
            })
            .collect();
        poisoned.push(TlsPassthroughRuleDto {
            id: "custom-1".to_string(),
            enabled: true,
            host: "corp-pinned.internal".to_string(),
            port: String::new(),
            comment: String::new(),
        });
        let (healed, healed_changed) = strip_poisoned_builtin_passthrough_rules(poisoned);
        assert!(healed_changed);
        assert_eq!(healed.len(), 1);
        assert_eq!(healed[0].host, "corp-pinned.internal");
    }
}
