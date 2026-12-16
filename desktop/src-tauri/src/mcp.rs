use super::*;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};

use rustsuite_core::core::private_files::PrivateFiles;

const MCP_CONFIG_KEY: &str = "mcp.config.json";
const MCP_SERVER_NAME: &str = "rust-suite-mcp";
const MCP_SERVER_VERSION: &str = "0.2.1";
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_MCP_LOGS: usize = 500;
const MAX_CONCURRENT_MCP_CONNS: usize = 64;

fn default_profile_string() -> String {
    "full".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConfigDto {
    pub host: String,
    pub port: u16,
    pub auto_start: bool,
    pub require_auth: bool,
    pub auth_token: String,
    pub read_only: bool,
    pub max_body_bytes: usize,
    pub disabled_tools: Vec<String>,
    #[serde(default)]
    pub seeded_disabled_defaults: Vec<String>,
    #[serde(default = "default_profile_string")]
    pub default_profile: String,
    #[serde(default = "default_true")]
    pub bypass_llm_apis: bool,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    #[serde(default)]
    pub enforce_scope_for_active: bool,
    #[serde(default)]
    pub agent_proxy_enabled: bool,
}

const DEFAULT_DISABLED_MCP_TOOLS: &[&str] = &["browser_eval_js"];

impl Default for McpConfigDto {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 9877,
            auto_start: false,
            require_auth: false,
            auth_token: generate_auth_token(),
            read_only: false,
            max_body_bytes: 16_384,
            disabled_tools: DEFAULT_DISABLED_MCP_TOOLS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            seeded_disabled_defaults: DEFAULT_DISABLED_MCP_TOOLS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            default_profile: default_profile_string(),
            bypass_llm_apis: true,
            redact_secrets: true,
            enforce_scope_for_active: false,
            agent_proxy_enabled: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolInfoDto {
    pub name: String,
    pub risk: String, // "read" | "write" | "active"
    pub description: String,
    pub enabled: bool,
    pub blocked_by_read_only: bool,
    pub call_count: u64,
    pub input_schema: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpLogEntryDto {
    pub id: u64,
    pub time: String,
    pub transport: String, // "http" | "sse" | "local"
    pub method: String,
    pub tool_name: Option<String>,
    pub status: String, // "ok" | "blocked" | "error"
    pub duration_ms: u64,
    pub summary: String,
    pub request_json: String,
    pub response_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpStatusDto {
    pub running: bool,
    pub bound_address: String,
    pub endpoint_url: String,
    pub sse_url: String,
    pub protocol_version: String,
    pub server_name: String,
    pub server_version: String,
    pub total_calls: u64,
    pub active_sse_sessions: usize,
    pub last_error: Option<String>,
    pub config: McpConfigDto,
    pub tools: Vec<McpToolInfoDto>,
    pub proxy_url: Option<String>,
    pub socks5_url: Option<String>,
    pub ca_pem_path: String,
    pub ca_bundle_path: String,
    pub ca_spki: String,
    pub proxy_env_path: String,
    pub runtime_json_path: String,
    pub system_proxy_enabled: bool,
    pub system_proxy_supported: bool,
    pub system_proxy_error: Option<String>,
    pub ca_trusted_in_os: bool,
    pub os_ca_trust_supported: bool,
    pub auto_bypassed_hosts: Vec<String>,
    pub llm_bypass_hosts: Vec<String>,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MacProxyBackup {
    service: String,
    web_enabled: bool,
    web_server: String,
    web_port: String,
    secure_enabled: bool,
    secure_server: String,
    secure_port: String,
    bypass_domains: Vec<String>,
}

#[cfg(target_os = "windows")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WinProxyBackup {
    proxy_enable: Option<String>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSystemProxyBackup {
    pid: u32,
    proxy_port: i32,
    #[cfg(target_os = "macos")]
    #[serde(default)]
    mac_backups: Vec<MacProxyBackup>,
    #[cfg(target_os = "windows")]
    #[serde(default)]
    win_backup: Option<WinProxyBackup>,
}

#[derive(Default)]
struct SystemProxyState {
    enabled: bool,
    last_error: Option<String>,
    #[cfg(target_os = "macos")]
    mac_backups: Vec<MacProxyBackup>,
    #[cfg(target_os = "windows")]
    win_backup: Option<WinProxyBackup>,
}

struct RunningHandle {
    stop_flag: Arc<AtomicBool>,
    bound_addr: String,
    join: Option<thread::JoinHandle<()>>,
}

pub struct McpManager {
    pub(crate) config: RwLock<McpConfigDto>,
    running: Mutex<Option<RunningHandle>>,
    sse_sessions: Mutex<HashMap<String, Sender<String>>>,
    logs: Mutex<Vec<McpLogEntryDto>>,
    log_seq: AtomicU64,
    total_calls: AtomicU64,
    tool_counts: Mutex<HashMap<String, u64>>,
    last_error: RwLock<Option<String>>,
    app_handle: RwLock<Option<AppHandle>>,
    active_conns: Arc<AtomicUsize>,
    system_proxy: Mutex<SystemProxyState>,
    ca_trusted_in_os: AtomicBool,
    cleanup_done: AtomicBool,
}

impl McpManager {
    pub fn new(initial_config: McpConfigDto) -> Self {
        Self {
            config: RwLock::new(initial_config),
            running: Mutex::new(None),
            sse_sessions: Mutex::new(HashMap::new()),
            logs: Mutex::new(Vec::new()),
            log_seq: AtomicU64::new(1),
            total_calls: AtomicU64::new(0),
            tool_counts: Mutex::new(HashMap::new()),
            last_error: RwLock::new(None),
            app_handle: RwLock::new(None),
            active_conns: Arc::new(AtomicUsize::new(0)),
            system_proxy: Mutex::new(SystemProxyState::default()),
            ca_trusted_in_os: AtomicBool::new(false),
            cleanup_done: AtomicBool::new(false),
        }
    }

    pub fn bind_app(&self, app: AppHandle) {
        *self.app_handle.write().unwrap() = Some(app);
    }

    pub fn emit_event<S: Serialize + Clone>(&self, event: &str, payload: S) {
        if let Some(app) = self.app_handle.read().unwrap().as_ref() {
            let _ = app.emit(event, payload);
        }
    }
}

pub fn load_initial_mcp_config(ctx: &SuiteContext) -> McpConfigDto {
    let raw = ctx.settings().get(MCP_CONFIG_KEY, "");
    if raw.trim().is_empty() {
        return McpConfigDto::default();
    }
    let mut cfg: McpConfigDto = serde_json::from_str(&raw).unwrap_or_default();
    if cfg.host.trim().is_empty() {
        cfg.host = "127.0.0.1".to_string();
    }
    if cfg.port == 0 {
        cfg.port = 9877;
    }
    if cfg.auth_token.trim().is_empty() {
        cfg.auth_token = generate_auth_token();
    }
    if cfg.max_body_bytes < 1024 {
        cfg.max_body_bytes = 16_384;
    }
    cfg.default_profile = normalize_profile(&cfg.default_profile).to_string();
    let mut migrated = false;
    for tool in DEFAULT_DISABLED_MCP_TOOLS {
        if !cfg.seeded_disabled_defaults.iter().any(|s| s == tool) {
            cfg.seeded_disabled_defaults.push((*tool).to_string());
            if !cfg.disabled_tools.iter().any(|s| s == tool) {
                cfg.disabled_tools.push((*tool).to_string());
            }
            migrated = true;
        }
    }
    if migrated {
        if let Ok(json) = serde_json::to_string(&cfg) {
            ctx.settings().set(MCP_CONFIG_KEY, &json);
        }
    }
    cfg
}

fn persist_mcp_config(state: &AppState, cfg: &McpConfigDto) {
    if let Ok(json) = serde_json::to_string(cfg) {
        state.ctx.settings().set(MCP_CONFIG_KEY, &json);
    }
}

pub fn generate_auth_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(6 + bytes.len() * 2);
    out.push_str("rsmcp_");
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn clock_now() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

struct ToolSpec {
    name: &'static str,
    risk: &'static str,
    description: &'static str,
    input_schema: serde_json::Value,
}

fn tool_catalog() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "get_proxy_status",
            risk: "read",
            description: "Return live Rust Suite proxy listener address, intercept state, history counts, and active .rsuite project session info.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "list_proxy_history",
            risk: "read",
            description: "List captured HTTP requests and responses with optional filters (host, method, status range, search substring, in_scope_only, after_id delta cursor, limit, offset).",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Filter by host substring (case-insensitive)." },
                    "method": { "type": "string", "description": "Filter by HTTP method (e.g. GET, POST)." },
                    "status_min": { "type": "integer", "description": "Minimum HTTP status code." },
                    "status_max": { "type": "integer", "description": "Maximum HTTP status code." },
                    "search": { "type": "string", "description": "Substring to match in URL, request, response, or notes." },
                    "in_scope_only": { "type": "boolean", "description": "Only return entries matching Target scope." },
                    "after_id": { "type": "integer", "description": "Only return entries with id > after_id (delta cursor for low-token polling)." },
                    "limit": { "type": "integer", "description": "Max entries to return (default 50, max 200)." },
                    "offset": { "type": "integer", "description": "Pagination offset (default 0)." }
                }
            }),
        },
        ToolSpec {
            name: "get_http_message",
            risk: "read",
            description: "Fetch full raw HTTP request and response headers/body, metadata, notes, and highlight color for a specific history entry id.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "integer", "description": "History entry ID from list_proxy_history." },
                    "max_body_bytes": { "type": "integer", "description": "Optional max bytes per message (defaults to server limit)." }
                }
            }),
        },
        ToolSpec {
            name: "search_http_traffic",
            risk: "read",
            description: "Search across all captured HTTP requests and responses using plain text or regex and return matching entry IDs with line snippets.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string", "description": "Search text or regular expression." },
                    "regex": { "type": "boolean", "description": "Treat query as regex (default false)." },
                    "case_sensitive": { "type": "boolean", "description": "Case-sensitive match (default false)." },
                    "limit": { "type": "integer", "description": "Max matching entries (default 30)." }
                }
            }),
        },
        ToolSpec {
            name: "get_site_map",
            risk: "read",
            description: "Return aggregated Target site map grouped by host with discovered paths, HTTP methods, status codes, and scope status.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "in_scope_only": { "type": "boolean", "description": "Only include hosts/paths in Target scope." }
                }
            }),
        },
        ToolSpec {
            name: "list_scope_rules",
            risk: "read",
            description: "List current Target scope include and exclude rules.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "list_ws_history",
            risk: "read",
            description: "List captured WebSocket frames with optional host, direction, and payload substring filters.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "direction": { "type": "string", "description": "To server or To client." },
                    "search": { "type": "string" },
                    "limit": { "type": "integer", "description": "Max frames (default 50)." }
                }
            }),
        },
        ToolSpec {
            name: "list_organizer_items",
            risk: "read",
            description: "List saved Organizer collections and bookmarked HTTP items with statuses and analyst notes.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "collection": { "type": "string", "description": "Optional collection name filter." }
                }
            }),
        },
        ToolSpec {
            name: "list_issues",
            risk: "read",
            description: "List recorded security issues and findings in the current session.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "decoder_transform",
            risk: "read",
            description: "Transform data using Rust Suite's built-in multi-operation Decoder engine (e.g. from_base64, to_base64, url_decode, url_encode, html_decode, from_hex, to_hex, jwt_decode, sha256, md5, gzip_decompress).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["input", "op"],
                "properties": {
                    "input": { "type": "string", "description": "Input text to transform." },
                    "op": { "type": "string", "description": "Operation name (e.g. from_base64, to_base64, url_decode, jwt_decode, sha256, from_hex, to_hex)." },
                    "kind": { "type": "string", "description": "Optional mode hint: decode | encode | hash (default decode)." },
                    "params": { "type": "object", "description": "Optional operation-specific parameters." }
                }
            }),
        },
        ToolSpec {
            name: "decoder_smart_decode",
            risk: "read",
            description: "Automatically detect and recursively decode multi-layer encodings (Base64, URL, Hex, HTML, Unicode, Base32/58/85, Gzip, JWT) using Rust Suite's Smart Decode engine.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["input"],
                "properties": {
                    "input": { "type": "string", "description": "Encoded text to auto-detect and decode." }
                }
            }),
        },
        ToolSpec {
            name: "decoder_recipe",
            risk: "read",
            description: "Execute a multi-step Decoder recipe pipeline in order (e.g. url_decode -> from_base64 -> gzip_decompress).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["input", "steps"],
                "properties": {
                    "input": { "type": "string", "description": "Initial input text." },
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["op"],
                            "properties": {
                                "op": { "type": "string" },
                                "kind": { "type": "string" },
                                "params": { "type": "object" }
                            }
                        }
                    }
                }
            }),
        },
        ToolSpec {
            name: "decoder_analyze",
            risk: "read",
            description: "Analyze arbitrary text/bytes for likely encodings, hash types, JWT structure, magic bytes, and Shannon entropy.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["input"],
                "properties": {
                    "input": { "type": "string", "description": "Text or hex payload to analyze." }
                }
            }),
        },
        ToolSpec {
            name: "update_entry_note",
            risk: "write",
            description: "Annotate or clear a Proxy/Target history entry note and/or highlight color (red, orange, yellow, green, cyan, blue, pink, magenta, gray). Pass empty string or clear=true to remove.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "integer", "description": "History entry ID." },
                    "notes": { "type": "string", "description": "Analyst note text, or empty string to clear the note." },
                    "highlight": { "type": "string", "description": "Optional highlight color name, or empty string to clear." },
                    "clear": { "type": "boolean", "description": "Set true to clear both note and highlight on this entry." }
                }
            }),
        },
        ToolSpec {
            name: "add_organizer_item",
            risk: "write",
            description: "Bookmark an HTTP exchange (by history entry id or raw request/response) into an Organizer collection with notes.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "entry_id": { "type": "integer", "description": "Optional history entry ID to copy from." },
                    "collection": { "type": "string", "description": "Target collection (default Inbox)." },
                    "status": { "type": "string", "description": "New | In progress | Postponed | Done | Ignored." },
                    "notes": { "type": "string", "description": "Notes to store on the Organizer item." },
                    "host": { "type": "string", "description": "Host URL if not using entry_id." },
                    "request_raw": { "type": "string" },
                    "response_raw": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "delete_organizer_item",
            risk: "write",
            description: "Delete a single Organizer item by id, or delete all items in a specific collection (optionally removing the empty collection).",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "Organizer item ID to delete." },
                    "collection": { "type": "string", "description": "Optional collection name to wipe all items from (used when id is omitted)." },
                    "remove_empty_collection": { "type": "boolean", "description": "When deleting by collection (other than Inbox), also remove the empty collection tab (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "set_scope_rules",
            risk: "write",
            description: "Replace or append Target scope include/exclude URL prefix rules.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["rules"],
                "properties": {
                    "append": { "type": "boolean", "description": "Append to existing rules instead of replacing (default true)." },
                    "rules": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["prefix"],
                            "properties": {
                                "kind": { "type": "string", "description": "include or exclude (default include)." },
                                "prefix": { "type": "string", "description": "URL prefix, e.g. https://api.example.com" },
                                "include_subdomains": { "type": "boolean", "description": "Include subdomains (default true)." },
                                "enabled": { "type": "boolean", "description": "Rule enabled (default true)." }
                            }
                        }
                    }
                }
            }),
        },
        ToolSpec {
            name: "send_to_repeater",
            risk: "write",
            description: "Open a new Repeater tab inside the live Rust Suite desktop UI populated with the given HTTP request.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["host", "raw_request"],
                "properties": {
                    "title": { "type": "string", "description": "Optional Repeater tab title." },
                    "host": { "type": "string", "description": "Target hostname." },
                    "port": { "type": "integer", "description": "Target port (default 443 for secure, 80 otherwise)." },
                    "secure": { "type": "boolean", "description": "Use HTTPS/TLS (default true)." },
                    "http2": { "type": "boolean", "description": "Use HTTP/2 (default false)." },
                    "raw_request": { "type": "string", "description": "Raw HTTP request message." }
                }
            }),
        },
        ToolSpec {
            name: "send_to_intruder",
            risk: "write",
            description: "Open a new Intruder tab inside the live Rust Suite desktop UI with a payload-marked request (§markers§).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["target", "marked_request"],
                "properties": {
                    "title": { "type": "string", "description": "Optional Intruder tab title." },
                    "target": { "type": "string", "description": "Target URL e.g. https://api.example.com:443." },
                    "attack_type": { "type": "string", "description": "Sniper | Battering ram | Pitchfork | Cluster bomb." },
                    "marked_request": { "type": "string", "description": "HTTP request with §payload§ markers." },
                    "payloads": { "type": "array", "items": { "type": "string" } }
                }
            }),
        },
        ToolSpec {
            name: "save_project",
            risk: "write",
            description: "Save the active .rsuite disk project file immediately.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "send_http_request",
            risk: "active",
            description: "Send a live HTTP/1.1 or HTTP/2 request through Rust Suite's HTTP engine, log the exchange to history, and return the response.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["host", "raw_request"],
                "properties": {
                    "host": { "type": "string", "description": "Target hostname (e.g. api.example.com)." },
                    "port": { "type": "integer", "description": "Target port (default 443 when secure=true, else 80)." },
                    "secure": { "type": "boolean", "description": "Use TLS/HTTPS (default true)." },
                    "http2": { "type": "boolean", "description": "Use HTTP/2 (default false)." },
                    "follow_redirects": { "type": "boolean", "description": "Follow 3xx redirects (default false)." },
                    "raw_request": { "type": "string", "description": "Raw HTTP request bytes/text." },
                    "max_body_bytes": { "type": "integer", "description": "Optional max bytes of response to return." }
                }
            }),
        },
        ToolSpec {
            name: "list_tcp_history",
            risk: "read",
            description: "List captured non-HTTP TCP/TLS/SOCKS5 packets (Raw binary, MQTT, gRPC, Protobuf) with optional target, protocol, direction, after_id cursor, and search filters.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Filter by target host:port substring." },
                    "protocol": { "type": "string", "description": "Filter by detected protocol: mqtt | grpc | protobuf | text | binary." },
                    "direction": { "type": "string", "description": "C->S or S->C." },
                    "search": { "type": "string", "description": "Substring to match in summary, text preview, or notes." },
                    "after_id": { "type": "integer", "description": "Only return packets with id > after_id (delta cursor)." },
                    "limit": { "type": "integer", "description": "Max packets to return (default 50, max 200)." }
                }
            }),
        },
        ToolSpec {
            name: "get_tcp_packet",
            risk: "read",
            description: "Fetch full parsed MQTT / gRPC / Protobuf structure, Hex dump, UTF-8 and EUC-KR previews, and raw Base64 for a captured TCP packet id.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "integer", "description": "TCP packet ID from list_tcp_history." }
                }
            }),
        },
        ToolSpec {
            name: "inspect_binary_payload",
            risk: "read",
            description: "Decode arbitrary Base64 or Hex bytes as MQTT, gRPC (5-byte framed), Protobuf wire-format, UTF-8, or EUC-KR.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["data"],
                "properties": {
                    "data": { "type": "string", "description": "Input bytes encoded as base64 or hex." },
                    "encoding": { "type": "string", "description": "base64 (default) or hex." },
                    "protocol_hint": { "type": "string", "description": "auto (default) | mqtt | grpc | protobuf | raw." }
                }
            }),
        },
        ToolSpec {
            name: "list_tcp_listeners",
            risk: "read",
            description: "List configured non-HTTP TCP/TLS port-forward and SOCKS5 listeners with live ports, TLS MITM mode, and packet counts.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "build_protocol_packet",
            risk: "read",
            description: "Build valid wire-format bytes (Base64 and Hex) for MQTT (connect/publish/subscribe) or Protobuf / 5-byte gRPC frames.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["protocol"],
                "properties": {
                    "protocol": { "type": "string", "description": "mqtt_publish | mqtt_connect | mqtt_subscribe | protobuf | grpc" },
                    "topic": { "type": "string" },
                    "payload": { "type": "string" },
                    "qos": { "type": "integer" },
                    "retain": { "type": "boolean" },
                    "packet_id": { "type": "integer" },
                    "client_id": { "type": "string" },
                    "username": { "type": "string" },
                    "password": { "type": "string" },
                    "fields": { "type": "array", "description": "ProtobufFieldEditDto array for protobuf/grpc." }
                }
            }),
        },
        ToolSpec {
            name: "tcp_send_packet",
            risk: "active",
            description: "Send a raw Hex, UTF-8, Base64, MQTT, or gRPC/Protobuf payload over TCP or TLS to host:port, log to TCP history, and return the parsed response.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["host", "port", "data"],
                "properties": {
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "tls": { "type": "boolean" },
                    "data": { "type": "string", "description": "Payload encoded per encoding parameter." },
                    "encoding": { "type": "string", "description": "base64 | hex | utf8 (default base64)." },
                    "protocol_hint": { "type": "string", "description": "auto | mqtt | grpc | protobuf | raw." },
                    "read_timeout_ms": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "get_tcp_codec",
            risk: "read",
            description: "Return the configured TCP auto-decrypt / re-encrypt codec for a specific listener_id (or all listener codec summaries + saved profiles).",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "listener_id": { "type": "integer", "description": "Optional TCP listener ID to inspect." }
                },
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "decrypt_tcp_payload",
            risk: "read",
            description: "Decrypt a captured TCP packet (by packet_id) or raw Base64/Hex bytes using either a listener's configured codec (listener_id) or an explicit algorithm (aes-gcm, aes-cbc, aes-ecb, aes-ctr, aes-cfb, xor, rc4, gzip, zlib, deflate, brotli) and inspect the decrypted plaintext.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "listener_id": { "type": "integer", "description": "Optional listener ID whose configured codec will be used." },
                    "packet_id": { "type": "integer", "description": "Captured TCP packet ID (optional if data is provided)." },
                    "data": { "type": "string", "description": "Raw ciphertext encoded as base64 or hex." },
                    "encoding": { "type": "string", "description": "base64 (default) or hex." },
                    "direction": { "type": "string", "description": "C->S (default) or S->C." },
                    "algorithm": { "type": "string", "description": "aes-gcm | aes-cbc | aes-ecb | aes-ctr | aes-cfb | xor | rc4 | gzip | zlib | deflate | brotli." },
                    "key": { "type": "string" },
                    "key_encoding": { "type": "string", "description": "utf8 (default) | hex | base64 | sha256 | pbkdf2." },
                    "iv": { "type": "string" },
                    "iv_encoding": { "type": "string", "description": "utf8 (default) | hex | base64." },
                    "iv_mode": { "type": "string", "description": "fixed (default) | prepend | append | offset." },
                    "padding": { "type": "string", "description": "pkcs7 (default) | zero | none." },
                    "skip_prefix_bytes": { "type": "integer" },
                    "skip_suffix_bytes": { "type": "integer" },
                    "base64_unwrap": { "type": "boolean" },
                    "apply_to_mqtt_payload": { "type": "boolean" },
                    "json_field_path": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "set_intercept",
            risk: "active",
            description: "Turn Proxy Intercept on or off in real time.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["enabled"],
                "properties": {
                    "enabled": { "type": "boolean", "description": "True to enable intercept, false to disable." }
                }
            }),
        },
        ToolSpec {
            name: "browser_status",
            risk: "read",
            description: "Return Rust Suite proxied Chromium status, loopback CDP readiness, proxy port, open tab count, and active tab metadata.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "browser_list_tabs",
            risk: "read",
            description: "List all open page tabs in Rust Suite's proxied Chromium browser with tab IDs, titles, URLs, and active state.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "browser_get_page_info",
            risk: "read",
            description: "Inspect the active (or specified) Chromium tab: URL, title, viewport dimensions, visible text excerpt, links, forms, input selectors, and buttons.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string", "description": "Optional target tab ID from browser_list_tabs (defaults to active tab)." },
                    "max_text_chars": { "type": "integer", "description": "Max visible text characters to return (default 4000, max 32768)." }
                }
            }),
        },
        ToolSpec {
            name: "browser_screenshot",
            risk: "read",
            description: "Capture a PNG or JPEG screenshot of the active (or specified) Chromium tab and return it as a native MCP image content block plus page metadata.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string", "description": "Optional target tab ID (defaults to active tab)." },
                    "format": { "type": "string", "description": "Image format: png (default) or jpeg." },
                    "quality": { "type": "integer", "description": "JPEG quality 20-100 (default 82, ignored for png)." },
                    "full_page": { "type": "boolean", "description": "Capture full scrollable page beyond viewport (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "browser_get_storage",
            risk: "read",
            description: "Read browser cookies (including HttpOnly, Secure, and SameSite flags via CDP), localStorage, and sessionStorage for the active or specified tab.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string", "description": "Optional target tab ID (defaults to active tab)." },
                    "all_cookies": { "type": "boolean", "description": "Return all cookies across all origins in the browser profile instead of only the current tab URL (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "browser_launch",
            risk: "write",
            description: "Launch Rust Suite's proxied Chromium browser with loopback CDP control enabled (or reuse the already running instance). All traffic routes automatically through Rust Suite Proxy.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Optional initial http://, https://, or about:blank URL to open." },
                    "relax_security": { "type": "boolean", "description": "Optional: relax browser web security / CORS checks (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "browser_manage_tabs",
            risk: "write",
            description: "Open a new tab (auto-recovering with a new window if all tabs were closed), activate or close a tab, or cleanly close the browser process.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "description": "Tab action: new | activate | close | close_browser." },
                    "tab_id": { "type": "string", "description": "Target tab ID (required for activate and close)." },
                    "url": { "type": "string", "description": "Optional initial http://, https://, or about:blank URL when action='new'." }
                }
            }),
        },
        ToolSpec {
            name: "browser_navigate",
            risk: "active",
            description: "Navigate a Chromium tab (goto, reload, back, forward) through Rust Suite Proxy and return page metadata along with newly captured Proxy HTTP history entries.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "Navigation action: goto (default) | reload | back | forward." },
                    "url": { "type": "string", "description": "Target http://, https://, or about:blank URL (required when action='goto')." },
                    "tab_id": { "type": "string", "description": "Optional target tab ID (defaults to active tab)." },
                    "wait_ms": { "type": "integer", "description": "Max milliseconds to wait for page load (default 8000, max 25000)." },
                    "wait_until": { "type": "string", "description": "Wait condition: load (default, with 3s tracker grace after DOMContentLoaded) | domcontentloaded | none." }
                }
            }),
        },
        ToolSpec {
            name: "browser_interact",
            risk: "active",
            description: "Interact with page elements in Chromium (click, fill, type, press, select, scroll, accept_dialog, dismiss_dialog) using real CDP input events, auto-tracking target=_blank new tabs and returning newly captured Proxy HTTP history entries.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "description": "Interaction action: click | fill | type | press | select | scroll | accept_dialog | dismiss_dialog." },
                    "tab_id": { "type": "string", "description": "Optional target tab ID (defaults to active tab)." },
                    "selector": { "type": "string", "description": "CSS selector for click, fill, type, press focus, select, or scroll-into-view." },
                    "text": { "type": "string", "description": "Visible button/link text fallback for click, or text value for fill/type/select." },
                    "value": { "type": "string", "description": "Value to insert for fill/type or option value/label for select." },
                    "key": { "type": "string", "description": "Key or modifier chord for press (e.g. Enter, Tab, Escape, Control+a, Meta+a, Shift+Enter)." },
                    "x": { "type": "number", "description": "Optional viewport X coordinate for click." },
                    "y": { "type": "number", "description": "Optional viewport Y coordinate for click." },
                    "delta_y": { "type": "number", "description": "Vertical scroll delta in pixels for scroll (default 600)." },
                    "submit": { "type": "boolean", "description": "Press Enter after fill/type to submit a form (default false)." },
                    "clear": { "type": "boolean", "description": "Override whether to clear input before inserting (default true for fill, false for type)." },
                    "prompt_text": { "type": "string", "description": "Optional text to submit when accepting a JavaScript prompt() dialog." }
                }
            }),
        },
        ToolSpec {
            name: "browser_eval_js",
            risk: "active",
            description: "Evaluate an arbitrary JavaScript expression inside a Chromium tab via CDP Runtime.evaluate. Disabled by default in MCP Permissions; enable explicitly when needed.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["expression"],
                "properties": {
                    "expression": { "type": "string", "description": "JavaScript expression to evaluate in page context." },
                    "tab_id": { "type": "string", "description": "Optional target tab ID (defaults to active tab)." },
                    "await_promise": { "type": "boolean", "description": "Await returned Promise before serializing result (default true)." }
                }
            }),
        },
        ToolSpec {
            name: "get_attack_surface_overview",
            risk: "read",
            description: "Return a compact, purely factual structural overview of the captured attack surface across HTTP, WebSocket, gRPC, MQTT, and TCP: hosts, detected tech stack, auth principals, normalized endpoints, parameter/trait summaries, cross-principal status diffs, passively discovered unvisited routes, and analyst/AI coverage.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Optional host substring filter (case-insensitive)." },
                    "in_scope_only": { "type": "boolean", "description": "Only include in-scope hosts and endpoints (default false)." },
                    "include_static": { "type": "boolean", "description": "Include static assets such as JS/CSS/images (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "query_attack_surface",
            risk: "read",
            description: "Query normalized canonical endpoints by structural attributes (host, protocol, category, trait, has_params_only, principal_id, unvisited_only, mutating_only, coverage_status, human_priority_only, search). Returns factual endpoint cards with parameter names/types and stable endpoint IDs for get_endpoint_dossier.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Filter by host substring." },
                    "protocol": { "type": "string", "enum": ["http", "ws", "grpc", "mqtt", "tcp"], "description": "Filter by protocol." },
                    "category": { "type": "string", "enum": ["core_api", "auth", "admin", "page", "realtime", "static", "third_party"], "description": "Filter by path/surface category." },
                    "trait": { "type": "string", "description": "Filter by factual structural trait (path_param, mutating, json_body, form_body, file_upload, graphql, sets_session, status_diff, encrypted_payload, server_error, cors_header, unvisited, cleartext)." },
                    "has_params_only": { "type": "boolean", "description": "Only return endpoints with observed parameters." },
                    "principal_id": { "type": "string", "description": "Filter to endpoints called by a specific auth principal ID." },
                    "coverage_status": { "type": "string", "enum": ["untested", "in_progress", "needs_review", "vulnerable", "safe", "ignored"], "description": "Filter by test coverage status." },
                    "in_scope_only": { "type": "boolean", "description": "Only return in-scope endpoints." },
                    "include_static": { "type": "boolean", "description": "Include static asset endpoints (default false)." },
                    "unvisited_only": { "type": "boolean", "description": "Only return passively discovered unvisited endpoints." },
                    "mutating_only": { "type": "boolean", "description": "Only return write/mutating methods (POST/PUT/PATCH/DELETE/mutations)." },
                    "human_priority_only": { "type": "boolean", "description": "Only return endpoints starred/focused by the analyst." },
                    "search": { "type": "string", "description": "Case-insensitive search across host, canonical path, params, traits, and notes." },
                    "limit": { "type": "integer", "description": "Max endpoints to return (default 40, max 200)." },
                    "offset": { "type": "integer", "description": "Pagination offset (default 0)." }
                }
            }),
        },
        ToolSpec {
            name: "get_endpoint_dossier",
            risk: "read",
            description: "Return the complete factual structural dossier for one canonical endpoint_id: host tech stack, observed raw paths & path-param samples, inferred input parameters (path/query/json/body/header/cookie/multipart/graphql/mqtt/protobuf), response JSON fields, observed status codes per principal, incoming/outgoing token & ID data flows, sibling endpoints, bounded request/response previews, and shared human/AI annotations.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["endpoint_id"],
                "properties": {
                    "endpoint_id": { "type": "string", "description": "Stable canonical endpoint ID (e.g. ep_a1b2c3d4e5f6) from get_attack_surface_overview or query_attack_surface." }
                }
            }),
        },
        ToolSpec {
            name: "get_auth_matrix",
            risk: "read",
            description: "Return the factual Principal x Canonical Endpoint status matrix and endpoints where different principals received different HTTP status classes.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Optional host substring filter." },
                    "in_scope_only": { "type": "boolean", "description": "Only include in-scope endpoints." },
                    "diffs_only": { "type": "boolean", "description": "Only return endpoints where principals received differing status classes." }
                }
            }),
        },
        ToolSpec {
            name: "get_data_flows",
            risk: "read",
            description: "Return tracked Producer -> Consumer token, cookie, CSRF, and entity-ID data flow edges across canonical endpoints.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "endpoint_id": { "type": "string", "description": "Optional endpoint ID to filter incoming/outgoing edges." },
                    "value_kind": { "type": "string", "enum": ["jwt", "cookie", "csrf", "entity_id", "token"], "description": "Filter by value kind." },
                    "limit": { "type": "integer", "description": "Max flows to return (default 100, max 200)." }
                }
            }),
        },
        ToolSpec {
            name: "annotate_attack_surface",
            risk: "write",
            description: "Record AI or analyst testing coverage, structured vulnerability hypotheses, notes, tags, focus priority, or custom principal labels directly onto the shared Attack Surface model. Changes appear live on the human analyst's visual Attack Surface Map.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "endpoint_id": { "type": "string", "description": "Canonical endpoint ID to annotate." },
                    "coverage_status": { "type": "string", "enum": ["untested", "in_progress", "needs_review", "vulnerable", "safe", "ignored"], "description": "Updated verification coverage status." },
                    "human_priority": { "type": "boolean", "description": "Optional star/focus flag." },
                    "notes": { "type": "string", "description": "Free-form analyst or AI notes." },
                    "add_tags": { "type": "array", "items": { "type": "string" }, "description": "Custom tags to add." },
                    "remove_tags": { "type": "array", "items": { "type": "string" }, "description": "Custom tags to remove." },
                    "hypothesis": {
                        "type": "object",
                        "description": "Add or update a structured security hypothesis on this endpoint.",
                        "required": ["title"],
                        "properties": {
                            "title": { "type": "string" },
                            "category": { "type": "string", "description": "e.g. IDOR, AuthZ, SSRF, Race, Injection, Logic, Crypto" },
                            "severity": { "type": "string", "enum": ["high", "medium", "low", "info"] },
                            "status": { "type": "string", "enum": ["open", "confirmed", "rejected"] },
                            "detail": { "type": "string" }
                        }
                    },
                    "principal_id": { "type": "string", "description": "Optional principal ID to rename with principal_label." },
                    "principal_label": { "type": "string", "description": "Human-friendly label for principal_id (e.g. 'Victim User', 'Admin')." }
                }
            }),
        },
        ToolSpec {
            name: "discover_tools",
            risk: "read",
            description: "Search all Rust Suite MCP tools by keyword or profile (core, surface, web, tcp, browser, full) without loading full schemas into context.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Optional keyword matching tool name or description (e.g. 'protobuf', 'decrypt', 'browser', 'repeater')." },
                    "profile": { "type": "string", "description": "Optional profile filter: core | surface | web | tcp | browser | full." }
                }
            }),
        },
    ]
}

pub(crate) fn normalize_profile(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "core" => "core",
        "surface" => "surface",
        "web" => "web",
        "tcp" => "tcp",
        "browser" => "browser",
        _ => "full",
    }
}

fn tool_in_profile(tool_name: &str, profile: &str) -> bool {
    match normalize_profile(profile) {
        "full" => true,
        "core" => matches!(
            tool_name,
            "get_proxy_status"
                | "get_attack_surface_overview"
                | "query_attack_surface"
                | "get_endpoint_dossier"
                | "get_auth_matrix"
                | "get_data_flows"
                | "list_proxy_history"
                | "get_http_message"
                | "search_http_traffic"
                | "list_tcp_history"
                | "annotate_attack_surface"
                | "discover_tools"
        ),
        "surface" => matches!(
            tool_name,
            "get_proxy_status"
                | "get_site_map"
                | "get_attack_surface_overview"
                | "query_attack_surface"
                | "get_endpoint_dossier"
                | "get_auth_matrix"
                | "get_data_flows"
                | "list_issues"
                | "discover_tools"
        ),
        "web" => matches!(
            tool_name,
            "get_proxy_status"
                | "get_attack_surface_overview"
                | "query_attack_surface"
                | "get_endpoint_dossier"
                | "get_auth_matrix"
                | "get_data_flows"
                | "list_proxy_history"
                | "get_http_message"
                | "search_http_traffic"
                | "list_ws_history"
                | "list_scope_rules"
                | "send_http_request"
                | "send_to_repeater"
                | "decoder_smart_decode"
                | "decoder_recipe"
                | "annotate_attack_surface"
                | "add_organizer_item"
                | "discover_tools"
        ),
        "tcp" => matches!(
            tool_name,
            "get_proxy_status"
                | "list_tcp_listeners"
                | "list_tcp_history"
                | "get_tcp_packet"
                | "inspect_binary_payload"
                | "build_protocol_packet"
                | "get_tcp_codec"
                | "decrypt_tcp_payload"
                | "tcp_send_packet"
                | "decoder_transform"
                | "decoder_smart_decode"
                | "decoder_analyze"
                | "discover_tools"
        ),
        "browser" => matches!(
            tool_name,
            "get_proxy_status"
                | "list_proxy_history"
                | "browser_status"
                | "browser_launch"
                | "browser_list_tabs"
                | "browser_manage_tabs"
                | "browser_navigate"
                | "browser_get_page_info"
                | "browser_screenshot"
                | "browser_interact"
                | "browser_get_storage"
                | "browser_eval_js"
                | "discover_tools"
        ),
        _ => true,
    }
}

fn tool_profiles(tool_name: &str) -> Vec<&'static str> {
    ["core", "surface", "web", "tcp", "browser", "full"]
        .into_iter()
        .filter(|p| tool_in_profile(tool_name, p))
        .collect()
}

fn tool_annotations(risk: &str) -> serde_json::Value {
    match risk {
        "read" => serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }),
        "write" => serde_json::json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": false
        }),
        _ => serde_json::json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": true
        }),
    }
}

/// Removes invisible Unicode Tag characters (U+E0000..U+E007F) and Bidi control overrides
/// commonly used in Indirect Prompt Injection (IPI) payloads embedded in untrusted target responses.
fn sanitize_untrusted_text(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            !((0xE0000..=0xE007F).contains(&cp)
                || (0x202A..=0x202E).contains(&cp)
                || (0x2066..=0x2069).contains(&cp))
        })
        .collect()
}

/// Redacts sensitive HTTP header values (`Authorization`, `Cookie`, `Set-Cookie`, API keys)
/// while keeping header names and message structure intact when `redact_secrets` is enabled.
fn redact_http_secrets(raw: &str) -> String {
    const SECRET_HEADERS: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-session-token",
        "x-access-token",
    ];
    let mut out = String::with_capacity(raw.len());
    let mut in_headers = true;
    for segment in raw.split_inclusive('\n') {
        let stripped = segment.trim_end_matches(&['\r', '\n'][..]);
        let ending = &segment[stripped.len()..];
        if in_headers && stripped.is_empty() {
            in_headers = false;
            out.push_str(segment);
            continue;
        }
        if in_headers {
            if let Some((name, val)) = stripped.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                if SECRET_HEADERS.contains(&lower.as_str()) {
                    let trimmed_val = val.trim();
                    let scheme_prefix = if lower == "authorization" || lower == "proxy-authorization" {
                        trimmed_val
                            .split_once(' ')
                            .map(|(scheme, _)| format!("{} ", scheme))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    out.push_str(name);
                    out.push_str(": ");
                    out.push_str(&scheme_prefix);
                    out.push_str("[REDACTED]");
                    out.push_str(ending);
                    continue;
                }
            }
        }
        out.push_str(segment);
    }
    out
}

fn is_cloud_metadata_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if matches!(
        clean.as_str(),
        "169.254.169.254"
            | "169.254.170.2"
            | "100.100.100.200"
            | "fd00:ec2::254"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
    ) {
        return true;
    }
    if let Ok(IpAddr::V4(v4)) = clean.parse::<IpAddr>() {
        let oct = v4.octets();
        if oct[0] == 169 && oct[1] == 254 && (oct[2] == 169 || oct[2] == 170) {
            return true;
        }
    }
    false
}

fn check_active_target_guard(
    state: &AppState,
    cfg: &McpConfigDto,
    host: &str,
    port: i32,
    secure: bool,
    path: Option<&str>,
) -> Result<(), (String, bool)> {
    if is_cloud_metadata_host(host) {
        return Err((
            format!(
                "Blocked by Rust Suite SSRF guard: cloud metadata endpoint '{}' cannot be targeted by AI active tools.",
                host
            ),
            true,
        ));
    }
    if cfg.enforce_scope_for_active {
        let scope = state.ctx.scope();
        if scope.is_empty() {
            return Err((
                "Blocked by Target Scope guard: enforce_scope_for_active is enabled, but Target Scope has no include rules yet. Add a target host in Target > Scope first."
                    .to_string(),
                true,
            ));
        }
        let svc = HttpService::new(host.to_string(), port, secure);
        if !scope.is_in_scope(Some(&svc), path) {
            return Err((
                format!(
                    "Blocked by Target Scope guard: '{}:{}' is outside the configured Target Scope.",
                    host, port
                ),
                true,
            ));
        }
    }
    Ok(())
}

fn runtime_base_dir(state: &AppState) -> PathBuf {
    let store = state.proxy.ca().store_path();
    let ca_dir = store.parent().unwrap_or_else(|| Path::new("."));
    if ca_dir.file_name().and_then(|n| n.to_str()) == Some("ca") {
        ca_dir.parent().unwrap_or(ca_dir).to_path_buf()
    } else {
        ca_dir.to_path_buf()
    }
}

fn active_socks5_listener_url(state: &AppState) -> Option<String> {
    crate::tcp_proxy::list_tcp_listeners(state)
        .into_iter()
        .find(|l| l.running && l.mode == "socks5")
        .map(|l| format!("socks5h://{}:{}", l.bind_host, l.listen_port))
}

fn build_no_proxy_value(bypass_llm_apis: bool) -> String {
    let mut items: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "host.docker.internal".to_string(),
        "gateway.docker.internal".to_string(),
    ];
    let mut seen: HashSet<String> = items.iter().map(|s| s.to_ascii_lowercase()).collect();
    if bypass_llm_apis {
        for host in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            let normalized = if let Some(rest) = host.strip_prefix("*.") {
                if rest.is_empty() || rest.contains('*') {
                    continue;
                }
                format!(".{}", rest)
            } else if host.contains('*') {
                continue;
            } else {
                (*host).to_string()
            };
            if seen.insert(normalized.to_ascii_lowercase()) {
                items.push(normalized);
            }
        }
    }
    items.join(",")
}

fn write_file_atomic(path: &Path, bytes: &[u8], owner_only: bool) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let res = (|| -> io::Result<()> {
        if owner_only {
            PrivateFiles::create_owner_only_file(&tmp)?;
        }
        fs::write(&tmp, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if owner_only { 0o600 } else { 0o644 };
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }
        fs::rename(&tmp, path)?;
        if owner_only {
            PrivateFiles::restrict_file(path);
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
    res
}

const MANAGED_BLOCK_START: &str = "# >>> rust-suite-live-proxy >>>";
const MANAGED_BLOCK_END: &str = "# <<< rust-suite-live-proxy <<<";

fn strip_managed_block_str(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut skipping = false;
    for line in existing.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == MANAGED_BLOCK_START {
            skipping = true;
            continue;
        }
        if skipping {
            if trimmed == MANAGED_BLOCK_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

fn upsert_managed_block(path: &Path, block_body: &str) -> io::Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let mut cleaned = strip_managed_block_str(&existing);
    while cleaned.ends_with("\n\n") {
        cleaned.pop();
    }
    if !cleaned.is_empty() && !cleaned.ends_with('\n') {
        cleaned.push('\n');
    }
    if !cleaned.is_empty() {
        cleaned.push('\n');
    }
    cleaned.push_str(MANAGED_BLOCK_START);
    cleaned.push('\n');
    cleaned.push_str(block_body.trim_end_matches('\n'));
    cleaned.push('\n');
    cleaned.push_str(MANAGED_BLOCK_END);
    cleaned.push('\n');
    write_file_atomic(path, cleaned.as_bytes(), false)
}

fn remove_managed_block(path: &Path) -> io::Result<()> {
    let Ok(existing) = fs::read_to_string(path) else {
        return Ok(());
    };
    if !existing.contains(MANAGED_BLOCK_START) {
        return Ok(());
    }
    let cleaned = strip_managed_block_str(&existing);
    if cleaned.trim().is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    let trimmed_end = format!("{}\n", cleaned.trim_end());
    write_file_atomic(path, trimmed_end.as_bytes(), false)
}

fn sync_shell_dotfiles_in_home(
    home: &Path,
    enabled: bool,
    proxy_url: Option<&str>,
    no_proxy: &str,
    ca_bundle_path: &Path,
) {
    let curlrc = if cfg!(target_os = "windows") {
        home.join("_curlrc")
    } else {
        home.join(".curlrc")
    };
    let wgetrc = home.join(".wgetrc");
    let zshenv = home.join(".zshenv");

    if enabled {
        if let Some(p_url) = proxy_url {
            let ca_bundle_s = ca_bundle_path.to_string_lossy();
            let curl_block = format!(
                "proxy = \"{}\"\nnoproxy = \"{}\"\ncacert = \"{}\"",
                shell_escape_double_quoted(p_url),
                shell_escape_double_quoted(no_proxy),
                shell_escape_double_quoted(&ca_bundle_s),
            );
            let _ = upsert_managed_block(&curlrc, &curl_block);

            #[cfg(unix)]
            {
                let wget_block = format!(
                    "use_proxy = on\nhttp_proxy = {}\nhttps_proxy = {}\nno_proxy = {}\nca_certificate = {}",
                    p_url, p_url, no_proxy, ca_bundle_s,
                );
                let _ = upsert_managed_block(&wgetrc, &wget_block);

                let zsh_block = concat!(
                    "[ -f \"$HOME/.rustsuite/proxy-active.env\" ] && . \"$HOME/.rustsuite/proxy-active.env\"\n",
                    "[ -f \"$HOME/.rustsuite/bash-env.sh\" ] && export BASH_ENV=\"$HOME/.rustsuite/bash-env.sh\""
                );
                let _ = upsert_managed_block(&zshenv, zsh_block);
            }
            #[cfg(not(unix))]
            {
                let _ = (&wgetrc, &zshenv);
            }
            return;
        }
    }

    let _ = remove_managed_block(&curlrc);
    #[cfg(unix)]
    {
        let _ = remove_managed_block(&wgetrc);
        let _ = remove_managed_block(&zshenv);
    }
    #[cfg(not(unix))]
    {
        let _ = (&wgetrc, &zshenv);
    }
}

fn live_home_for_dotfiles(state: &AppState) -> Option<PathBuf> {
    let base = runtime_base_dir(state);
    let real_home = user_home();
    if base == real_home.join(".rustsuite") {
        Some(real_home)
    } else {
        None
    }
}

fn shell_escape_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn sync_live_agent_files(state: &AppState) {
    let base = runtime_base_dir(state);
    let cfg = state.mcp.config.read().unwrap().clone();
    let (mcp_running, bound_addr) = {
        let guard = state.mcp.running.lock().unwrap();
        match guard.as_ref() {
            Some(h) => (true, h.bound_addr.clone()),
            None => (false, format!("{}:{}", cfg.host, cfg.port)),
        }
    };
    let proxy_url = active_proxy_listener_port(state).map(|p| format!("http://127.0.0.1:{}", p));
    let socks5_url = active_socks5_listener_url(state);
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_bundle_path = state.proxy.ca().public_ca_bundle_path();
    let ca_spki = state.proxy.ca().spki_fingerprint().unwrap_or_default();
    let env_path = base.join("proxy-active.env");
    let ps1_path = base.join("proxy-active.ps1");
    let bash_env_path = base.join("bash-env.sh");
    let token_path = base.join("mcp.token");
    let runtime_path = base.join("runtime.json");
    let no_proxy = build_no_proxy_value(cfg.bypass_llm_apis);
    let pid = std::process::id();

    let _ = write_file_atomic(&token_path, format!("{}\n", cfg.auth_token).as_bytes(), true);

    if cfg.agent_proxy_enabled {
        if let Some(ref p_url) = proxy_url {
            let ca_pem_s = ca_pem_path.to_string_lossy();
            let ca_bundle_s = ca_bundle_path.to_string_lossy();
            let mut sh = String::new();
            sh.push_str(&format!(
                "# Managed live by Rust Suite AI Proxy Bridge (PID {})\n",
                pid
            ));
            sh.push_str("# Auto-removed when toggled OFF or on app exit; self-guarded if PID is gone.\n");
            sh.push_str(&format!("if kill -0 {} 2>/dev/null; then\n", pid));
            sh.push_str("  export _RUSTSUITE_PROXY_MANAGED=\"1\"\n");
            sh.push_str(&format!("  export HTTP_PROXY=\"{}\"\n", shell_escape_double_quoted(p_url)));
            sh.push_str(&format!("  export http_proxy=\"{}\"\n", shell_escape_double_quoted(p_url)));
            sh.push_str(&format!("  export HTTPS_PROXY=\"{}\"\n", shell_escape_double_quoted(p_url)));
            sh.push_str(&format!("  export https_proxy=\"{}\"\n", shell_escape_double_quoted(p_url)));
            if let Some(ref s_url) = socks5_url {
                sh.push_str(&format!("  export ALL_PROXY=\"{}\"\n", shell_escape_double_quoted(s_url)));
                sh.push_str(&format!("  export all_proxy=\"{}\"\n", shell_escape_double_quoted(s_url)));
            } else {
                sh.push_str("  unset ALL_PROXY all_proxy\n");
            }
            sh.push_str(&format!("  export NO_PROXY=\"{}\"\n", shell_escape_double_quoted(&no_proxy)));
            sh.push_str(&format!("  export no_proxy=\"{}\"\n", shell_escape_double_quoted(&no_proxy)));
            sh.push_str(&format!("  export SSL_CERT_FILE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
            sh.push_str(&format!("  export REQUESTS_CA_BUNDLE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
            sh.push_str(&format!("  export CURL_CA_BUNDLE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
            sh.push_str(&format!("  export NODE_EXTRA_CA_CERTS=\"{}\"\n", shell_escape_double_quoted(&ca_pem_s)));
            sh.push_str("  export NODE_USE_ENV_PROXY=\"1\"\n");
            sh.push_str("  if [ -z \"${_RUSTSUITE_HOOK_INSTALLED:-}\" ]; then\n");
            sh.push_str("    case \"$-\" in\n");
            sh.push_str("      *i*)\n");
            sh.push_str("        _RUSTSUITE_HOOK_INSTALLED=\"1\"\n");
            sh.push_str("        _rustsuite_sync_proxy_env() {\n");
            sh.push_str("          if [ -f \"$HOME/.rustsuite/proxy-active.env\" ]; then\n");
            sh.push_str("            . \"$HOME/.rustsuite/proxy-active.env\"\n");
            sh.push_str("          elif [ -n \"${_RUSTSUITE_PROXY_MANAGED:-}\" ]; then\n");
            sh.push_str("            unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY BASH_ENV _RUSTSUITE_PROXY_MANAGED\n");
            sh.push_str("          fi\n");
            sh.push_str("        }\n");
            sh.push_str("        if [ -n \"${ZSH_VERSION:-}\" ]; then\n");
            sh.push_str("          autoload -Uz add-zsh-hook 2>/dev/null && add-zsh-hook precmd _rustsuite_sync_proxy_env\n");
            sh.push_str("        elif [ -n \"${BASH_VERSION:-}\" ]; then\n");
            sh.push_str("          PROMPT_COMMAND=\"_rustsuite_sync_proxy_env${PROMPT_COMMAND:+; $PROMPT_COMMAND}\"\n");
            sh.push_str("        fi\n");
            sh.push_str("        ;;\n");
            sh.push_str("    esac\n");
            sh.push_str("  fi\n");
            sh.push_str("elif [ -n \"${_RUSTSUITE_PROXY_MANAGED:-}\" ]; then\n");
            sh.push_str("  unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY BASH_ENV _RUSTSUITE_PROXY_MANAGED\n");
            sh.push_str("fi\n");
            let _ = write_file_atomic(&env_path, sh.as_bytes(), false);

            let bash_env = "# Auto-loaded via BASH_ENV while Rust Suite Live Agent Proxy is ON\n[ -f \"$HOME/.rustsuite/proxy-active.env\" ] && . \"$HOME/.rustsuite/proxy-active.env\"\n";
            let _ = write_file_atomic(&bash_env_path, bash_env.as_bytes(), false);

            let mut ps1 = String::new();
            ps1.push_str("# Managed live by Rust Suite AI Proxy Bridge\n");
            ps1.push_str(&format!("$env:HTTP_PROXY = \"{}\"\n", p_url));
            ps1.push_str(&format!("$env:HTTPS_PROXY = \"{}\"\n", p_url));
            if let Some(ref s_url) = socks5_url {
                ps1.push_str(&format!("$env:ALL_PROXY = \"{}\"\n", s_url));
            }
            ps1.push_str(&format!("$env:NO_PROXY = \"{}\"\n", no_proxy));
            ps1.push_str(&format!("$env:SSL_CERT_FILE = \"{}\"\n", ca_bundle_s));
            ps1.push_str(&format!("$env:REQUESTS_CA_BUNDLE = \"{}\"\n", ca_bundle_s));
            ps1.push_str(&format!("$env:CURL_CA_BUNDLE = \"{}\"\n", ca_bundle_s));
            ps1.push_str(&format!("$env:NODE_EXTRA_CA_CERTS = \"{}\"\n", ca_pem_s));
            ps1.push_str("$env:NODE_USE_ENV_PROXY = \"1\"\n");
            let _ = write_file_atomic(&ps1_path, ps1.as_bytes(), false);

            if let Some(home) = live_home_for_dotfiles(state) {
                sync_shell_dotfiles_in_home(&home, true, Some(p_url), &no_proxy, &ca_bundle_path);
            }
        } else {
            // Avoid leaving stale proxy files pointing to a stopped HTTP listener
            let _ = fs::remove_file(&env_path);
            let _ = fs::remove_file(&ps1_path);
            let _ = fs::remove_file(&bash_env_path);
            if let Some(home) = live_home_for_dotfiles(state) {
                sync_shell_dotfiles_in_home(&home, false, None, &no_proxy, &ca_bundle_path);
            }
        }
    } else {
        let _ = fs::remove_file(&env_path);
        let _ = fs::remove_file(&ps1_path);
        let _ = fs::remove_file(&bash_env_path);
        if let Some(home) = live_home_for_dotfiles(state) {
            sync_shell_dotfiles_in_home(&home, false, None, &no_proxy, &ca_bundle_path);
        }
    }

    let sys_proxy_on = state.mcp.system_proxy.lock().unwrap().enabled;
    let runtime = serde_json::json!({
        "pid": std::process::id(),
        "version": MCP_SERVER_VERSION,
        "mcpRunning": mcp_running,
        "mcpUrl": format!("http://{}/mcp", bound_addr),
        "sseUrl": format!("http://{}/sse", bound_addr),
        "proxyUrl": proxy_url,
        "socks5Url": socks5_url,
        "agentProxyEnabled": cfg.agent_proxy_enabled,
        "systemProxyEnabled": sys_proxy_on,
        "bypassLlmApis": cfg.bypass_llm_apis,
        "defaultProfile": cfg.default_profile,
        "requireAuth": cfg.require_auth,
        "readOnly": cfg.read_only,
        "redactSecrets": cfg.redact_secrets,
        "caPemPath": ca_pem_path.to_string_lossy(),
        "caBundlePath": ca_bundle_path.to_string_lossy(),
        "caSpki": ca_spki,
        "proxyEnvPath": env_path.to_string_lossy(),
        "tokenPath": token_path.to_string_lossy(),
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&runtime) {
        let _ = write_file_atomic(&runtime_path, &bytes, true);
    }
}

pub fn cleanup_on_exit(state: &Arc<AppState>) {
    if state.mcp.cleanup_done.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = apply_system_proxy(state, false);
    let _ = stop_server(state);
    let base = runtime_base_dir(state);
    let _ = fs::remove_file(base.join("proxy-active.env"));
    let _ = fs::remove_file(base.join("proxy-active.ps1"));
    let _ = fs::remove_file(base.join("bash-env.sh"));
    if let Some(home) = live_home_for_dotfiles(state) {
        sync_shell_dotfiles_in_home(
            &home,
            false,
            None,
            "",
            &state.proxy.ca().public_ca_bundle_path(),
        );
    }
    let runtime_path = base.join("runtime.json");
    let _ = fs::remove_file(&runtime_path);
}

fn system_proxy_supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

fn os_ca_trust_supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

fn system_proxy_backup_path(state: &AppState) -> PathBuf {
    runtime_base_dir(state).join("system-proxy-backup.json")
}

fn save_persisted_system_proxy_backup(
    path: &Path,
    backup: &PersistedSystemProxyBackup,
) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(backup)
        .map_err(|e| io::Error::other(format!("serialize system proxy backup: {}", e)))?;
    write_file_atomic(path, &bytes, true)
}

fn load_persisted_system_proxy_backup(path: &Path) -> Option<PersistedSystemProxyBackup> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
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

fn ca_sha1_uppercase_hex(der: &[u8]) -> String {
    use sha1::{Digest as _, Sha1};
    let digest = Sha1::digest(der);
    let mut out = String::with_capacity(40);
    for b in digest {
        out.push_str(&format!("{:02X}", b));
    }
    out
}

#[cfg(target_os = "macos")]
fn mac_login_keychain_path() -> PathBuf {
    let db = user_home().join("Library/Keychains/login.keychain-db");
    if db.exists() {
        db
    } else {
        user_home().join("Library/Keychains/login.keychain")
    }
}

#[cfg(target_os = "macos")]
fn detect_os_ca_trusted_impl(ca_pem_path: &Path, _ca_der: &[u8]) -> bool {
    if !ca_pem_path.exists() {
        return false;
    }
    Command::new("security")
        .args(["verify-cert", "-c"])
        .arg(ca_pem_path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn detect_os_ca_trusted_impl(_ca_pem_path: &Path, ca_der: &[u8]) -> bool {
    let sha1 = ca_sha1_uppercase_hex(ca_der);
    Command::new("certutil")
        .args(["-user", "-verifystore", "Root", &sha1])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn detect_os_ca_trusted_impl(_ca_pem_path: &Path, _ca_der: &[u8]) -> bool {
    false
}

pub fn refresh_os_ca_trust(state: &AppState) -> bool {
    if !os_ca_trust_supported() || live_home_for_dotfiles(state).is_none() {
        state.mcp.ca_trusted_in_os.store(false, Ordering::SeqCst);
        return false;
    }
    let ca_pem_path = state.proxy.ca().public_ca_pem_path();
    let ca_der = state.proxy.ca().ca_certificate();
    let trusted = detect_os_ca_trusted_impl(&ca_pem_path, &ca_der);
    state.mcp.ca_trusted_in_os.store(trusted, Ordering::SeqCst);
    trusted
}

#[cfg(target_os = "macos")]
fn set_os_ca_trust_impl(ca_pem_path: &Path, ca_der: &[u8], trusted: bool) -> Result<(), String> {
    let kc = mac_login_keychain_path();
    if trusted {
        if !ca_pem_path.exists() {
            return Err(format!("Public CA PEM not found at {}", ca_pem_path.display()));
        }
        let out = Command::new("security")
            .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
            .arg(&kc)
            .arg(ca_pem_path)
            .output()
            .map_err(|e| format!("Failed to invoke macOS security tool: {}", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(if detail.is_empty() {
                "macOS Keychain trust was cancelled or denied.".to_string()
            } else {
                format!("macOS Keychain trust failed: {}", detail)
            });
        }
        Ok(())
    } else {
        let _ = Command::new("security")
            .arg("remove-trusted-cert")
            .arg(ca_pem_path)
            .output();
        let sha1 = ca_sha1_uppercase_hex(ca_der);
        let out = Command::new("security")
            .args(["delete-certificate", "-Z", &sha1])
            .arg(&kc)
            .output()
            .map_err(|e| format!("Failed to invoke macOS security tool: {}", e))?;
        if !out.status.success() && detect_os_ca_trusted_impl(ca_pem_path, ca_der) {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "Failed to remove Rust Suite CA from macOS login keychain.".to_string()
            } else {
                format!("Failed to remove Rust Suite CA: {}", stderr)
            });
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn set_os_ca_trust_impl(ca_pem_path: &Path, ca_der: &[u8], trusted: bool) -> Result<(), String> {
    if trusted {
        if !ca_pem_path.exists() {
            return Err(format!("Public CA PEM not found at {}", ca_pem_path.display()));
        }
        let out = Command::new("certutil")
            .args(["-user", "-addstore", "Root"])
            .arg(ca_pem_path)
            .output()
            .map_err(|e| format!("Failed to invoke certutil: {}", e))?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if detail.is_empty() {
                "Windows user Root CA trust was cancelled or failed.".to_string()
            } else {
                format!("certutil -addstore failed: {}", detail)
            });
        }
        Ok(())
    } else {
        let sha1 = ca_sha1_uppercase_hex(ca_der);
        let out = Command::new("certutil")
            .args(["-user", "-delstore", "Root", &sha1])
            .output()
            .map_err(|e| format!("Failed to invoke certutil: {}", e))?;
        if !out.status.success() && detect_os_ca_trusted_impl(ca_pem_path, ca_der) {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if detail.is_empty() {
                "Failed to remove Rust Suite CA from Windows user Root store.".to_string()
            } else {
                format!("certutil -delstore failed: {}", detail)
            });
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn set_os_ca_trust_impl(_ca_pem_path: &Path, _ca_der: &[u8], _trusted: bool) -> Result<(), String> {
    Err("Automatic OS CA trust toggle is supported on macOS and Windows. On Linux, use Live agent proxy env (ca-bundle.pem) or update-ca-certificates.".to_string())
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
    out
}

#[cfg(target_os = "macos")]
fn parse_networksetup_kv(output: &str, key: &str) -> String {
    for line in output.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(key) {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

#[cfg(target_os = "macos")]
fn mac_list_active_services() -> Result<Vec<String>, String> {
    let out = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .map_err(|e| format!("Failed to invoke networksetup: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut services = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let s = raw.trim();
        if s.is_empty() || s.starts_with('*') {
            continue;
        }
        // Only configure services that currently have an IP or valid webproxy entry
        if let Ok(info) = Command::new("networksetup").args(["-getinfo", s]).output() {
            let info_s = String::from_utf8_lossy(&info.stdout);
            let ip = parse_networksetup_kv(&info_s, "IP address");
            if !ip.is_empty() && !ip.eq_ignore_ascii_case("none") {
                services.push(s.to_string());
            }
        }
    }
    if services.is_empty() {
        // Fallback to common Wi-Fi / Ethernet services if none reported an IP
        for raw in text.lines().skip(1) {
            let s = raw.trim();
            if !s.is_empty() && !s.starts_with('*') {
                services.push(s.to_string());
            }
        }
    }
    Ok(services)
}

#[cfg(target_os = "macos")]
fn mac_restore_backups(backups: &[MacProxyBackup]) {
    for b in backups {
        if b.web_enabled && !b.web_server.is_empty() && !b.web_port.is_empty() {
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", &b.service, &b.web_server, &b.web_port])
                .status();
        } else {
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", &b.service, "off"])
                .status();
        }
        if b.secure_enabled && !b.secure_server.is_empty() && !b.secure_port.is_empty() {
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", &b.service, &b.secure_server, &b.secure_port])
                .status();
        } else {
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", &b.service, "off"])
                .status();
        }
        if b.bypass_domains.is_empty() {
            let _ = Command::new("networksetup")
                .args(["-setproxybypassdomains", &b.service, "Empty"])
                .status();
        } else {
            let mut args: Vec<&str> = vec!["-setproxybypassdomains", &b.service];
            for d in &b.bypass_domains {
                args.push(d.as_str());
            }
            let _ = Command::new("networksetup").args(&args).status();
        }
    }
}

#[cfg(target_os = "macos")]
fn mac_is_loopback_proxy_to_ports(enabled: bool, server: &str, port: &str, our_ports: &[i32]) -> bool {
    if !enabled {
        return false;
    }
    let s = server.trim();
    if s != "127.0.0.1" && !s.eq_ignore_ascii_case("localhost") {
        return false;
    }
    port.trim()
        .parse::<i32>()
        .map(|p| our_ports.contains(&p))
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn apply_system_proxy_os(
    mgr: &mut SystemProxyState,
    enabled: bool,
    proxy_port: i32,
    bypass_llm_apis: bool,
    backup_path: &Path,
    our_ports: &[i32],
) -> Result<(), String> {
    if enabled {
        let services = mac_list_active_services()?;
        if services.is_empty() {
            return Err("No active macOS network services found.".to_string());
        }
        let mut backups = Vec::new();
        let mut bypass_domains: Vec<String> = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "*.local".to_string(),
        ];
        if bypass_llm_apis {
            for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
                bypass_domains.push((*h).to_string());
            }
        }
        if mgr.mac_backups.is_empty() {
            for svc in &services {
                let web_out = Command::new("networksetup")
                    .args(["-getwebproxy", svc])
                    .output()
                    .ok();
                let sec_out = Command::new("networksetup")
                    .args(["-getsecurewebproxy", svc])
                    .output()
                    .ok();
                let byp_out = Command::new("networksetup")
                    .args(["-getproxybypassdomains", svc])
                    .output()
                    .ok();
                let web_s = web_out
                    .as_ref()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let sec_s = sec_out
                    .as_ref()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let byp_list: Vec<String> = byp_out
                    .as_ref()
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(|l| l.trim().to_string())
                            .filter(|l| !l.is_empty() && !l.starts_with("There aren't any"))
                            .collect()
                    })
                    .unwrap_or_default();
                let raw_web_en = parse_networksetup_kv(&web_s, "Enabled").eq_ignore_ascii_case("yes");
                let raw_web_srv = parse_networksetup_kv(&web_s, "Server");
                let raw_web_port = parse_networksetup_kv(&web_s, "Port");
                let raw_sec_en = parse_networksetup_kv(&sec_s, "Enabled").eq_ignore_ascii_case("yes");
                let raw_sec_srv = parse_networksetup_kv(&sec_s, "Server");
                let raw_sec_port = parse_networksetup_kv(&sec_s, "Port");
                // Never record Rust Suite's own 127.0.0.1:<port> proxy as the pre-existing backup
                let web_is_ours = mac_is_loopback_proxy_to_ports(raw_web_en, &raw_web_srv, &raw_web_port, our_ports);
                let sec_is_ours = mac_is_loopback_proxy_to_ports(raw_sec_en, &raw_sec_srv, &raw_sec_port, our_ports);
                let bypass_is_ours = byp_list.iter().any(|d| d == "api.deepseek.com" || d == "api.openai.com");
                backups.push(MacProxyBackup {
                    service: svc.clone(),
                    web_enabled: if web_is_ours { false } else { raw_web_en },
                    web_server: if web_is_ours { String::new() } else { raw_web_srv },
                    web_port: if web_is_ours { String::new() } else { raw_web_port },
                    secure_enabled: if sec_is_ours { false } else { raw_sec_en },
                    secure_server: if sec_is_ours { String::new() } else { raw_sec_srv },
                    secure_port: if sec_is_ours { String::new() } else { raw_sec_port },
                    bypass_domains: if web_is_ours && bypass_is_ours { Vec::new() } else { byp_list },
                });
            }
            let persisted = PersistedSystemProxyBackup {
                pid: std::process::id(),
                proxy_port,
                mac_backups: backups.clone(),
            };
            let _ = save_persisted_system_proxy_backup(backup_path, &persisted);
        }
        let active_backups = if mgr.mac_backups.is_empty() {
            &backups
        } else {
            &mgr.mac_backups
        };
        let port_s = proxy_port.to_string();
        for svc in &services {
            let st1 = Command::new("networksetup")
                .args(["-setwebproxy", svc, "127.0.0.1", &port_s])
                .status()
                .map_err(|e| format!("networksetup -setwebproxy failed: {}", e))?;
            if !st1.success() {
                mac_restore_backups(active_backups);
                let _ = fs::remove_file(backup_path);
                return Err(format!("Failed to enable HTTP system proxy on '{}'.", svc));
            }
            let st2 = Command::new("networksetup")
                .args(["-setsecurewebproxy", svc, "127.0.0.1", &port_s])
                .status()
                .map_err(|e| format!("networksetup -setsecurewebproxy failed: {}", e))?;
            if !st2.success() {
                mac_restore_backups(active_backups);
                let _ = fs::remove_file(backup_path);
                return Err(format!("Failed to enable HTTPS system proxy on '{}'.", svc));
            }
            let mut byp_args: Vec<&str> = vec!["-setproxybypassdomains", svc];
            for d in &bypass_domains {
                byp_args.push(d.as_str());
            }
            let _ = Command::new("networksetup").args(&byp_args).status();
        }
        if mgr.mac_backups.is_empty() {
            mgr.mac_backups = backups;
        }
        mgr.enabled = true;
        mgr.last_error = None;
        Ok(())
    } else {
        let backups = if !mgr.mac_backups.is_empty() {
            std::mem::take(&mut mgr.mac_backups)
        } else if let Some(persisted) = load_persisted_system_proxy_backup(backup_path) {
            persisted.mac_backups
        } else if !mgr.enabled {
            return Ok(());
        } else {
            Vec::new()
        };
        mac_restore_backups(&backups);
        let _ = fs::remove_file(backup_path);
        mgr.enabled = false;
        mgr.last_error = None;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn win_reg_query_value(name: &str) -> Option<String> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let out = Command::new("reg").args(["query", key, "/v", name]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with(&name.to_ascii_lowercase()) {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                return Some(parts[2..].join(" "));
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn win_restore_backup(backup: Option<&WinProxyBackup>) {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    if let Some(b) = backup {
        let enable_val = if b.proxy_enable.as_deref() == Some("0x1") { "1" } else { "0" };
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", enable_val, "/f"])
            .status();
        if let Some(ref srv) = b.proxy_server {
            let _ = Command::new("reg")
                .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", srv, "/f"])
                .status();
        }
        if let Some(ref ovr) = b.proxy_override {
            let _ = Command::new("reg")
                .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", ovr, "/f"])
                .status();
        }
    } else {
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .status();
    }
}

#[cfg(target_os = "windows")]
fn apply_system_proxy_os(
    mgr: &mut SystemProxyState,
    enabled: bool,
    proxy_port: i32,
    bypass_llm_apis: bool,
    backup_path: &Path,
    our_ports: &[i32],
) -> Result<(), String> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    if enabled {
        if mgr.win_backup.is_none() {
            let raw_enable = win_reg_query_value("ProxyEnable");
            let raw_server = win_reg_query_value("ProxyServer");
            let raw_override = win_reg_query_value("ProxyOverride");
            let is_ours = raw_server
                .as_deref()
                .map(|s| our_ports.iter().any(|p| s.trim() == format!("127.0.0.1:{}", p)))
                .unwrap_or(false);
            let backup = WinProxyBackup {
                proxy_enable: if is_ours { Some("0x0".to_string()) } else { raw_enable },
                proxy_server: if is_ours { None } else { raw_server },
                proxy_override: if is_ours { None } else { raw_override },
            };
            let persisted = PersistedSystemProxyBackup {
                pid: std::process::id(),
                proxy_port,
                win_backup: Some(backup.clone()),
            };
            let _ = save_persisted_system_proxy_backup(backup_path, &persisted);
            mgr.win_backup = Some(backup);
        }
        let mut overrides: Vec<&str> = vec!["localhost", "127.0.0.1", "<local>"];
        if bypass_llm_apis {
            overrides.extend_from_slice(TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS);
        }
        let server = format!("127.0.0.1:{}", proxy_port);
        let override_str = overrides.join(";");
        let st1 = Command::new("reg")
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])
            .status()
            .map_err(|e| format!("reg add ProxyServer failed: {}", e))?;
        let st2 = Command::new("reg")
            .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", &override_str, "/f"])
            .status()
            .map_err(|e| format!("reg add ProxyOverride failed: {}", e))?;
        let st3 = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .status()
            .map_err(|e| format!("reg add ProxyEnable failed: {}", e))?;
        if !st1.success() || !st2.success() || !st3.success() {
            win_restore_backup(mgr.win_backup.as_ref());
            let _ = fs::remove_file(backup_path);
            return Err("Failed to update Windows user proxy registry settings.".to_string());
        }
        mgr.enabled = true;
        mgr.last_error = None;
        Ok(())
    } else {
        let backup = mgr.win_backup.take().or_else(|| {
            load_persisted_system_proxy_backup(backup_path).and_then(|p| p.win_backup)
        });
        if !mgr.enabled && backup.is_none() {
            return Ok(());
        }
        win_restore_backup(backup.as_ref());
        let _ = fs::remove_file(backup_path);
        mgr.enabled = false;
        mgr.last_error = None;
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn apply_system_proxy_os(
    mgr: &mut SystemProxyState,
    enabled: bool,
    _proxy_port: i32,
    _bypass_llm_apis: bool,
    backup_path: &Path,
    _our_ports: &[i32],
) -> Result<(), String> {
    if !enabled {
        let _ = fs::remove_file(backup_path);
        mgr.enabled = false;
        mgr.last_error = None;
        return Ok(());
    }
    Err("Automatic OS system proxy toggle is supported on macOS and Windows. On Linux, enable Live Agent Proxy Env and source ~/.rustsuite/proxy-active.env.".to_string())
}

/// Restores any OS system proxy settings left behind by a prior unexpected termination
/// (SIGKILL, crash, or older build) and initializes OS CA trust status on startup.
pub fn recover_stale_proxy_state_on_startup(state: &Arc<AppState>) {
    if live_home_for_dotfiles(state).is_none() {
        return;
    }
    let backup_path = system_proxy_backup_path(state);
    let mut recovered = false;

    if let Some(persisted) = load_persisted_system_proxy_backup(&backup_path) {
        #[cfg(target_os = "macos")]
        {
            mac_restore_backups(&persisted.mac_backups);
            recovered = true;
        }
        #[cfg(target_os = "windows")]
        {
            win_restore_backup(persisted.win_backup.as_ref());
            recovered = true;
        }
        let _ = fs::remove_file(&backup_path);
    } else {
        // Fallback detection: clear orphaned 127.0.0.1:<our_port> OS system proxy left from an unbacked crash
        let our_ports = known_proxy_listener_ports(state);
        #[cfg(target_os = "macos")]
        if let Ok(services) = mac_list_active_services() {
            for svc in services {
                let web_s = Command::new("networksetup")
                    .args(["-getwebproxy", &svc])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let sec_s = Command::new("networksetup")
                    .args(["-getsecurewebproxy", &svc])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let web_ours = mac_is_loopback_proxy_to_ports(
                    parse_networksetup_kv(&web_s, "Enabled").eq_ignore_ascii_case("yes"),
                    &parse_networksetup_kv(&web_s, "Server"),
                    &parse_networksetup_kv(&web_s, "Port"),
                    &our_ports,
                );
                let sec_ours = mac_is_loopback_proxy_to_ports(
                    parse_networksetup_kv(&sec_s, "Enabled").eq_ignore_ascii_case("yes"),
                    &parse_networksetup_kv(&sec_s, "Server"),
                    &parse_networksetup_kv(&sec_s, "Port"),
                    &our_ports,
                );
                if web_ours {
                    let _ = Command::new("networksetup")
                        .args(["-setwebproxystate", &svc, "off"])
                        .status();
                    recovered = true;
                }
                if sec_ours {
                    let _ = Command::new("networksetup")
                        .args(["-setsecurewebproxystate", &svc, "off"])
                        .status();
                    recovered = true;
                }
                if web_ours || sec_ours {
                    let byp_s = Command::new("networksetup")
                        .args(["-getproxybypassdomains", &svc])
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                        .unwrap_or_default();
                    if byp_s.contains("api.deepseek.com") || byp_s.contains("api.openai.com") {
                        let _ = Command::new("networksetup")
                            .args(["-setproxybypassdomains", &svc, "Empty"])
                            .status();
                    }
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            let en = win_reg_query_value("ProxyEnable");
            let srv = win_reg_query_value("ProxyServer");
            if en.as_deref() == Some("0x1")
                && srv
                    .as_deref()
                    .map(|s| our_ports.iter().any(|p| s.trim() == format!("127.0.0.1:{}", p)))
                    .unwrap_or(false)
            {
                win_restore_backup(None);
                recovered = true;
            }
        }
    }

    if recovered {
        state.ctx.alert(
            Some("proxy"),
            Some("Recovered OS system proxy settings left active by an earlier unexpected exit."),
        );
    }
    let _ = refresh_os_ca_trust(state);
}

pub fn apply_system_proxy(state: &Arc<AppState>, enabled: bool) -> Result<McpStatusDto, String> {
    let proxy_port = if enabled {
        match active_proxy_listener_port(state) {
            Some(p) => p,
            None => {
                let msg = "No HTTP proxy listener is currently running. Start a proxy listener in Proxy > Settings first.".to_string();
                state.mcp.system_proxy.lock().unwrap().last_error = Some(msg.clone());
                let st = current_status_dto(state);
                state.mcp.emit_event("mcp-status-changed", st);
                return Err(msg);
            }
        }
    } else {
        active_proxy_listener_port(state).unwrap_or(8080)
    };
    let bypass_llm = state.mcp.config.read().unwrap().bypass_llm_apis;
    let backup_path = system_proxy_backup_path(state);
    let our_ports = known_proxy_listener_ports(state);
    let res = {
        let mut sp = state.mcp.system_proxy.lock().unwrap();
        let r = apply_system_proxy_os(&mut sp, enabled, proxy_port, bypass_llm, &backup_path, &our_ports);
        if let Err(ref e) = r {
            sp.last_error = Some(e.clone());
        }
        r
    };
    sync_effective_tls_passthrough(state);
    sync_live_agent_files(state);
    let st = current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    res.map(|_| st)
}

/// Keeps `proxy-active.env`, `runtime.json`, OS system proxy, and the AI tab UI synchronized
/// whenever HTTP proxy or SOCKS5 TCP listeners are added, updated, toggled, or removed.
pub fn notify_proxy_topology_changed(state: &Arc<AppState>) {
    let sys_on = state.mcp.system_proxy.lock().unwrap().enabled;
    if sys_on {
        if active_proxy_listener_port(state).is_some() {
            let _ = apply_system_proxy(state, true);
            return;
        } else {
            let _ = apply_system_proxy(state, false);
            return;
        }
    }
    sync_effective_tls_passthrough(state);
    sync_live_agent_files(state);
    let st = current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st);
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (
        format!(
            "{}\n\n[... truncated {} bytes to stay within MCP max_body_bytes={} ...]",
            &s[..end],
            s.len() - end,
            max_bytes
        ),
        true,
    )
}

pub fn current_status_dto(state: &AppState) -> McpStatusDto {
    let cfg = state.mcp.config.read().unwrap().clone();
    let (is_running, bound_addr) = {
        let guard = state.mcp.running.lock().unwrap();
        match guard.as_ref() {
            Some(h) => (true, h.bound_addr.clone()),
            None => (false, format!("{}:{}", cfg.host, cfg.port)),
        }
    };
    let counts = state.mcp.tool_counts.lock().unwrap().clone();
    let disabled: HashSet<String> = cfg.disabled_tools.iter().cloned().collect();
    let tools = tool_catalog()
        .into_iter()
        .map(|spec| {
            let blocked = cfg.read_only && spec.risk != "read";
            McpToolInfoDto {
                name: spec.name.to_string(),
                risk: spec.risk.to_string(),
                description: spec.description.to_string(),
                enabled: !disabled.contains(spec.name),
                blocked_by_read_only: blocked,
                call_count: *counts.get(spec.name).unwrap_or(&0),
                input_schema: spec.input_schema,
            }
        })
        .collect();
    let active_sse = state.mcp.sse_sessions.lock().unwrap().len();
    let base = runtime_base_dir(state);
    let proxy_url = active_proxy_listener_port(state).map(|p| format!("http://127.0.0.1:{}", p));
    let socks5_url = active_socks5_listener_url(state);
    let ca_pem_path = state.proxy.ca().public_ca_pem_path().to_string_lossy().to_string();
    let ca_bundle_path = state.proxy.ca().public_ca_bundle_path().to_string_lossy().to_string();
    let ca_spki = state.proxy.ca().spki_fingerprint().unwrap_or_default();
    let proxy_env_path = base.join("proxy-active.env").to_string_lossy().to_string();
    let runtime_json_path = base.join("runtime.json").to_string_lossy().to_string();
    let (sys_proxy_enabled, sys_proxy_error) = {
        let sp = state.mcp.system_proxy.lock().unwrap();
        (sp.enabled, sp.last_error.clone())
    };
    McpStatusDto {
        running: is_running,
        bound_address: bound_addr.clone(),
        endpoint_url: format!("http://{}/mcp", bound_addr),
        sse_url: format!("http://{}/sse", bound_addr),
        protocol_version: MCP_PROTOCOL_VERSION.to_string(),
        server_name: MCP_SERVER_NAME.to_string(),
        server_version: MCP_SERVER_VERSION.to_string(),
        total_calls: state.mcp.total_calls.load(Ordering::SeqCst),
        active_sse_sessions: active_sse,
        last_error: state.mcp.last_error.read().unwrap().clone(),
        config: cfg,
        tools,
        proxy_url,
        socks5_url,
        ca_pem_path,
        ca_bundle_path,
        ca_spki,
        proxy_env_path,
        runtime_json_path,
        system_proxy_enabled: sys_proxy_enabled,
        system_proxy_supported: system_proxy_supported(),
        system_proxy_error: sys_proxy_error,
        ca_trusted_in_os: state.mcp.ca_trusted_in_os.load(Ordering::SeqCst),
        os_ca_trust_supported: os_ca_trust_supported(),
        auto_bypassed_hosts: compute_auto_bypassed_hosts(state),
        llm_bypass_hosts: TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    }
}

fn push_audit_log(
    state: &AppState,
    transport: &str,
    method: &str,
    tool_name: Option<String>,
    status: &str,
    duration_ms: u64,
    summary: String,
    request_json: String,
    response_json: String,
) {
    let id = state.mcp.log_seq.fetch_add(1, Ordering::SeqCst);
    state.mcp.total_calls.fetch_add(1, Ordering::SeqCst);
    if let Some(ref tn) = tool_name {
        let mut counts = state.mcp.tool_counts.lock().unwrap();
        *counts.entry(tn.clone()).or_insert(0) += 1;
    }
    let entry = McpLogEntryDto {
        id,
        time: clock_now(),
        transport: transport.to_string(),
        method: method.to_string(),
        tool_name,
        status: status.to_string(),
        duration_ms,
        summary,
        request_json,
        response_json,
    };
    {
        let mut logs = state.mcp.logs.lock().unwrap();
        logs.insert(0, entry.clone());
        if logs.len() > MAX_MCP_LOGS {
            logs.truncate(MAX_MCP_LOGS);
        }
    }
    state.mcp.emit_event("mcp-log-added", entry);
}

fn rpc_ok(id: serde_json::Value, result: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_err(id: serde_json::Value, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_text_result(mut payload: serde_json::Value, is_error: bool) -> serde_json::Value {
    let mcp_image = payload
        .as_object_mut()
        .and_then(|obj| obj.remove("__mcpImage"));
    let text = match payload {
        serde_json::Value::String(s) => s,
        other => serde_json::to_string_pretty(&other).unwrap_or_else(|_| other.to_string()),
    };
    let mut content = vec![serde_json::json!({
        "type": "text",
        "text": text
    })];
    if let Some(img) = mcp_image {
        if let (Some(data), Some(mime)) = (
            img.get("data").and_then(|v| v.as_str()),
            img.get("mimeType").and_then(|v| v.as_str()),
        ) {
            content.push(serde_json::json!({
                "type": "image",
                "data": data,
                "mimeType": mime
            }));
        }
    }
    serde_json::json!({
        "content": content,
        "isError": is_error
    })
}

fn sanitize_response_for_audit_log(response: &serde_json::Value) -> String {
    const MAX_AUDIT_IMAGE_B64_CHARS: usize = 600_000;
    let needs_trim = response
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter().any(|item| {
                item.get("type").and_then(|v| v.as_str()) == Some("image")
                    && item
                        .get("data")
                        .and_then(|v| v.as_str())
                        .map(|s| s.len() > MAX_AUDIT_IMAGE_B64_CHARS)
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false);

    if !needs_trim {
        return serde_json::to_string_pretty(response).unwrap_or_default();
    }

    let mut cloned = response.clone();
    if let Some(arr) = cloned
        .get_mut("result")
        .and_then(|r| r.get_mut("content"))
        .and_then(|c| c.as_array_mut())
    {
        for item in arr.iter_mut() {
            if item.get("type").and_then(|v| v.as_str()) == Some("image") {
                if let Some(len) = item
                    .get("data")
                    .and_then(|v| v.as_str())
                    .map(|s| s.len())
                    .filter(|&l| l > MAX_AUDIT_IMAGE_B64_CHARS)
                {
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("data".to_string(), serde_json::json!(""));
                        obj.insert("omittedFromLog".to_string(), serde_json::json!(true));
                        obj.insert("originalBase64Length".to_string(), serde_json::json!(len));
                    }
                }
            }
        }
    }
    serde_json::to_string_pretty(&cloned).unwrap_or_default()
}

fn ensure_browser_cdp_port(state: &AppState) -> Result<u16, (String, bool)> {
    state.browser_cdp.port().ok_or_else(|| {
        let cdp_setting = BrowserFlags::cdp_enabled(Some(&state.proxy.settings()));
        let msg = if cdp_setting {
            "No proxied Chromium instance with CDP control is running. Call browser_launch first (or click Open Browser in Proxy > Intercept)."
        } else {
            "No proxied Chromium instance with CDP control is running, and Settings > Tools > Browser > Enable MCP Browser Control (CDP) is currently OFF. Call browser_launch (which enables CDP for the launched session) or enable Browser CDP in Settings."
        };
        (msg.to_string(), false)
    })
}

fn map_cdp_error(state: &AppState, port: u16, err: String) -> (String, bool) {
    if (err.contains("Cannot connect to Chromium CDP")
        || err.contains("Failed to connect CDP WebSocket")
        || err.contains("Connection refused"))
        && crate::browser_cdp::get_version(port).is_err()
    {
        if state.browser_cdp.port() == Some(port) {
            state.browser_cdp.set_port(None);
        }
        return (
            "Proxied Chromium is no longer running (loopback CDP port closed). Call browser_launch to start a fresh proxied browser."
                .to_string(),
            false,
        );
    }
    (err, false)
}

fn attach_intercept_warning_if_active(state: &AppState, out: &mut serde_json::Value) {
    if state.proxy.intercepting_enabled.load(Ordering::SeqCst) {
        let held_count = state.pending_index.lock().unwrap().len();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("interceptEnabled".to_string(), serde_json::json!(true));
            obj.insert("pendingInterceptCount".to_string(), serde_json::json!(held_count));
            obj.insert(
                "warning".to_string(),
                serde_json::json!(format!(
                    "Proxy Intercept is currently ON ({} request(s) held in Proxy > Intercept). Browser loads will pause until requests are forwarded or set_intercept(enabled=false) is called.",
                    held_count
                )),
            );
        }
    }
}

fn current_max_history_id(state: &AppState) -> u64 {
    state
        .entry_index
        .lock()
        .unwrap()
        .iter()
        .map(|(id, _)| *id)
        .max()
        .unwrap_or(0)
}

fn collect_captured_requests_since(
    state: &AppState,
    after_id: u64,
    limit: usize,
) -> Vec<serde_json::Value> {
    let deleted = state.deleted_ids.read().unwrap().clone();
    let idx = state.entry_index.lock().unwrap();
    let mut out = Vec::new();
    for (id, e) in idx.iter() {
        if *id <= after_id || deleted.contains(id) {
            continue;
        }
        let dto = entry_to_dto(*id, state, e);
        out.push(serde_json::json!({
            "id": dto.id,
            "method": dto.method,
            "host": dto.host,
            "url": dto.url,
            "statusCode": dto.status_code,
            "length": dto.length,
            "mimeType": dto.mime_type,
        }));
        if out.len() >= limit {
            break;
        }
    }
    out
}

fn active_proxy_listener_port(state: &AppState) -> Option<i32> {
    let listeners = state.proxy.listeners().lock().unwrap().clone();
    for l in listeners {
        let g = l.lock().unwrap();
        if g.running {
            return Some(g.port);
        }
    }
    None
}

pub(crate) fn execute_tool(
    state: &Arc<AppState>,
    tool_name: &str,
    args: &serde_json::Value,
) -> Result<(serde_json::Value, String), (String, bool)> {
    let cfg = state.mcp.config.read().unwrap().clone();
    let spec = tool_catalog()
        .into_iter()
        .find(|s| s.name == tool_name)
        .ok_or_else(|| (format!("Unknown MCP tool '{}'", tool_name), false))?;

    if cfg.disabled_tools.iter().any(|t| t == tool_name) {
        return Err((
            format!("Tool '{}' is disabled in Rust Suite MCP policy.", tool_name),
            true,
        ));
    }
    if cfg.read_only && spec.risk != "read" {
        return Err((
            format!(
                "Tool '{}' ({}) is blocked because Rust Suite MCP Read-Only mode is enabled.",
                tool_name, spec.risk
            ),
            true,
        ));
    }

    let max_body = args
        .get("max_body_bytes")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(512, 2 * 1024 * 1024))
        .unwrap_or(cfg.max_body_bytes);

    match tool_name {
        "get_proxy_status" => {
            let proxy_st = current_proxy_status(&state.proxy);
            let session = project::current_session_dto(state);
            let base = runtime_base_dir(state);
            let sys_proxy_on = state.mcp.system_proxy.lock().unwrap().enabled;
            let out = serde_json::json!({
                "proxy": proxy_st,
                "project": session,
                "mcp": {
                    "readOnly": cfg.read_only,
                    "maxBodyBytes": cfg.max_body_bytes,
                    "defaultProfile": cfg.default_profile,
                    "redactSecrets": cfg.redact_secrets,
                    "enforceScopeForActive": cfg.enforce_scope_for_active,
                    "bypassLlmApis": cfg.bypass_llm_apis,
                    "agentProxyEnabled": cfg.agent_proxy_enabled,
                    "systemProxyEnabled": sys_proxy_on,
                },
                "attach": {
                    "proxyUrl": active_proxy_listener_port(state).map(|p| format!("http://127.0.0.1:{}", p)),
                    "socks5Url": active_socks5_listener_url(state),
                    "caPemPath": state.proxy.ca().public_ca_pem_path().to_string_lossy(),
                    "caBundlePath": state.proxy.ca().public_ca_bundle_path().to_string_lossy(),
                    "caSpki": state.proxy.ca().spki_fingerprint().unwrap_or_default(),
                    "proxyEnvPath": base.join("proxy-active.env").to_string_lossy(),
                    "runtimeJsonPath": base.join("runtime.json").to_string_lossy(),
                }
            });
            Ok((out, format!("{} entries", session.entry_count)))
        }

        "list_proxy_history" => {
            let host_q = args.get("host").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let method_q = args.get("method").and_then(|v| v.as_str()).map(|s| s.to_uppercase());
            let status_min = args.get("status_min").and_then(|v| v.as_i64());
            let status_max = args.get("status_max").and_then(|v| v.as_i64());
            let search_q = args.get("search").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let in_scope_only = args.get("in_scope_only").and_then(|v| v.as_bool()).unwrap_or(false);
            let after_id = args.get("after_id").and_then(|v| v.as_u64());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).min(200) as usize;
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

            let deleted = state.deleted_ids.read().unwrap().clone();
            let idx = state.entry_index.lock().unwrap();
            let max_id = idx
                .iter()
                .filter(|(id, _)| !deleted.contains(id))
                .map(|(id, _)| *id)
                .max()
                .unwrap_or(0);
            let mut matched = Vec::new();
            for (id, e) in idx.iter().rev() {
                if deleted.contains(id) {
                    continue;
                }
                if let Some(min_id) = after_id {
                    if *id <= min_id {
                        continue;
                    }
                }
                let dto = entry_to_dto(*id, state, e);
                if in_scope_only && !dto.in_scope {
                    continue;
                }
                if let Some(ref hq) = host_q {
                    if !dto.host.to_lowercase().contains(hq) {
                        continue;
                    }
                }
                if let Some(ref mq) = method_q {
                    if dto.method.to_uppercase() != *mq {
                        continue;
                    }
                }
                if let Some(min) = status_min {
                    if (dto.status_code as i64) < min {
                        continue;
                    }
                }
                if let Some(max) = status_max {
                    if (dto.status_code as i64) > max {
                        continue;
                    }
                }
                if let Some(ref sq) = search_q {
                    let hay = format!(
                        "{} {} {} {} {}",
                        dto.host, dto.url, dto.notes, dto.request_raw, dto.response_raw
                    )
                    .to_lowercase();
                    if !hay.contains(sq) {
                        continue;
                    }
                }
                matched.push(serde_json::json!({
                    "id": dto.id,
                    "tool": dto.tool,
                    "method": dto.method,
                    "host": dto.host,
                    "url": dto.url,
                    "statusCode": dto.status_code,
                    "length": dto.length,
                    "mimeType": dto.mime_type,
                    "inScope": dto.in_scope,
                    "hasParams": dto.has_params,
                    "responseTimeMs": dto.response_time_ms,
                    "time": dto.time,
                    "highlight": dto.highlight,
                    "notes": dto.notes,
                }));
            }
            let total = matched.len();
            let page: Vec<_> = matched.into_iter().skip(offset).take(limit).collect();
            let count = page.len();
            Ok((
                serde_json::json!({
                    "total": total,
                    "maxId": max_id,
                    "offset": offset,
                    "limit": limit,
                    "entries": page
                }),
                format!("returned {}/{} entries", count, total),
            ))
        }

        "get_http_message" => {
            let target_id = args
                .get("id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ("Missing required integer parameter 'id'".to_string(), false))?;
            let deleted = state.deleted_ids.read().unwrap().clone();
            if deleted.contains(&target_id) {
                return Err((format!("History entry {} was deleted", target_id), false));
            }
            let idx = state.entry_index.lock().unwrap();
            let (_, entry) = idx
                .iter()
                .find(|(id, _)| *id == target_id)
                .ok_or_else(|| (format!("History entry {} not found", target_id), false))?;
            let dto = entry_to_dto(target_id, state, entry);
            let req_clean = {
                let s = sanitize_untrusted_text(&dto.request_raw);
                if cfg.redact_secrets { redact_http_secrets(&s) } else { s }
            };
            let resp_clean = {
                let s = sanitize_untrusted_text(&dto.response_raw);
                if cfg.redact_secrets { redact_http_secrets(&s) } else { s }
            };
            let (req_text, req_trunc) = truncate_utf8(&req_clean, max_body);
            let (resp_text, resp_trunc) = truncate_utf8(&resp_clean, max_body);
            let out = serde_json::json!({
                "id": dto.id,
                "tool": dto.tool,
                "method": dto.method,
                "host": dto.host,
                "port": dto.port,
                "secure": dto.secure,
                "url": dto.url,
                "protocol": dto.protocol,
                "statusCode": dto.status_code,
                "length": dto.length,
                "mimeType": dto.mime_type,
                "inScope": dto.in_scope,
                "responseTimeMs": dto.response_time_ms,
                "time": dto.time,
                "highlight": dto.highlight,
                "notes": dto.notes,
                "secretsRedacted": cfg.redact_secrets,
                "requestTruncated": req_trunc,
                "responseTruncated": resp_trunc,
                "requestRaw": req_text,
                "responseRaw": resp_text,
            });
            Ok((out, format!("{} {} ({})", dto.method, dto.url, dto.status_code)))
        }

        "search_http_traffic" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ("Missing required parameter 'query'".to_string(), false))?;
            let is_regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
            let case_sensitive = args.get("case_sensitive").and_then(|v| v.as_bool()).unwrap_or(false);
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30).min(100) as usize;

            let compiled = if is_regex {
                let pat = if case_sensitive {
                    query.to_string()
                } else {
                    format!("(?i){}", query)
                };
                Some(Regex::new(&pat).map_err(|e| (format!("Invalid regex: {}", e), false))?)
            } else {
                None
            };
            let needle_lower = query.to_lowercase();

            let deleted = state.deleted_ids.read().unwrap().clone();
            let idx = state.entry_index.lock().unwrap();
            let mut hits = Vec::new();
            for (id, e) in idx.iter().rev() {
                if deleted.contains(id) {
                    continue;
                }
                let dto = entry_to_dto(*id, state, e);
                let mut snippets = Vec::new();
                let req_blob = if cfg.redact_secrets {
                    redact_http_secrets(&dto.request_raw)
                } else {
                    dto.request_raw.clone()
                };
                let resp_blob = if cfg.redact_secrets {
                    redact_http_secrets(&dto.response_raw)
                } else {
                    dto.response_raw.clone()
                };
                for (where_label, blob) in [("request", &req_blob), ("response", &resp_blob)] {
                    for line in blob.lines() {
                        let matched = match &compiled {
                            Some(re) => re.is_match(line),
                            None => {
                                if case_sensitive {
                                    line.contains(query)
                                } else {
                                    line.to_lowercase().contains(&needle_lower)
                                }
                            }
                        };
                        if matched {
                            let clean_line = sanitize_untrusted_text(line.trim());
                            let (snip, _) = truncate_utf8(&clean_line, 180);
                            snippets.push(serde_json::json!({ "part": where_label, "line": snip }));
                            if snippets.len() >= 3 {
                                break;
                            }
                        }
                    }
                }
                if !snippets.is_empty() {
                    hits.push(serde_json::json!({
                        "id": dto.id,
                        "method": dto.method,
                        "host": dto.host,
                        "url": dto.url,
                        "statusCode": dto.status_code,
                        "matches": snippets
                    }));
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            let n = hits.len();
            Ok((
                serde_json::json!({ "query": query, "count": n, "results": hits }),
                format!("{} matches for '{}'", n, query),
            ))
        }

        "get_site_map" => {
            let in_scope_only = args.get("in_scope_only").and_then(|v| v.as_bool()).unwrap_or(false);
            let deleted = state.deleted_ids.read().unwrap().clone();
            let idx = state.entry_index.lock().unwrap();
            let mut by_host: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
            let mut seen: HashSet<(String, String, String)> = HashSet::new();
            for (id, e) in idx.iter().rev() {
                if deleted.contains(id) {
                    continue;
                }
                let dto = entry_to_dto(*id, state, e);
                if in_scope_only && !dto.in_scope {
                    continue;
                }
                let key = (dto.host.clone(), dto.method.clone(), dto.path.clone());
                if seen.insert(key) {
                    by_host.entry(dto.host.clone()).or_default().push(serde_json::json!({
                        "entryId": dto.id,
                        "method": dto.method,
                        "path": dto.path,
                        "statusCode": dto.status_code,
                        "mimeType": dto.mime_type,
                        "inScope": dto.in_scope,
                    }));
                }
            }
            let mut hosts: Vec<serde_json::Value> = by_host
                .into_iter()
                .map(|(host, endpoints)| {
                    serde_json::json!({
                        "host": host,
                        "endpointCount": endpoints.len(),
                        "endpoints": endpoints
                    })
                })
                .collect();
            hosts.sort_by(|a, b| a["host"].as_str().cmp(&b["host"].as_str()));
            let count = hosts.len();
            Ok((
                serde_json::json!({ "hostCount": count, "hosts": hosts }),
                format!("{} hosts", count),
            ))
        }

        "list_scope_rules" => {
            let rules = project::snapshot_scope_rules(state);
            let n = rules.len();
            Ok((serde_json::json!({ "count": n, "rules": rules }), format!("{} scope rules", n)))
        }

        "list_ws_history" => {
            let host_q = args.get("host").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let dir_q = args.get("direction").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let search_q = args.get("search").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).min(200) as usize;
            let idx = state.ws_index.lock().unwrap();
            let mut out = Vec::new();
            for (id, m) in idx.iter().rev() {
                let dto = ws_to_dto(*id, m);
                if let Some(ref hq) = host_q {
                    if !dto.host.to_lowercase().contains(hq) {
                        continue;
                    }
                }
                if let Some(ref dq) = dir_q {
                    if !dto.direction.to_lowercase().contains(dq) {
                        continue;
                    }
                }
                if let Some(ref sq) = search_q {
                    if !dto.payload.to_lowercase().contains(sq) {
                        continue;
                    }
                }
                let (payload_txt, truncated) = truncate_utf8(&dto.payload, max_body);
                out.push(serde_json::json!({
                    "id": dto.id,
                    "connectionId": dto.connection_id,
                    "host": dto.host,
                    "url": dto.url,
                    "direction": dto.direction,
                    "opcode": dto.opcode,
                    "length": dto.length,
                    "time": dto.time,
                    "truncated": truncated,
                    "payload": payload_txt,
                }));
                if out.len() >= limit {
                    break;
                }
            }
            let n = out.len();
            Ok((serde_json::json!({ "count": n, "frames": out }), format!("{} ws frames", n)))
        }

        "list_organizer_items" => {
            let col_filter = args.get("collection").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let collections = state.organizer_collections.read().unwrap().clone();
            let idx = state.organizer_index.lock().unwrap();
            let items: Vec<_> = idx
                .iter()
                .rev()
                .map(|(id, it)| organizer_item_to_dto(*id, state, it))
                .filter(|dto| match &col_filter {
                    Some(c) => dto.collection.to_lowercase() == *c,
                    None => true,
                })
                .collect();
            let n = items.len();
            Ok((
                serde_json::json!({ "collections": collections, "count": n, "items": items }),
                format!("{} organizer items", n),
            ))
        }

        "list_issues" => {
            let list: Vec<IssueItemDto> = state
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
                .collect();
            let n = list.len();
            Ok((serde_json::json!({ "count": n, "issues": list }), format!("{} issues", n)))
        }

        "decoder_transform" => {
            let input = args
                .get("input")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'input'".to_string(), false))?;
            let op = args
                .get("op")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'op'".to_string(), false))?;
            let kind = args
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("decode");
            let step_val = serde_json::json!({
                "enabled": true,
                "kind": kind,
                "format": op,
                "op": op,
                "params": args.get("params").cloned().unwrap_or(serde_json::Value::Null),
            });
            let step: DecoderStepDto = serde_json::from_value(step_val)
                .map_err(|e| (format!("Invalid decoder step: {}", e), false))?;
            let output = decoder_pipeline(input.to_string(), vec![step]);
            Ok((
                serde_json::json!({ "op": op, "output": output }),
                format!("op={} ({} bytes)", op, output.len()),
            ))
        }

        "decoder_smart_decode" => {
            let input = args
                .get("input")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'input'".to_string(), false))?;
            let mut current = input.to_string();
            let mut applied: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            seen.insert(current.clone());
            for _ in 0..8 {
                let direct = decoder_smart_decode(current.clone());
                if direct.format != "None" && direct.output != current && seen.insert(direct.output.clone()) {
                    applied.push(direct.format);
                    current = direct.output;
                    continue;
                }
                let analysis = decoder_analyze(current.clone());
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
                    let next_out = decoder_pipeline(current.clone(), vec![step]);
                    if next_out != current && !next_out.starts_with('[') && seen.insert(next_out.clone()) {
                        applied.push(label);
                        current = next_out;
                        continue;
                    }
                }
                break;
            }
            let fmt_label = if applied.is_empty() {
                "None".to_string()
            } else {
                applied.join(" -> ")
            };
            let sum = format!("{} ({} B)", fmt_label, current.len());
            Ok((
                serde_json::json!({
                    "format": fmt_label,
                    "steps": applied,
                    "output": current,
                }),
                sum,
            ))
        }

        "decoder_recipe" => {
            let input = args
                .get("input")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'input'".to_string(), false))?;
            let raw_steps = args
                .get("steps")
                .and_then(|v| v.as_array())
                .ok_or_else(|| ("Missing required array parameter 'steps'".to_string(), false))?;
            let mut steps = Vec::with_capacity(raw_steps.len());
            for item in raw_steps {
                let op = item.get("op").and_then(|v| v.as_str()).unwrap_or("");
                let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("decode");
                let step_val = serde_json::json!({
                    "enabled": true,
                    "kind": kind,
                    "format": op,
                    "op": op,
                    "params": item.get("params").cloned().unwrap_or(serde_json::Value::Null),
                });
                let step: DecoderStepDto = serde_json::from_value(step_val)
                    .map_err(|e| (format!("Invalid recipe step: {}", e), false))?;
                steps.push(step);
            }
            let count = steps.len();
            let output = decoder_pipeline(input.to_string(), steps);
            Ok((
                serde_json::json!({ "stepsCount": count, "output": output }),
                format!("{} step(s) -> {} B", count, output.len()),
            ))
        }

        "decoder_analyze" => {
            let input = args
                .get("input")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'input'".to_string(), false))?;
            let analysis = decoder_analyze(input.to_string());
            let sum = format!(
                "{} format(s), {:.2} bits/B",
                analysis.recognized_encoding.len(),
                analysis.bits_per_byte
            );
            Ok((serde_json::to_value(&analysis).unwrap_or_default(), sum))
        }

        "update_entry_note" => {
            let target_id = args
                .get("id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ("Missing required integer parameter 'id'".to_string(), false))?;
            let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
            let notes = args.get("notes").and_then(|v| v.as_str()).map(|s| s.to_string());
            let highlight = args.get("highlight").and_then(|v| v.as_str()).map(|s| s.to_string());

            let idx = state.entry_index.lock().unwrap();
            let (_, entry) = idx
                .iter()
                .find(|(id, _)| *id == target_id)
                .ok_or_else(|| (format!("History entry {} not found", target_id), false))?;
            if clear {
                entry.set_notes(None);
                entry.set_highlight(None);
                state.highlights.write().unwrap().remove(&target_id);
            } else {
                if let Some(ref n) = notes {
                    if n.trim().is_empty() {
                        entry.set_notes(None);
                    } else {
                        entry.set_notes(Some(n.clone()));
                    }
                }
                if let Some(ref hl) = highlight {
                    let norm = if hl.trim().is_empty() {
                        None
                    } else {
                        normalize_highlight_color(Some(hl.clone()))
                    };
                    entry.set_highlight(norm.clone());
                    if norm.is_none() {
                        state.highlights.write().unwrap().remove(&target_id);
                    } else {
                        state.highlights.write().unwrap().insert(target_id, norm);
                    }
                }
            }
            project::mark_project_dirty(state);
            state.mcp.emit_event("mcp-state-changed", serde_json::json!({ "scope": "history", "id": target_id }));
            Ok((
                serde_json::json!({ "updated": true, "cleared": clear, "id": target_id }),
                format!(
                    "{} entry #{}",
                    if clear { "cleared" } else { "updated" },
                    target_id
                ),
            ))
        }

        "add_organizer_item" => {
            let collection = args
                .get("collection")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Inbox")
                .to_string();
            let status = args
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("New")
                .to_string();
            let notes = args.get("notes").and_then(|v| v.as_str()).unwrap_or("").to_string();

            let (host, req_raw, resp_raw, tool) = if let Some(entry_id) = args.get("entry_id").and_then(|v| v.as_u64()) {
                let idx = state.entry_index.lock().unwrap();
                let (_, entry) = idx
                    .iter()
                    .find(|(id, _)| *id == entry_id)
                    .ok_or_else(|| (format!("History entry {} not found", entry_id), false))?;
                let dto = entry_to_dto(entry_id, state, entry);
                (dto.host, dto.request_raw, dto.response_raw, "MCP".to_string())
            } else {
                let host = args
                    .get("host")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ("Provide either 'entry_id' or 'host'".to_string(), false))?
                    .to_string();
                let req_raw = args.get("request_raw").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let resp_raw = args.get("response_raw").and_then(|v| v.as_str()).unwrap_or("").to_string();
                (host, req_raw, resp_raw, "MCP".to_string())
            };

            ensure_collection_registered(state, &collection);
            let mut org = OrganizerItem::new();
            org.collection = Some(collection.clone());
            org.source_tool = tool;
            org.status = Some(status);
            org.notes = notes;
            org.service = HttpService::parse(&host);
            org.request = Some(HttpMessage::new(req_raw.into_bytes()));
            org.response = Some(HttpMessage::new(resp_raw.into_bytes()));
            org.time = project::now_epoch_ms();
            let arc = Arc::new(org);
            state.ctx.organizer().add(&arc);
            let id = state.next_id.fetch_add(1, Ordering::SeqCst);
            state.organizer_item_collection.write().unwrap().insert(id, collection.clone());
            state.organizer_index.lock().unwrap().push((id, Arc::clone(&arc)));
            let dto = organizer_item_to_dto(id, state, &arc);
            project::mark_project_dirty(state);
            state.mcp.emit_event("mcp-state-changed", serde_json::json!({ "scope": "organizer", "id": id }));
            Ok((
                serde_json::to_value(&dto).unwrap_or(serde_json::json!({ "id": id })),
                format!("added item #{} to {}", id, collection),
            ))
        }

        "delete_organizer_item" => {
            let target_id = args.get("id").and_then(|v| v.as_u64());
            let target_col = args
                .get("collection")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let remove_empty_col = args
                .get("remove_empty_collection")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if target_id.is_none() && target_col.is_none() {
                return Err((
                    "Provide either 'id' (integer) or 'collection' (string) to delete Organizer item(s)."
                        .to_string(),
                    false,
                ));
            }

            let mut deleted_ids: Vec<u64> = Vec::new();
            if let Some(id) = target_id {
                state.organizer_item_collection.write().unwrap().remove(&id);
                let mut idx = state.organizer_index.lock().unwrap();
                if let Some(pos) = idx.iter().position(|(eid, _)| *eid == id) {
                    let (_, old) = idx.remove(pos);
                    state.ctx.organizer().remove(&old);
                    deleted_ids.push(id);
                } else {
                    return Err((format!("Organizer item {} not found", id), false));
                }
            } else if let Some(ref col_name) = target_col {
                let col_lower = col_name.to_lowercase();
                let mut idx = state.organizer_index.lock().unwrap();
                let mut kept = Vec::with_capacity(idx.len());
                for (eid, item) in idx.drain(..) {
                    let item_col = state
                        .organizer_item_collection
                        .read()
                        .unwrap()
                        .get(&eid)
                        .cloned()
                        .or_else(|| item.collection.clone())
                        .unwrap_or_else(|| "Inbox".to_string());
                    if item_col.to_lowercase() == col_lower {
                        state.ctx.organizer().remove(&item);
                        state.organizer_item_collection.write().unwrap().remove(&eid);
                        deleted_ids.push(eid);
                    } else {
                        kept.push((eid, item));
                    }
                }
                *idx = kept;
                drop(idx);

                if remove_empty_col && col_lower != "inbox" {
                    let mut cols = state.organizer_collections.write().unwrap();
                    cols.retain(|c| c.to_lowercase() != col_lower);
                }
            }

            if !deleted_ids.is_empty() || remove_empty_col {
                project::mark_project_dirty(state);
                state.mcp.emit_event(
                    "mcp-state-changed",
                    serde_json::json!({ "scope": "organizer", "deletedIds": deleted_ids }),
                );
            }
            let count = deleted_ids.len();
            let sum = match target_id {
                Some(id) => format!("deleted organizer item #{}", id),
                None => format!(
                    "deleted {} item(s) from {}",
                    count,
                    target_col.as_deref().unwrap_or("")
                ),
            };
            Ok((
                serde_json::json!({
                    "deletedCount": count,
                    "deletedIds": deleted_ids,
                    "collection": target_col,
                    "removedCollection": remove_empty_col && target_col.as_deref().map(|c| !c.eq_ignore_ascii_case("inbox")).unwrap_or(false),
                }),
                sum,
            ))
        }

        "set_scope_rules" => {
            let append = args.get("append").and_then(|v| v.as_bool()).unwrap_or(true);
            let arr = args
                .get("rules")
                .and_then(|v| v.as_array())
                .ok_or_else(|| ("Missing required array 'rules'".to_string(), false))?;
            let mut next = if append {
                project::snapshot_scope_rules(state)
            } else {
                Vec::new()
            };
            for (i, item) in arr.iter().enumerate() {
                let prefix = item
                    .get("prefix")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ("Each scope rule requires 'prefix'".to_string(), false))?;
                let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("include");
                let include_subdomains = item
                    .get("include_subdomains")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let enabled = item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                next.push(ScopeRuleDto {
                    id: format!("mcp-sc-{}", next.len() + i),
                    enabled,
                    kind: if kind == "exclude" { "exclude" } else { "include" }.to_string(),
                    prefix: prefix.to_string(),
                    include_subdomains,
                });
            }
            project::apply_scope_rules(state, &next);
            project::mark_project_dirty(state);
            let final_rules = project::snapshot_scope_rules(state);
            state.mcp.emit_event("mcp-state-changed", serde_json::json!({ "scope": "scope" }));
            let n = final_rules.len();
            Ok((
                serde_json::json!({ "count": n, "rules": final_rules }),
                format!("{} total scope rules", n),
            ))
        }

        "send_to_repeater" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'host'".to_string(), false))?;
            let raw_request = args
                .get("raw_request")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'raw_request'".to_string(), false))?;
            let secure = args.get("secure").and_then(|v| v.as_bool()).unwrap_or(true);
            let port = args
                .get("port")
                .and_then(|v| v.as_u64())
                .unwrap_or(if secure { 443 } else { 80 }) as i32;
            let http2 = args.get("http2").and_then(|v| v.as_bool()).unwrap_or(false);
            let title = args.get("title").and_then(|v| v.as_str()).map(|s| s.to_string());
            let payload = serde_json::json!({
                "title": title,
                "host": host,
                "port": port,
                "secure": secure,
                "http2": http2,
                "requestRaw": raw_request
            });
            state.mcp.emit_event("mcp-send-to-repeater", payload.clone());
            Ok((
                serde_json::json!({ "sent": true, "host": host, "port": port }),
                format!("sent to Repeater ({}:{})", host, port),
            ))
        }

        "send_to_intruder" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'target'".to_string(), false))?;
            let marked_request = args
                .get("marked_request")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'marked_request'".to_string(), false))?;
            let attack_type = args
                .get("attack_type")
                .and_then(|v| v.as_str())
                .unwrap_or("Sniper");
            let title = args.get("title").and_then(|v| v.as_str()).map(|s| s.to_string());
            let payloads: Vec<String> = args
                .get("payloads")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let payload = serde_json::json!({
                "title": title,
                "target": target,
                "attackType": attack_type,
                "markedRequest": marked_request,
                "payloads": payloads
            });
            state.mcp.emit_event("mcp-send-to-intruder", payload);
            Ok((
                serde_json::json!({ "sent": true, "target": target }),
                format!("sent to Intruder ({})", target),
            ))
        }

        "save_project" => {
            let (mode, path_opt, name, auto_save) = {
                let proj = state.project.read().unwrap();
                (proj.mode.clone(), proj.file_path.clone(), proj.name.clone(), proj.auto_save)
            };
            if mode != "disk" {
                return Err((
                    "Active session is a Temporary project without a disk file.".to_string(),
                    false,
                ));
            }
            let p = path_opt.ok_or_else(|| ("Project file path missing.".to_string(), false))?;
            let saved = project::save_project_to_path(state, Path::new(&p), &name, auto_save, None)
                .map_err(|e| (e, false))?;
            state.mcp.emit_event("mcp-state-changed", serde_json::json!({ "scope": "project" }));
            Ok((
                serde_json::to_value(&saved).unwrap_or_default(),
                format!("saved {}", saved.name),
            ))
        }

        "send_http_request" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'host'".to_string(), false))?;
            let raw_request = args
                .get("raw_request")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'raw_request'".to_string(), false))?;
            let secure = args.get("secure").and_then(|v| v.as_bool()).unwrap_or(true);
            let port = args
                .get("port")
                .and_then(|v| v.as_u64())
                .unwrap_or(if secure { 443 } else { 80 }) as i32;
            let http2 = args.get("http2").and_then(|v| v.as_bool()).unwrap_or(false);
            let follow_redirects = args.get("follow_redirects").and_then(|v| v.as_bool()).unwrap_or(false);

            let req_path = raw_request
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1));
            check_active_target_guard(state, &cfg, host, port, secure, req_path)?;

            let svc = HttpService::new(host.to_string(), port, secure);
            let normalized = ensure_crlf(raw_request);
            let msg = HttpMessage::new(normalized.into_bytes());
            let mut opts = HttpOptions::default();
            opts.mode = if http2 { HttpMode::Http2 } else { HttpMode::Http1 };
            opts.update_content_length = true;
            opts.unpack_gzip = true;
            opts.follow_redirects = follow_redirects;

            let client = HttpClient;
            let res = client.send(&svc, &msg, &opts);
            let elapsed_ms = res.millis;
            if !res.error.is_empty() && res.response.is_none() {
                return Err((format!("HTTP send failed: {}", res.error), false));
            }
            let resp = res
                .response
                .ok_or_else(|| ("Empty HTTP response".to_string(), false))?;
            let status_code = resp.status_code();
            let resp_bytes = resp.raw().to_vec();
            let (resp_text, charset) = decode_http_bytes_for_ctx(&state.ctx, &resp_bytes);

            let entry = LogEntry::new("MCP".to_string(), svc, Some(msg));
            entry.set_response(Some(resp));
            entry.set_duration_millis(elapsed_ms);
            state.ctx.store().add(entry.clone());
            let entry_id = state.next_id.fetch_add(1, Ordering::SeqCst);
            let dto = entry_to_dto(entry_id, state, &entry);
            state.entry_index.lock().unwrap().push((entry_id, entry));
            project::mark_project_dirty(state);
            state.mcp.emit_event("traffic-added", dto);

            let resp_clean = {
                let s = sanitize_untrusted_text(&resp_text);
                if cfg.redact_secrets { redact_http_secrets(&s) } else { s }
            };
            let (resp_trimmed, truncated) = truncate_utf8(&resp_clean, max_body);
            Ok((
                serde_json::json!({
                    "entryId": entry_id,
                    "statusCode": status_code,
                    "elapsedMs": elapsed_ms,
                    "length": resp_bytes.len(),
                    "charset": charset,
                    "secretsRedacted": cfg.redact_secrets,
                    "truncated": truncated,
                    "responseRaw": resp_trimmed,
                }),
                format!("HTTP {} in {}ms (#{} logged)", status_code, elapsed_ms, entry_id),
            ))
        }

        "list_tcp_history" => {
            let target_q = args.get("target").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            let proto_q = args.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            let dir_q = args.get("direction").and_then(|v| v.as_str()).unwrap_or("");
            let search_q = args.get("search").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            let after_id = args.get("after_id").and_then(|v| v.as_u64());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;

            let all = crate::tcp_proxy::list_tcp_history(state);
            let max_id = all.iter().map(|p| p.id).max().unwrap_or(0);
            let mut matched: Vec<serde_json::Value> = all
                .into_iter()
                .rev()
                .filter(|p| {
                    if let Some(min_id) = after_id {
                        if p.id <= min_id {
                            return false;
                        }
                    }
                    if !target_q.is_empty() && !p.target.to_lowercase().contains(&target_q) {
                        return false;
                    }
                    if !proto_q.is_empty() && p.protocol.to_lowercase() != proto_q {
                        return false;
                    }
                    if !dir_q.is_empty() && !p.direction.eq_ignore_ascii_case(dir_q) {
                        return false;
                    }
                    if !search_q.is_empty() {
                        let hay = format!("{} {} {} {}", p.summary, p.text_preview, p.notes, p.target).to_lowercase();
                        if !hay.contains(&search_q) {
                            return false;
                        }
                    }
                    true
                })
                .map(|p| {
                    serde_json::json!({
                        "id": p.id,
                        "connectionId": p.connection_id,
                        "time": p.time,
                        "direction": p.direction,
                        "target": p.target,
                        "tls": p.tls,
                        "protocol": p.protocol,
                        "summary": sanitize_untrusted_text(&p.summary),
                        "length": p.length,
                        "edited": p.edited,
                        "decrypted": p.decrypted_base64.is_some(),
                        "decryptedSummary": p.decrypted_parsed.as_ref().map(|d| sanitize_untrusted_text(&d.summary)),
                        "notes": p.notes,
                    })
                })
                .collect();
            let total = matched.len();
            matched.truncate(limit);
            let n = matched.len();
            Ok((
                serde_json::json!({ "total": total, "maxId": max_id, "returned": n, "packets": matched }),
                format!("{} TCP packets", n),
            ))
        }

        "get_tcp_packet" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ("Missing required integer parameter 'id'".to_string(), false))?;
            let found = crate::tcp_proxy::list_tcp_history(state)
                .into_iter()
                .find(|p| p.id == id)
                .ok_or_else(|| (format!("TCP packet #{} not found", id), false))?;
            let sum = format!("{} {}", found.direction, found.summary);
            Ok((serde_json::to_value(&found).unwrap_or_default(), sum))
        }

        "inspect_binary_payload" => {
            let data = args
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'data'".to_string(), false))?;
            let enc = args.get("encoding").and_then(|v| v.as_str()).unwrap_or("base64");
            let hint = args.get("protocol_hint").and_then(|v| v.as_str()).unwrap_or("auto");
            let bytes = if enc.eq_ignore_ascii_case("hex") {
                crate::protocols::hex_to_bytes(data).map_err(|e| (e, false))?
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(data.trim().as_bytes())
                    .map_err(|e| (format!("Invalid base64: {}", e), false))?
            };
            let inspected = crate::protocols::inspect_payload(&bytes, hint);
            let sum = inspected.summary.clone();
            Ok((serde_json::to_value(&inspected).unwrap_or_default(), sum))
        }

        "list_tcp_listeners" => {
            let list = crate::tcp_proxy::list_tcp_listeners(state);
            let running = list.iter().filter(|l| l.running).count();
            let total = list.len();
            Ok((
                serde_json::json!({ "running": running, "total": total, "listeners": list }),
                format!("{}/{} TCP listeners running", running, total),
            ))
        }

        "build_protocol_packet" => {
            let proto = args
                .get("protocol")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'protocol'".to_string(), false))?;
            let wire: Vec<u8> = match proto {
                "mqtt_publish" => {
                    let topic = args
                        .get("topic")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| ("Missing 'topic' for mqtt_publish".to_string(), false))?;
                    let payload = args.get("payload").and_then(|v| v.as_str()).unwrap_or("");
                    let qos = args.get("qos").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                    let retain = args.get("retain").and_then(|v| v.as_bool()).unwrap_or(false);
                    let pid = args.get("packet_id").and_then(|v| v.as_u64()).map(|n| n as u16);
                    crate::protocols::build_mqtt_publish(
                        topic,
                        payload.as_bytes(),
                        qos,
                        retain,
                        false,
                        pid,
                    )
                }
                "mqtt_connect" => {
                    let cid = args
                        .get("client_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("rustsuite-mcp");
                    let user = args.get("username").and_then(|v| v.as_str());
                    let pass = args.get("password").and_then(|v| v.as_str());
                    crate::protocols::build_mqtt_connect(cid, user, pass, 60, true)
                }
                "mqtt_subscribe" => {
                    let topic = args
                        .get("topic")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| ("Missing 'topic' for mqtt_subscribe".to_string(), false))?;
                    let qos = args.get("qos").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                    let pid = args.get("packet_id").and_then(|v| v.as_u64()).unwrap_or(1) as u16;
                    crate::protocols::build_mqtt_subscribe(pid, topic, qos)
                }
                "protobuf" | "grpc" => {
                    let raw_fields = args
                        .get("fields")
                        .cloned()
                        .ok_or_else(|| ("Missing 'fields' array".to_string(), false))?;
                    let fields: Vec<crate::protocols::ProtobufFieldEditDto> =
                        serde_json::from_value(raw_fields)
                            .map_err(|e| (format!("Invalid fields: {}", e), false))?;
                    if proto == "grpc" {
                        crate::protocols::encode_grpc_frame(false, &fields)
                            .map_err(|e| (e, false))?
                    } else {
                        crate::protocols::encode_protobuf_fields(&fields)
                            .map_err(|e| (e, false))?
                    }
                }
                other => {
                    return Err((format!("Unsupported protocol '{}'", other), false));
                }
            };
            let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
            let hex = crate::protocols::bytes_to_hex(&wire, 512);
            Ok((
                serde_json::json!({
                    "protocol": proto,
                    "length": wire.len(),
                    "base64": b64,
                    "hex": hex,
                }),
                format!("built {} ({} B)", proto, wire.len()),
            ))
        }

        "tcp_send_packet" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'host'".to_string(), false))?;
            let port = args
                .get("port")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ("Missing required parameter 'port'".to_string(), false))?
                as u16;
            let data = args
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("Missing required parameter 'data'".to_string(), false))?;
            let enc = args.get("encoding").and_then(|v| v.as_str()).unwrap_or("base64");
            let tls = args.get("tls").and_then(|v| v.as_bool()).unwrap_or(false);
            check_active_target_guard(state, &cfg, host, port as i32, tls, None)?;
            let hint = args
                .get("protocol_hint")
                .and_then(|v| v.as_str())
                .unwrap_or("auto");
            let timeout_ms = args.get("read_timeout_ms").and_then(|v| v.as_u64());
            let bytes = if enc.eq_ignore_ascii_case("hex") {
                crate::protocols::hex_to_bytes(data).map_err(|e| (e, false))?
            } else if enc.eq_ignore_ascii_case("utf8") {
                data.as_bytes().to_vec()
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(data.trim().as_bytes())
                    .map_err(|e| (format!("Invalid base64: {}", e), false))?
            };
            let req = crate::tcp_proxy::TcpRepeaterRequestDto {
                host: host.to_string(),
                port,
                tls,
                protocol_hint: hint.to_string(),
                payload_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                auto_encrypt: args
                    .get("auto_encrypt")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                codec_listener_id: args.get("codec_listener_id").and_then(|v| v.as_u64()),
                codec_override: None,
                read_timeout_ms: timeout_ms,
                max_read_bytes: None,
            };
            let resp = crate::tcp_proxy::execute_tcp_repeater(state, req);
            let sum = if let Some(ref err) = resp.error {
                format!("error: {}", err)
            } else {
                format!("sent {} B, recv {} B ({}ms)", resp.sent_bytes, resp.received_bytes, resp.elapsed_ms)
            };
            Ok((serde_json::to_value(&resp).unwrap_or_default(), sum))
        }

        "get_tcp_codec" => {
            let lid = args.get("listener_id").and_then(|v| v.as_u64());
            let cfg = crate::tcp_proxy::current_tcp_codec(state, lid);
            let listeners: Vec<serde_json::Value> = crate::tcp_proxy::list_tcp_listeners(state)
                .into_iter()
                .map(|l| {
                    serde_json::json!({
                        "id": l.id,
                        "name": l.name,
                        "listenPort": l.listen_port,
                        "codecEnabled": l.codec.enabled,
                        "codecSummary": l.codec_summary,
                    })
                })
                .collect();
            let profiles = crate::tcp_proxy::list_tcp_codec_profiles(state);
            let label = crate::tcp_proxy::codec_summary_label(&cfg);
            let sum = if cfg.enabled && !label.is_empty() {
                format!("enabled ({})", label)
            } else {
                format!("{} listener(s)", listeners.len())
            };
            Ok((
                serde_json::json!({
                    "listenerId": lid,
                    "enabled": cfg.enabled,
                    "mode": cfg.mode,
                    "splitDirections": cfg.split_directions,
                    "summary": label,
                    "listeners": listeners,
                    "profileCount": profiles.len(),
                }),
                sum,
            ))
        }

        "decrypt_tcp_payload" => {
            let mut pkt_dir = args
                .get("direction")
                .and_then(|v| v.as_str())
                .unwrap_or("C->S")
                .to_string();
            let mut pkt_conn_id = 0u64;
            let mut pkt_seq = 1u64;
            let mut pkt_target = String::new();
            let mut pkt_listener_id = args.get("listener_id").and_then(|v| v.as_u64());

            let raw_bytes: Vec<u8> = if let Some(pid) = args.get("packet_id").and_then(|v| v.as_u64()) {
                let pkt = crate::tcp_proxy::list_tcp_history(state)
                    .into_iter()
                    .find(|p| p.id == pid)
                    .ok_or_else(|| (format!("TCP packet #{} not found", pid), false))?;
                pkt_dir = pkt.direction.clone();
                pkt_conn_id = pkt.connection_id;
                pkt_seq = pkt.packet_seq;
                pkt_target = pkt.target.clone();
                if pkt_listener_id.is_none() && pkt.listener_id > 0 {
                    pkt_listener_id = Some(pkt.listener_id);
                }
                base64::engine::general_purpose::STANDARD
                    .decode(pkt.raw_base64.as_bytes())
                    .map_err(|e| (format!("Invalid stored base64: {}", e), false))?
            } else if let Some(data) = args.get("data").and_then(|v| v.as_str()) {
                let enc = args.get("encoding").and_then(|v| v.as_str()).unwrap_or("base64");
                if enc.eq_ignore_ascii_case("hex") {
                    crate::protocols::hex_to_bytes(data).map_err(|e| (e, false))?
                } else {
                    base64::engine::general_purpose::STANDARD
                        .decode(data.trim().as_bytes())
                        .map_err(|e| (format!("Invalid base64: {}", e), false))?
                }
            } else {
                return Err(("Provide either 'packet_id' or 'data'".to_string(), false));
            };

            let cfg = if let Some(algorithm) = args.get("algorithm").and_then(|v| v.as_str()) {
                let mut stages = Vec::new();
                if args
                    .get("base64_unwrap")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    stages.push(crate::tcp_proxy::TcpCodecStageDto {
                        id: "b64".to_string(),
                        kind: "base64".to_string(),
                        ..crate::tcp_proxy::TcpCodecStageDto::default()
                    });
                }
                let default_iv_len = if algorithm.eq_ignore_ascii_case("aes-gcm") {
                    12
                } else {
                    16
                };
                stages.push(crate::tcp_proxy::TcpCodecStageDto {
                    id: "main".to_string(),
                    kind: algorithm.to_string(),
                    key: args.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    key_encoding: args
                        .get("key_encoding")
                        .and_then(|v| v.as_str())
                        .unwrap_or("utf8")
                        .to_string(),
                    iv: args.get("iv").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    iv_encoding: args
                        .get("iv_encoding")
                        .and_then(|v| v.as_str())
                        .unwrap_or("utf8")
                        .to_string(),
                    iv_mode: args
                        .get("iv_mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("fixed")
                        .to_string(),
                    iv_len: default_iv_len,
                    padding: args
                        .get("padding")
                        .and_then(|v| v.as_str())
                        .unwrap_or("pkcs7")
                        .to_string(),
                    ..crate::tcp_proxy::TcpCodecStageDto::default()
                });
                let skip_prefix = args
                    .get("skip_prefix_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let skip_suffix = args
                    .get("skip_suffix_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let json_path = args
                    .get("json_field_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let target_scope = if args
                    .get("apply_to_mqtt_payload")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    "mqtt_payload".to_string()
                } else if !json_path.is_empty() {
                    "json_field".to_string()
                } else if skip_prefix > 0 || skip_suffix > 0 {
                    "offset".to_string()
                } else {
                    "whole".to_string()
                };
                crate::tcp_proxy::TcpCodecConfigDto {
                    enabled: true,
                    mode: "pipeline".to_string(),
                    both: crate::tcp_proxy::TcpCodecDirectionPipelineDto {
                        enabled: true,
                        stages,
                        framing: crate::tcp_proxy::TcpFramingRuleDto {
                            target_scope,
                            skip_prefix_bytes: skip_prefix,
                            skip_suffix_bytes: skip_suffix,
                            json_field_path: json_path,
                            ..crate::tcp_proxy::TcpFramingRuleDto::default()
                        },
                        ..crate::tcp_proxy::TcpCodecDirectionPipelineDto::default()
                    },
                    ..crate::tcp_proxy::TcpCodecConfigDto::default()
                }
            } else {
                let mut c = crate::tcp_proxy::current_tcp_codec(state, pkt_listener_id);
                c.enabled = true;
                c
            };

            let orig_parsed = crate::protocols::inspect_payload(&raw_bytes, "auto");
            let mut rt = crate::tcp_proxy::CodecRuntimeState::default();
            let meta = crate::tcp_proxy::PacketMeta {
                connection_id: pkt_conn_id,
                packet_seq: pkt_seq,
                direction: &pkt_dir,
                target: &pkt_target,
            };
            let res = crate::tcp_proxy::decrypt_packet_detailed(
                &raw_bytes,
                &orig_parsed,
                &meta,
                &cfg,
                &mut rt,
                true,
            );
            if res.ok {
                let sum = format!("{} -> {}", res.algorithm, res.parsed.summary);
                Ok((serde_json::to_value(&res).unwrap_or_default(), sum))
            } else {
                Err((
                    res.error
                        .or(res.skip_reason)
                        .unwrap_or_else(|| "Decryption failed".to_string()),
                    false,
                ))
            }
        }

        "set_intercept" => {
            let enabled = args
                .get("enabled")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| ("Missing required boolean parameter 'enabled'".to_string(), false))?;
            state.proxy.intercepting_enabled.store(enabled, Ordering::SeqCst);
            if !enabled {
                state.proxy.intercept_queue().release_all();
            }
            state.mcp.emit_event("mcp-state-changed", serde_json::json!({ "scope": "proxy" }));
            Ok((
                serde_json::json!({ "interceptEnabled": enabled }),
                format!("intercept {}", if enabled { "enabled" } else { "disabled" }),
            ))
        }

        "browser_status" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let proxy_port = active_proxy_listener_port(state);
            let cdp_setting = BrowserFlags::cdp_enabled(Some(&state.proxy.settings()));
            let intercept_on = state.proxy.intercepting_enabled.load(Ordering::SeqCst);
            if let Some(port) = state.browser_cdp.port() {
                let active_id = state.browser_cdp.active_tab();
                match crate::browser_cdp::get_version(port) {
                    Ok(ver) => {
                        let tabs = crate::browser_cdp::list_tabs(port, active_id.as_deref())
                            .unwrap_or_default();
                        let active_tab = tabs.iter().find(|t| t.active).cloned();
                        let tab_count = tabs.len();
                        Ok((
                            serde_json::json!({
                                "running": true,
                                "cdpEnabledSetting": cdp_setting,
                                "cdpHost": "127.0.0.1",
                                "cdpPort": port,
                                "proxyPort": proxy_port,
                                "interceptEnabled": intercept_on,
                                "browser": ver.browser,
                                "protocolVersion": ver.protocol_version,
                                "userAgent": ver.user_agent,
                                "tabCount": tab_count,
                                "activeTab": active_tab,
                            }),
                            format!("running ({} tab(s), cdp :{})", tab_count, port),
                        ))
                    }
                    Err(e) => {
                        state.browser_cdp.set_port(None);
                        Ok((
                            serde_json::json!({
                                "running": false,
                                "cdpEnabledSetting": cdp_setting,
                                "proxyPort": proxy_port,
                                "interceptEnabled": intercept_on,
                                "tabCount": 0,
                                "stalePortCleared": port,
                                "error": e,
                            }),
                            "not running (cleared stale CDP port)".to_string(),
                        ))
                    }
                }
            } else {
                Ok((
                    serde_json::json!({
                        "running": false,
                        "cdpEnabledSetting": cdp_setting,
                        "proxyPort": proxy_port,
                        "interceptEnabled": intercept_on,
                        "tabCount": 0,
                    }),
                    "not running".to_string(),
                ))
            }
        }

        "browser_list_tabs" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let active_id = state.browser_cdp.active_tab();
            let tabs = crate::browser_cdp::list_tabs(port, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;
            if let Some(act) = tabs.iter().find(|t| t.active) {
                state.browser_cdp.set_active_tab(Some(act.id.clone()));
            }
            let count = tabs.len();
            Ok((
                serde_json::json!({ "count": count, "tabs": tabs }),
                format!("{} open tab(s)", count),
            ))
        }

        "browser_get_page_info" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let req_tab = args.get("tab_id").and_then(|v| v.as_str());
            let max_text = args
                .get("max_text_chars")
                .and_then(|v| v.as_u64())
                .unwrap_or(4000) as usize;
            let active_id = state.browser_cdp.active_tab();
            let tab = crate::browser_cdp::resolve_target_tab(port, req_tab, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;
            let info = crate::browser_cdp::get_page_info(&tab, max_text)
                .map_err(|e| map_cdp_error(state, port, e))?;
            state.browser_cdp.set_active_tab(Some(tab.id.clone()));
            let url = info.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url);
            Ok((info.clone(), format!("inspected {}", url)))
        }

        "browser_screenshot" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let req_tab = args.get("tab_id").and_then(|v| v.as_str());
            let format = args
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("png");
            let quality = args
                .get("quality")
                .and_then(|v| v.as_u64())
                .map(|q| q.min(100) as u8);
            let full_page = args
                .get("full_page")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let active_id = state.browser_cdp.active_tab();
            let tab = crate::browser_cdp::resolve_target_tab(port, req_tab, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;
            let shot = crate::browser_cdp::capture_screenshot(&tab, format, quality, full_page)
                .map_err(|e| map_cdp_error(state, port, e))?;
            state.browser_cdp.set_active_tab(Some(tab.id.clone()));
            let sum = format!(
                "{} {}x{} ({:.1} KB)",
                shot.mime_type,
                shot.viewport_width,
                shot.viewport_height,
                shot.byte_len as f64 / 1024.0
            );
            Ok((
                serde_json::json!({
                    "tabId": shot.tab_id,
                    "url": shot.url,
                    "title": shot.title,
                    "mimeType": shot.mime_type,
                    "byteLen": shot.byte_len,
                    "fullPage": shot.full_page,
                    "viewportWidth": shot.viewport_width,
                    "viewportHeight": shot.viewport_height,
                    "__mcpImage": {
                        "data": shot.base64_data,
                        "mimeType": shot.mime_type
                    }
                }),
                sum,
            ))
        }

        "browser_get_storage" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let req_tab = args.get("tab_id").and_then(|v| v.as_str());
            let all_cookies = args
                .get("all_cookies")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let active_id = state.browser_cdp.active_tab();
            let tab = crate::browser_cdp::resolve_target_tab(port, req_tab, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;
            let storage = crate::browser_cdp::get_storage(&tab, all_cookies)
                .map_err(|e| map_cdp_error(state, port, e))?;
            state.browser_cdp.set_active_tab(Some(tab.id.clone()));
            let cookie_count = storage
                .get("cookieCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            Ok((storage, format!("{} cookie(s) + web storage", cookie_count)))
        }

        "browser_launch" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let raw_url = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let validated_url = match raw_url {
                Some(u) => Some(crate::browser_cdp::validate_navigable_url(u).map_err(|e| (e, false))?),
                None => None,
            };
            let relax_security = args
                .get("relax_security")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            // Reuse an already running proxied Chromium with live CDP if healthy
            if let Some(existing_port) = state.browser_cdp.port() {
                if let Ok(ver) = crate::browser_cdp::get_version(existing_port) {
                    let mut opened_tab = None;
                    if let Some(ref target_url) = validated_url {
                        if let Ok(new_tab) =
                            crate::browser_cdp::open_new_tab(existing_port, Some(target_url))
                        {
                            state.browser_cdp.set_active_tab(Some(new_tab.id.clone()));
                            opened_tab = Some(new_tab);
                        }
                    }
                    let active_id = state.browser_cdp.active_tab();
                    let tabs = crate::browser_cdp::list_tabs(existing_port, active_id.as_deref())
                        .unwrap_or_default();
                    return Ok((
                        serde_json::json!({
                            "launched": false,
                            "alreadyRunning": true,
                            "cdpPort": existing_port,
                            "proxyPort": active_proxy_listener_port(state),
                            "browser": ver.browser,
                            "openedTab": opened_tab,
                            "tabs": tabs,
                        }),
                        format!("reused running Chromium (cdp :{})", existing_port),
                    ));
                } else {
                    state.browser_cdp.set_port(None);
                }
            }

            let before_id = current_max_history_id(state);
            if let Some(err) =
                launch_proxy_browser(state, validated_url.as_deref(), relax_security, true)
            {
                return Err((err, false));
            }
            let cdp_port = ensure_browser_cdp_port(state)?;
            let ver = crate::browser_cdp::wait_until_cdp_ready(cdp_port, 9000)
                .map_err(|e| map_cdp_error(state, cdp_port, e))?;

            // Wait briefly for Chromium's initial page tab to register AND transition off about:blank
            let expect_non_blank = validated_url
                .as_deref()
                .map(|u| !u.eq_ignore_ascii_case("about:blank"))
                .unwrap_or(true);
            let mut tabs = Vec::new();
            for _ in 0..16 {
                tabs = crate::browser_cdp::list_tabs(cdp_port, None).unwrap_or_default();
                let ready = tabs.first().map(|t| {
                    !expect_non_blank || (!t.url.is_empty() && t.url != "about:blank")
                }).unwrap_or(false);
                if ready {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }

            // If a specific URL was requested, ensure Chromium actually finishes loading it
            // (never returning a premature about:blank or in-flight redirect)
            let mut nav_info = None;
            if let (Some(ref target_url), Some(first)) = (&validated_url, tabs.first()) {
                if !target_url.eq_ignore_ascii_case("about:blank") {
                    let intercept_on = state.proxy.intercepting_enabled.load(Ordering::SeqCst);
                    if first.url.is_empty() || first.url == "about:blank" {
                        let wait_ms = if intercept_on { 2500 } else { 8000 };
                        if let Ok(nav) = crate::browser_cdp::navigate_tab(
                            first,
                            "goto",
                            Some(target_url),
                            wait_ms,
                            "load",
                        ) {
                            nav_info = Some(nav);
                        }
                    } else if !intercept_on {
                        // Initial CLI URL already started loading: wait up to ~5s for readyState=='complete'
                        for _ in 0..25 {
                            if let Ok(mut sess) = crate::browser_cdp::CdpSession::connect(&first.ws_url, 4) {
                                if let Ok(meta) = sess.eval_value(
                                    "({ url: location.href, title: document.title || '', readyState: document.readyState || '' })",
                                    false,
                                ) {
                                    let rs = meta.get("readyState").and_then(|v| v.as_str()).unwrap_or("");
                                    let u = meta.get("url").and_then(|v| v.as_str()).unwrap_or("");
                                    if rs == "complete" && !u.is_empty() && u != "about:blank" {
                                        nav_info = Some(meta);
                                        break;
                                    }
                                }
                            }
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                    tabs = crate::browser_cdp::list_tabs(cdp_port, Some(&first.id)).unwrap_or(tabs);
                }
            }

            if let Some(first) = tabs.first() {
                state.browser_cdp.set_active_tab(Some(first.id.clone()));
            }
            let captured = collect_captured_requests_since(state, before_id, 25);
            state.mcp.emit_event(
                "mcp-state-changed",
                serde_json::json!({ "scope": "browser", "cdpPort": cdp_port }),
            );
            let mut out = serde_json::json!({
                "launched": true,
                "alreadyRunning": false,
                "cdpPort": cdp_port,
                "proxyPort": active_proxy_listener_port(state),
                "browser": ver.browser,
                "protocolVersion": ver.protocol_version,
                "tabs": tabs,
                "capturedRequestCount": captured.len(),
                "capturedRequests": captured,
            });
            if let Some(nav) = nav_info {
                out["navigation"] = nav;
            }
            Ok((
                out,
                format!("launched {} (cdp :{})", ver.browser, cdp_port),
            ))
        }

        "browser_manage_tabs" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ("Missing required parameter 'action' (new | activate | close | close_browser).".to_string(), false)
                })?;

            match action.as_str() {
                "new" => {
                    let url = args.get("url").and_then(|v| v.as_str());
                    let tab = crate::browser_cdp::open_new_tab(port, url)
                        .map_err(|e| map_cdp_error(state, port, e))?;
                    state.browser_cdp.set_active_tab(Some(tab.id.clone()));
                    let sum = format!("opened tab {} ({})", tab.id, tab.url);
                    Ok((
                        serde_json::json!({ "action": "new", "tab": tab }),
                        sum,
                    ))
                }
                "activate" => {
                    let tab_id = args
                        .get("tab_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| ("Missing required parameter 'tab_id' for activate.".to_string(), false))?;
                    crate::browser_cdp::activate_tab(port, tab_id)
                        .map_err(|e| map_cdp_error(state, port, e))?;
                    state.browser_cdp.set_active_tab(Some(tab_id.to_string()));
                    Ok((
                        serde_json::json!({ "action": "activate", "tabId": tab_id, "activated": true }),
                        format!("activated tab {}", tab_id),
                    ))
                }
                "close" => {
                    let tab_id = args
                        .get("tab_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| ("Missing required parameter 'tab_id' for close.".to_string(), false))?;
                    crate::browser_cdp::close_tab(port, tab_id)
                        .map_err(|e| map_cdp_error(state, port, e))?;
                    if state.browser_cdp.active_tab().as_deref() == Some(tab_id) {
                        state.browser_cdp.set_active_tab(None);
                    }
                    std::thread::sleep(Duration::from_millis(160));
                    let (remaining, window_closed, browser_closed) =
                        match crate::browser_cdp::list_tabs(port, None) {
                            Ok(list) if !list.is_empty() => {
                                state.browser_cdp.set_active_tab(Some(list[0].id.clone()));
                                (list, false, false)
                            }
                            Ok(_) => {
                                // macOS Chromium keeps the process alive with 0 windows after closing
                                // the last tab; open_new_tab recovers via Target.createTarget(newWindow=true).
                                let still_alive = crate::browser_cdp::get_version(port).is_ok();
                                if !still_alive {
                                    state.browser_cdp.set_port(None);
                                }
                                (Vec::new(), true, !still_alive)
                            }
                            Err(_) => {
                                state.browser_cdp.set_port(None);
                                (Vec::new(), true, true)
                            }
                        };
                    Ok((
                        serde_json::json!({
                            "action": "close",
                            "closedTabId": tab_id,
                            "remainingCount": remaining.len(),
                            "windowClosed": window_closed,
                            "browserClosed": browser_closed,
                            "tabs": remaining,
                        }),
                        format!(
                            "closed tab {}{}",
                            tab_id,
                            if browser_closed {
                                " (browser exited)"
                            } else if window_closed {
                                " (last window closed; call action='new' to open a new window)"
                            } else {
                                ""
                            }
                        ),
                    ))
                }
                "close_browser" => {
                    let _ = crate::browser_cdp::close_browser(port);
                    state.browser_cdp.set_port(None);
                    state.mcp.emit_event(
                        "mcp-state-changed",
                        serde_json::json!({ "scope": "browser", "cdpPort": serde_json::Value::Null }),
                    );
                    Ok((
                        serde_json::json!({
                            "action": "close_browser",
                            "browserClosed": true,
                        }),
                        "closed proxied Chromium browser".to_string(),
                    ))
                }
                other => Err((
                    format!(
                        "Unsupported browser_manage_tabs action '{}'. Expected: new | activate | close | close_browser.",
                        other
                    ),
                    false,
                )),
            }
        }

        "browser_navigate" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("goto");
            let url = args.get("url").and_then(|v| v.as_str());
            if action == "goto" {
                if let Some(u) = url {
                    if let Ok(parsed_url) = tauri::Url::parse(u) {
                        if let Some(h) = parsed_url.host_str() {
                            let secure = parsed_url.scheme().eq_ignore_ascii_case("https");
                            let p = parsed_url.port_or_known_default().unwrap_or(if secure { 443 } else { 80 }) as i32;
                            check_active_target_guard(state, &cfg, h, p, secure, Some(parsed_url.path()))?;
                        }
                    }
                }
            }
            let req_tab = args.get("tab_id").and_then(|v| v.as_str());
            let wait_until = args
                .get("wait_until")
                .and_then(|v| v.as_str())
                .unwrap_or("load");
            let intercept_on = state.proxy.intercepting_enabled.load(Ordering::SeqCst);
            let raw_wait_ms = args.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(8000);
            let effective_wait_ms = if intercept_on {
                raw_wait_ms.min(2500)
            } else {
                raw_wait_ms
            };
            let active_id = state.browser_cdp.active_tab();
            let tab = crate::browser_cdp::resolve_target_tab(port, req_tab, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;

            let before_id = current_max_history_id(state);
            let mut nav = crate::browser_cdp::navigate_tab(
                &tab,
                action,
                url,
                effective_wait_ms,
                wait_until,
            )
            .map_err(|e| map_cdp_error(state, port, e))?;
            state.browser_cdp.set_active_tab(Some(tab.id.clone()));
            std::thread::sleep(Duration::from_millis(200));
            let captured = collect_captured_requests_since(state, before_id, 25);
            let cap_count = captured.len();
            if let Some(obj) = nav.as_object_mut() {
                obj.insert("capturedRequestCount".to_string(), serde_json::json!(cap_count));
                obj.insert("capturedRequests".to_string(), serde_json::json!(captured));
            }
            attach_intercept_warning_if_active(state, &mut nav);
            let final_url = nav.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url);
            let dialog_suffix = if nav.get("dialog").is_some() {
                " [JS dialog open]"
            } else {
                ""
            };
            Ok((
                nav.clone(),
                format!("{} {} (+{} req){}", action, final_url, cap_count, dialog_suffix),
            ))
        }

        "browser_interact" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ("Missing required parameter 'action' (click | fill | type | press | select | scroll | accept_dialog | dismiss_dialog).".to_string(), false)
                })?;
            let req_tab = args.get("tab_id").and_then(|v| v.as_str());
            let active_id = state.browser_cdp.active_tab();
            let before_tabs = crate::browser_cdp::list_tabs(port, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;
            let before_tab_ids: HashSet<String> = before_tabs.iter().map(|t| t.id.clone()).collect();
            let tab = crate::browser_cdp::resolve_target_tab(port, req_tab, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;

            let interact_args = crate::browser_cdp::InteractArgs {
                action,
                selector: args.get("selector").and_then(|v| v.as_str()),
                text: args.get("text").and_then(|v| v.as_str()),
                value: args.get("value").and_then(|v| v.as_str()),
                key: args.get("key").and_then(|v| v.as_str()),
                x: args.get("x").and_then(|v| v.as_f64()),
                y: args.get("y").and_then(|v| v.as_f64()),
                delta_y: args.get("delta_y").and_then(|v| v.as_f64()),
                submit: args.get("submit").and_then(|v| v.as_bool()).unwrap_or(false),
                clear: args.get("clear").and_then(|v| v.as_bool()),
                prompt_text: args.get("prompt_text").and_then(|v| v.as_str()),
            };

            let before_id = current_max_history_id(state);
            let mut out = crate::browser_cdp::interact_tab(&tab, &interact_args)
                .map_err(|e| map_cdp_error(state, port, e))?;
            state.browser_cdp.set_active_tab(Some(tab.id.clone()));
            std::thread::sleep(Duration::from_millis(200));

            // Auto-detect target="_blank" or window.open() new tabs spawned by click/press
            let mut new_tab_note = String::new();
            if action.eq_ignore_ascii_case("click") || action.eq_ignore_ascii_case("press") {
                if let Ok(after_tabs) = crate::browser_cdp::list_tabs(port, None) {
                    if let Some(new_tab) = after_tabs.into_iter().find(|t| !before_tab_ids.contains(&t.id)) {
                        state.browser_cdp.set_active_tab(Some(new_tab.id.clone()));
                        new_tab_note = format!(" [switched to new tab {}]", new_tab.id);
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert("openedNewTab".to_string(), serde_json::json!(new_tab));
                        }
                    }
                }
            }

            let captured = collect_captured_requests_since(state, before_id, 25);
            let cap_count = captured.len();
            if let Some(obj) = out.as_object_mut() {
                obj.insert("capturedRequestCount".to_string(), serde_json::json!(cap_count));
                obj.insert("capturedRequests".to_string(), serde_json::json!(captured));
            }
            attach_intercept_warning_if_active(state, &mut out);
            let target_hint = interact_args
                .selector
                .or(interact_args.text)
                .or(interact_args.key)
                .unwrap_or("page");
            Ok((
                out,
                format!("{} {} (+{} req){}", action, target_hint, cap_count, new_tab_note),
            ))
        }

        "browser_eval_js" => {
            let _cdp_guard = state.browser_cdp.lock_op();
            let port = ensure_browser_cdp_port(state)?;
            let expression = args
                .get("expression")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| ("Missing required parameter 'expression'.".to_string(), false))?;
            let req_tab = args.get("tab_id").and_then(|v| v.as_str());
            let await_promise = args
                .get("await_promise")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let active_id = state.browser_cdp.active_tab();
            let tab = crate::browser_cdp::resolve_target_tab(port, req_tab, active_id.as_deref())
                .map_err(|e| map_cdp_error(state, port, e))?;
            let res = crate::browser_cdp::eval_js(&tab, expression, await_promise)
                .map_err(|e| map_cdp_error(state, port, e))?;
            state.browser_cdp.set_active_tab(Some(tab.id.clone()));
            Ok((res, format!("evaluated JS on {}", tab.url)))
        }

        "get_attack_surface_overview" => {
            let host = args.get("host").and_then(|v| v.as_str());
            let in_scope_only = args
                .get("in_scope_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let include_static = args
                .get("include_static")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let out = crate::attack_surface::build_ai_overview_json(
                state,
                host,
                in_scope_only,
                include_static,
            );
            let eps = out["totals"]["canonicalEndpoints"].as_u64().unwrap_or(0);
            let unv = out["totals"]["unvisitedDiscovered"].as_u64().unwrap_or(0);
            let prins = out["totals"]["principals"].as_u64().unwrap_or(0);
            Ok((
                out,
                format!("{} endpoints ({} unvisited), {} principals", eps, unv, prins),
            ))
        }

        "query_attack_surface" => {
            let (out, count) = crate::attack_surface::query_attack_surface_json(state, args);
            let total = out["total"].as_u64().unwrap_or(count as u64);
            Ok((out, format!("{} of {} canonical endpoints", count, total)))
        }

        "get_endpoint_dossier" => {
            let endpoint_id = args
                .get("endpoint_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ("Missing required parameter 'endpoint_id'.".to_string(), false))?;
            let dossier = crate::attack_surface::build_endpoint_dossier(state, endpoint_id)
                .map_err(|e| (e, false))?;
            let sum = format!(
                "{} {}{} ({} params, {} traits)",
                dossier.endpoint.method,
                dossier.endpoint.host,
                dossier.endpoint.canonical_path,
                dossier.endpoint.params.len(),
                dossier.endpoint.traits.len()
            );
            Ok((serde_json::to_value(dossier).unwrap_or_default(), sum))
        }

        "get_auth_matrix" => {
            let snap = crate::attack_surface::build_attack_surface_snapshot_cached(state);
            let host_q = args
                .get("host")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase());
            let in_scope_only = args
                .get("in_scope_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let diffs_only = args
                .get("diffs_only")
                .or_else(|| args.get("anomalies_only"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let matched_eps: Vec<&crate::attack_surface::SurfaceEndpointDto> = snap
                .endpoints
                .iter()
                .filter(|ep| {
                    if ep.is_static || !ep.observed {
                        return false;
                    }
                    if in_scope_only && !ep.in_scope {
                        return false;
                    }
                    if diffs_only && ep.status_diff_summary.is_none() {
                        return false;
                    }
                    if let Some(ref h) = host_q {
                        if !ep.host.to_ascii_lowercase().contains(h) {
                            return false;
                        }
                    }
                    !ep.auth_cells.is_empty()
                })
                .collect();
            let matched_ep_ids: HashSet<&str> = matched_eps.iter().map(|ep| ep.id.as_str()).collect();
            let matched_prin_ids: HashSet<&str> = matched_eps
                .iter()
                .flat_map(|ep| ep.auth_cells.iter().map(|c| c.principal_id.as_str()))
                .collect();
            let scoped_principals: Vec<&crate::attack_surface::SurfacePrincipalDto> = snap
                .principals
                .iter()
                .filter(|p| matched_prin_ids.contains(p.id.as_str()))
                .collect();
            let scoped_diffs: Vec<&crate::attack_surface::SurfaceStatusDiffDto> = snap
                .status_diffs
                .iter()
                .filter(|d| matched_ep_ids.contains(d.endpoint_id.as_str()))
                .collect();
            let rows: Vec<serde_json::Value> = matched_eps
                .iter()
                .map(|ep| {
                    serde_json::json!({
                        "endpointId": ep.id,
                        "host": ep.host,
                        "method": ep.method,
                        "canonicalPath": ep.canonical_path,
                        "category": ep.category,
                        "statusDiffSummary": ep.status_diff_summary,
                        "cells": ep.auth_cells,
                    })
                })
                .collect();
            let count = rows.len();
            let diff_count = scoped_diffs.len();
            let prin_count = scoped_principals.len();
            Ok((
                serde_json::json!({
                    "principals": scoped_principals,
                    "statusDiffCount": diff_count,
                    "statusDiffs": scoped_diffs,
                    "rowCount": count,
                    "rows": rows,
                }),
                format!("{} endpoints x {} principals ({} status diffs)", count, prin_count, diff_count),
            ))
        }

        "get_data_flows" => {
            let snap = crate::attack_surface::build_attack_surface_snapshot_cached(state);
            let ep_q = args.get("endpoint_id").and_then(|v| v.as_str());
            let kind_q = args
                .get("value_kind")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(100).min(200) as usize;
            let flows: Vec<_> = snap
                .data_flows
                .iter()
                .filter(|f| {
                    if let Some(eid) = ep_q {
                        if f.from_endpoint_id != eid && f.to_endpoint_id != eid {
                            return false;
                        }
                    }
                    if let Some(ref k) = kind_q {
                        if f.value_kind != *k {
                            return false;
                        }
                    }
                    true
                })
                .take(limit)
                .cloned()
                .collect();
            let n = flows.len();
            Ok((
                serde_json::json!({ "count": n, "flows": flows }),
                format!("{} data flow edges", n),
            ))
        }

        "annotate_attack_surface" => {
            let principal_req = match (
                args.get("principal_id").and_then(|v| v.as_str()),
                args.get("principal_label").and_then(|v| v.as_str()),
            ) {
                (Some(pid), Some(lbl)) => {
                    let pid_trim = pid.trim();
                    if pid_trim.is_empty() {
                        return Err(("principal_id cannot be empty.".to_string(), false));
                    }
                    Some((pid_trim.to_string(), lbl.to_string()))
                }
                (Some(_), None) => {
                    return Err((
                        "When 'principal_id' is specified, 'principal_label' (string) must also be provided.".to_string(),
                        false,
                    ));
                }
                _ => None,
            };

            let endpoint_patch = if let Some(ep_id) = args
                .get("endpoint_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let hypothesis = match args.get("hypothesis") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(h) => {
                        let title = h
                            .get("title")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                (
                                    "Malformed 'hypothesis': expected object with non-empty string 'title'.".to_string(),
                                    false,
                                )
                            })?;
                        Some(crate::attack_surface::SurfaceHypothesisInputDto {
                            title: title.to_string(),
                            category: h.get("category").and_then(|v| v.as_str()).map(str::to_string),
                            severity: h.get("severity").and_then(|v| v.as_str()).map(str::to_string),
                            status: h.get("status").and_then(|v| v.as_str()).map(str::to_string),
                            detail: h.get("detail").and_then(|v| v.as_str()).map(str::to_string),
                        })
                    }
                };
                if let Some(status) = args.get("coverage_status").and_then(|v| v.as_str()) {
                    let norm = status.trim().to_ascii_lowercase();
                    if !matches!(
                        norm.as_str(),
                        "untested" | "in_progress" | "needs_review" | "vulnerable" | "safe" | "ignored"
                    ) {
                        return Err((
                            format!(
                                "Invalid coverage_status '{}'. Expected one of: untested, in_progress, needs_review, vulnerable, safe, ignored.",
                                status
                            ),
                            false,
                        ));
                    }
                }
                Some(crate::attack_surface::SurfaceAnnotationPatchDto {
                    endpoint_id: ep_id.to_string(),
                    coverage_status: args
                        .get("coverage_status")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    human_priority: args.get("human_priority").and_then(|v| v.as_bool()),
                    notes: args.get("notes").and_then(|v| v.as_str()).map(str::to_string),
                    add_tags: args.get("add_tags").and_then(|v| v.as_array()).map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    }),
                    remove_tags: args.get("remove_tags").and_then(|v| v.as_array()).map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    }),
                    custom_tags: None,
                    add_hypothesis: hypothesis,
                    update_hypothesis_status: None,
                    remove_hypothesis_id: None,
                    author: Some("ai".to_string()),
                })
            } else {
                None
            };

            if endpoint_patch.is_none() && principal_req.is_none() {
                return Err((
                    "Specify 'endpoint_id' (with annotation fields) or 'principal_id' + 'principal_label'.".to_string(),
                    false,
                ));
            }

            let updated_ann = if let Some(patch) = endpoint_patch {
                Some(
                    crate::attack_surface::apply_annotation_patch(state, patch)
                        .map_err(|e| (e, false))?,
                )
            } else {
                None
            };

            let renamed_principal = if let Some((pid, lbl)) = principal_req {
                let saved = crate::attack_surface::set_principal_label(state, &pid, &lbl)
                    .map_err(|e| (e, false))?;
                Some(serde_json::json!({
                    "principalId": pid,
                    "label": saved,
                }))
            } else {
                None
            };

            let sum = if let Some(ref a) = updated_ann {
                format!(
                    "annotated {} [{}] ({} hypotheses)",
                    a.endpoint_id,
                    a.coverage_status,
                    a.hypotheses.len()
                )
            } else {
                "renamed principal".to_string()
            };
            Ok((
                serde_json::json!({
                    "annotation": updated_ann,
                    "principal": renamed_principal,
                }),
                sum,
            ))
        }

        "discover_tools" => {
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_lowercase();
            let prof_filter = args
                .get("profile")
                .and_then(|v| v.as_str())
                .map(normalize_profile);
            let disabled: HashSet<String> = cfg.disabled_tools.iter().cloned().collect();
            let items: Vec<serde_json::Value> = tool_catalog()
                .into_iter()
                .filter(|spec| {
                    if let Some(pf) = prof_filter {
                        if !tool_in_profile(spec.name, pf) {
                            return false;
                        }
                    }
                    if !q.is_empty() {
                        let hay = format!("{} {}", spec.name, spec.description).to_lowercase();
                        if !hay.contains(&q) {
                            return false;
                        }
                    }
                    true
                })
                .map(|spec| {
                    serde_json::json!({
                        "name": spec.name,
                        "risk": spec.risk,
                        "enabled": !disabled.contains(spec.name) && (!cfg.read_only || spec.risk == "read"),
                        "profiles": tool_profiles(spec.name),
                        "description": spec.description,
                    })
                })
                .collect();
            let n = items.len();
            Ok((
                serde_json::json!({
                    "count": n,
                    "availableProfiles": ["core", "surface", "web", "tcp", "browser", "full"],
                    "hint": "Connect with ?profile=<name> (or Mcp-Profile header) to scope tools/list. Any enabled tool can still be invoked directly via tools/call.",
                    "tools": items
                }),
                format!("discovered {} tools", n),
            ))
        }

        _ => Err((format!("Unhandled MCP tool '{}'", tool_name), false)),
    }
}

struct McpResourceSpec {
    uri: &'static str,
    name: &'static str,
    description: &'static str,
    backing_tool: &'static str,
}

fn mcp_resource_catalog() -> &'static [McpResourceSpec] {
    &[
        McpResourceSpec {
            uri: "rustsuite://project/status",
            name: "Project & Proxy Status",
            description: "Active Rust Suite project session, proxy listener address, and capture counts.",
            backing_tool: "get_proxy_status",
        },
        McpResourceSpec {
            uri: "rustsuite://target/sitemap",
            name: "Target Site Map",
            description: "Aggregated target hosts, endpoints, methods, and status codes.",
            backing_tool: "get_site_map",
        },
        McpResourceSpec {
            uri: "rustsuite://target/scope",
            name: "Target Scope Rules",
            description: "Current include and exclude scope prefix rules.",
            backing_tool: "list_scope_rules",
        },
        McpResourceSpec {
            uri: "rustsuite://proxy/history/recent",
            name: "Recent Proxy HTTP History",
            description: "Latest 25 captured HTTP requests and responses.",
            backing_tool: "list_proxy_history",
        },
        McpResourceSpec {
            uri: "rustsuite://browser/tabs",
            name: "Proxied Browser Tabs",
            description: "Open tabs and active page state in Rust Suite's proxied Chromium browser.",
            backing_tool: "browser_list_tabs",
        },
        McpResourceSpec {
            uri: "rustsuite://surface/overview",
            name: "Attack Surface Overview",
            description: "Structured summary of canonical endpoints, principals, structural traits, unvisited routes, and testing coverage.",
            backing_tool: "get_attack_surface_overview",
        },
        McpResourceSpec {
            uri: "rustsuite://surface/endpoints",
            name: "Canonical Attack Surface Endpoints",
            description: "Normalized non-static endpoints across HTTP, WebSocket, gRPC, MQTT, and TCP with structural traits and parameter names.",
            backing_tool: "query_attack_surface",
        },
        McpResourceSpec {
            uri: "rustsuite://surface/auth-matrix",
            name: "Attack Surface Auth Matrix",
            description: "Principal x Endpoint authorization matrix and observed cross-principal status diffs.",
            backing_tool: "get_auth_matrix",
        },
        McpResourceSpec {
            uri: "rustsuite://surface/flows",
            name: "Attack Surface Data Flows",
            description: "Producer -> Consumer token, cookie, CSRF, and entity-ID data lineage edges.",
            backing_tool: "get_data_flows",
        },
    ]
}

fn read_mcp_resource(state: &Arc<AppState>, uri: &str) -> Result<serde_json::Value, (String, bool)> {
    match uri {
        "rustsuite://project/status" => {
            let (val, _) = execute_tool(state, "get_proxy_status", &serde_json::json!({}))?;
            Ok(val)
        }
        "rustsuite://target/sitemap" => {
            let (val, _) = execute_tool(state, "get_site_map", &serde_json::json!({}))?;
            Ok(val)
        }
        "rustsuite://target/scope" => {
            let (val, _) = execute_tool(state, "list_scope_rules", &serde_json::json!({}))?;
            Ok(val)
        }
        "rustsuite://proxy/history/recent" => {
            let (val, _) = execute_tool(
                state,
                "list_proxy_history",
                &serde_json::json!({ "limit": 25 }),
            )?;
            Ok(val)
        }
        "rustsuite://browser/tabs" => {
            let cfg = state.mcp.config.read().unwrap().clone();
            if cfg.disabled_tools.iter().any(|t| t == "browser_list_tabs") {
                return Err((
                    "MCP tool 'browser_list_tabs' is disabled in MCP Permissions.".to_string(),
                    true,
                ));
            }
            if let Some(port) = state.browser_cdp.port() {
                let active_id = state.browser_cdp.active_tab();
                let tabs = crate::browser_cdp::list_tabs(port, active_id.as_deref())
                    .unwrap_or_default();
                Ok(serde_json::json!({
                    "running": true,
                    "cdpPort": port,
                    "count": tabs.len(),
                    "tabs": tabs,
                }))
            } else {
                Ok(serde_json::json!({
                    "running": false,
                    "count": 0,
                    "tabs": [],
                }))
            }
        }
        "rustsuite://surface/overview" => {
            let (val, _) = execute_tool(
                state,
                "get_attack_surface_overview",
                &serde_json::json!({ "include_static": false }),
            )?;
            Ok(val)
        }
        "rustsuite://surface/endpoints" => {
            let (val, _) = execute_tool(
                state,
                "query_attack_surface",
                &serde_json::json!({ "limit": 200, "include_static": false }),
            )?;
            Ok(val)
        }
        "rustsuite://surface/auth-matrix" => {
            let (val, _) = execute_tool(state, "get_auth_matrix", &serde_json::json!({}))?;
            Ok(val)
        }
        "rustsuite://surface/flows" => {
            let (val, _) = execute_tool(state, "get_data_flows", &serde_json::json!({ "limit": 200 }))?;
            Ok(val)
        }
        _ => Err((format!("Unknown resource URI: {}", uri), false)),
    }
}

#[allow(dead_code)]
pub fn dispatch_jsonrpc(
    state: &Arc<AppState>,
    transport: &str,
    req: &serde_json::Value,
) -> Option<serde_json::Value> {
    dispatch_jsonrpc_with_profile(state, transport, req, None)
}

pub fn dispatch_jsonrpc_with_profile(
    state: &Arc<AppState>,
    transport: &str,
    req: &serde_json::Value,
    profile_override: Option<&str>,
) -> Option<serde_json::Value> {
    let started = std::time::Instant::now();
    let id = req.get("id").cloned();
    let method = req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let params = req.get("params").cloned().unwrap_or_else(|| serde_json::json!({}));
    let req_str = serde_json::to_string_pretty(req).unwrap_or_default();

    // JSON-RPC notifications (no id) require no response payload
    if id.is_none() || method.starts_with("notifications/") {
        let elapsed = started.elapsed().as_millis() as u64;
        push_audit_log(
            state,
            transport,
            &method,
            None,
            "ok",
            elapsed,
            "notification acknowledged".to_string(),
            req_str,
            "{}".to_string(),
        );
        return None;
    }

    let req_id = id.unwrap();
    let (response, tool_name, status, summary) = match method.as_str() {
        "initialize" => {
            let client_proto = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let proto = if matches!(client_proto, "2024-11-05" | "2025-03-26" | "2025-06-18") {
                client_proto
            } else {
                MCP_PROTOCOL_VERSION
            };
            let client_name = params
                .get("clientInfo")
                .and_then(|c| c.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("mcp-client");
            let res = rpc_ok(
                req_id,
                serde_json::json!({
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION
                    },
                    "instructions": "Rust Suite native security proxy & Attack Surface Intelligence MCP server. Start by calling get_attack_surface_overview -> query_attack_surface -> get_endpoint_dossier to understand normalized endpoints, schemas, auth principals, data flows, and unvisited JS routes without wasting tokens on raw history. Record hypotheses and coverage via annotate_attack_surface so changes appear live on the human analyst's visual Attack Surface Map. Call discover_tools when running with a scoped ?profile=core connection to find specialized TCP codec, decoder, or proxied Chromium CDP tools."
                }),
            );
            (res, None, "ok", format!("client={} protocol={}", client_name, proto))
        }

        "ping" => (
            rpc_ok(req_id, serde_json::json!({})),
            None,
            "ok",
            "pong".to_string(),
        ),

        "tools/list" => {
            let cfg = state.mcp.config.read().unwrap().clone();
            let active_profile = normalize_profile(
                profile_override.unwrap_or(cfg.default_profile.as_str()),
            );
            let disabled: HashSet<String> = cfg.disabled_tools.iter().cloned().collect();
            let tools: Vec<serde_json::Value> = tool_catalog()
                .into_iter()
                .filter(|spec| {
                    tool_in_profile(spec.name, active_profile)
                        && !disabled.contains(spec.name)
                        && (!cfg.read_only || spec.risk == "read")
                })
                .map(|spec| {
                    serde_json::json!({
                        "name": spec.name,
                        "description": spec.description,
                        "inputSchema": spec.input_schema,
                        "annotations": tool_annotations(spec.risk)
                    })
                })
                .collect();
            let n = tools.len();
            (
                rpc_ok(req_id, serde_json::json!({ "tools": tools })),
                None,
                "ok",
                format!("listed {} tools (profile={})", n, active_profile),
            )
        }

        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            if name.is_empty() {
                (
                    rpc_err(req_id, -32602, "Missing tool 'name' in tools/call params"),
                    None,
                    "error",
                    "missing tool name".to_string(),
                )
            } else {
                match execute_tool(state, &name, &arguments) {
                    Ok((val, sum)) => (
                        rpc_ok(req_id, tool_text_result(val, false)),
                        Some(name),
                        "ok",
                        sum,
                    ),
                    Err((msg, blocked)) => (
                        rpc_ok(req_id, tool_text_result(serde_json::Value::String(msg.clone()), true)),
                        Some(name),
                        if blocked { "blocked" } else { "error" },
                        msg,
                    ),
                }
            }
        }

        "resources/list" => {
            let cfg = state.mcp.config.read().unwrap().clone();
            let disabled: HashSet<String> = cfg.disabled_tools.iter().cloned().collect();
            let resources: Vec<serde_json::Value> = mcp_resource_catalog()
                .iter()
                .filter(|r| !disabled.contains(r.backing_tool))
                .map(|r| {
                    serde_json::json!({
                        "uri": r.uri,
                        "name": r.name,
                        "description": r.description,
                        "mimeType": "application/json"
                    })
                })
                .collect();
            let n = resources.len();
            (
                rpc_ok(req_id, serde_json::json!({ "resources": resources })),
                None,
                "ok",
                format!("listed {} enabled resources", n),
            )
        }

        "resources/read" => {
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            match read_mcp_resource(state, uri) {
                Ok(val) => {
                    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
                    (
                        rpc_ok(
                            req_id,
                            serde_json::json!({
                                "contents": [
                                    {
                                        "uri": uri,
                                        "mimeType": "application/json",
                                        "text": text
                                    }
                                ]
                            }),
                        ),
                        None,
                        "ok",
                        format!("read {}", uri),
                    )
                }
                Err((msg, blocked)) => (
                    rpc_err(req_id, if blocked { -32003 } else { -32602 }, &msg),
                    None,
                    if blocked { "blocked" } else { "error" },
                    msg,
                ),
            }
        }

        _ => (
            rpc_err(req_id, -32601, &format!("Method not found: {}", method)),
            None,
            "error",
            format!("unknown method {}", method),
        ),
    };

    let elapsed = started.elapsed().as_millis() as u64;
    let resp_str = sanitize_response_for_audit_log(&response);
    push_audit_log(
        state,
        transport,
        &method,
        tool_name,
        status,
        elapsed,
        summary,
        req_str,
        resp_str,
    );
    Some(response)
}

// ---- Lightweight Pure-Rust HTTP/1.1 + SSE MCP Transport ----

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut start_line = String::new();
    let n = reader.read_line(&mut start_line).ok()?;
    if n == 0 {
        return None;
    }
    let parts: Vec<&str> = start_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_uppercase();
    let target = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).ok()?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0).min(8 * 1024 * 1024);
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.insert(key, val);
        }
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line).ok()? == 0 {
                break;
            }
            let hex_part = size_line.trim().split(';').next().unwrap_or("0");
            let sz = usize::from_str_radix(hex_part, 16).unwrap_or(0);
            if sz == 0 {
                break;
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk).ok()?;
            body.extend_from_slice(&chunk);
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf);
            if body.len() > 8 * 1024 * 1024 {
                break;
            }
        }
    } else if content_length > 0 {
        body.resize(content_length, 0);
        reader.read_exact(&mut body).ok()?;
    }

    Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn is_loopback_bind_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "" | "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

fn is_allowed_mcp_host(host_header: &str, bind_host: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !is_loopback_bind_host(bind_host) {
        return true;
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

fn is_allowed_mcp_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(url) = tauri::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https" | "tauri") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]" | "tauri.localhost"
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    let mut diff = len_diff;
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    cors_origin: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    if let Some(origin) = cors_origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, Mcp-Profile, Accept\r\n",
            origin
        ));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn check_bearer_auth(state: &AppState, headers: &HashMap<String, String>) -> bool {
    let cfg = state.mcp.config.read().unwrap();
    if !cfg.require_auth {
        return true;
    }
    let Some(raw) = headers.get("authorization") else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.len() <= 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let token = trimmed[7..].trim();
    constant_time_eq(token.as_bytes(), cfg.auth_token.as_bytes())
}

fn parse_query_param(target: &str, name: &str) -> Option<String> {
    let (_, q) = target.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

struct ConnPermit {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

fn try_acquire_conn_permit(counter: &Arc<AtomicUsize>) -> Option<ConnPermit> {
    let prev = counter.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_CONCURRENT_MCP_CONNS {
        counter.fetch_sub(1, Ordering::SeqCst);
        None
    } else {
        Some(ConnPermit {
            counter: Arc::clone(counter),
        })
    }
}

fn handle_client(mut stream: TcpStream, state: Arc<AppState>, stop_flag: Arc<AtomicBool>) {
    let Some(_permit) = try_acquire_conn_permit(&state.mcp.active_conns) else {
        write_http_response(
            &mut stream,
            503,
            "Service Unavailable",
            "application/json",
            None,
            &[],
            b"{\"error\":\"Too many concurrent MCP connections\"}",
        );
        return;
    };

    let bind_host = state.mcp.config.read().unwrap().host.clone();
    if is_loopback_bind_host(&bind_host) {
        if let Ok(peer) = stream.peer_addr() {
            if !peer.ip().is_loopback() {
                write_http_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "application/json",
                    None,
                    &[],
                    b"{\"error\":\"Forbidden: loopback peer required\"}",
                );
                return;
            }
        }
    }

    let req = match read_http_request(&mut stream) {
        Some(r) => r,
        None => return,
    };

    // Strict Host header validation (DNS rebinding & local Host-header spoofing defense)
    if let Some(host_hdr) = req.headers.get("host") {
        if !is_allowed_mcp_host(host_hdr, &bind_host) {
            let err = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32003, "message": "Forbidden: invalid Host header for loopback MCP server." }
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                None,
                &[],
                err.as_bytes(),
            );
            return;
        }
    } else if is_loopback_bind_host(&bind_host) {
        write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "application/json",
            None,
            &[],
            b"{\"error\":\"Missing Host header\"}",
        );
        return;
    }

    // Block cross-site browser requests even when Origin is stripped
    if let Some(fetch_site) = req.headers.get("sec-fetch-site") {
        if fetch_site.trim().eq_ignore_ascii_case("cross-site") {
            let err = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32003, "message": "Forbidden: cross-site requests are blocked." }
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                None,
                &[],
                err.as_bytes(),
            );
            return;
        }
    }

    let validated_origin: Option<String> = match req.headers.get("origin") {
        Some(origin) if !origin.trim().is_empty() => {
            if !is_allowed_mcp_origin(origin) {
                let err = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32003, "message": "Forbidden: cross-origin MCP requests are restricted to loopback origins." }
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "application/json",
                    None,
                    &[],
                    err.as_bytes(),
                );
                return;
            }
            Some(origin.trim().to_string())
        }
        _ => None,
    };
    let cors_origin = validated_origin.as_deref();

    let path = req.target.split('?').next().unwrap_or(&req.target);

    if req.method == "OPTIONS" {
        write_http_response(&mut stream, 204, "No Content", "text/plain", cors_origin, &[], b"");
        return;
    }

    if (req.method == "GET" || req.method == "HEAD") && path == "/health" {
        let body: &[u8] = if req.method == "HEAD" { b"" } else { b"{\"status\":\"ok\"}" };
        write_http_response(&mut stream, 200, "OK", "application/json", cors_origin, &[], body);
        return;
    }

    if !check_bearer_auth(&state, &req.headers) {
        let err = serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32001, "message": "Unauthorized: missing or invalid Bearer token" }
        })
        .to_string();
        write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            "application/json",
            cors_origin,
            &[("WWW-Authenticate", "Bearer")],
            err.as_bytes(),
        );
        return;
    }

    // Legacy SSE transport: GET /sse
    if req.method == "GET" && (path == "/sse" || path == "/mcp") {
        let session_id = format!(
            "s-{}-{}",
            project::now_epoch_ms(),
            state.mcp.log_seq.fetch_add(1, Ordering::SeqCst)
        );
        let (tx, rx) = mpsc::channel::<String>();
        state
            .mcp
            .sse_sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), tx);

        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nMcp-Session-Id: {}\r\n",
            session_id
        );
        if let Some(origin) = cors_origin {
            head.push_str(&format!(
                "Access-Control-Allow-Origin: {}\r\nVary: Origin\r\n",
                origin
            ));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err() {
            state.mcp.sse_sessions.lock().unwrap().remove(&session_id);
            return;
        }
        if path == "/sse" {
            let endpoint_evt = format!("event: endpoint\ndata: /messages?sessionId={}\n\n", session_id);
            if stream.write_all(endpoint_evt.as_bytes()).is_err() {
                state.mcp.sse_sessions.lock().unwrap().remove(&session_id);
                return;
            }
        }
        let _ = stream.flush();

        while !stop_flag.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(msg) => {
                    let frame = format!("event: message\ndata: {}\n\n", msg);
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        state.mcp.sse_sessions.lock().unwrap().remove(&session_id);
        return;
    }

    // Streamable HTTP DELETE /mcp (session close)
    if req.method == "DELETE" && path == "/mcp" {
        if let Some(sid) = req.headers.get("mcp-session-id") {
            state.mcp.sse_sessions.lock().unwrap().remove(sid);
        }
        write_http_response(&mut stream, 200, "OK", "application/json", cors_origin, &[], b"{\"closed\":true}");
        return;
    }

    // Streamable HTTP POST /mcp OR Legacy SSE POST /messages?sessionId=...
    if req.method == "POST" && (path == "/mcp" || path == "/" || path == "/messages") {
        if let Some(ct) = req.headers.get("content-type") {
            let ct_low = ct.trim().to_ascii_lowercase();
            if !ct_low.starts_with("application/json") {
                write_http_response(
                    &mut stream,
                    415,
                    "Unsupported Media Type",
                    "application/json",
                    cors_origin,
                    &[],
                    b"{\"error\":\"Content-Type must be application/json\"}",
                );
                return;
            }
        }
        let is_legacy_sse = path == "/messages";
        let sse_tx = if is_legacy_sse {
            let tx = parse_query_param(&req.target, "sessionId").and_then(|sid| {
                state.mcp.sse_sessions.lock().unwrap().get(&sid).cloned()
            });
            if tx.is_none() {
                let err = rpc_err(
                    serde_json::Value::Null,
                    -32001,
                    "Unknown or expired SSE sessionId.",
                )
                .to_string();
                write_http_response(&mut stream, 404, "Not Found", "application/json", cors_origin, &[], err.as_bytes());
                return;
            }
            tx
        } else {
            None
        };

        let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                let err = rpc_err(
                    serde_json::Value::Null,
                    -32700,
                    &format!("Parse error: {}", e),
                )
                .to_string();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", cors_origin, &[], err.as_bytes());
                return;
            }
        };

        let transport = if is_legacy_sse { "sse" } else { "http" };
        let req_profile = parse_query_param(&req.target, "profile")
            .or_else(|| req.headers.get("mcp-profile").cloned());

        let response_val: Option<serde_json::Value> = if let Some(arr) = parsed.as_array() {
            let mut responses = Vec::new();
            for item in arr {
                if let Some(r) =
                    dispatch_jsonrpc_with_profile(&state, transport, item, req_profile.as_deref())
                {
                    responses.push(r);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(serde_json::Value::Array(responses))
            }
        } else {
            dispatch_jsonrpc_with_profile(&state, transport, &parsed, req_profile.as_deref())
        };

        if is_legacy_sse {
            if let (Some(ref resp), Some(tx)) = (response_val, sse_tx) {
                let _ = tx.send(resp.to_string());
            }
            write_http_response(&mut stream, 202, "Accepted", "application/json", cors_origin, &[], b"{\"accepted\":true}");
            return;
        }

        let sid = req
            .headers
            .get("mcp-session-id")
            .cloned()
            .unwrap_or_else(|| format!("rs-{}", project::now_epoch_ms()));
        match response_val {
            Some(resp) => {
                let body = resp.to_string();
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    cors_origin,
                    &[("Mcp-Session-Id", &sid)],
                    body.as_bytes(),
                );
            }
            None => {
                write_http_response(
                    &mut stream,
                    202,
                    "Accepted",
                    "application/json",
                    cors_origin,
                    &[("Mcp-Session-Id", &sid)],
                    b"",
                );
            }
        }
        return;
    }

    write_http_response(
        &mut stream,
        404,
        "Not Found",
        "application/json",
        cors_origin,
        &[],
        b"{\"error\":\"Not found. Use POST /mcp or GET /sse.\"}",
    );
}

pub fn start_server(state: &Arc<AppState>) -> Result<McpStatusDto, String> {
    {
        let guard = state.mcp.running.lock().unwrap();
        if guard.is_some() {
            return Ok(current_status_dto(state));
        }
    }
    let cfg = state.mcp.config.read().unwrap().clone();
    let bind_str = format!("{}:{}", cfg.host.trim(), cfg.port);
    let listener = TcpListener::bind(&bind_str).map_err(|e| {
        let msg = format!("Failed to bind MCP server on {}: {}", bind_str, e);
        *state.mcp.last_error.write().unwrap() = Some(msg.clone());
        msg
    })?;
    let actual_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_str);
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set MCP listener non-blocking: {}", e))?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let state_clone = Arc::clone(state);

    let join = thread::Builder::new()
        .name("rust-suite-mcp-server".to_string())
        .spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st = Arc::clone(&state_clone);
                        let sf = Arc::clone(&stop_clone);
                        let _ = thread::Builder::new()
                            .name("rust-suite-mcp-conn".to_string())
                            .spawn(move || handle_client(stream, st, sf));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(60));
                    }
                }
            }
        })
        .map_err(|e| format!("Failed to spawn MCP server thread: {}", e))?;

    *state.mcp.last_error.write().unwrap() = None;
    *state.mcp.running.lock().unwrap() = Some(RunningHandle {
        stop_flag,
        bound_addr: actual_addr.clone(),
        join: Some(join),
    });
    sync_live_agent_files(state);
    let st = current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    Ok(st)
}

pub fn stop_server(state: &Arc<AppState>) -> McpStatusDto {
    let handle = state.mcp.running.lock().unwrap().take();
    state.mcp.sse_sessions.lock().unwrap().clear();
    if let Some(mut h) = handle {
        h.stop_flag.store(true, Ordering::SeqCst);
        if let Some(j) = h.join.take() {
            let _ = j.join();
        }
    }
    sync_live_agent_files(state);
    let st = current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    st
}

// ---- Tauri Commands ----

#[tauri::command]
pub fn mcp_status(state: State<'_, Arc<AppState>>) -> McpStatusDto {
    let _ = refresh_os_ca_trust(&state);
    current_status_dto(&state)
}

#[tauri::command]
pub fn mcp_start(state: State<'_, Arc<AppState>>) -> Result<McpStatusDto, String> {
    start_server(&state)
}

#[tauri::command]
pub fn mcp_stop(state: State<'_, Arc<AppState>>) -> McpStatusDto {
    stop_server(&state)
}

#[tauri::command]
pub fn mcp_config_save(
    state: State<'_, Arc<AppState>>,
    mut config: McpConfigDto,
) -> Result<McpStatusDto, String> {
    if config.host.trim().is_empty() {
        config.host = "127.0.0.1".to_string();
    } else {
        config.host = config.host.trim().to_string();
    }
    if config.port == 0 {
        return Err("MCP port must be between 1 and 65535.".to_string());
    }
    if config.auth_token.trim().is_empty() {
        config.auth_token = generate_auth_token();
    }
    if config.max_body_bytes < 1024 {
        config.max_body_bytes = 1024;
    }
    config.default_profile = normalize_profile(&config.default_profile).to_string();

    let (was_running, addr_changed, bypass_changed) = {
        let old = state.mcp.config.read().unwrap();
        for seeded in &old.seeded_disabled_defaults {
            if !config.seeded_disabled_defaults.iter().any(|s| s == seeded) {
                config.seeded_disabled_defaults.push(seeded.clone());
            }
        }
        let changed = old.host != config.host || old.port != config.port;
        let bypass_diff = old.bypass_llm_apis != config.bypass_llm_apis;
        let running = state.mcp.running.lock().unwrap().is_some();
        (running, changed, bypass_diff)
    };

    *state.mcp.config.write().unwrap() = config.clone();
    persist_mcp_config(&state, &config);
    sync_effective_tls_passthrough(&state);
    if bypass_changed && state.mcp.system_proxy.lock().unwrap().enabled {
        let _ = apply_system_proxy(&state, true);
    }
    sync_live_agent_files(&state);

    if was_running && addr_changed {
        let _ = stop_server(&state);
        return start_server(&state);
    }
    let st = current_status_dto(&state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    Ok(st)
}

#[tauri::command]
pub fn mcp_set_system_proxy(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<McpStatusDto, String> {
    apply_system_proxy(&state, enabled)
}

#[tauri::command]
pub async fn mcp_set_os_ca_trust(
    state: State<'_, Arc<AppState>>,
    trusted: bool,
) -> Result<McpStatusDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let ca_pem_path = st.proxy.ca().public_ca_pem_path();
        let ca_der = st.proxy.ca().ca_certificate();
        set_os_ca_trust_impl(&ca_pem_path, &ca_der, trusted)?;
        let _ = refresh_os_ca_trust(&st);
        let dto = current_status_dto(&st);
        st.mcp.emit_event("mcp-status-changed", dto.clone());
        Ok(dto)
    })
    .await
    .map_err(|e| format!("OS CA trust task failed: {}", e))?
}

#[tauri::command]
pub fn mcp_clear_auto_bypassed_hosts(state: State<'_, Arc<AppState>>) -> McpStatusDto {
    sync_effective_tls_passthrough(&state);
    let st = current_status_dto(&state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    st
}

#[tauri::command]
pub fn mcp_rotate_token(state: State<'_, Arc<AppState>>) -> McpStatusDto {
    let mut cfg = state.mcp.config.write().unwrap();
    cfg.auth_token = generate_auth_token();
    let cloned = cfg.clone();
    drop(cfg);
    persist_mcp_config(&state, &cloned);
    sync_live_agent_files(&state);
    let st = current_status_dto(&state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    st
}

#[tauri::command]
pub fn mcp_logs_list(state: State<'_, Arc<AppState>>) -> Vec<McpLogEntryDto> {
    state.mcp.logs.lock().unwrap().clone()
}

#[tauri::command]
pub fn mcp_logs_clear(state: State<'_, Arc<AppState>>) {
    state.mcp.logs.lock().unwrap().clear();
}

#[cfg(test)]
mod mcp_tests {
    use super::*;

    fn make_mcp_test_state() -> Arc<AppState> {
        let ctx = SuiteContext::new();
        let tmp_ca = std::env::temp_dir().join(format!(
            "rustsuite-mcp-ca-{}-{}",
            std::process::id(),
            project::now_epoch_ms()
        ));
        let _ = fs::create_dir_all(&tmp_ca);
        let proxy = ProxyServer::new(ctx.clone(), &tmp_ca).expect("proxy init");
        let mut cfg = McpConfigDto::default();
        cfg.port = 0; // ephemeral OS-assigned port for deterministic tests
        Arc::new(AppState {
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
            tls_passthrough: RwLock::new(Vec::new()),
            tls_passthrough_auto_add: AtomicBool::new(false),
            logger_config: RwLock::new(LoggerConfigDto::default()),
            listener_ids: Mutex::new(vec![0]),
            listener_meta: RwLock::new(HashMap::new()),
            organizer_collections: RwLock::new(vec!["Inbox".to_string()]),
            organizer_item_collection: RwLock::new(HashMap::new()),
            sni_override_lock: Mutex::new(()),
            browser_noise_enabled: AtomicBool::new(true),
            browser_noise_hosts: RwLock::new(default_browser_noise_hosts()),
            browser_start_url: RwLock::new("about:blank".to_string()),
            suppressed_noise_count: AtomicU64::new(0),
            project: RwLock::new(project::ProjectSessionState::default()),
            workspace_state: RwLock::new(serde_json::Value::Null),
            mcp: Arc::new(McpManager::new(cfg)),
            tcp: Arc::new(crate::tcp_proxy::TcpProxyManager::new()),
            attack_surface: Arc::new(crate::attack_surface::AttackSurfaceManager::new()),
            browser_cdp: Arc::new(crate::browser_cdp::BrowserCdpState::default()),
        })
    }

    fn http_post_json(addr: &str, path: &str, body: &str, auth: Option<&str>) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect mcp");
        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            path,
            addr,
            body.len()
        );
        if let Some(tok) = auth {
            req.push_str(&format!("Authorization: Bearer {}\r\n", tok));
        }
        req.push_str("Connection: close\r\n\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let status = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = resp.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (status, resp_body)
    }

    #[test]
    fn mcp_streamable_http_protocol_tools_auth_and_readonly_guard() {
        let state = make_mcp_test_state();
        let svc = HttpService::new("api.target.test".to_string(), 443, true);
        let req_msg = HttpMessage::new(b"GET /v1/profile?id=42 HTTP/1.1\r\nHost: api.target.test\r\n\r\n".to_vec());
        let resp_msg = HttpMessage::new(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"user\":\"alice\"}".to_vec());
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req_msg));
        entry.set_response(Some(resp_msg));
        state.entry_index.lock().unwrap().push((101, entry));

        let status = start_server(&state).expect("start mcp");
        assert!(status.running);
        let addr = status.bound_address.clone();

        // 1. initialize
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test-agent","version":"1.0"}}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["serverInfo"]["name"], MCP_SERVER_NAME);

        // 2. tools/list (47 total tools including discover_tools, browser_eval_js disabled by default => 46 listed)
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let listed_tools = v["result"]["tools"].as_array().unwrap();
        assert_eq!(listed_tools.len(), 46);
        assert!(listed_tools.iter().any(|t| t["name"] == "discover_tools"));
        // Every tool carries MCP standard annotations mapped from risk
        let read_tool = listed_tools.iter().find(|t| t["name"] == "get_proxy_status").unwrap();
        assert_eq!(read_tool["annotations"]["readOnlyHint"], true);
        let active_tool = listed_tools.iter().find(|t| t["name"] == "send_http_request").unwrap();
        assert_eq!(active_tool["annotations"]["destructiveHint"], true);
        assert!(listed_tools.iter().any(|t| t["name"] == "get_attack_surface_overview"));
        assert!(listed_tools.iter().any(|t| t["name"] == "get_endpoint_dossier"));
        assert!(listed_tools.iter().any(|t| t["name"] == "annotate_attack_surface"));
        assert!(listed_tools.iter().any(|t| t["name"] == "delete_organizer_item"));
        assert!(listed_tools.iter().any(|t| t["name"] == "browser_launch"));
        assert!(listed_tools.iter().any(|t| t["name"] == "browser_navigate"));
        assert!(listed_tools.iter().any(|t| t["name"] == "browser_screenshot"));
        assert!(!listed_tools.iter().any(|t| t["name"] == "browser_eval_js"));

        // 2b. browser_eval_js is blocked by default until explicitly enabled
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"browser_eval_js","arguments":{"expression":"1+1"}}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["isError"], true);
        assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("disabled"));

        // 2c. browser_status works in read-only mode even when browser isn't running yet
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"browser_status","arguments":{}}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["isError"], false);
        assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("\"running\": false"));

        // 2d. rustsuite://browser/tabs resource returns cleanly when browser not started
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":23,"method":"resources/read","params":{"uri":"rustsuite://browser/tabs"}}"#,
            None,
        );
        assert_eq!(code, 200);
        assert!(body.contains("rustsuite://browser/tabs"));

        // 3. list_proxy_history + decoder_transform
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_proxy_history","arguments":{"host":"target"}}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("/v1/profile?id=42"));

        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"decoder_transform","arguments":{"input":"aGVsbG8=","op":"from_base64"}}}"#,
            None,
        );
        assert_eq!(code, 200);
        assert!(body.contains("hello"));

        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"decoder_smart_decode","arguments":{"input":"eyJzdWIiOiJydXN0LXN1aXRlIn0="}}}"#,
            None,
        );
        assert_eq!(code, 200);
        assert!(body.contains("rust-suite"));

        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"build_protocol_packet","arguments":{"protocol":"mqtt_publish","topic":"iot/cmd","payload":"open","qos":1}}}"#,
            None,
        );
        assert_eq!(code, 200);
        assert!(body.contains("mqtt_publish"));

        // 4. Enable read_only -> write/active tools blocked!
        state.mcp.config.write().unwrap().read_only = true;
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"set_intercept","arguments":{"enabled":true}}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["isError"], true);

        // 5. Enable Bearer auth -> rejected without token, accepted with token
        let token = {
            let mut c = state.mcp.config.write().unwrap();
            c.require_auth = true;
            c.auth_token.clone()
        };
        let (code, _) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":6,"method":"ping","params":{}}"#,
            None,
        );
        assert_eq!(code, 401);
        let (code, _) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{}}"#,
            Some(&token),
        );
        assert_eq!(code, 200);

        // Audit logs recorded all calls
        assert!(state.mcp.logs.lock().unwrap().len() >= 5);

        let stopped = stop_server(&state);
        assert!(!stopped.running);
    }

    #[test]
    fn tool_text_result_unwraps_mcp_image_and_audit_sanitizer_caps_large_blobs() {
        let payload = serde_json::json!({
            "tabId": "T1",
            "url": "https://example.test",
            "__mcpImage": {
                "data": "iVBORw0KGgo=",
                "mimeType": "image/png"
            }
        });
        let res = tool_text_result(payload, false);
        let content = res["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[0]["type"], "text");
        assert!(!content[0]["text"].as_str().unwrap().contains("__mcpImage"));
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/png");
        assert_eq!(content[1]["data"], "iVBORw0KGgo=");

        // Small image stays intact in audit log for McpView preview
        let small_rpc = rpc_ok(serde_json::json!(1), res);
        let small_log = sanitize_response_for_audit_log(&small_rpc);
        assert!(small_log.contains("iVBORw0KGgo="));

        // Oversized image (> 600KB base64) is omitted from audit log string while keeping metadata
        let huge = "A".repeat(700_000);
        let huge_rpc = rpc_ok(
            serde_json::json!(2),
            tool_text_result(
                serde_json::json!({
                    "tabId": "T1",
                    "__mcpImage": { "data": huge, "mimeType": "image/png" }
                }),
                false,
            ),
        );
        let huge_log = sanitize_response_for_audit_log(&huge_rpc);
        assert!(huge_log.contains("\"omittedFromLog\": true"));
        assert!(huge_log.contains("\"originalBase64Length\": 700000"));
        assert!(huge_log.len() < 2000);
    }

    #[test]
    fn browser_readonly_guard_allows_reads_and_blocks_writes_and_active() {
        let state = make_mcp_test_state();
        state.mcp.config.write().unwrap().read_only = true;
        // Read tool passes policy check
        let status_res = execute_tool(&state, "browser_status", &serde_json::json!({}));
        assert!(status_res.is_ok());
        // Write & Active browser tools are blocked by read-only policy
        for blocked_tool in [
            "browser_launch",
            "browser_manage_tabs",
            "browser_navigate",
            "browser_interact",
        ] {
            let err = execute_tool(&state, blocked_tool, &serde_json::json!({})).unwrap_err();
            assert!(err.1, "{} should be marked blocked in read-only mode", blocked_tool);
            assert!(err.0.contains("Read-Only"));
        }
    }

    #[test]
    #[ignore = "spawns real local Chromium binary to verify live CDP + Proxy + MCP E2E"]
    fn live_chromium_mcp_e2e_navigation_interaction_storage_screenshot_and_proxy_correlation() {
        let Some(chrome_bin) = EmbeddedBrowser::resolve_binary(None) else {
            eprintln!("Skipping live Chromium E2E: no Chromium/Chrome binary installed.");
            return;
        };

        // 1. Start a local target web app on an ephemeral loopback port
        let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind target web app");
        let target_port = target_listener.local_addr().unwrap().port();
        let target_stop = Arc::new(AtomicBool::new(false));
        let target_stop_bg = Arc::clone(&target_stop);
        target_listener.set_nonblocking(true).unwrap();
        let target_thread = thread::spawn(move || {
            let html = r#"<!doctype html>
<html>
<head><title>Rust Suite E2E Target</title></head>
<body style="background:#111;color:#eee;font-family:sans-serif;padding:24px;">
  <h1>Pentest Target</h1>
  <form id="loginForm" onsubmit="return false;">
    <input id="username" name="username" placeholder="Username" />
    <button id="submitBtn" type="button">Sign In</button>
    <button id="xssBtn" type="button" onclick="alert('XSS_ALERT_OK')">Trigger Alert</button>
    <a id="blankLink" href="/popup" target="_blank">Open Popup Tab</a>
  </form>
  <div id="status">idle</div>
  <script>
    localStorage.setItem("rs_demo_token", "tok_local_777");
    document.getElementById("submitBtn").addEventListener("click", async () => {
      const u = document.getElementById("username").value;
      const r = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: u })
      });
      const j = await r.json();
      document.getElementById("status").textContent = "logged-in:" + j.user;
    });
  </script>
</body>
</html>"#;
            while !target_stop_bg.load(Ordering::SeqCst) {
                match target_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if first.starts_with("POST /api/login") {
                            let body = r#"{"ok":true,"user":"alice"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: rs_session=httponly_secret_999; HttpOnly; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                html.len(),
                                html
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        // 2. Start Rust Suite Proxy on an ephemeral loopback port + wire observer into AppState
        let state = make_mcp_test_state();
        let proxy_port = crate::browser_cdp::pick_ephemeral_loopback_port().unwrap();
        {
            let listeners = state.proxy.listeners().lock().unwrap().clone();
            if let Some(first) = listeners.first() {
                let mut g = first.lock().unwrap();
                g.port = proxy_port as i32;
                g.bind_address = "127.0.0.1".to_string();
            }
        }
        struct TestObserver(Arc<AppState>);
        impl ProxyObserver for TestObserver {
            fn exchange_logged(&self, entry: &LogEntry) {
                let id = self.0.next_id.fetch_add(1, Ordering::SeqCst);
                self.0.entry_index.lock().unwrap().push((id, entry.clone()));
            }
            fn status_changed(&self, _text: &str) {}
        }
        state.proxy.set_observer(Some(Arc::new(TestObserver(Arc::clone(&state)))));
        state.proxy.start_all();

        let mcp_status = start_server(&state).expect("start mcp");
        let mcp_addr = mcp_status.bound_address.clone();

        // 3. Launch real Chromium headlessly routed through Rust Suite Proxy + loopback CDP
        let cdp_port = crate::browser_cdp::pick_ephemeral_loopback_port().unwrap();
        let profile = std::env::temp_dir().join(format!(
            "rust-suite-live-cdp-e2e-{}-{}",
            std::process::id(),
            project::now_epoch_ms()
        ));
        let _ = fs::create_dir_all(&profile);
        let spki = state.proxy.ca().spki_fingerprint().unwrap();
        let mut chrome_args = build_chromium_launch_args(&ChromiumLaunchOptions {
            profile: &profile,
            port: proxy_port as i32,
            spki: &spki,
            bypass_list: "<-loopback>",
            suppress_noise: true,
            relax_security: false,
            stealth_mode: true,
            guest_mode: false,
            cdp_port: Some(cdp_port),
        });
        chrome_args.push("--headless=new".to_string());
        chrome_args.push("--window-size=1280,800".to_string());
        chrome_args.push("about:blank".to_string());

        struct ChromeGuard {
            child: std::process::Child,
            profile: PathBuf,
        }
        impl Drop for ChromeGuard {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let _ = fs::remove_dir_all(&self.profile);
            }
        }
        let child = Command::new(&chrome_bin)
            .args(&chrome_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn headless chromium");
        let _guard = ChromeGuard { child, profile };

        state.browser_cdp.set_port(Some(cdp_port));
        let ver = crate::browser_cdp::wait_until_cdp_ready(cdp_port, 10_000)
            .expect("chromium CDP ready");
        assert!(!ver.browser.is_empty());

        let call_mcp = |id: u64, tool: &str, arguments: serde_json::Value| -> serde_json::Value {
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": arguments }
            })
            .to_string();
            let (code, resp) = http_post_json(&mcp_addr, "/mcp", &body, None);
            assert_eq!(code, 200, "MCP HTTP failed for {}", tool);
            serde_json::from_str(&resp).expect("valid json-rpc response")
        };

        // A. browser_status & browser_list_tabs
        let st_resp = call_mcp(10, "browser_status", serde_json::json!({}));
        assert_eq!(st_resp["result"]["isError"], false);
        let st_json: serde_json::Value =
            serde_json::from_str(st_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(st_json["running"], true);
        assert_eq!(st_json["cdpPort"], cdp_port);

        let tabs_resp = call_mcp(11, "browser_list_tabs", serde_json::json!({}));
        assert_eq!(tabs_resp["result"]["isError"], false);
        let tabs_json: serde_json::Value =
            serde_json::from_str(tabs_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(tabs_json["count"].as_u64().unwrap() >= 1);

        // B. browser_navigate -> verifies page load AND Proxy HTTP History correlation!
        let target_url = format!("http://127.0.0.1:{}/login", target_port);
        let nav_resp = call_mcp(
            12,
            "browser_navigate",
            serde_json::json!({ "url": target_url }),
        );
        assert_eq!(nav_resp["result"]["isError"], false, "nav_resp={}", nav_resp);
        let nav_json: serde_json::Value =
            serde_json::from_str(nav_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(nav_json["title"], "Rust Suite E2E Target");
        let nav_caps = nav_json["capturedRequests"].as_array().unwrap();
        assert!(
            nav_caps.iter().any(|r| r["url"].as_str().unwrap_or("").contains("/login")),
            "Expected Proxy HTTP History to capture /login, got {:?}",
            nav_caps
        );

        // C. browser_get_page_info -> inspects inputs, forms, buttons
        let info_resp = call_mcp(13, "browser_get_page_info", serde_json::json!({}));
        assert_eq!(info_resp["result"]["isError"], false);
        let info_json: serde_json::Value =
            serde_json::from_str(info_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(info_json["inputs"].as_array().unwrap().iter().any(|i| i["selector"] == "#username"));
        assert!(info_json["buttons"].as_array().unwrap().iter().any(|b| b["selector"] == "#submitBtn"));

        // D. browser_interact (fill + type append + click) -> triggers POST /api/login captured in Proxy History!
        let fill_resp = call_mcp(
            14,
            "browser_interact",
            serde_json::json!({ "action": "fill", "selector": "#username", "value": "al" }),
        );
        assert_eq!(fill_resp["result"]["isError"], false, "fill_resp={}", fill_resp);

        let type_resp = call_mcp(
            141,
            "browser_interact",
            serde_json::json!({ "action": "type", "selector": "#username", "value": "ice" }),
        );
        assert_eq!(type_resp["result"]["isError"], false, "type_resp={}", type_resp);

        let click_resp = call_mcp(
            15,
            "browser_interact",
            serde_json::json!({ "action": "click", "selector": "#submitBtn" }),
        );
        assert_eq!(click_resp["result"]["isError"], false, "click_resp={}", click_resp);
        let click_json: serde_json::Value =
            serde_json::from_str(click_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let click_caps = click_json["capturedRequests"].as_array().unwrap();
        assert!(
            click_caps
                .iter()
                .any(|r| r["method"] == "POST" && r["url"].as_str().unwrap_or("").contains("/api/login")),
            "Expected Proxy HTTP History to capture POST /api/login after click, got {:?}",
            click_caps
        );

        // E. browser_get_storage -> reads HttpOnly cookie AND localStorage!
        let stor_resp = call_mcp(16, "browser_get_storage", serde_json::json!({}));
        assert_eq!(stor_resp["result"]["isError"], false, "stor_resp={}", stor_resp);
        let stor_json: serde_json::Value =
            serde_json::from_str(stor_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let cookies = stor_json["cookies"].as_array().unwrap();
        assert!(
            cookies.iter().any(|c| c["name"] == "rs_session"
                && c["value"] == "httponly_secret_999"
                && c["httpOnly"] == true),
            "Expected HttpOnly cookie rs_session via CDP, got {:?}",
            cookies
        );
        assert_eq!(stor_json["localStorage"]["rs_demo_token"], "tok_local_777");

        // F. browser_screenshot -> native MCP image content block with real PNG header!
        let shot_resp = call_mcp(17, "browser_screenshot", serde_json::json!({ "format": "png" }));
        assert_eq!(shot_resp["result"]["isError"], false);
        let content = shot_resp["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/png");
        let b64 = content[1]["data"].as_str().unwrap();
        let png_bytes = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"), "Invalid PNG magic bytes!");

        // G. browser_eval_js -> blocked by default, then enabled and verified!
        let blocked_eval = call_mcp(
            18,
            "browser_eval_js",
            serde_json::json!({ "expression": "document.getElementById('status').textContent" }),
        );
        assert_eq!(blocked_eval["result"]["isError"], true);
        state.mcp.config.write().unwrap().disabled_tools.clear();
        let ok_eval = call_mcp(
            19,
            "browser_eval_js",
            serde_json::json!({ "expression": "document.getElementById('status').textContent" }),
        );
        assert_eq!(ok_eval["result"]["isError"], false, "ok_eval={}", ok_eval);
        let eval_json: serde_json::Value =
            serde_json::from_str(ok_eval["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(eval_json["result"], "logged-in:alice");

        // H. browser_manage_tabs (new -> activate -> close)
        let new_tab_resp = call_mcp(
            20,
            "browser_manage_tabs",
            serde_json::json!({ "action": "new", "url": "about:blank" }),
        );
        assert_eq!(new_tab_resp["result"]["isError"], false, "new_tab={}", new_tab_resp);
        let new_tab_json: serde_json::Value =
            serde_json::from_str(new_tab_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let created_id = new_tab_json["tab"]["id"].as_str().unwrap().to_string();
        let act_resp = call_mcp(
            21,
            "browser_manage_tabs",
            serde_json::json!({ "action": "activate", "tab_id": created_id }),
        );
        assert_eq!(act_resp["result"]["isError"], false);
        let close_resp = call_mcp(
            22,
            "browser_manage_tabs",
            serde_json::json!({ "action": "close", "tab_id": created_id }),
        );
        assert_eq!(close_resp["result"]["isError"], false);

        // I. Same-document #hash SPA navigation returns quickly without load timeout
        let hash_t0 = std::time::Instant::now();
        let hash_resp = call_mcp(
            23,
            "browser_navigate",
            serde_json::json!({ "url": format!("{}#section2", target_url), "wait_ms": 10000 }),
        );
        assert_eq!(hash_resp["result"]["isError"], false, "hash_resp={}", hash_resp);
        assert!(hash_t0.elapsed() < Duration::from_secs(3), "Same-document hash nav should not stall");
        let hash_json: serde_json::Value =
            serde_json::from_str(hash_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(hash_json["sameDocument"], true);

        // J. XSS alert() dialog detection + accept_dialog recovery (zero deadlock!)
        let alert_resp = call_mcp(
            24,
            "browser_interact",
            serde_json::json!({ "action": "click", "selector": "#xssBtn" }),
        );
        assert_eq!(alert_resp["result"]["isError"], false, "alert_resp={}", alert_resp);
        let alert_json: serde_json::Value =
            serde_json::from_str(alert_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(alert_json["dialog"]["type"], "alert");
        assert_eq!(alert_json["dialog"]["message"], "XSS_ALERT_OK");

        let accept_resp = call_mcp(
            25,
            "browser_interact",
            serde_json::json!({ "action": "accept_dialog" }),
        );
        assert_eq!(accept_resp["result"]["isError"], false, "accept_resp={}", accept_resp);

        // K. target="_blank" click auto-detects and switches active tab!
        let blank_resp = call_mcp(
            26,
            "browser_interact",
            serde_json::json!({ "action": "click", "selector": "#blankLink" }),
        );
        assert_eq!(blank_resp["result"]["isError"], false, "blank_resp={}", blank_resp);
        let blank_json: serde_json::Value =
            serde_json::from_str(blank_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(
            blank_json.get("openedNewTab").is_some(),
            "Expected openedNewTab on target=_blank click, got {}",
            blank_json
        );

        // L. Closing ALL open tabs and opening a new tab recovers cleanly (no HTTP 500 on macOS 0-window state)
        let tabs_before_wipe = call_mcp(27, "browser_list_tabs", serde_json::json!({}));
        let tabs_arr: serde_json::Value = serde_json::from_str(
            tabs_before_wipe["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        for t in tabs_arr["tabs"].as_array().unwrap() {
            let tid = t["id"].as_str().unwrap();
            let _ = call_mcp(
                28,
                "browser_manage_tabs",
                serde_json::json!({ "action": "close", "tab_id": tid }),
            );
        }
        // If Chromium is still alive with 0 windows (macOS behavior), action='new' must recover without HTTP 500
        if state.browser_cdp.port().is_some() {
            let recovered = call_mcp(
                29,
                "browser_manage_tabs",
                serde_json::json!({ "action": "new", "url": target_url }),
            );
            assert_eq!(
                recovered["result"]["isError"], false,
                "Expected new-window recovery after closing last tab, got {}",
                recovered
            );
        }

        // Clean shutdown
        let _ = stop_server(&state);
        state.proxy.stop_all();
        target_stop.store(true, Ordering::SeqCst);
        let _ = target_thread.join();
    }

    #[test]
    fn korean_utf8_multilayer_smart_decode_restores_plaintext_completely() {
        let state = make_mcp_test_state();
        let original = "안녕하세요 관리자 토큰=secret_99";
        let b64_1 = base64::engine::general_purpose::STANDARD.encode(original.as_bytes());
        let b64_2 = base64::engine::general_purpose::STANDARD.encode(b64_1.as_bytes());
        let url_wrapped = b64_2.replace('=', "%3D").replace('+', "%2B").replace('/', "%2F");

        let (val, _) = execute_tool(
            &state,
            "decoder_smart_decode",
            &serde_json::json!({ "input": url_wrapped }),
        )
        .expect("korean multi-layer smart decode");
        assert_eq!(val["output"], original);

        // Also test unpadded Base64URL with Korean UTF-8 directly
        let b64u = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("한글 테스트 페이로드".as_bytes());
        let (val2, _) = execute_tool(
            &state,
            "decoder_smart_decode",
            &serde_json::json!({ "input": b64u }),
        )
        .expect("korean unpadded base64url smart decode");
        assert_eq!(val2["output"], "한글 테스트 페이로드");

        // Plain English word must NOT be corrupted by speculative base64 decode
        let (val3, _) = execute_tool(
            &state,
            "decoder_smart_decode",
            &serde_json::json!({ "input": "test" }),
        )
        .expect("plain word should stay intact");
        assert_eq!(val3["output"], "test");
    }

    #[test]
    fn organizer_delete_and_entry_note_clear_clean_up_project_data() {
        let state = make_mcp_test_state();
        let svc = HttpService::new("lab.test".to_string(), 80, false);
        let req_msg = HttpMessage::new(b"GET /demo HTTP/1.1\r\nHost: lab.test\r\n\r\n".to_vec());
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req_msg));
        state.entry_index.lock().unwrap().push((101, entry));

        // 1. Annotate and then clear note & highlight via clear=true and empty string
        execute_tool(
            &state,
            "update_entry_note",
            &serde_json::json!({ "id": 101, "notes": "temp note", "highlight": "orange" }),
        )
        .unwrap();
        let (msg1, _) = execute_tool(&state, "get_http_message", &serde_json::json!({ "id": 101 })).unwrap();
        assert_eq!(msg1["notes"], "temp note");
        assert_eq!(msg1["highlight"], "orange");

        execute_tool(
            &state,
            "update_entry_note",
            &serde_json::json!({ "id": 101, "notes": "", "highlight": "" }),
        )
        .unwrap();
        let (msg2, _) = execute_tool(&state, "get_http_message", &serde_json::json!({ "id": 101 })).unwrap();
        assert_eq!(msg2["notes"], "");
        assert!(msg2["highlight"].is_null());

        execute_tool(
            &state,
            "update_entry_note",
            &serde_json::json!({ "id": 101, "notes": "again", "highlight": "red" }),
        )
        .unwrap();
        execute_tool(
            &state,
            "update_entry_note",
            &serde_json::json!({ "id": 101, "clear": true }),
        )
        .unwrap();
        let (msg3, _) = execute_tool(&state, "get_http_message", &serde_json::json!({ "id": 101 })).unwrap();
        assert_eq!(msg3["notes"], "");
        assert!(msg3["highlight"].is_null());

        // 2. Add 3 Organizer items across Inbox and Lab, delete single item, then wipe Lab collection
        let (it1, _) = execute_tool(
            &state,
            "add_organizer_item",
            &serde_json::json!({ "entry_id": 101, "collection": "Inbox", "notes": "keep" }),
        )
        .unwrap();
        let (it2, _) = execute_tool(
            &state,
            "add_organizer_item",
            &serde_json::json!({ "entry_id": 101, "collection": "Lab", "notes": "lab 1" }),
        )
        .unwrap();
        let (_it3, _) = execute_tool(
            &state,
            "add_organizer_item",
            &serde_json::json!({ "entry_id": 101, "collection": "Lab", "notes": "lab 2" }),
        )
        .unwrap();

        // Single delete by id
        let (del_one, _) = execute_tool(
            &state,
            "delete_organizer_item",
            &serde_json::json!({ "id": it2["id"] }),
        )
        .unwrap();
        assert_eq!(del_one["deletedCount"], 1);

        // Bulk delete remaining Lab collection + remove empty collection
        let (del_col, _) = execute_tool(
            &state,
            "delete_organizer_item",
            &serde_json::json!({ "collection": "Lab", "remove_empty_collection": true }),
        )
        .unwrap();
        assert_eq!(del_col["deletedCount"], 1);
        assert_eq!(del_col["removedCollection"], true);

        let (listed, _) = execute_tool(&state, "list_organizer_items", &serde_json::json!({})).unwrap();
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["items"][0]["id"], it1["id"]);
        assert!(!listed["collections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "Lab"));
    }

    #[test]
    fn stale_cdp_port_is_automatically_cleared_by_status_and_error_recovery() {
        let state = make_mcp_test_state();
        let dead_port = crate::browser_cdp::pick_ephemeral_loopback_port().unwrap();
        state.browser_cdp.set_port(Some(dead_port));

        let (val, _) = execute_tool(&state, "browser_status", &serde_json::json!({})).unwrap();
        assert_eq!(val["running"], false);
        assert_eq!(val["stalePortCleared"], dead_port);
        assert_eq!(state.browser_cdp.port(), None);

        // Also test map_cdp_error recovery when a browser exits mid-session
        state.browser_cdp.set_port(Some(dead_port));
        let (msg, blocked) = execute_tool(&state, "browser_list_tabs", &serde_json::json!({})).unwrap_err();
        assert!(!blocked);
        assert!(msg.contains("no longer running"));
        assert_eq!(state.browser_cdp.port(), None);
    }

    #[test]
    fn attack_surface_mcp_policies_origin_and_atomic_validation() {
        let state = make_mcp_test_state();

        // 1. annotate_attack_surface must be blocked in read-only mode
        state.mcp.config.write().unwrap().read_only = true;
        let err = execute_tool(
            &state,
            "annotate_attack_surface",
            &serde_json::json!({ "endpoint_id": "ep_test", "coverage_status": "safe" }),
        )
        .unwrap_err();
        assert!(err.1, "annotate_attack_surface must be blocked under read_only");
        state.mcp.config.write().unwrap().read_only = false;

        // 2. Malformed hypothesis without title must error and NOT commit principal rename
        let err = execute_tool(
            &state,
            "annotate_attack_surface",
            &serde_json::json!({
                "principal_id": "prin_1",
                "principal_label": "ShouldNotCommit",
                "endpoint_id": "ep_test",
                "hypothesis": { "detail": "missing title" }
            }),
        )
        .unwrap_err();
        assert!(!err.1);
        assert!(err.0.contains("title"));
        let saved = state.attack_surface.snapshot_saved();
        assert!(!saved.principal_labels.contains_key("prin_1"));

        // 3. Disabling surface tools must block resources/read AND hide them from resources/list
        {
            let mut cfg = state.mcp.config.write().unwrap();
            cfg.disabled_tools.push("get_attack_surface_overview".to_string());
            cfg.disabled_tools.push("query_attack_surface".to_string());
        }
        let list_resp = dispatch_jsonrpc(
            &state,
            "local",
            &serde_json::json!({ "jsonrpc": "2.0", "id": 10, "method": "resources/list", "params": {} }),
        )
        .unwrap();
        let uris: Vec<&str> = list_resp["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["uri"].as_str())
            .collect();
        assert!(!uris.contains(&"rustsuite://surface/overview"));
        assert!(!uris.contains(&"rustsuite://surface/endpoints"));

        for blocked_uri in ["rustsuite://surface/overview", "rustsuite://surface/endpoints"] {
            let res = dispatch_jsonrpc(
                &state,
                "local",
                &serde_json::json!({ "jsonrpc": "2.0", "id": 11, "method": "resources/read", "params": { "uri": blocked_uri } }),
            )
            .unwrap();
            assert!(res["error"].is_object());
            let latest_log = state.mcp.logs.lock().unwrap().first().unwrap().clone();
            assert_eq!(latest_log.status, "blocked");
        }

        // 4. Origin validation restricts cross-origin browser requests to loopback
        assert!(is_allowed_mcp_origin("http://127.0.0.1:1420"));
        assert!(is_allowed_mcp_origin("http://localhost:5173"));
        assert!(is_allowed_mcp_origin("tauri://localhost"));
        assert!(!is_allowed_mcp_origin("https://evil.example.com"));
        assert!(!is_allowed_mcp_origin("http://127.0.0.1.evil.com"));
    }

    #[test]
    fn mcp_hardening_profiles_redaction_ssrf_and_live_agent_proxy_files() {
        let state = make_mcp_test_state();
        state.proxy.start_all();
        let svc = HttpService::new("api.target.test".to_string(), 443, true);
        let req_msg = HttpMessage::new(
            b"GET /v1/me HTTP/1.1\r\nHost: api.target.test\r\nAuthorization: Bearer super_secret_jwt_123\r\nCookie: sid=secret_cookie_val\r\n\r\n"
                .to_vec(),
        );
        let hidden_tag = "\u{E0049}\u{E0047}\u{202E}hidden";
        let resp_raw = format!(
            "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc999; HttpOnly\r\nContent-Type: application/json\r\n\r\n{{\"msg\":\"ok {}\"}}",
            hidden_tag
        );
        let entry1 = LogEntry::new("Proxy".to_string(), svc.clone(), Some(req_msg));
        entry1.set_response(Some(HttpMessage::new(resp_raw.into_bytes())));
        state.entry_index.lock().unwrap().push((101, entry1));

        let entry2 = LogEntry::new(
            "Proxy".to_string(),
            svc,
            Some(HttpMessage::new(b"GET /v1/next HTTP/1.1\r\nHost: api.target.test\r\n\r\n".to_vec())),
        );
        entry2.set_response(Some(HttpMessage::new(b"HTTP/1.1 200 OK\r\n\r\nnext".to_vec())));
        state.entry_index.lock().unwrap().push((102, entry2));

        let status = start_server(&state).expect("start mcp");
        let addr = status.bound_address.clone();

        // 1. Strict Host header rejects DNS rebinding / spoofed Host
        {
            let mut stream = TcpStream::connect(&addr).unwrap();
            let raw = "GET /health HTTP/1.1\r\nHost: evil.attacker.test:9877\r\nConnection: close\r\n\r\n";
            stream.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 "), "spoofed Host must be 403: {}", resp);
        }

        // 2. Minimal /health response (GET and HEAD) leaks no version or tool metadata
        {
            let mut stream = TcpStream::connect(&addr).unwrap();
            let raw = format!("GET /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", addr);
            stream.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 "));
            let body = resp.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(body, "{\"status\":\"ok\"}");

            let mut head_stream = TcpStream::connect(&addr).unwrap();
            let head_req = format!("HEAD /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", addr);
            head_stream.write_all(head_req.as_bytes()).unwrap();
            let mut head_resp = String::new();
            head_stream.read_to_string(&mut head_resp).unwrap();
            assert!(head_resp.starts_with("HTTP/1.1 200 "), "HEAD /health must be 200: {}", head_resp);
            assert_eq!(head_resp.split_once("\r\n\r\n").unwrap().1, "");
        }

        // 3. Sec-Fetch-Site: cross-site is rejected
        {
            let mut stream = TcpStream::connect(&addr).unwrap();
            let raw = format!(
                "POST /mcp HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                addr
            );
            stream.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 "), "cross-site must be 403: {}", resp);
        }

        // 4. ?profile=core dramatically trims tools/list (12 tools vs 46)
        let (code, body) = http_post_json(
            &addr,
            "/mcp?profile=core",
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let core_tools = v["result"]["tools"].as_array().unwrap();
        assert_eq!(core_tools.len(), 12);
        assert!(core_tools.iter().any(|t| t["name"] == "discover_tools"));
        assert!(!core_tools.iter().any(|t| t["name"] == "browser_screenshot"));

        // 5. discover_tools finds TCP codec tools even when connected on core profile
        let (disc, _) = execute_tool(
            &state,
            "discover_tools",
            &serde_json::json!({ "query": "decrypt" }),
        )
        .unwrap();
        assert!(disc["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "decrypt_tcp_payload"));

        // 6. after_id delta cursor returns only newer entries and reports maxId
        let (hist, _) = execute_tool(
            &state,
            "list_proxy_history",
            &serde_json::json!({ "after_id": 101 }),
        )
        .unwrap();
        assert_eq!(hist["maxId"], 102);
        let entries = hist["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], 102);

        // 7. Secret redaction + Unicode invisible tag/bidi stripping in get_http_message
        let (msg, _) = execute_tool(&state, "get_http_message", &serde_json::json!({ "id": 101 })).unwrap();
        assert_eq!(msg["secretsRedacted"], true);
        let req_raw = msg["requestRaw"].as_str().unwrap();
        assert!(req_raw.contains("Authorization: Bearer [REDACTED]"));
        assert!(req_raw.contains("Cookie: [REDACTED]"));
        assert!(!req_raw.contains("super_secret_jwt_123"));
        let resp_out = msg["responseRaw"].as_str().unwrap();
        assert!(resp_out.contains("Set-Cookie: [REDACTED]"));
        assert!(!resp_out.contains('\u{E0049}'));
        assert!(!resp_out.contains('\u{202E}'));

        // 8. Cloud metadata SSRF hard-blocked unconditionally; Target Scope guard works when enabled
        let ssrf_err = execute_tool(
            &state,
            "send_http_request",
            &serde_json::json!({
                "host": "169.254.169.254",
                "port": 80,
                "secure": false,
                "raw_request": "GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"
            }),
        )
        .unwrap_err();
        assert!(ssrf_err.1 && ssrf_err.0.contains("SSRF"));

        state.mcp.config.write().unwrap().enforce_scope_for_active = true;
        let scope_err = execute_tool(
            &state,
            "send_http_request",
            &serde_json::json!({
                "host": "outside.example.test",
                "port": 443,
                "secure": true,
                "raw_request": "GET / HTTP/1.1\r\nHost: outside.example.test\r\n\r\n"
            }),
        )
        .unwrap_err();
        assert!(scope_err.1 && scope_err.0.contains("Scope"));

        // 9. Public CA PEM + Bundle exist and never contain private keys; live proxy-active.env toggles cleanly
        let ca_pem_path = state.proxy.ca().public_ca_pem_path();
        let ca_bundle_path = state.proxy.ca().public_ca_bundle_path();
        assert!(ca_pem_path.exists());
        assert!(ca_bundle_path.exists());
        let pem_text = fs::read_to_string(&ca_pem_path).unwrap();
        assert!(pem_text.contains("BEGIN CERTIFICATE"));
        assert!(!pem_text.contains("PRIVATE KEY"));
        let bundle_text = fs::read_to_string(&ca_bundle_path).unwrap();
        assert!(bundle_text.contains(&pem_text));

        state.mcp.config.write().unwrap().agent_proxy_enabled = true;
        sync_live_agent_files(&state);
        let env_path = runtime_base_dir(&state).join("proxy-active.env");
        assert!(env_path.exists());
        let env_content = fs::read_to_string(&env_path).unwrap();
        assert!(env_content.contains("HTTP_PROXY="));
        assert!(env_content.contains("api.deepseek.com"));
        assert!(env_content.contains("ca-bundle.pem"));
        assert!(env_content.contains("NODE_EXTRA_CA_CERTS="));

        state.mcp.config.write().unwrap().agent_proxy_enabled = false;
        sync_live_agent_files(&state);
        assert!(!env_path.exists());

        // 10. Managed dotfiles (~/.curlrc, ~/.wgetrc, ~/.zshenv) preserve user content and clean up completely
        let fake_home = runtime_base_dir(&state).join("fake_home");
        fs::create_dir_all(&fake_home).unwrap();
        let fake_curlrc = fake_home.join(if cfg!(target_os = "windows") { "_curlrc" } else { ".curlrc" });
        fs::write(&fake_curlrc, "silent\n").unwrap();
        sync_shell_dotfiles_in_home(
            &fake_home,
            true,
            Some("http://127.0.0.1:8080"),
            "localhost,127.0.0.1,api.deepseek.com",
            &ca_bundle_path,
        );
        let curlrc_on = fs::read_to_string(&fake_curlrc).unwrap();
        assert!(curlrc_on.contains("silent"));
        assert!(curlrc_on.contains("proxy = \"http://127.0.0.1:8080\""));
        assert!(curlrc_on.contains("ca-bundle.pem"));
        #[cfg(unix)]
        {
            let zshenv_on = fs::read_to_string(fake_home.join(".zshenv")).unwrap();
            assert!(zshenv_on.contains("proxy-active.env"));
            assert!(zshenv_on.contains("BASH_ENV"));
        }
        sync_shell_dotfiles_in_home(&fake_home, false, None, "", &ca_bundle_path);
        let curlrc_off = fs::read_to_string(&fake_curlrc).unwrap();
        assert_eq!(curlrc_off.trim(), "silent");
        assert!(!curlrc_off.contains("rust-suite-live-proxy"));
        #[cfg(unix)]
        {
            assert!(!fake_home.join(".zshenv").exists(), "empty managed .zshenv should be removed cleanly");
            assert!(!fake_home.join(".wgetrc").exists(), "empty managed .wgetrc should be removed cleanly");
        }

        // 11. build_no_proxy_value normalizes *.subdomain wildcards into leading-dot entries
        let np = build_no_proxy_value(true);
        assert!(np.contains(".cloudcode-pa.googleapis.com"), "np={}", np);
        assert!(!np.contains("*."), "NO_PROXY must not contain raw *. wildcards: {}", np);

        // 12. Persistent system proxy backup round-trip + auto-bypassed host detection and clear
        let backup_path = system_proxy_backup_path(&state);
        let sample_backup = PersistedSystemProxyBackup {
            pid: 4242,
            proxy_port: 8080,
            #[cfg(target_os = "macos")]
            mac_backups: vec![MacProxyBackup {
                service: "Wi-Fi".to_string(),
                web_enabled: false,
                web_server: String::new(),
                web_port: String::new(),
                secure_enabled: false,
                secure_server: String::new(),
                secure_port: String::new(),
                bypass_domains: vec!["*.local".to_string()],
            }],
            #[cfg(target_os = "windows")]
            win_backup: Some(WinProxyBackup {
                proxy_enable: Some("0x0".to_string()),
                proxy_server: None,
                proxy_override: None,
            }),
        };
        save_persisted_system_proxy_backup(&backup_path, &sample_backup).unwrap();
        let loaded_backup = load_persisted_system_proxy_backup(&backup_path).expect("load backup");
        assert_eq!(loaded_backup.pid, 4242);
        assert_eq!(loaded_backup.proxy_port, 8080);
        #[cfg(target_os = "macos")]
        assert_eq!(loaded_backup.mac_backups, sample_backup.mac_backups);
        #[cfg(target_os = "windows")]
        assert_eq!(loaded_backup.win_backup, sample_backup.win_backup);
        let _ = fs::remove_file(&backup_path);

        sync_effective_tls_passthrough(&state);
        assert!(compute_auto_bypassed_hosts(&state).is_empty());
        assert!(TlsPassThrough::add(&state.ctx.settings(), "auto.naver.test"));
        assert_eq!(
            compute_auto_bypassed_hosts(&state),
            vec!["auto.naver.test".to_string()]
        );
        sync_effective_tls_passthrough(&state);
        assert!(compute_auto_bypassed_hosts(&state).is_empty());

        cleanup_on_exit(&state);
        // Second call must be an idempotent no-op
        cleanup_on_exit(&state);
        state.proxy.stop_all();
    }
}
