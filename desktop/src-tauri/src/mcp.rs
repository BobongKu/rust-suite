use super::*;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};

const MCP_CONFIG_KEY: &str = "mcp.config.json";
const MCP_SERVER_NAME: &str = "rust-suite-mcp";
const MCP_SERVER_VERSION: &str = "0.1.1";
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_MCP_LOGS: usize = 500;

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
}

impl Default for McpConfigDto {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 9877,
            auto_start: false,
            require_auth: false,
            auth_token: generate_auth_token(),
            read_only: false,
            max_body_bytes: 32_768,
            disabled_tools: Vec::new(),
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
}

struct RunningHandle {
    stop_flag: Arc<AtomicBool>,
    bound_addr: String,
    join: Option<thread::JoinHandle<()>>,
}

pub struct McpManager {
    config: RwLock<McpConfigDto>,
    running: Mutex<Option<RunningHandle>>,
    sse_sessions: Mutex<HashMap<String, Sender<String>>>,
    logs: Mutex<Vec<McpLogEntryDto>>,
    log_seq: AtomicU64,
    total_calls: AtomicU64,
    tool_counts: Mutex<HashMap<String, u64>>,
    last_error: RwLock<Option<String>>,
    app_handle: RwLock<Option<AppHandle>>,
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
        cfg.max_body_bytes = 32_768;
    }
    cfg
}

fn persist_mcp_config(state: &AppState, cfg: &McpConfigDto) {
    if let Ok(json) = serde_json::to_string(cfg) {
        state.ctx.settings().set(MCP_CONFIG_KEY, &json);
    }
}

pub fn generate_auth_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let stack_hint = &nanos as *const u128 as usize;
    let seed = format!("rust-suite-mcp:{}:{}:{}", nanos, pid, stack_hint);
    let digest = Sha256::digest(seed.as_bytes());
    let mut out = String::with_capacity(40);
    out.push_str("rsmcp_");
    for b in digest.iter().take(17) {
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
            description: "List captured HTTP requests and responses with optional filters (host, method, status range, search substring, in_scope_only, limit, offset).",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Filter by host substring (case-insensitive)." },
                    "method": { "type": "string", "description": "Filter by HTTP method (e.g. GET, POST)." },
                    "status_min": { "type": "integer", "description": "Minimum HTTP status code." },
                    "status_max": { "type": "integer", "description": "Maximum HTTP status code." },
                    "search": { "type": "string", "description": "Substring to match in URL, request, response, or notes." },
                    "in_scope_only": { "type": "boolean", "description": "Only return entries matching Target scope." },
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
            description: "Annotate a Proxy/Target history entry with a note and/or highlight color (red, orange, yellow, green, cyan, blue, pink, magenta, gray).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "integer", "description": "History entry ID." },
                    "notes": { "type": "string", "description": "Analyst note text." },
                    "highlight": { "type": "string", "description": "Optional highlight color name or empty string to clear." }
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
            description: "List captured non-HTTP TCP/TLS/SOCKS5 packets (Raw binary, MQTT, gRPC, Protobuf) with optional target, protocol, direction, and search filters.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Filter by target host:port substring." },
                    "protocol": { "type": "string", "description": "Filter by detected protocol: mqtt | grpc | protobuf | text | binary." },
                    "direction": { "type": "string", "description": "C->S or S->C." },
                    "search": { "type": "string", "description": "Substring to match in summary, text preview, or notes." },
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
    ]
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

fn tool_text_result(payload: serde_json::Value, is_error: bool) -> serde_json::Value {
    let text = match payload {
        serde_json::Value::String(s) => s,
        other => serde_json::to_string_pretty(&other).unwrap_or_else(|_| other.to_string()),
    };
    serde_json::json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}

fn execute_tool(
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
            let out = serde_json::json!({
                "proxy": proxy_st,
                "project": session,
                "mcp": {
                    "readOnly": cfg.read_only,
                    "maxBodyBytes": cfg.max_body_bytes,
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
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).min(200) as usize;
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

            let deleted = state.deleted_ids.read().unwrap().clone();
            let idx = state.entry_index.lock().unwrap();
            let mut matched = Vec::new();
            for (id, e) in idx.iter().rev() {
                if deleted.contains(id) {
                    continue;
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
            let (req_text, req_trunc) = truncate_utf8(&dto.request_raw, max_body);
            let (resp_text, resp_trunc) = truncate_utf8(&dto.response_raw, max_body);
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
                for (where_label, blob) in [("request", &dto.request_raw), ("response", &dto.response_raw)] {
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
                            let (snip, _) = truncate_utf8(line.trim(), 180);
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
            for _ in 0..4 {
                let direct = decoder_smart_decode(current.clone());
                if direct.format != "None" && direct.output != current {
                    applied.push(direct.format);
                    current = direct.output;
                    continue;
                }
                let analysis = decoder_analyze(current.clone());
                if let Some(step) = analysis.suggested_steps.into_iter().next() {
                    let label = step
                        .op
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| step.format.clone());
                    let next_out = decoder_pipeline(current.clone(), vec![step]);
                    if next_out != current && !next_out.starts_with('[') {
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
            let notes = args.get("notes").and_then(|v| v.as_str()).map(|s| s.to_string());
            let highlight = args.get("highlight").and_then(|v| v.as_str()).map(|s| s.to_string());

            let idx = state.entry_index.lock().unwrap();
            let (_, entry) = idx
                .iter()
                .find(|(id, _)| *id == target_id)
                .ok_or_else(|| (format!("History entry {} not found", target_id), false))?;
            if let Some(ref n) = notes {
                entry.set_notes(Some(n.clone()));
            }
            if let Some(ref hl) = highlight {
                let norm = if hl.trim().is_empty() {
                    None
                } else {
                    normalize_highlight_color(Some(hl.clone()))
                };
                entry.set_highlight(norm.clone());
                state.highlights.write().unwrap().insert(target_id, norm);
            }
            project::mark_project_dirty(state);
            state.mcp.emit_event("mcp-state-changed", serde_json::json!({ "scope": "history", "id": target_id }));
            Ok((
                serde_json::json!({ "updated": true, "id": target_id }),
                format!("updated entry #{}", target_id),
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

            let (resp_trimmed, truncated) = truncate_utf8(&resp_text, max_body);
            Ok((
                serde_json::json!({
                    "entryId": entry_id,
                    "statusCode": status_code,
                    "elapsedMs": elapsed_ms,
                    "length": resp_bytes.len(),
                    "charset": charset,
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
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;

            let all = crate::tcp_proxy::list_tcp_history(state);
            let mut matched: Vec<serde_json::Value> = all
                .into_iter()
                .rev()
                .filter(|p| {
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
                        "summary": p.summary,
                        "length": p.length,
                        "edited": p.edited,
                        "decrypted": p.decrypted_base64.is_some(),
                        "decryptedSummary": p.decrypted_parsed.as_ref().map(|d| d.summary.clone()),
                        "notes": p.notes,
                    })
                })
                .collect();
            let total = matched.len();
            matched.truncate(limit);
            let n = matched.len();
            Ok((
                serde_json::json!({ "total": total, "returned": n, "packets": matched }),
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

        _ => Err((format!("Unhandled MCP tool '{}'", tool_name), false)),
    }
}

fn read_mcp_resource(state: &Arc<AppState>, uri: &str) -> Result<serde_json::Value, String> {
    match uri {
        "rustsuite://project/status" => {
            let (val, _) = execute_tool(state, "get_proxy_status", &serde_json::json!({}))
                .map_err(|(e, _)| e)?;
            Ok(val)
        }
        "rustsuite://target/sitemap" => {
            let (val, _) = execute_tool(state, "get_site_map", &serde_json::json!({}))
                .map_err(|(e, _)| e)?;
            Ok(val)
        }
        "rustsuite://target/scope" => {
            let (val, _) = execute_tool(state, "list_scope_rules", &serde_json::json!({}))
                .map_err(|(e, _)| e)?;
            Ok(val)
        }
        "rustsuite://proxy/history/recent" => {
            let (val, _) = execute_tool(
                state,
                "list_proxy_history",
                &serde_json::json!({ "limit": 25 }),
            )
            .map_err(|(e, _)| e)?;
            Ok(val)
        }
        _ => Err(format!("Unknown resource URI: {}", uri)),
    }
}

pub fn dispatch_jsonrpc(
    state: &Arc<AppState>,
    transport: &str,
    req: &serde_json::Value,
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
            let proto = if client_proto == "2024-11-05" || client_proto == "2025-03-26" {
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
                    "instructions": "Rust Suite native security proxy MCP server. Use list_proxy_history, get_http_message, search_http_traffic, get_site_map, decoder_transform, send_to_repeater, and send_http_request to analyze and test web traffic."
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
            let disabled: HashSet<String> = cfg.disabled_tools.iter().cloned().collect();
            let tools: Vec<serde_json::Value> = tool_catalog()
                .into_iter()
                .filter(|spec| !disabled.contains(spec.name) && (!cfg.read_only || spec.risk == "read"))
                .map(|spec| {
                    serde_json::json!({
                        "name": spec.name,
                        "description": spec.description,
                        "inputSchema": spec.input_schema
                    })
                })
                .collect();
            let n = tools.len();
            (
                rpc_ok(req_id, serde_json::json!({ "tools": tools })),
                None,
                "ok",
                format!("listed {} enabled tools", n),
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
            let resources = serde_json::json!([
                {
                    "uri": "rustsuite://project/status",
                    "name": "Project & Proxy Status",
                    "description": "Active Rust Suite project session, proxy listener address, and capture counts.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "rustsuite://target/sitemap",
                    "name": "Target Site Map",
                    "description": "Aggregated target hosts, endpoints, methods, and status codes.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "rustsuite://target/scope",
                    "name": "Target Scope Rules",
                    "description": "Current include and exclude scope prefix rules.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "rustsuite://proxy/history/recent",
                    "name": "Recent Proxy HTTP History",
                    "description": "Latest 25 captured HTTP requests and responses.",
                    "mimeType": "application/json"
                }
            ]);
            (
                rpc_ok(req_id, serde_json::json!({ "resources": resources })),
                None,
                "ok",
                "listed 4 resources".to_string(),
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
                Err(msg) => (
                    rpc_err(req_id, -32602, &msg),
                    None,
                    "error",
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
    let resp_str = serde_json::to_string_pretty(&response).unwrap_or_default();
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

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, Accept\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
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
    let expected = format!("Bearer {}", cfg.auth_token);
    headers
        .get("authorization")
        .map(|v| v.trim() == expected)
        .unwrap_or(false)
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

fn handle_client(mut stream: TcpStream, state: Arc<AppState>, stop_flag: Arc<AtomicBool>) {
    let req = match read_http_request(&mut stream) {
        Some(r) => r,
        None => return,
    };

    let path = req.target.split('?').next().unwrap_or(&req.target);

    if req.method == "OPTIONS" {
        write_http_response(&mut stream, 204, "No Content", "text/plain", &[], b"");
        return;
    }

    if req.method == "GET" && path == "/health" {
        let body = serde_json::json!({
            "status": "ok",
            "server": MCP_SERVER_NAME,
            "version": MCP_SERVER_VERSION,
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "tools": tool_catalog().len()
        })
        .to_string();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], body.as_bytes());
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
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: *\r\nMcp-Session-Id: {}\r\n\r\n",
            session_id
        );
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
        write_http_response(&mut stream, 200, "OK", "application/json", &[], b"{\"closed\":true}");
        return;
    }

    // Streamable HTTP POST /mcp OR Legacy SSE POST /messages?sessionId=...
    if req.method == "POST" && (path == "/mcp" || path == "/" || path == "/messages") {
        let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                let err = rpc_err(
                    serde_json::Value::Null,
                    -32700,
                    &format!("Parse error: {}", e),
                )
                .to_string();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], err.as_bytes());
                return;
            }
        };

        let is_legacy_sse = path == "/messages";
        let transport = if is_legacy_sse { "sse" } else { "http" };

        let response_val: Option<serde_json::Value> = if let Some(arr) = parsed.as_array() {
            let mut responses = Vec::new();
            for item in arr {
                if let Some(r) = dispatch_jsonrpc(&state, transport, item) {
                    responses.push(r);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(serde_json::Value::Array(responses))
            }
        } else {
            dispatch_jsonrpc(&state, transport, &parsed)
        };

        if is_legacy_sse {
            if let Some(ref resp) = response_val {
                if let Some(sid) = parse_query_param(&req.target, "sessionId") {
                    if let Some(tx) = state.mcp.sse_sessions.lock().unwrap().get(&sid) {
                        let _ = tx.send(resp.to_string());
                    }
                }
            }
            write_http_response(&mut stream, 202, "Accepted", "application/json", &[], b"{\"accepted\":true}");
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
    let st = current_status_dto(state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    st
}

// ---- Tauri Commands ----

#[tauri::command]
pub fn mcp_status(state: State<'_, Arc<AppState>>) -> McpStatusDto {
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

    let (was_running, addr_changed) = {
        let old = state.mcp.config.read().unwrap();
        let changed = old.host != config.host || old.port != config.port;
        let running = state.mcp.running.lock().unwrap().is_some();
        (running, changed)
    };

    *state.mcp.config.write().unwrap() = config.clone();
    persist_mcp_config(&state, &config);

    if was_running && addr_changed {
        let _ = stop_server(&state);
        return start_server(&state);
    }
    let st = current_status_dto(&state);
    state.mcp.emit_event("mcp-status-changed", st.clone());
    Ok(st)
}

#[tauri::command]
pub fn mcp_rotate_token(state: State<'_, Arc<AppState>>) -> McpStatusDto {
    let mut cfg = state.mcp.config.write().unwrap();
    cfg.auth_token = generate_auth_token();
    let cloned = cfg.clone();
    drop(cfg);
    persist_mcp_config(&state, &cloned);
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

#[tauri::command]
pub async fn mcp_test_call(
    state: State<'_, Arc<AppState>>,
    method: String,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        });
        Ok(dispatch_jsonrpc(&st, "local", &req).unwrap_or_else(|| serde_json::json!({ "ok": true })))
    })
    .await
    .map_err(|e| format!("MCP test task failed: {}", e))?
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

        // 2. tools/list
        let (code, body) = http_post_json(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            None,
        );
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 29);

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
}
