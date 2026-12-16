use super::*;
use rustsuite_core::core::param::Type as CoreParamType;
use rustsuite_core::target::link_finder::LinkFinder;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const MAX_SAMPLES_PER_PARAM: usize = 4;
const MAX_PATH_SAMPLES: usize = 6;
const MAX_PATH_PARAM_SAMPLES: usize = 8;
const MAX_SAMPLE_VALUE_CHARS: usize = 96;
const MAX_FLOW_VALUE_BYTES: usize = 2048;
const MAX_PARAMS_PER_ENDPOINT: usize = 120;
const MAX_RESPONSE_FIELDS: usize = 36;
const MAX_REQ_BODY_INSPECT_BYTES: usize = 64 * 1024;
const MAX_RESP_BODY_INSPECT_BYTES: usize = 128 * 1024;
const MAX_OPENAPI_INSPECT_BYTES: usize = 1024 * 1024;
const MAX_PASSIVE_SCAN_BYTES: usize = 128 * 1024;
const MAX_PASSIVE_CACHE_ENTRIES: usize = 2000;
const MAX_FLOW_PRODUCERS: usize = 4000;

// ---- Persistent Collaborative State ----

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceHypothesisDto {
    pub id: String,
    pub author: String, // "human" | "ai"
    pub title: String,
    #[serde(default = "default_general_str")]
    pub category: String,
    #[serde(default = "default_info_str")]
    pub severity: String, // "high" | "medium" | "low" | "info"
    #[serde(default = "default_open_str")]
    pub status: String, // "open" | "confirmed" | "rejected"
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub updated_at: String,
}

fn default_general_str() -> String {
    "General".to_string()
}

fn default_info_str() -> String {
    "info".to_string()
}

fn default_open_str() -> String {
    "open".to_string()
}

fn default_untested_str() -> String {
    "untested".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceAnnotationDto {
    pub endpoint_id: String,
    #[serde(default = "default_untested_str")]
    pub coverage_status: String, // "untested" | "in_progress" | "needs_review" | "vulnerable" | "safe" | "ignored"
    #[serde(default)]
    pub human_priority: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub custom_tags: Vec<String>,
    #[serde(default)]
    pub hypotheses: Vec<SurfaceHypothesisDto>,
    #[serde(default)]
    pub updated_by: String, // "human" | "ai" | ""
    #[serde(default)]
    pub updated_at: String,
}

impl SurfaceAnnotationDto {
    pub fn empty_for(endpoint_id: &str) -> Self {
        Self {
            endpoint_id: endpoint_id.to_string(),
            coverage_status: "untested".to_string(),
            human_priority: false,
            notes: String::new(),
            custom_tags: Vec::new(),
            hypotheses: Vec::new(),
            updated_by: String::new(),
            updated_at: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAttackSurfaceStateDto {
    #[serde(default)]
    pub annotations: Vec<SurfaceAnnotationDto>,
    #[serde(default)]
    pub principal_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub pinned_paths: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SnapshotCacheKey {
    http_len: usize,
    last_http_id: u64,
    deleted_len: usize,
    ws_len: usize,
    last_ws_id: u64,
    tcp_len: usize,
    last_tcp_id: u64,
    tcp_revision: u64,
    scope_sig: u64,
    surface_version: u64,
}

pub struct AttackSurfaceManager {
    annotations: RwLock<HashMap<String, SurfaceAnnotationDto>>,
    principal_labels: RwLock<HashMap<String, String>>,
    pinned_paths: RwLock<HashSet<String>>,
    snapshot_cache: RwLock<Option<(SnapshotCacheKey, Arc<AttackSurfaceSnapshotDto>)>>,
    rebuild_lock: Mutex<()>,
    passive_links_cache: RwLock<HashMap<u64, Vec<String>>>,
    version: AtomicU64,
    app_handle: RwLock<Option<AppHandle>>,
}

impl Default for AttackSurfaceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AttackSurfaceManager {
    pub fn new() -> Self {
        Self {
            annotations: RwLock::new(HashMap::new()),
            principal_labels: RwLock::new(HashMap::new()),
            pinned_paths: RwLock::new(HashSet::new()),
            snapshot_cache: RwLock::new(None),
            rebuild_lock: Mutex::new(()),
            passive_links_cache: RwLock::new(HashMap::new()),
            version: AtomicU64::new(1),
            app_handle: RwLock::new(None),
        }
    }

    pub fn bind_app(&self, app: AppHandle) {
        *self.app_handle.write().unwrap() = Some(app);
    }

    pub fn bump_and_emit(&self, reason: &str) {
        let ver = self.version.fetch_add(1, Ordering::SeqCst) + 1;
        *self.snapshot_cache.write().unwrap() = None;
        if let Some(app) = self.app_handle.read().unwrap().as_ref() {
            let _ = app.emit(
                "attack-surface-updated",
                serde_json::json!({ "version": ver, "reason": reason }),
            );
        }
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    pub fn clear(&self) {
        self.annotations.write().unwrap().clear();
        self.principal_labels.write().unwrap().clear();
        self.pinned_paths.write().unwrap().clear();
        *self.snapshot_cache.write().unwrap() = None;
        self.passive_links_cache.write().unwrap().clear();
        self.bump_and_emit("cleared");
    }

    pub fn snapshot_saved(&self) -> SavedAttackSurfaceStateDto {
        let mut annotations: Vec<SurfaceAnnotationDto> = self
            .annotations
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect();
        annotations.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        let principal_labels: BTreeMap<String, String> = self
            .principal_labels
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut pinned_paths: Vec<String> = self.pinned_paths.read().unwrap().iter().cloned().collect();
        pinned_paths.sort();
        SavedAttackSurfaceStateDto {
            annotations,
            principal_labels,
            pinned_paths,
        }
    }

    pub fn restore_saved(&self, saved: &SavedAttackSurfaceStateDto) {
        {
            let mut map = self.annotations.write().unwrap();
            map.clear();
            for ann in &saved.annotations {
                if !ann.endpoint_id.trim().is_empty() {
                    map.insert(ann.endpoint_id.clone(), ann.clone());
                }
            }
        }
        {
            let mut map = self.principal_labels.write().unwrap();
            map.clear();
            for (k, v) in &saved.principal_labels {
                if !k.trim().is_empty() && !v.trim().is_empty() {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
        {
            let mut set = self.pinned_paths.write().unwrap();
            set.clear();
            for p in &saved.pinned_paths {
                if !p.trim().is_empty() {
                    set.insert(p.clone());
                }
            }
        }
        self.bump_and_emit("restored");
    }
}

// ---- Wire DTOs (Objective Structural Model for Human UI & AI MCP) ----

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceTraitDto {
    pub key: String,    // e.g. "path_param", "json_body", "file_upload", "sets_session", "status_diff", "unvisited", "encrypted_payload", "server_error"
    pub label: String,  // Concise factual label
    pub detail: String, // Observed evidence/context
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceParamSchemaDto {
    pub name: String,
    pub location: String, // "path" | "query" | "json" | "body" | "header" | "cookie" | "multipart" | "graphql" | "mqtt" | "protobuf"
    pub inferred_type: String,
    pub samples: Vec<String>,
    pub sensitive: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfacePrincipalCellDto {
    pub principal_id: String,
    pub principal_label: String,
    pub statuses: Vec<i32>,
    pub request_count: usize,
    pub avg_length: usize,
    pub sample_entry_id: Option<u64>,
    pub has_2xx: bool,
    pub has_auth_error: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceEndpointDto {
    pub id: String,
    pub protocol: String, // "http" | "ws" | "grpc" | "mqtt" | "tcp"
    pub host: String,
    pub port: i32,
    pub secure: bool,
    pub in_scope: bool,
    pub method: String,
    pub canonical_path: String,
    pub raw_paths_sample: Vec<String>,
    pub path_param_samples: Vec<String>,
    pub category: String, // "core_api" | "auth" | "admin" | "page" | "realtime" | "static" | "third_party"
    pub is_static: bool,
    pub is_mutating: bool,
    pub observed: bool,
    pub discovered_from: Vec<String>,
    pub request_count: usize,
    pub statuses: Vec<i32>,
    pub mime_types: Vec<String>,
    pub avg_response_bytes: usize,
    pub traits: Vec<SurfaceTraitDto>,
    pub params: Vec<SurfaceParamSchemaDto>,
    pub response_fields: Vec<String>,
    pub principal_ids: Vec<String>,
    pub auth_cells: Vec<SurfacePrincipalCellDto>,
    pub status_diff_summary: Option<String>,
    pub sample_entry_ids: Vec<u64>,
    pub sample_tcp_packet_ids: Vec<u64>,
    pub sample_ws_frame_ids: Vec<u64>,
    pub codec_algorithm: Option<String>,
    pub annotation: SurfaceAnnotationDto,
    pub last_seen: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfacePrincipalDto {
    pub id: String,
    pub label: String,
    pub auto_label: String,
    pub auth_kind: String, // "anonymous" | "jwt" | "bearer" | "cookie" | "basic" | "api_key" | "mqtt_user"
    pub claims_summary: Option<String>,
    pub endpoint_count: usize,
    pub request_count: usize,
    pub hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceDataFlowDto {
    pub id: String,
    pub from_endpoint_id: String,
    pub from_label: String,
    pub to_endpoint_id: String,
    pub to_label: String,
    pub field_name: String,
    pub source_location: String,
    pub sink_location: String,
    pub value_kind: String, // "jwt" | "cookie" | "csrf" | "entity_id" | "token"
    pub sample_redacted: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceStatusDiffDto {
    pub endpoint_id: String,
    pub host: String,
    pub method: String,
    pub canonical_path: String,
    pub summary: String,
    pub principals: Vec<String>,
    pub sample_entry_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceHostSummaryDto {
    pub host: String,
    pub secure: bool,
    pub in_scope: bool,
    pub protocols: Vec<String>,
    pub technologies: Vec<String>,
    pub endpoint_count: usize,
    pub unvisited_count: usize,
    pub param_endpoint_count: usize,
    pub request_count: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceCoverageSummaryDto {
    pub total: usize,
    pub untested: usize,
    pub in_progress: usize,
    pub needs_review: usize,
    pub vulnerable: usize,
    pub safe: usize,
    pub ignored: usize,
    pub focused: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackSurfaceSnapshotDto {
    pub generated_at: String,
    pub version: u64,
    pub total_http_entries: usize,
    pub total_ws_frames: usize,
    pub total_tcp_packets: usize,
    pub hosts: Vec<SurfaceHostSummaryDto>,
    pub principals: Vec<SurfacePrincipalDto>,
    pub endpoints: Vec<SurfaceEndpointDto>,
    pub data_flows: Vec<SurfaceDataFlowDto>,
    pub status_diffs: Vec<SurfaceStatusDiffDto>,
    pub trait_counts: BTreeMap<String, usize>,
    pub category_counts: BTreeMap<String, usize>,
    pub protocol_counts: BTreeMap<String, usize>,
    pub coverage: SurfaceCoverageSummaryDto,
    pub pinned_paths: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceRelatedEndpointDto {
    pub id: String,
    pub method: String,
    pub canonical_path: String,
    pub category: String,
    pub observed: bool,
    pub coverage_status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceSamplePreviewDto {
    pub kind: String, // "http" | "ws" | "tcp"
    pub id: u64,
    pub time: String,
    pub summary: String,
    pub status_code: Option<i32>,
    pub principal_label: Option<String>,
    pub request_excerpt: String,
    pub response_excerpt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceEndpointDossierDto {
    pub endpoint: SurfaceEndpointDto,
    pub host_technologies: Vec<String>,
    pub incoming_flows: Vec<SurfaceDataFlowDto>,
    pub outgoing_flows: Vec<SurfaceDataFlowDto>,
    pub related_endpoints: Vec<SurfaceRelatedEndpointDto>,
    pub sample_previews: Vec<SurfaceSamplePreviewDto>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceAnnotationPatchDto {
    pub endpoint_id: String,
    #[serde(default)]
    pub coverage_status: Option<String>,
    #[serde(default)]
    pub human_priority: Option<bool>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub add_tags: Option<Vec<String>>,
    #[serde(default)]
    pub remove_tags: Option<Vec<String>>,
    #[serde(default)]
    pub custom_tags: Option<Vec<String>>,
    #[serde(default)]
    pub add_hypothesis: Option<SurfaceHypothesisInputDto>,
    #[serde(default)]
    pub update_hypothesis_status: Option<SurfaceHypothesisStatusPatchDto>,
    #[serde(default)]
    pub remove_hypothesis_id: Option<String>,
    #[serde(default)]
    pub author: Option<String>, // "human" | "ai"
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceHypothesisInputDto {
    pub title: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceHypothesisStatusPatchDto {
    pub id: String,
    pub status: String, // "open" | "confirmed" | "rejected"
}

// ---- Deterministic Normalization & Extraction Helpers ----

fn stable_hash_id(prefix: &str, key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let mut out = String::with_capacity(prefix.len() + 13);
    out.push_str(prefix);
    out.push('_');
    for b in digest.iter().take(6) {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn short_fingerprint(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    format!("{:02x}{:02x}", digest[0], digest[1])
}

fn clip_utf8(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if max_chars == 0 {
        return String::new();
    }
    if trimmed.char_indices().nth(max_chars).is_none() {
        return trimmed.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let end_byte = trimmed
        .char_indices()
        .nth(keep)
        .map(|(idx, _)| idx)
        .unwrap_or(trimmed.len());
    format!("{}…", &trimmed[..end_byte])
}

fn bound_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn format_epoch_ms_hms(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let st = UNIX_EPOCH + Duration::from_millis(ms as u64);
    format_time_hms(st)
}

fn strip_brackets(host: &str) -> &str {
    let t = host.trim();
    if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn format_host_with_port(host: &str, port: i32, default_port: Option<i32>) -> String {
    let bare = strip_brackets(host).to_ascii_lowercase();
    let is_ipv6 = bare.contains(':');
    let include_port = port > 0 && default_port.map(|d| d != port).unwrap_or(true);
    if include_port {
        if is_ipv6 {
            format!("[{}]:{}", bare, port)
        } else {
            format!("{}:{}", bare, port)
        }
    } else if is_ipv6 {
        format!("[{}]", bare)
    } else {
        bare
    }
}

fn split_host_port(target: &str) -> (String, i32) {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return (String::new(), 0);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inside, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<i32>().ok())
                .unwrap_or(0);
            return (inside.to_ascii_lowercase(), port);
        }
    }
    // Bare IPv6 has multiple colons without brackets; do not split as host:port.
    let first_colon = trimmed.find(':');
    let last_colon = trimmed.rfind(':');
    if first_colon.is_some() && first_colon == last_colon {
        if let Some((h, p)) = trimmed.rsplit_once(':') {
            if let Ok(port_num) = p.parse::<i32>() {
                return (h.to_ascii_lowercase(), port_num);
            }
        }
    }
    (trimmed.to_ascii_lowercase(), 0)
}

fn host_has_explicit_port(host: &str) -> bool {
    let t = host.trim();
    if let Some(rest) = t.strip_prefix('[') {
        return rest
            .split_once("]:")
            .map(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
    }
    let first = t.find(':');
    let last = t.rfind(':');
    if first.is_some() && first == last {
        if let Some((_, p)) = t.rsplit_once(':') {
            return !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

/// Zero-copy single-pass HTTP header table parsed once per request/response message.
struct ParsedHeaders<'a> {
    entries: Vec<(&'a str, &'a str)>,
}

impl<'a> ParsedHeaders<'a> {
    fn parse(msg: &'a HttpMessage) -> Self {
        let raw = msg.raw();
        let head_end = (msg.body_offset().max(0) as usize).min(raw.len());
        let head = &raw[..head_end];
        let mut entries = Vec::with_capacity(16);
        let mut iter = head.split(|&b| b == b'\n');
        // Skip start line (request line or status line)
        let _ = iter.next();
        for line in iter {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                if let (Ok(name), Ok(val)) = (
                    std::str::from_utf8(&line[..colon]),
                    std::str::from_utf8(&line[colon + 1..]),
                ) {
                    let n = name.trim();
                    if !n.is_empty() {
                        entries.push((n, val.trim()));
                    }
                }
            }
        }
        Self { entries }
    }

    fn first(&self, name: &str) -> Option<&'a str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    fn has(&self, name: &str) -> bool {
        self.entries.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    fn all(&self, name: &'a str) -> impl Iterator<Item = &'a str> + '_ {
        self.entries
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_kv_pairs(encoded: &str, max_pairs: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in encoded.split('&') {
        if out.len() >= max_pairs {
            break;
        }
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode_form(k), percent_decode_form(v)),
            None => (percent_decode_form(pair), String::new()),
        };
        if !k.trim().is_empty() {
            out.push((k, v));
        }
    }
    out
}

fn infer_mime_fast(resp_ct: &str, body_bytes: &[u8]) -> String {
    let ct = resp_ct.split(';').next().unwrap_or("").trim();
    if !ct.is_empty() {
        if ct.contains("json") {
            return "JSON".to_string();
        }
        if ct.contains("html") {
            return "HTML".to_string();
        }
        if ct.contains("javascript") || ct.contains("ecmascript") {
            return "script".to_string();
        }
        if ct.contains("css") {
            return "CSS".to_string();
        }
        if ct.contains("xml") {
            return "XML".to_string();
        }
        if ct.starts_with("image/") {
            return "images".to_string();
        }
        if ct.starts_with("font/") || ct.contains("woff") {
            return "font".to_string();
        }
        if ct.starts_with("text/") {
            return "text".to_string();
        }
        if ct.contains("grpc") {
            return "gRPC".to_string();
        }
        return ct.to_string();
    }
    let sample = &body_bytes[..body_bytes.len().min(256)];
    let trimmed = String::from_utf8_lossy(sample);
    let t = trimmed.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        return "JSON".to_string();
    }
    if t.starts_with("<!DOCTYPE") || t.starts_with("<!doctype") || t.starts_with("<html") {
        return "HTML".to_string();
    }
    if t.starts_with("<?xml") {
        return "XML".to_string();
    }
    String::new()
}

fn redact_secret(val: &str) -> String {
    let chars: Vec<char> = val.trim().chars().collect();
    if chars.len() <= 8 {
        return "***".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().rev().take(3).rev().collect();
    format!("{}…{}", head, tail)
}

fn now_hms_label() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn is_uuid(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_iso_date(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_hex_id(seg: &str) -> bool {
    if seg.len() < 16 || seg.len() > 128 {
        return false;
    }
    if !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = seg.bytes().any(|b| b.is_ascii_alphabetic());
    (has_digit && has_alpha) || seg.len() >= 24
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    let mut counts = [0usize; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let len = sample.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub(crate) fn is_opaque_token(seg: &str) -> bool {
    if seg.len() < 22 || seg.contains('.') {
        return false;
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'~')
    {
        return false;
    }
    let has_upper = seg.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = seg.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
    let classes = (has_upper as u8) + (has_lower as u8) + (has_digit as u8);
    if classes < 2 {
        return false;
    }
    let has_sep = seg.contains('-') || seg.contains('_') || seg.contains('~');
    // Pure alphabetic camelCase/PascalCase identifiers like `verifyTwoFactorAuthCode` are route names, not opaque tokens.
    if !has_digit {
        if !(seg.len() >= 32 && has_sep && shannon_entropy(seg.as_bytes()) >= 4.3) {
            return false;
        }
    }
    let hyphen_count = seg.bytes().filter(|&b| b == b'-').count();
    if hyphen_count >= 3 && !has_digit {
        return false;
    }
    shannon_entropy(seg.as_bytes()) >= 3.6
}

fn is_email_segment(seg: &str) -> bool {
    if seg.len() > 120 || seg.contains(' ') {
        return false;
    }
    let mut parts = seg.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        return false;
    }
    let Some(tld) = domain.rsplit('.').next() else {
        return false;
    };
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn bounded_body_slice(msg: &HttpMessage, max_bytes: usize) -> (&[u8], usize) {
    let raw = msg.raw();
    let off = msg.body_offset().max(0) as usize;
    if off >= raw.len() {
        return (&[], 0);
    }
    let body = &raw[off..];
    let total = body.len();
    (&body[..total.min(max_bytes)], total)
}

fn is_skippable_binary_mime(mime: &str, ct: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    if matches!(m.as_str(), "images" | "flash" | "other binary" | "css" | "font") {
        return true;
    }
    ct.starts_with("image/")
        || ct.starts_with("video/")
        || ct.starts_with("audio/")
        || ct.starts_with("font/")
        || ct.starts_with("text/css")
        || ct.contains("application/octet-stream")
        || ct.contains("application/wasm")
        || ct.contains("application/pdf")
}

fn compute_scope_sig(state: &AppState) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let scope = state.ctx.scope();
    let inc = scope.include().read().unwrap();
    inc.len().hash(&mut h);
    for r in inc.iter() {
        r.enabled.hash(&mut h);
        r.prefix.hash(&mut h);
        r.subdomains.hash(&mut h);
        r.protocol.hash(&mut h);
        r.host.hash(&mut h);
        r.port.hash(&mut h);
        r.file.hash(&mut h);
    }
    drop(inc);
    let exc = scope.exclude().read().unwrap();
    exc.len().hash(&mut h);
    for r in exc.iter() {
        r.enabled.hash(&mut h);
        r.prefix.hash(&mut h);
        r.subdomains.hash(&mut h);
        r.protocol.hash(&mut h);
        r.host.hash(&mut h);
        r.port.hash(&mut h);
        r.file.hash(&mut h);
    }
    h.finish()
}

fn is_static_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let last = lower.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = last.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "js" | "mjs"
            | "cjs"
            | "css"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "ico"
            | "webp"
            | "avif"
            | "woff"
            | "woff2"
            | "ttf"
            | "eot"
            | "otf"
            | "map"
            | "mp4"
            | "webm"
            | "mp3"
            | "wav"
            | "pdf"
    )
}

fn is_template_placeholder_seg(seg: &str) -> bool {
    if seg.starts_with('{') && seg.ends_with('}') && seg.len() >= 3 {
        let inner = &seg[1..seg.len() - 1];
        return !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    }
    false
}

fn canonicalize_path_with_names(raw_path: &str, pinned: bool) -> (String, Vec<(String, String)>) {
    let stripped = raw_path
        .split('?')
        .next()
        .unwrap_or("/")
        .split('#')
        .next()
        .unwrap_or("/");
    let clean = if stripped.is_empty() { "/" } else { stripped };
    if pinned || clean == "/" {
        return (clean.to_string(), Vec::new());
    }

    let mut out_segs: Vec<String> = Vec::new();
    let mut extracted: Vec<(String, String)> = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();
    let mut last_static_seg: Option<String> = None;

    for raw_seg in clean.split('/').filter(|s| !s.is_empty()) {
        // Normalize percent-encoded OpenAPI/template braces such as `%7BorderId%7D`.
        let decoded_brace: Option<String> = if (raw_seg.starts_with("%7B") || raw_seg.starts_with("%7b"))
            && (raw_seg.ends_with("%7D") || raw_seg.ends_with("%7d"))
            && raw_seg.len() > 6
        {
            Some(format!("{{{}}}", &raw_seg[3..raw_seg.len() - 3]))
        } else {
            None
        };
        let seg = decoded_brace.as_deref().unwrap_or(raw_seg);

        let mut make_param_name = |fallback_suffix: &str| -> String {
            let base = match last_static_seg.as_deref() {
                Some(prev) => {
                    let clean_prev: String = prev
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect::<String>()
                        .to_ascii_lowercase();
                    if clean_prev.is_empty() || clean_prev.len() > 24 {
                        format!("path_{}", fallback_suffix)
                    } else {
                        format!("{}_{}", clean_prev, fallback_suffix)
                    }
                }
                None => format!("path_{}", fallback_suffix),
            };
            if used_names.insert(base.clone()) {
                return base;
            }
            for n in 2..=16 {
                let cand = format!("{}_{}", base, n);
                if used_names.insert(cand.clone()) {
                    return cand;
                }
            }
            base
        };

        if is_template_placeholder_seg(seg) {
            if matches!(
                seg,
                "{uuid}" | "{int}" | "{date}" | "{hex_id}" | "{email}" | "{token}" | "{param}"
            ) {
                out_segs.push(seg.to_string());
            } else {
                out_segs.push("{param}".to_string());
            }
        } else if is_uuid(seg) {
            out_segs.push("{uuid}".to_string());
            extracted.push((make_param_name("id"), seg.to_string()));
        } else if seg.bytes().all(|b| b.is_ascii_digit()) && !seg.is_empty() && seg.len() <= 32 {
            out_segs.push("{int}".to_string());
            extracted.push((make_param_name("id"), seg.to_string()));
        } else if is_iso_date(seg) {
            out_segs.push("{date}".to_string());
            extracted.push((make_param_name("date"), seg.to_string()));
        } else if is_hex_id(seg) {
            out_segs.push("{hex_id}".to_string());
            extracted.push((make_param_name("id"), seg.to_string()));
        } else if is_email_segment(seg) {
            out_segs.push("{email}".to_string());
            extracted.push((make_param_name("email"), seg.to_string()));
        } else if looks_like_jwt(seg) {
            out_segs.push("{token}".to_string());
            extracted.push((make_param_name("token"), seg.to_string()));
        } else if is_opaque_token(seg) {
            out_segs.push("{token}".to_string());
            extracted.push((make_param_name("token"), seg.to_string()));
        } else {
            last_static_seg = Some(seg.to_string());
            out_segs.push(seg.to_string());
        }
    }

    let canonical = if out_segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", out_segs.join("/"))
    };
    (canonical, extracted)
}

pub fn canonicalize_path(raw_path: &str, pinned: bool) -> (String, Vec<String>) {
    let (canon, pairs) = canonicalize_path_with_names(raw_path, pinned);
    (canon, pairs.into_iter().map(|(_, v)| v).collect())
}

fn wildcard_path_skeleton(canonical_path: &str) -> String {
    let base = canonical_path.split('#').next().unwrap_or(canonical_path);
    let segs: Vec<&str> = base
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            if is_template_placeholder_seg(seg) {
                "{*}"
            } else {
                seg
            }
        })
        .collect();
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn canonicalize_mqtt_topic(topic: &str) -> (String, Vec<String>) {
    let mut out = Vec::new();
    let mut extracted = Vec::new();
    for seg in topic.split('/') {
        if is_uuid(seg) {
            out.push("{uuid}".to_string());
            extracted.push(seg.to_string());
        } else if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
            out.push("{int}".to_string());
            extracted.push(seg.to_string());
        } else if is_hex_id(seg) {
            out.push("{hex_id}".to_string());
            extracted.push(seg.to_string());
        } else {
            out.push(seg.to_string());
        }
    }
    (format!("topic:{}", out.join("/")), extracted)
}

pub(crate) fn looks_like_jwt(val: &str) -> bool {
    let mut parts = val.trim().split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.len() >= 8
        && p.len() >= 8
        && !s.is_empty()
        && h.starts_with("eyJ")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
}

fn decode_jwt_payload(jwt: &str) -> Option<serde_json::Value> {
    if !looks_like_jwt(jwt) {
        return None;
    }
    let payload_b64 = jwt.trim().split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .ok()?;
    let val = serde_json::from_slice::<serde_json::Value>(&decoded).ok()?;
    if !val.is_object() {
        return None;
    }
    Some(val)
}

fn infer_value_type(val: &str) -> &'static str {
    let t = val.trim();
    if t.is_empty() {
        return "string";
    }
    if looks_like_jwt(t) {
        return "jwt";
    }
    if is_uuid(t) {
        return "uuid";
    }
    if t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("false") {
        return "bool";
    }
    if t.eq_ignore_ascii_case("null") {
        return "null";
    }
    if t.parse::<i64>().is_ok() {
        return "int";
    }
    if t.parse::<f64>().is_ok() && t.contains('.') {
        return "float";
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
    {
        return "url";
    }
    if is_iso_date(t) {
        return "date";
    }
    if t.contains('@') && t.contains('.') && !t.contains(' ') && t.len() <= 120 {
        return "email";
    }
    if t.len() >= 32
        && t.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'+'
                || b == b'/'
                || b == b'='
                || b == b'-'
                || b == b'_'
        })
        && shannon_entropy(t.as_bytes()) >= 4.2
    {
        return "encoded_blob";
    }
    "string"
}

fn param_name_sensitive(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [
        "pass", "pwd", "secret", "token", "auth", "jwt", "apikey", "api_key", "session", "cookie",
        "csrf", "xsrf", "credit", "card", "cvv", "ssn", "private", "key",
    ]
    .iter()
    .any(|k| l.contains(k))
}

fn flatten_json_value(
    prefix: &str,
    val: &serde_json::Value,
    depth: usize,
    out: &mut Vec<(String, String, String)>,
) {
    if depth > 6 || out.len() >= 80 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", prefix, k)
                };
                flatten_json_value(&next, v, depth + 1, out);
            }
        }
        serde_json::Value::Array(items) => {
            let arr_key = if prefix.is_empty() {
                "[]".to_string()
            } else {
                format!("{}[]", prefix)
            };
            if let Some(first) = items.first() {
                flatten_json_value(&arr_key, first, depth + 1, out);
            } else if !prefix.is_empty() {
                out.push((prefix.to_string(), "array".to_string(), "[]".to_string()));
            }
        }
        serde_json::Value::String(s) => {
            if !prefix.is_empty() {
                let t = infer_value_type(s).to_string();
                let bounded = bound_utf8_bytes(s.trim(), MAX_FLOW_VALUE_BYTES).to_string();
                out.push((prefix.to_string(), t, bounded));
            }
        }
        serde_json::Value::Number(n) => {
            if !prefix.is_empty() {
                let t = if n.is_i64() || n.is_u64() { "int" } else { "float" };
                out.push((prefix.to_string(), t.to_string(), n.to_string()));
            }
        }
        serde_json::Value::Bool(b) => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), "bool".to_string(), b.to_string()));
            }
        }
        serde_json::Value::Null => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), "null".to_string(), "null".to_string()));
            }
        }
    }
}

fn strip_graphql_comments_and_fragments(doc: &str) -> String {
    let mut no_comments = String::with_capacity(doc.len());
    for line in doc.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        no_comments.push_str(line);
        no_comments.push('\n');
    }
    let bytes = no_comments.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let rest = &no_comments[i..];
        if rest.starts_with("fragment ")
            || rest.starts_with("fragment\t")
            || rest.starts_with("fragment\n")
        {
            if let Some(open_rel) = rest.find('{') {
                let mut pos = i + open_rel;
                let mut depth = 0usize;
                while pos < bytes.len() {
                    if bytes[pos] == b'{' {
                        depth += 1;
                    } else if bytes[pos] == b'}' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            pos += 1;
                            break;
                        }
                    }
                    pos += 1;
                }
                i = pos;
                continue;
            }
        }
        break;
    }
    no_comments[i..].trim().to_string()
}

fn parse_graphql_op_from_doc(query: &str, op_name_opt: Option<&str>) -> Option<(String, String)> {
    let cleaned = strip_graphql_comments_and_fragments(query);
    if cleaned.is_empty() {
        return None;
    }
    let op_kind = if cleaned.starts_with("mutation")
        && cleaned[8..]
            .chars()
            .next()
            .map(|c| c.is_whitespace() || c == '{' || c == '(')
            .unwrap_or(false)
    {
        "mutation"
    } else if cleaned.starts_with("subscription")
        && cleaned[12..]
            .chars()
            .next()
            .map(|c| c.is_whitespace() || c == '{' || c == '(')
            .unwrap_or(false)
    {
        "subscription"
    } else {
        "query"
    };
    if let Some(op_name) = op_name_opt.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((op_kind.to_string(), op_name.to_string()));
    }
    static GQL_OP_RE: OnceLock<Regex> = OnceLock::new();
    let re = GQL_OP_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
    });
    if let Some(cap) = re.captures(&cleaned) {
        return Some((op_kind.to_string(), cap[1].to_string()));
    }
    static GQL_FIELD_RE: OnceLock<Regex> = OnceLock::new();
    let fre = GQL_FIELD_RE.get_or_init(|| Regex::new(r"\{\s*([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    if let Some(cap) = fre.captures(&cleaned) {
        return Some((op_kind.to_string(), cap[1].to_string()));
    }
    Some((op_kind.to_string(), "anonymous".to_string()))
}

fn parse_graphql_operation_from_json(v: &serde_json::Value) -> Option<(String, String)> {
    let obj = if let Some(arr) = v.as_array() {
        arr.first()?
    } else {
        v
    };
    let op_name = obj
        .get("operationName")
        .and_then(|o| o.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(query) = obj.get("query").and_then(|q| q.as_str()) {
        return parse_graphql_op_from_doc(query, op_name);
    }
    // Apollo Automatic Persisted Queries (APQ): operationName + extensions.persistedQuery
    if obj
        .get("extensions")
        .and_then(|e| e.get("persistedQuery"))
        .is_some()
    {
        if let Some(name) = op_name {
            let op_kind = if name.to_ascii_lowercase().starts_with("mutation") {
                "mutation"
            } else {
                "query"
            };
            return Some((op_kind.to_string(), name.to_string()));
        }
        return Some(("query".to_string(), "persistedQuery".to_string()));
    }
    None
}

fn parse_graphql_from_query_str(query_str: &str) -> Option<(String, String)> {
    if query_str.is_empty() {
        return None;
    }
    let pairs = parse_kv_pairs(query_str, 32);
    let q_doc = pairs
        .iter()
        .find(|(k, _)| k == "query")
        .map(|(_, v)| v.as_str());
    let op_name = pairs
        .iter()
        .find(|(k, _)| k == "operationName")
        .map(|(_, v)| v.as_str());
    let has_apq = pairs
        .iter()
        .any(|(k, v)| k == "extensions" && v.contains("persistedQuery"));
    if let Some(doc) = q_doc {
        return parse_graphql_op_from_doc(doc, op_name);
    }
    if has_apq {
        if let Some(name) = op_name.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(("query".to_string(), name.to_string()));
        }
        return Some(("query".to_string(), "persistedQuery".to_string()));
    }
    None
}

// ---- Principal (Auth Identity) Fingerprinting ----

#[derive(Clone, Debug)]
struct DetectedPrincipal {
    id: String,
    auto_label: String,
    auth_kind: String,
    claims_summary: Option<String>,
}

fn is_csrf_cookie_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.contains("csrf") || l.contains("xsrf") || l.contains("antiforgery")
}

fn is_session_cookie_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if is_csrf_cookie_name(&l) {
        return false;
    }
    if matches!(
        l.as_str(),
        "sid"
            | "sess"
            | "session"
            | "sessionid"
            | "session_id"
            | "jsessionid"
            | "phpsessid"
            | "aspsessionid"
            | "asp.net_sessionid"
            | "connect.sid"
            | "laravel_session"
            | "rack.session"
            | "django_session"
            | "auth"
            | "auth_token"
            | "token"
            | "jwt"
            | "access_token"
            | "id_token"
            | "refresh_token"
            | "logged_in"
            | "user_session"
            | ".aspxauth"
    ) {
        return true;
    }
    // Delimiter-separated token match so unrelated names like `sidebar_collapsed` or `author_pref` do not match.
    let parts: Vec<&str> = l
        .split(|c: char| c == '_' || c == '-' || c == '.')
        .filter(|s| !s.is_empty())
        .collect();
    parts.iter().any(|p| {
        matches!(
            *p,
            "session"
                | "sessionid"
                | "sess"
                | "sessid"
                | "sid"
                | "jwt"
                | "token"
                | "auth"
                | "authtoken"
                | "accesstoken"
                | "idtoken"
                | "jsessionid"
                | "phpsessid"
        )
    })
}

fn extract_jwt_principal(
    token: &str,
    claims: &serde_json::Value,
    key_prefix: &str,
    label_prefix: &str,
    extra_summary: Option<String>,
) -> DetectedPrincipal {
    let sub = claims
        .get("sub")
        .or_else(|| claims.get("email"))
        .or_else(|| claims.get("username"))
        .or_else(|| claims.get("user"))
        .or_else(|| claims.get("preferred_username"))
        .and_then(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| format!("#{}", short_fingerprint(token)));
    let role = claims
        .get("role")
        .or_else(|| claims.get("roles"))
        .or_else(|| claims.get("scope"))
        .or_else(|| claims.get("isAdmin"))
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(","),
            serde_json::Value::Bool(b) => format!("admin={}", b),
            other => other.to_string(),
        })
        .filter(|s| !s.is_empty());
    let key = format!("{}|{}|{}", key_prefix, sub, role.as_deref().unwrap_or(""));
    let auto_label = match &role {
        Some(r) => format!(
            "{}: {} ({})",
            label_prefix,
            clip_utf8(&sub, 22),
            clip_utf8(r, 18)
        ),
        None => format!("{}: {}", label_prefix, clip_utf8(&sub, 28)),
    };
    let mut claim_bits = Vec::new();
    if let Some(extra) = extra_summary {
        claim_bits.push(extra);
    }
    for k in ["sub", "email", "username", "role", "roles", "scope", "iss", "aud"] {
        if let Some(v) = claims.get(k) {
            let rendered = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            claim_bits.push(format!("{}={}", k, clip_utf8(&rendered, 24)));
        }
    }
    DetectedPrincipal {
        id: stable_hash_id("prin", &key),
        auto_label,
        auth_kind: "jwt".to_string(),
        claims_summary: if claim_bits.is_empty() {
            None
        } else {
            Some(claim_bits.join(", "))
        },
    }
}

fn detect_http_principal_from_headers(hdrs: &ParsedHeaders<'_>) -> DetectedPrincipal {
    if let Some(auth_val) = hdrs.first("Authorization") {
        let trimmed = auth_val.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("bearer ") {
            let token = trimmed[7..].trim();
            if let Some(claims) = decode_jwt_payload(token) {
                return extract_jwt_principal(token, &claims, "jwt", "JWT", None);
            }
            let fp = short_fingerprint(token);
            return DetectedPrincipal {
                id: stable_hash_id("prin", &format!("bearer|{}", token)),
                auto_label: format!("Bearer #{}", fp),
                auth_kind: "bearer".to_string(),
                claims_summary: None,
            };
        }
        if lower.starts_with("basic ") {
            let b64 = trimmed[6..].trim();
            let user = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| s.split(':').next().map(str::to_string))
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| format!("#{}", short_fingerprint(b64)));
            return DetectedPrincipal {
                id: stable_hash_id("prin", &format!("basic|{}", user)),
                auto_label: format!("Basic: {}", clip_utf8(&user, 24)),
                auth_kind: "basic".to_string(),
                claims_summary: Some(format!("user={}", user)),
            };
        }
        if !trimmed.is_empty() {
            let fp = short_fingerprint(trimmed);
            return DetectedPrincipal {
                id: stable_hash_id("prin", &format!("auth|{}", trimmed)),
                auto_label: format!("Auth #{}", fp),
                auth_kind: "api_key".to_string(),
                claims_summary: None,
            };
        }
    }

    for hdr in ["X-API-Key", "Api-Key", "X-Auth-Token", "X-Access-Token"] {
        if let Some(val) = hdrs.first(hdr) {
            let t = val.trim();
            if !t.is_empty() {
                if let Some(claims) = decode_jwt_payload(t) {
                    return extract_jwt_principal(
                        t,
                        &claims,
                        &format!("jwt_hdr|{}", hdr.to_ascii_lowercase()),
                        "JWT",
                        Some(format!("header={}", hdr)),
                    );
                }
                let fp = short_fingerprint(t);
                return DetectedPrincipal {
                    id: stable_hash_id("prin", &format!("apikey|{}|{}", hdr.to_ascii_lowercase(), t)),
                    auto_label: format!("{}: #{}", hdr, fp),
                    auth_kind: "api_key".to_string(),
                    claims_summary: Some(format!("header={}", hdr)),
                };
            }
        }
    }

    if let Some(cookie_hdr) = hdrs.first("Cookie") {
        let mut session_pairs: Vec<(String, String)> = Vec::new();
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let name = k.trim();
                let val = v.trim();
                if !name.is_empty() && !val.is_empty() && is_session_cookie_name(name) {
                    if let Some(claims) = decode_jwt_payload(val) {
                        return extract_jwt_principal(
                            val,
                            &claims,
                            "cookie_jwt",
                            "Cookie JWT",
                            Some(format!("cookie={}", name)),
                        );
                    }
                    session_pairs.push((name.to_string(), val.to_string()));
                }
            }
        }
        if !session_pairs.is_empty() {
            session_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let primary_name = session_pairs[0].0.clone();
            let combined: String = session_pairs
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join(";");
            let fp = short_fingerprint(&combined);
            return DetectedPrincipal {
                id: stable_hash_id("prin", &format!("cookie|{}", combined)),
                auto_label: format!("Cookie: {}#{}", clip_utf8(&primary_name, 14), fp),
                auth_kind: "cookie".to_string(),
                claims_summary: Some(
                    session_pairs
                        .iter()
                        .map(|(k, _)| k.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            };
        }
    }

    DetectedPrincipal {
        id: "prin_anon".to_string(),
        auto_label: "Anonymous".to_string(),
        auth_kind: "anonymous".to_string(),
        claims_summary: None,
    }
}

fn detect_http_principal(req: &HttpMessage) -> DetectedPrincipal {
    let hdrs = ParsedHeaders::parse(req);
    detect_http_principal_from_headers(&hdrs)
}

// ---- Passive Route Extractor (HTML via Core LinkFinder + JS/OpenAPI Routes) ----

fn unescape_braces(url: &str) -> String {
    if !url.contains("%7B") && !url.contains("%7b") {
        return url.to_string();
    }
    url.replace("%7B", "{")
        .replace("%7b", "{")
        .replace("%7D", "}")
        .replace("%7d", "}")
}

fn extract_js_and_api_routes(base_url: &str, body: &str, mime: &str, path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let slice = bound_utf8_bytes(body, MAX_PASSIVE_SCAN_BYTES);

    let base = match tauri::Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return out,
    };

    let lower_mime = mime.to_ascii_lowercase();
    if lower_mime.contains("html") || lower_mime.contains("xml") {
        for link in LinkFinder::links(Some(base_url), Some(slice)) {
            if seen.insert(link.clone()) {
                out.push(link);
            }
            if out.len() >= 120 {
                return out;
            }
        }
    }

    let lower_path = path.to_ascii_lowercase();
    let openapi_hint = lower_mime.contains("json")
        || lower_path.contains("openapi")
        || lower_path.contains("swagger");
    let head_check = bound_utf8_bytes(body, 8192);
    if openapi_hint
        && (head_check.contains("\"paths\"")
            || head_check.contains("\"openapi\"")
            || head_check.contains("\"swagger\"")
            || body.len() <= MAX_OPENAPI_INSPECT_BYTES && body.contains("\"paths\""))
    {
        let openapi_body = bound_utf8_bytes(body, MAX_OPENAPI_INSPECT_BYTES);
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(openapi_body) {
            if let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) {
                for (route, _) in paths {
                    if route.starts_with('/') {
                        let norm_route = normalize_template_literal_route(route);
                        if let Some(abs) = LinkFinder::resolve(&base, &norm_route) {
                            let clean_abs = unescape_braces(&abs);
                            if seen.insert(clean_abs.clone()) {
                                out.push(clean_abs);
                            }
                        }
                    }
                    if out.len() >= 150 {
                        return out;
                    }
                }
            }
        }
    }

    let is_js_or_html = lower_mime.contains("script")
        || lower_mime.contains("javascript")
        || lower_mime.contains("html")
        || lower_path.ends_with(".js")
        || lower_path.ends_with(".mjs");
    if is_js_or_html {
        static JS_ROUTE_RE: OnceLock<Regex> = OnceLock::new();
        let re = JS_ROUTE_RE.get_or_init(|| {
            Regex::new(
                r#"["'`](/(?:api|v[0-9]+|graphql|admin|internal|auth|oauth|rest|rpc|ws|wss|socket\.io|users?|orders?|accounts?|payments?|checkout|upload|download|export|import|settings|debug|actuator|swagger|openapi)(?:/[A-Za-z0-9_.\-:${}?=&]{1,64})*)["'`]"#,
            )
            .unwrap()
        });
        for cap in re.captures_iter(slice) {
            let candidate = &cap[1];
            let cleaned = normalize_template_literal_route(candidate);
            if cleaned.len() < 3 || cleaned.contains("//") || cleaned.contains("..") {
                continue;
            }
            if let Some(abs) = LinkFinder::resolve(&base, &cleaned) {
                let clean_abs = unescape_braces(&abs);
                if seen.insert(clean_abs.clone()) {
                    out.push(clean_abs);
                }
            }
            if out.len() >= 120 {
                break;
            }
        }
    }

    out
}

fn normalize_template_literal_route(raw: &str) -> String {
    static TPL_RE: OnceLock<Regex> = OnceLock::new();
    let re = TPL_RE.get_or_init(|| Regex::new(r"\$\{[^}]+\}").unwrap());
    let s = re.replace_all(raw, "{param}");
    static COLON_RE: OnceLock<Regex> = OnceLock::new();
    let cre = COLON_RE.get_or_init(|| Regex::new(r"/:([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    let s2 = cre.replace_all(&s, "/{param}");
    static BRACE_RE: OnceLock<Regex> = OnceLock::new();
    let bre = BRACE_RE.get_or_init(|| Regex::new(r"\{[A-Za-z_][A-Za-z0-9_-]*\}").unwrap());
    bre.replace_all(&s2, "{param}").into_owned()
}

// ---- Passive Technology Stack Detection ----

fn detect_technologies_from_headers(
    hdrs: &ParsedHeaders<'_>,
    path: &str,
    body_preview: &str,
    out: &mut BTreeSet<String>,
) {
    if let Some(server) = hdrs.first("Server") {
        let s = server.trim();
        if !s.is_empty() && s.len() <= 48 {
            out.insert(format!("Server: {}", s));
        }
    }
    if let Some(xpb) = hdrs.first("X-Powered-By") {
        let s = xpb.trim();
        if !s.is_empty() && s.len() <= 48 {
            out.insert(s.to_string());
        }
    }
    if hdrs.has("CF-RAY") {
        out.insert("Cloudflare".to_string());
    }
    if hdrs.has("X-Amzn-RequestId") || hdrs.has("X-Amz-Cf-Id") {
        out.insert("AWS".to_string());
    }
    if hdrs.has("X-Vercel-Id") {
        out.insert("Vercel".to_string());
    }
    if hdrs.has("X-Nextjs-Cache") || path.starts_with("/_next/") {
        out.insert("Next.js".to_string());
    }
    if path.to_ascii_lowercase().contains("graphql") {
        out.insert("GraphQL".to_string());
    }
    for sc in hdrs.all("Set-Cookie") {
        let l = sc.to_ascii_lowercase();
        if l.starts_with("jsessionid=") {
            out.insert("Java/Servlet".to_string());
        } else if l.starts_with("phpsessid=") {
            out.insert("PHP".to_string());
        } else if l.starts_with("connect.sid=") {
            out.insert("Node/Express".to_string());
        } else if l.starts_with("laravel_session=") {
            out.insert("Laravel".to_string());
        } else if l.starts_with("asp.net_sessionid=") || l.starts_with(".aspxauth=") {
            out.insert("ASP.NET".to_string());
        } else if l.starts_with("csrftoken=") {
            out.insert("Django".to_string());
        }
    }
    if body_preview.contains("__NEXT_DATA__") {
        out.insert("Next.js".to_string());
    }
    if body_preview.contains("\"swagger\"") || body_preview.contains("\"openapi\"") {
        out.insert("OpenAPI".to_string());
    }
}

// ---- Data Flow Producer / Consumer Tracking ----

#[derive(Clone, Debug)]
struct FlowProducer {
    endpoint_id: String,
    endpoint_label: String,
    field_name: String,
    source_location: String,
    value_kind: String,
}

fn is_generic_flow_noise_value(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "0"
            | "1"
            | "2"
            | "true"
            | "false"
            | "null"
            | "none"
            | "nil"
            | "ok"
            | "error"
            | "err"
            | "success"
            | "fail"
            | "failed"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "admin"
            | "user"
            | "guest"
            | "member"
            | "owner"
            | "staff"
            | "active"
            | "inactive"
            | "pending"
            | "completed"
            | "enabled"
            | "disabled"
            | "open"
            | "closed"
            | "public"
            | "private"
            | "usd"
            | "eur"
            | "gbp"
            | "krw"
            | "jpy"
            | "200"
            | "201"
            | "204"
            | "301"
            | "302"
            | "304"
            | "400"
            | "401"
            | "403"
            | "404"
            | "500"
            | "502"
            | "503"
    )
}

fn classify_flow_field(name: &str, value: &str) -> Option<&'static str> {
    let val = value.trim();
    if val.is_empty() || is_generic_flow_noise_value(val) {
        return None;
    }
    if looks_like_jwt(val) {
        return Some("jwt");
    }
    let leaf_raw = name.rsplit('.').next().unwrap_or(name).trim_end_matches("[]");
    let leaf = leaf_raw.to_ascii_lowercase();
    if leaf.contains("csrf") || leaf.contains("xsrf") || leaf == "nonce" {
        if val.len() >= 6 {
            return Some("csrf");
        }
        return None;
    }
    if leaf.contains("token") || leaf.contains("secret") || leaf.contains("ticket") || leaf.contains("apikey") || leaf == "api_key" {
        if val.len() >= 6 {
            return Some("token");
        }
        return None;
    }
    if leaf == "code" || leaf.ends_with("_code") {
        // Avoid matching short status codes like `{"code": 200}` or `{"code": "OK"}`
        if val.len() >= 8 && !val.bytes().all(|b| b.is_ascii_digit() && val.len() <= 5) {
            return Some("token");
        }
        return None;
    }
    let is_strict_id_key = leaf == "id"
        || leaf.ends_with("_id")
        || leaf_raw.ends_with("Id")
        || leaf_raw.ends_with("ID")
        || leaf == "uuid"
        || leaf.ends_with("_uuid")
        || leaf.ends_with("_guid")
        || leaf == "guid";
    if is_strict_id_key && val.len() >= 3 && val.len() <= 128 && !val.contains(' ') {
        return Some("entity_id");
    }
    None
}

// ---- Internal Accumulator Structs ----

struct ParamAccum {
    name: String,
    location: String,
    inferred_type: String,
    samples: Vec<String>,
    sensitive: bool,
}

struct PrincipalCellAccum {
    principal_id: String,
    statuses: BTreeSet<i32>,
    request_count: usize,
    total_length: usize,
    sample_entry_id: Option<u64>,
    has_2xx: bool,
    has_auth_error: bool,
}

struct EndpointAccum {
    id: String,
    protocol: String,
    host: String,
    port: i32,
    secure: bool,
    in_scope: bool,
    method: String,
    canonical_path: String,
    raw_paths_sample: Vec<String>,
    path_param_samples: Vec<String>,
    observed: bool,
    discovered_from: BTreeSet<String>,
    request_count: usize,
    statuses: BTreeSet<i32>,
    mime_types: BTreeSet<String>,
    total_response_bytes: usize,
    response_count: usize,
    params: BTreeMap<(String, String), ParamAccum>,
    response_fields: BTreeSet<String>,
    principal_cells: BTreeMap<String, PrincipalCellAccum>,
    sample_entry_ids: Vec<u64>,
    sample_tcp_packet_ids: Vec<u64>,
    sample_ws_frame_ids: Vec<u64>,
    codec_algorithm: Option<String>,
    sets_auth_cookie: bool,
    mints_jwt: bool,
    has_json_body: bool,
    has_form_body: bool,
    has_graphql: bool,
    has_multipart_upload: bool,
    cors_header_info: Option<String>,
    server_error_info: Option<String>,
    encoded_body_info: Option<String>,
    last_seen: String,
}

impl EndpointAccum {
    fn new(
        id: String,
        protocol: &str,
        host: &str,
        port: i32,
        secure: bool,
        in_scope: bool,
        method: &str,
        canonical_path: &str,
        observed: bool,
    ) -> Self {
        Self {
            id,
            protocol: protocol.to_string(),
            host: host.to_string(),
            port,
            secure,
            in_scope,
            method: method.to_string(),
            canonical_path: canonical_path.to_string(),
            raw_paths_sample: Vec::new(),
            path_param_samples: Vec::new(),
            observed,
            discovered_from: BTreeSet::new(),
            request_count: 0,
            statuses: BTreeSet::new(),
            mime_types: BTreeSet::new(),
            total_response_bytes: 0,
            response_count: 0,
            params: BTreeMap::new(),
            response_fields: BTreeSet::new(),
            principal_cells: BTreeMap::new(),
            sample_entry_ids: Vec::new(),
            sample_tcp_packet_ids: Vec::new(),
            sample_ws_frame_ids: Vec::new(),
            codec_algorithm: None,
            sets_auth_cookie: false,
            mints_jwt: false,
            has_json_body: false,
            has_form_body: false,
            has_graphql: false,
            has_multipart_upload: false,
            cors_header_info: None,
            server_error_info: None,
            encoded_body_info: None,
            last_seen: String::new(),
        }
    }

    fn record_param(&mut self, location: &str, name: &str, inferred_type: &str, sample: &str) {
        let name_clean = name.trim();
        if name_clean.is_empty() || name_clean.len() > 80 {
            return;
        }
        let key = (location.to_string(), name_clean.to_string());
        if !self.params.contains_key(&key) && self.params.len() >= MAX_PARAMS_PER_ENDPOINT {
            return;
        }
        let sensitive = param_name_sensitive(name_clean) || inferred_type == "jwt";
        let display_sample = if sensitive && !sample.trim().is_empty() {
            redact_secret(sample)
        } else {
            clip_utf8(sample, MAX_SAMPLE_VALUE_CHARS)
        };
        let entry = self.params.entry(key).or_insert_with(|| ParamAccum {
            name: name_clean.to_string(),
            location: location.to_string(),
            inferred_type: inferred_type.to_string(),
            samples: Vec::new(),
            sensitive,
        });
        if entry.inferred_type == "string" && inferred_type != "string" {
            entry.inferred_type = inferred_type.to_string();
        }
        if !display_sample.is_empty()
            && entry.samples.len() < MAX_SAMPLES_PER_PARAM
            && !entry.samples.iter().any(|s| s == &display_sample)
        {
            entry.samples.push(display_sample);
        }
    }

    fn label(&self) -> String {
        format!("{} {}{}", self.method, self.host, self.canonical_path)
    }
}

fn classify_endpoint_category(acc: &EndpointAccum) -> (String, bool) {
    if matches!(acc.protocol.as_str(), "ws" | "grpc" | "mqtt" | "tcp") {
        return ("realtime".to_string(), false);
    }
    let lower_path = acc.canonical_path.to_ascii_lowercase();
    let is_read_method = !matches!(acc.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    let is_static = is_static_extension(&lower_path)
        || (!acc.mime_types.is_empty()
            && is_read_method
            && acc.mime_types.iter().all(|m| {
                matches!(
                    m.to_ascii_lowercase().as_str(),
                    "css" | "images" | "script" | "font"
                )
            }));
    if is_static && !lower_path.contains("/api/") && !lower_path.contains("/graphql") {
        return ("static".to_string(), true);
    }
    if [
        "/admin",
        "/internal",
        "/manage",
        "/staff",
        "/console",
        "/debug",
        "/actuator",
        "/swagger",
        "/openapi",
        "/metrics",
        "/graphiql",
    ]
    .iter()
    .any(|k| lower_path.contains(k))
    {
        return ("admin".to_string(), false);
    }
    if acc.sets_auth_cookie
        || acc.mints_jwt
        || [
            "/login",
            "/signin",
            "/signup",
            "/register",
            "/logout",
            "/oauth",
            "/oidc",
            "/token",
            "/refresh",
            "/session",
            "/sso",
            "/mfa",
            "/otp",
            "/password",
            "/forgot",
            "/reset",
        ]
        .iter()
        .any(|k| lower_path.contains(k))
    {
        return ("auth".to_string(), false);
    }
    let is_api_mime = acc.mime_types.iter().any(|m| {
        let l = m.to_ascii_lowercase();
        l.contains("json") || l.contains("xml") || l.contains("grpc")
    });
    if is_api_mime
        || lower_path.contains("/api/")
        || lower_path.contains("/graphql")
        || lower_path.contains("/v1/")
        || lower_path.contains("/v2/")
        || lower_path.contains("/v3/")
        || lower_path.contains("/rest/")
        || lower_path.contains("/rpc/")
        || matches!(acc.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
    {
        return ("core_api".to_string(), false);
    }
    if !acc.in_scope {
        return ("third_party".to_string(), false);
    }
    ("page".to_string(), false)
}

fn collect_factual_traits(
    acc: &EndpointAccum,
    is_static: bool,
    is_mutating: bool,
    status_diff_summary: &Option<String>,
) -> Vec<SurfaceTraitDto> {
    let mut traits = Vec::new();
    if is_static && acc.observed {
        return traits;
    }

    if !acc.observed {
        traits.push(SurfaceTraitDto {
            key: "unvisited".to_string(),
            label: "unvisited".to_string(),
            detail: acc
                .discovered_from
                .iter()
                .next()
                .cloned()
                .unwrap_or_else(|| "passive discovery".to_string()),
        });
    }

    if !acc.path_param_samples.is_empty()
        || acc.canonical_path.contains('{')
    {
        traits.push(SurfaceTraitDto {
            key: "path_param".to_string(),
            label: "path-param".to_string(),
            detail: if acc.path_param_samples.is_empty() {
                acc.canonical_path.clone()
            } else {
                format!(
                    "samples: {}",
                    acc.path_param_samples
                        .iter()
                        .take(4)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
        });
    }

    if is_mutating {
        traits.push(SurfaceTraitDto {
            key: "mutating".to_string(),
            label: "write".to_string(),
            detail: format!("{} {}", acc.method, acc.canonical_path),
        });
    }

    if acc.has_graphql {
        traits.push(SurfaceTraitDto {
            key: "graphql".to_string(),
            label: "graphql".to_string(),
            detail: acc.canonical_path.clone(),
        });
    } else if acc.has_multipart_upload {
        traits.push(SurfaceTraitDto {
            key: "file_upload".to_string(),
            label: "multipart".to_string(),
            detail: "multipart/form-data".to_string(),
        });
    } else if acc.has_json_body {
        traits.push(SurfaceTraitDto {
            key: "json_body".to_string(),
            label: "json".to_string(),
            detail: "JSON payload".to_string(),
        });
    } else if acc.has_form_body {
        traits.push(SurfaceTraitDto {
            key: "form_body".to_string(),
            label: "form".to_string(),
            detail: "URL-encoded form body".to_string(),
        });
    }

    if acc.mints_jwt || acc.sets_auth_cookie {
        traits.push(SurfaceTraitDto {
            key: "sets_session".to_string(),
            label: "session".to_string(),
            detail: if acc.mints_jwt && acc.sets_auth_cookie {
                "Issues JWT + Set-Cookie".to_string()
            } else if acc.mints_jwt {
                "Response contains JWT".to_string()
            } else {
                "Sets session cookie".to_string()
            },
        });
    }

    if let Some(ref diff) = status_diff_summary {
        traits.push(SurfaceTraitDto {
            key: "status_diff".to_string(),
            label: "auth-diff".to_string(),
            detail: diff.clone(),
        });
    }

    if let Some(ref enc) = acc.encoded_body_info {
        traits.push(SurfaceTraitDto {
            key: "encrypted_payload".to_string(),
            label: "encoded".to_string(),
            detail: enc.clone(),
        });
    }

    if let Some(ref err) = acc.server_error_info {
        traits.push(SurfaceTraitDto {
            key: "server_error".to_string(),
            label: "5xx".to_string(),
            detail: err.clone(),
        });
    }

    if let Some(ref cors) = acc.cors_header_info {
        traits.push(SurfaceTraitDto {
            key: "cors_header".to_string(),
            label: "cors".to_string(),
            detail: cors.clone(),
        });
    }

    if !acc.secure && acc.observed {
        traits.push(SurfaceTraitDto {
            key: "cleartext".to_string(),
            label: "plain".to_string(),
            detail: if host_has_explicit_port(&acc.host) || acc.port <= 0 {
                acc.host.clone()
            } else {
                format_host_with_port(&acc.host, acc.port, None)
            },
        });
    }

    traits
}

// ---- Core Snapshot Builder (Cached + Bounded Zero-Copy) ----

pub fn build_attack_surface_snapshot(state: &AppState) -> AttackSurfaceSnapshotDto {
    (*build_attack_surface_snapshot_cached(state)).clone()
}

fn current_cache_key(state: &AppState) -> (SnapshotCacheKey, HashSet<u64>) {
    let deleted = state.deleted_ids.read().unwrap().clone();
    let scope_sig = compute_scope_sig(state);
    let surface_version = state.attack_surface.version();
    let (http_len, last_http_id) = {
        let idx = state.entry_index.lock().unwrap();
        (idx.len(), idx.last().map(|(id, _)| *id).unwrap_or(0))
    };
    let (ws_len, last_ws_id) = {
        let ws = state.ws_index.lock().unwrap();
        (ws.len(), ws.last().map(|(id, _)| *id).unwrap_or(0))
    };
    let (tcp_len, last_tcp_id, tcp_revision) = crate::tcp_proxy::tcp_cache_meta(state);
    (
        SnapshotCacheKey {
            http_len,
            last_http_id,
            deleted_len: deleted.len(),
            ws_len,
            last_ws_id,
            tcp_len,
            last_tcp_id,
            tcp_revision,
            scope_sig,
            surface_version,
        },
        deleted,
    )
}

pub fn build_attack_surface_snapshot_cached(state: &AppState) -> Arc<AttackSurfaceSnapshotDto> {
    // Fast-path cache check without holding rebuild_lock or nesting subsystem locks.
    let (fast_key, _) = current_cache_key(state);
    if let Some((ref cached_key, ref cached_snap)) =
        *state.attack_surface.snapshot_cache.read().unwrap()
    {
        if *cached_key == fast_key {
            return Arc::clone(cached_snap);
        }
    }

    // Single-flight rebuild guard prevents concurrent UI + MCP rebuild stampedes.
    let _rebuild_guard = state
        .attack_surface
        .rebuild_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    // Double-check cache after acquiring rebuild_lock.
    let (pre_key, deleted) = current_cache_key(state);
    if let Some((ref cached_key, ref cached_snap)) =
        *state.attack_surface.snapshot_cache.read().unwrap()
    {
        if *cached_key == pre_key {
            return Arc::clone(cached_snap);
        }
    }

    let surface_version = pre_key.surface_version;
    let scope_sig = pre_key.scope_sig;
    let (http_entries, http_total_len, last_http_id): (Vec<(u64, LogEntry)>, usize, u64) = {
        let idx = state.entry_index.lock().unwrap();
        let total = idx.len();
        let last_id = idx.last().map(|(id, _)| *id).unwrap_or(0);
        let cloned = idx
            .iter()
            .filter(|(id, _)| !deleted.contains(id))
            .cloned()
            .collect();
        (cloned, total, last_id)
    };
    let (ws_frames, ws_len, last_ws_id): (Vec<(u64, WebSocketMessage)>, usize, u64) = {
        let ws = state.ws_index.lock().unwrap();
        let len = ws.len();
        let last_id = ws.last().map(|(id, _)| *id).unwrap_or(0);
        (ws.clone(), len, last_id)
    };
    let (tcp_packets, tcp_len, last_tcp_id, tcp_revision) = {
        let (_, _, rev) = crate::tcp_proxy::tcp_cache_meta(state);
        let pkts = crate::tcp_proxy::list_tcp_history(state);
        let len = pkts.len();
        let last_id = pkts.last().map(|p| p.id).unwrap_or(0);
        (pkts, len, last_id, rev)
    };
    let cache_key = SnapshotCacheKey {
        http_len: http_total_len,
        last_http_id,
        deleted_len: deleted.len(),
        ws_len,
        last_ws_id,
        tcp_len,
        last_tcp_id,
        tcp_revision,
        scope_sig,
        surface_version,
    };

    let annotations_map = state.attack_surface.annotations.read().unwrap().clone();
    let principal_labels = state.attack_surface.principal_labels.read().unwrap().clone();
    let pinned_paths = state.attack_surface.pinned_paths.read().unwrap().clone();
    let scope = state.ctx.scope();
    let scope_empty = scope.is_empty();

    let mut endpoints: HashMap<String, EndpointAccum> = HashMap::new();
    let mut host_techs: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut host_secure: HashMap<String, bool> = HashMap::new();
    let mut host_in_scope: HashMap<String, bool> = HashMap::new();
    let mut host_protocols: HashMap<String, BTreeSet<String>> = HashMap::new();

    let mut principal_info: HashMap<String, (String, String, Option<String>, BTreeSet<String>, usize)> =
        HashMap::new();
    let mut flow_producers: HashMap<String, FlowProducer> = HashMap::new();
    let mut flow_edges: HashMap<(String, String, String, String), SurfaceDataFlowDto> = HashMap::new();
    let mut passive_discovered: Vec<(String, i32, String, bool, String)> = Vec::new();
    let mut scanned_response_hashes: HashSet<u64> = HashSet::new();

    // ---- Pass 1: Ingest HTTP Entries ----
    for (id, entry) in &http_entries {
        let svc = entry.service();
        let port = svc.port();
        let secure = svc.secure();
        let default_port = if secure { Some(443) } else { Some(80) };
        let host = format_host_with_port(svc.host(), port, default_port);

        let Some(req) = entry.request() else {
            continue;
        };
        let req_hdrs = ParsedHeaders::parse(&req);
        let method = req.method().to_ascii_uppercase();
        let raw_path = req.path();
        let query_str = req.query();
        let in_scope = scope_empty || scope.is_in_scope(Some(svc), Some(&raw_path));

        *host_secure.entry(host.clone()).or_insert(secure) |= secure;
        *host_in_scope.entry(host.clone()).or_insert(in_scope) |= in_scope;
        host_protocols
            .entry(host.clone())
            .or_default()
            .insert("http".to_string());

        let (req_body_bytes, req_body_total) = bounded_body_slice(&req, MAX_REQ_BODY_INSPECT_BYTES);
        let req_body = if req_body_bytes.is_empty() {
            std::borrow::Cow::Borrowed("")
        } else {
            String::from_utf8_lossy(req_body_bytes)
        };
        let req_body_trim = req_body.trim();
        let content_type = req_hdrs
            .first("Content-Type")
            .unwrap_or("")
            .to_ascii_lowercase();

        // Parse JSON request body once if small enough and JSON-like
        let parsed_req_json: Option<serde_json::Value> = if !req_body_trim.is_empty()
            && req_body_total <= MAX_REQ_BODY_INSPECT_BYTES
            && (content_type.contains("json")
                || req_body_trim.starts_with('{')
                || req_body_trim.starts_with('['))
        {
            serde_json::from_str::<serde_json::Value>(req_body_trim).ok()
        } else {
            None
        };

        let lower_raw_path = raw_path.to_ascii_lowercase();
        let gql_op = if lower_raw_path.contains("graphql") {
            if method == "POST" {
                parsed_req_json
                    .as_ref()
                    .and_then(parse_graphql_operation_from_json)
            } else if method == "GET" {
                parse_graphql_from_query_str(&query_str)
            } else {
                None
            }
        } else {
            None
        };

        let pin_key = format!("{}|{}|{}", host, method, raw_path);
        let is_pinned = pinned_paths.contains(&pin_key) || pinned_paths.contains(&raw_path);
        let (mut canonical_path, path_named_vals) = canonicalize_path_with_names(&raw_path, is_pinned);
        if let Some((op_kind, op_name)) = &gql_op {
            canonical_path = format!("{}#{}:{}", canonical_path, op_kind, op_name);
        }

        let ep_id = stable_hash_id("ep", &format!("http|{}|{}|{}", host, method, canonical_path));
        let principal = detect_http_principal_from_headers(&req_hdrs);

        {
            let p_ent = principal_info.entry(principal.id.clone()).or_insert_with(|| {
                (
                    principal.auto_label.clone(),
                    principal.auth_kind.clone(),
                    principal.claims_summary.clone(),
                    BTreeSet::new(),
                    0,
                )
            });
            p_ent.3.insert(host.clone());
            p_ent.4 += 1;
        }

        let time_str = format_time_hms(entry.time());
        let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
            EndpointAccum::new(
                ep_id.clone(),
                "http",
                &host,
                port,
                secure,
                in_scope,
                &method,
                &canonical_path,
                true,
            )
        });
        acc.observed = true;
        acc.in_scope |= in_scope;
        acc.request_count += 1;
        acc.last_seen = time_str;
        if gql_op.is_some() {
            acc.has_graphql = true;
        }
        if acc.sample_entry_ids.len() < 8 {
            acc.sample_entry_ids.push(*id);
        }
        if acc.raw_paths_sample.len() < MAX_PATH_SAMPLES
            && !acc.raw_paths_sample.iter().any(|p| p == &raw_path)
        {
            acc.raw_paths_sample.push(raw_path.clone());
        }
        for (pname, pv) in &path_named_vals {
            if acc.path_param_samples.len() < MAX_PATH_PARAM_SAMPLES
                && !acc.path_param_samples.iter().any(|s| s == pv)
            {
                acc.path_param_samples.push(pv.clone());
            }
            let ptype = infer_value_type(pv);
            acc.record_param("path", pname, ptype, pv);
        }

        // Pre-filter large binary/static responses using LogEntry metadata before cloning full bodies.
        let entry_has_resp = entry.has_response();
        let meta_mime = if entry_has_resp {
            entry.mime_type()
        } else {
            String::new()
        };
        let meta_body_bytes = if entry_has_resp {
            entry.response_body_bytes().max(0) as usize
        } else {
            0
        };
        let skip_resp_clone = entry_has_resp
            && meta_body_bytes > 65_536
            && is_skippable_binary_mime(&meta_mime, "");
        let resp = if entry_has_resp && !skip_resp_clone {
            entry.response()
        } else {
            None
        };
        let status_code = if let Some(ref r) = resp {
            r.status_code()
        } else if entry_has_resp {
            entry.status()
        } else {
            0
        };
        let resp_len = if let Some(ref r) = resp {
            r.length().max(0) as usize
        } else if entry_has_resp {
            entry.response_len().max(0) as usize
        } else {
            0
        };
        {
            let cell = acc
                .principal_cells
                .entry(principal.id.clone())
                .or_insert_with(|| PrincipalCellAccum {
                    principal_id: principal.id.clone(),
                    statuses: BTreeSet::new(),
                    request_count: 0,
                    total_length: 0,
                    sample_entry_id: Some(*id),
                    has_2xx: false,
                    has_auth_error: false,
                });
            cell.request_count += 1;
            cell.total_length += resp_len;
            cell.sample_entry_id = Some(*id);
            if status_code > 0 {
                cell.statuses.insert(status_code);
                if (200..300).contains(&status_code) {
                    cell.has_2xx = true;
                }
                if status_code == 401 || status_code == 403 {
                    cell.has_auth_error = true;
                }
            }
        }

        if content_type.contains("multipart/form-data") {
            acc.has_multipart_upload = true;
        } else if content_type.contains("application/x-www-form-urlencoded") {
            acc.has_form_body = true;
        }

        let mut consumer_values: Vec<(String, String, String)> = Vec::new();
        for (pname, pv) in &path_named_vals {
            consumer_values.push((pname.clone(), "path".to_string(), pv.clone()));
        }
        if let Some(auth_val) = req_hdrs.first("Authorization") {
            let trimmed = auth_val.trim();
            let token = if trimmed
                .as_bytes()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
            {
                trimmed[7..].trim()
            } else {
                trimmed
            };
            if token.len() >= 8 {
                consumer_values.push(("Authorization".to_string(), "header".to_string(), token.to_string()));
            }
        }
        for csrf_hdr in ["X-CSRF-Token", "X-XSRF-Token", "CSRF-Token", "X-API-Key"] {
            if let Some(v) = req_hdrs.first(csrf_hdr) {
                let t = v.trim();
                if t.len() >= 4 {
                    consumer_values.push((csrf_hdr.to_string(), "header".to_string(), t.to_string()));
                }
            }
        }

        // Fast bounded request parameter extraction (zero duplicate JSON/GraphQL scanning, zero unbounded body copy)
        if !query_str.is_empty() {
            for (pname, pval) in parse_kv_pairs(&query_str, 64) {
                if gql_op.is_some() && matches!(pname.as_str(), "query" | "operationName" | "extensions") {
                    continue;
                }
                if gql_op.is_some() && pname == "variables" {
                    if let Ok(vars) = serde_json::from_str::<serde_json::Value>(&pval) {
                        let mut flat = Vec::new();
                        flatten_json_value("", &vars, 0, &mut flat);
                        for (k, t, s) in flat {
                            acc.record_param("graphql", &k, &t, &s);
                            if s.len() >= 3 {
                                consumer_values.push((k, "graphql".to_string(), s));
                            }
                        }
                    }
                    continue;
                }
                acc.record_param("query", &pname, infer_value_type(&pval), &pval);
                if pval.len() >= 3 && pval.len() <= MAX_FLOW_VALUE_BYTES {
                    consumer_values.push((pname, "query".to_string(), pval));
                }
            }
        }

        if let Some(cookie_hdr) = req_hdrs.first("Cookie") {
            if !is_static_extension(&raw_path) {
                for part in cookie_hdr.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        let pname = k.trim();
                        let pval = v.trim();
                        if !pname.is_empty()
                            && !pval.is_empty()
                            && (is_session_cookie_name(pname) || is_csrf_cookie_name(pname))
                        {
                            acc.record_param("cookie", pname, infer_value_type(pval), pval);
                            if pval.len() >= 6 && pval.len() <= MAX_FLOW_VALUE_BYTES {
                                consumer_values.push((pname.to_string(), "cookie".to_string(), pval.to_string()));
                            }
                        }
                    }
                }
            }
        }

        if content_type.contains("application/x-www-form-urlencoded") && !req_body_trim.is_empty() {
            for (pname, pval) in parse_kv_pairs(req_body_trim, 64) {
                acc.record_param("body", &pname, infer_value_type(&pval), &pval);
                if pval.len() >= 3 && pval.len() <= MAX_FLOW_VALUE_BYTES {
                    consumer_values.push((pname, "body".to_string(), pval));
                }
            }
        } else if (content_type.contains("multipart/form-data") || content_type.contains("xml"))
            && req_body_total <= MAX_REQ_BODY_INSPECT_BYTES
        {
            for p in req.parameters() {
                let loc = match p.r#type() {
                    CoreParamType::Multipart => "multipart",
                    CoreParamType::Xml => "body",
                    _ => continue,
                };
                let pname = p.name();
                let pval = p.value();
                let itype = if loc == "multipart" && pname.to_ascii_lowercase().contains("file") {
                    "file"
                } else {
                    infer_value_type(pval)
                };
                acc.record_param(loc, pname, itype, pval);
                if pval.len() >= 3 && pval.len() <= MAX_FLOW_VALUE_BYTES {
                    consumer_values.push((pname.to_string(), loc.to_string(), pval.to_string()));
                }
            }
        }

        if let Some(ref json_val) = parsed_req_json {
            acc.has_json_body = true;
            let mut flat = Vec::new();
            if gql_op.is_some() {
                let obj = json_val.as_array().and_then(|a| a.first()).unwrap_or(json_val);
                if let Some(vars) = obj.get("variables") {
                    flatten_json_value("", vars, 0, &mut flat);
                    for (k, t, s) in flat {
                        acc.record_param("graphql", &k, &t, &s);
                        if s.len() >= 3 {
                            consumer_values.push((k, "graphql".to_string(), s));
                        }
                    }
                }
            } else {
                flatten_json_value("", json_val, 0, &mut flat);
                for (k, t, s) in flat {
                    acc.record_param("json", &k, &t, &s);
                    if s.len() >= 3 {
                        consumer_values.push((k, "json".to_string(), s));
                    }
                }
            }
        } else if !req_body_trim.is_empty()
            && !content_type.contains("multipart")
            && !content_type.contains("form-urlencoded")
            && !content_type.contains("json")
            && req_body_trim.len() >= 40
            && acc.encoded_body_info.is_none()
        {
            let ent = shannon_entropy(req_body_trim.as_bytes());
            if ent >= 4.7 {
                acc.encoded_body_info = Some(format!(
                    "High-entropy body ({} B, H={:.2})",
                    req_body_total,
                    ent
                ));
            }
        }

        // Data Flow edges (skip completely when no producer values exist yet)
        if !flow_producers.is_empty() && !consumer_values.is_empty() {
            let mut to_label_cache: Option<String> = None;
            for (field_name, sink_loc, raw_val) in consumer_values {
                if let Some(prod) = flow_producers.get(&raw_val) {
                    if prod.endpoint_id != ep_id {
                        let edge_key = (
                            prod.endpoint_id.clone(),
                            ep_id.clone(),
                            prod.field_name.clone(),
                            sink_loc.clone(),
                        );
                        let flow = flow_edges.entry(edge_key).or_insert_with(|| {
                            let to_label = to_label_cache
                                .get_or_insert_with(|| acc.label())
                                .clone();
                            let fid = stable_hash_id(
                                "flow",
                                &format!(
                                    "{}|{}|{}|{}",
                                    prod.endpoint_id, ep_id, prod.field_name, sink_loc
                                ),
                            );
                            SurfaceDataFlowDto {
                                id: fid,
                                from_endpoint_id: prod.endpoint_id.clone(),
                                from_label: prod.endpoint_label.clone(),
                                to_endpoint_id: ep_id.clone(),
                                to_label,
                                field_name: if field_name == prod.field_name {
                                    field_name.clone()
                                } else {
                                    format!("{} -> {}", prod.field_name, field_name)
                                },
                                source_location: prod.source_location.clone(),
                                sink_location: sink_loc.clone(),
                                value_kind: prod.value_kind.clone(),
                                sample_redacted: if matches!(
                                    prod.value_kind.as_str(),
                                    "jwt" | "cookie" | "token" | "csrf"
                                ) {
                                    redact_secret(&raw_val)
                                } else {
                                    clip_utf8(&raw_val, 32)
                                },
                                count: 0,
                            }
                        });
                        flow.count += 1;
                    }
                }
            }
        }

        // Response inspection
        if skip_resp_clone {
            if status_code > 0 {
                acc.statuses.insert(status_code);
                if status_code >= 500 && acc.server_error_info.is_none() {
                    acc.server_error_info = Some(format!("HTTP {} observed", status_code));
                }
            }
            if !meta_mime.is_empty() {
                acc.mime_types.insert(meta_mime);
            }
            acc.total_response_bytes += resp_len;
            acc.response_count += 1;
        } else if let Some(ref resp_msg) = resp {
            let resp_hdrs = ParsedHeaders::parse(resp_msg);
            if status_code > 0 {
                acc.statuses.insert(status_code);
                if status_code >= 500 && acc.server_error_info.is_none() {
                    acc.server_error_info = Some(format!("HTTP {} observed", status_code));
                }
            }
            let resp_ct = resp_hdrs
                .first("Content-Type")
                .unwrap_or("")
                .to_ascii_lowercase();
            let (probe_bytes, resp_body_total) = bounded_body_slice(resp_msg, 256);
            let mime = infer_mime_fast(&resp_ct, probe_bytes);
            if !mime.is_empty() {
                acc.mime_types.insert(mime.clone());
            }
            acc.total_response_bytes += resp_len;
            acc.response_count += 1;

            if let Some(acao) = resp_hdrs.first("Access-Control-Allow-Origin") {
                let acac = resp_hdrs
                    .first("Access-Control-Allow-Credentials")
                    .map(|v| v.trim().eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let acao_t = acao.trim();
                if !acao_t.is_empty() && acc.cors_header_info.is_none() {
                    acc.cors_header_info = Some(format!(
                        "ACAO: {}{}",
                        acao_t,
                        if acac { ", ACAC: true" } else { "" }
                    ));
                }
            }

            let mut from_label_cache: Option<String> = None;
            for sc in resp_hdrs.all("Set-Cookie") {
                if let Some((kv, _)) = sc.split_once(';').or(Some((sc, ""))) {
                    if let Some((cname, cval)) = kv.split_once('=') {
                        let cn = cname.trim();
                        let cv = cval.trim();
                        let is_sess = is_session_cookie_name(cn);
                        let is_csrf = is_csrf_cookie_name(cn);
                        if is_sess && cv.len() >= 6 {
                            acc.sets_auth_cookie = true;
                        }
                        if (is_sess || is_csrf) && cv.len() >= 6 && flow_producers.len() < MAX_FLOW_PRODUCERS {
                            let from_label = from_label_cache
                                .get_or_insert_with(|| acc.label())
                                .clone();
                            flow_producers.insert(
                                cv.to_string(),
                                FlowProducer {
                                    endpoint_id: ep_id.clone(),
                                    endpoint_label: from_label,
                                    field_name: cn.to_string(),
                                    source_location: "set_cookie".to_string(),
                                    value_kind: if is_csrf {
                                        "csrf".to_string()
                                    } else {
                                        "cookie".to_string()
                                    },
                                },
                            );
                        }
                    }
                }
            }

            let skip_body = is_skippable_binary_mime(&mime, &resp_ct);
            let is_openapi_candidate = !skip_body
                && (lower_raw_path.contains("openapi")
                    || lower_raw_path.contains("swagger")
                    || (resp_ct.contains("json") && resp_body_total <= MAX_OPENAPI_INSPECT_BYTES));
            let inspect_cap = if is_openapi_candidate {
                MAX_OPENAPI_INSPECT_BYTES
            } else {
                MAX_RESP_BODY_INSPECT_BYTES
            };
            let (resp_body_bytes, resp_body_total) = if skip_body {
                (&[][..], 0)
            } else {
                bounded_body_slice(resp_msg, inspect_cap)
            };
            let resp_body = if resp_body_bytes.is_empty() {
                std::borrow::Cow::Borrowed("")
            } else {
                String::from_utf8_lossy(resp_body_bytes)
            };

            let tech_set = host_techs.entry(host.clone()).or_default();
            if tech_set.len() < 16 {
                let scan_preview = resp_ct.contains("html")
                    || resp_ct.contains("json")
                    || resp_ct.is_empty();
                let preview_slice = if !scan_preview {
                    ""
                } else {
                    bound_utf8_bytes(&resp_body, 4096)
                };
                detect_technologies_from_headers(&resp_hdrs, &raw_path, preview_slice, tech_set);
            }

            let resp_trim = resp_body.trim();
            if !skip_body
                && resp_body_total <= MAX_RESP_BODY_INSPECT_BYTES
                && (resp_ct.contains("json") || resp_trim.starts_with('{') || resp_trim.starts_with('['))
            {
                if let Ok(rjson) = serde_json::from_str::<serde_json::Value>(resp_trim) {
                    let mut flat = Vec::new();
                    flatten_json_value("", &rjson, 0, &mut flat);
                    for (k, t, s) in flat {
                        if acc.response_fields.len() < MAX_RESPONSE_FIELDS {
                            acc.response_fields.insert(k.clone());
                        }
                        if t == "jwt" {
                            acc.mints_jwt = true;
                        }
                        if let Some(vkind) = classify_flow_field(&k, &s) {
                            let is_high_value = matches!(vkind, "jwt" | "cookie" | "csrf" | "token");
                            let within_budget = if is_high_value {
                                flow_producers.len() < MAX_FLOW_PRODUCERS
                            } else {
                                flow_producers.len() < (MAX_FLOW_PRODUCERS * 3) / 4
                            };
                            if within_budget {
                                let from_label = from_label_cache
                                    .get_or_insert_with(|| acc.label())
                                    .clone();
                                flow_producers.insert(
                                    s,
                                    FlowProducer {
                                        endpoint_id: ep_id.clone(),
                                        endpoint_label: from_label,
                                        field_name: k,
                                        source_location: "response_json".to_string(),
                                        value_kind: vkind.to_string(),
                                    },
                                );
                            }
                        }
                    }
                }
            }

            let head_4k = bound_utf8_bytes(&resp_body, 4096);
            let is_openapi_body = (resp_ct.contains("json")
                || resp_ct.contains("yaml")
                || lower_raw_path.contains("openapi")
                || lower_raw_path.contains("swagger"))
                && (head_4k.contains("\"openapi\"")
                    || head_4k.contains("\"swagger\"")
                    || head_4k.contains("\"paths\""));
            let might_have_routes = !skip_body
                && !resp_body.is_empty()
                && (mime.eq_ignore_ascii_case("script")
                    || mime.eq_ignore_ascii_case("html")
                    || resp_ct.contains("javascript")
                    || resp_ct.contains("ecmascript")
                    || resp_ct.contains("html")
                    || lower_raw_path.ends_with(".js")
                    || lower_raw_path.ends_with(".mjs")
                    || lower_raw_path.contains("openapi")
                    || lower_raw_path.contains("swagger")
                    || is_openapi_body);
            if might_have_routes {
                use std::hash::{Hash, Hasher};
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                secure.hash(&mut hasher);
                host.hash(&mut hasher);
                raw_path.hash(&mut hasher);
                query_str.hash(&mut hasher);
                mime.hash(&mut hasher);
                resp_body_total.hash(&mut hasher);
                resp_body_bytes[..resp_body_bytes.len().min(64)].hash(&mut hasher);
                if resp_body_bytes.len() > 64 {
                    resp_body_bytes[resp_body_bytes.len() - 64..].hash(&mut hasher);
                }
                let sig = hasher.finish();
                if scanned_response_hashes.insert(sig) {
                    let cached_links = state
                        .attack_surface
                        .passive_links_cache
                        .read()
                        .unwrap()
                        .get(&sig)
                        .cloned();
                    let links = match cached_links {
                        Some(found) => found,
                        None => {
                            let sep = if raw_path.starts_with('/') { "" } else { "/" };
                            let base_url = format!("{}{}{}", svc.url(), sep, raw_path);
                            let found =
                                extract_js_and_api_routes(&base_url, &resp_body, &mime, &raw_path);
                            let mut cache = state.attack_surface.passive_links_cache.write().unwrap();
                            if cache.len() >= MAX_PASSIVE_CACHE_ENTRIES {
                                let drop_target = cache.len() / 2;
                                let keys_to_drop: Vec<u64> =
                                    cache.keys().take(drop_target).copied().collect();
                                for k in keys_to_drop {
                                    cache.remove(&k);
                                }
                            }
                            cache.insert(sig, found.clone());
                            found
                        }
                    };
                    for abs_link in links {
                        if let Ok(u) = tauri::Url::parse(&abs_link) {
                            let Some(lh) = u.host_str() else {
                                continue;
                            };
                            let l_secure = u.scheme() == "https";
                            let l_port = u
                                .port()
                                .map(i32::from)
                                .unwrap_or(if l_secure { 443 } else { 80 });
                            let l_host = format_host_with_port(
                                lh,
                                l_port,
                                Some(if l_secure { 443 } else { 80 }),
                            );
                            let l_path = unescape_braces(u.path());
                            if l_host == host {
                                passive_discovered.push((
                                    l_host,
                                    l_port,
                                    l_path,
                                    l_secure,
                                    format!("{}{}", host, raw_path),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- Pass 3 (before Pass 2): Ingest WebSocket Frames so WS paths participate in observed dedup ----
    for (id, frame) in &ws_frames {
        let url_str = frame.url();
        let (host, port, secure, path, bare_host) = if let Ok(u) = tauri::Url::parse(&url_str) {
            let h = u.host_str().unwrap_or("unknown");
            let s = u.scheme() == "wss" || u.scheme() == "https" || frame.tls();
            let p = u.port().map(i32::from).unwrap_or(if s { 443 } else { 80 });
            let host_fmt = format_host_with_port(h, p, Some(if s { 443 } else { 80 }));
            (host_fmt, p, s, u.path().to_string(), strip_brackets(h).to_ascii_lowercase())
        } else {
            let s = frame.tls();
            let (bh, parsed_p) = split_host_port(&frame.host);
            let bare = if bh.is_empty() { "websocket".to_string() } else { bh };
            let p = if parsed_p > 0 { parsed_p } else if s { 443 } else { 80 };
            let host_fmt = format_host_with_port(&bare, p, Some(if s { 443 } else { 80 }));
            (host_fmt, p, s, "/".to_string(), bare)
        };
        let (canon, _) = canonicalize_path(&path, false);
        let ep_id = stable_hash_id("ep", &format!("ws|{}|WS|{}", host, canon));
        let ws_svc = HttpService::new(bare_host, port, secure);
        let in_scope = scope_empty || scope.is_in_scope(Some(&ws_svc), Some(&path));
        *host_secure.entry(host.clone()).or_insert(secure) |= secure;
        *host_in_scope.entry(host.clone()).or_insert(in_scope) |= in_scope;
        host_protocols
            .entry(host.clone())
            .or_default()
            .insert("ws".to_string());

        let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
            EndpointAccum::new(ep_id, "ws", &host, port, secure, in_scope, "WS", &canon, true)
        });
        acc.in_scope |= in_scope;
        acc.request_count += 1;
        acc.last_seen = format_epoch_ms_hms(frame.time);
        acc.total_response_bytes += frame.length().max(0) as usize;
        acc.response_count += 1;
        if acc.sample_ws_frame_ids.len() < 8 {
            acc.sample_ws_frame_ids.push(*id);
        }
        if frame.op == rustsuite_core::core::web_socket_message::Op::Text
            && frame.length() > 0
            && (frame.length() as usize) <= MAX_REQ_BODY_INSPECT_BYTES
        {
            let payload = frame.payload();
            let txt = String::from_utf8_lossy(&payload);
            let trimmed = txt.trim();
            if trimmed.starts_with('{') {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    acc.has_json_body = true;
                    let mut flat = Vec::new();
                    flatten_json_value("", &v, 0, &mut flat);
                    for (k, t, s) in flat {
                        acc.record_param("json", &k, &t, &s);
                    }
                }
            }
        }
    }

    // ---- Pass 2: Merge Passively Discovered Unvisited Routes ----
    let observed_host_skeletons: HashSet<(String, String)> = endpoints
        .values()
        .filter(|e| (e.protocol == "http" || e.protocol == "ws") && e.observed)
        .map(|e| (e.host.clone(), wildcard_path_skeleton(&e.canonical_path)))
        .collect();

    for (d_host, d_port, d_path, d_secure, source_ref) in passive_discovered {
        if is_static_extension(&d_path) || d_path == "/" {
            continue;
        }
        let pin_key = format!("{}|DISCOVERED|{}", d_host, d_path);
        let is_pinned = pinned_paths.contains(&pin_key) || pinned_paths.contains(&d_path);
        let (canon, _) = canonicalize_path(&d_path, is_pinned);
        let skel = wildcard_path_skeleton(&canon);
        if observed_host_skeletons.contains(&(d_host.clone(), skel)) {
            continue;
        }
        let ep_id = stable_hash_id("ep", &format!("http|{}|DISCOVERED|{}", d_host, canon));
        let in_scope = *host_in_scope.get(&d_host).unwrap_or(&scope_empty);
        let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
            EndpointAccum::new(
                ep_id,
                "http",
                &d_host,
                d_port,
                d_secure,
                in_scope,
                "DISCOVERED",
                &canon,
                false,
            )
        });
        if acc.discovered_from.len() < 6 {
            acc.discovered_from.insert(source_ref);
        }
        if acc.raw_paths_sample.len() < MAX_PATH_SAMPLES && !acc.raw_paths_sample.iter().any(|p| p == &d_path) {
            acc.raw_paths_sample.push(d_path);
        }
    }

    // ---- Pass 4: Ingest Non-HTTP TCP / gRPC / MQTT Packets ----
    for pkt in &tcp_packets {
        let target = if pkt.target.trim().is_empty() {
            pkt.listener_name.clone()
        } else {
            pkt.target.clone()
        };
        let (bare_host, port) = split_host_port(&target);
        let host_fmt = format_host_with_port(&bare_host, port, None);
        let active_parsed = pkt.decrypted_parsed.as_ref().unwrap_or(&pkt.parsed);
        let proto = match active_parsed.detected_protocol.as_str() {
            "mqtt" => "mqtt",
            "grpc" => "grpc",
            _ => match pkt.protocol.as_str() {
                "mqtt" => "mqtt",
                "grpc" => "grpc",
                _ => "tcp",
            },
        };

        let route_specs: Vec<(String, String, Vec<String>)> = if let Some(ref mqtt) = active_parsed.mqtt {
            let mtype = mqtt.packet_type.to_ascii_uppercase();
            if let Some(ref topic) = mqtt.topic {
                let (ct, ex) = canonicalize_mqtt_topic(topic);
                vec![(format!("MQTT {}", mtype), ct, ex)]
            } else if !mqtt.topics.is_empty() {
                mqtt.topics
                    .iter()
                    .map(|sub| {
                        let (ct, ex) = canonicalize_mqtt_topic(&sub.topic);
                        (format!("MQTT {}", mtype), ct, ex)
                    })
                    .collect()
            } else {
                vec![(
                    format!("MQTT {}", mtype),
                    format!("/{}", mtype.to_ascii_lowercase()),
                    Vec::new(),
                )]
            }
        } else if proto == "grpc" {
            vec![(
                "GRPC".to_string(),
                format!("/{}/frame", pkt.listener_name.replace(' ', "_")),
                Vec::new(),
            )]
        } else {
            vec![(
                "TCP".to_string(),
                format!("/stream/{}", pkt.listener_name.replace(' ', "_")),
                Vec::new(),
            )]
        };

        let tcp_svc = HttpService::new(bare_host.clone(), port, pkt.tls);
        let tcp_in_scope = scope_empty || scope.is_in_scope(Some(&tcp_svc), Some("/"));
        *host_secure.entry(host_fmt.clone()).or_insert(pkt.tls) |= pkt.tls;
        *host_in_scope.entry(host_fmt.clone()).or_insert(tcp_in_scope) |= tcp_in_scope;
        host_protocols
            .entry(host_fmt.clone())
            .or_default()
            .insert(proto.to_string());
        host_techs
            .entry(host_fmt.clone())
            .or_default()
            .insert(proto.to_ascii_uppercase());

        for (route_idx, (method, canonical_path, extracted_vals)) in route_specs.into_iter().enumerate() {
            let ep_id = stable_hash_id("ep", &format!("{}|{}|{}|{}", proto, host_fmt, method, canonical_path));
            let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
                EndpointAccum::new(
                    ep_id,
                    proto,
                    &host_fmt,
                    port,
                    pkt.tls,
                    tcp_in_scope,
                    &method,
                    &canonical_path,
                    true,
                )
            });
            acc.in_scope |= tcp_in_scope;
            acc.request_count += 1;
            acc.last_seen = pkt.time.clone();
            acc.total_response_bytes += pkt.length;
            acc.response_count += 1;
            if acc.sample_tcp_packet_ids.len() < 8 && !acc.sample_tcp_packet_ids.contains(&pkt.id) {
                acc.sample_tcp_packet_ids.push(pkt.id);
            }
            for ex in extracted_vals {
                if acc.path_param_samples.len() < MAX_PATH_PARAM_SAMPLES && !acc.path_param_samples.contains(&ex) {
                    acc.path_param_samples.push(ex);
                }
            }
            if let Some(ref alg) = pkt.decrypted_algorithm {
                acc.codec_algorithm = Some(alg.clone());
                acc.encoded_body_info = Some(format!("TCP Codec: {}", alg));
            } else if pkt.protocol == "binary" && pkt.length >= 16 && acc.encoded_body_info.is_none() {
                acc.encoded_body_info = Some(format!("Binary stream ({} B)", pkt.length));
            }
            if let Some(ref mqtt) = active_parsed.mqtt {
                if let Some(ref u) = mqtt.username {
                    let pid = stable_hash_id("prin", &format!("mqtt|{}", u));
                    if route_idx == 0 {
                        let p_ent = principal_info.entry(pid.clone()).or_insert_with(|| {
                            (
                                format!("MQTT: {}", clip_utf8(u, 22)),
                                "mqtt_user".to_string(),
                                mqtt.client_id.as_ref().map(|c| format!("client_id={}", c)),
                                BTreeSet::new(),
                                0,
                            )
                        });
                        p_ent.3.insert(host_fmt.clone());
                        p_ent.4 += 1;
                    }
                    let cell = acc.principal_cells.entry(pid.clone()).or_insert_with(|| PrincipalCellAccum {
                        principal_id: pid,
                        statuses: BTreeSet::new(),
                        request_count: 0,
                        total_length: 0,
                        sample_entry_id: None,
                        has_2xx: true,
                        has_auth_error: false,
                    });
                    cell.request_count += 1;
                    cell.total_length += pkt.length;
                }
                if let Some(ref payload) = mqtt.payload_utf8 {
                    if mqtt.payload_is_json {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload.trim()) {
                            let mut flat = Vec::new();
                            flatten_json_value("", &v, 0, &mut flat);
                            for (k, t, s) in flat {
                                acc.record_param("mqtt", &k, &t, &s);
                            }
                        }
                    }
                }
            }
            if let Some(ref grpc) = active_parsed.grpc {
                for f in &grpc.fields {
                    let sample = f
                        .string_value
                        .clone()
                        .or_else(|| f.int_value.clone())
                        .or_else(|| f.hex_value.clone())
                        .unwrap_or_default();
                    acc.record_param("protobuf", &format!("field#{}", f.field_number), &f.wire_type, &sample);
                }
            }
            if let Some(ref pb_fields) = active_parsed.protobuf {
                for f in pb_fields {
                    let sample = f
                        .string_value
                        .clone()
                        .or_else(|| f.int_value.clone())
                        .or_else(|| f.hex_value.clone())
                        .unwrap_or_default();
                    acc.record_param("protobuf", &format!("field#{}", f.field_number), &f.wire_type, &sample);
                }
            }
            if active_parsed.text_utf8.trim().starts_with('{') {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(active_parsed.text_utf8.trim()) {
                    let mut flat = Vec::new();
                    flatten_json_value("", &v, 0, &mut flat);
                    for (k, t, s) in flat {
                        acc.record_param("json", &k, &t, &s);
                    }
                }
            }
        }
    }

    // ---- Pass 5: Finalize Principals, Endpoints, Status Diffs, Host Summaries ----
    let mut principal_endpoint_counts: HashMap<String, usize> = HashMap::new();
    for acc in endpoints.values() {
        for pid in acc.principal_cells.keys() {
            *principal_endpoint_counts.entry(pid.clone()).or_insert(0) += 1;
        }
    }

    let mut principals: Vec<SurfacePrincipalDto> = principal_info
        .into_iter()
        .map(|(id, (auto_label, auth_kind, claims_summary, hosts, req_cnt))| {
            let label = principal_labels
                .get(&id)
                .cloned()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| auto_label.clone());
            SurfacePrincipalDto {
                endpoint_count: *principal_endpoint_counts.get(&id).unwrap_or(&0),
                id,
                label,
                auto_label,
                auth_kind,
                claims_summary,
                request_count: req_cnt,
                hosts: hosts.into_iter().collect(),
            }
        })
        .collect();
    principals.sort_by(|a, b| {
        (a.id != "prin_anon")
            .cmp(&(b.id != "prin_anon"))
            .then_with(|| b.request_count.cmp(&a.request_count))
            .then_with(|| a.label.cmp(&b.label))
    });
    let principal_label_lookup: HashMap<String, String> = principals
        .iter()
        .map(|p| (p.id.clone(), p.label.clone()))
        .collect();

    let mut final_endpoints: Vec<SurfaceEndpointDto> = Vec::with_capacity(endpoints.len());
    let mut status_diffs: Vec<SurfaceStatusDiffDto> = Vec::new();
    let mut trait_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut coverage = SurfaceCoverageSummaryDto::default();

    for (_, acc) in endpoints {
        let (category, is_static) = classify_endpoint_category(&acc);
        let is_mutating = if acc.has_graphql {
            acc.canonical_path.contains("#mutation:")
        } else {
            matches!(
                acc.method.as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE" | "MQTT PUBLISH"
            )
        };

        let mut auth_cells: Vec<SurfacePrincipalCellDto> = acc
            .principal_cells
            .values()
            .map(|c| SurfacePrincipalCellDto {
                principal_id: c.principal_id.clone(),
                principal_label: principal_label_lookup
                    .get(&c.principal_id)
                    .cloned()
                    .unwrap_or_else(|| c.principal_id.clone()),
                statuses: c.statuses.iter().copied().collect(),
                request_count: c.request_count,
                avg_length: if c.request_count > 0 {
                    c.total_length / c.request_count
                } else {
                    0
                },
                sample_entry_id: c.sample_entry_id,
                has_2xx: c.has_2xx,
                has_auth_error: c.has_auth_error,
            })
            .collect();
        auth_cells.sort_by(|a, b| a.principal_label.cmp(&b.principal_label));

        let anon_2xx = auth_cells
            .iter()
            .any(|c| c.principal_id == "prin_anon" && c.has_2xx);
        let auth_principals_2xx = auth_cells
            .iter()
            .filter(|c| c.principal_id != "prin_anon" && c.has_2xx)
            .count();
        let any_auth_error = auth_cells.iter().any(|c| c.has_auth_error);

        let status_diff_summary = if !is_static && category != "auth" && category != "page" {
            if anon_2xx && auth_principals_2xx > 0 {
                Some("2xx observed for both Anonymous and authenticated principals".to_string())
            } else if auth_cells.len() >= 2 && any_auth_error && auth_cells.iter().any(|c| c.has_2xx) {
                Some("Mixed 2xx and 401/403 responses across principals".to_string())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(ref summary) = status_diff_summary {
            status_diffs.push(SurfaceStatusDiffDto {
                endpoint_id: acc.id.clone(),
                host: acc.host.clone(),
                method: acc.method.clone(),
                canonical_path: acc.canonical_path.clone(),
                summary: summary.clone(),
                principals: auth_cells
                    .iter()
                    .map(|c| format!("{} ({:?})", c.principal_label, c.statuses))
                    .collect(),
                sample_entry_id: acc.sample_entry_ids.first().copied(),
            });
        }

        let traits = collect_factual_traits(&acc, is_static, is_mutating, &status_diff_summary);
        for tr in &traits {
            *trait_counts.entry(tr.key.clone()).or_insert(0) += 1;
        }
        *category_counts.entry(category.clone()).or_insert(0) += 1;
        *protocol_counts.entry(acc.protocol.clone()).or_insert(0) += 1;

        let annotation = annotations_map
            .get(&acc.id)
            .cloned()
            .unwrap_or_else(|| SurfaceAnnotationDto::empty_for(&acc.id));

        if !is_static {
            coverage.total += 1;
            match annotation.coverage_status.as_str() {
                "in_progress" => coverage.in_progress += 1,
                "needs_review" => coverage.needs_review += 1,
                "vulnerable" => coverage.vulnerable += 1,
                "safe" => coverage.safe += 1,
                "ignored" => coverage.ignored += 1,
                _ => coverage.untested += 1,
            }
            if annotation.human_priority {
                coverage.focused += 1;
            }
        }

        let params: Vec<SurfaceParamSchemaDto> = acc
            .params
            .into_values()
            .map(|p| SurfaceParamSchemaDto {
                name: p.name,
                location: p.location,
                inferred_type: p.inferred_type,
                samples: p.samples,
                sensitive: p.sensitive,
            })
            .collect();

        let principal_ids: Vec<String> = auth_cells.iter().map(|c| c.principal_id.clone()).collect();
        let avg_response_bytes = if acc.response_count > 0 {
            acc.total_response_bytes / acc.response_count
        } else {
            0
        };

        final_endpoints.push(SurfaceEndpointDto {
            id: acc.id,
            protocol: acc.protocol,
            host: acc.host,
            port: acc.port,
            secure: acc.secure,
            in_scope: acc.in_scope,
            method: acc.method,
            canonical_path: acc.canonical_path,
            raw_paths_sample: acc.raw_paths_sample,
            path_param_samples: acc.path_param_samples,
            category,
            is_static,
            is_mutating,
            observed: acc.observed,
            discovered_from: acc.discovered_from.into_iter().collect(),
            request_count: acc.request_count,
            statuses: acc.statuses.into_iter().collect(),
            mime_types: acc.mime_types.into_iter().collect(),
            avg_response_bytes,
            traits,
            params,
            response_fields: acc.response_fields.into_iter().collect(),
            principal_ids,
            auth_cells,
            status_diff_summary,
            sample_entry_ids: acc.sample_entry_ids,
            sample_tcp_packet_ids: acc.sample_tcp_packet_ids,
            sample_ws_frame_ids: acc.sample_ws_frame_ids,
            codec_algorithm: acc.codec_algorithm,
            annotation,
            last_seen: acc.last_seen,
        });
    }

    // Logical structural sort: Focused -> Non-static -> Host -> Canonical Path -> Method
    final_endpoints.sort_by(|a, b| {
        b.annotation
            .human_priority
            .cmp(&a.annotation.human_priority)
            .then_with(|| a.is_static.cmp(&b.is_static))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.canonical_path.cmp(&b.canonical_path))
            .then_with(|| a.method.cmp(&b.method))
    });

    let mut host_map: BTreeMap<String, SurfaceHostSummaryDto> = BTreeMap::new();
    for ep in &final_endpoints {
        let h = host_map.entry(ep.host.clone()).or_insert_with(|| SurfaceHostSummaryDto {
            host: ep.host.clone(),
            secure: *host_secure.get(&ep.host).unwrap_or(&ep.secure),
            in_scope: *host_in_scope.get(&ep.host).unwrap_or(&ep.in_scope),
            protocols: host_protocols
                .get(&ep.host)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_else(|| vec![ep.protocol.clone()]),
            technologies: host_techs
                .get(&ep.host)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
            endpoint_count: 0,
            unvisited_count: 0,
            param_endpoint_count: 0,
            request_count: 0,
        });
        if !ep.is_static {
            h.endpoint_count += 1;
        }
        if !ep.observed {
            h.unvisited_count += 1;
        }
        if !ep.params.is_empty() {
            h.param_endpoint_count += 1;
        }
        h.request_count += ep.request_count;
    }
    let mut hosts: Vec<SurfaceHostSummaryDto> = host_map.into_values().collect();
    hosts.sort_by(|a, b| {
        b.in_scope
            .cmp(&a.in_scope)
            .then_with(|| b.endpoint_count.cmp(&a.endpoint_count))
            .then_with(|| a.host.cmp(&b.host))
    });

    let mut data_flows: Vec<SurfaceDataFlowDto> = flow_edges.into_values().collect();
    data_flows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
    data_flows.truncate(200);

    let mut pinned_list: Vec<String> = pinned_paths.into_iter().collect();
    pinned_list.sort();

    let built = Arc::new(AttackSurfaceSnapshotDto {
        generated_at: now_hms_label(),
        version: surface_version,
        total_http_entries: http_entries.len(),
        total_ws_frames: ws_frames.len(),
        total_tcp_packets: tcp_packets.len(),
        hosts,
        principals,
        endpoints: final_endpoints,
        data_flows,
        status_diffs,
        trait_counts,
        category_counts,
        protocol_counts,
        coverage,
        pinned_paths: pinned_list,
    });
    if state.attack_surface.version() == surface_version {
        *state.attack_surface.snapshot_cache.write().unwrap() = Some((cache_key, Arc::clone(&built)));
    }
    built
}

// ---- Endpoint Dossier Builder ----

pub fn build_endpoint_dossier(
    state: &AppState,
    endpoint_id: &str,
) -> Result<SurfaceEndpointDossierDto, String> {
    let snap = build_attack_surface_snapshot_cached(state);
    let ep = snap
        .endpoints
        .iter()
        .find(|e| e.id == endpoint_id)
        .cloned()
        .ok_or_else(|| format!("Attack surface endpoint '{}' not found.", endpoint_id))?;

    let host_technologies = snap
        .hosts
        .iter()
        .find(|h| h.host == ep.host)
        .map(|h| h.technologies.clone())
        .unwrap_or_default();

    let incoming_flows: Vec<SurfaceDataFlowDto> = snap
        .data_flows
        .iter()
        .filter(|f| f.to_endpoint_id == ep.id)
        .cloned()
        .collect();
    let outgoing_flows: Vec<SurfaceDataFlowDto> = snap
        .data_flows
        .iter()
        .filter(|f| f.from_endpoint_id == ep.id)
        .cloned()
        .collect();

    let ep_base_no_hash = ep.canonical_path.split('#').next().unwrap_or(&ep.canonical_path);
    let parent_prefix = ep_base_no_hash
        .rsplit_once('/')
        .map(|(p, _)| if p.is_empty() { "/" } else { p })
        .unwrap_or("/");
    let parent_with_slash = if parent_prefix == "/" {
        "/".to_string()
    } else {
        format!("{}/", parent_prefix)
    };
    let related_endpoints: Vec<SurfaceRelatedEndpointDto> = snap
        .endpoints
        .iter()
        .filter(|other| {
            if other.id == ep.id || other.host != ep.host || other.is_static {
                return false;
            }
            let other_base = other.canonical_path.split('#').next().unwrap_or(&other.canonical_path);
            other_base == ep_base_no_hash
                || (parent_prefix != "/"
                    && (other_base == parent_prefix || other_base.starts_with(&parent_with_slash)))
        })
        .take(12)
        .map(|other| SurfaceRelatedEndpointDto {
            id: other.id.clone(),
            method: other.method.clone(),
            canonical_path: other.canonical_path.clone(),
            category: other.category.clone(),
            observed: other.observed,
            coverage_status: other.annotation.coverage_status.clone(),
        })
        .collect();

    let mut sample_previews: Vec<SurfaceSamplePreviewDto> = Vec::new();
    if !ep.sample_entry_ids.is_empty() {
        let wanted: HashSet<u64> = ep.sample_entry_ids.iter().take(3).copied().collect();
        let matched_entries: Vec<(u64, LogEntry)> = {
            let idx = state.entry_index.lock().unwrap();
            let mut found = Vec::with_capacity(wanted.len());
            for (id, entry) in idx.iter() {
                if wanted.contains(id) {
                    found.push((*id, entry.clone()));
                    if found.len() >= wanted.len() {
                        break;
                    }
                }
            }
            found
        };
        let principal_labels = state.attack_surface.principal_labels.read().unwrap().clone();
        for (id, entry) in matched_entries {
            let req_msg = entry.request();
            let resp_msg = entry.response();
            let principal_lbl = req_msg.as_ref().map(|r| {
                let p = detect_http_principal(r);
                principal_labels
                    .get(&p.id)
                    .cloned()
                    .unwrap_or(p.auto_label)
            });
            let req_excerpt = req_msg
                .as_ref()
                .map(|r| {
                    let raw = r.raw();
                    let bounded = &raw[..raw.len().min(2400)];
                    clip_utf8(&String::from_utf8_lossy(bounded), 600)
                })
                .unwrap_or_default();
            let resp_excerpt = resp_msg
                .as_ref()
                .map(|r| {
                    let raw = r.raw();
                    let bounded = &raw[..raw.len().min(2400)];
                    clip_utf8(&String::from_utf8_lossy(bounded), 600)
                })
                .unwrap_or_default();
            let method = req_msg.as_ref().map(|r| r.method()).unwrap_or_default();
            let target = req_msg.as_ref().map(|r| r.request_target()).unwrap_or_default();
            sample_previews.push(SurfaceSamplePreviewDto {
                kind: "http".to_string(),
                id,
                time: format_time_hms(entry.time()),
                summary: format!("{} {}", method, target),
                status_code: resp_msg.as_ref().map(|r| r.status_code()),
                principal_label: principal_lbl,
                request_excerpt: req_excerpt,
                response_excerpt: resp_excerpt,
            });
        }
    }
    if !ep.sample_ws_frame_ids.is_empty() {
        let wanted: HashSet<u64> = ep.sample_ws_frame_ids.iter().take(3).copied().collect();
        let matched_ws: Vec<(u64, WebSocketMessage)> = {
            let ws = state.ws_index.lock().unwrap();
            let mut found = Vec::with_capacity(wanted.len());
            for (id, frame) in ws.iter() {
                if wanted.contains(id) {
                    found.push((*id, frame.clone()));
                    if found.len() >= wanted.len() {
                        break;
                    }
                }
            }
            found
        };
        for (id, frame) in matched_ws {
            let dir = match frame.direction {
                rustsuite_core::core::web_socket_message::Direction::C2s => "C->S",
                rustsuite_core::core::web_socket_message::Direction::S2c => "S->C",
            };
            let op_lbl = match frame.op {
                rustsuite_core::core::web_socket_message::Op::Text => "TEXT",
                rustsuite_core::core::web_socket_message::Op::Binary => "BINARY",
                rustsuite_core::core::web_socket_message::Op::Close => "CLOSE",
                rustsuite_core::core::web_socket_message::Op::Ping => "PING",
                rustsuite_core::core::web_socket_message::Op::Pong => "PONG",
                _ => "FRAME",
            };
            let excerpt = if frame.op == rustsuite_core::core::web_socket_message::Op::Text
                && frame.length() > 0
                && (frame.length() as usize) <= MAX_REQ_BODY_INSPECT_BYTES
            {
                let payload = frame.payload();
                let bounded = &payload[..payload.len().min(2400)];
                clip_utf8(&String::from_utf8_lossy(bounded), 500)
            } else {
                clip_utf8(&frame.preview(), 500)
            };
            sample_previews.push(SurfaceSamplePreviewDto {
                kind: "ws".to_string(),
                id,
                time: format_epoch_ms_hms(frame.time),
                summary: format!("{} WS {} ({} B)", dir, op_lbl, frame.length().max(0)),
                status_code: None,
                principal_label: None,
                request_excerpt: excerpt,
                response_excerpt: String::new(),
            });
        }
    }
    if !ep.sample_tcp_packet_ids.is_empty() {
        let wanted: HashSet<u64> = ep.sample_tcp_packet_ids.iter().take(3).copied().collect();
        let pkts = crate::tcp_proxy::get_tcp_packets_by_ids(state, &wanted);
        for pkt in pkts {
            let text = pkt
                .decrypted_parsed
                .as_ref()
                .map(|p| p.text_utf8.as_str())
                .unwrap_or(pkt.text_preview.as_str());
            sample_previews.push(SurfaceSamplePreviewDto {
                kind: "tcp".to_string(),
                id: pkt.id,
                time: pkt.time.clone(),
                summary: format!("{} {} ({})", pkt.direction, pkt.protocol, pkt.summary),
                status_code: None,
                principal_label: None,
                request_excerpt: clip_utf8(text, 500),
                response_excerpt: pkt
                    .decrypted_algorithm
                    .map(|a| format!("Codec: {}", a))
                    .unwrap_or_default(),
            });
        }
    }

    Ok(SurfaceEndpointDossierDto {
        endpoint: ep,
        host_technologies,
        incoming_flows,
        outgoing_flows,
        related_endpoints,
        sample_previews,
    })
}

// ---- Mutations ----

pub fn apply_annotation_patch(
    state: &AppState,
    patch: SurfaceAnnotationPatchDto,
) -> Result<SurfaceAnnotationDto, String> {
    let ep_id = patch.endpoint_id.trim().to_string();
    if ep_id.is_empty() {
        return Err("endpoint_id cannot be empty.".to_string());
    }
    let author = patch
        .author
        .as_deref()
        .map(|s| if s.eq_ignore_ascii_case("ai") { "ai" } else { "human" })
        .unwrap_or("human")
        .to_string();
    let now = now_hms_label();

    let updated = {
        let mut map = state.attack_surface.annotations.write().unwrap();
        let mut draft = map
            .get(&ep_id)
            .cloned()
            .unwrap_or_else(|| SurfaceAnnotationDto::empty_for(&ep_id));

        if let Some(status) = patch.coverage_status {
            let norm = status.trim().to_ascii_lowercase();
            let valid = matches!(
                norm.as_str(),
                "untested" | "in_progress" | "needs_review" | "vulnerable" | "safe" | "ignored"
            );
            if !valid {
                return Err(format!(
                    "Invalid coverage_status '{}'. Expected one of: untested, in_progress, needs_review, vulnerable, safe, ignored.",
                    status
                ));
            }
            draft.coverage_status = norm;
        }
        if let Some(prio) = patch.human_priority {
            draft.human_priority = prio;
        }
        if let Some(notes) = patch.notes {
            draft.notes = notes;
        }
        if let Some(tags) = patch.custom_tags {
            let mut clean: Vec<String> = Vec::new();
            for t in tags {
                let s = t.trim().to_string();
                if !s.is_empty() && !clean.contains(&s) {
                    clean.push(s);
                }
            }
            draft.custom_tags = clean;
        }
        if let Some(add) = patch.add_tags {
            for t in add {
                let s = t.trim().to_string();
                if !s.is_empty() && !draft.custom_tags.contains(&s) {
                    draft.custom_tags.push(s);
                }
            }
        }
        if let Some(rem) = patch.remove_tags {
            let rem_set: HashSet<String> = rem.into_iter().map(|s| s.trim().to_string()).collect();
            draft.custom_tags.retain(|t| !rem_set.contains(t));
        }
        if let Some(hyp) = patch.add_hypothesis {
            let title = hyp.title.trim().to_string();
            if title.is_empty() {
                return Err("Hypothesis title cannot be empty.".to_string());
            }
            let sev = hyp
                .severity
                .as_deref()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "high" | "medium" | "low" | "info"))
                .unwrap_or_else(|| "info".to_string());
            let hstatus = hyp
                .status
                .as_deref()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "open" | "confirmed" | "rejected"))
                .unwrap_or_else(|| "open".to_string());
            let hid = stable_hash_id(
                "hyp",
                &format!("{}|{}|{}", ep_id, title, draft.hypotheses.len() + 1),
            );
            if let Some(existing) = draft
                .hypotheses
                .iter_mut()
                .find(|h| h.title.eq_ignore_ascii_case(&title))
            {
                existing.severity = sev;
                existing.status = hstatus;
                if let Some(c) = hyp.category {
                    existing.category = c;
                }
                if let Some(d) = hyp.detail {
                    existing.detail = d;
                }
                existing.author = author.clone();
                existing.updated_at = now.clone();
            } else {
                draft.hypotheses.push(SurfaceHypothesisDto {
                    id: hid,
                    author: author.clone(),
                    title,
                    category: hyp.category.unwrap_or_else(|| "General".to_string()),
                    severity: sev,
                    status: hstatus,
                    detail: hyp.detail.unwrap_or_default(),
                    updated_at: now.clone(),
                });
            }
        }
        if let Some(st_patch) = patch.update_hypothesis_status {
            let norm = st_patch.status.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "open" | "confirmed" | "rejected") {
                return Err(format!("Invalid hypothesis status '{}'.", st_patch.status));
            }
            if let Some(h) = draft.hypotheses.iter_mut().find(|h| h.id == st_patch.id) {
                h.status = norm;
                h.updated_at = now.clone();
            }
        }
        if let Some(rem_hid) = patch.remove_hypothesis_id {
            draft.hypotheses.retain(|h| h.id != rem_hid);
        }

        draft.updated_by = author;
        draft.updated_at = now;
        map.insert(ep_id, draft.clone());
        draft
    };

    crate::project::mark_project_dirty(state);
    state.attack_surface.bump_and_emit("annotated");
    Ok(updated)
}

pub fn set_principal_label(
    state: &AppState,
    principal_id: &str,
    label: &str,
) -> Result<String, String> {
    let pid = principal_id.trim();
    if pid.is_empty() {
        return Err("principal_id cannot be empty.".to_string());
    }
    let clean = label.trim();
    let stored = if clean.is_empty() {
        String::new()
    } else {
        clip_utf8(clean, 48)
    };
    {
        let mut map = state.attack_surface.principal_labels.write().unwrap();
        if stored.is_empty() {
            map.remove(pid);
        } else {
            map.insert(pid.to_string(), stored.clone());
        }
    }
    crate::project::mark_project_dirty(state);
    state.attack_surface.bump_and_emit("principal_renamed");
    Ok(stored)
}

pub fn toggle_pinned_path(state: &AppState, path_key: &str, pinned: bool) -> Vec<String> {
    let key = path_key.trim();
    if !key.is_empty() {
        let mut set = state.attack_surface.pinned_paths.write().unwrap();
        if pinned {
            set.insert(key.to_string());
        } else {
            set.remove(key);
        }
    }
    crate::project::mark_project_dirty(state);
    state.attack_surface.bump_and_emit("pin_toggled");
    let mut out: Vec<String> = state
        .attack_surface
        .pinned_paths
        .read()
        .unwrap()
        .iter()
        .cloned()
        .collect();
    out.sort();
    out
}

// ---- AI Compact Projection Helpers (Pure Structural Reference) ----

pub fn build_ai_overview_json(
    state: &AppState,
    host_filter: Option<&str>,
    in_scope_only: bool,
    include_static: bool,
) -> serde_json::Value {
    let snap = build_attack_surface_snapshot_cached(state);
    let hq = host_filter.map(|s| s.to_ascii_lowercase());

    let filtered_eps: Vec<&SurfaceEndpointDto> = snap
        .endpoints
        .iter()
        .filter(|ep| {
            if !include_static && ep.is_static {
                return false;
            }
            if in_scope_only && !ep.in_scope {
                return false;
            }
            if let Some(ref h) = hq {
                if !ep.host.to_ascii_lowercase().contains(h) {
                    return false;
                }
            }
            true
        })
        .collect();

    let endpoints_compact: Vec<serde_json::Value> = filtered_eps
        .iter()
        .filter(|ep| ep.observed)
        .take(40)
        .map(|ep| {
            serde_json::json!({
                "id": ep.id,
                "protocol": ep.protocol,
                "host": ep.host,
                "method": ep.method,
                "canonicalPath": ep.canonical_path,
                "category": ep.category,
                "requestCount": ep.request_count,
                "statuses": ep.statuses,
                "traits": ep.traits.iter().map(|t| t.key.as_str()).collect::<Vec<_>>(),
                "params": ep.params.iter().map(|p| format!("{}:{}({})", p.location, p.name, p.inferred_type)).collect::<Vec<_>>(),
                "principals": ep.auth_cells.iter().map(|c| c.principal_label.as_str()).collect::<Vec<_>>(),
                "coverageStatus": ep.annotation.coverage_status,
                "humanPriority": ep.annotation.human_priority,
                "sampleEntryId": ep.sample_entry_ids.first().copied(),
            })
        })
        .collect();

    let unvisited: Vec<serde_json::Value> = filtered_eps
        .iter()
        .filter(|ep| !ep.observed)
        .take(25)
        .map(|ep| {
            serde_json::json!({
                "id": ep.id,
                "host": ep.host,
                "canonicalPath": ep.canonical_path,
                "category": ep.category,
                "discoveredFrom": ep.discovered_from,
            })
        })
        .collect();

    let hosts: Vec<&SurfaceHostSummaryDto> = snap
        .hosts
        .iter()
        .filter(|h| {
            if in_scope_only && !h.in_scope {
                return false;
            }
            if let Some(ref q) = hq {
                if !h.host.to_ascii_lowercase().contains(q) {
                    return false;
                }
            }
            true
        })
        .collect();

    let filtered_ids: HashSet<&str> = filtered_eps.iter().map(|ep| ep.id.as_str()).collect();
    let filtered_prin_ids: HashSet<&str> = filtered_eps
        .iter()
        .flat_map(|ep| ep.principal_ids.iter().map(String::as_str))
        .collect();
    let scoped_principals: Vec<&SurfacePrincipalDto> = if hq.is_some() || in_scope_only {
        snap.principals
            .iter()
            .filter(|p| filtered_prin_ids.contains(p.id.as_str()))
            .collect()
    } else {
        snap.principals.iter().collect()
    };
    let scoped_diffs: Vec<&SurfaceStatusDiffDto> = snap
        .status_diffs
        .iter()
        .filter(|d| filtered_ids.contains(d.endpoint_id.as_str()))
        .collect();
    let scoped_flow_count = snap
        .data_flows
        .iter()
        .filter(|f| {
            filtered_ids.contains(f.from_endpoint_id.as_str())
                || filtered_ids.contains(f.to_endpoint_id.as_str())
        })
        .count();

    let mut scoped_coverage = SurfaceCoverageSummaryDto::default();
    let mut scoped_protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut scoped_category_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut scoped_trait_counts: BTreeMap<String, usize> = BTreeMap::new();
    for ep in &filtered_eps {
        *scoped_protocol_counts.entry(ep.protocol.clone()).or_insert(0) += 1;
        *scoped_category_counts.entry(ep.category.clone()).or_insert(0) += 1;
        for tr in &ep.traits {
            *scoped_trait_counts.entry(tr.key.clone()).or_insert(0) += 1;
        }
        if !ep.is_static {
            scoped_coverage.total += 1;
            match ep.annotation.coverage_status.as_str() {
                "in_progress" => scoped_coverage.in_progress += 1,
                "needs_review" => scoped_coverage.needs_review += 1,
                "vulnerable" => scoped_coverage.vulnerable += 1,
                "safe" => scoped_coverage.safe += 1,
                "ignored" => scoped_coverage.ignored += 1,
                _ => scoped_coverage.untested += 1,
            }
            if ep.annotation.human_priority {
                scoped_coverage.focused += 1;
            }
        }
    }

    serde_json::json!({
        "generatedAt": snap.generated_at,
        "version": snap.version,
        "totals": {
            "httpEntries": snap.total_http_entries,
            "wsFrames": snap.total_ws_frames,
            "tcpPackets": snap.total_tcp_packets,
            "canonicalEndpoints": filtered_eps.len(),
            "observedEndpoints": filtered_eps.iter().filter(|e| e.observed).count(),
            "unvisitedDiscovered": filtered_eps.iter().filter(|e| !e.observed).count(),
            "principals": scoped_principals.len(),
            "dataFlows": scoped_flow_count,
            "statusDiffs": scoped_diffs.len(),
        },
        "coverage": scoped_coverage,
        "protocolCounts": scoped_protocol_counts,
        "categoryCounts": scoped_category_counts,
        "traitCounts": scoped_trait_counts,
        "hosts": hosts,
        "principals": scoped_principals,
        "statusDiffs": scoped_diffs.into_iter().take(15).collect::<Vec<_>>(),
        "endpoints": endpoints_compact,
        "unvisitedEndpoints": unvisited,
    })
}

pub fn query_attack_surface_json(
    state: &AppState,
    args: &serde_json::Value,
) -> (serde_json::Value, usize) {
    let snap = build_attack_surface_snapshot_cached(state);
    let host_q = args.get("host").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let proto_q = args.get("protocol").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let cat_q = args.get("category").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let trait_q = args
        .get("trait")
        .or_else(|| args.get("trait_key"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let prin_q = args.get("principal_id").and_then(|v| v.as_str());
    let cov_q = args.get("coverage_status").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let search_q = args.get("search").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let in_scope_only = args.get("in_scope_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let include_static = args.get("include_static").and_then(|v| v.as_bool()).unwrap_or(false);
    let has_params_only = args.get("has_params_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let unvisited_only = args.get("unvisited_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let mutating_only = args.get("mutating_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let priority_only = args.get("human_priority_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(40).min(200) as usize;
    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

    let matched: Vec<&SurfaceEndpointDto> = snap
        .endpoints
        .iter()
        .filter(|ep| {
            if !include_static && ep.is_static {
                return false;
            }
            if in_scope_only && !ep.in_scope {
                return false;
            }
            if has_params_only && ep.params.is_empty() {
                return false;
            }
            if unvisited_only && ep.observed {
                return false;
            }
            if mutating_only && !ep.is_mutating {
                return false;
            }
            if priority_only && !ep.annotation.human_priority {
                return false;
            }
            if let Some(ref h) = host_q {
                if !ep.host.to_ascii_lowercase().contains(h) {
                    return false;
                }
            }
            if let Some(ref p) = proto_q {
                if ep.protocol != *p {
                    return false;
                }
            }
            if let Some(ref c) = cat_q {
                if ep.category != *c {
                    return false;
                }
            }
            if let Some(ref tr) = trait_q {
                if !ep.traits.iter().any(|t| t.key.eq_ignore_ascii_case(tr)) {
                    return false;
                }
            }
            if let Some(pid) = prin_q {
                if !ep.principal_ids.iter().any(|p| p == pid) {
                    return false;
                }
            }
            if let Some(ref cov) = cov_q {
                if ep.annotation.coverage_status != *cov {
                    return false;
                }
            }
            if let Some(ref sq) = search_q {
                let hit = ep.host.to_ascii_lowercase().contains(sq)
                    || ep.canonical_path.to_ascii_lowercase().contains(sq)
                    || ep.method.to_ascii_lowercase().contains(sq)
                    || ep.annotation.notes.to_ascii_lowercase().contains(sq)
                    || ep.params.iter().any(|p| p.name.to_ascii_lowercase().contains(sq))
                    || ep.traits.iter().any(|t| t.key.to_ascii_lowercase().contains(sq));
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = matched.len();
    let page: Vec<serde_json::Value> = matched
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|ep| {
            serde_json::json!({
                "id": ep.id,
                "protocol": ep.protocol,
                "host": ep.host,
                "method": ep.method,
                "canonicalPath": ep.canonical_path,
                "category": ep.category,
                "observed": ep.observed,
                "isMutating": ep.is_mutating,
                "requestCount": ep.request_count,
                "statuses": ep.statuses,
                "traits": ep.traits.iter().map(|t| t.key.as_str()).collect::<Vec<_>>(),
                "params": ep.params.iter().map(|p| format!("{}:{}({})", p.location, p.name, p.inferred_type)).collect::<Vec<_>>(),
                "pathParamSamples": ep.path_param_samples,
                "responseFields": ep.response_fields.iter().take(12).collect::<Vec<_>>(),
                "principals": ep.auth_cells.iter().map(|c| serde_json::json!({
                    "id": c.principal_id,
                    "label": c.principal_label,
                    "statuses": c.statuses,
                })).collect::<Vec<_>>(),
                "statusDiffSummary": ep.status_diff_summary,
                "coverageStatus": ep.annotation.coverage_status,
                "humanPriority": ep.annotation.human_priority,
                "notes": ep.annotation.notes,
                "hypotheses": ep.annotation.hypotheses,
                "sampleEntryId": ep.sample_entry_ids.first().copied(),
                "sampleTcpPacketId": ep.sample_tcp_packet_ids.first().copied(),
            })
        })
        .collect();

    let returned = page.len();
    (
        serde_json::json!({
            "total": total,
            "offset": offset,
            "count": returned,
            "endpoints": page,
        }),
        returned,
    )
}

// ---- Tauri Commands (async off-main-thread for zero UI stutter) ----

#[tauri::command]
pub async fn attack_surface_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<AttackSurfaceSnapshotDto, String> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || build_attack_surface_snapshot(&state))
        .await
        .map_err(|e| format!("attack surface task failed: {}", e))
}

#[tauri::command]
pub async fn attack_surface_dossier(
    state: State<'_, Arc<AppState>>,
    endpoint_id: String,
) -> Result<SurfaceEndpointDossierDto, String> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || build_endpoint_dossier(&state, &endpoint_id))
        .await
        .map_err(|e| format!("attack surface dossier task failed: {}", e))?
}

#[tauri::command]
pub fn attack_surface_annotate(
    state: State<'_, Arc<AppState>>,
    patch: SurfaceAnnotationPatchDto,
) -> Result<SurfaceAnnotationDto, String> {
    apply_annotation_patch(&state, patch)
}

#[tauri::command]
pub fn attack_surface_rename_principal(
    state: State<'_, Arc<AppState>>,
    principal_id: String,
    label: String,
) -> Result<String, String> {
    set_principal_label(&state, &principal_id, &label)
}

#[tauri::command]
pub fn attack_surface_toggle_pin(
    state: State<'_, Arc<AppState>>,
    path_key: String,
    pinned: bool,
) -> Vec<String> {
    toggle_pinned_path(&state, &path_key, pinned)
}

#[tauri::command]
pub async fn attack_surface_ai_export(
    state: State<'_, Arc<AppState>>,
    in_scope_only: Option<bool>,
    host: Option<String>,
) -> Result<serde_json::Value, String> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        build_ai_overview_json(
            &state,
            host.as_deref(),
            in_scope_only.unwrap_or(false),
            false,
        )
    })
    .await
    .map_err(|e| format!("attack surface export task failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_surface_test_state() -> Arc<AppState> {
        rustsuite_core::core::settings::Settings::enable_test_store();
        let ctx = SuiteContext::new();
        let tmp = std::env::temp_dir().join(format!(
            "rustsuite-surface-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&tmp);
        let proxy = ProxyServer::new(ctx.clone(), &tmp).expect("proxy init");
        Arc::new(AppState {
            ctx,
            proxy,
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
            browser_cdp: Arc::new(crate::browser_cdp::BrowserCdpState::default()),
            suppressed_noise_count: AtomicU64::new(0),
            project: RwLock::new(crate::project::ProjectSessionState::default()),
            project_db: Arc::new(crate::project_db::ProjectDbManager::new_ephemeral_for_tests()),
            workspace_state: RwLock::new(serde_json::Value::Null),
            mcp: Arc::new(crate::mcp::McpManager::new(crate::mcp::McpConfigDto::default())),
            tcp: Arc::new(crate::tcp_proxy::TcpProxyManager::new()),
            attack_surface: Arc::new(AttackSurfaceManager::new()),
            tun: Arc::new(crate::tun_capture::TunManager::new(false)),
        })
    }

    fn make_jwt(payload_json: &str) -> String {
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        format!("{}.{}.sig_demo_12345", h, p)
    }

    fn push_http(
        state: &AppState,
        id: u64,
        host: &str,
        secure: bool,
        req_raw: &str,
        resp_raw: &str,
    ) {
        let port = if secure { 443 } else { 80 };
        let svc = HttpService::new(host.to_string(), port, secure);
        let entry = LogEntry::new(
            "Proxy".to_string(),
            svc,
            Some(HttpMessage::new(req_raw.as_bytes().to_vec())),
        );
        entry.set_response(Some(HttpMessage::new(resp_raw.as_bytes().to_vec())));
        state.entry_index.lock().unwrap().push((id, entry));
    }

    #[test]
    fn canonicalize_path_normalizes_dynamic_segments_and_respects_pin() {
        let (p1, v1) = canonicalize_path(
            "/api/v2/orders/1042/items/550e8400-e29b-41d4-a716-446655440000",
            false,
        );
        assert_eq!(p1, "/api/v2/orders/{int}/items/{uuid}");
        assert_eq!(v1, vec!["1042", "550e8400-e29b-41d4-a716-446655440000"]);

        let (p2, v2) = canonicalize_path("/reports/2026-12-15/507f1f77bcf86cd799439011", false);
        assert_eq!(p2, "/reports/{date}/{hex_id}");
        assert_eq!(v2, vec!["2026-12-15", "507f1f77bcf86cd799439011"]);

        assert_eq!(canonicalize_path("/api/v1/login", false).0, "/api/v1/login");
        assert_eq!(canonicalize_path("/api/v1/logout", false).0, "/api/v1/logout");

        let (pinned, pvals) = canonicalize_path("/api/orders/1042", true);
        assert_eq!(pinned, "/api/orders/1042");
        assert!(pvals.is_empty());
    }

    #[test]
    fn attack_surface_engine_organizes_paths_params_stack_principals_flows_and_mcp() {
        let state = make_surface_test_state();
        let alice_jwt = make_jwt(r#"{"sub":"alice","role":"admin"}"#);
        let bob_jwt = make_jwt(r#"{"sub":"bob","role":"user"}"#);

        let login_resp_body =
            format!(r#"{{"access_token":"{}","user":{{"id":42,"role":"admin"}}}}"#, alice_jwt);
        push_http(
            &state,
            101,
            "shop.target.test",
            true,
            "POST /api/auth/login HTTP/1.1\r\nHost: shop.target.test\r\nContent-Type: application/json\r\n\r\n{\"email\":\"alice@target.test\",\"password\":\"Pass123!\"}",
            &format!(
                "HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nSet-Cookie: sid=sess_alice_998877; Path=/; HttpOnly\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                login_resp_body.len(),
                login_resp_body
            ),
        );

        let create_body = r#"{"item":"pro","price":100,"callback_url":"https://hook.test/cb"}"#;
        let create_resp = r#"{"order_id":"9001","status":"pending","role":"admin"}"#;
        push_http(
            &state,
            102,
            "shop.target.test",
            true,
            &format!(
                "POST /api/orders/checkout HTTP/1.1\r\nHost: shop.target.test\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\n\r\n{}",
                alice_jwt, create_body
            ),
            &format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                create_resp.len(),
                create_resp
            ),
        );

        push_http(
            &state,
            103,
            "shop.target.test",
            true,
            &format!(
                "GET /api/orders/9001 HTTP/1.1\r\nHost: shop.target.test\r\nAuthorization: Bearer {}\r\n\r\n",
                alice_jwt
            ),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":9001,\"owner\":\"alice\"}",
        );
        push_http(
            &state,
            104,
            "shop.target.test",
            true,
            "GET /api/orders/9002 HTTP/1.1\r\nHost: shop.target.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":9002,\"owner\":\"bob\"}",
        );
        push_http(
            &state,
            105,
            "shop.target.test",
            true,
            &format!(
                "GET /api/orders/9003 HTTP/1.1\r\nHost: shop.target.test\r\nAuthorization: Bearer {}\r\n\r\n",
                bob_jwt
            ),
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"forbidden\"}",
        );

        push_http(
            &state,
            106,
            "shop.target.test",
            true,
            &format!(
                "POST /graphql HTTP/1.1\r\nHost: shop.target.test\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\n\r\n{{\"operationName\":\"UpdateUserRole\",\"query\":\"mutation UpdateUserRole($id: ID!, $role: String!) {{ updateRole(id: $id, role: $role) {{ ok }} }}\",\"variables\":{{\"id\":42,\"role\":\"admin\"}}}}",
                alice_jwt
            ),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"updateRole\":{\"ok\":true}}}",
        );

        let js_body = r#"export async function exportAll() { return fetch("/api/v1/admin/export-audit"); }"#;
        push_http(
            &state,
            107,
            "shop.target.test",
            true,
            "GET /static/app.js HTTP/1.1\r\nHost: shop.target.test\r\n\r\n",
            &format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{}",
                js_body.len(),
                js_body
            ),
        );

        let snap = build_attack_surface_snapshot(&state);
        assert_eq!(snap.hosts.len(), 1);
        assert!(snap.hosts[0].technologies.iter().any(|t| t.contains("nginx")));
        assert!(snap.hosts[0].technologies.iter().any(|t| t == "GraphQL"));

        assert_eq!(snap.principals.len(), 3);
        let orders_ep = snap
            .endpoints
            .iter()
            .find(|e| e.method == "GET" && e.canonical_path == "/api/orders/{int}")
            .expect("canonical /api/orders/{int} endpoint");
        assert_eq!(orders_ep.request_count, 3);
        assert_eq!(orders_ep.path_param_samples, vec!["9001", "9002", "9003"]);
        assert!(orders_ep.traits.iter().any(|t| t.key == "path_param"));
        assert!(orders_ep.traits.iter().any(|t| t.key == "status_diff"));
        assert!(orders_ep.status_diff_summary.is_some());

        let checkout_ep = snap
            .endpoints
            .iter()
            .find(|e| e.canonical_path == "/api/orders/checkout")
            .expect("checkout endpoint");
        assert!(checkout_ep.traits.iter().any(|t| t.key == "json_body"));
        assert!(checkout_ep.traits.iter().any(|t| t.key == "mutating"));
        assert!(checkout_ep.params.iter().any(|p| p.name == "callback_url" && p.inferred_type == "url"));

        assert!(snap
            .endpoints
            .iter()
            .any(|e| e.canonical_path == "/graphql#mutation:UpdateUserRole"));

        let hidden_ep = snap
            .endpoints
            .iter()
            .find(|e| !e.observed && e.canonical_path == "/api/v1/admin/export-audit")
            .expect("passively discovered unvisited JS route");
        assert!(hidden_ep.traits.iter().any(|t| t.key == "unvisited"));

        assert!(snap
            .data_flows
            .iter()
            .any(|f| f.value_kind == "jwt" && f.to_endpoint_id == orders_ep.id));
        assert!(snap.data_flows.iter().any(|f| {
            f.value_kind == "entity_id"
                && f.from_endpoint_id == checkout_ep.id
                && f.to_endpoint_id == orders_ep.id
        }));

        let (ov, _) = crate::mcp::execute_tool(
            &state,
            "get_attack_surface_overview",
            &serde_json::json!({ "in_scope_only": false }),
        )
        .expect("mcp overview");
        assert!(ov["totals"]["canonicalEndpoints"].as_u64().unwrap() >= 5);

        let (qres, _) = crate::mcp::execute_tool(
            &state,
            "query_attack_surface",
            &serde_json::json!({ "trait": "path_param" }),
        )
        .expect("mcp query");
        assert!(qres["count"].as_u64().unwrap() >= 1);

        let (dos, _) = crate::mcp::execute_tool(
            &state,
            "get_endpoint_dossier",
            &serde_json::json!({ "endpoint_id": orders_ep.id }),
        )
        .expect("mcp dossier");
        assert_eq!(dos["endpoint"]["id"], orders_ep.id);
        assert!(!dos["hostTechnologies"].as_array().unwrap().is_empty());
        assert!(!dos["incomingFlows"].as_array().unwrap().is_empty());

        let bob_prin = snap.principals.iter().find(|p| p.auto_label.contains("bob")).unwrap();
        let (ann_out, _) = crate::mcp::execute_tool(
            &state,
            "annotate_attack_surface",
            &serde_json::json!({
                "endpoint_id": orders_ep.id,
                "coverage_status": "needs_review",
                "human_priority": true,
                "notes": "Anonymous GET /api/orders/9002 returned 200 OK.",
                "principal_id": bob_prin.id,
                "principal_label": "Standard User (Bob)"
            }),
        )
        .expect("mcp annotate");
        assert_eq!(ann_out["annotation"]["coverageStatus"], "needs_review");

        let saved = state.attack_surface.snapshot_saved();
        state.attack_surface.clear();
        state.attack_surface.restore_saved(&saved);
        let restored = build_attack_surface_snapshot(&state);
        assert!(restored
            .principals
            .iter()
            .any(|p| p.id == bob_prin.id && p.label == "Standard User (Bob)"));
    }

    #[test]
    fn attack_surface_unifies_ws_tcp_mcp_resources_and_rsuite_disk_persistence() {
        let state = make_surface_test_state();
        push_http(
            &state,
            201,
            "api.lab.test",
            true,
            "POST /api/v1/transfer HTTP/1.1\r\nHost: api.lab.test\r\nCookie: sid=sess_xyz12345\r\nContent-Type: application/json\r\n\r\n{\"amount\":500,\"to_account\":\"acc_99\"}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"tx_id\":\"tx_7788\"}",
        );

        let ws_msg = WebSocketMessage::new(
            1,
            Some("api.lab.test".to_string()),
            rustsuite_core::core::web_socket_message::Direction::C2s,
            rustsuite_core::core::web_socket_message::Op::Text,
            Some(br#"{"action":"subscribe","channel":"orders"}"#.to_vec()),
            false,
        )
        .from(Some("wss://api.lab.test/ws/live".to_string()), true, 8080);
        state.ws_index.lock().unwrap().push((202, ws_msg));

        for uri in [
            "rustsuite://surface/overview",
            "rustsuite://surface/endpoints",
            "rustsuite://surface/auth-matrix",
            "rustsuite://surface/flows",
        ] {
            let read_res = crate::mcp::dispatch_jsonrpc(
                &state,
                "local",
                &serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": { "uri": uri } }),
            )
            .unwrap();
            assert_eq!(read_res["result"]["contents"][0]["uri"], uri);
        }

        let snap = build_attack_surface_snapshot(&state);
        assert!(snap.endpoints.iter().any(|e| e.protocol == "ws" && e.canonical_path == "/ws/live"));
        let transfer_ep = snap
            .endpoints
            .iter()
            .find(|e| e.protocol == "http" && e.canonical_path == "/api/v1/transfer")
            .expect("transfer endpoint");
        assert!(transfer_ep.traits.iter().any(|t| t.key == "json_body"));
        assert!(transfer_ep.traits.iter().any(|t| t.key == "mutating"));

        apply_annotation_patch(
            &state,
            SurfaceAnnotationPatchDto {
                endpoint_id: transfer_ep.id.clone(),
                coverage_status: Some("safe".to_string()),
                human_priority: Some(true),
                notes: Some("Checked idempotency key.".to_string()),
                author: Some("human".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        toggle_pinned_path(&state, "/api/v1/transfer", true);

        let proj_path = std::env::temp_dir().join(format!(
            "rustsuite-surface-roundtrip-{}.rsuite",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let recent_path = proj_path.with_extension("recents.json");
        crate::project::save_project_to_path(&state, &proj_path, "surface-lab", false, Some(&recent_path))
            .expect("save .rsuite");
        crate::project::load_project_from_path(&state, &proj_path, false, true, Some(&recent_path))
            .expect("load .rsuite");

        let reloaded = build_attack_surface_snapshot(&state);
        let reloaded_ep = reloaded
            .endpoints
            .iter()
            .find(|e| e.id == transfer_ep.id)
            .expect("reloaded transfer endpoint");
        assert_eq!(reloaded_ep.annotation.coverage_status, "safe");
        assert!(reloaded_ep.annotation.human_priority);
        assert!(reloaded.pinned_paths.contains(&"/api/v1/transfer".to_string()));

        let _ = state.project_db.reset_to_fresh_temporary();
        let _ = fs::remove_file(&proj_path);
        let _ = fs::remove_file(&recent_path);
    }

    #[test]
    fn regression_vacuous_static_short_secret_long_jwt_atomic_patch_and_ipv6() {
        let state = make_surface_test_state();

        // 1. Long real-world JWT (> 160 chars) must NOT be dropped from data-flow tracking!
        let long_jwt = make_jwt(
            r#"{"sub":"alice_long_user","role":"admin","iss":"https://auth.example.test","aud":"rust-suite-api","scope":"orders:read orders:write billing:manage"}"#,
        );
        assert!(long_jwt.len() > 140);
        let login_body = format!(r#"{{"access_token":"{}"}}"#, long_jwt);
        push_http(
            &state,
            301,
            "app.test",
            true,
            // Short 3-char CVV and 8-char password must both be redacted!
            "POST /auth/login HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\n\r\n{\"password\":\"Pass123!\",\"cvv\":\"123\"}",
            &format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                login_body.len(),
                login_body
            ),
        );

        // 2. DELETE returning 204 No Content with NO Content-Type header must NOT be classified as static!
        push_http(
            &state,
            302,
            "app.test",
            true,
            &format!(
                "DELETE /orders/555 HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {}\r\n\r\n",
                long_jwt
            ),
            "HTTP/1.1 204 No Content\r\n\r\n",
        );

        // 3. Unvisited non-`/api/` route discovered in JS must NOT be classified as static!
        let js = r#"fetch("/admin/users/export"); fetch("/checkout");"#;
        push_http(
            &state,
            303,
            "app.test",
            true,
            "GET /bundle.js HTTP/1.1\r\nHost: app.test\r\n\r\n",
            &format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{}",
                js.len(),
                js
            ),
        );

        // 4. Read-only GraphQL query must NOT be marked mutating!
        push_http(
            &state,
            304,
            "app.test",
            true,
            "POST /graphql HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\n\r\n{\"query\":\"# comment\\nquery ListOrders { orders { id } }\"}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"orders\":[]}}",
        );

        let snap = build_attack_surface_snapshot(&state);

        // Short sensitive values redacted
        let login_ep = snap
            .endpoints
            .iter()
            .find(|e| e.canonical_path == "/auth/login")
            .expect("login ep");
        for p in &login_ep.params {
            if p.name == "password" || p.name == "cvv" {
                assert!(p.sensitive);
                assert_eq!(p.samples, vec!["***"]);
            }
        }

        // DELETE 204 not static
        let del_ep = snap
            .endpoints
            .iter()
            .find(|e| e.method == "DELETE" && e.canonical_path == "/orders/{int}")
            .expect("delete ep");
        assert!(!del_ep.is_static);

        // Long JWT data flow tracked from /auth/login -> DELETE /orders/{int}
        assert!(
            snap.data_flows
                .iter()
                .any(|f| f.value_kind == "jwt" && f.to_endpoint_id == del_ep.id),
            "Expected long JWT (>140 chars) data flow to be tracked"
        );

        // Unvisited non-/api/ routes not static
        let admin_disc = snap
            .endpoints
            .iter()
            .find(|e| !e.observed && e.canonical_path == "/admin/users/export")
            .expect("unvisited /admin/users/export");
        assert!(!admin_disc.is_static);
        let checkout_disc = snap
            .endpoints
            .iter()
            .find(|e| !e.observed && e.canonical_path == "/checkout")
            .expect("unvisited /checkout");
        assert!(!checkout_disc.is_static);

        // Read-only GraphQL query is not mutating
        let gql_q = snap
            .endpoints
            .iter()
            .find(|e| e.canonical_path == "/graphql#query:ListOrders")
            .expect("graphql query ep");
        assert!(!gql_q.is_mutating);

        // CamelCase segment NOT collapsed into {token}, pkg@18.2.0 NOT {email}, 22-digit ID -> {int}
        assert_eq!(
            canonicalize_path("/api/verifyTwoFactorAuthCode/react@18.2.0/1234567890123456789012", false).0,
            "/api/verifyTwoFactorAuthCode/react@18.2.0/{int}"
        );

        // IPv6 host/port parsing
        assert_eq!(split_host_port("[2001:db8::1]:8443"), ("2001:db8::1".to_string(), 8443));
        assert_eq!(split_host_port("[2001:db8::1]"), ("2001:db8::1".to_string(), 0));
        assert_eq!(split_host_port("::1"), ("::1".to_string(), 0));
        assert_eq!(format_host_with_port("2001:db8::1", 8443, Some(443)), "[2001:db8::1]:8443");

        // Atomic annotation rollback on invalid hypothesis title (must NOT commit notes/coverage!)
        let err = apply_annotation_patch(
            &state,
            SurfaceAnnotationPatchDto {
                endpoint_id: del_ep.id.clone(),
                coverage_status: Some("vulnerable".to_string()),
                notes: Some("should rollback".to_string()),
                add_hypothesis: Some(SurfaceHypothesisInputDto {
                    title: "   ".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        assert!(err.is_err());
        assert!(state.attack_surface.annotations.read().unwrap().get(&del_ep.id).is_none());
    }

    #[test]
    fn non_ascii_authorization_header_does_not_panic_or_poison_rebuild_lock() {
        let state = make_surface_test_state();
        // Byte index 7 falls inside the 3-byte UTF-8 character '한' (bytes 6..9).
        push_http(
            &state,
            401,
            "utf8.test",
            true,
            "GET /api/profile HTTP/1.1\r\nHost: utf8.test\r\nAuthorization: 한한한한\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
        );
        let snap = build_attack_surface_snapshot(&state);
        assert!(snap.endpoints.iter().any(|e| e.canonical_path == "/api/profile"));
        // Subsequent cached/rebuilt calls must continue to succeed cleanly.
        let snap2 = build_attack_surface_snapshot_cached(&state);
        assert!(snap2.endpoints.iter().any(|e| e.canonical_path == "/api/profile"));
    }

    #[test]
    fn jwt_path_segments_canonicalize_to_token_and_collapse_endpoints() {
        let jwt1 = make_jwt(r#"{"sub":"alice","role":"user"}"#);
        let jwt2 = make_jwt(r#"{"sub":"bob","role":"admin"}"#);
        let (canon1, vals1) = canonicalize_path(&format!("/api/v1/verify/{}/confirm", jwt1), false);
        let (canon2, vals2) = canonicalize_path(&format!("/api/v1/verify/{}/confirm", jwt2), false);
        assert_eq!(canon1, "/api/v1/verify/{token}/confirm");
        assert_eq!(canon2, "/api/v1/verify/{token}/confirm");
        assert_eq!(vals1, vec![jwt1.clone()]);
        assert_eq!(vals2, vec![jwt2.clone()]);

        let state = make_surface_test_state();
        push_http(
            &state,
            410,
            "auth.test",
            true,
            &format!("GET /api/v1/verify/{}/confirm HTTP/1.1\r\nHost: auth.test\r\n\r\n", jwt1),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"verified\":true}",
        );
        push_http(
            &state,
            411,
            "auth.test",
            true,
            &format!("GET /api/v1/verify/{}/confirm HTTP/1.1\r\nHost: auth.test\r\n\r\n", jwt2),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"verified\":true}",
        );
        let snap = build_attack_surface_snapshot(&state);
        let matches: Vec<_> = snap
            .endpoints
            .iter()
            .filter(|e| e.host == "auth.test" && e.method == "GET")
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].canonical_path, "/api/v1/verify/{token}/confirm");
        assert_eq!(matches[0].request_count, 2);
        let tok_param = matches[0]
            .params
            .iter()
            .find(|p| p.location == "path" && p.inferred_type == "jwt")
            .expect("jwt path param");
        assert!(tok_param.sensitive);
        assert!(!tok_param.samples.iter().any(|s| s == &jwt1 || s == &jwt2));
    }
}
