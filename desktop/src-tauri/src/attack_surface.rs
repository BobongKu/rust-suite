use super::*;
use rustsuite_core::core::param::Type as CoreParamType;
use rustsuite_core::target::link_finder::LinkFinder;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const MAX_SAMPLES_PER_PARAM: usize = 4;
const MAX_PATH_SAMPLES: usize = 6;
const MAX_PATH_PARAM_SAMPLES: usize = 8;
const MAX_SAMPLE_VALUE_CHARS: usize = 96;
const MAX_RESPONSE_FIELDS: usize = 36;
const MAX_REQ_BODY_INSPECT_BYTES: usize = 64 * 1024;
const MAX_RESP_BODY_INSPECT_BYTES: usize = 128 * 1024;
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
    #[serde(default = "default_medium_str")]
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

fn default_medium_str() -> String {
    "medium".to_string()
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
    tcp_len: usize,
    scope_sig: u64,
    surface_version: u64,
}

pub struct AttackSurfaceManager {
    annotations: RwLock<HashMap<String, SurfaceAnnotationDto>>,
    principal_labels: RwLock<HashMap<String, String>>,
    pinned_paths: RwLock<HashSet<String>>,
    snapshot_cache: RwLock<Option<(SnapshotCacheKey, Arc<AttackSurfaceSnapshotDto>)>>,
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

// ---- Wire DTOs (Shared by Visual UI & AI MCP) ----

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceRiskSignalDto {
    pub tag: String,
    pub severity: String, // "high" | "medium" | "low" | "info"
    pub reason: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceParamSchemaDto {
    pub name: String,
    pub location: String, // "path" | "query" | "json" | "body" | "header" | "cookie" | "multipart" | "graphql" | "mqtt" | "protobuf"
    pub inferred_type: String,
    pub samples: Vec<String>,
    pub sensitive: bool,
    pub risk_hints: Vec<String>,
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
    pub risk_score: u32,
    pub risk_level: String, // "high" | "medium" | "low" | "info"
    pub risk_signals: Vec<SurfaceRiskSignalDto>,
    pub params: Vec<SurfaceParamSchemaDto>,
    pub response_fields: Vec<String>,
    pub principal_ids: Vec<String>,
    pub auth_cells: Vec<SurfacePrincipalCellDto>,
    pub auth_anomaly: Option<String>,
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
pub struct SurfaceAuthAnomalyDto {
    pub endpoint_id: String,
    pub host: String,
    pub method: String,
    pub canonical_path: String,
    pub reason: String,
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
    pub high_risk_count: usize,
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
    pub auth_anomalies: Vec<SurfaceAuthAnomalyDto>,
    pub risk_tag_counts: BTreeMap<String, usize>,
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
    pub risk_level: String,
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
    pub incoming_flows: Vec<SurfaceDataFlowDto>,
    pub outgoing_flows: Vec<SurfaceDataFlowDto>,
    pub related_endpoints: Vec<SurfaceRelatedEndpointDto>,
    pub sample_previews: Vec<SurfaceSamplePreviewDto>,
    pub suggested_tests: Vec<String>,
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

// ---- Deterministic Normalization & Classification Helpers ----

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
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", prefix)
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

fn is_opaque_token(seg: &str) -> bool {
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
    // Avoid collapsing readable hyphenated English slugs like "how-to-reset-your-password-now"
    let hyphen_count = seg.bytes().filter(|&b| b == b'-').count();
    if hyphen_count >= 3 && !has_digit {
        return false;
    }
    shannon_entropy(seg.as_bytes()) >= 3.6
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
    }
    drop(inc);
    let exc = scope.exclude().read().unwrap();
    exc.len().hash(&mut h);
    for r in exc.iter() {
        r.enabled.hash(&mut h);
        r.prefix.hash(&mut h);
    }
    h.finish()
}

fn is_static_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let last = lower.rsplit('/').next().unwrap_or("");
    let Some(ext) = last.rsplit('.').next() else {
        return false;
    };
    if !last.contains('.') {
        return false;
    }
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

pub fn canonicalize_path(raw_path: &str, pinned: bool) -> (String, Vec<String>) {
    let stripped = raw_path
        .split('?')
        .next()
        .unwrap_or("/")
        .split('#')
        .next()
        .unwrap_or("/");
    let clean = if stripped.is_empty() {
        "/"
    } else {
        stripped
    };
    if pinned || clean == "/" {
        return (clean.to_string(), Vec::new());
    }

    let trailing_slash = clean.len() > 1 && clean.ends_with('/');
    let mut out_segs: Vec<String> = Vec::new();
    let mut extracted: Vec<String> = Vec::new();

    for seg in clean.split('/').filter(|s| !s.is_empty()) {
        if is_uuid(seg) {
            out_segs.push("{uuid}".to_string());
            extracted.push(seg.to_string());
        } else if seg.bytes().all(|b| b.is_ascii_digit()) && !seg.is_empty() && seg.len() <= 20 {
            out_segs.push("{int}".to_string());
            extracted.push(seg.to_string());
        } else if is_iso_date(seg) {
            out_segs.push("{date}".to_string());
            extracted.push(seg.to_string());
        } else if is_hex_id(seg) {
            out_segs.push("{hex_id}".to_string());
            extracted.push(seg.to_string());
        } else if seg.contains('@') && seg.contains('.') && !seg.starts_with('@') {
            out_segs.push("{email}".to_string());
            extracted.push(seg.to_string());
        } else if is_opaque_token(seg) {
            out_segs.push("{token}".to_string());
            extracted.push(seg.to_string());
        } else {
            out_segs.push(seg.to_string());
        }
    }

    let mut canonical = format!("/{}", out_segs.join("/"));
    if trailing_slash && canonical != "/" && !canonical.ends_with('}') {
        // Keep normalized paths without spurious trailing slash differences unless root
        // (normalize /api/users/ -> /api/users)
    }
    if canonical.is_empty() {
        canonical = "/".to_string();
    }
    (canonical, extracted)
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

fn looks_like_jwt(val: &str) -> bool {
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
    let payload_b64 = jwt.trim().split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .ok()?;
    serde_json::from_slice::<serde_json::Value>(&decoded).ok()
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
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ws://") || lower.starts_with("wss://") {
        return "url";
    }
    if is_iso_date(t) {
        return "date";
    }
    if t.contains('@') && t.contains('.') && !t.contains(' ') && t.len() <= 120 {
        return "email";
    }
    if t.len() >= 32
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_')
        && shannon_entropy(t.as_bytes()) >= 4.2
    {
        return "encrypted";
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

fn param_risk_hints(name: &str, inferred_type: &str, location: &str) -> Vec<String> {
    let l = name.to_ascii_lowercase();
    let mut hints = Vec::new();
    if location == "path"
        || l == "id"
        || l.ends_with("_id")
        || l.ends_with("id")
        || l.contains("userid")
        || l.contains("user_id")
        || l.contains("account")
        || l.contains("order")
        || l.contains("owner")
        || l.contains("member")
        || l.contains("org")
        || l.contains("tenant")
        || l.contains("invoice")
        || l == "uid"
    {
        if matches!(inferred_type, "int" | "uuid" | "string") {
            hints.push("IDOR".to_string());
        }
    }
    if inferred_type == "url"
        || l.contains("url")
        || l.contains("uri")
        || l.contains("redirect")
        || l.contains("callback")
        || l.contains("webhook")
        || l.contains("return")
        || l == "next"
        || l == "dest"
        || l == "target"
        || l.contains("proxy")
        || l.contains("host")
    {
        hints.push("SSRF/Redirect".to_string());
    }
    if location == "multipart"
        || inferred_type == "file"
        || l.contains("file")
        || l.contains("path")
        || l.contains("dir")
        || l.contains("template")
        || l.contains("download")
        || l.contains("upload")
        || l.contains("attachment")
    {
        hints.push("File/Path".to_string());
    }
    if l.contains("role")
        || l.contains("admin")
        || l.contains("perm")
        || l.contains("balance")
        || l.contains("price")
        || l.contains("amount")
        || l.contains("credit")
        || l.contains("tier")
        || l.contains("plan")
        || l.contains("verified")
        || l.contains("status")
        || l.contains("discount")
    {
        hints.push("MassAssign/Logic".to_string());
    }
    if l == "q"
        || l.contains("query")
        || l.contains("search")
        || l.contains("filter")
        || l.contains("sort")
        || l.contains("order_by")
        || l.contains("orderby")
        || l.contains("cmd")
        || l.contains("exec")
        || l.contains("eval")
        || l.contains("sql")
        || l.contains("expr")
    {
        hints.push("Injection".to_string());
    }
    if inferred_type == "encrypted" || l.contains("cipher") || l.contains("enc") || l.contains("payload") {
        hints.push("Encrypted".to_string());
    }
    hints
}

fn flatten_json_value(
    prefix: &str,
    val: &serde_json::Value,
    depth: usize,
    out: &mut Vec<(String, String, String)>, // (path, inferred_type, sample)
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
                match v {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        flatten_json_value(&next, v, depth + 1, out);
                    }
                    _ => flatten_json_value(&next, v, depth + 1, out),
                }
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
                out.push((prefix.to_string(), t, clip_utf8(s, MAX_SAMPLE_VALUE_CHARS)));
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

fn parse_graphql_operation(body_text: &str) -> Option<(String, String)> {
    let v = serde_json::from_str::<serde_json::Value>(body_text.trim()).ok()?;
    let query = v.get("query").and_then(|q| q.as_str())?;
    let q_trim = query.trim();
    if q_trim.is_empty() {
        return None;
    }
    let op_kind = if q_trim.starts_with("mutation") {
        "mutation"
    } else if q_trim.starts_with("subscription") {
        "subscription"
    } else {
        "query"
    };
    if let Some(op_name) = v
        .get("operationName")
        .and_then(|o| o.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some((op_kind.to_string(), op_name.to_string()));
    }
    static GQL_OP_RE: OnceLock<Regex> = OnceLock::new();
    let re = GQL_OP_RE
        .get_or_init(|| Regex::new(r"^\s*(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    if let Some(cap) = re.captures(q_trim) {
        return Some((op_kind.to_string(), cap[1].to_string()));
    }
    static GQL_FIELD_RE: OnceLock<Regex> = OnceLock::new();
    let fre = GQL_FIELD_RE
        .get_or_init(|| Regex::new(r"\{\s*([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    if let Some(cap) = fre.captures(q_trim) {
        return Some((op_kind.to_string(), cap[1].to_string()));
    }
    Some((op_kind.to_string(), "anonymous".to_string()))
}

// ---- Principal (Auth Identity) Fingerprinting ----

#[derive(Clone, Debug)]
struct DetectedPrincipal {
    id: String,
    auto_label: String,
    auth_kind: String,
    claims_summary: Option<String>,
}

fn is_session_cookie_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [
        "session",
        "sess",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "asp.net_sessionid",
        "connect.sid",
        "auth",
        "token",
        "jwt",
        "access_token",
        "id_token",
        "laravel_session",
        "rack.session",
        "django",
        "csrftoken",
        "_session",
        "logged_in",
        "user_session",
    ]
    .iter()
    .any(|k| l.contains(k))
}

fn detect_http_principal(req: &HttpMessage) -> DetectedPrincipal {
    // 1. Authorization header (JWT / Bearer / Basic / API Key)
    if let Some(auth_val) = req.header("Authorization") {
        let trimmed = auth_val.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("bearer ") {
            let token = trimmed[7..].trim();
            if let Some(claims) = decode_jwt_payload(token) {
                let sub = claims
                    .get("sub")
                    .or_else(|| claims.get("email"))
                    .or_else(|| claims.get("username"))
                    .or_else(|| claims.get("user"))
                    .or_else(|| claims.get("preferred_username"))
                    .and_then(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .or_else(|| v.as_i64().map(|n| n.to_string()))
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
                let key = format!("jwt|{}|{}", sub, role.as_deref().unwrap_or(""));
                let auto_label = match &role {
                    Some(r) => format!("JWT: {} ({})", clip_utf8(&sub, 22), clip_utf8(r, 18)),
                    None => format!("JWT: {}", clip_utf8(&sub, 28)),
                };
                let mut claim_bits = Vec::new();
                for k in ["sub", "email", "username", "role", "roles", "scope", "iss", "aud"] {
                    if let Some(v) = claims.get(k) {
                        let rendered = match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        claim_bits.push(format!("{}={}", k, clip_utf8(&rendered, 24)));
                    }
                }
                return DetectedPrincipal {
                    id: stable_hash_id("prin", &key),
                    auto_label,
                    auth_kind: "jwt".to_string(),
                    claims_summary: if claim_bits.is_empty() {
                        None
                    } else {
                        Some(claim_bits.join(", "))
                    },
                };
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

    // 2. Explicit API Key headers
    for hdr in ["X-API-Key", "X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token"] {
        if let Some(val) = req.header(hdr) {
            let t = val.trim();
            if !t.is_empty() {
                if let Some(claims) = decode_jwt_payload(t) {
                    let sub = claims
                        .get("sub")
                        .and_then(|v| v.as_str())
                        .unwrap_or("token");
                    return DetectedPrincipal {
                        id: stable_hash_id("prin", &format!("jwt_hdr|{}|{}", hdr, sub)),
                        auto_label: format!("JWT: {}", clip_utf8(sub, 24)),
                        auth_kind: "jwt".to_string(),
                        claims_summary: Some(format!("header={}", hdr)),
                    };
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

    // 3. Session Cookie fingerprint
    if let Some(cookie_hdr) = req.header("Cookie") {
        let mut session_pairs: Vec<(String, String)> = Vec::new();
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let name = k.trim();
                let val = v.trim();
                if !name.is_empty() && !val.is_empty() && is_session_cookie_name(name) {
                    // If cookie itself holds a JWT, decode it!
                    if let Some(claims) = decode_jwt_payload(val) {
                        let sub = claims
                            .get("sub")
                            .or_else(|| claims.get("email"))
                            .or_else(|| claims.get("username"))
                            .and_then(|v| v.as_str())
                            .unwrap_or(name);
                        let role = claims.get("role").and_then(|v| v.as_str());
                        let auto_label = match role {
                            Some(r) => format!("Cookie JWT: {} ({})", clip_utf8(sub, 18), clip_utf8(r, 14)),
                            None => format!("Cookie JWT: {}", clip_utf8(sub, 22)),
                        };
                        return DetectedPrincipal {
                            id: stable_hash_id("prin", &format!("cookie_jwt|{}|{}", sub, role.unwrap_or(""))),
                            auto_label,
                            auth_kind: "jwt".to_string(),
                            claims_summary: Some(format!("cookie={}, sub={}", name, sub)),
                        };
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

// ---- Passive Hidden Route Extractor (HTML via Core LinkFinder + JS/OpenAPI Routes) ----

fn extract_js_and_api_routes(base_url: &str, body: &str, mime: &str, path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let slice = if body.len() > MAX_PASSIVE_SCAN_BYTES {
        let mut end = MAX_PASSIVE_SCAN_BYTES;
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        &body[..end]
    } else {
        body
    };

    let base = match tauri::Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return out,
    };

    // 1. HTML responses: reuse open-source core LinkFinder directly!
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

    // 2. OpenAPI / Swagger JSON specs ("paths": { "/api/...": { ... } })
    if (lower_mime.contains("json") || path.to_ascii_lowercase().contains("openapi") || path.to_ascii_lowercase().contains("swagger"))
        && slice.contains("\"paths\"")
    {
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(slice) {
            if let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) {
                for (route, _) in paths {
                    if route.starts_with('/') {
                        if let Some(abs) = LinkFinder::resolve(&base, route) {
                            if seen.insert(abs.clone()) {
                                out.push(abs);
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

    // 3. JavaScript / HTML inline scripts: scan for API-like relative paths and explicit fetch/axios/graphql routes
    let lower_path = path.to_ascii_lowercase();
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
            // Normalize JS template literal expressions like `${id}` -> `1` placeholder or `{id}`
            let cleaned = normalize_template_literal_route(candidate);
            if cleaned.len() < 3 || cleaned.contains("//") || cleaned.contains("..") {
                continue;
            }
            if let Some(abs) = LinkFinder::resolve(&base, &cleaned) {
                if seen.insert(abs.clone()) {
                    out.push(abs);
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
    let s = re.replace_all(raw, "00000000-0000-0000-0000-000000000000");
    // Express/Vue/React style `:id` -> UUID placeholder so canonicalizer turns it into dynamic param
    static COLON_RE: OnceLock<Regex> = OnceLock::new();
    let cre = COLON_RE.get_or_init(|| Regex::new(r"/:([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    cre.replace_all(&s, "/00000000-0000-0000-0000-000000000000")
        .into_owned()
}

// ---- Passive Technology Fingerprinting ----

fn detect_technologies(resp: &HttpMessage, path: &str, body_preview: &str, out: &mut BTreeSet<String>) {
    if let Some(server) = resp.header("Server") {
        let s = server.trim();
        if !s.is_empty() && s.len() <= 48 {
            out.insert(format!("Server: {}", s));
        }
    }
    if let Some(xpb) = resp.header("X-Powered-By") {
        let s = xpb.trim();
        if !s.is_empty() && s.len() <= 48 {
            out.insert(s.to_string());
        }
    }
    if resp.has_header("CF-RAY") {
        out.insert("Cloudflare".to_string());
    }
    if resp.has_header("X-Amzn-RequestId") || resp.has_header("X-Amz-Cf-Id") {
        out.insert("AWS".to_string());
    }
    if resp.has_header("X-Vercel-Id") {
        out.insert("Vercel".to_string());
    }
    if resp.has_header("X-Nextjs-Cache") || path.starts_with("/_next/") {
        out.insert("Next.js".to_string());
    }
    if path.to_ascii_lowercase().contains("graphql") {
        out.insert("GraphQL".to_string());
    }
    for sc in resp.headers("Set-Cookie") {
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

fn classify_flow_field(name: &str, value: &str) -> Option<&'static str> {
    if looks_like_jwt(value) {
        return Some("jwt");
    }
    let l = name.to_ascii_lowercase();
    if l.contains("csrf") || l.contains("xsrf") || l == "nonce" {
        return Some("csrf");
    }
    if l.contains("token") || l.contains("secret") || l.contains("ticket") || l.contains("apikey") || l == "code" {
        return Some("token");
    }
    if l == "id"
        || l.ends_with("_id")
        || l.ends_with("id")
        || l.contains("order")
        || l.contains("invoice")
        || l.contains("account")
        || l.contains("user")
    {
        if value.len() >= 3 && !matches!(value, "0" | "1" | "true" | "false" | "null") {
            return Some("entity_id");
        }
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
    risk_hints: BTreeSet<String>,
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
    params: BTreeMap<(String, String), ParamAccum>, // (location, name)
    response_fields: BTreeSet<String>,
    principal_cells: BTreeMap<String, PrincipalCellAccum>,
    sample_entry_ids: Vec<u64>,
    sample_tcp_packet_ids: Vec<u64>,
    sample_ws_frame_ids: Vec<u64>,
    codec_algorithm: Option<String>,
    sets_auth_cookie: bool,
    mints_jwt: bool,
    has_csrf_header_or_token: bool,
    cookie_auth_used: bool,
    cors_misconfig_evidence: Option<String>,
    sensitive_leak_evidence: Option<String>,
    server_error_evidence: Option<String>,
    encrypted_body_evidence: Option<String>,
    has_multipart_upload: bool,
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
            has_csrf_header_or_token: false,
            cookie_auth_used: false,
            cors_misconfig_evidence: None,
            sensitive_leak_evidence: None,
            server_error_evidence: None,
            encrypted_body_evidence: None,
            has_multipart_upload: false,
            last_seen: String::new(),
        }
    }

    fn record_param(&mut self, location: &str, name: &str, inferred_type: &str, sample: &str) {
        let name_clean = name.trim();
        if name_clean.is_empty() || name_clean.len() > 80 {
            return;
        }
        let key = (location.to_string(), name_clean.to_string());
        let sensitive = param_name_sensitive(name_clean);
        let hints = param_risk_hints(name_clean, inferred_type, location);
        let display_sample = if sensitive && sample.len() > 8 {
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
            risk_hints: BTreeSet::new(),
        });
        if entry.inferred_type == "string" && inferred_type != "string" {
            entry.inferred_type = inferred_type.to_string();
        }
        for h in hints {
            entry.risk_hints.insert(h);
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

fn detect_sensitive_leak(body: &str) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let sample = if body.len() > 65_536 {
        let mut end = 65_536;
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        &body[..end]
    } else {
        body
    };
    for (needle, label) in [
        ("-----BEGIN RSA PRIVATE KEY-----", "RSA private key in response"),
        ("-----BEGIN PRIVATE KEY-----", "Private key in response"),
        ("AKIA", "Possible AWS Access Key prefix (AKIA)"),
        ("Traceback (most recent call last):", "Python stack trace exposed"),
        ("java.lang.NullPointerException", "Java stack trace exposed"),
        ("SQLSTATE[", "SQL error / SQLSTATE exposed"),
        ("You have an error in your SQL syntax", "MySQL syntax error exposed"),
        ("ORA-009", "Oracle SQL error exposed"),
        ("PostgreSQL query failed", "PostgreSQL error exposed"),
        ("Fatal error: Uncaught", "PHP uncaught exception trace"),
    ] {
        if sample.contains(needle) {
            if needle == "AKIA" {
                static AWS_RE: OnceLock<Regex> = OnceLock::new();
                let re = AWS_RE.get_or_init(|| Regex::new(r"AKIA[0-9A-Z]{16}").unwrap());
                if !re.is_match(sample) {
                    continue;
                }
            }
            return Some(label.to_string());
        }
    }
    None
}

fn classify_endpoint_category(acc: &EndpointAccum) -> (String, bool) {
    if matches!(acc.protocol.as_str(), "ws" | "grpc" | "mqtt" | "tcp") {
        return ("realtime".to_string(), false);
    }
    let lower_path = acc.canonical_path.to_ascii_lowercase();
    let is_static = is_static_extension(&lower_path)
        || acc.mime_types.iter().all(|m| {
            let l = m.to_ascii_lowercase();
            !acc.mime_types.is_empty()
                && (l == "css" || l == "images" || l == "script" || l == "font")
                && !acc.method.eq_ignore_ascii_case("POST")
                && !acc.method.eq_ignore_ascii_case("PUT")
                && !acc.method.eq_ignore_ascii_case("DELETE")
                && !acc.method.eq_ignore_ascii_case("PATCH")
        });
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

fn evaluate_risk_signals(
    acc: &EndpointAccum,
    category: &str,
    is_static: bool,
    is_mutating: bool,
    auth_anomaly: &Option<String>,
) -> (u32, String, Vec<SurfaceRiskSignalDto>) {
    let mut signals: Vec<SurfaceRiskSignalDto> = Vec::new();
    if is_static && acc.observed {
        return (0, "info".to_string(), signals);
    }

    let lower_path = acc.canonical_path.to_ascii_lowercase();

    // 1. Auth anomaly (Broken Access Control hint)
    if let Some(ref anom) = auth_anomaly {
        signals.push(SurfaceRiskSignalDto {
            tag: "BROKEN_ACCESS_HINT".to_string(),
            severity: "high".to_string(),
            reason: "Endpoint returned success across mismatched authorization contexts".to_string(),
            evidence: anom.clone(),
        });
    }

    // 2. Sensitive Leak
    if let Some(ref leak) = acc.sensitive_leak_evidence {
        signals.push(SurfaceRiskSignalDto {
            tag: "SENSITIVE_LEAK".to_string(),
            severity: "high".to_string(),
            reason: "Response exposed sensitive error, stack trace, or key material".to_string(),
            evidence: leak.clone(),
        });
    }

    // 3. IDOR Candidate
    let has_path_id = acc.canonical_path.contains("{int}")
        || acc.canonical_path.contains("{uuid}")
        || acc.canonical_path.contains("{hex_id}");
    let idor_params: Vec<&str> = acc
        .params
        .values()
        .filter(|p| p.risk_hints.contains("IDOR"))
        .map(|p| p.name.as_str())
        .collect();
    if has_path_id || !idor_params.is_empty() {
        let numeric_sequential = acc.canonical_path.contains("{int}")
            || acc.path_param_samples.iter().filter(|s| s.parse::<i64>().is_ok()).count() >= 2;
        let sev = if numeric_sequential || (has_path_id && is_mutating) {
            "high"
        } else {
            "medium"
        };
        let ev = if !acc.path_param_samples.is_empty() {
            format!("path IDs observed: {}", acc.path_param_samples.iter().take(4).cloned().collect::<Vec<_>>().join(", "))
        } else {
            format!("identifier params: {}", idor_params.into_iter().take(4).collect::<Vec<_>>().join(", "))
        };
        signals.push(SurfaceRiskSignalDto {
            tag: "IDOR_CANDIDATE".to_string(),
            severity: sev.to_string(),
            reason: "Object identifier in path or parameters is a BOLA/IDOR candidate".to_string(),
            evidence: ev,
        });
    }

    // 4. Admin / Internal Surface
    if category == "admin" {
        signals.push(SurfaceRiskSignalDto {
            tag: "ADMIN_SURFACE".to_string(),
            severity: "high".to_string(),
            reason: "Administrative, internal, or diagnostic endpoint path".to_string(),
            evidence: acc.canonical_path.clone(),
        });
    }

    // 5. Auth Sensitive
    if category == "auth" {
        signals.push(SurfaceRiskSignalDto {
            tag: "AUTH_SENSITIVE".to_string(),
            severity: "medium".to_string(),
            reason: "Authentication, session minting, or credential management flow".to_string(),
            evidence: if acc.mints_jwt {
                "Response issues JWT token".to_string()
            } else if acc.sets_auth_cookie {
                "Response sets session cookie".to_string()
            } else {
                acc.canonical_path.clone()
            },
        });
    }

    // 6. SSRF / Open Redirect
    let ssrf_params: Vec<&str> = acc
        .params
        .values()
        .filter(|p| p.risk_hints.contains("SSRF/Redirect"))
        .map(|p| p.name.as_str())
        .collect();
    if !ssrf_params.is_empty() {
        signals.push(SurfaceRiskSignalDto {
            tag: "SSRF_REDIRECT".to_string(),
            severity: "high".to_string(),
            reason: "URL or redirect target parameter may allow SSRF or open redirect".to_string(),
            evidence: format!("params: {}", ssrf_params.into_iter().take(4).collect::<Vec<_>>().join(", ")),
        });
    }

    // 7. File Operation / Upload / Path Traversal
    let file_params: Vec<&str> = acc
        .params
        .values()
        .filter(|p| p.risk_hints.contains("File/Path"))
        .map(|p| p.name.as_str())
        .collect();
    if acc.has_multipart_upload || !file_params.is_empty() {
        signals.push(SurfaceRiskSignalDto {
            tag: "FILE_OP".to_string(),
            severity: if acc.has_multipart_upload { "high" } else { "medium" }.to_string(),
            reason: "File upload, download, or path parameter is a traversal/upload sink".to_string(),
            evidence: if acc.has_multipart_upload {
                "multipart/form-data upload".to_string()
            } else {
                format!("params: {}", file_params.into_iter().take(4).collect::<Vec<_>>().join(", "))
            },
        });
    }

    // 8. Mass Assignment / Business Logic
    let priv_fields: Vec<String> = acc
        .params
        .values()
        .filter(|p| p.risk_hints.contains("MassAssign/Logic"))
        .map(|p| p.name.clone())
        .chain(acc.response_fields.iter().filter(|f| {
            let l = f.to_ascii_lowercase();
            l.contains("role") || l.contains("admin") || l.contains("balance") || l.contains("verified") || l.contains("tier")
        }).cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if is_mutating && !priv_fields.is_empty() {
        signals.push(SurfaceRiskSignalDto {
            tag: "MASS_ASSIGNMENT".to_string(),
            severity: "high".to_string(),
            reason: "Mutating endpoint touches privilege, role, pricing, or state fields".to_string(),
            evidence: format!("fields: {}", priv_fields.into_iter().take(5).collect::<Vec<_>>().join(", ")),
        });
    }

    // 9. Race Condition Candidate
    if is_mutating
        && [
            "transfer", "pay", "checkout", "coupon", "redeem", "claim", "withdraw", "refund",
            "vote", "apply", "bonus", "credit", "purchase", "order", "register", "invite",
        ]
        .iter()
        .any(|k| lower_path.contains(k))
    {
        signals.push(SurfaceRiskSignalDto {
            tag: "RACE_CANDIDATE".to_string(),
            severity: "medium".to_string(),
            reason: "State-changing financial, quota, or one-time action suitable for race testing".to_string(),
            evidence: format!("{} {}", acc.method, acc.canonical_path),
        });
    }

    // 10. Injection Sink
    let inj_params: Vec<&str> = acc
        .params
        .values()
        .filter(|p| p.risk_hints.contains("Injection"))
        .map(|p| p.name.as_str())
        .collect();
    if !inj_params.is_empty() || acc.server_error_evidence.is_some() {
        let sev = if acc.server_error_evidence.is_some() { "high" } else { "medium" };
        let ev = acc
            .server_error_evidence
            .clone()
            .unwrap_or_else(|| format!("params: {}", inj_params.into_iter().take(4).collect::<Vec<_>>().join(", ")));
        signals.push(SurfaceRiskSignalDto {
            tag: "INJECTION_SINK".to_string(),
            severity: sev.to_string(),
            reason: "Query/filter/command parameter or 5xx error signals injection surface".to_string(),
            evidence: ev,
        });
    }

    // 11. Encrypted Payload / Custom Binary Codec
    if let Some(ref enc) = acc.encrypted_body_evidence {
        signals.push(SurfaceRiskSignalDto {
            tag: "ENCRYPTED_PAYLOAD".to_string(),
            severity: "medium".to_string(),
            reason: "Encrypted or custom-framed payload detected".to_string(),
            evidence: enc.clone(),
        });
    }

    // 12. CSRF Candidate
    if acc.protocol == "http" && is_mutating && acc.cookie_auth_used && !acc.has_csrf_header_or_token {
        signals.push(SurfaceRiskSignalDto {
            tag: "CSRF_CANDIDATE".to_string(),
            severity: "medium".to_string(),
            reason: "Cookie-authenticated mutating request without anti-CSRF header or token".to_string(),
            evidence: format!("{} {} (Cookie auth)", acc.method, acc.canonical_path),
        });
    }

    // 13. CORS Misconfiguration
    if let Some(ref cors) = acc.cors_misconfig_evidence {
        signals.push(SurfaceRiskSignalDto {
            tag: "CORS_MISCONFIG".to_string(),
            severity: "medium".to_string(),
            reason: "Permissive CORS policy may expose cross-origin responses".to_string(),
            evidence: cors.clone(),
        });
    }

    // 14. Unvisited Passive Discovery
    if !acc.observed {
        signals.push(SurfaceRiskSignalDto {
            tag: "UNVISITED_DISCOVERED".to_string(),
            severity: "low".to_string(),
            reason: "Endpoint referenced in HTML/JS/OpenAPI but not yet requested".to_string(),
            evidence: acc
                .discovered_from
                .iter()
                .next()
                .cloned()
                .unwrap_or_else(|| "passive discovery".to_string()),
        });
    }

    // 15. Unencrypted Transport
    if !acc.secure && (category == "auth" || acc.cookie_auth_used || acc.protocol == "tcp" || acc.protocol == "mqtt") {
        signals.push(SurfaceRiskSignalDto {
            tag: "UNENCRYPTED_TRANSPORT".to_string(),
            severity: "low".to_string(),
            reason: "Cleartext transport without TLS".to_string(),
            evidence: format!("{}:{}", acc.host, acc.port),
        });
    }

    // Deterministic priority score (0..100)
    let mut score: u32 = 0;
    for s in &signals {
        score += match s.severity.as_str() {
            "high" => 32,
            "medium" => 16,
            "low" => 8,
            _ => 3,
        };
    }
    if is_mutating {
        score += 6;
    }
    if !acc.params.is_empty() {
        score += 4;
    }
    score = score.min(100);

    let level = if signals.iter().any(|s| s.severity == "high") || score >= 45 {
        "high"
    } else if signals.iter().any(|s| s.severity == "medium") || score >= 18 {
        "medium"
    } else if !signals.is_empty() {
        "low"
    } else {
        "info"
    };

    (score, level.to_string(), signals)
}

fn suggest_tests_for(ep: &SurfaceEndpointDto) -> Vec<String> {
    let mut out = Vec::new();
    let tags: HashSet<&str> = ep.risk_signals.iter().map(|s| s.tag.as_str()).collect();
    if tags.contains("IDOR_CANDIDATE") {
        out.push(format!(
            "BOLA/IDOR: Replay {} with another principal's session and swap identifier values ({}) to check object-level authorization.",
            ep.canonical_path,
            if ep.path_param_samples.is_empty() {
                "ID params".to_string()
            } else {
                ep.path_param_samples.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            }
        ));
    }
    if tags.contains("BROKEN_ACCESS_HINT") || tags.contains("ADMIN_SURFACE") {
        out.push("Access Control: Re-issue request without Authorization/Cookie headers and with a low-privilege account to verify enforcement.".to_string());
    }
    if tags.contains("MASS_ASSIGNMENT") {
        out.push("Mass Assignment: Add privileged/state fields (e.g., role, isAdmin, price, verified) into the request payload and verify server ignores them.".to_string());
    }
    if tags.contains("SSRF_REDIRECT") {
        out.push("SSRF / Redirect: Test URL parameters with Collaborator (OAST) callback domains and internal metadata/loopback targets.".to_string());
    }
    if tags.contains("FILE_OP") {
        out.push("File Handling: Test path traversal (../), polyglot MIME/extension bypass, and SVG/HTML stored XSS if files are served back.".to_string());
    }
    if tags.contains("RACE_CANDIDATE") {
        out.push("Race Condition: Send 10-20 synchronized concurrent requests (HTTP/2 single-packet / Repeater batch) to check double-spend or limit bypass.".to_string());
    }
    if tags.contains("CSRF_CANDIDATE") {
        out.push("CSRF: Verify Origin/Referer enforcement, SameSite cookie attributes, and whether cross-site form/fetch submission mutates state.".to_string());
    }
    if tags.contains("INJECTION_SINK") {
        out.push("Injection: Probe filter/query parameters with SQL, NoSQL, SSTI, and command syntax payloads and inspect status/timing diffs.".to_string());
    }
    if tags.contains("ENCRYPTED_PAYLOAD") {
        out.push("Crypto/Codec: Inspect payload in Decoder / TCP Codec to identify framing, IV reuse, ECB patterns, or missing integrity checks (HMAC/CRC).".to_string());
    }
    if tags.contains("UNVISITED_DISCOVERED") {
        out.push("Hidden Surface: Send an exploratory probe from Repeater (OPTIONS/GET/POST) to check if this passively discovered route is live and protected.".to_string());
    }
    if out.is_empty() && !ep.is_static {
        out.push("Baseline Check: Inspect parameter boundaries, unexpected HTTP methods, and error handling in Repeater.".to_string());
    }
    out
}

// ---- Core Snapshot Builder ----

pub fn build_attack_surface_snapshot(state: &AppState) -> AttackSurfaceSnapshotDto {
    (*build_attack_surface_snapshot_cached(state)).clone()
}

pub fn build_attack_surface_snapshot_cached(state: &AppState) -> Arc<AttackSurfaceSnapshotDto> {
    let deleted = state.deleted_ids.read().unwrap().clone();
    let (http_entries, http_total_len, last_http_id): (Vec<(u64, LogEntry)>, usize, u64) = {
        let idx = state.entry_index.lock().unwrap();
        let total = idx.len();
        let last_id = idx.last().map(|(id, _)| *id).unwrap_or(0);
        // Fast check before cloning entries
        let ws_len = state.ws_index.lock().unwrap().len();
        let tcp_len = crate::tcp_proxy::current_tcp_status(state).packet_count;
        let cache_key = SnapshotCacheKey {
            http_len: total,
            last_http_id: last_id,
            deleted_len: deleted.len(),
            ws_len,
            tcp_len,
            scope_sig: compute_scope_sig(state),
            surface_version: state.attack_surface.version(),
        };
        if let Some((ref cached_key, ref cached_snap)) =
            *state.attack_surface.snapshot_cache.read().unwrap()
        {
            if *cached_key == cache_key {
                return Arc::clone(cached_snap);
            }
        }
        let cloned = idx
            .iter()
            .filter(|(id, _)| !deleted.contains(id))
            .cloned()
            .collect();
        (cloned, total, last_id)
    };
    let ws_frames: Vec<(u64, WebSocketMessage)> = state.ws_index.lock().unwrap().clone();
    let tcp_packets = crate::tcp_proxy::list_tcp_history(state);
    let cache_key = SnapshotCacheKey {
        http_len: http_total_len,
        last_http_id,
        deleted_len: deleted.len(),
        ws_len: ws_frames.len(),
        tcp_len: tcp_packets.len(),
        scope_sig: compute_scope_sig(state),
        surface_version: state.attack_surface.version(),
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
    // value -> FlowProducer (most recent producer for that value)
    let mut flow_producers: HashMap<String, FlowProducer> = HashMap::new();
    let mut flow_edges: HashMap<(String, String, String, String), SurfaceDataFlowDto> = HashMap::new();
    let mut passive_discovered: Vec<(String, String, bool, String, String)> = Vec::new(); // (host, path, secure, source_url, origin_host)
    let mut scanned_response_hashes: HashSet<u64> = HashSet::new();

    // ---- Pass 1: Ingest HTTP Entries (chronological order for accurate Data Flow!) ----
    for (id, entry) in &http_entries {
        let svc = entry.service();
        let host_raw = svc.host().to_ascii_lowercase();
        let port = svc.port();
        let secure = svc.secure();
        let host = if (secure && port == 443) || (!secure && port == 80) || port <= 0 {
            host_raw.clone()
        } else {
            format!("{}:{}", host_raw, port)
        };
        let in_scope = scope_empty || scope.is_in_scope_entry(Some(entry));

        *host_secure.entry(host.clone()).or_insert(secure) |= secure;
        *host_in_scope.entry(host.clone()).or_insert(in_scope) |= in_scope;
        host_protocols
            .entry(host.clone())
            .or_default()
            .insert("http".to_string());

        let Some(req) = entry.request() else {
            continue;
        };
        let resp = entry.response();
        let method = req.method().to_ascii_uppercase();
        let raw_path = req.path();
        let query_str = req.query();
        let (req_body_bytes, _req_body_total) = bounded_body_slice(&req, MAX_REQ_BODY_INSPECT_BYTES);
        let req_body = String::from_utf8_lossy(req_body_bytes);

        // Check if GraphQL endpoint with operation name
        let gql_op = if raw_path.to_ascii_lowercase().contains("graphql") && method == "POST" {
            parse_graphql_operation(&req_body)
        } else {
            None
        };

        let pin_key = format!("{}|{}|{}", host, method, raw_path);
        let is_pinned = pinned_paths.contains(&pin_key) || pinned_paths.contains(&raw_path);
        let (mut canonical_path, path_vals) = canonicalize_path(&raw_path, is_pinned);
        if let Some((op_kind, op_name)) = &gql_op {
            canonical_path = format!("{}#{}:{}", canonical_path, op_kind, op_name);
        }

        let ep_id = stable_hash_id("ep", &format!("http|{}|{}|{}", host, method, canonical_path));
        let principal = detect_http_principal(&req);

        // Track principal metadata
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
        if acc.sample_entry_ids.len() < 8 {
            acc.sample_entry_ids.push(*id);
        }
        if acc.raw_paths_sample.len() < MAX_PATH_SAMPLES
            && !acc.raw_paths_sample.iter().any(|p| p == &raw_path)
        {
            acc.raw_paths_sample.push(raw_path.clone());
        }
        for pv in &path_vals {
            if acc.path_param_samples.len() < MAX_PATH_PARAM_SAMPLES
                && !acc.path_param_samples.iter().any(|s| s == pv)
            {
                acc.path_param_samples.push(pv.clone());
            }
            let ptype = infer_value_type(pv);
            acc.record_param("path", "path_id", ptype, pv);
        }

        // Principal cell tracking
        let status_code = resp.as_ref().map(|r| r.status_code()).unwrap_or(0);
        let resp_len = resp.as_ref().map(|r| r.length().max(0) as usize).unwrap_or(0);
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

        if principal.auth_kind == "cookie" {
            acc.cookie_auth_used = true;
        }
        if req.has_header("X-CSRF-Token")
            || req.has_header("X-XSRF-Token")
            || req.has_header("CSRF-Token")
            || req.has_header("Authorization")
        {
            acc.has_csrf_header_or_token = true;
        }

        // Extract request parameters via core HttpMessage::parameters()
        let content_type = req.content_type().to_ascii_lowercase();
        if content_type.contains("multipart/form-data") {
            acc.has_multipart_upload = true;
        }
        let mut consumer_values: Vec<(String, String, String)> = Vec::new(); // (field_name, sink_loc, raw_val)
        for pv in &path_vals {
            consumer_values.push(("path_id".to_string(), "path".to_string(), pv.clone()));
        }
        if let Some(auth_val) = req.header("Authorization") {
            let token = auth_val
                .trim()
                .strip_prefix("Bearer ")
                .or_else(|| auth_val.trim().strip_prefix("bearer "))
                .unwrap_or(auth_val.trim());
            if token.len() >= 8 {
                consumer_values.push(("Authorization".to_string(), "header".to_string(), token.to_string()));
            }
        }
        for csrf_hdr in ["X-CSRF-Token", "X-XSRF-Token", "CSRF-Token", "X-API-Key"] {
            if let Some(v) = req.header(csrf_hdr) {
                let t = v.trim();
                if t.len() >= 4 {
                    consumer_values.push((csrf_hdr.to_string(), "header".to_string(), t.to_string()));
                }
            }
        }

        let skip_static_get_params =
            method == "GET" && query_str.is_empty() && req_body_bytes.is_empty() && is_static_extension(&raw_path);
        if !skip_static_get_params {
        for p in req.parameters() {
            let loc = match p.r#type() {
                CoreParamType::Url => "query",
                CoreParamType::Body => "body",
                CoreParamType::Cookie => "cookie",
                CoreParamType::Multipart => "multipart",
                CoreParamType::Xml => "body",
                CoreParamType::Json => "json",
                CoreParamType::Header => "header",
            };
            let pname = p.name();
            let pval = p.value();
            if pname.to_ascii_lowercase().contains("csrf") || pname.to_ascii_lowercase().contains("xsrf") {
                acc.has_csrf_header_or_token = true;
            }
            if loc == "cookie" {
                if is_session_cookie_name(pname) {
                    acc.record_param("cookie", pname, infer_value_type(pval), pval);
                    if pval.len() >= 6 {
                        consumer_values.push((pname.to_string(), "cookie".to_string(), pval.to_string()));
                    }
                }
                continue;
            }
            let itype = if loc == "multipart" && pname.to_ascii_lowercase().contains("file") {
                "file"
            } else {
                infer_value_type(pval)
            };
            acc.record_param(loc, pname, itype, pval);
            if pval.len() >= 3 && pval.len() <= 512 {
                consumer_values.push((pname.to_string(), loc.to_string(), pval.to_string()));
            }
        }
        }

        // Deep recursive JSON request schema flattener
        let req_body_trim = req_body.trim();
        if (content_type.contains("json") || req_body_trim.starts_with('{') || req_body_trim.starts_with('['))
            && req_body_trim.len() <= 262_144
        {
            if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(req_body_trim) {
                let mut flat = Vec::new();
                if gql_op.is_some() {
                    if let Some(vars) = json_val.get("variables") {
                        flatten_json_value("", vars, 0, &mut flat);
                        for (k, t, s) in flat {
                            acc.record_param("graphql", &k, &t, &s);
                            if s.len() >= 3 {
                                consumer_values.push((k, "json".to_string(), s));
                            }
                        }
                    }
                } else {
                    flatten_json_value("", &json_val, 0, &mut flat);
                    for (k, t, s) in flat {
                        if k.to_ascii_lowercase().contains("csrf") {
                            acc.has_csrf_header_or_token = true;
                        }
                        acc.record_param("json", &k, &t, &s);
                        if s.len() >= 3 {
                            consumer_values.push((k, "json".to_string(), s));
                        }
                    }
                }
            }
        } else if !req_body_trim.is_empty()
            && !content_type.contains("multipart")
            && !content_type.contains("form-urlencoded")
            && req_body_trim.len() >= 40
            && shannon_entropy(req_body_trim.as_bytes()) >= 4.7
            && acc.encrypted_body_evidence.is_none()
        {
            acc.encrypted_body_evidence = Some(format!(
                "High-entropy request body ({} B, H={:.2})",
                req_body_trim.len(),
                shannon_entropy(req_body_trim.as_bytes())
            ));
        }

        // Also check JWT in query string (leak!)
        if !query_str.is_empty() && query_str.contains("eyJ") && acc.sensitive_leak_evidence.is_none() {
            acc.sensitive_leak_evidence = Some("JWT-like token transmitted in URL query string".to_string());
        }

        // Record Data Flow edges (Consumer matches earlier Producer!)
        let to_label = acc.label();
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
                            to_label: to_label.clone(),
                            field_name: if field_name == prod.field_name {
                                field_name.clone()
                            } else {
                                format!("{} -> {}", prod.field_name, field_name)
                            },
                            source_location: prod.source_location.clone(),
                            sink_location: sink_loc.clone(),
                            value_kind: prod.value_kind.clone(),
                            sample_redacted: if matches!(prod.value_kind.as_str(), "jwt" | "cookie" | "token" | "csrf") {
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

        // ---- Inspect Response (schema, leaks, CORS, tech, producers, passive links!) ----
        if let Some(ref resp_msg) = resp {
            if status_code > 0 {
                acc.statuses.insert(status_code);
                if status_code >= 500 && acc.server_error_evidence.is_none() {
                    acc.server_error_evidence = Some(format!("HTTP {} server error observed", status_code));
                }
            }
            let mime = resp_msg.mime_type();
            if !mime.is_empty() {
                acc.mime_types.insert(mime.clone());
            }
            acc.total_response_bytes += resp_len;
            acc.response_count += 1;

            // CORS check
            if let Some(acao) = resp_msg.header("Access-Control-Allow-Origin") {
                let acac = resp_msg
                    .header("Access-Control-Allow-Credentials")
                    .map(|v| v.trim().eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let acao_t = acao.trim();
                if (acao_t == "*" && (acac || principal.auth_kind != "anonymous"))
                    || (acac && req.header("Origin").is_some_and(|o| o.trim() == acao_t))
                {
                    acc.cors_misconfig_evidence = Some(format!(
                        "ACAO: {}, ACAC: {}",
                        acao_t,
                        if acac { "true" } else { "false" }
                    ));
                }
            }

            // Set-Cookie producers
            let from_label = acc.label();
            for sc in resp_msg.headers("Set-Cookie") {
                if let Some((kv, _)) = sc.split_once(';').or(Some((sc.as_str(), ""))) {
                    if let Some((cname, cval)) = kv.split_once('=') {
                        let cn = cname.trim();
                        let cv = cval.trim();
                        if is_session_cookie_name(cn) && cv.len() >= 6 {
                            acc.sets_auth_cookie = true;
                            if flow_producers.len() < MAX_FLOW_PRODUCERS {
                                flow_producers.insert(
                                    cv.to_string(),
                                    FlowProducer {
                                        endpoint_id: ep_id.clone(),
                                        endpoint_label: from_label.clone(),
                                        field_name: cn.to_string(),
                                        source_location: "set_cookie".to_string(),
                                        value_kind: if cn.to_ascii_lowercase().contains("csrf") {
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
            }

            let resp_ct = resp_msg.content_type().to_ascii_lowercase();
            let skip_body = is_skippable_binary_mime(&mime, &resp_ct);
            let (resp_body_bytes, resp_body_total) = if skip_body {
                (&[][..], 0)
            } else {
                bounded_body_slice(resp_msg, MAX_RESP_BODY_INSPECT_BYTES)
            };
            let resp_body = if resp_body_bytes.is_empty() {
                std::borrow::Cow::Borrowed("")
            } else {
                String::from_utf8_lossy(resp_body_bytes)
            };

            // Technology fingerprinting
            let tech_set = host_techs.entry(host.clone()).or_default();
            let preview_slice = if resp_body.len() > 4096 {
                let mut e = 4096;
                while e > 0 && !resp_body.is_char_boundary(e) {
                    e -= 1;
                }
                &resp_body[..e]
            } else {
                &resp_body
            };
            detect_technologies(resp_msg, &raw_path, preview_slice, tech_set);

            // Sensitive leak check (bounded text only)
            if !skip_body && acc.sensitive_leak_evidence.is_none() {
                if let Some(leak) = detect_sensitive_leak(&resp_body) {
                    acc.sensitive_leak_evidence = Some(leak);
                }
            }

            // Response JSON schema + Producer extraction (only when full JSON fits within inspect cap)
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
                            if flow_producers.len() < MAX_FLOW_PRODUCERS && !s.ends_with('…') {
                                flow_producers.insert(
                                    s,
                                    FlowProducer {
                                        endpoint_id: ep_id.clone(),
                                        endpoint_label: from_label.clone(),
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

            // Passive Hidden Route Discovery (cached per response signature across rebuilds!)
            if !skip_body && !resp_body.is_empty() && resp_body_total <= 1_500_000 {
                use std::hash::{Hash, Hasher};
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                host.hash(&mut hasher);
                raw_path.hash(&mut hasher);
                resp_body_total.hash(&mut hasher);
                resp_body_bytes[..resp_body_bytes.len().min(64)].hash(&mut hasher);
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
                            let base_url = format!("{}{}", svc.url(), raw_path);
                            let found =
                                extract_js_and_api_routes(&base_url, &resp_body, &mime, &raw_path);
                            let mut cache = state.attack_surface.passive_links_cache.write().unwrap();
                            if cache.len() >= MAX_PASSIVE_CACHE_ENTRIES {
                                cache.clear();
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
                            let l_host = match u.port() {
                                Some(p) if !((l_secure && p == 443) || (!l_secure && p == 80)) => {
                                    format!("{}:{}", lh.to_ascii_lowercase(), p)
                                }
                                _ => lh.to_ascii_lowercase(),
                            };
                            let l_path = u.path().to_string();
                            if l_host == host {
                                passive_discovered.push((
                                    l_host,
                                    l_path,
                                    l_secure,
                                    format!("{}{}", host, raw_path),
                                    host.clone(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- Pass 2: Merge Passively Discovered Unvisited Routes ----
    let observed_host_paths: HashSet<(String, String)> = endpoints
        .values()
        .filter(|e| e.protocol == "http" && e.observed)
        .map(|e| (e.host.clone(), e.canonical_path.clone()))
        .collect();

    for (d_host, d_path, d_secure, source_ref, _origin) in passive_discovered {
        if is_static_extension(&d_path) || d_path == "/" {
            continue;
        }
        let is_pinned = pinned_paths.contains(&d_path);
        let (canon, _) = canonicalize_path(&d_path, is_pinned);
        if observed_host_paths.contains(&(d_host.clone(), canon.clone())) {
            continue;
        }
        let ep_id = stable_hash_id("ep", &format!("http|{}|DISCOVERED|{}", d_host, canon));
        let in_scope = *host_in_scope.get(&d_host).unwrap_or(&true);
        let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
            EndpointAccum::new(
                ep_id,
                "http",
                &d_host,
                if d_secure { 443 } else { 80 },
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

    // ---- Pass 3: Ingest WebSocket Frames ----
    for (id, frame) in &ws_frames {
        let url_str = frame.url();
        let (host, port, secure, path) = if let Ok(u) = tauri::Url::parse(&url_str) {
            let h = u.host_str().unwrap_or("unknown").to_ascii_lowercase();
            let s = u.scheme() == "wss" || u.scheme() == "https" || frame.tls();
            let p = u.port().map(i32::from).unwrap_or(if s { 443 } else { 80 });
            let host_fmt = if (s && p == 443) || (!s && p == 80) {
                h
            } else {
                format!("{}:{}", h, p)
            };
            (host_fmt, p, s, u.path().to_string())
        } else {
            ("websocket".to_string(), 80, frame.tls(), "/".to_string())
        };
        let (canon, _) = canonicalize_path(&path, false);
        let ep_id = stable_hash_id("ep", &format!("ws|{}|WS|{}", host, canon));
        let in_scope = *host_in_scope.get(&host).unwrap_or(&scope_empty);
        *host_secure.entry(host.clone()).or_insert(secure) |= secure;
        *host_in_scope.entry(host.clone()).or_insert(in_scope) |= in_scope;
        host_protocols
            .entry(host.clone())
            .or_default()
            .insert("ws".to_string());

        let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
            EndpointAccum::new(ep_id, "ws", &host, port, secure, in_scope, "WS", &canon, true)
        });
        acc.request_count += 1;
        acc.total_response_bytes += frame.length().max(0) as usize;
        acc.response_count += 1;
        if acc.sample_ws_frame_ids.len() < 8 {
            acc.sample_ws_frame_ids.push(*id);
        }
        let txt = frame.text();
        if txt.trim().starts_with('{') {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(txt.trim()) {
                let mut flat = Vec::new();
                flatten_json_value("", &v, 0, &mut flat);
                for (k, t, s) in flat {
                    acc.record_param("json", &k, &t, &s);
                }
            }
        }
    }

    // ---- Pass 4: Ingest Non-HTTP TCP / gRPC / MQTT Packets ----
    for pkt in &tcp_packets {
        let target = if pkt.target.trim().is_empty() {
            pkt.listener_name.clone()
        } else {
            pkt.target.clone()
        };
        let (host, port) = match target.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), p.parse::<i32>().unwrap_or(0)),
            None => (target.to_ascii_lowercase(), 0),
        };
        let host_fmt = if port > 0 {
            format!("{}:{}", host, port)
        } else {
            host.clone()
        };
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

        let (method, canonical_path, extracted_vals) = if let Some(ref mqtt) = active_parsed.mqtt {
            let mtype = mqtt.packet_type.to_ascii_uppercase();
            if let Some(ref topic) = mqtt.topic {
                let (ct, ex) = canonicalize_mqtt_topic(topic);
                (format!("MQTT {}", mtype), ct, ex)
            } else if let Some(first_sub) = mqtt.topics.first() {
                let (ct, ex) = canonicalize_mqtt_topic(&first_sub.topic);
                (format!("MQTT {}", mtype), ct, ex)
            } else {
                (format!("MQTT {}", mtype), format!("/{}", mtype.to_ascii_lowercase()), Vec::new())
            }
        } else if proto == "grpc" {
            ("GRPC".to_string(), format!("/{}/frame", pkt.listener_name.replace(' ', "_")), Vec::new())
        } else {
            ("TCP".to_string(), format!("/stream/{}", pkt.listener_name.replace(' ', "_")), Vec::new())
        };

        let ep_id = stable_hash_id("ep", &format!("{}|{}|{}|{}", proto, host_fmt, method, canonical_path));
        *host_secure.entry(host_fmt.clone()).or_insert(pkt.tls) |= pkt.tls;
        *host_in_scope.entry(host_fmt.clone()).or_insert(true) |= true;
        host_protocols
            .entry(host_fmt.clone())
            .or_default()
            .insert(proto.to_string());
        host_techs
            .entry(host_fmt.clone())
            .or_default()
            .insert(proto.to_ascii_uppercase());

        let acc = endpoints.entry(ep_id.clone()).or_insert_with(|| {
            EndpointAccum::new(
                ep_id,
                proto,
                &host_fmt,
                port,
                pkt.tls,
                true,
                &method,
                &canonical_path,
                true,
            )
        });
        acc.request_count += 1;
        acc.last_seen = pkt.time.clone();
        acc.total_response_bytes += pkt.length;
        acc.response_count += 1;
        if acc.sample_tcp_packet_ids.len() < 8 {
            acc.sample_tcp_packet_ids.push(pkt.id);
        }
        for ex in extracted_vals {
            if acc.path_param_samples.len() < MAX_PATH_PARAM_SAMPLES && !acc.path_param_samples.contains(&ex) {
                acc.path_param_samples.push(ex);
            }
        }
        if let Some(ref alg) = pkt.decrypted_algorithm {
            acc.codec_algorithm = Some(alg.clone());
            acc.encrypted_body_evidence = Some(format!("TCP Codec active: {}", alg));
        } else if pkt.protocol == "binary" && pkt.length >= 16 {
            acc.encrypted_body_evidence = Some(format!("Binary TCP stream ({} B)", pkt.length));
        }
        if let Some(ref mqtt) = active_parsed.mqtt {
            if let Some(ref u) = mqtt.username {
                let pid = stable_hash_id("prin", &format!("mqtt|{}", u));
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

    // ---- Pass 5: Finalize Principals, Endpoints, Auth Anomalies, Host Summaries ----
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
    let mut auth_anomalies: Vec<SurfaceAuthAnomalyDto> = Vec::new();
    let mut risk_tag_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut coverage = SurfaceCoverageSummaryDto::default();

    for (_, acc) in endpoints {
        let (category, is_static) = classify_endpoint_category(&acc);
        let is_mutating = matches!(
            acc.method.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE" | "MQTT PUBLISH"
        ) || acc.canonical_path.contains("#mutation:");

        // Build auth cells and detect access control anomalies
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

        let auth_anomaly = if !is_static && category != "auth" && category != "page" {
            if anon_2xx && auth_principals_2xx > 0 {
                Some("Returned 2xx for Anonymous even though authenticated principal also uses this endpoint".to_string())
            } else if auth_cells.len() >= 2 && any_auth_error && auth_cells.iter().any(|c| c.has_2xx) {
                Some("Mixed 2xx and 401/403 across principals — verify authorization boundary".to_string())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(ref reason) = auth_anomaly {
            auth_anomalies.push(SurfaceAuthAnomalyDto {
                endpoint_id: acc.id.clone(),
                host: acc.host.clone(),
                method: acc.method.clone(),
                canonical_path: acc.canonical_path.clone(),
                reason: reason.clone(),
                principals: auth_cells
                    .iter()
                    .map(|c| format!("{} ({:?})", c.principal_label, c.statuses))
                    .collect(),
                sample_entry_id: acc.sample_entry_ids.first().copied(),
            });
        }

        let (risk_score, risk_level, risk_signals) =
            evaluate_risk_signals(&acc, &category, is_static, is_mutating, &auth_anomaly);
        for sig in &risk_signals {
            *risk_tag_counts.entry(sig.tag.clone()).or_insert(0) += 1;
        }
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
                risk_hints: p.risk_hints.into_iter().collect(),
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
            risk_score,
            risk_level,
            risk_signals,
            params,
            response_fields: acc.response_fields.into_iter().collect(),
            principal_ids,
            auth_cells,
            auth_anomaly,
            sample_entry_ids: acc.sample_entry_ids,
            sample_tcp_packet_ids: acc.sample_tcp_packet_ids,
            sample_ws_frame_ids: acc.sample_ws_frame_ids,
            codec_algorithm: acc.codec_algorithm,
            annotation,
            last_seen: acc.last_seen,
        });
    }

    // Sort endpoints: Human Priority first -> Risk Score desc -> Non-static first -> Request count desc -> Path
    final_endpoints.sort_by(|a, b| {
        b.annotation
            .human_priority
            .cmp(&a.annotation.human_priority)
            .then_with(|| a.is_static.cmp(&b.is_static))
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.request_count.cmp(&a.request_count))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.canonical_path.cmp(&b.canonical_path))
            .then_with(|| a.method.cmp(&b.method))
    });

    // Build Host summaries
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
            high_risk_count: 0,
            request_count: 0,
        });
        if !ep.is_static {
            h.endpoint_count += 1;
        }
        if !ep.observed {
            h.unvisited_count += 1;
        }
        if ep.risk_level == "high" {
            h.high_risk_count += 1;
        }
        h.request_count += ep.request_count;
    }
    let mut hosts: Vec<SurfaceHostSummaryDto> = host_map.into_values().collect();
    hosts.sort_by(|a, b| {
        b.in_scope
            .cmp(&a.in_scope)
            .then_with(|| b.high_risk_count.cmp(&a.high_risk_count))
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
        version: state.attack_surface.version(),
        total_http_entries: http_entries.len(),
        total_ws_frames: ws_frames.len(),
        total_tcp_packets: tcp_packets.len(),
        hosts,
        principals,
        endpoints: final_endpoints,
        data_flows,
        auth_anomalies,
        risk_tag_counts,
        protocol_counts,
        coverage,
        pinned_paths: pinned_list,
    });
    *state.attack_surface.snapshot_cache.write().unwrap() = Some((cache_key, Arc::clone(&built)));
    built
}

// ---- Endpoint Dossier Builder (Used by Visual Dossier Rail & AI MCP) ----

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

    // Find sibling endpoints sharing same host and parent path prefix
    let parent_prefix = ep
        .canonical_path
        .rsplit_once('/')
        .map(|(p, _)| if p.is_empty() { "/" } else { p })
        .unwrap_or("/");
    let related_endpoints: Vec<SurfaceRelatedEndpointDto> = snap
        .endpoints
        .iter()
        .filter(|other| {
            other.id != ep.id
                && other.host == ep.host
                && !other.is_static
                && (other.canonical_path == ep.canonical_path
                    || (parent_prefix != "/" && other.canonical_path.starts_with(parent_prefix)))
        })
        .take(12)
        .map(|other| SurfaceRelatedEndpointDto {
            id: other.id.clone(),
            method: other.method.clone(),
            canonical_path: other.canonical_path.clone(),
            risk_level: other.risk_level.clone(),
            observed: other.observed,
            coverage_status: other.annotation.coverage_status.clone(),
        })
        .collect();

    // Bounded sample previews for immediate AI/human inspection
    let mut sample_previews: Vec<SurfaceSamplePreviewDto> = Vec::new();
    if !ep.sample_entry_ids.is_empty() {
        let idx = state.entry_index.lock().unwrap();
        let wanted: HashSet<u64> = ep.sample_entry_ids.iter().take(3).copied().collect();
        for (id, entry) in idx.iter() {
            if !wanted.contains(id) {
                continue;
            }
            let req_msg = entry.request();
            let resp_msg = entry.response();
            let principal_lbl = req_msg.as_ref().map(|r| {
                let p = detect_http_principal(r);
                state
                    .attack_surface
                    .principal_labels
                    .read()
                    .unwrap()
                    .get(&p.id)
                    .cloned()
                    .unwrap_or(p.auto_label)
            });
            let req_excerpt = req_msg
                .as_ref()
                .map(|r| clip_utf8(&String::from_utf8_lossy(r.raw()), 600))
                .unwrap_or_default();
            let resp_excerpt = resp_msg
                .as_ref()
                .map(|r| clip_utf8(&String::from_utf8_lossy(r.raw()), 600))
                .unwrap_or_default();
            let method = req_msg.as_ref().map(|r| r.method()).unwrap_or_default();
            let target = req_msg.as_ref().map(|r| r.request_target()).unwrap_or_default();
            sample_previews.push(SurfaceSamplePreviewDto {
                kind: "http".to_string(),
                id: *id,
                time: format_time_hms(entry.time()),
                summary: format!("{} {}", method, target),
                status_code: resp_msg.as_ref().map(|r| r.status_code()),
                principal_label: principal_lbl,
                request_excerpt: req_excerpt,
                response_excerpt: resp_excerpt,
            });
        }
    }
    if !ep.sample_tcp_packet_ids.is_empty() {
        let pkts = crate::tcp_proxy::list_tcp_history(state);
        let wanted: HashSet<u64> = ep.sample_tcp_packet_ids.iter().take(3).copied().collect();
        for pkt in pkts {
            if !wanted.contains(&pkt.id) {
                continue;
            }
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

    let suggested_tests = suggest_tests_for(&ep);

    Ok(SurfaceEndpointDossierDto {
        endpoint: ep,
        incoming_flows,
        outgoing_flows,
        related_endpoints,
        sample_previews,
        suggested_tests,
    })
}

// ---- Mutations (Shared by UI Tauri Commands & AI MCP Write Tool) ----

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
        let entry = map
            .entry(ep_id.clone())
            .or_insert_with(|| SurfaceAnnotationDto::empty_for(&ep_id));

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
            entry.coverage_status = norm;
        }
        if let Some(prio) = patch.human_priority {
            entry.human_priority = prio;
        }
        if let Some(notes) = patch.notes {
            entry.notes = notes;
        }
        if let Some(tags) = patch.custom_tags {
            let mut clean: Vec<String> = Vec::new();
            for t in tags {
                let s = t.trim().to_string();
                if !s.is_empty() && !clean.contains(&s) {
                    clean.push(s);
                }
            }
            entry.custom_tags = clean;
        }
        if let Some(add) = patch.add_tags {
            for t in add {
                let s = t.trim().to_string();
                if !s.is_empty() && !entry.custom_tags.contains(&s) {
                    entry.custom_tags.push(s);
                }
            }
        }
        if let Some(rem) = patch.remove_tags {
            let rem_set: HashSet<String> = rem.into_iter().map(|s| s.trim().to_string()).collect();
            entry.custom_tags.retain(|t| !rem_set.contains(t));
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
                .unwrap_or_else(|| "medium".to_string());
            let hstatus = hyp
                .status
                .as_deref()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "open" | "confirmed" | "rejected"))
                .unwrap_or_else(|| "open".to_string());
            let hid = stable_hash_id(
                "hyp",
                &format!("{}|{}|{}", ep_id, title, entry.hypotheses.len() + 1),
            );
            // Replace if identical title exists, else append
            if let Some(existing) = entry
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
                entry.hypotheses.push(SurfaceHypothesisDto {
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
            if let Some(h) = entry.hypotheses.iter_mut().find(|h| h.id == st_patch.id) {
                h.status = norm;
                h.updated_at = now.clone();
            }
        }
        if let Some(rem_hid) = patch.remove_hypothesis_id {
            entry.hypotheses.retain(|h| h.id != rem_hid);
        }

        entry.updated_by = author;
        entry.updated_at = now;
        entry.clone()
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
    {
        let mut map = state.attack_surface.principal_labels.write().unwrap();
        if clean.is_empty() {
            map.remove(pid);
        } else {
            map.insert(pid.to_string(), clip_utf8(clean, 48));
        }
    }
    crate::project::mark_project_dirty(state);
    state.attack_surface.bump_and_emit("principal_renamed");
    Ok(clean.to_string())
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

// ---- AI Compact Projection Helpers (for MCP Tools & Export) ----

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

    let top_priority: Vec<serde_json::Value> = filtered_eps
        .iter()
        .filter(|ep| ep.observed)
        .take(20)
        .map(|ep| {
            serde_json::json!({
                "id": ep.id,
                "protocol": ep.protocol,
                "host": ep.host,
                "method": ep.method,
                "canonicalPath": ep.canonical_path,
                "category": ep.category,
                "riskScore": ep.risk_score,
                "riskLevel": ep.risk_level,
                "riskTags": ep.risk_signals.iter().map(|s| s.tag.as_str()).collect::<Vec<_>>(),
                "paramCount": ep.params.len(),
                "principals": ep.auth_cells.iter().map(|c| c.principal_label.as_str()).collect::<Vec<_>>(),
                "coverageStatus": ep.annotation.coverage_status,
                "humanPriority": ep.annotation.human_priority,
                "hypothesisCount": ep.annotation.hypotheses.len(),
                "sampleEntryId": ep.sample_entry_ids.first().copied(),
            })
        })
        .collect();

    let unvisited: Vec<serde_json::Value> = filtered_eps
        .iter()
        .filter(|ep| !ep.observed)
        .take(20)
        .map(|ep| {
            serde_json::json!({
                "id": ep.id,
                "host": ep.host,
                "canonicalPath": ep.canonical_path,
                "category": ep.category,
                "riskTags": ep.risk_signals.iter().map(|s| s.tag.as_str()).collect::<Vec<_>>(),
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
            "principals": snap.principals.len(),
            "dataFlows": snap.data_flows.len(),
            "authAnomalies": snap.auth_anomalies.len(),
        },
        "coverage": snap.coverage,
        "protocolCounts": snap.protocol_counts,
        "riskTagCounts": snap.risk_tag_counts,
        "hosts": hosts,
        "principals": snap.principals,
        "authAnomalies": snap.auth_anomalies.iter().take(15).collect::<Vec<_>>(),
        "topPriorityEndpoints": top_priority,
        "unvisitedEndpoints": unvisited,
        "nextStepHint": "Use query_attack_surface to filter endpoints, get_endpoint_dossier(endpoint_id) to inspect full schemas/flows/samples, and annotate_attack_surface to record hypotheses and coverage back onto the visual workbench.",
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
    let risk_tag_q = args.get("risk_tag").and_then(|v| v.as_str()).map(|s| s.to_ascii_uppercase());
    let min_risk = args.get("min_risk").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let prin_q = args.get("principal_id").and_then(|v| v.as_str());
    let cov_q = args.get("coverage_status").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let search_q = args.get("search").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let in_scope_only = args.get("in_scope_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let include_static = args.get("include_static").and_then(|v| v.as_bool()).unwrap_or(false);
    let unvisited_only = args.get("unvisited_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let mutating_only = args.get("mutating_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let priority_only = args.get("human_priority_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(40).min(200) as usize;
    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

    let min_rank = match min_risk.as_deref() {
        Some("high") => 3,
        Some("medium") => 2,
        Some("low") => 1,
        _ => 0,
    };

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
            if let Some(ref rt) = risk_tag_q {
                if !ep.risk_signals.iter().any(|s| s.tag.eq_ignore_ascii_case(rt)) {
                    return false;
                }
            }
            if min_rank > 0 {
                let rank = match ep.risk_level.as_str() {
                    "high" => 3,
                    "medium" => 2,
                    "low" => 1,
                    _ => 0,
                };
                if rank < min_rank {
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
                    || ep.risk_signals.iter().any(|s| s.tag.to_ascii_lowercase().contains(sq));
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
                "riskScore": ep.risk_score,
                "riskLevel": ep.risk_level,
                "riskTags": ep.risk_signals.iter().map(|s| s.tag.as_str()).collect::<Vec<_>>(),
                "paramNames": ep.params.iter().map(|p| format!("{}:{}", p.location, p.name)).collect::<Vec<_>>(),
                "pathParamSamples": ep.path_param_samples,
                "principals": ep.auth_cells.iter().map(|c| serde_json::json!({
                    "id": c.principal_id,
                    "label": c.principal_label,
                    "statuses": c.statuses,
                })).collect::<Vec<_>>(),
                "authAnomaly": ep.auth_anomaly,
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
            workspace_state: RwLock::new(serde_json::Value::Null),
            mcp: Arc::new(crate::mcp::McpManager::new(crate::mcp::McpConfigDto::default())),
            tcp: Arc::new(crate::tcp_proxy::TcpProxyManager::new()),
            attack_surface: Arc::new(AttackSurfaceManager::new()),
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
        let (p1, v1) = canonicalize_path("/api/v2/orders/1042/items/550e8400-e29b-41d4-a716-446655440000", false);
        assert_eq!(p1, "/api/v2/orders/{int}/items/{uuid}");
        assert_eq!(v1, vec!["1042", "550e8400-e29b-41d4-a716-446655440000"]);

        let (p2, v2) = canonicalize_path("/reports/2026-12-15/507f1f77bcf86cd799439011", false);
        assert_eq!(p2, "/reports/{date}/{hex_id}");
        assert_eq!(v2, vec!["2026-12-15", "507f1f77bcf86cd799439011"]);

        // Literal endpoints like login/logout must stay distinct
        assert_eq!(canonicalize_path("/api/v1/login", false).0, "/api/v1/login");
        assert_eq!(canonicalize_path("/api/v1/logout", false).0, "/api/v1/logout");

        // Pinned path stays literal
        let (pinned, pvals) = canonicalize_path("/api/orders/1042", true);
        assert_eq!(pinned, "/api/orders/1042");
        assert!(pvals.is_empty());
    }

    #[test]
    fn attack_surface_engine_correlates_endpoints_principals_flows_passive_links_and_mcp() {
        let state = make_surface_test_state();
        let alice_jwt = make_jwt(r#"{"sub":"alice","role":"admin"}"#);
        let bob_jwt = make_jwt(r#"{"sub":"bob","role":"user"}"#);

        // 1. Login mints JWT + session cookie
        let login_resp_body = format!(r#"{{"access_token":"{}","user":{{"id":42,"role":"admin"}}}}"#, alice_jwt);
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

        // 2. Create order (returns order_id=9001) with Alice JWT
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

        // 3. Fetch order 9001 as Alice (200) AND order 9002 as Anonymous (200 -> auth anomaly!) AND 9003 as Bob (403)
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

        // 4. GraphQL mutation (distinct operation canonical path)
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

        // 5. JS bundle response containing an unvisited hidden admin API route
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

        // 3 principals: Anonymous, Alice (admin), Bob (user)
        assert_eq!(snap.principals.len(), 3);
        assert!(snap.principals.iter().any(|p| p.auto_label.contains("alice") && p.auto_label.contains("admin")));
        assert!(snap.principals.iter().any(|p| p.auto_label.contains("bob") && p.auto_label.contains("user")));

        // /api/orders/9001, 9002, 9003 merged into ONE canonical endpoint GET /api/orders/{int}
        let orders_ep = snap
            .endpoints
            .iter()
            .find(|e| e.method == "GET" && e.canonical_path == "/api/orders/{int}")
            .expect("canonical /api/orders/{int} endpoint");
        assert_eq!(orders_ep.request_count, 3);
        assert_eq!(orders_ep.path_param_samples, vec!["9001", "9002", "9003"]);
        assert!(orders_ep.risk_signals.iter().any(|s| s.tag == "IDOR_CANDIDATE"));
        assert!(orders_ep.risk_signals.iter().any(|s| s.tag == "BROKEN_ACCESS_HINT"));
        assert!(orders_ep.auth_anomaly.is_some());

        // Checkout endpoint detected SSRF_REDIRECT + MASS_ASSIGNMENT + RACE_CANDIDATE
        let checkout_ep = snap
            .endpoints
            .iter()
            .find(|e| e.canonical_path == "/api/orders/checkout")
            .expect("checkout endpoint");
        assert!(checkout_ep.risk_signals.iter().any(|s| s.tag == "SSRF_REDIRECT"));
        assert!(checkout_ep.risk_signals.iter().any(|s| s.tag == "MASS_ASSIGNMENT"));
        assert!(checkout_ep.risk_signals.iter().any(|s| s.tag == "RACE_CANDIDATE"));

        // GraphQL operation split cleanly
        assert!(snap
            .endpoints
            .iter()
            .any(|e| e.canonical_path == "/graphql#mutation:UpdateUserRole"));

        // Hidden JS route discovered as unvisited ghost endpoint
        let hidden_ep = snap
            .endpoints
            .iter()
            .find(|e| !e.observed && e.canonical_path == "/api/v1/admin/export-audit")
            .expect("passively discovered unvisited JS route");
        assert!(hidden_ep.risk_signals.iter().any(|s| s.tag == "UNVISITED_DISCOVERED"));
        assert!(hidden_ep.risk_signals.iter().any(|s| s.tag == "ADMIN_SURFACE"));

        // Data flows tracked: Login -> Checkout/Orders (JWT) and Checkout -> Orders (order_id=9001)
        assert!(snap.data_flows.iter().any(|f| f.value_kind == "jwt" && f.to_endpoint_id == orders_ep.id));
        assert!(snap.data_flows.iter().any(|f| f.value_kind == "entity_id" && f.from_endpoint_id == checkout_ep.id && f.to_endpoint_id == orders_ep.id));

        // MCP Dual Projection round-trip: overview -> query -> dossier -> annotate -> project persistence!
        let (ov, _) = crate::mcp::execute_tool(
            &state,
            "get_attack_surface_overview",
            &serde_json::json!({ "in_scope_only": false }),
        )
        .expect("mcp overview");
        assert!(ov["totals"]["canonicalEndpoints"].as_u64().unwrap() >= 5);
        assert!(ov["totals"]["unvisitedDiscovered"].as_u64().unwrap() >= 1);

        let (qres, _) = crate::mcp::execute_tool(
            &state,
            "query_attack_surface",
            &serde_json::json!({ "risk_tag": "IDOR_CANDIDATE" }),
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
        assert!(!dos["incomingFlows"].as_array().unwrap().is_empty());
        assert!(!dos["suggestedTests"].as_array().unwrap().is_empty());

        // AI writes hypothesis & coverage status back onto shared model
        let bob_prin = snap.principals.iter().find(|p| p.auto_label.contains("bob")).unwrap();
        let (ann_out, _) = crate::mcp::execute_tool(
            &state,
            "annotate_attack_surface",
            &serde_json::json!({
                "endpoint_id": orders_ep.id,
                "coverage_status": "needs_review",
                "human_priority": true,
                "notes": "Anonymous GET /api/orders/9002 succeeded without Authorization header.",
                "add_tags": ["bola-verified"],
                "principal_id": bob_prin.id,
                "principal_label": "Standard User (Bob)",
                "hypothesis": {
                    "title": "Unauthenticated IDOR on order lookup",
                    "category": "IDOR",
                    "severity": "high",
                    "status": "open",
                    "detail": "Entry #104 returned 200 OK with no auth header."
                }
            }),
        )
        .expect("mcp annotate");
        assert_eq!(ann_out["annotation"]["coverageStatus"], "needs_review");
        assert_eq!(ann_out["annotation"]["updatedBy"], "ai");
        assert_eq!(ann_out["annotation"]["hypotheses"].as_array().unwrap().len(), 1);

        // Verify persistence round-trip via SavedAttackSurfaceStateDto
        let saved = state.attack_surface.snapshot_saved();
        state.attack_surface.clear();
        let cleared_snap = build_attack_surface_snapshot(&state);
        let cleared_ep = cleared_snap.endpoints.iter().find(|e| e.id == orders_ep.id).unwrap();
        assert_eq!(cleared_ep.annotation.coverage_status, "untested");

        state.attack_surface.restore_saved(&saved);
        let restored_snap = build_attack_surface_snapshot(&state);
        let restored_ep = restored_snap.endpoints.iter().find(|e| e.id == orders_ep.id).unwrap();
        assert_eq!(restored_ep.annotation.coverage_status, "needs_review");
        assert!(restored_ep.annotation.human_priority);
        assert_eq!(restored_ep.annotation.hypotheses.len(), 1);
        assert!(restored_snap
            .principals
            .iter()
            .any(|p| p.id == bob_prin.id && p.label == "Standard User (Bob)"));
    }

    #[test]
    fn attack_surface_unifies_ws_tcp_mcp_resources_and_rsuite_disk_persistence() {
        let state = make_surface_test_state();

        // 1. Add HTTP entry + WebSocket frame + MQTT TCP packet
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

        // 2. Verify MCP JSON-RPC resources/list & resources/read for all 4 surface URIs
        let list_res = crate::mcp::dispatch_jsonrpc(
            &state,
            "local",
            &serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {} }),
        )
        .unwrap();
        let uris: Vec<&str> = list_res["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["uri"].as_str())
            .collect();
        assert!(uris.contains(&"rustsuite://surface/overview"));
        assert!(uris.contains(&"rustsuite://surface/endpoints"));
        assert!(uris.contains(&"rustsuite://surface/auth-matrix"));
        assert!(uris.contains(&"rustsuite://surface/flows"));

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

        // 3. Verify WS + HTTP unified snapshot & CSRF + RACE signals
        let snap = build_attack_surface_snapshot(&state);
        assert!(snap.endpoints.iter().any(|e| e.protocol == "ws" && e.canonical_path == "/ws/live"));
        let transfer_ep = snap
            .endpoints
            .iter()
            .find(|e| e.protocol == "http" && e.canonical_path == "/api/v1/transfer")
            .expect("transfer endpoint");
        assert!(transfer_ep.risk_signals.iter().any(|s| s.tag == "CSRF_CANDIDATE"));
        assert!(transfer_ep.risk_signals.iter().any(|s| s.tag == "RACE_CANDIDATE"));

        // 4. Full .rsuite disk save & load round-trip
        apply_annotation_patch(
            &state,
            SurfaceAnnotationPatchDto {
                endpoint_id: transfer_ep.id.clone(),
                coverage_status: Some("vulnerable".to_string()),
                human_priority: Some(true),
                notes: Some("Confirmed race condition on double transfer.".to_string()),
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
        assert_eq!(reloaded_ep.annotation.coverage_status, "vulnerable");
        assert!(reloaded_ep.annotation.human_priority);
        assert_eq!(
            reloaded_ep.annotation.notes,
            "Confirmed race condition on double transfer."
        );
        assert!(reloaded.pinned_paths.contains(&"/api/v1/transfer".to_string()));

        let _ = fs::remove_file(&proj_path);
        let _ = fs::remove_file(&recent_path);
    }
}
