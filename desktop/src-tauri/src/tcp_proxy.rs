use super::*;
use crate::protocols::{self, ProtobufFieldEditDto, ProtocolInspectionDto};
pub use crate::tcp_codec::{
    codec_summary_label, decrypt_packet_detailed, encrypt_packet, CodecRuntimeState, PacketMeta,
    TcpCodecConfigDto, TcpCodecDecryptResultDto, TcpCodecDirectionPipelineDto, TcpCodecProfileDto,
    TcpCodecStageDto, TcpFramingRuleDto, TcpKeyValueDto,
};
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::Condvar;

const MAX_TCP_HISTORY: usize = 2000;
const MAX_TCP_ACTIVE_CONNECTIONS: usize = 1024;
const RELAY_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_OUTBOUND_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const TCP_CODEC_KEY: &str = "tcp.codec.v2.json";
const TCP_CODEC_PROFILES_KEY: &str = "tcp.codec.profiles.v1.json";
pub const MANAGED_SOCKS5_NAME: &str = "Managed SOCKS5 Capture";
#[cfg(test)]
pub const DEFAULT_SOCKS5_PORT: u16 = 1080;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCodecSaveResultDto {
    pub listener_id: Option<u64>,
    pub listener: Option<TcpListenerDto>,
    pub config: TcpCodecConfigDto,
    pub packets: Vec<TcpPacketDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpConnectionKeysDto {
    pub connection_id: u64,
    pub extracted_hex: BTreeMap<String, String>,
    pub overrides: BTreeMap<String, TcpKeyValueDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpConnectionKeysSaveResultDto {
    pub keys: TcpConnectionKeysDto,
    pub packets: Vec<TcpPacketDto>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpListenerConfigDto {
    pub name: String,
    pub mode: String, // "forward" | "socks5"
    pub bind_host: String,
    pub listen_port: u16,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default)]
    pub client_tls: bool, // In forward mode: accept TLS from client. In socks5 mode: auto-MITM TLS ClientHello.
    #[serde(default)]
    pub upstream_tls: bool,
    #[serde(default = "default_auto_str")]
    pub protocol: String, // "auto" | "raw" | "mqtt" | "grpc" | "protobuf"
    #[serde(default = "default_auto_str")]
    pub framing: String, // "auto" | "chunk" | "mqtt" | "grpc" | "line" | "len2_be" | "len4_be" | "len2_le" | "len4_le"
    #[serde(default)]
    pub codec: TcpCodecConfigDto,
}

fn default_auto_str() -> String {
    "auto".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpListenerDto {
    pub id: u64,
    pub name: String,
    pub mode: String,
    pub bind_host: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub client_tls: bool,
    pub upstream_tls: bool,
    pub protocol: String,
    pub framing: String,
    pub running: bool,
    pub active_connections: usize,
    pub total_packets: u64,
    pub last_error: Option<String>,
    pub codec: TcpCodecConfigDto,
    pub codec_summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpPacketDto {
    pub id: u64,
    pub listener_id: u64,
    pub connection_id: u64,
    pub packet_seq: u64,
    pub listener_name: String,
    pub time: String,
    pub direction: String, // "C->S" | "S->C"
    pub target: String,
    pub tls: bool,
    pub protocol: String, // "mqtt" | "grpc" | "protobuf" | "text" | "binary"
    #[serde(default)]
    pub client_pid: Option<u32>,
    #[serde(default)]
    pub client_process: Option<String>,
    pub summary: String,
    pub length: usize,
    pub edited: bool,
    pub raw_base64: String,
    pub hex_preview: String,
    pub text_preview: String,
    pub notes: String,
    pub highlight: Option<String>,
    pub parsed: ProtocolInspectionDto,
    pub decrypted_base64: Option<String>,
    pub decrypted_parsed: Option<ProtocolInspectionDto>,
    pub decrypt_error: Option<String>,
    pub decrypted_algorithm: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpInterceptItemDto {
    pub id: u64,
    pub listener_id: u64,
    pub connection_id: u64,
    pub packet_seq: u64,
    pub listener_name: String,
    pub held_at: String,
    pub direction: String, // "C->S" | "S->C"
    pub target: String,
    pub tls: bool,
    pub protocol: String,
    pub summary: String,
    pub length: usize,
    pub raw_base64: String,
    pub parsed: ProtocolInspectionDto,
    pub decrypted_base64: Option<String>,
    pub decrypted_parsed: Option<ProtocolInspectionDto>,
    pub decrypt_error: Option<String>,
    pub decrypted_algorithm: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpStatusDto {
    pub running_listeners: usize,
    pub total_listeners: usize,
    pub intercept_enabled: bool,
    pub intercept_c2s: bool,
    pub intercept_s2c: bool,
    pub held_count: usize,
    pub packet_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpRepeaterRequestDto {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub protocol_hint: String, // "auto" | "raw" | "mqtt" | "grpc" | "protobuf"
    pub payload_base64: String,
    #[serde(default)]
    pub auto_encrypt: bool,
    #[serde(default)]
    pub codec_listener_id: Option<u64>,
    #[serde(default)]
    pub codec_override: Option<TcpCodecConfigDto>,
    #[serde(default)]
    pub read_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_read_bytes: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpRepeaterResponseDto {
    pub connected: bool,
    pub elapsed_ms: u64,
    pub sent_bytes: usize,
    pub received_bytes: usize,
    pub response_base64: String,
    pub parsed: ProtocolInspectionDto,
    pub decrypted_base64: Option<String>,
    pub decrypted_parsed: Option<ProtocolInspectionDto>,
    pub decrypt_error: Option<String>,
    pub sent_packet_id: Option<u64>,
    pub recv_packet_id: Option<u64>,
    pub error: Option<String>,
}

enum InterceptDecision {
    Forward(Vec<u8>, bool), // (bytes, edited)
    Drop,
}

struct PendingTcpIntercept {
    dto: TcpInterceptItemDto,
    decision: Arc<(Mutex<Option<InterceptDecision>>, Condvar)>,
}

struct ManagedListener {
    id: u64,
    config: TcpListenerConfigDto,
    running: bool,
    stop_flag: Option<Arc<AtomicBool>>,
    active_connections: Arc<AtomicUsize>,
    total_packets: Arc<AtomicU64>,
    last_error: Option<String>,
}

pub struct TcpProxyManager {
    listeners: Mutex<Vec<ManagedListener>>,
    next_listener_id: AtomicU64,
    next_conn_id: AtomicU64,
    next_packet_id: AtomicU64,
    next_intercept_id: AtomicU64,
    history: Mutex<Vec<TcpPacketDto>>,
    history_revision: AtomicU64,
    intercept_enabled: AtomicBool,
    intercept_c2s: AtomicBool,
    intercept_s2c: AtomicBool,
    pending: Mutex<Vec<PendingTcpIntercept>>,
    default_codec: RwLock<TcpCodecConfigDto>,
    profiles: Mutex<Vec<TcpCodecProfileDto>>,
    connection_overrides: RwLock<HashMap<u64, BTreeMap<String, TcpKeyValueDto>>>,
    runtime: Mutex<CodecRuntimeState>,
    conn_seq: Mutex<HashMap<u64, u64>>,
    conn_protocols: Mutex<HashMap<u64, String>>,
    conn_processes: Mutex<HashMap<u64, (Option<u32>, Option<String>)>>,
    app_handle: RwLock<Option<AppHandle>>,
}

impl TcpProxyManager {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::with_initial(TcpCodecConfigDto::default(), Vec::new())
    }

    pub fn with_initial(
        initial_codec: TcpCodecConfigDto,
        initial_profiles: Vec<TcpCodecProfileDto>,
    ) -> Self {
        Self {
            listeners: Mutex::new(Vec::new()),
            next_listener_id: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            next_packet_id: AtomicU64::new(1),
            next_intercept_id: AtomicU64::new(1),
            history: Mutex::new(Vec::new()),
            history_revision: AtomicU64::new(1),
            intercept_enabled: AtomicBool::new(false),
            intercept_c2s: AtomicBool::new(true),
            intercept_s2c: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            default_codec: RwLock::new(initial_codec),
            profiles: Mutex::new(initial_profiles),
            connection_overrides: RwLock::new(HashMap::new()),
            runtime: Mutex::new(CodecRuntimeState::default()),
            conn_seq: Mutex::new(HashMap::new()),
            conn_protocols: Mutex::new(HashMap::new()),
            conn_processes: Mutex::new(HashMap::new()),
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

pub fn load_initial_tcp_codec(ctx: &SuiteContext) -> TcpCodecConfigDto {
    let raw = ctx.settings().get(TCP_CODEC_KEY, "");
    if raw.trim().is_empty() {
        return TcpCodecConfigDto::default();
    }
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn load_initial_tcp_codec_profiles(ctx: &SuiteContext) -> Vec<TcpCodecProfileDto> {
    let raw = ctx.settings().get(TCP_CODEC_PROFILES_KEY, "");
    if raw.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str(&raw).unwrap_or_default()
}

fn persist_tcp_codec(state: &AppState, cfg: &TcpCodecConfigDto) {
    if let Ok(json) = serde_json::to_string(cfg) {
        state.ctx.settings().set(TCP_CODEC_KEY, &json);
    }
}

fn persist_tcp_codec_profiles(state: &AppState, profiles: &[TcpCodecProfileDto]) {
    if let Ok(json) = serde_json::to_string(profiles) {
        state.ctx.settings().set(TCP_CODEC_PROFILES_KEY, &json);
    }
}

pub fn current_tcp_codec(state: &AppState, listener_id: Option<u64>) -> TcpCodecConfigDto {
    if let Some(lid) = listener_id {
        if lid > 0 {
            let listeners = state.tcp.listeners.lock().unwrap();
            if let Some(l) = listeners.iter().find(|l| l.id == lid) {
                return l.config.codec.clone();
            }
        }
    }
    state.tcp.default_codec.read().unwrap().clone()
}

fn resolve_codec_for_listener(state: &AppState, listener_id: u64) -> TcpCodecConfigDto {
    if listener_id > 0 {
        let listeners = state.tcp.listeners.lock().unwrap();
        if let Some(l) = listeners.iter().find(|l| l.id == listener_id) {
            if l.config.codec.enabled {
                return l.config.codec.clone();
            }
        }
    }
    state.tcp.default_codec.read().unwrap().clone()
}

fn next_packet_seq(state: &AppState, connection_id: u64) -> u64 {
    let mut map = state.tcp.conn_seq.lock().unwrap();
    let counter = map.entry(connection_id).or_insert(0);
    *counter += 1;
    *counter
}

fn cleanup_connection_runtime(state: &AppState, conn_id: u64) {
    state.tcp.conn_protocols.lock().unwrap().remove(&conn_id);
    state.tcp.conn_processes.lock().unwrap().remove(&conn_id);
    state.tcp.conn_seq.lock().unwrap().remove(&conn_id);
    state.tcp.runtime.lock().unwrap().clear_connection_streams(conn_id);
}

fn redecrypt_history_chronological(
    state: &AppState,
    filter_listener_id: Option<u64>,
    filter_connection_id: Option<u64>,
) -> Vec<TcpPacketDto> {
    let overrides = state.tcp.connection_overrides.read().unwrap().clone();
    let listener_codecs: HashMap<u64, TcpCodecConfigDto> = {
        let list = state.tcp.listeners.lock().unwrap();
        list.iter().map(|l| (l.id, l.config.codec.clone())).collect()
    };
    let fallback_codec = state.tcp.default_codec.read().unwrap().clone();

    // Snapshot history first so neither state.tcp.history nor state.tcp.runtime is held
    // across heavy crypto/KDF/Rhai script execution.
    let work_packets: Vec<TcpPacketDto> = state.tcp.history.lock().unwrap().clone();
    let mut affected_cids: HashSet<u64> = HashSet::new();
    if let Some(cid) = filter_connection_id {
        affected_cids.insert(cid);
    }
    for pkt in &work_packets {
        if let Some(lid) = filter_listener_id {
            if pkt.listener_id != lid {
                continue;
            }
        }
        if let Some(cid) = filter_connection_id {
            if pkt.connection_id != cid {
                continue;
            }
        }
        affected_cids.insert(pkt.connection_id);
    }

    let mut work_rt = if filter_listener_id.is_none() && filter_connection_id.is_none() {
        CodecRuntimeState::default()
    } else if let Some(cid) = filter_connection_id {
        let mut rt = state.tcp.runtime.lock().unwrap().clone_for_connection(cid);
        rt.clear_connection_streams(cid);
        rt.vars.remove(&cid);
        rt.script_sessions.remove(&cid);
        rt
    } else {
        let mut rt = CodecRuntimeState::default();
        for &cid in &affected_cids {
            rt.clear_connection_streams(cid);
        }
        rt
    };
    work_rt.apply_manual_overrides(&overrides);

    type DecryptPatch = (
        Option<String>,
        Option<ProtocolInspectionDto>,
        Option<String>,
        Option<String>,
    );
    let mut updates: HashMap<u64, DecryptPatch> = HashMap::new();

    for pkt in &work_packets {
        if let Some(lid) = filter_listener_id {
            if pkt.listener_id != lid {
                continue;
            }
        }
        if let Some(cid) = filter_connection_id {
            if pkt.connection_id != cid {
                continue;
            }
        }
        let cfg = listener_codecs
            .get(&pkt.listener_id)
            .filter(|c| c.enabled)
            .unwrap_or(&fallback_codec);

        if !cfg.enabled {
            updates.insert(pkt.id, (None, None, None, None));
            continue;
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(pkt.raw_base64.as_bytes())
            .unwrap_or_default();
        let meta = PacketMeta {
            connection_id: pkt.connection_id,
            packet_seq: pkt.packet_seq,
            direction: &pkt.direction,
            target: &pkt.target,
        };
        let res = decrypt_packet_detailed(&raw, &pkt.parsed, &meta, cfg, &mut work_rt, false);
        let patch = if res.ok {
            (
                Some(res.plaintext_base64),
                Some(res.parsed),
                None,
                if res.algorithm.is_empty() {
                    None
                } else {
                    Some(res.algorithm)
                },
            )
        } else if res.skipped {
            (None, None, None, None)
        } else {
            (None, None, res.error, None)
        };
        updates.insert(pkt.id, patch);
    }

    {
        let mut rt = state.tcp.runtime.lock().unwrap();
        if filter_listener_id.is_none() && filter_connection_id.is_none() {
            *rt = work_rt;
        } else {
            for &cid in &affected_cids {
                rt.merge_connection_state(&work_rt, cid);
            }
        }
    }

    let mut hist = state.tcp.history.lock().unwrap();
    for pkt in hist.iter_mut() {
        if let Some((dec_b64, dec_parsed, dec_err, dec_algo)) = updates.remove(&pkt.id) {
            pkt.decrypted_base64 = dec_b64;
            pkt.decrypted_parsed = dec_parsed;
            pkt.decrypt_error = dec_err;
            pkt.decrypted_algorithm = dec_algo;
        }
    }
    state.tcp.history_revision.fetch_add(1, Ordering::SeqCst);
    hist.clone()
}

pub fn save_tcp_codec_and_redecrypt(
    state: &AppState,
    listener_id: Option<u64>,
    cfg: TcpCodecConfigDto,
    redecrypt_history: bool,
) -> TcpCodecSaveResultDto {
    let updated_listener = if let Some(lid) = listener_id {
        if lid > 0 {
            let mut list = state.tcp.listeners.lock().unwrap();
            if let Some(entry) = list.iter_mut().find(|l| l.id == lid) {
                entry.config.codec = cfg.clone();
            }
            drop(list);
            let listeners = list_tcp_listeners(state);
            state
                .tcp
                .emit_event("tcp-listeners-updated", listeners.clone());
            listeners.into_iter().find(|l| l.id == lid)
        } else {
            *state.tcp.default_codec.write().unwrap() = cfg.clone();
            persist_tcp_codec(state, &cfg);
            None
        }
    } else {
        *state.tcp.default_codec.write().unwrap() = cfg.clone();
        persist_tcp_codec(state, &cfg);
        None
    };

    let updated_packets = if redecrypt_history {
        redecrypt_history_chronological(state, listener_id.filter(|&id| id > 0), None)
    } else {
        list_tcp_history(state)
    };

    state.tcp.emit_event("tcp-codec-changed", cfg.clone());
    crate::project::mark_project_dirty(state);
    if redecrypt_history {
        state
            .tcp
            .emit_event("tcp-history-updated", updated_packets.clone());
        state.attack_surface.bump_and_emit("tcp_redecrypted");
    }
    TcpCodecSaveResultDto {
        listener_id,
        listener: updated_listener,
        config: cfg,
        packets: updated_packets,
    }
}

pub fn list_tcp_codec_profiles(state: &AppState) -> Vec<TcpCodecProfileDto> {
    state.tcp.profiles.lock().unwrap().clone()
}

pub fn save_tcp_codec_profile(
    state: &AppState,
    mut profile: TcpCodecProfileDto,
) -> Vec<TcpCodecProfileDto> {
    if profile.id.trim().is_empty() {
        profile.id = format!(
            "prof-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
        );
    }
    let mut list = state.tcp.profiles.lock().unwrap();
    if let Some(existing) = list.iter_mut().find(|p| p.id == profile.id) {
        *existing = profile;
    } else {
        list.push(profile);
    }
    let snapshot = list.clone();
    drop(list);
    persist_tcp_codec_profiles(state, &snapshot);
    snapshot
}

pub fn get_tcp_connection_keys(state: &AppState, connection_id: u64) -> TcpConnectionKeysDto {
    let extracted_hex = {
        let rt = state.tcp.runtime.lock().unwrap();
        rt.vars
            .get(&connection_id)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), protocols::bytes_to_hex(v, v.len())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let overrides = state
        .tcp
        .connection_overrides
        .read()
        .unwrap()
        .get(&connection_id)
        .cloned()
        .unwrap_or_default();
    TcpConnectionKeysDto {
        connection_id,
        extracted_hex,
        overrides,
    }
}

pub fn set_tcp_connection_keys(
    state: &AppState,
    connection_id: u64,
    vars: BTreeMap<String, TcpKeyValueDto>,
    redecrypt_history: bool,
) -> TcpConnectionKeysSaveResultDto {
    {
        let mut map = state.tcp.connection_overrides.write().unwrap();
        if vars.is_empty() {
            map.remove(&connection_id);
        } else {
            map.insert(connection_id, vars);
        }
    }
    {
        let overrides = state.tcp.connection_overrides.read().unwrap().clone();
        let mut rt = state.tcp.runtime.lock().unwrap();
        rt.apply_manual_overrides(&overrides);
    }
    let packets = if redecrypt_history {
        let p = redecrypt_history_chronological(state, None, Some(connection_id));
        state.tcp.emit_event("tcp-history-updated", p.clone());
        state.attack_surface.bump_and_emit("tcp_redecrypted");
        p
    } else {
        list_tcp_history(state)
    };
    TcpConnectionKeysSaveResultDto {
        keys: get_tcp_connection_keys(state, connection_id),
        packets,
    }
}

fn clock_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

pub fn current_tcp_status(state: &AppState) -> TcpStatusDto {
    let listeners = state.tcp.listeners.lock().unwrap();
    let running_listeners = listeners.iter().filter(|l| l.running).count();
    let total_listeners = listeners.len();
    drop(listeners);
    let held_count = state.tcp.pending.lock().unwrap().len();
    let packet_count = state.tcp.history.lock().unwrap().len();
    TcpStatusDto {
        running_listeners,
        total_listeners,
        intercept_enabled: state.tcp.intercept_enabled.load(Ordering::SeqCst),
        intercept_c2s: state.tcp.intercept_c2s.load(Ordering::SeqCst),
        intercept_s2c: state.tcp.intercept_s2c.load(Ordering::SeqCst),
        held_count,
        packet_count,
    }
}

pub fn list_tcp_listeners(state: &AppState) -> Vec<TcpListenerDto> {
    let listeners = state.tcp.listeners.lock().unwrap();
    listeners
        .iter()
        .map(|l| TcpListenerDto {
            id: l.id,
            name: l.config.name.clone(),
            mode: l.config.mode.clone(),
            bind_host: l.config.bind_host.clone(),
            listen_port: l.config.listen_port,
            target_host: l.config.target_host.clone(),
            target_port: l.config.target_port,
            client_tls: l.config.client_tls,
            upstream_tls: l.config.upstream_tls,
            protocol: l.config.protocol.clone(),
            framing: l.config.framing.clone(),
            running: l.running,
            active_connections: l.active_connections.load(Ordering::SeqCst),
            total_packets: l.total_packets.load(Ordering::SeqCst),
            last_error: l.last_error.clone(),
            codec_summary: codec_summary_label(&l.config.codec),
            codec: l.config.codec.clone(),
        })
        .collect()
}

pub fn list_tcp_history(state: &AppState) -> Vec<TcpPacketDto> {
    state.tcp.history.lock().unwrap().clone()
}

pub fn tcp_cache_meta(state: &AppState) -> (usize, u64, u64) {
    let hist = state.tcp.history.lock().unwrap();
    let len = hist.len();
    let last_id = hist.last().map(|p| p.id).unwrap_or(0);
    let rev = state.tcp.history_revision.load(Ordering::SeqCst);
    (len, last_id, rev)
}

pub fn get_tcp_packets_by_ids(
    state: &AppState,
    wanted: &HashSet<u64>,
) -> Vec<TcpPacketDto> {
    if wanted.is_empty() {
        return Vec::new();
    }
    let hist = state.tcp.history.lock().unwrap();
    let mut out = Vec::with_capacity(wanted.len());
    for pkt in hist.iter() {
        if wanted.contains(&pkt.id) {
            out.push(pkt.clone());
            if out.len() >= wanted.len() {
                break;
            }
        }
    }
    out
}

fn is_sticky_protocol(proto: &str) -> bool {
    matches!(
        proto,
        "mysql"
            | "postgres"
            | "ssh"
            | "http2"
            | "websocket"
            | "amqp"
            | "mqtt"
            | "smtp"
            | "ftp"
            | "imap"
            | "pop3"
            | "redis"
            | "mongodb"
            | "ldap"
            | "smb"
    )
}

fn push_tcp_packet(
    state: &AppState,
    listener_id: u64,
    connection_id: u64,
    listener_name: &str,
    direction: &str,
    target: &str,
    tls: bool,
    protocol_hint: &str,
    bytes: &[u8],
    edited: bool,
) -> TcpPacketDto {
    let packet_seq = next_packet_seq(state, connection_id);
    let is_tls_passthrough = protocol_hint.eq_ignore_ascii_case("tls_passthrough");
    let sticky_proto = if is_tls_passthrough {
        Some("tls".to_string())
    } else {
        state
            .tcp
            .conn_protocols
            .lock()
            .unwrap()
            .get(&connection_id)
            .cloned()
    };
    let mut parsed = protocols::inspect_payload_with_context(
        bytes,
        if is_tls_passthrough { "auto" } else { protocol_hint },
        sticky_proto.as_deref(),
    );
    if is_tls_passthrough {
        parsed.detected_protocol = "tls_passthrough".to_string();
        if !parsed.summary.starts_with("TlsPassThrough") {
            parsed.summary = format!("TlsPassThrough · {}", parsed.summary);
        }
        if let Some(ref mut meta) = parsed.meta {
            meta.protocol_id = "tls_passthrough".to_string();
            meta.display_name = "TlsPassThrough".to_string();
        }
    } else if is_sticky_protocol(&parsed.detected_protocol) {
        state
            .tcp
            .conn_protocols
            .lock()
            .unwrap()
            .insert(connection_id, parsed.detected_protocol.clone());
    }
    let codec_cfg = resolve_codec_for_listener(state, listener_id);

    let (decrypted_base64, decrypted_parsed, decrypt_error, decrypted_algorithm) =
        if !is_tls_passthrough && codec_cfg.enabled {
            let meta = PacketMeta {
                connection_id,
                packet_seq,
                direction,
                target,
            };
            let mut rt = state.tcp.runtime.lock().unwrap();
            let res = decrypt_packet_detailed(bytes, &parsed, &meta, &codec_cfg, &mut rt, false);
            if res.ok {
                (
                    Some(res.plaintext_base64),
                    Some(res.parsed),
                    None,
                    if res.algorithm.is_empty() {
                        None
                    } else {
                        Some(res.algorithm)
                    },
                )
            } else if res.skipped {
                (None, None, None, None)
            } else {
                (None, None, res.error, None)
            }
        } else {
            (None, None, None, None)
        };

    let id = state.tcp.next_packet_id.fetch_add(1, Ordering::SeqCst);
    let raw_base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let text_preview = parsed.text_utf8.chars().take(160).collect::<String>();
    let (client_pid, client_process) = state
        .tcp
        .conn_processes
        .lock()
        .unwrap()
        .get(&connection_id)
        .cloned()
        .unwrap_or((None, None));
    let dto = TcpPacketDto {
        id,
        listener_id,
        connection_id,
        packet_seq,
        listener_name: listener_name.to_string(),
        time: clock_hms(),
        direction: direction.to_string(),
        target: target.to_string(),
        tls,
        protocol: parsed.detected_protocol.clone(),
        client_pid,
        client_process,
        summary: parsed.summary.clone(),
        length: bytes.len(),
        edited,
        raw_base64,
        hex_preview: parsed.hex_preview.clone(),
        text_preview,
        notes: String::new(),
        highlight: None,
        parsed,
        decrypted_base64,
        decrypted_parsed,
        decrypt_error,
        decrypted_algorithm,
    };

    let mut hist = state.tcp.history.lock().unwrap();
    hist.push(dto.clone());
    let evicted_live_cids: Option<HashSet<u64>> = if hist.len() > MAX_TCP_HISTORY {
        let excess = hist.len() - MAX_TCP_HISTORY;
        hist.drain(0..excess);
        Some(hist.iter().map(|p| p.connection_id).collect())
    } else {
        None
    };
    state.tcp.history_revision.fetch_add(1, Ordering::SeqCst);
    drop(hist);
    if let Some(live_cids) = evicted_live_cids {
        let mut rt = state.tcp.runtime.lock().unwrap();
        rt.vars.retain(|cid, _| live_cids.contains(cid));
        rt.script_sessions.retain(|cid, _| live_cids.contains(cid));
    }
    state.project_db.put_tcp_packet(&dto);
    state.tcp.emit_event("tcp-packet-added", dto.clone());
    crate::project::mark_project_dirty(state);
    dto
}

fn emit_pending_queue(state: &AppState) {
    let list: Vec<TcpInterceptItemDto> = state
        .tcp
        .pending
        .lock()
        .unwrap()
        .iter()
        .map(|p| p.dto.clone())
        .collect();
    state.tcp.emit_event("tcp-intercept-updated", list);
}

fn maybe_intercept_packet(
    state: &AppState,
    listener_id: u64,
    connection_id: u64,
    listener_name: &str,
    direction: &str,
    target: &str,
    tls: bool,
    protocol_hint: &str,
    bytes: Vec<u8>,
    stop_flag: Option<&AtomicBool>,
) -> InterceptDecision {
    if !state.tcp.intercept_enabled.load(Ordering::SeqCst)
        || stop_flag.is_some_and(|sf| sf.load(Ordering::SeqCst))
    {
        return InterceptDecision::Forward(bytes, false);
    }
    if direction == "C->S" && !state.tcp.intercept_c2s.load(Ordering::SeqCst) {
        return InterceptDecision::Forward(bytes, false);
    }
    if direction == "S->C" && !state.tcp.intercept_s2c.load(Ordering::SeqCst) {
        return InterceptDecision::Forward(bytes, false);
    }

    let id = state.tcp.next_intercept_id.fetch_add(1, Ordering::SeqCst);
    let upcoming_seq = {
        let map = state.tcp.conn_seq.lock().unwrap();
        map.get(&connection_id).copied().unwrap_or(0) + 1
    };
    let sticky_proto = state
        .tcp
        .conn_protocols
        .lock()
        .unwrap()
        .get(&connection_id)
        .cloned();
    let parsed = protocols::inspect_payload_with_context(
        &bytes,
        protocol_hint,
        sticky_proto.as_deref(),
    );
    if is_sticky_protocol(&parsed.detected_protocol) {
        state
            .tcp
            .conn_protocols
            .lock()
            .unwrap()
            .insert(connection_id, parsed.detected_protocol.clone());
    }
    let codec_cfg = resolve_codec_for_listener(state, listener_id);

    // Clone only this connection's runtime for preview so stateful stream ciphers do not advance twice
    let (decrypted_base64, decrypted_parsed, decrypt_error, decrypted_algorithm) =
        if codec_cfg.enabled {
            let meta = PacketMeta {
                connection_id,
                packet_seq: upcoming_seq,
                direction,
                target,
            };
            let mut rt_snapshot = state
                .tcp
                .runtime
                .lock()
                .unwrap()
                .clone_for_connection(connection_id);
            let res =
                decrypt_packet_detailed(&bytes, &parsed, &meta, &codec_cfg, &mut rt_snapshot, false);
            if res.ok {
                (
                    Some(res.plaintext_base64),
                    Some(res.parsed),
                    None,
                    if res.algorithm.is_empty() {
                        None
                    } else {
                        Some(res.algorithm)
                    },
                )
            } else if res.skipped {
                (None, None, None, None)
            } else {
                (None, None, res.error, None)
            }
        } else {
            (None, None, None, None)
        };

    let dto = TcpInterceptItemDto {
        id,
        listener_id,
        connection_id,
        packet_seq: upcoming_seq,
        listener_name: listener_name.to_string(),
        held_at: clock_hms(),
        direction: direction.to_string(),
        target: target.to_string(),
        tls,
        protocol: parsed.detected_protocol.clone(),
        summary: parsed.summary.clone(),
        length: bytes.len(),
        raw_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
        parsed,
        decrypted_base64,
        decrypted_parsed,
        decrypt_error,
        decrypted_algorithm,
    };
    let decision_pair = Arc::new((Mutex::new(None), Condvar::new()));
    if listener_id == 0 && !state.proxy.any_running() {
        return InterceptDecision::Forward(bytes, false);
    }
    {
        let mut q = state.tcp.pending.lock().unwrap();
        if !state.tcp.intercept_enabled.load(Ordering::SeqCst)
            || stop_flag.is_some_and(|sf| sf.load(Ordering::SeqCst))
        {
            return InterceptDecision::Forward(bytes, false);
        }
        q.push(PendingTcpIntercept {
            dto,
            decision: Arc::clone(&decision_pair),
        });
    }
    emit_pending_queue(state);

    let (lock, cvar) = &*decision_pair;
    let mut guard = lock.lock().unwrap();
    while guard.is_none() {
        let (g, _) = cvar
            .wait_timeout(guard, Duration::from_millis(250))
            .unwrap();
        guard = g;
        let should_release = !state.tcp.intercept_enabled.load(Ordering::SeqCst)
            || stop_flag.is_some_and(|sf| sf.load(Ordering::SeqCst))
            || (listener_id == 0 && !state.proxy.any_running());
        if guard.is_none() && should_release {
            drop(guard);
            let removed = {
                let mut q = state.tcp.pending.lock().unwrap();
                if let Some(pos) = q.iter().position(|p| p.dto.id == id) {
                    q.remove(pos);
                    true
                } else {
                    false
                }
            };
            if removed {
                emit_pending_queue(state);
                state
                    .tcp
                    .emit_event("tcp-status-changed", current_tcp_status(state));
            }
            let mut final_guard = lock.lock().unwrap();
            return final_guard
                .take()
                .unwrap_or(InterceptDecision::Forward(bytes, false));
        }
    }
    guard.take().unwrap_or(InterceptDecision::Forward(bytes, false))
}

pub fn resolve_intercept_item(
    state: &AppState,
    id: u64,
    action: &str,
    edited_base64: Option<&str>,
) -> Result<(), String> {
    let is_drop = action.eq_ignore_ascii_case("drop");
    let decoded_edit = if !is_drop {
        if let Some(b64) = edited_base64 {
            let trimmed = b64.trim();
            let edited_bytes = base64::engine::general_purpose::STANDARD
                .decode(trimmed.as_bytes())
                .map_err(|e| format!("Invalid edited base64: {}", e))?;
            Some((edited_bytes, trimmed.to_string()))
        } else {
            None
        }
    } else {
        None
    };

    let removed = {
        let mut q = state.tcp.pending.lock().unwrap();
        if let Some(pos) = q.iter().position(|p| p.dto.id == id) {
            Some(q.remove(pos))
        } else {
            None
        }
    };
    let Some(item) = removed else {
        return Err("Intercept item not found".to_string());
    };

    let dec = if is_drop {
        InterceptDecision::Drop
    } else if let Some((edited_bytes, trimmed)) = decoded_edit {
        let changed = trimmed != item.dto.raw_base64;
        InterceptDecision::Forward(edited_bytes, changed)
    } else {
        let orig = base64::engine::general_purpose::STANDARD
            .decode(item.dto.raw_base64.as_bytes())
            .unwrap_or_default();
        InterceptDecision::Forward(orig, false)
    };

    let (lock, cvar) = &*item.decision;
    *lock.lock().unwrap() = Some(dec);
    cvar.notify_all();
    emit_pending_queue(state);
    Ok(())
}

fn release_listener_intercepts(state: &AppState, listener_id: u64) {
    let released: Vec<PendingTcpIntercept> = {
        let mut q = state.tcp.pending.lock().unwrap();
        let mut matching = Vec::new();
        let mut idx = 0;
        while idx < q.len() {
            if q[idx].dto.listener_id == listener_id {
                matching.push(q.remove(idx));
            } else {
                idx += 1;
            }
        }
        matching
    };
    if released.is_empty() {
        return;
    }
    for item in released {
        let orig = base64::engine::general_purpose::STANDARD
            .decode(item.dto.raw_base64.as_bytes())
            .unwrap_or_default();
        let (lock, cvar) = &*item.decision;
        *lock.lock().unwrap() = Some(InterceptDecision::Forward(orig, false));
        cvar.notify_all();
    }
    emit_pending_queue(state);
}

pub fn resolve_all_intercepts(state: &AppState, action: &str) {
    let items: Vec<PendingTcpIntercept> = {
        let mut q = state.tcp.pending.lock().unwrap();
        std::mem::take(&mut *q)
    };
    let drop_all = action.eq_ignore_ascii_case("drop");
    for item in items {
        let dec = if drop_all {
            InterceptDecision::Drop
        } else {
            let orig = base64::engine::general_purpose::STANDARD
                .decode(item.dto.raw_base64.as_bytes())
                .unwrap_or_default();
            InterceptDecision::Forward(orig, false)
        };
        let (lock, cvar) = &*item.decision;
        *lock.lock().unwrap() = Some(dec);
        cvar.notify_all();
    }
    emit_pending_queue(state);
}

// =========================================================================
// Unified Blocking Plain TCP / rustls TLS Endpoint Abstraction
// =========================================================================

enum StreamEndpoint {
    Plain(TcpStream),
    TlsServer(TcpStream, rustls::ServerConnection),
    TlsClient(TcpStream, rustls::ClientConnection),
}

impl StreamEndpoint {
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            StreamEndpoint::Plain(s)
            | StreamEndpoint::TlsServer(s, _)
            | StreamEndpoint::TlsClient(s, _) => s.set_nonblocking(nonblocking),
        }
    }

    fn shutdown_write(&mut self) {
        match self {
            StreamEndpoint::Plain(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            StreamEndpoint::TlsServer(s, conn) => {
                conn.send_close_notify();
                for _ in 0..8 {
                    if !conn.wants_write() {
                        break;
                    }
                    match conn.write_tls(s) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
                let _ = s.shutdown(Shutdown::Write);
            }
            StreamEndpoint::TlsClient(s, conn) => {
                conn.send_close_notify();
                for _ in 0..8 {
                    if !conn.wants_write() {
                        break;
                    }
                    match conn.write_tls(s) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
                let _ = s.shutdown(Shutdown::Write);
            }
        }
    }

    fn shutdown(&self) {
        match self {
            StreamEndpoint::Plain(s)
            | StreamEndpoint::TlsServer(s, _)
            | StreamEndpoint::TlsClient(s, _) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            StreamEndpoint::Plain(sock) => sock.read(buf),
            StreamEndpoint::TlsServer(sock, conn) => {
                match conn.reader().read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() != ErrorKind::WouldBlock => return Err(e),
                    Err(_) => {}
                }
                match conn.read_tls(sock) {
                    Ok(0) => return Ok(0),
                    Ok(_) => {
                        conn.process_new_packets()
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        while conn.wants_write() {
                            match conn.write_tls(sock) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                        match conn.reader().read(buf) {
                            Ok(n) => Ok(n),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                Err(io::Error::from(ErrorKind::WouldBlock))
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            StreamEndpoint::TlsClient(sock, conn) => {
                match conn.reader().read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() != ErrorKind::WouldBlock => return Err(e),
                    Err(_) => {}
                }
                match conn.read_tls(sock) {
                    Ok(0) => return Ok(0),
                    Ok(_) => {
                        conn.process_new_packets()
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        while conn.wants_write() {
                            match conn.write_tls(sock) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                        match conn.reader().read(buf) {
                            Ok(n) => Ok(n),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                Err(io::Error::from(ErrorKind::WouldBlock))
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            StreamEndpoint::Plain(_) => false,
            StreamEndpoint::TlsServer(_, conn) => conn.wants_write(),
            StreamEndpoint::TlsClient(_, conn) => conn.wants_write(),
        }
    }

    fn write_all_reliable_with_deadline(
        &mut self,
        data: &[u8],
        stall_timeout: Duration,
        stop_flag: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut deadline = std::time::Instant::now() + stall_timeout;
        let check_abort = |deadline: std::time::Instant| -> io::Result<()> {
            if stop_flag.is_some_and(|sf| sf.load(Ordering::SeqCst)) {
                return Err(io::Error::new(
                    ErrorKind::Interrupted,
                    "Listener stopped during write",
                ));
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "Peer write stall timeout",
                ));
            }
            Ok(())
        };
        match self {
            StreamEndpoint::Plain(sock) => {
                let mut offset = 0;
                while offset < data.len() {
                    match sock.write(&data[offset..]) {
                        Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                        Ok(n) => {
                            offset += n;
                            deadline = std::time::Instant::now() + stall_timeout;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            check_abort(deadline)?;
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
            StreamEndpoint::TlsServer(sock, conn) => {
                conn.writer().write_all(data)?;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                        Ok(_) => {
                            deadline = std::time::Instant::now() + stall_timeout;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            check_abort(deadline)?;
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
            StreamEndpoint::TlsClient(sock, conn) => {
                conn.writer().write_all(data)?;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                        Ok(_) => {
                            deadline = std::time::Instant::now() + stall_timeout;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            check_abort(deadline)?;
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
        }
    }

    fn write_all_reliable(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_all_reliable_with_deadline(data, RELAY_WRITE_STALL_TIMEOUT, None)
    }
}

struct OutboundQueue {
    buf: VecDeque<u8>,
    eof_pending: bool,
    eof_sent: bool,
    stalled_since: Option<std::time::Instant>,
}

impl OutboundQueue {
    fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            eof_pending: false,
            eof_sent: false,
            stalled_since: None,
        }
    }

    fn push(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.buf.extend(data);
        }
    }

    fn mark_eof(&mut self) {
        self.eof_pending = true;
    }

    fn is_full(&self) -> bool {
        self.buf.len() >= MAX_OUTBOUND_QUEUE_BYTES
    }

    fn has_pending(&self, ep: &StreamEndpoint) -> bool {
        !self.buf.is_empty() || ep.wants_write()
    }

    fn is_finished(&self, ep: &StreamEndpoint) -> bool {
        !self.has_pending(ep) && (!self.eof_pending || self.eof_sent)
    }

    fn flush_nonblocking(
        &mut self,
        ep: &mut StreamEndpoint,
        stall_timeout: Duration,
    ) -> io::Result<bool> {
        let mut progressed = false;
        match ep {
            StreamEndpoint::Plain(sock) => {
                while !self.buf.is_empty() {
                    let (front, _) = self.buf.as_slices();
                    if front.is_empty() {
                        break;
                    }
                    match sock.write(front) {
                        Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                        Ok(n) => {
                            self.buf.drain(..n);
                            progressed = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            StreamEndpoint::TlsServer(sock, conn) => loop {
                if !conn.wants_write() && !self.buf.is_empty() {
                    let (front, _) = self.buf.as_slices();
                    let take = front.len().min(64 * 1024);
                    if take > 0 {
                        conn.writer().write_all(&front[..take])?;
                        self.buf.drain(..take);
                        progressed = true;
                    }
                }
                if !conn.wants_write() {
                    break;
                }
                let mut blocked = false;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                        Ok(_) => {
                            progressed = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            blocked = true;
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                if blocked || self.buf.is_empty() {
                    break;
                }
            },
            StreamEndpoint::TlsClient(sock, conn) => loop {
                if !conn.wants_write() && !self.buf.is_empty() {
                    let (front, _) = self.buf.as_slices();
                    let take = front.len().min(64 * 1024);
                    if take > 0 {
                        conn.writer().write_all(&front[..take])?;
                        self.buf.drain(..take);
                        progressed = true;
                    }
                }
                if !conn.wants_write() {
                    break;
                }
                let mut blocked = false;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                        Ok(_) => {
                            progressed = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            blocked = true;
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                if blocked || self.buf.is_empty() {
                    break;
                }
            },
        }

        if progressed {
            self.stalled_since = None;
        } else if self.has_pending(ep) {
            let since = *self.stalled_since.get_or_insert_with(std::time::Instant::now);
            if since.elapsed() >= stall_timeout {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "Peer write stall timeout",
                ));
            }
        } else {
            self.stalled_since = None;
        }

        if self.eof_pending && !self.eof_sent && !self.has_pending(ep) {
            ep.shutdown_write();
            self.eof_sent = true;
            progressed = true;
        }
        Ok(progressed)
    }
}

fn peek_tls_client_hello_full(
    client: &TcpStream,
    initial_len: usize,
    buf: &mut [u8; 4096],
) -> Vec<u8> {
    let mut total = initial_len.min(buf.len());
    let deadline = std::time::Instant::now() + Duration::from_millis(30);
    loop {
        let want = if total >= 5 {
            let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            5usize.saturating_add(record_len).min(buf.len())
        } else {
            64
        };
        if total >= want || std::time::Instant::now() >= deadline {
            break;
        }
        match client.peek(buf) {
            Ok(0) => break,
            Ok(m) if m > total => total = m.min(buf.len()),
            Ok(_) => thread::sleep(Duration::from_millis(1)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => break,
        }
    }
    buf[..total].to_vec()
}

fn accept_client_tls(
    state: &AppState,
    mut sock: TcpStream,
    fallback_host: &str,
    alpn_override: Option<&[&[u8]]>,
) -> io::Result<(StreamEndpoint, String, Option<String>)> {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
    // Wait briefly for the full TLS ClientHello record (up to 4096 bytes) so fragmented
    // or post-quantum TLS 1.3 ClientHellos (e.g. X25519MLKEM768) still yield SNI & ALPN.
    let mut peek_buf = [0u8; 4096];
    let hello = match sock.peek(&mut peek_buf) {
        Ok(n) if n > 0 => {
            let _ = sock.set_nonblocking(true);
            let full = peek_tls_client_hello_full(&sock, n, &mut peek_buf);
            let _ = sock.set_nonblocking(false);
            full
        }
        _ => Vec::new(),
    };
    let sni = if hello.len() > 5 {
        protocols::extract_tls_sni(&hello)
    } else {
        None
    };
    let alpn_offers = if hello.len() > 5 {
        protocols::extract_tls_alpn(&hello)
    } else {
        Vec::new()
    };
    let pure_h2 = alpn_offers.iter().any(|p| p == "h2")
        && !alpn_offers.iter().any(|p| p == "http/1.1");
    let alpn_slice: &[&[u8]] = match alpn_override {
        Some(slice) => slice,
        None if pure_h2 => &[b"h2"],
        None => &[],
    };
    let cert_host = sni
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if fallback_host.trim().is_empty() {
                "localhost".to_string()
            } else {
                fallback_host.to_string()
            }
        });
    let srv_cfg = state
        .proxy
        .ca()
        .context_for_with_alpn(&cert_host, None, alpn_slice)?;
    let mut conn = rustls::ServerConnection::new(srv_cfg)
        .map_err(|e| io::Error::other(format!("TLS server init failed: {}", e)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    let negotiated_alpn = conn
        .alpn_protocol()
        .and_then(|p| std::str::from_utf8(p).ok())
        .map(|s| s.to_string());
    Ok((StreamEndpoint::TlsServer(sock, conn), cert_host, negotiated_alpn))
}

fn dial_tcp_multi_addr(host: &str, port: u16, timeout_ms: u64) -> io::Result<TcpStream> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let addr_str = if clean.contains(':') {
        format!("[{}]:{}", clean, port)
    } else {
        format!("{}:{}", clean, port)
    };
    let mut addrs: Vec<SocketAddr> = addr_str.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            ErrorKind::AddrNotAvailable,
            format!("Cannot resolve {}", addr_str),
        ));
    }
    // Prefer IPv4 first for `localhost` (macOS resolves ::1 first) AND whenever Transparent TUN
    // outbound interface binding is active (TUN split routes / macOS `-ifscope` are IPv4-first),
    // while still falling back across every resolved address (IPv4 & IPv6).
    if clean.eq_ignore_ascii_case("localhost")
        || rustsuite_core::core::outbound_bind::outbound_interface().is_some()
    {
        addrs.sort_by_key(|a| !a.is_ipv4());
    }
    let per_addr_ms = if addrs.len() > 1 {
        (timeout_ms / addrs.len() as u64).clamp(400, 3000)
    } else {
        timeout_ms
    };
    let mut last_err = None;
    for addr in addrs {
        match rustsuite_core::core::outbound_bind::connect_tcp_timeout(
            &addr,
            Duration::from_millis(per_addr_ms),
        ) {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                return Ok(sock);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other(format!("Failed to connect {}", addr_str))))
}

fn upgrade_upstream_tls(
    sock: TcpStream,
    host: &str,
    tls_sni_override: Option<&str>,
    timeout_ms: u64,
) -> io::Result<StreamEndpoint> {
    upgrade_upstream_tls_with_alpn(sock, host, tls_sni_override, None, timeout_ms)
}

fn upgrade_upstream_tls_with_alpn(
    mut sock: TcpStream,
    host: &str,
    tls_sni_override: Option<&str>,
    alpn: Option<&str>,
    timeout_ms: u64,
) -> io::Result<StreamEndpoint> {
    let _ = sock.set_nonblocking(false);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    let sni_host = tls_sni_override
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(host)
        .trim_start_matches('[')
        .trim_end_matches(']');
    let cli_cfg = match alpn.map(str::trim).filter(|p| !p.is_empty()) {
        Some(proto) => network_config::context(sni_host, &[proto])?,
        None => network_config::context(sni_host, &[])?,
    };
    let server_name = if let Ok(ip) = sni_host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(sni_host.to_string())
            .map_err(|e| io::Error::other(format!("Invalid TLS server name '{}': {}", sni_host, e)))?
    };
    let mut conn = rustls::ClientConnection::new(cli_cfg, server_name)
        .map_err(|e| io::Error::other(format!("TLS client init failed: {}", e)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    Ok(StreamEndpoint::TlsClient(sock, conn))
}

fn connect_upstream(
    host: &str,
    port: u16,
    use_tls: bool,
    tls_sni_override: Option<&str>,
    timeout_ms: u64,
) -> io::Result<StreamEndpoint> {
    let sock = dial_tcp_multi_addr(host, port, timeout_ms)?;
    if !use_tls {
        return Ok(StreamEndpoint::Plain(sock));
    }
    upgrade_upstream_tls(sock, host, tls_sni_override, timeout_ms)
}

/// RFC 1928 SOCKS5 NO-AUTH CONNECT request reader (does NOT send final reply yet so we dial first!).
fn read_socks5_connect_request(stream: &mut TcpStream) -> io::Result<(String, u16)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 {
        return Err(io::Error::other(format!(
            "Unsupported SOCKS version {}",
            hdr[0]
        )));
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods)?;
    // Reply: version 5, NO AUTHENTICATION REQUIRED (0x00)
    stream.write_all(&[0x05, 0x00])?;

    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr)?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        let _ = send_socks5_reply(stream, 0x07, None);
        return Err(io::Error::other("Only SOCKS5 CONNECT command is supported"));
    }
    let target_host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip)?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b)?;
            let mut domain = vec![0u8; len_b[0] as usize];
            stream.read_exact(&mut domain)?;
            String::from_utf8(domain).map_err(|_| io::Error::other("Invalid domain UTF-8"))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip)?;
            Ipv6Addr::from(ip).to_string()
        }
        other => {
            let _ = send_socks5_reply(stream, 0x08, None);
            return Err(io::Error::other(format!("Unsupported SOCKS5 ATYP {}", other)));
        }
    };
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b)?;
    let target_port = u16::from_be_bytes(port_b);
    Ok((target_host, target_port))
}

fn send_socks5_reply(
    stream: &mut TcpStream,
    rep: u8,
    bind_addr: Option<std::net::SocketAddr>,
) -> io::Result<()> {
    let mut pkt = Vec::with_capacity(22);
    pkt.push(0x05);
    pkt.push(rep);
    pkt.push(0x00);
    match bind_addr {
        Some(std::net::SocketAddr::V4(v4)) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(std::net::SocketAddr::V6(v6)) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&v6.ip().octets());
            pkt.extend_from_slice(&v6.port().to_be_bytes());
        }
        None => {
            pkt.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0]);
        }
    }
    stream.write_all(&pkt)
}

fn socks5_error_code(err: &io::Error) -> u8 {
    match err.kind() {
        ErrorKind::ConnectionRefused => 0x05,
        ErrorKind::TimedOut | ErrorKind::AddrNotAvailable => 0x04,
        ErrorKind::PermissionDenied => 0x02,
        _ => 0x01,
    }
}

fn is_tcp_self_loop_target(
    target_host: &str,
    target_port: u16,
    listener_addr: SocketAddr,
) -> bool {
    if target_port == 0 || target_port != listener_addr.port() {
        return false;
    }
    let h = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost")
        || h == "127.0.0.1"
        || h == "::1"
        || h == "0.0.0.0"
        || h == "::"
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() || ip == listener_addr.ip() {
            return true;
        }
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if v4.is_loopback()
                    || v4.is_unspecified()
                    || IpAddr::V4(v4) == listener_addr.ip()
                {
                    return true;
                }
            }
        }
        if listener_addr.ip().is_unspecified() {
            return LocalAddresses::all().iter().any(|addr| {
                let bare = addr.split('%').next().unwrap_or(addr);
                bare.parse::<IpAddr>().ok() == Some(ip)
            });
        }
    }
    false
}

fn is_forward_self_loop(
    bind_host: &str,
    listen_port: u16,
    target_host: &str,
    target_port: u16,
) -> bool {
    if listen_port == 0 || listen_port != target_port {
        return false;
    }
    let bh = bind_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let th = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if bh.eq_ignore_ascii_case(th) {
        return true;
    }
    if let Ok(bind_ip) = bh.parse::<IpAddr>() {
        return is_tcp_self_loop_target(th, target_port, SocketAddr::new(bind_ip, listen_port));
    }
    if bh.eq_ignore_ascii_case("localhost") {
        return is_tcp_self_loop_target(
            th,
            target_port,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port),
        );
    }
    false
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

enum RacePeekResult {
    ClientTls {
        sni: Option<String>,
        alpn: Vec<String>,
    },
    Plain,
}

/// Zero-latency bidirectional race peek:
/// - If upstream sends a greeting banner first (SSH, MySQL, SMTP, FTP, IMAP, POP3) -> Plain in 0ms!
/// - If client sends TLS ClientHello (0x16 0x03 0x00..0x04) -> ClientTls { sni, alpn } in 0ms!
/// - If client sends non-TLS bytes (Redis, HTTP, MQTT, Postgres, custom binary) -> Plain in 0ms!
/// - Only waits up to 150ms when BOTH sides are completely silent (interactive nc).
fn race_detect_tls_or_banner(client: &TcpStream, upstream: &TcpStream) -> RacePeekResult {
    race_detect_tls_or_banner_with_timeout(client, upstream, Duration::from_millis(150))
}

fn race_detect_tls_or_banner_with_timeout(
    client: &TcpStream,
    upstream: &TcpStream,
    silent_timeout: Duration,
) -> RacePeekResult {
    let _ = client.set_nonblocking(true);
    let _ = upstream.set_nonblocking(true);
    let deadline = std::time::Instant::now() + silent_timeout;
    let mut cbuf = [0u8; 4096];
    let mut sbuf = [0u8; 64];
    let mut outcome = RacePeekResult::Plain;

    while std::time::Instant::now() < deadline {
        match client.peek(&mut cbuf) {
            Ok(0) => {
                outcome = RacePeekResult::Plain;
                break;
            }
            Ok(n) if n >= 3 => {
                if cbuf[0] == 0x16 && cbuf[1] == 0x03 && cbuf[2] <= 0x04 {
                    let hello = peek_tls_client_hello_full(client, n, &mut cbuf);
                    let sni = if hello.len() > 5 {
                        protocols::extract_tls_sni(&hello)
                    } else {
                        None
                    };
                    let alpn = if hello.len() > 5 {
                        protocols::extract_tls_alpn(&hello)
                    } else {
                        Vec::new()
                    };
                    outcome = RacePeekResult::ClientTls { sni, alpn };
                } else {
                    outcome = RacePeekResult::Plain;
                }
                break;
            }
            Ok(n) if n > 0 && cbuf[0] != 0x16 => {
                outcome = RacePeekResult::Plain;
                break;
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                outcome = RacePeekResult::Plain;
                break;
            }
        }

        match upstream.peek(&mut sbuf) {
            Ok(0) => {
                outcome = RacePeekResult::Plain;
                break;
            }
            Ok(_) => {
                // Server spoke first (SSH/MySQL/SMTP/FTP/IMAP/POP3) -> definitely plaintext!
                outcome = RacePeekResult::Plain;
                break;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                outcome = RacePeekResult::Plain;
                break;
            }
        }

        thread::sleep(Duration::from_millis(1));
    }

    let _ = client.set_nonblocking(false);
    let _ = upstream.set_nonblocking(false);
    outcome
}

fn handle_tcp_connection(
    state: Arc<AppState>,
    listener_id: u64,
    listener_addr: SocketAddr,
    mut client_raw: TcpStream,
    cfg: TcpListenerConfigDto,
    stop_flag: Arc<AtomicBool>,
    active_counter: Arc<AtomicUsize>,
    packet_counter: Arc<AtomicU64>,
) {
    let _active_guard = ActiveConnGuard(active_counter);
    let conn_id = state.tcp.next_conn_id.fetch_add(1, Ordering::SeqCst);
    let _ = client_raw.set_nonblocking(false);
    let _ = client_raw.set_nodelay(true);
    if let (Ok(peer), Ok(local)) = (client_raw.peer_addr(), client_raw.local_addr()) {
        if peer.ip().is_loopback() {
            if let Some(p) = rustsuite_core::core::process_lookup::lookup_tcp_client(peer, local.port()) {
                state
                    .tcp
                    .conn_processes
                    .lock()
                    .unwrap()
                    .insert(conn_id, (Some(p.pid), Some(p.name)));
            }
        }
    }

    let result: io::Result<()> = (|| {
        let mut passthrough_bypass = false;
        let (
            target_host,
            target_port,
            upstream_raw,
            is_tls_client,
            is_tls_upstream,
            peeked_sni,
            peeked_alpn,
        ) = if cfg.mode == "socks5" {
            let (h, p) = read_socks5_connect_request(&mut client_raw)?;
            if is_tcp_self_loop_target(&h, p, listener_addr) {
                let _ = send_socks5_reply(&mut client_raw, 0x02, None);
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("Refused SOCKS5 self-loop connection to {}:{}", h, p),
                ));
            }
            let up_sock = match dial_tcp_multi_addr(&h, p, 6000) {
                Ok(sock) => sock,
                Err(e) => {
                    let _ = send_socks5_reply(&mut client_raw, socks5_error_code(&e), None);
                    return Err(e);
                }
            };
            send_socks5_reply(&mut client_raw, 0x00, up_sock.local_addr().ok())?;

            let (mut auto_tls, sni, alpn) = if cfg.client_tls {
                match race_detect_tls_or_banner(&client_raw, &up_sock) {
                    RacePeekResult::ClientTls { sni, alpn } => (true, sni, alpn),
                    RacePeekResult::Plain => (false, None, Vec::new()),
                }
            } else {
                (false, None, Vec::new())
            };
            if auto_tls {
                // Only apply TlsPassThrough after TLS ClientHello is confirmed so plaintext
                // TCP connections remain captured and inspectable.
                let pt_entries = TlsPassThrough::entries(&state.ctx.settings());
                let host_matched = TlsPassThrough::matches(&pt_entries, &h, p as i32);
                let sni_matched = sni.as_deref().is_some_and(|sni_name| {
                    TlsPassThrough::matches(&pt_entries, sni_name, p as i32)
                });
                if host_matched || sni_matched {
                    passthrough_bypass = true;
                    auto_tls = false;
                }
            }
            let up_tls = !passthrough_bypass && (auto_tls || cfg.upstream_tls);
            (h, p, up_sock, auto_tls, up_tls, sni, alpn)
        } else {
            if is_tcp_self_loop_target(&cfg.target_host, cfg.target_port, listener_addr) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "Refused forward self-loop connection to {}:{}",
                        cfg.target_host, cfg.target_port
                    ),
                ));
            }
            let up_sock = dial_tcp_multi_addr(&cfg.target_host, cfg.target_port, 6000)?;
            let (client_is_tls, sni, alpn) = if cfg.client_tls {
                match race_detect_tls_or_banner(&client_raw, &up_sock) {
                    RacePeekResult::ClientTls { sni, alpn } => (true, sni, alpn),
                    RacePeekResult::Plain => (false, None, Vec::new()),
                }
            } else {
                (false, None, Vec::new())
            };
            let up_is_tls = cfg.upstream_tls;
            (
                cfg.target_host.clone(),
                cfg.target_port,
                up_sock,
                client_is_tls,
                up_is_tls,
                sni,
                alpn,
            )
        };

        let display_host = peeked_sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&target_host);
        let target_label = format!("{}:{}", display_host, target_port);
        let pure_h2_peeked = peeked_alpn.iter().any(|p| p == "h2")
            && !peeked_alpn.iter().any(|p| p == "http/1.1");
        let client_alpn: Option<&[&[u8]]> = if pure_h2_peeked {
            Some(&[b"h2"])
        } else {
            None
        };
        let (mut client_ep, sni_host, negotiated_alpn) = if is_tls_client {
            accept_client_tls(&state, client_raw, display_host, client_alpn)?
        } else {
            (StreamEndpoint::Plain(client_raw), display_host.to_string(), None)
        };

        let upstream_dial_host = if !target_host.is_empty() {
            target_host.clone()
        } else {
            sni_host.clone()
        };
        let upstream_sni = if !sni_host.trim().is_empty() && sni_host.parse::<IpAddr>().is_err() {
            Some(sni_host.as_str())
        } else {
            peeked_sni.as_deref()
        };
        let want_h2_alpn = negotiated_alpn.as_deref() == Some("h2") || pure_h2_peeked;
        let mut upstream_ep = if is_tls_upstream {
            upgrade_upstream_tls_with_alpn(
                upstream_raw,
                &upstream_dial_host,
                upstream_sni,
                if want_h2_alpn { Some("h2") } else { None },
                8000,
            )?
        } else {
            StreamEndpoint::Plain(upstream_raw)
        };

        client_ep.set_nonblocking(true)?;
        upstream_ep.set_nonblocking(true)?;

        if passthrough_bypass {
            let mut c2s_out = OutboundQueue::new();
            let mut s2c_out = OutboundQueue::new();
            let mut tmp = [0u8; 16 * 1024];
            let mut client_eof = false;
            let mut upstream_eof = false;
            let mut last_activity = std::time::Instant::now();
            while !stop_flag.load(Ordering::SeqCst) {
                let mut progressed = false;
                match c2s_out.flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT) {
                    Ok(true) => progressed = true,
                    Ok(false) => {}
                    Err(_) => break,
                }
                match s2c_out.flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT) {
                    Ok(true) => progressed = true,
                    Ok(false) => {}
                    Err(_) => break,
                }
                if !client_eof && !c2s_out.is_full() {
                    match client_ep.try_read(&mut tmp) {
                        Ok(0) => {
                            client_eof = true;
                            c2s_out.mark_eof();
                            if c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                            progressed = true;
                        }
                        Ok(n) => {
                            progressed = true;
                            c2s_out.push(&tmp[..n]);
                            if c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                        Err(_) => {
                            client_eof = true;
                            c2s_out.mark_eof();
                            let _ = c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                        }
                    }
                }
                if !upstream_eof && !s2c_out.is_full() {
                    match upstream_ep.try_read(&mut tmp) {
                        Ok(0) => {
                            upstream_eof = true;
                            s2c_out.mark_eof();
                            if s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                            progressed = true;
                        }
                        Ok(n) => {
                            progressed = true;
                            s2c_out.push(&tmp[..n]);
                            if s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                        Err(_) => {
                            upstream_eof = true;
                            s2c_out.mark_eof();
                            let _ = s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                        }
                    }
                }
                if client_eof
                    && upstream_eof
                    && c2s_out.is_finished(&upstream_ep)
                    && s2c_out.is_finished(&client_ep)
                {
                    break;
                }
                if progressed {
                    last_activity = std::time::Instant::now();
                } else {
                    if last_activity.elapsed() >= RELAY_IDLE_TIMEOUT {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            }
            client_ep.shutdown();
            upstream_ep.shutdown();
            return Ok(());
        }

        let mut c2s_buf: Vec<u8> = Vec::new();
        let mut s2c_buf: Vec<u8> = Vec::new();
        let mut c2s_out = OutboundQueue::new();
        let mut s2c_out = OutboundQueue::new();
        let mut last_activity = std::time::Instant::now();
        let mut tmp = [0u8; 16 * 1024];
        let mut client_eof = false;
        let mut upstream_eof = false;
        let tls_flag = is_tls_client || is_tls_upstream;

        'relay: while !stop_flag.load(Ordering::SeqCst) {
            let mut progressed = false;

            if c2s_out.flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)? {
                progressed = true;
            }
            if s2c_out.flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)? {
                progressed = true;
            }

            if !client_eof && !c2s_out.is_full() {
                match client_ep.try_read(&mut tmp) {
                    Ok(0) => {
                        client_eof = true;
                        // Flush any residual partial frame on EOF, then propagate FIN half-close!
                        if !c2s_buf.is_empty() {
                            let tail = std::mem::take(&mut c2s_buf);
                            if let InterceptDecision::Forward(out_bytes, edited) =
                                maybe_intercept_packet(
                                    &state,
                                    listener_id,
                                    conn_id,
                                    &cfg.name,
                                    "C->S",
                                    &target_label,
                                    tls_flag,
                                    &cfg.protocol,
                                    tail,
                                    Some(&stop_flag),
                                )
                            {
                                if stop_flag.load(Ordering::SeqCst) {
                                    break 'relay;
                                }
                                c2s_out.push(&out_bytes);
                                let _ = c2s_out
                                    .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                                push_tcp_packet(
                                    &state,
                                    listener_id,
                                    conn_id,
                                    &cfg.name,
                                    "C->S",
                                    &target_label,
                                    tls_flag,
                                    &cfg.protocol,
                                    &out_bytes,
                                    edited,
                                );
                                packet_counter.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        c2s_out.mark_eof();
                        let _ = c2s_out
                            .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                        progressed = true;
                    }
                    Ok(n) => {
                        progressed = true;
                        c2s_buf.extend_from_slice(&tmp[..n]);
                        while let Some(frame) =
                            protocols::pop_next_frame(&mut c2s_buf, &cfg.framing, &cfg.protocol)
                        {
                            match maybe_intercept_packet(
                                &state,
                                listener_id,
                                conn_id,
                                &cfg.name,
                                "C->S",
                                &target_label,
                                tls_flag,
                                &cfg.protocol,
                                frame,
                                Some(&stop_flag),
                            ) {
                                InterceptDecision::Forward(out_bytes, edited) => {
                                    if stop_flag.load(Ordering::SeqCst) {
                                        break 'relay;
                                    }
                                    c2s_out.push(&out_bytes);
                                    c2s_out.flush_nonblocking(
                                        &mut upstream_ep,
                                        RELAY_WRITE_STALL_TIMEOUT,
                                    )?;
                                    push_tcp_packet(
                                        &state,
                                        listener_id,
                                        conn_id,
                                        &cfg.name,
                                        "C->S",
                                        &target_label,
                                        tls_flag,
                                        &cfg.protocol,
                                        &out_bytes,
                                        edited,
                                    );
                                    packet_counter.fetch_add(1, Ordering::SeqCst);
                                }
                                InterceptDecision::Drop => {
                                    // Dropped intentionally by analyst
                                }
                            }
                        }
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(_) => {
                        client_eof = true;
                        c2s_out.mark_eof();
                        let _ = c2s_out
                            .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                    }
                }
            }

            if !upstream_eof && !s2c_out.is_full() {
                match upstream_ep.try_read(&mut tmp) {
                    Ok(0) => {
                        upstream_eof = true;
                        if !s2c_buf.is_empty() {
                            let tail = std::mem::take(&mut s2c_buf);
                            if let InterceptDecision::Forward(out_bytes, edited) =
                                maybe_intercept_packet(
                                    &state,
                                    listener_id,
                                    conn_id,
                                    &cfg.name,
                                    "S->C",
                                    &target_label,
                                    tls_flag,
                                    &cfg.protocol,
                                    tail,
                                    Some(&stop_flag),
                                )
                            {
                                if stop_flag.load(Ordering::SeqCst) {
                                    break 'relay;
                                }
                                s2c_out.push(&out_bytes);
                                let _ = s2c_out
                                    .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                                push_tcp_packet(
                                    &state,
                                    listener_id,
                                    conn_id,
                                    &cfg.name,
                                    "S->C",
                                    &target_label,
                                    tls_flag,
                                    &cfg.protocol,
                                    &out_bytes,
                                    edited,
                                );
                                packet_counter.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        s2c_out.mark_eof();
                        let _ = s2c_out
                            .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                        progressed = true;
                    }
                    Ok(n) => {
                        progressed = true;
                        s2c_buf.extend_from_slice(&tmp[..n]);
                        while let Some(frame) =
                            protocols::pop_next_frame(&mut s2c_buf, &cfg.framing, &cfg.protocol)
                        {
                            match maybe_intercept_packet(
                                &state,
                                listener_id,
                                conn_id,
                                &cfg.name,
                                "S->C",
                                &target_label,
                                tls_flag,
                                &cfg.protocol,
                                frame,
                                Some(&stop_flag),
                            ) {
                                InterceptDecision::Forward(out_bytes, edited) => {
                                    if stop_flag.load(Ordering::SeqCst) {
                                        break 'relay;
                                    }
                                    s2c_out.push(&out_bytes);
                                    s2c_out.flush_nonblocking(
                                        &mut client_ep,
                                        RELAY_WRITE_STALL_TIMEOUT,
                                    )?;
                                    push_tcp_packet(
                                        &state,
                                        listener_id,
                                        conn_id,
                                        &cfg.name,
                                        "S->C",
                                        &target_label,
                                        tls_flag,
                                        &cfg.protocol,
                                        &out_bytes,
                                        edited,
                                    );
                                    packet_counter.fetch_add(1, Ordering::SeqCst);
                                }
                                InterceptDecision::Drop => {}
                            }
                        }
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(_) => {
                        upstream_eof = true;
                        s2c_out.mark_eof();
                        let _ = s2c_out
                            .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                    }
                }
            }

            if client_eof
                && upstream_eof
                && c2s_out.is_finished(&upstream_ep)
                && s2c_out.is_finished(&client_ep)
            {
                break;
            }
            if progressed {
                last_activity = std::time::Instant::now();
            } else {
                if last_activity.elapsed() >= RELAY_IDLE_TIMEOUT {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }

        client_ep.shutdown();
        upstream_ep.shutdown();
        Ok(())
    })();

    cleanup_connection_runtime(&state, conn_id);
    if let Err(err) = result {
        state.ctx.alert(
            Some("tcp-proxy"),
            Some(&format!("{} connection #{} ended: {}", cfg.name, conn_id, err)),
        );
    }
}

/// Handles a non-HTTP TCP/TLS tunnel handed off from the unified proxy port (`:8080`)
/// after content-driven classification determines the stream is NOT HTTP/1.x or WebSocket
/// (e.g., gRPC/HTTP2, MQTT, Redis, PostgreSQL, MySQL, SSH, DNS, Protobuf, custom binary).
pub fn handle_unified_tunnel(
    state: Arc<AppState>,
    tunnel: rustsuite_core::proxy::proxy_server::NonHttpTunnel,
) {
    use rustsuite_core::proxy::proxy_server::TunnelClient;

    let conn_id = state.tcp.next_conn_id.fetch_add(1, Ordering::SeqCst);
    if tunnel.client_pid.is_some() || tunnel.client_process.is_some() {
        state.tcp.conn_processes.lock().unwrap().insert(
            conn_id,
            (tunnel.client_pid, tunnel.client_process.clone()),
        );
    }
    let listener_name = format!("Unified :{}", tunnel.listener_port);
    let display_host = tunnel
        .sni
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&tunnel.target_host)
        .to_string();
    let target_label = format!("{}:{}", display_host, tunnel.target_port);
    let capture_enabled = state.mcp.config.read().unwrap().tcp_capture_enabled;
    let is_tls_passthrough = tunnel.tls_passthrough;

    let result: io::Result<()> = (|| {
        let mut client_ep = match tunnel.client {
            TunnelClient::Plain(s) => {
                let _ = s.set_nodelay(true);
                StreamEndpoint::Plain(s)
            }
            TunnelClient::Tls(s, conn) => {
                let _ = s.set_nodelay(true);
                StreamEndpoint::TlsServer(s, conn)
            }
        };

        let upstream_raw = match tunnel.upstream {
            Some(s) => s,
            None => {
                let dial_host = if !display_host.is_empty()
                    && tunnel.target_host.parse::<IpAddr>().is_ok()
                {
                    display_host.as_str()
                } else {
                    tunnel.target_host.as_str()
                };
                let target_svc = rustsuite_core::core::http_service::HttpService::new(
                    dial_host.to_string(),
                    i32::from(tunnel.target_port),
                    false,
                );
                if state.ctx.live_scan_router().is_some()
                    || rustsuite_core::core::http_client::HttpClient::rerouted(&target_svc)
                {
                    rustsuite_core::core::http_client::HttpClient::open_socket(
                        &target_svc,
                        6000,
                        0,
                    )?
                    .into_plain_tcp()?
                } else {
                    dial_tcp_multi_addr(&tunnel.target_host, tunnel.target_port, 6000)?
                }
            }
        };
        let upstream_sni = if !display_host.is_empty() && display_host.parse::<IpAddr>().is_err() {
            Some(display_host.as_str())
        } else {
            None
        };
        let want_h2_alpn = tunnel.negotiated_alpn.as_deref() == Some("h2")
            || tunnel.initial_client_bytes.starts_with(b"PRI * HTTP/2.0");
        let mut upstream_ep = if tunnel.is_tls && !is_tls_passthrough {
            upgrade_upstream_tls_with_alpn(
                upstream_raw,
                &tunnel.target_host,
                upstream_sni,
                if want_h2_alpn { Some("h2") } else { None },
                8000,
            )?
        } else {
            StreamEndpoint::Plain(upstream_raw)
        };

        client_ep.set_nonblocking(true)?;
        upstream_ep.set_nonblocking(true)?;

        // For TLS Pass-Through connections, forward raw TLS bytes untouched (zero MITM, zero intercept)
        // while logging initial handshake/exchange packets into the TCP tab labeled `TlsPassThrough`
        // (skipping browser-noise & bypassed LLM hosts so TCP history stays clean and high-signal).
        if is_tls_passthrough {
            const MAX_PASSTHROUGH_LOG_PACKETS_PER_DIR: usize = 3;
            let suppress_log = !capture_enabled
                || (state.browser_noise_enabled.load(Ordering::SeqCst)
                    && crate::is_noise_host_match(
                        &state.browser_noise_hosts.read().unwrap(),
                        &display_host,
                        i32::from(tunnel.target_port),
                    ))
                || (state.mcp.config.read().unwrap().bypass_llm_apis
                    && rustsuite_core::proxy::tls_pass_through::TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS
                        .iter()
                        .any(|pat| {
                            rustsuite_core::proxy::tls_pass_through::TlsPassThrough::matches(
                                &[(*pat).to_string()],
                                &display_host,
                                i32::from(tunnel.target_port),
                            )
                        }));

            let mut c2s_logged = 0usize;
            let mut s2c_logged = 0usize;
            let mut c2s_out = OutboundQueue::new();
            let mut s2c_out = OutboundQueue::new();
            if !tunnel.initial_client_bytes.is_empty() {
                if !suppress_log && c2s_logged < MAX_PASSTHROUGH_LOG_PACKETS_PER_DIR {
                    c2s_logged += 1;
                    push_tcp_packet(
                        &state,
                        0,
                        conn_id,
                        &listener_name,
                        "C->S",
                        &target_label,
                        true,
                        "tls_passthrough",
                        &tunnel.initial_client_bytes,
                        false,
                    );
                }
                c2s_out.push(&tunnel.initial_client_bytes);
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut client_eof = false;
            let mut upstream_eof = false;
            let mut last_activity = std::time::Instant::now();
            let mut last_running_check = std::time::Instant::now();
            loop {
                let mut progressed = false;
                match c2s_out.flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT) {
                    Ok(true) => progressed = true,
                    Ok(false) => {}
                    Err(_) => break,
                }
                match s2c_out.flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT) {
                    Ok(true) => progressed = true,
                    Ok(false) => {}
                    Err(_) => break,
                }
                if !client_eof && !c2s_out.is_full() {
                    match client_ep.try_read(&mut tmp) {
                        Ok(0) => {
                            client_eof = true;
                            c2s_out.mark_eof();
                            if c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                            progressed = true;
                        }
                        Ok(n) => {
                            progressed = true;
                            if !suppress_log && c2s_logged < MAX_PASSTHROUGH_LOG_PACKETS_PER_DIR {
                                c2s_logged += 1;
                                push_tcp_packet(
                                    &state,
                                    0,
                                    conn_id,
                                    &listener_name,
                                    "C->S",
                                    &target_label,
                                    true,
                                    "tls_passthrough",
                                    &tmp[..n],
                                    false,
                                );
                            }
                            c2s_out.push(&tmp[..n]);
                            if c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            client_eof = true;
                            c2s_out.mark_eof();
                            let _ = c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                        }
                    }
                }
                if !upstream_eof && !s2c_out.is_full() {
                    match upstream_ep.try_read(&mut tmp) {
                        Ok(0) => {
                            upstream_eof = true;
                            s2c_out.mark_eof();
                            if s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                            progressed = true;
                        }
                        Ok(n) => {
                            progressed = true;
                            if !suppress_log && s2c_logged < MAX_PASSTHROUGH_LOG_PACKETS_PER_DIR {
                                s2c_logged += 1;
                                push_tcp_packet(
                                    &state,
                                    0,
                                    conn_id,
                                    &listener_name,
                                    "S->C",
                                    &target_label,
                                    true,
                                    "tls_passthrough",
                                    &tmp[..n],
                                    false,
                                );
                            }
                            s2c_out.push(&tmp[..n]);
                            if s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            upstream_eof = true;
                            s2c_out.mark_eof();
                            let _ = s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                        }
                    }
                }
                if client_eof
                    && upstream_eof
                    && c2s_out.is_finished(&upstream_ep)
                    && s2c_out.is_finished(&client_ep)
                {
                    break;
                }
                if last_running_check.elapsed() >= Duration::from_millis(50) {
                    if !state.proxy.any_running() {
                        break;
                    }
                    last_running_check = std::time::Instant::now();
                }
                if progressed {
                    last_activity = std::time::Instant::now();
                } else {
                    if last_activity.elapsed() >= RELAY_IDLE_TIMEOUT {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            }
            client_ep.shutdown();
            upstream_ep.shutdown();
            return Ok(());
        }

        // When TCP capture logging is explicitly turned off, still relay transparently so no app breaks
        if !capture_enabled {
            let mut c2s_out = OutboundQueue::new();
            let mut s2c_out = OutboundQueue::new();
            if !tunnel.initial_client_bytes.is_empty() {
                c2s_out.push(&tunnel.initial_client_bytes);
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut client_eof = false;
            let mut upstream_eof = false;
            let mut last_activity = std::time::Instant::now();
            let mut last_running_check = std::time::Instant::now();
            loop {
                let mut progressed = false;
                match c2s_out.flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT) {
                    Ok(true) => progressed = true,
                    Ok(false) => {}
                    Err(_) => break,
                }
                match s2c_out.flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT) {
                    Ok(true) => progressed = true,
                    Ok(false) => {}
                    Err(_) => break,
                }
                if !client_eof && !c2s_out.is_full() {
                    match client_ep.try_read(&mut tmp) {
                        Ok(0) => {
                            client_eof = true;
                            c2s_out.mark_eof();
                            if c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                            progressed = true;
                        }
                        Ok(n) => {
                            progressed = true;
                            c2s_out.push(&tmp[..n]);
                            if c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            client_eof = true;
                            c2s_out.mark_eof();
                            let _ = c2s_out
                                .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                        }
                    }
                }
                if !upstream_eof && !s2c_out.is_full() {
                    match upstream_ep.try_read(&mut tmp) {
                        Ok(0) => {
                            upstream_eof = true;
                            s2c_out.mark_eof();
                            if s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                            progressed = true;
                        }
                        Ok(n) => {
                            progressed = true;
                            s2c_out.push(&tmp[..n]);
                            if s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            upstream_eof = true;
                            s2c_out.mark_eof();
                            let _ = s2c_out
                                .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                        }
                    }
                }
                if client_eof
                    && upstream_eof
                    && c2s_out.is_finished(&upstream_ep)
                    && s2c_out.is_finished(&client_ep)
                {
                    break;
                }
                if last_running_check.elapsed() >= Duration::from_millis(50) {
                    if !state.proxy.any_running() {
                        break;
                    }
                    last_running_check = std::time::Instant::now();
                }
                if progressed {
                    last_activity = std::time::Instant::now();
                } else {
                    if last_activity.elapsed() >= RELAY_IDLE_TIMEOUT {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            }
            client_ep.shutdown();
            upstream_ep.shutdown();
            return Ok(());
        }

        let mut c2s_buf: Vec<u8> = tunnel.initial_client_bytes;
        let mut s2c_buf: Vec<u8> = Vec::new();
        let mut c2s_out = OutboundQueue::new();
        let mut s2c_out = OutboundQueue::new();
        let mut tmp = [0u8; 16 * 1024];
        let mut client_eof = false;
        let mut upstream_eof = false;
        let tls_flag = tunnel.is_tls;

        // Immediately inspect & enqueue any initial client bytes already read during protocol classification!
        while let Some(frame) = protocols::pop_next_frame(&mut c2s_buf, "auto", "auto") {
            match maybe_intercept_packet(
                &state,
                0,
                conn_id,
                &listener_name,
                "C->S",
                &target_label,
                tls_flag,
                "auto",
                frame,
                None,
            ) {
                InterceptDecision::Forward(out_bytes, edited) => {
                    c2s_out.push(&out_bytes);
                    c2s_out.flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)?;
                    push_tcp_packet(
                        &state,
                        0,
                        conn_id,
                        &listener_name,
                        "C->S",
                        &target_label,
                        tls_flag,
                        "auto",
                        &out_bytes,
                        edited,
                    );
                }
                InterceptDecision::Drop => {}
            }
        }

        let mut last_activity = std::time::Instant::now();
        let mut last_running_check = std::time::Instant::now();

        loop {
            let mut progressed = false;

            if c2s_out.flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT)? {
                progressed = true;
            }
            if s2c_out.flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT)? {
                progressed = true;
            }

            if !client_eof && !c2s_out.is_full() {
                match client_ep.try_read(&mut tmp) {
                    Ok(0) => {
                        client_eof = true;
                        if !c2s_buf.is_empty() {
                            let tail = std::mem::take(&mut c2s_buf);
                            if let InterceptDecision::Forward(out_bytes, edited) =
                                maybe_intercept_packet(
                                    &state,
                                    0,
                                    conn_id,
                                    &listener_name,
                                    "C->S",
                                    &target_label,
                                    tls_flag,
                                    "auto",
                                    tail,
                                    None,
                                )
                            {
                                c2s_out.push(&out_bytes);
                                let _ = c2s_out
                                    .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                                push_tcp_packet(
                                    &state,
                                    0,
                                    conn_id,
                                    &listener_name,
                                    "C->S",
                                    &target_label,
                                    tls_flag,
                                    "auto",
                                    &out_bytes,
                                    edited,
                                );
                            }
                        }
                        c2s_out.mark_eof();
                        let _ = c2s_out
                            .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                        progressed = true;
                    }
                    Ok(n) => {
                        progressed = true;
                        c2s_buf.extend_from_slice(&tmp[..n]);
                        while let Some(frame) =
                            protocols::pop_next_frame(&mut c2s_buf, "auto", "auto")
                        {
                            match maybe_intercept_packet(
                                &state,
                                0,
                                conn_id,
                                &listener_name,
                                "C->S",
                                &target_label,
                                tls_flag,
                                "auto",
                                frame,
                                None,
                            ) {
                                InterceptDecision::Forward(out_bytes, edited) => {
                                    c2s_out.push(&out_bytes);
                                    c2s_out.flush_nonblocking(
                                        &mut upstream_ep,
                                        RELAY_WRITE_STALL_TIMEOUT,
                                    )?;
                                    push_tcp_packet(
                                        &state,
                                        0,
                                        conn_id,
                                        &listener_name,
                                        "C->S",
                                        &target_label,
                                        tls_flag,
                                        "auto",
                                        &out_bytes,
                                        edited,
                                    );
                                }
                                InterceptDecision::Drop => {}
                            }
                        }
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(_) => {
                        client_eof = true;
                        c2s_out.mark_eof();
                        let _ = c2s_out
                            .flush_nonblocking(&mut upstream_ep, RELAY_WRITE_STALL_TIMEOUT);
                    }
                }
            }

            if !upstream_eof && !s2c_out.is_full() {
                match upstream_ep.try_read(&mut tmp) {
                    Ok(0) => {
                        upstream_eof = true;
                        if !s2c_buf.is_empty() {
                            let tail = std::mem::take(&mut s2c_buf);
                            if let InterceptDecision::Forward(out_bytes, edited) =
                                maybe_intercept_packet(
                                    &state,
                                    0,
                                    conn_id,
                                    &listener_name,
                                    "S->C",
                                    &target_label,
                                    tls_flag,
                                    "auto",
                                    tail,
                                    None,
                                )
                            {
                                s2c_out.push(&out_bytes);
                                let _ = s2c_out
                                    .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                                push_tcp_packet(
                                    &state,
                                    0,
                                    conn_id,
                                    &listener_name,
                                    "S->C",
                                    &target_label,
                                    tls_flag,
                                    "auto",
                                    &out_bytes,
                                    edited,
                                );
                            }
                        }
                        s2c_out.mark_eof();
                        let _ = s2c_out
                            .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                        progressed = true;
                    }
                    Ok(n) => {
                        progressed = true;
                        s2c_buf.extend_from_slice(&tmp[..n]);
                        while let Some(frame) =
                            protocols::pop_next_frame(&mut s2c_buf, "auto", "auto")
                        {
                            match maybe_intercept_packet(
                                &state,
                                0,
                                conn_id,
                                &listener_name,
                                "S->C",
                                &target_label,
                                tls_flag,
                                "auto",
                                frame,
                                None,
                            ) {
                                InterceptDecision::Forward(out_bytes, edited) => {
                                    s2c_out.push(&out_bytes);
                                    s2c_out.flush_nonblocking(
                                        &mut client_ep,
                                        RELAY_WRITE_STALL_TIMEOUT,
                                    )?;
                                    push_tcp_packet(
                                        &state,
                                        0,
                                        conn_id,
                                        &listener_name,
                                        "S->C",
                                        &target_label,
                                        tls_flag,
                                        "auto",
                                        &out_bytes,
                                        edited,
                                    );
                                }
                                InterceptDecision::Drop => {}
                            }
                        }
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(_) => {
                        upstream_eof = true;
                        s2c_out.mark_eof();
                        let _ = s2c_out
                            .flush_nonblocking(&mut client_ep, RELAY_WRITE_STALL_TIMEOUT);
                    }
                }
            }

            if client_eof
                && upstream_eof
                && c2s_out.is_finished(&upstream_ep)
                && s2c_out.is_finished(&client_ep)
            {
                break;
            }
            if last_running_check.elapsed() >= Duration::from_millis(50) {
                if !state.proxy.any_running() {
                    break;
                }
                last_running_check = std::time::Instant::now();
            }
            if progressed {
                last_activity = std::time::Instant::now();
            } else {
                if last_activity.elapsed() >= RELAY_IDLE_TIMEOUT {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }

        client_ep.shutdown();
        upstream_ep.shutdown();
        Ok(())
    })();

    cleanup_connection_runtime(&state, conn_id);
    if let Err(err) = result {
        state.ctx.alert(
            Some("tcp-proxy"),
            Some(&format!(
                "{} ({}) connection #{} ended: {}",
                listener_name, tunnel.ingress, conn_id, err
            )),
        );
    }
}

fn spawn_listener_thread(
    state: Arc<AppState>,
    listener_id: u64,
    cfg: TcpListenerConfigDto,
    active_counter: Arc<AtomicUsize>,
    packet_counter: Arc<AtomicU64>,
) -> Result<(Arc<AtomicBool>, u16), String> {
    let clean_bind = cfg
        .bind_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let bind_addr = if clean_bind.contains(':') {
        format!("[{}]:{}", clean_bind, cfg.listen_port)
    } else {
        format!("{}:{}", clean_bind, cfg.listen_port)
    };
    let tcp_listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Failed to bind TCP listener on {}: {}", bind_addr, e))?;
    let listener_addr = tcp_listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], cfg.listen_port)));
    let actual_port = listener_addr.port();
    tcp_listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set nonblocking: {}", e))?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    thread::Builder::new()
        .name(format!("rustsuite-tcp-{}", listener_id))
        .spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match tcp_listener.accept() {
                    Ok((stream, _peer)) => {
                        let reserved = {
                            let mut cur = active_counter.load(Ordering::SeqCst);
                            loop {
                                if cur >= MAX_TCP_ACTIVE_CONNECTIONS {
                                    break Err(cur);
                                }
                                match active_counter.compare_exchange_weak(
                                    cur,
                                    cur + 1,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                ) {
                                    Ok(prev) => break Ok(prev),
                                    Err(next) => cur = next,
                                }
                            }
                        };
                        if reserved.is_err() {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let st = Arc::clone(&state);
                        let c = cfg.clone();
                        let sf = Arc::clone(&stop_clone);
                        let ac = Arc::clone(&active_counter);
                        let ac_err = Arc::clone(&active_counter);
                        let pc = Arc::clone(&packet_counter);
                        if thread::Builder::new()
                            .name(format!("rustsuite-tcp-conn-{}", listener_id))
                            .spawn(move || {
                                handle_tcp_connection(
                                    st,
                                    listener_id,
                                    listener_addr,
                                    stream,
                                    c,
                                    sf,
                                    ac,
                                    pc,
                                )
                            })
                            .is_err()
                        {
                            ac_err.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })
        .map_err(|e| format!("Failed to spawn TCP listener thread: {}", e))?;

    Ok((stop_flag, actual_port))
}

pub fn add_and_start_listener(
    state: &Arc<AppState>,
    mut cfg: TcpListenerConfigDto,
    start_now: bool,
) -> Result<TcpListenerDto, String> {
    if cfg.bind_host.trim().is_empty() {
        cfg.bind_host = "127.0.0.1".to_string();
    } else {
        cfg.bind_host = cfg.bind_host.trim().to_string();
    }
    if cfg.mode != "socks5" {
        cfg.mode = "forward".to_string();
        if cfg.target_host.trim().is_empty() {
            return Err("Target host is required for TCP port-forward listener".to_string());
        }
        if cfg.target_port == 0 {
            return Err("Target port must be > 0".to_string());
        }
        if is_forward_self_loop(
            &cfg.bind_host,
            cfg.listen_port,
            &cfg.target_host,
            cfg.target_port,
        ) {
            return Err(
                "Forward listener target cannot point to its own bind address and port (self-loop)"
                    .to_string(),
            );
        }
    }
    if cfg.name.trim().is_empty() {
        cfg.name = if cfg.mode == "socks5" {
            format!("SOCKS5 :{}", cfg.listen_port)
        } else {
            format!("{} -> {}:{}", cfg.protocol.to_uppercase(), cfg.target_host, cfg.target_port)
        };
    }

    let id = state.tcp.next_listener_id.fetch_add(1, Ordering::SeqCst);
    let active_connections = Arc::new(AtomicUsize::new(0));
    let total_packets = Arc::new(AtomicU64::new(0));

    let (running, stop_flag, last_error) = if start_now {
        match spawn_listener_thread(
            Arc::clone(state),
            id,
            cfg.clone(),
            Arc::clone(&active_connections),
            Arc::clone(&total_packets),
        ) {
            Ok((sf, actual_port)) => {
                cfg.listen_port = actual_port;
                (true, Some(sf), None)
            }
            Err(e) => return Err(e),
        }
    } else {
        (false, None, None)
    };

    {
        let mut list = state.tcp.listeners.lock().unwrap();
        list.push(ManagedListener {
            id,
            config: cfg,
            running,
            stop_flag,
            active_connections,
            total_packets,
            last_error,
        });
    }
    state.tcp.emit_event("tcp-status-changed", current_tcp_status(state));
    list_tcp_listeners(state)
        .into_iter()
        .find(|l| l.id == id)
        .ok_or_else(|| "Listener created but missing".to_string())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedTcpListenerDto {
    pub id: u64,
    pub config: TcpListenerConfigDto,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedTcpSessionDto {
    #[serde(default)]
    pub listeners: Vec<SavedTcpListenerDto>,
    #[serde(default)]
    pub packets: Vec<TcpPacketDto>,
    #[serde(default)]
    pub connection_overrides: BTreeMap<u64, BTreeMap<String, TcpKeyValueDto>>,
    #[serde(default)]
    pub default_codec: TcpCodecConfigDto,
}

pub fn snapshot_tcp_session(state: &AppState) -> SavedTcpSessionDto {
    let listeners = state
        .tcp
        .listeners
        .lock()
        .unwrap()
        .iter()
        .map(|l| SavedTcpListenerDto {
            id: l.id,
            config: l.config.clone(),
        })
        .collect();
    let packets = state.tcp.history.lock().unwrap().clone();
    let connection_overrides: BTreeMap<u64, BTreeMap<String, TcpKeyValueDto>> = state
        .tcp
        .connection_overrides
        .read()
        .unwrap()
        .iter()
        .map(|(&k, v)| (k, v.clone()))
        .collect();
    let default_codec = state.tcp.default_codec.read().unwrap().clone();
    SavedTcpSessionDto {
        listeners,
        packets,
        connection_overrides,
        default_codec,
    }
}

pub fn snapshot_tcp_session_meta_only(state: &AppState) -> SavedTcpSessionDto {
    let mut snap = snapshot_tcp_session(state);
    snap.packets.clear();
    snap
}

pub fn clear_tcp_session(state: &AppState) {
    stop_all_tcp_listeners(state);
    state.tcp.listeners.lock().unwrap().clear();
    state.tcp.history.lock().unwrap().clear();
    state.tcp.connection_overrides.write().unwrap().clear();
    state.tcp.conn_seq.lock().unwrap().clear();
    state.tcp.conn_protocols.lock().unwrap().clear();
    state.tcp.conn_processes.lock().unwrap().clear();
    {
        let mut rt = state.tcp.runtime.lock().unwrap();
        rt.clear_all_streams();
        rt.vars.clear();
        rt.script_sessions.clear();
    }
    state.tcp.next_listener_id.store(1, Ordering::SeqCst);
    state.tcp.next_conn_id.store(1, Ordering::SeqCst);
    state.tcp.next_packet_id.store(1, Ordering::SeqCst);
    state.tcp.history_revision.fetch_add(1, Ordering::SeqCst);
    state.tcp.emit_event("tcp-listeners-updated", Vec::<TcpListenerDto>::new());
    state.tcp.emit_event("tcp-history-updated", Vec::<TcpPacketDto>::new());
    state.tcp.emit_event("tcp-status-changed", current_tcp_status(state));
}

pub fn restore_tcp_session(state: &AppState, saved: &SavedTcpSessionDto) {
    let mut max_lid: u64 = 0;
    {
        let mut list = state.tcp.listeners.lock().unwrap();
        list.clear();
        for item in &saved.listeners {
            // Migrate legacy projects: the unified :8080 proxy now handles SOCKS5 + HTTP/WS/TCP
            // natively, so never resurrect a redundant managed :1080 listener on project load.
            if item.config.mode == "socks5" && item.config.name == MANAGED_SOCKS5_NAME {
                continue;
            }
            max_lid = max_lid.max(item.id);
            let pkt_count = saved
                .packets
                .iter()
                .filter(|p| p.listener_id == item.id)
                .count() as u64;
            list.push(ManagedListener {
                id: item.id,
                config: item.config.clone(),
                running: false,
                stop_flag: None,
                active_connections: Arc::new(AtomicUsize::new(0)),
                total_packets: Arc::new(AtomicU64::new(pkt_count)),
                last_error: None,
            });
        }
    }
    state
        .tcp
        .next_listener_id
        .store(max_lid.saturating_add(1).max(1), Ordering::SeqCst);

    let mut max_pid: u64 = 0;
    let mut max_cid: u64 = 0;
    let mut seq_map: HashMap<u64, u64> = HashMap::new();
    for p in &saved.packets {
        max_pid = max_pid.max(p.id);
        max_cid = max_cid.max(p.connection_id);
        let entry = seq_map.entry(p.connection_id).or_insert(0);
        *entry = (*entry).max(p.packet_seq);
    }
    *state.tcp.history.lock().unwrap() = saved.packets.clone();
    state.tcp.history_revision.fetch_add(1, Ordering::SeqCst);
    *state.tcp.conn_seq.lock().unwrap() = seq_map;
    state
        .tcp
        .next_packet_id
        .store(max_pid.saturating_add(1).max(1), Ordering::SeqCst);
    state
        .tcp
        .next_conn_id
        .store(max_cid.saturating_add(1).max(1), Ordering::SeqCst);

    {
        let mut ov = state.tcp.connection_overrides.write().unwrap();
        ov.clear();
        for (&cid, vars) in &saved.connection_overrides {
            ov.insert(cid, vars.clone());
        }
    }
    *state.tcp.default_codec.write().unwrap() = saved.default_codec.clone();
    {
        let overrides = state.tcp.connection_overrides.read().unwrap().clone();
        let mut rt = state.tcp.runtime.lock().unwrap();
        rt.apply_manual_overrides(&overrides);
    }

    state
        .tcp
        .emit_event("tcp-listeners-updated", list_tcp_listeners(state));
    state
        .tcp
        .emit_event("tcp-history-updated", saved.packets.clone());
    state
        .tcp
        .emit_event("tcp-codec-changed", saved.default_codec.clone());
    state
        .tcp
        .emit_event("tcp-status-changed", current_tcp_status(state));
}

#[cfg(test)]
pub fn pick_free_loopback_port(preferred: u16) -> u16 {
    let start = if preferred == 0 {
        DEFAULT_SOCKS5_PORT
    } else {
        preferred
    };
    let end = start.saturating_add(50);
    for port in start..=end {
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    0 // fall back to OS ephemeral port
}

/// Ensures at least one SOCKS5 TCP capture listener is running (auto-creating a managed
/// `127.0.0.1:1080` listener with auto-TLS MITM if none exists).
#[cfg(test)]
pub fn ensure_managed_socks5_listener(state: &Arc<AppState>) -> Result<TcpListenerDto, String> {
    let existing = list_tcp_listeners(state);
    if let Some(running) = existing.iter().find(|l| l.running && l.mode == "socks5") {
        return Ok(running.clone());
    }

    // Re-start an existing stopped managed/custom SOCKS5 listener if present
    if let Some(stopped) = existing
        .iter()
        .find(|l| l.mode == "socks5" && l.name == MANAGED_SOCKS5_NAME)
        .or_else(|| existing.iter().find(|l| l.mode == "socks5"))
    {
        let id = stopped.id;
        let (cfg, ac, pc) = {
            let list = state.tcp.listeners.lock().unwrap();
            let entry = list
                .iter()
                .find(|l| l.id == id)
                .ok_or_else(|| "SOCKS5 listener vanished".to_string())?;
            (
                entry.config.clone(),
                Arc::clone(&entry.active_connections),
                Arc::clone(&entry.total_packets),
            )
        };
        let mut start_cfg = cfg;
        if start_cfg.listen_port > 0
            && TcpListener::bind((start_cfg.bind_host.as_str(), start_cfg.listen_port)).is_err()
        {
            start_cfg.listen_port = pick_free_loopback_port(DEFAULT_SOCKS5_PORT);
        }
        let (sf, actual_port) = spawn_listener_thread(Arc::clone(state), id, start_cfg, ac, pc)?;
        {
            let mut list = state.tcp.listeners.lock().unwrap();
            if let Some(entry) = list.iter_mut().find(|l| l.id == id) {
                if entry.running {
                    sf.store(true, Ordering::SeqCst);
                } else {
                    entry.config.listen_port = actual_port;
                    entry.stop_flag = Some(sf);
                    entry.running = true;
                    entry.last_error = None;
                }
            } else {
                sf.store(true, Ordering::SeqCst);
            }
        }
        let updated = list_tcp_listeners(state);
        state.tcp.emit_event("tcp-listeners-updated", updated.clone());
        state.tcp.emit_event("tcp-status-changed", current_tcp_status(state));
        return updated
            .into_iter()
            .find(|l| l.id == id)
            .ok_or_else(|| "Managed SOCKS5 listener missing after start".to_string());
    }

    let port = pick_free_loopback_port(DEFAULT_SOCKS5_PORT);
    let created = add_and_start_listener(
        state,
        TcpListenerConfigDto {
            name: MANAGED_SOCKS5_NAME.to_string(),
            mode: "socks5".to_string(),
            bind_host: "127.0.0.1".to_string(),
            listen_port: port,
            target_host: String::new(),
            target_port: 0,
            client_tls: true,
            upstream_tls: false,
            protocol: "auto".to_string(),
            framing: "auto".to_string(),
            codec: TcpCodecConfigDto::default(),
        },
        true,
    )?;
    state
        .tcp
        .emit_event("tcp-listeners-updated", list_tcp_listeners(state));
    Ok(created)
}

/// Stops and removes any legacy managed `:1080` SOCKS5 listener so traffic uses the unified
/// single-port `:8080` proxy listener.
pub fn stop_managed_socks5_listener(state: &Arc<AppState>) {
    let mut changed = false;
    {
        let mut list = state.tcp.listeners.lock().unwrap();
        let before = list.len();
        list.retain_mut(|l| {
            if l.config.mode == "socks5" && l.config.name == MANAGED_SOCKS5_NAME {
                if let Some(sf) = l.stop_flag.take() {
                    sf.store(true, Ordering::SeqCst);
                }
                l.running = false;
                false
            } else {
                true
            }
        });
        if list.len() != before {
            changed = true;
        }
    }
    if changed {
        state
            .tcp
            .emit_event("tcp-listeners-updated", list_tcp_listeners(state));
        state
            .tcp
            .emit_event("tcp-status-changed", current_tcp_status(state));
    }
}

pub fn stop_all_tcp_listeners(state: &AppState) {
    let mut list = state.tcp.listeners.lock().unwrap();
    for l in list.iter_mut() {
        if let Some(sf) = l.stop_flag.take() {
            sf.store(true, Ordering::SeqCst);
        }
        l.running = false;
    }
    drop(list);
    resolve_all_intercepts(state, "forward");
}

pub fn execute_tcp_repeater(
    state: &Arc<AppState>,
    req: TcpRepeaterRequestDto,
) -> TcpRepeaterResponseDto {
    let started = std::time::Instant::now();
    let raw_payload = match base64::engine::general_purpose::STANDARD
        .decode(req.payload_base64.trim().as_bytes())
    {
        Ok(b) => b,
        Err(e) => {
            return TcpRepeaterResponseDto {
                connected: false,
                elapsed_ms: 0,
                sent_bytes: 0,
                received_bytes: 0,
                response_base64: String::new(),
                parsed: protocols::inspect_payload(&[], &req.protocol_hint),
                decrypted_base64: None,
                decrypted_parsed: None,
                decrypt_error: None,
                sent_packet_id: None,
                recv_packet_id: None,
                error: Some(format!("Invalid payload base64: {}", e)),
            };
        }
    };

    let codec_cfg = if let Some(ref ov) = req.codec_override {
        ov.clone()
    } else if let Some(lid) = req.codec_listener_id {
        resolve_codec_for_listener(state, lid)
    } else {
        state.tcp.default_codec.read().unwrap().clone()
    };
    let target_label = format!("{}:{}", req.host.trim(), req.port);
    let conn_id = state.tcp.next_conn_id.fetch_add(1, Ordering::SeqCst);
    struct RepeaterCleanupGuard<'a> {
        state: &'a AppState,
        conn_id: u64,
    }
    impl<'a> Drop for RepeaterCleanupGuard<'a> {
        fn drop(&mut self) {
            cleanup_connection_runtime(self.state, self.conn_id);
        }
    }
    let _cleanup_guard = RepeaterCleanupGuard { state, conn_id };
    let mut rep_rt = state
        .tcp
        .runtime
        .lock()
        .unwrap()
        .clone_for_connection(conn_id);

    let payload = if req.auto_encrypt && codec_cfg.enabled {
        let meta = PacketMeta {
            connection_id: conn_id,
            packet_seq: 1,
            direction: "C->S",
            target: &target_label,
        };
        match encrypt_packet(&raw_payload, None, &meta, &codec_cfg, &mut rep_rt) {
            Ok(enc) => enc,
            Err(e) => {
                return TcpRepeaterResponseDto {
                    connected: false,
                    elapsed_ms: 0,
                    sent_bytes: 0,
                    received_bytes: 0,
                    response_base64: String::new(),
                    parsed: protocols::inspect_payload(&[], &req.protocol_hint),
                    decrypted_base64: None,
                    decrypted_parsed: None,
                    decrypt_error: Some(e.clone()),
                    sent_packet_id: None,
                    recv_packet_id: None,
                    error: Some(format!("Auto-encrypt failed: {}", e)),
                };
            }
        }
    } else {
        raw_payload
    };

    let timeout_ms = req.read_timeout_ms.unwrap_or(1500).clamp(150, 15_000);
    let max_read = req.max_read_bytes.unwrap_or(256 * 1024).clamp(1024, 4 * 1024 * 1024);

    let mut ep = match connect_upstream(req.host.trim(), req.port, req.tls, None, 5000) {
        Ok(ep) => ep,
        Err(e) => {
            return TcpRepeaterResponseDto {
                connected: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                sent_bytes: 0,
                received_bytes: 0,
                response_base64: String::new(),
                parsed: protocols::inspect_payload(&[], &req.protocol_hint),
                decrypted_base64: None,
                decrypted_parsed: None,
                decrypt_error: None,
                sent_packet_id: None,
                recv_packet_id: None,
                error: Some(format!("Connect failed: {}", e)),
            };
        }
    };

    let _ = ep.set_nonblocking(true);

    if let Err(e) = ep.write_all_reliable(&payload) {
        ep.shutdown();
        return TcpRepeaterResponseDto {
            connected: true,
            elapsed_ms: started.elapsed().as_millis() as u64,
            sent_bytes: 0,
            received_bytes: 0,
            response_base64: String::new(),
            parsed: protocols::inspect_payload(&[], &req.protocol_hint),
            decrypted_base64: None,
            decrypted_parsed: None,
            decrypt_error: None,
            sent_packet_id: None,
            recv_packet_id: None,
            error: Some(format!("Write failed: {}", e)),
        };
    }

    let rep_listener_id = req.codec_listener_id.unwrap_or(0);
    let sent_dto = push_tcp_packet(
        state,
        rep_listener_id,
        conn_id,
        "TCP Repeater",
        "C->S",
        &target_label,
        req.tls,
        &req.protocol_hint,
        &payload,
        false,
    );

    let mut received = Vec::new();
    let mut buf = [0u8; 8192];
    let read_start = std::time::Instant::now();
    let mut last_data_at: Option<std::time::Instant> = None;

    while received.len() < max_read {
        let elapsed_read = read_start.elapsed().as_millis() as u64;
        if elapsed_read >= timeout_ms {
            break;
        }
        if let Some(last) = last_data_at {
            // Once data arrives, wait 180ms of quiet time before returning cleanly
            if last.elapsed().as_millis() >= 180 {
                break;
            }
        }
        match ep.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                received.extend_from_slice(&buf[..n]);
                last_data_at = Some(std::time::Instant::now());
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    ep.shutdown();

    let recv_packet_id = if !received.is_empty() {
        let rdto = push_tcp_packet(
            state,
            rep_listener_id,
            conn_id,
            "TCP Repeater",
            "S->C",
            &target_label,
            req.tls,
            &req.protocol_hint,
            &received,
            false,
        );
        Some(rdto.id)
    } else {
        None
    };

    let parsed = protocols::inspect_payload(&received, &req.protocol_hint);
    let (decrypted_base64, decrypted_parsed, decrypt_error) = if !received.is_empty() && codec_cfg.enabled {
        let meta = PacketMeta {
            connection_id: conn_id,
            packet_seq: 2,
            direction: "S->C",
            target: &target_label,
        };
        let res = decrypt_packet_detailed(&received, &parsed, &meta, &codec_cfg, &mut rep_rt, false);
        if res.ok {
            (Some(res.plaintext_base64), Some(res.parsed), None)
        } else if res.skipped {
            (None, None, None)
        } else {
            (None, None, res.error)
        }
    } else {
        (None, None, None)
    };
    TcpRepeaterResponseDto {
        connected: true,
        elapsed_ms: started.elapsed().as_millis() as u64,
        sent_bytes: payload.len(),
        received_bytes: received.len(),
        response_base64: base64::engine::general_purpose::STANDARD.encode(&received),
        parsed,
        decrypted_base64,
        decrypted_parsed,
        decrypt_error,
        sent_packet_id: Some(sent_dto.id),
        recv_packet_id,
        error: None,
    }
}

// =========================================================================
// Tauri Commands
// =========================================================================

#[tauri::command]
pub fn tcp_status(state: State<'_, Arc<AppState>>) -> TcpStatusDto {
    current_tcp_status(&state)
}

#[tauri::command]
pub fn tcp_listeners_list(state: State<'_, Arc<AppState>>) -> Vec<TcpListenerDto> {
    list_tcp_listeners(&state)
}

#[tauri::command]
pub fn tcp_listener_add(
    state: State<'_, Arc<AppState>>,
    config: TcpListenerConfigDto,
    start_now: Option<bool>,
) -> Result<TcpListenerDto, String> {
    let res = add_and_start_listener(&state, config, start_now.unwrap_or(true));
    if res.is_ok() {
        crate::mcp::notify_proxy_topology_changed(&state);
    }
    res
}

#[tauri::command]
pub fn tcp_listener_toggle(
    state: State<'_, Arc<AppState>>,
    id: u64,
    running: bool,
) -> Result<TcpListenerDto, String> {
    let (cfg, ac, pc) = {
        let mut list = state.tcp.listeners.lock().unwrap();
        let entry = list
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| "Listener not found".to_string())?;
        if !running {
            if let Some(sf) = entry.stop_flag.take() {
                sf.store(true, Ordering::SeqCst);
            }
            entry.running = false;
            entry.last_error = None;
            drop(list);
            release_listener_intercepts(&state, id);
            state
                .tcp
                .emit_event("tcp-status-changed", current_tcp_status(&state));
            crate::mcp::notify_proxy_topology_changed(&state);
            return list_tcp_listeners(&state)
                .into_iter()
                .find(|l| l.id == id)
                .ok_or_else(|| "Listener not found".to_string());
        }
        if entry.running {
            drop(list);
            return list_tcp_listeners(&state)
                .into_iter()
                .find(|l| l.id == id)
                .ok_or_else(|| "Listener not found".to_string());
        }
        (
            entry.config.clone(),
            Arc::clone(&entry.active_connections),
            Arc::clone(&entry.total_packets),
        )
    };

    match spawn_listener_thread(Arc::clone(&state), id, cfg, ac, pc) {
        Ok((sf, actual_port)) => {
            let mut list = state.tcp.listeners.lock().unwrap();
            let attached = if let Some(entry) = list.iter_mut().find(|l| l.id == id) {
                if entry.running {
                    // Concurrent toggle already started this listener; terminate our duplicate.
                    sf.store(true, Ordering::SeqCst);
                    false
                } else {
                    entry.config.listen_port = actual_port;
                    entry.stop_flag = Some(sf);
                    entry.running = true;
                    entry.last_error = None;
                    true
                }
            } else {
                // Listener was deleted while binding; terminate newly spawned thread immediately.
                sf.store(true, Ordering::SeqCst);
                false
            };
            drop(list);
            if !attached {
                return list_tcp_listeners(&state)
                    .into_iter()
                    .find(|l| l.id == id)
                    .ok_or_else(|| "Listener not found".to_string());
            }
            state
                .tcp
                .emit_event("tcp-status-changed", current_tcp_status(&state));
            crate::mcp::notify_proxy_topology_changed(&state);
            list_tcp_listeners(&state)
                .into_iter()
                .find(|l| l.id == id)
                .ok_or_else(|| "Listener not found".to_string())
        }
        Err(e) => {
            let mut list = state.tcp.listeners.lock().unwrap();
            if let Some(entry) = list.iter_mut().find(|l| l.id == id) {
                entry.running = false;
                entry.last_error = Some(e.clone());
            }
            Err(e)
        }
    }
}

/// Sends a real local MQTT PUBLISH demo packet through the unified proxy port (`:8080` SOCKS5)
/// to a temporary loopback echo server so the user immediately sees captured C->S and S->C frames
/// in TCP History (and verifies end-to-end single-port SOCKS5 -> TCP DPI routing in 1 click).
pub fn send_live_demo_packet(state: &Arc<AppState>) -> Result<Vec<TcpPacketDto>, String> {
    if !state.mcp.config.read().unwrap().tcp_capture_enabled {
        let _ = crate::platform_proxy::set_tcp_capture_enabled(state, true);
    }
    let socks_port = crate::platform_proxy::active_socks5_listener_port(state)
        .or_else(|| crate::mcp::active_proxy_listener_port(state).and_then(|p| u16::try_from(p).ok()))
        .ok_or_else(|| "No unified proxy listener is running. Start a proxy listener in Proxy > Settings first.".to_string())?;

    let echo_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind local TCP demo target: {}", e))?;
    let echo_port = echo_listener
        .local_addr()
        .map_err(|e| format!("Failed to read demo target port: {}", e))?
        .port();

    let echo_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = echo_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf) {
                if n > 0 {
                    // Reply with a valid MQTT PUBLISH ack payload
                    let ack = protocols::build_mqtt_publish(
                        "rustsuite/demo/ack",
                        br#"{"status":"captured","from":"echo-server"}"#,
                        0,
                        false,
                        false,
                        None,
                    );
                    let _ = s.write_all(&ack);
                }
            }
        }
    });

    let demo_wire = protocols::build_mqtt_publish(
        "rustsuite/demo/ping",
        br#"{"hello":"rust-suite-tcp","transport":"unified-socks5"}"#,
        0,
        false,
        false,
        None,
    );

    let mut client = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], socks_port)),
        Duration::from_secs(2),
    )
    .map_err(|e| format!("Failed to connect to unified SOCKS5 :{}: {}", socks_port, e))?;
    let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(2)));

    // RFC 1928 SOCKS5 NO-AUTH greeting + CONNECT 127.0.0.1:echo_port
    client
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 greeting failed: {}", e))?;
    let mut r1 = [0u8; 2];
    client
        .read_exact(&mut r1)
        .map_err(|e| format!("SOCKS5 greeting reply failed: {}", e))?;
    if r1 != [0x05, 0x00] {
        return Err(format!("Unexpected SOCKS5 greeting reply {:02x?}", r1));
    }
    let pb = echo_port.to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
        .map_err(|e| format!("SOCKS5 CONNECT failed: {}", e))?;
    let mut r2 = [0u8; 10];
    client
        .read_exact(&mut r2)
        .map_err(|e| format!("SOCKS5 CONNECT reply failed: {}", e))?;
    if r2[0] != 0x05 || r2[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT refused (REP=0x{:02x})", r2[1]));
    }

    client
        .write_all(&demo_wire)
        .map_err(|e| format!("Demo packet send failed: {}", e))?;
    let mut resp = [0u8; 512];
    let _ = client.read(&mut resp);
    drop(client);
    let _ = echo_thread.join();

    // Give proxy thread a moment to append both C->S and S->C packets to history
    thread::sleep(Duration::from_millis(60));
    Ok(list_tcp_history(state))
}

#[tauri::command]
pub async fn tcp_send_demo_packet(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<TcpPacketDto>, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || send_live_demo_packet(&st))
        .await
        .map_err(|e| format!("TCP demo packet task failed: {}", e))?
}

pub fn delete_listener(state: &Arc<AppState>, id: u64) -> bool {
    let mut list = state.tcp.listeners.lock().unwrap();
    let removed_any = if let Some(pos) = list.iter().position(|l| l.id == id) {
        let removed = list.remove(pos);
        if let Some(sf) = removed.stop_flag {
            sf.store(true, Ordering::SeqCst);
        }
        true
    } else {
        false
    };
    drop(list);
    if removed_any {
        release_listener_intercepts(state, id);
        state
            .tcp
            .emit_event("tcp-listeners-updated", list_tcp_listeners(state));
        state
            .tcp
            .emit_event("tcp-status-changed", current_tcp_status(state));
        crate::mcp::notify_proxy_topology_changed(state);
    }
    removed_any
}

#[tauri::command]
pub fn tcp_listener_delete(state: State<'_, Arc<AppState>>, id: u64) -> Vec<TcpListenerDto> {
    let _ = delete_listener(&state, id);
    list_tcp_listeners(&state)
}

#[tauri::command]
pub fn tcp_set_intercept(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
    c2s: Option<bool>,
    s2c: Option<bool>,
) -> TcpStatusDto {
    state.tcp.intercept_enabled.store(enabled, Ordering::SeqCst);
    if let Some(v) = c2s {
        state.tcp.intercept_c2s.store(v, Ordering::SeqCst);
    }
    if let Some(v) = s2c {
        state.tcp.intercept_s2c.store(v, Ordering::SeqCst);
    }
    if !enabled {
        resolve_all_intercepts(&state, "forward");
    }
    let st = current_tcp_status(&state);
    state.tcp.emit_event("tcp-status-changed", st.clone());
    st
}

#[tauri::command]
pub fn tcp_history_list(state: State<'_, Arc<AppState>>) -> Vec<TcpPacketDto> {
    list_tcp_history(&state)
}

#[tauri::command]
pub fn tcp_history_clear(state: State<'_, Arc<AppState>>) {
    state.tcp.history.lock().unwrap().clear();
    state.project_db.clear_tcp_history();
    {
        let mut rt = state.tcp.runtime.lock().unwrap();
        rt.vars.clear();
        rt.script_sessions.clear();
    }
    state.tcp.history_revision.fetch_add(1, Ordering::SeqCst);
    state
        .tcp
        .emit_event("tcp-status-changed", current_tcp_status(&state));
    state.attack_surface.bump_and_emit("tcp_cleared");
}

#[tauri::command]
pub fn tcp_intercept_list(state: State<'_, Arc<AppState>>) -> Vec<TcpInterceptItemDto> {
    state
        .tcp
        .pending
        .lock()
        .unwrap()
        .iter()
        .map(|p| p.dto.clone())
        .collect()
}

#[tauri::command]
pub fn tcp_intercept_resolve(
    state: State<'_, Arc<AppState>>,
    id: u64,
    action: String,
    edited_base64: Option<String>,
) -> Result<(), String> {
    resolve_intercept_item(&state, id, &action, edited_base64.as_deref())
}

#[tauri::command]
pub fn tcp_intercept_resolve_all(state: State<'_, Arc<AppState>>, action: String) {
    resolve_all_intercepts(&state, &action);
}

#[tauri::command]
pub async fn tcp_repeater_send(
    state: State<'_, Arc<AppState>>,
    request: TcpRepeaterRequestDto,
) -> Result<TcpRepeaterResponseDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || execute_tcp_repeater(&st, request))
        .await
        .map_err(|e| format!("TCP repeater join error: {}", e))
}

#[tauri::command]
pub fn protocol_build_mqtt_publish(
    topic: String,
    payload: String,
    payload_encoding: Option<String>,
    qos: u8,
    retain: bool,
    dup: bool,
    packet_id: Option<u16>,
) -> Result<String, String> {
    let payload_bytes = match payload_encoding.as_deref().unwrap_or("utf8") {
        "hex" => protocols::hex_to_bytes(&payload)?,
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(payload.trim().as_bytes())
            .map_err(|e| format!("Invalid base64: {}", e))?,
        _ => payload.into_bytes(),
    };
    let wire = protocols::build_mqtt_publish(&topic, &payload_bytes, qos, retain, dup, packet_id);
    Ok(base64::engine::general_purpose::STANDARD.encode(wire))
}

#[tauri::command]
pub fn protocol_build_mqtt_connect(
    client_id: String,
    username: Option<String>,
    password: Option<String>,
    keep_alive: Option<u16>,
    clean_session: Option<bool>,
) -> String {
    let wire = protocols::build_mqtt_connect(
        &client_id,
        username.as_deref(),
        password.as_deref(),
        keep_alive.unwrap_or(60),
        clean_session.unwrap_or(true),
    );
    base64::engine::general_purpose::STANDARD.encode(wire)
}

#[tauri::command]
pub fn protocol_build_mqtt_subscribe(packet_id: u16, topic: String, qos: u8) -> String {
    let wire = protocols::build_mqtt_subscribe(packet_id, &topic, qos);
    base64::engine::general_purpose::STANDARD.encode(wire)
}

#[tauri::command]
pub fn protocol_encode_protobuf(
    fields: Vec<ProtobufFieldEditDto>,
    grpc_frame: Option<bool>,
    compressed: Option<bool>,
) -> Result<String, String> {
    let wire = if grpc_frame.unwrap_or(false) {
        protocols::encode_grpc_frame(compressed.unwrap_or(false), &fields)?
    } else {
        protocols::encode_protobuf_fields(&fields)?
    };
    Ok(base64::engine::general_purpose::STANDARD.encode(wire))
}

#[tauri::command]
pub fn tcp_codec_get(
    state: State<'_, Arc<AppState>>,
    listener_id: Option<u64>,
) -> TcpCodecConfigDto {
    current_tcp_codec(&state, listener_id)
}

#[tauri::command]
pub fn tcp_codec_save(
    state: State<'_, Arc<AppState>>,
    config: TcpCodecConfigDto,
    listener_id: Option<u64>,
    redecrypt_history: Option<bool>,
) -> TcpCodecSaveResultDto {
    save_tcp_codec_and_redecrypt(&state, listener_id, config, redecrypt_history.unwrap_or(true))
}

#[tauri::command]
pub fn tcp_codec_decrypt_preview(
    state: State<'_, Arc<AppState>>,
    raw_base64: String,
    config: TcpCodecConfigDto,
    direction: Option<String>,
    target: Option<String>,
    connection_id: Option<u64>,
    packet_seq: Option<u64>,
    verify_round_trip: Option<bool>,
) -> Result<TcpCodecDecryptResultDto, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(raw_base64.trim().as_bytes())
        .map_err(|e| format!("Invalid base64: {}", e))?;
    let orig_parsed = protocols::inspect_payload(&raw, "auto");
    let mut cfg = config;
    cfg.enabled = true;
    let dir = direction.unwrap_or_else(|| "C->S".to_string());
    let tgt = target.unwrap_or_default();
    let cid = connection_id.unwrap_or(0);
    let seq = packet_seq.unwrap_or(1);
    let mut rt_snapshot = state.tcp.runtime.lock().unwrap().clone_for_connection(cid);
    // Apply latest manual overrides so preview immediately reflects per-connection keys
    let overrides = state.tcp.connection_overrides.read().unwrap().clone();
    rt_snapshot.apply_manual_overrides(&overrides);
    // Reset stream state for isolated single-packet preview unless replaying history
    rt_snapshot.clear_all_streams();
    let meta = PacketMeta {
        connection_id: cid,
        packet_seq: seq,
        direction: &dir,
        target: &tgt,
    };
    Ok(decrypt_packet_detailed(
        &raw,
        &orig_parsed,
        &meta,
        &cfg,
        &mut rt_snapshot,
        verify_round_trip.unwrap_or(true),
    ))
}

#[tauri::command]
pub fn tcp_codec_encrypt_payload(
    state: State<'_, Arc<AppState>>,
    plaintext_base64: String,
    orig_base64: Option<String>,
    config: Option<TcpCodecConfigDto>,
    listener_id: Option<u64>,
    direction: Option<String>,
    connection_id: Option<u64>,
) -> Result<String, String> {
    let pt = base64::engine::general_purpose::STANDARD
        .decode(plaintext_base64.trim().as_bytes())
        .map_err(|e| format!("Invalid plaintext base64: {}", e))?;
    let orig_bytes = match orig_base64 {
        Some(ref b64) if !b64.trim().is_empty() => Some(
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim().as_bytes())
                .map_err(|e| format!("Invalid original base64: {}", e))?,
        ),
        _ => None,
    };
    let cfg = config.unwrap_or_else(|| current_tcp_codec(&state, listener_id));
    let dir = direction.unwrap_or_else(|| "C->S".to_string());
    let cid = connection_id.unwrap_or(0);
    let mut rt_snapshot = state.tcp.runtime.lock().unwrap().clone_for_connection(cid);
    let overrides = state.tcp.connection_overrides.read().unwrap().clone();
    rt_snapshot.apply_manual_overrides(&overrides);
    let meta = PacketMeta {
        connection_id: cid,
        packet_seq: 1,
        direction: &dir,
        target: "",
    };
    let encrypted = encrypt_packet(&pt, orig_bytes.as_deref(), &meta, &cfg, &mut rt_snapshot)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
}

#[tauri::command]
pub fn tcp_codec_profiles_list(state: State<'_, Arc<AppState>>) -> Vec<TcpCodecProfileDto> {
    list_tcp_codec_profiles(&state)
}

#[tauri::command]
pub fn tcp_codec_profile_save(
    state: State<'_, Arc<AppState>>,
    profile: TcpCodecProfileDto,
) -> Vec<TcpCodecProfileDto> {
    save_tcp_codec_profile(&state, profile)
}

#[tauri::command]
pub fn tcp_connection_keys_get(
    state: State<'_, Arc<AppState>>,
    connection_id: u64,
) -> TcpConnectionKeysDto {
    get_tcp_connection_keys(&state, connection_id)
}

#[tauri::command]
pub fn tcp_connection_keys_set(
    state: State<'_, Arc<AppState>>,
    connection_id: u64,
    overrides: BTreeMap<String, TcpKeyValueDto>,
    redecrypt_history: Option<bool>,
) -> TcpConnectionKeysSaveResultDto {
    set_tcp_connection_keys(
        &state,
        connection_id,
        overrides,
        redecrypt_history.unwrap_or(true),
    )
}

#[cfg(test)]
mod tcp_proxy_tests {
    use super::*;

    fn make_tcp_test_state() -> Arc<AppState> {
        rustsuite_core::core::settings::Settings::enable_test_store();
        let ctx = SuiteContext::new_isolated();
        let tmp_ca = crate::project::unique_test_temp_dir("rustsuite-tcp-ca");
        let _ = fs::create_dir_all(&tmp_ca);
        let proxy = ProxyServer::new(ctx.clone(), &tmp_ca).expect("proxy init");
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
            project: RwLock::new(project::ProjectSessionState::default()),
            project_db: Arc::new(crate::project_db::ProjectDbManager::new_ephemeral_for_tests()),
            workspace_state: RwLock::new(serde_json::Value::Null),
            mcp: Arc::new(mcp::McpManager::new(mcp::McpConfigDto::default())),
            tcp: Arc::new(TcpProxyManager::new()),
            attack_surface: Arc::new(crate::attack_surface::AttackSurfaceManager::new()),
            tun: Arc::new(crate::tun_capture::TunManager::new(false)),
        });
        crate::bind_unified_non_http_handler(&state);
        state
    }

    #[test]
    fn tcp_forward_proxy_captures_and_intercept_edits_mqtt_publish() {
        let state = make_tcp_test_state();

        // Spawn mock upstream MQTT echo server that returns CONNACK / PUBACK
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let received_on_server = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let rec_clone = Arc::clone(&received_on_server);
        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf) {
                rec_clone.lock().unwrap().push(buf[..n].to_vec());
                // Send MQTT PUBACK for packet id 9
                let _ = s.write_all(&[0x40, 0x02, 0x00, 0x09]);
            }
        });

        let listener = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "MQTT Test".to_string(),
                mode: "forward".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: up_port,
                client_tls: false,
                upstream_tls: false,
                protocol: "mqtt".to_string(),
                framing: "mqtt".to_string(),
                codec: TcpCodecConfigDto::default(),
            },
            true,
        )
        .expect("start listener");

        // Turn on live C->S intercept
        state.tcp.intercept_enabled.store(true, Ordering::SeqCst);
        state.tcp.intercept_c2s.store(true, Ordering::SeqCst);

        let proxy_port = listener.listen_port;
        let client_thread = thread::spawn(move || {
            let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
            let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
            let orig_pub =
                protocols::build_mqtt_publish("home/lock", b"lock", 1, false, false, Some(9));
            c.write_all(&orig_pub).unwrap();
            let mut reply = [0u8; 64];
            let n = c.read(&mut reply).unwrap();
            reply[..n].to_vec()
        });

        // Wait for packet to hit intercept queue, then tamper "lock" -> "unlock"!
        let mut held_id = None;
        for _ in 0..80 {
            let q = state.tcp.pending.lock().unwrap();
            if let Some(first) = q.first() {
                assert_eq!(first.dto.protocol, "mqtt");
                assert_eq!(
                    first.dto.parsed.mqtt.as_ref().unwrap().topic.as_deref(),
                    Some("home/lock")
                );
                held_id = Some(first.dto.id);
                break;
            }
            drop(q);
            thread::sleep(Duration::from_millis(25));
        }
        let id = held_id.expect("packet should be held in intercept queue");
        let tampered =
            protocols::build_mqtt_publish("home/lock", b"unlock", 1, false, false, Some(9));
        let tampered_b64 = base64::engine::general_purpose::STANDARD.encode(&tampered);
        resolve_intercept_item(&state, id, "forward", Some(&tampered_b64)).unwrap();

        let reply = client_thread.join().unwrap();
        up_thread.join().unwrap();
        assert_eq!(reply, vec![0x40, 0x02, 0x00, 0x09]);

        // Verify upstream actually received the tampered "unlock" payload
        let server_got = received_on_server.lock().unwrap().clone();
        assert_eq!(server_got.len(), 1);
        let parsed_srv = protocols::parse_mqtt_packet(&server_got[0]).unwrap();
        assert_eq!(parsed_srv.payload_utf8.as_deref(), Some("unlock"));

        // Verify history logged both edited C->S PUBLISH and S->C PUBACK
        let hist = list_tcp_history(&state);
        assert!(hist.len() >= 2);
        assert!(hist.iter().any(|p| p.direction == "C->S" && p.edited && p.protocol == "mqtt"));
        assert!(hist.iter().any(|p| p.direction == "S->C" && p.summary.contains("PUBACK")));

        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn socks5_proxy_relays_grpc_protobuf_and_captures_structured_fields() {
        let state = make_tcp_test_state();

        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        });

        let socks = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "SOCKS5 Auto".to_string(),
                mode: "socks5".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 0,
                target_host: String::new(),
                target_port: 0,
                client_tls: false,
                upstream_tls: false,
                protocol: "auto".to_string(),
                framing: "auto".to_string(),
                codec: TcpCodecConfigDto::default(),
            },
            true,
        )
        .expect("start socks5");

        let mut c = TcpStream::connect(("127.0.0.1", socks.listen_port)).unwrap();
        let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
        // SOCKS5 greeting
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut r1 = [0u8; 2];
        c.read_exact(&mut r1).unwrap();
        assert_eq!(r1, [0x05, 0x00]);
        // SOCKS5 CONNECT 127.0.0.1:up_port
        let pb = up_port.to_be_bytes();
        c.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
            .unwrap();
        let mut r2 = [0u8; 10];
        c.read_exact(&mut r2).unwrap();
        assert_eq!(r2[1], 0x00);

        // Send a gRPC protobuf frame over the SOCKS5 tunnel
        let grpc_wire = protocols::encode_grpc_frame(
            false,
            &[ProtobufFieldEditDto {
                field_number: 1,
                wire_type: "length_delimited".to_string(),
                value: "hello-grpc".to_string(),
                value_encoding: Some("utf8".to_string()),
                nested: None,
            }],
        )
        .unwrap();
        c.write_all(&grpc_wire).unwrap();
        let mut echoed = vec![0u8; grpc_wire.len()];
        c.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, grpc_wire);
        drop(c);
        up_thread.join().unwrap();

        let hist = list_tcp_history(&state);
        assert!(hist.iter().any(|p| p.protocol == "grpc"
            && p.parsed
                .grpc
                .as_ref()
                .is_some_and(|g| g.fields[0].string_value.as_deref() == Some("hello-grpc"))));

        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn managed_socks5_listener_starts_reuses_and_stops_cleanly() {
        let state = make_tcp_test_state();
        let first = ensure_managed_socks5_listener(&state).expect("ensure managed socks5");
        assert!(first.running);
        assert_eq!(first.mode, "socks5");
        assert!(first.client_tls);
        assert!(first.listen_port > 0);

        // Calling ensure again reuses the running listener without creating duplicates
        let second = ensure_managed_socks5_listener(&state).expect("reuse managed socks5");
        assert_eq!(first.id, second.id);
        assert_eq!(list_tcp_listeners(&state).len(), 1);

        stop_managed_socks5_listener(&state);
        let after_stop = list_tcp_listeners(&state);
        assert!(after_stop.is_empty(), "legacy managed SOCKS5 listener should be removed cleanly");

        // Starting again creates a fresh listener if explicitly requested
        let restarted = ensure_managed_socks5_listener(&state).expect("restart managed socks5");
        assert!(restarted.running);

        // Live 3-point capture diagnostics must verify real RFC 1928 SOCKS5 TCP roundtrip
        let diag = crate::platform_proxy::diagnose_capture(&state);
        assert!(diag.socks5_listening);
        assert!(
            diag.socks5_probe_ok,
            "SOCKS5 roundtrip probe must pass: {}",
            diag.socks5_probe_detail
        );
        assert!(diag.socks5_probe_detail.contains("relayed TCP roundtrip"));

        // 1-click live demo packet must record both C->S and S->C MQTT packets in history
        let demo_hist = send_live_demo_packet(&state).expect("send live demo packet");
        assert!(demo_hist.iter().any(|p| p.direction == "C->S" && p.protocol == "mqtt"));
        assert!(demo_hist.iter().any(|p| p.direction == "S->C" && p.protocol == "mqtt"));

        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn per_listener_codec_aes_cbc_length_header_and_retroactive_redecrypt() {
        let state = make_tcp_test_state();
        let listener = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "HTS Forward".to_string(),
                mode: "forward".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: 9100,
                client_tls: false,
                upstream_tls: false,
                protocol: "raw".to_string(),
                framing: "len2_be".to_string(),
                codec: TcpCodecConfigDto::default(),
            },
            false,
        )
        .expect("create listener");

        let key = b"0123456789abcdef";
        let iv: [u8; 16] = *b"fedcba9876543210";
        let pt = br#"{"cmd":"ORDER","code":"005930","qty":10}"#;
        let ct = crate::tcp_codec::aes_cbc_encrypt(key, &iv, pt, "pkcs7").unwrap();

        let body_len = (16 + ct.len()) as u16;
        let mut frame = Vec::new();
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.extend_from_slice(&iv);
        frame.extend_from_slice(&ct);

        // Capture BEFORE configuring decryption key on this listener
        let pkt = push_tcp_packet(
            &state,
            listener.id,
            1,
            "HTS Forward",
            "C->S",
            "hts.finance.internal:9100",
            false,
            "raw",
            &frame,
            false,
        );
        assert!(pkt.decrypted_base64.is_none());

        // Save per-listener codec -> retroactively decrypts history belonging to that listener!
        let cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "aes-cbc".to_string(),
                    key: "0123456789abcdef".to_string(),
                    iv_mode: "prepend".to_string(),
                    iv_len: 16,
                    ..TcpCodecStageDto::default()
                }],
                framing: TcpFramingRuleDto {
                    target_scope: "offset".to_string(),
                    skip_prefix_bytes: 2,
                    length_field_kind: "u16_be".to_string(),
                    length_field_offset: 0,
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };
        let saved = save_tcp_codec_and_redecrypt(&state, Some(listener.id), cfg.clone(), true);
        assert_eq!(saved.packets.len(), 1);
        assert!(saved
            .listener
            .as_ref()
            .unwrap()
            .codec_summary
            .contains("AES-CBC"));
        let dec = saved.packets[0]
            .decrypted_parsed
            .as_ref()
            .expect("retroactively decrypted");
        assert!(dec.text_utf8.contains("005930"));

        // Edit plaintext to a longer payload -> re-encrypt auto-recalculates 2B BE length header!
        let new_pt = br#"{"cmd":"ORDER","code":"005930","qty":999999,"account":"admin"}"#;
        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 1,
            packet_seq: 1,
            direction: "C->S",
            target: "hts.finance.internal:9100",
        };
        let re_enc = encrypt_packet(new_pt, Some(&frame), &meta, &cfg, &mut rt).expect("re-encrypt");
        let new_len = u16::from_be_bytes([re_enc[0], re_enc[1]]) as usize;
        assert_eq!(new_len, re_enc.len() - 2);

        let re_parsed = protocols::inspect_payload(&re_enc, "raw");
        let re_dec = decrypt_packet_detailed(&re_enc, &re_parsed, &meta, &cfg, &mut rt, true);
        assert!(re_dec.ok);
        assert_eq!(re_dec.parsed.text_utf8, String::from_utf8_lossy(new_pt));
        assert_eq!(re_dec.round_trip_ok, Some(true));
    }

    #[test]
    fn tcp_codec_mqtt_payload_base64_aes_cbc_and_connection_key_override() {
        let state = make_tcp_test_state();
        let key = b"supersecretkey16";
        let iv: [u8; 16] = *b"1234567890abcdef";
        let pt = br#"{"door":"front","open":false}"#;
        let ct = crate::tcp_codec::aes_cbc_encrypt(key, &iv, pt, "pkcs7").unwrap();
        let ct_b64 = base64::engine::general_purpose::STANDARD.encode(&ct);
        let mqtt_wire = protocols::build_mqtt_publish(
            "iot/door/1",
            ct_b64.as_bytes(),
            1,
            false,
            false,
            Some(7),
        );

        let cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![
                    TcpCodecStageDto {
                        kind: "base64".to_string(),
                        ..TcpCodecStageDto::default()
                    },
                    TcpCodecStageDto {
                        kind: "aes-cbc".to_string(),
                        key_var: "session_key".to_string(),
                        iv: "1234567890abcdef".to_string(),
                        ..TcpCodecStageDto::default()
                    },
                ],
                framing: TcpFramingRuleDto {
                    target_scope: "mqtt_payload".to_string(),
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };

        let listener = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "MQTT Encrypted".to_string(),
                mode: "forward".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: 1883,
                client_tls: false,
                upstream_tls: false,
                protocol: "mqtt".to_string(),
                framing: "mqtt".to_string(),
                codec: cfg.clone(),
            },
            false,
        )
        .expect("create mqtt listener");

        // Capture without key yet -> fails decryption cleanly
        let p = push_tcp_packet(
            &state,
            listener.id,
            42,
            "MQTT Encrypted",
            "C->S",
            "mqtt.iot:8883",
            true,
            "mqtt",
            &mqtt_wire,
            false,
        );
        assert!(p.decrypted_base64.is_none());

        // Inject per-connection key override for connection #42 -> retroactively decrypts!
        let mut ov = BTreeMap::new();
        ov.insert(
            "session_key".to_string(),
            TcpKeyValueDto {
                value: "supersecretkey16".to_string(),
                encoding: "utf8".to_string(),
            },
        );
        let res = set_tcp_connection_keys(&state, 42, ov, true);
        let dec_pkt = res.packets.iter().find(|x| x.id == p.id).unwrap();
        assert!(dec_pkt
            .decrypted_parsed
            .as_ref()
            .unwrap()
            .text_utf8
            .contains("\"open\":false"));

        // Tamper open:false -> open:true and re-wrap into valid MQTT PUBLISH wire bytes!
        let mut rt = state.tcp.runtime.lock().unwrap().clone();
        let meta = PacketMeta {
            connection_id: 42,
            packet_seq: 1,
            direction: "C->S",
            target: "mqtt.iot:8883",
        };
        let tampered_pt = br#"{"door":"front","open":true}"#;
        let tampered_wire =
            encrypt_packet(tampered_pt, Some(&mqtt_wire), &meta, &cfg, &mut rt).unwrap();
        let tampered_parsed = protocols::inspect_payload(&tampered_wire, "mqtt");
        assert_eq!(
            tampered_parsed.mqtt.as_ref().unwrap().topic.as_deref(),
            Some("iot/door/1")
        );
        let verify = decrypt_packet_detailed(
            &tampered_wire,
            &tampered_parsed,
            &meta,
            &cfg,
            &mut rt,
            true,
        );
        assert!(verify.ok);
        assert_eq!(verify.parsed.text_utf8, String::from_utf8_lossy(tampered_pt));
        assert_eq!(verify.round_trip_ok, Some(true));
    }

    #[test]
    fn socks5_handles_korean_half_close_localhost_server_banner_closed_port_and_sticky_dpi() {
        let state = make_tcp_test_state();
        let socks_cfg = TcpListenerConfigDto {
            name: "Test SOCKS5".to_string(),
            mode: "socks5".to_string(),
            bind_host: "127.0.0.1".to_string(),
            listen_port: 0,
            target_host: String::new(),
            target_port: 0,
            client_tls: true,
            upstream_tls: false,
            protocol: "auto".to_string(),
            framing: "auto".to_string(),
            codec: TcpCodecConfigDto::default(),
        };
        let socks = add_and_start_listener(&state, socks_cfg, true).unwrap();
        let socks_port = socks.listen_port;

        fn socks5_dial(socks_port: u16, host: &str, port: u16) -> (TcpStream, u8) {
            let mut s = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).unwrap();
            assert_eq!(g, [0x05, 0x00]);
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
            s.write_all(&req).unwrap();
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).unwrap();
            let rest_len = match hdr[3] {
                1 => 6,
                4 => 18,
                _ => 6,
            };
            let mut rest = vec![0u8; rest_len];
            s.read_exact(&mut rest).unwrap();
            (s, hdr[1])
        }

        // 1. Korean UTF-8 > 64 bytes (previously panicked!)
        let srv1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p1 = srv1.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut c, _)) = srv1.accept() {
                let mut b = [0u8; 1024];
                if let Ok(n) = c.read(&mut b) {
                    let _ = c.write_all(b"OK:");
                    let _ = c.write_all(&b[..n]);
                }
            }
        });
        let (mut c1, rc1) = socks5_dial(socks_port, "127.0.0.1", p1);
        assert_eq!(rc1, 0x00);
        let korean = "가나다라마바사아자차카타파하가나다라마바사아자차카타파하가나다라마바사아자차카타파하".as_bytes();
        c1.write_all(korean).unwrap();
        let mut r1 = [0u8; 512];
        let n1 = c1.read(&mut r1).unwrap();
        assert!(r1[..n1].starts_with(b"OK:"));
        drop(c1);

        // 2. Half-close (SHUT_WR -> server reads until EOF -> replies)
        let srv2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p2 = srv2.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut c, _)) = srv2.accept() {
                let mut all = Vec::new();
                let _ = c.read_to_end(&mut all);
                let _ = c.write_all(b"EOF:");
                let _ = c.write_all(&all);
            }
        });
        let (mut c2, rc2) = socks5_dial(socks_port, "localhost", p2); // Also tests localhost -> IPv4 fallback!
        assert_eq!(rc2, 0x00);
        c2.write_all(b"HALFCLOSE_OK").unwrap();
        c2.shutdown(Shutdown::Write).unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).unwrap();
        assert_eq!(r2, b"EOF:HALFCLOSE_OK");

        // 3. Server-speaks-first (MySQL v10 greeting + sticky COM_QUERY, must NOT stall 250ms!)
        let srv3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p3 = srv3.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut c, _)) = srv3.accept() {
                let body = b"\x0a8.0.36-Test\x00\x01\x00\x00\x00abcdefgh\x00\xff\xf7\x21\x02\x00";
                let mut pkt = vec![body.len() as u8, 0, 0, 0];
                pkt.extend_from_slice(body);
                let _ = c.write_all(&pkt);
                let mut qbuf = [0u8; 256];
                if let Ok(n) = c.read(&mut qbuf) {
                    if n > 0 {
                        // Send MySQL OK packet
                        let _ = c.write_all(&[7, 0, 0, 1, 0x00, 0, 0, 2, 0, 0, 0]);
                    }
                }
            }
        });
        let (mut c3, rc3) = socks5_dial(socks_port, "127.0.0.1", p3);
        assert_eq!(rc3, 0x00);
        let t0 = std::time::Instant::now();
        let mut banner = [0u8; 128];
        let bn = c3.read(&mut banner).unwrap();
        assert!(bn > 10);
        let banner_ms = t0.elapsed().as_millis();
        assert!(
            banner_ms < 1000,
            "Server-speaks-first banner stalled too long after SOCKS5 connect: {}ms",
            banner_ms
        );
        // Send MySQL COM_QUERY
        let qbody = b"\x03SELECT 1";
        let mut qpkt = vec![qbody.len() as u8, 0, 0, 0];
        qpkt.extend_from_slice(qbody);
        c3.write_all(&qpkt).unwrap();
        let mut okb = [0u8; 32];
        let _ = c3.read(&mut okb).unwrap();
        drop(c3);

        // 4. Closed port MUST return non-zero RFC 1928 error code (0x05 Connection Refused)
        let probe_closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = probe_closed.local_addr().unwrap().port();
        drop(probe_closed);
        let (_c4, rc4) = socks5_dial(socks_port, "127.0.0.1", closed_port);
        assert_ne!(rc4, 0x00, "Closed port must not return SOCKS5 SUCCEEDED (0x00)");

        thread::sleep(Duration::from_millis(80));
        let hist = list_tcp_history(&state);
        let mysql_pkts: Vec<_> = hist.iter().filter(|p| p.protocol == "mysql").collect();
        assert!(
            mysql_pkts.len() >= 2,
            "Expected sticky MySQL greeting + query/OK packets in history, got: {:?}",
            hist.iter().map(|p| (&p.protocol, &p.summary)).collect::<Vec<_>>()
        );

        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn race_detect_server_banner_exits_before_long_silent_timeout() {
        let client_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let _silent_client = TcpStream::connect(client_addr).unwrap();
        let (proxy_client_side, _) = client_listener.accept().unwrap();

        let srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_thread = thread::spawn(move || {
            let (mut s, _) = srv_listener.accept().unwrap();
            let _ = s.write_all(b"SSH-2.0-TestBanner\r\n");
            s
        });
        let proxy_upstream_side = TcpStream::connect(srv_addr).unwrap();
        let _srv_hold = srv_thread.join().unwrap();

        let t0 = std::time::Instant::now();
        let res = race_detect_tls_or_banner_with_timeout(
            &proxy_client_side,
            &proxy_upstream_side,
            Duration::from_secs(2),
        );
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(matches!(res, RacePeekResult::Plain));
        assert!(
            elapsed_ms < 500,
            "Expected immediate Plain exit on server banner (silent timeout=2000ms), took {}ms",
            elapsed_ms
        );
    }

    #[test]
    fn unified_single_port_routes_http_ws_and_tcp_by_wire_content() {
        use rustsuite_core::proxy::proxy_listener::ProxyListener;

        let state = make_tcp_test_state();
        // Start ONE unified proxy listener on a free port (NO separate :1080 listener!)
        let unified_port = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        {
            let mut list = state.proxy.listeners().lock().unwrap();
            list.clear();
            list.push(Arc::new(Mutex::new(ProxyListener::new_with_port(
                unified_port as i32,
            ))));
        }
        state.proxy.start_all();
        assert!(list_tcp_listeners(&state).is_empty(), "no separate :1080 listener needed");
        assert_eq!(
            crate::platform_proxy::active_socks5_listener_port(&state),
            Some(unified_port),
            "active SOCKS5 port must unify to the single proxy port"
        );

        fn socks5_dial(proxy_port: u16, host: &str, port: u16) -> (TcpStream, u8) {
            let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
            s.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut r1 = [0u8; 2];
            s.read_exact(&mut r1).unwrap();
            assert_eq!(r1, [0x05, 0x00]);
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
            s.write_all(&req).unwrap();
            let mut r2 = [0u8; 10];
            s.read_exact(&mut r2).unwrap();
            (s, r2[1])
        }

        // 1. Self-loop guard: SOCKS5 CONNECT to unified_port itself MUST be refused (REP=0x02)
        let (_loop_s, loop_rep) = socks5_dial(unified_port, "127.0.0.1", unified_port);
        assert_eq!(loop_rep, 0x02, "self-loop must return SOCKS5 REP=0x02");

        // 2. HTTP over SOCKS5 -> MUST route to Proxy HTTP History (NOT TCP tab!)
        let http_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_srv.local_addr().unwrap().port();
        let http_done = Arc::new(AtomicBool::new(false));
        let http_done_bg = Arc::clone(&http_done);
        let http_thread = thread::spawn(move || {
            let _ = http_srv.set_nonblocking(true);
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            while !http_done_bg.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                if let Ok((mut s, _)) = http_srv.accept() {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = s.read(&mut buf) {
                        if n > 0 {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-socks",
                            );
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let (mut cs_http, rep_http) = socks5_dial(unified_port, "127.0.0.1", http_port);
        assert_eq!(rep_http, 0x00);
        cs_http
            .write_all(
                format!(
                    "GET /from-socks5 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    http_port
                )
                .as_bytes(),
            )
            .unwrap();
        let mut resp = String::new();
        let _ = cs_http.read_to_string(&mut resp);
        assert!(resp.contains("hello-socks"), "resp: {}", resp);
        drop(cs_http);
        http_done.store(true, Ordering::SeqCst);
        let _ = http_thread.join();

        // 3. WebSocket over SOCKS5 -> MUST route to Proxy HTTP + WebSockets History (NOT TCP tab!)
        let ws_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_port = ws_srv.local_addr().unwrap().port();
        let ws_done = Arc::new(AtomicBool::new(false));
        let ws_done_bg = Arc::clone(&ws_done);
        let ws_thread = thread::spawn(move || {
            let _ = ws_srv.set_nonblocking(true);
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            while !ws_done_bg.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                if let Ok((mut s, _)) = ws_srv.accept() {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    if let Ok(n) = s.read(&mut buf) {
                        if n > 0 {
                            // RFC 6455 fixed accept for Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
                            let _ = s.write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                            );
                            let mut frame = [0u8; 64];
                            let _ = s.read(&mut frame);
                            // Reply unmasked text frame "pong"
                            let _ = s.write_all(&[0x81, 0x04, b'p', b'o', b'n', b'g']);
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let (mut cs_ws, rep_ws) = socks5_dial(unified_port, "127.0.0.1", ws_port);
        assert_eq!(rep_ws, 0x00);
        cs_ws
            .write_all(
                format!(
                    "GET /ws-socks HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                    ws_port
                )
                .as_bytes(),
            )
            .unwrap();
        let mut ws_resp = [0u8; 512];
        let wn = cs_ws.read(&mut ws_resp).unwrap();
        assert!(
            String::from_utf8_lossy(&ws_resp[..wn]).contains("101 Switching Protocols"),
            "WS over SOCKS5 must upgrade cleanly"
        );
        // Send masked text frame "ping" (mask = 0x11223344)
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let payload = b"ping";
        let mut masked_frame = vec![0x81, 0x80 | payload.len() as u8];
        masked_frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            masked_frame.push(b ^ mask[i % 4]);
        }
        cs_ws.write_all(&masked_frame).unwrap();
        let mut ws_reply = [0u8; 32];
        let rn = cs_ws.read(&mut ws_reply).unwrap();
        assert!(rn >= 6 && &ws_reply[2..6] == b"pong");
        drop(cs_ws);
        ws_done.store(true, Ordering::SeqCst);
        let _ = ws_thread.join();

        // 4. Non-HTTP MQTT over SOCKS5 -> MUST route to TCP History (NOT Proxy HTTP!)
        let demo_hist = send_live_demo_packet(&state).expect("unified demo mqtt over :8080");
        assert!(demo_hist.iter().any(|p| p.protocol == "mqtt" && p.direction == "C->S"));
        assert!(demo_hist.iter().any(|p| p.protocol == "mqtt" && p.direction == "S->C"));

        // 5. Non-HTTP MQTT inside HTTP CONNECT -> MUST route to TCP History (NOT fail as HTTP!)
        let mqtt_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let mqtt_port = mqtt_srv.local_addr().unwrap().port();
        let mqtt_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = mqtt_srv.accept() {
                let mut buf = [0u8; 512];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 {
                        let _ = s.write_all(&[0x40, 0x02, 0x00, 0x01]);
                    }
                }
            }
        });
        let mut cs_conn = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
        let _ = cs_conn.set_read_timeout(Some(Duration::from_secs(2)));
        cs_conn
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                    mqtt_port, mqtt_port
                )
                .as_bytes(),
            )
            .unwrap();
        let mut conn_hdr = [0u8; 128];
        let cn = cs_conn.read(&mut conn_hdr).unwrap();
        assert!(String::from_utf8_lossy(&conn_hdr[..cn]).contains("200 Connection established"));
        let mqtt_wire = protocols::build_mqtt_publish("connect/topic", b"hi", 0, false, false, None);
        cs_conn.write_all(&mqtt_wire).unwrap();
        let mut ack_b = [0u8; 16];
        let an = cs_conn.read(&mut ack_b).unwrap();
        assert_eq!(&ack_b[..an], &[0x40, 0x02, 0x00, 0x01]);
        drop(cs_conn);
        let _ = mqtt_thread.join();

        // 6. Speculative Chrome preconnect EOF during TLS MUST NOT blacklist host even when autoadd=true
        state
            .ctx
            .settings()
            .set(TlsPassThrough::AUTO_ADD_KEY, "true");
        {
            let mut cs_pre = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
            cs_pre
                .write_all(b"CONNECT preconnect-safe.example:443 HTTP/1.1\r\nHost: preconnect-safe.example:443\r\n\r\n")
                .unwrap();
            let mut h = [0u8; 128];
            let _ = cs_pre.read(&mut h);
            // Send partial TLS record header and immediately close (EOF, NOT a TLS alert)
            let _ = cs_pre.write_all(&[0x16, 0x03, 0x01, 0x00, 0x40]);
            let _ = cs_pre.shutdown(Shutdown::Both);
        }

        thread::sleep(Duration::from_millis(120));

        // Verify content-driven separation across Proxy HTTP, Proxy WS, TCP, and TLS passthrough!
        let http_entries = state.ctx.store().all();
        assert!(
            http_entries
                .iter()
                .any(|e| e.request().is_some_and(|r| r.path() == "/from-socks5")),
            "HTTP request sent via SOCKS5 must appear in Proxy HTTP History!"
        );
        assert!(
            http_entries
                .iter()
                .any(|e| e.request().is_some_and(|r| r.path() == "/ws-socks")),
            "WebSocket upgrade sent via SOCKS5 must appear in Proxy HTTP History!"
        );
        let ws_frames = state.ctx.ws_store().all();
        assert!(
            ws_frames.len() >= 2,
            "WebSocket frames sent via SOCKS5 must appear in Proxy WebSockets History, got {}",
            ws_frames.len()
        );
        let tcp_hist = list_tcp_history(&state);
        assert!(
            !tcp_hist.iter().any(|p| p.protocol == "http" || p.protocol == "websocket"),
            "HTTP and WebSocket over SOCKS5 must NEVER leak into TCP History: {:?}",
            tcp_hist.iter().map(|p| (&p.protocol, &p.target)).collect::<Vec<_>>()
        );
        assert!(
            tcp_hist.iter().any(|p| p.summary.contains("connect/topic")),
            "Non-HTTP MQTT inside HTTP CONNECT must land in TCP History!"
        );
        let pt = TlsPassThrough::entries(&state.ctx.settings());
        assert!(
            !pt.iter().any(|h| h == "preconnect-safe.example"),
            "Abrupt EOF preconnect cancellation must NEVER auto-blacklist host: {:?}",
            pt
        );

        // 7. Live capture diagnostics probe BOTH HTTP and SOCKS5 on the same single unified port
        let diag = crate::platform_proxy::diagnose_capture(&state);
        assert!(diag.live_probe_ok, "HTTP probe failed: {}", diag.live_probe_detail);
        assert!(diag.socks5_probe_ok, "Unified SOCKS5 probe failed: {}", diag.socks5_probe_detail);
        assert_eq!(
            diag.socks5_url.as_deref(),
            Some(format!("socks5h://127.0.0.1:{}", unified_port).as_str())
        );

        state.proxy.stop_all();
        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn tun_handoff_and_direct_pid_attribution_work_across_http_and_tcp() {
        let state = make_tcp_test_state();

        // Bind unified listener on a free ephemeral port
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let unified_port = probe.local_addr().unwrap().port();
        drop(probe);
        {
            let mut ls = state.proxy.listeners().lock().unwrap();
            ls.clear();
            ls.push(Arc::new(Mutex::new(ProxyListener::new_with_port(
                unified_port as i32,
            ))));
        }
        state.proxy.start_all();

        // Configure authenticated RS-TUN/1 handoff token on ProxyServer
        let token = "tun-secret-token-e2e-9911";
        state.proxy.set_tun_handoff_token(Some(token.to_string()));

        // 1. Mock upstream HTTP echo server
        let http_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_up_port = http_up.local_addr().unwrap().port();
        let http_thread = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = http_up.accept() {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG",
                    );
                }
            }
        });

        // 2. Mock upstream Redis/binary TCP echo server
        let tcp_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_up_port = tcp_up.local_addr().unwrap().port();
        let tcp_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = tcp_up.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = [0u8; 512];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 {
                        let _ = s.write_all(b"+PONG\r\n");
                    }
                }
            }
        });

        // 3. Direct HTTP request over `:unified_port` -> resolves live test process PID!
        {
            let mut direct = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/direct-pid HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                http_up_port, http_up_port
            );
            direct.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = direct.read_to_string(&mut resp);
            assert!(resp.contains("PONG"), "direct HTTP response: {}", resp);
        }

        // 4. Authenticated RS-TUN/1 HTTP handoff with synthetic PID + base64 process name ("Google Chrome")
        //    Also add `localhost` to TlsPassThrough to prove plain HTTP:80/plain over TUN is STILL captured!
        let prev_pt = state.ctx.settings().get(TlsPassThrough::LIST_KEY, "");
        TlsPassThrough::add(&state.ctx.settings(), "localhost");
        let proc_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("Google Chrome");
        {
            let mut tun_http = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
            let header = format!(
                "RS-TUN/1 {} localhost {} 42424 {}\r\n",
                token, http_up_port, proc_b64
            );
            tun_http.write_all(header.as_bytes()).unwrap();
            let req = format!(
                "GET /via-tun HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
                http_up_port
            );
            tun_http.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = tun_http.read_to_string(&mut resp);
            assert!(resp.contains("PONG"), "RS-TUN/1 HTTP response: {}", resp);
        }
        state.ctx.settings().set(TlsPassThrough::LIST_KEY, &prev_pt);

        // 5. Authenticated RS-TUN/1 non-HTTP TCP handoff (Redis RESP) -> preserves PID & process in TCP History!
        let cli_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("redis-cli");
        {
            let mut tun_tcp = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
            let header = format!(
                "RS-TUN/1 {} 127.0.0.1 {} 51515 {}\r\n",
                token, tcp_up_port, cli_b64
            );
            tun_tcp.write_all(header.as_bytes()).unwrap();
            tun_tcp.write_all(b"*1\r\n$4\r\nPING\r\n").unwrap();
            let mut resp = [0u8; 64];
            let n = tun_tcp.read(&mut resp).unwrap();
            assert_eq!(&resp[..n], b"+PONG\r\n");
        }

        // 6. Forged RS-TUN/1 token MUST be rejected immediately (EOF, never proxied)
        {
            let mut bad = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
            let _ = bad.set_read_timeout(Some(Duration::from_secs(2)));
            let header = format!("RS-TUN/1 wrong-token 127.0.0.1 {} 999 -\r\n", http_up_port);
            bad.write_all(header.as_bytes()).unwrap();
            let mut buf = [0u8; 32];
            let n = bad.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "forged RS-TUN/1 token must be dropped cleanly");
        }

        let _ = http_thread.join();
        let _ = tcp_thread.join();
        thread::sleep(Duration::from_millis(100));

        // Verify HTTP History PID/process attribution
        let http_entries = state.ctx.store().all();
        let direct_entry = http_entries
            .iter()
            .find(|e| e.request().is_some_and(|r| r.path() == "/direct-pid"))
            .expect("direct HTTP entry logged");
        assert_eq!(
            direct_entry.client_pid(),
            Some(std::process::id()),
            "direct loopback HTTP must resolve real process PID"
        );
        assert!(
            !direct_entry.client_process().is_empty(),
            "direct loopback HTTP must resolve process name"
        );

        let tun_entry = http_entries
            .iter()
            .find(|e| e.request().is_some_and(|r| r.path() == "/via-tun"))
            .expect("RS-TUN/1 HTTP entry logged");
        assert_eq!(tun_entry.client_pid(), Some(42424));
        assert_eq!(tun_entry.client_process(), "Google Chrome");

        // Verify TCP History PID/process attribution
        let tcp_hist = list_tcp_history(&state);
        assert!(
            tcp_hist
                .iter()
                .any(|p| p.client_pid == Some(51515) && p.client_process.as_deref() == Some("redis-cli")),
            "RS-TUN/1 non-HTTP TCP packet must preserve clientPid=51515 and clientProcess=redis-cli: {:?}",
            tcp_hist
                .iter()
                .map(|p| (p.protocol.as_str(), p.client_pid, p.client_process.as_deref()))
                .collect::<Vec<_>>()
        );

        // 7. Verify Opt-in TUN install -> start -> stop -> uninstall state machine (isolated test env)
        let st0 = crate::tun_capture::current_tun_status(&state);
        assert!(!st0.installed);
        assert!(!st0.running);
        // Starting before install must error cleanly
        assert!(crate::tun_capture::start_tun(&state).is_err());

        let st1 = crate::tun_capture::install_tun(&state).expect("install_tun");
        assert!(st1.installed);
        assert!(!st1.running);
        assert!(crate::tun_capture::load_initial_tun_installed(&state.ctx));

        let st2 = crate::tun_capture::start_tun(&state).expect("start_tun");
        assert!(st2.installed);
        assert!(st2.running);
        assert!(st2.interface_name.is_some());

        let st3 = crate::tun_capture::stop_tun(&state);
        assert!(st3.installed);
        assert!(!st3.running);

        let st4 = crate::tun_capture::uninstall_tun(&state).expect("uninstall_tun");
        assert!(!st4.installed);
        assert!(!st4.running);
        assert!(!crate::tun_capture::load_initial_tun_installed(&state.ctx));

        state.proxy.set_tun_handoff_token(None);
        state.proxy.stop_all();
        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn forward_mode_tls_termination_does_not_force_upstream_tls() {
        let state = make_tcp_test_state();

        // Plaintext upstream echo server
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let got_plain = Arc::new(Mutex::new(Vec::<u8>::new()));
        let got_clone = Arc::clone(&got_plain);
        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf) {
                got_clone.lock().unwrap().extend_from_slice(&buf[..n]);
                let _ = s.write_all(b"PLAIN-OK");
            }
        });

        let listener = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "TLS Termination".to_string(),
                mode: "forward".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: up_port,
                client_tls: true,
                upstream_tls: false,
                protocol: "raw".to_string(),
                framing: "chunk".to_string(),
                codec: TcpCodecConfigDto::default(),
            },
            true,
        )
        .expect("start forward TLS termination listener");

        let mut client_ep =
            connect_upstream("127.0.0.1", listener.listen_port, true, Some("localhost"), 4000)
                .expect("TLS client handshake against forward listener");
        client_ep.set_nonblocking(true).unwrap();
        client_ep
            .write_all_reliable(b"HELLO-TLS-TERM")
            .expect("write over TLS");

        let mut resp = Vec::new();
        let mut buf = [0u8; 256];
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline && resp.len() < 8 {
            match client_ep.try_read(&mut buf) {
                Ok(0) => break,
                Ok(n) => resp.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("TLS client read error: {}", e),
            }
        }
        client_ep.shutdown();
        up_thread.join().unwrap();

        assert_eq!(got_plain.lock().unwrap().as_slice(), b"HELLO-TLS-TERM");
        assert_eq!(resp.as_slice(), b"PLAIN-OK");

        thread::sleep(Duration::from_millis(40));
        let hist = list_tcp_history(&state);
        assert!(hist.iter().any(|p| p.direction == "C->S" && p.tls));
        assert!(hist.iter().any(|p| p.direction == "S->C" && p.tls));

        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn intercept_bad_base64_self_loop_repeater_framing_and_plaintext_passthrough() {
        let state = make_tcp_test_state();

        // 1. P1-18: resolve_intercept_item with invalid base64 must NOT drop pending item
        let decision_pair = Arc::new((Mutex::new(None), Condvar::new()));
        let orig_b64 = base64::engine::general_purpose::STANDARD.encode(b"orig");
        {
            let mut q = state.tcp.pending.lock().unwrap();
            q.push(PendingTcpIntercept {
                dto: TcpInterceptItemDto {
                    id: 9001,
                    listener_id: 1,
                    connection_id: 1,
                    packet_seq: 1,
                    listener_name: "Test".to_string(),
                    held_at: "00:00:00".to_string(),
                    direction: "C->S".to_string(),
                    target: "127.0.0.1:9000".to_string(),
                    tls: false,
                    protocol: "text".to_string(),
                    summary: "orig".to_string(),
                    length: 4,
                    raw_base64: orig_b64,
                    parsed: protocols::inspect_payload(b"orig", "auto"),
                    decrypted_base64: None,
                    decrypted_parsed: None,
                    decrypt_error: None,
                    decrypted_algorithm: None,
                },
                decision: Arc::clone(&decision_pair),
            });
        }
        assert!(resolve_intercept_item(&state, 9001, "forward", Some("!!!not-base64!!!")).is_err());
        assert_eq!(
            state.tcp.pending.lock().unwrap().len(),
            1,
            "bad base64 must keep pending item intact"
        );
        assert!(resolve_intercept_item(&state, 9001, "forward", None).is_ok());
        assert!(state.tcp.pending.lock().unwrap().is_empty());

        // 2. P1-19: forward listener self-loop rejected on add
        let self_fwd = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "Self Loop".to_string(),
                mode: "forward".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 19999,
                target_host: "localhost".to_string(),
                target_port: 19999,
                client_tls: false,
                upstream_tls: false,
                protocol: "auto".to_string(),
                framing: "auto".to_string(),
                codec: TcpCodecConfigDto::default(),
            },
            false,
        );
        assert!(self_fwd.is_err(), "forward self-loop must be rejected");

        // Standalone SOCKS5 self-loop returns RFC 1928 REP=0x02 AND P2-09 plaintext stays captured
        let socks = add_and_start_listener(
            &state,
            TcpListenerConfigDto {
                name: "SOCKS5 Guard".to_string(),
                mode: "socks5".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 0,
                target_host: String::new(),
                target_port: 0,
                client_tls: true,
                upstream_tls: false,
                protocol: "auto".to_string(),
                framing: "auto".to_string(),
                codec: TcpCodecConfigDto::default(),
            },
            true,
        )
        .expect("start socks5");

        {
            let mut s = TcpStream::connect(("127.0.0.1", socks.listen_port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            s.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).unwrap();
            let pb = socks.listen_port.to_be_bytes();
            s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
                .unwrap();
            let mut r = [0u8; 10];
            s.read_exact(&mut r).unwrap();
            assert_eq!(r[1], 0x02, "SOCKS5 self-loop must return REP=0x02");
        }

        // P2-09: Even with 127.0.0.1 in TlsPassThrough, plaintext TCP over standalone SOCKS5 is captured
        let prev_pt = state.ctx.settings().get(TlsPassThrough::LIST_KEY, "");
        TlsPassThrough::add(&state.ctx.settings(), "127.0.0.1");
        let plain_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_port = plain_srv.local_addr().unwrap().port();
        let plain_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = plain_srv.accept() {
                let mut b = [0u8; 256];
                if let Ok(n) = s.read(&mut b) {
                    let _ = s.write_all(&b[..n]);
                }
            }
        });
        {
            let mut s = TcpStream::connect(("127.0.0.1", socks.listen_port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            s.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).unwrap();
            let pb = plain_port.to_be_bytes();
            s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
                .unwrap();
            let mut r = [0u8; 10];
            s.read_exact(&mut r).unwrap();
            assert_eq!(r[1], 0x00);
            s.write_all(b"PLAINTEXT_MUST_CAPTURE").unwrap();
            let mut echo = [0u8; 64];
            let n = s.read(&mut echo).unwrap();
            assert_eq!(&echo[..n], b"PLAINTEXT_MUST_CAPTURE");
        }
        plain_thread.join().unwrap();
        state.ctx.settings().set(TlsPassThrough::LIST_KEY, &prev_pt);
        thread::sleep(Duration::from_millis(40));
        assert!(
            list_tcp_history(&state)
                .iter()
                .any(|p| p.text_preview.contains("PLAINTEXT_MUST_CAPTURE")),
            "Plaintext TCP over SOCKS5 must remain captured even if host is in TlsPassThrough"
        );

        // 3. P1-23 + P1-26: execute_tcp_repeater passes original_raw=None so framed length header is valid,
        //    and cleans up conn_seq / conn_protocols on exit.
        let rep_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let rep_port = rep_srv.local_addr().unwrap().port();
        let rep_got = Arc::new(Mutex::new(Vec::<u8>::new()));
        let rep_got_clone = Arc::clone(&rep_got);
        let rep_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = rep_srv.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut b = [0u8; 256];
                if let Ok(n) = s.read(&mut b) {
                    rep_got_clone.lock().unwrap().extend_from_slice(&b[..n]);
                    let _ = s.write_all(&b[..n]);
                }
            }
        });
        let rep_codec = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "xor".to_string(),
                    key: "k".to_string(),
                    ..TcpCodecStageDto::default()
                }],
                framing: TcpFramingRuleDto {
                    target_scope: "offset".to_string(),
                    skip_prefix_bytes: 2,
                    length_field_kind: "u16_be".to_string(),
                    length_field_offset: 0,
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };
        let rep_conn_id = state.tcp.next_conn_id.load(Ordering::SeqCst);
        let rep_res = execute_tcp_repeater(
            &state,
            TcpRepeaterRequestDto {
                host: "127.0.0.1".to_string(),
                port: rep_port,
                tls: false,
                protocol_hint: "raw".to_string(),
                payload_base64: base64::engine::general_purpose::STANDARD.encode(b"PING-REP"),
                auto_encrypt: true,
                codec_listener_id: None,
                codec_override: Some(rep_codec),
                read_timeout_ms: Some(500),
                max_read_bytes: None,
            },
        );
        rep_thread.join().unwrap();
        assert!(rep_res.connected && rep_res.error.is_none());
        let wire = rep_got.lock().unwrap().clone();
        assert_eq!(wire.len(), 2 + b"PING-REP".len());
        assert_eq!(
            u16::from_be_bytes([wire[0], wire[1]]) as usize,
            b"PING-REP".len(),
            "repeater must write proper length header instead of plaintext prefix"
        );
        assert!(
            !state.tcp.conn_seq.lock().unwrap().contains_key(&rep_conn_id),
            "conn_seq must be cleaned up on repeater exit"
        );
        assert!(
            !state
                .tcp
                .conn_protocols
                .lock()
                .unwrap()
                .contains_key(&rep_conn_id),
            "conn_protocols must be cleaned up on repeater exit"
        );

        stop_all_tcp_listeners(&state);
    }

    #[test]
    fn tls_passthrough_logs_as_tls_passthrough_in_tcp_history_without_mitm_or_intercept() {
        let state = make_tcp_test_state();

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let unified_port = probe.local_addr().unwrap().port();
        drop(probe);
        {
            let mut ls = state.proxy.listeners().lock().unwrap();
            ls.clear();
            ls.push(Arc::new(Mutex::new(ProxyListener::new_with_port(
                unified_port as i32,
            ))));
        }
        state.proxy.start_all();
        let token = "tun-pt-token-777";
        state.proxy.set_tun_handoff_token(Some(token.to_string()));

        // Turn TCP intercept ON to verify pass-through NEVER hangs on intercept!
        state.tcp.intercept_enabled.store(true, Ordering::SeqCst);
        let prev_pt = state.ctx.settings().get(TlsPassThrough::LIST_KEY, "");
        TlsPassThrough::add(&state.ctx.settings(), "pinned.game.test");

        // Build a minimal valid TLS 1.2 ClientHello containing SNI `pinned.game.test`
        let host = b"pinned.game.test";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&[0x00, 0x00]); // ext type = server_name
        sni_ext.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch_body.extend_from_slice(&[0x42u8; 32]); // random
        ch_body.push(0x00); // session_id len
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        ch_body.extend_from_slice(&[0x01, 0x00]); // compression
        ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&sni_ext);

        let mut hs = vec![0x01]; // ClientHello
        let ch_len = ch_body.len();
        hs.push(((ch_len >> 16) & 0xff) as u8);
        hs.push(((ch_len >> 8) & 0xff) as u8);
        hs.push((ch_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut client_hello = vec![0x16, 0x03, 0x01];
        client_hello.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        client_hello.extend_from_slice(&hs);

        // Minimal mock raw TLS ServerHello record returned by upstream
        let server_hello = vec![0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x03];

        let up_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_srv.local_addr().unwrap().port();
        let expected_ch = client_hello.clone();
        let reply_sh = server_hello.clone();
        let up_thread = thread::spawn(move || {
            let (mut s, _) = up_srv.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut got = vec![0u8; expected_ch.len()];
            s.read_exact(&mut got).unwrap();
            assert_eq!(got, expected_ch, "raw TLS ClientHello must pass untouched");
            s.write_all(&reply_sh).unwrap();
            s.flush().unwrap();
        });

        let proc_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"RiotClient");
        {
            let mut c = TcpStream::connect(("127.0.0.1", unified_port)).unwrap();
            let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
            let header = format!(
                "RS-TUN/1 {} 127.0.0.1 {} 4242 {}\r\n",
                token, up_port, proc_b64
            );
            c.write_all(header.as_bytes()).unwrap();
            c.write_all(&client_hello).unwrap();
            c.flush().unwrap();

            let mut got_sh = vec![0u8; server_hello.len()];
            c.read_exact(&mut got_sh).unwrap();
            assert_eq!(got_sh, server_hello, "raw TLS ServerHello must pass untouched");
        }

        up_thread.join().unwrap();
        thread::sleep(Duration::from_millis(60));
        state.ctx.settings().set(TlsPassThrough::LIST_KEY, &prev_pt);
        state.tcp.intercept_enabled.store(false, Ordering::SeqCst);

        let hist = list_tcp_history(&state);
        let c2s = hist
            .iter()
            .find(|p| p.direction == "C->S" && p.protocol == "tls_passthrough")
            .expect("C->S TlsPassThrough packet must be recorded in TCP history");
        assert_eq!(c2s.target, format!("pinned.game.test:{}", up_port));
        assert!(c2s.tls);
        assert!(
            c2s.summary.starts_with("TlsPassThrough"),
            "unexpected summary: {}",
            c2s.summary
        );
        assert_eq!(c2s.client_pid, Some(4242));
        assert_eq!(c2s.client_process.as_deref(), Some("RiotClient"));

        let s2c = hist
            .iter()
            .find(|p| p.direction == "S->C" && p.protocol == "tls_passthrough")
            .expect("S->C TlsPassThrough packet must be recorded in TCP history");
        assert!(s2c.summary.starts_with("TlsPassThrough"));

        state.proxy.stop_all();
    }
}
