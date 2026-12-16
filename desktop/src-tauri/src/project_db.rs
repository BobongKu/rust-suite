//! Pure-Rust, zero-SQL single-file `.rsuite` v2 database engine backed by `redb` (MVCC B-Tree)
//! and `lz4_flex` compression, with a dedicated background batch writer and 64-byte trigram
//! Bloom filters for fast body-search pre-filtering.
//!
//! Architecture highlights:
//! - **Zero SQL / Zero SQLi**: Statically typed `redb` B-Tree tables; no SQL parser in binary.
//! - **Single portable `.rsuite` file**: Metadata, compressed raw HTTP/WS/TCP bodies, Organizer,
//!   Scope, Attack Surface, and Workspace state live in one ACID file.
//! - **Non-blocking reads & writes**: Copy-on-write MVCC lets detail views read bodies in <0.3ms
//!   while the background writer commits batched transactions without blocking proxy or UI threads.
//! - **Zero race on hot offload**: In-flight bodies stay in a staging map until `write_tx.commit()`
//!   succeeds, so `LogEntry::detach_bodies_for_external` is always immediately readable.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::RngCore;
use redb::{Database, Durability, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use rustsuite_core::core::log_entry::{EntryBodyPart, ExternalBodyLoader, LogEntry};
use rustsuite_core::core::private_files::PrivateFiles;
use rustsuite_core::core::web_socket_message::{ExternalWsPayloadLoader, WebSocketMessage};

use crate::project::{
    SavedAdvancedScopeRuleRecord, SavedOrganizerRecord, PROJECT_FORMAT_ID,
};
use crate::{
    LoggerConfigDto, MatchReplaceRuleDto, ProxyOptionsDto, ScopeRuleDto, TlsPassthroughConfigDto,
};

pub const PROJECT_DB_FORMAT_VERSION: u32 = 2;
/// `redb` 2.x on-disk 9-byte file header magic (`redb\x1A\n\xA9\r\n`).
pub const REDB_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];

/// Cap decompressed single-entry body blob (protects against crafted `.rsuite` decompression bombs).
const MAX_DECOMPRESSED_BODY_BLOB: usize = 64 * 1024 * 1024;
/// Cap decompressed metadata/state record.
const MAX_DECOMPRESSED_META_BLOB: usize = 64 * 1024 * 1024;
/// Above this combined byte size, the 64-byte trigram bloom saturates to all-1s (0% false negatives).
const BLOOM_MAX_INDEXED_BYTES: usize = 512 * 1024;
/// Max write ops coalesced into one `redb` transaction.
const WRITER_MAX_BATCH_OPS: usize = 128;
/// Max coalescing window before committing a non-empty background batch.
const WRITER_BATCH_WINDOW: Duration = Duration::from_millis(150);
/// Bounded channel capacity between live capture and background writer.
const WRITER_CHANNEL_CAPACITY: usize = 4096;

static TEMP_DB_SEQ: AtomicU64 = AtomicU64::new(0);

// ---- redb Table Definitions ----

const META_KV: TableDefinition<&str, &[u8]> = TableDefinition::new("meta_kv");
const HTTP_META: TableDefinition<u64, &[u8]> = TableDefinition::new("http_meta");
const HTTP_BODIES: TableDefinition<u64, &[u8]> = TableDefinition::new("http_bodies");
const WS_META: TableDefinition<u64, &[u8]> = TableDefinition::new("ws_meta");
const WS_PAYLOADS: TableDefinition<u64, &[u8]> = TableDefinition::new("ws_payloads");
const ORGANIZER_ITEMS: TableDefinition<u64, &[u8]> = TableDefinition::new("organizer_items");
const TCP_PACKETS: TableDefinition<u64, &[u8]> = TableDefinition::new("tcp_packets");

const KEY_FORMAT: &str = "format";
const KEY_VERSION: &str = "version";
const KEY_HEADER: &str = "header";
const KEY_STATE: &str = "state";

// ---- Format Detection & LZ4 Helpers ----

pub fn is_redb_project_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 9];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    magic == REDB_MAGIC
}

fn lz4_compress(raw: &[u8]) -> Vec<u8> {
    lz4_flex::compress_prepend_size(raw)
}

fn lz4_decompress_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    if compressed.len() < 4 {
        return Err("Truncated LZ4 payload".to_string());
    }
    let declared = u32::from_le_bytes([
        compressed[0],
        compressed[1],
        compressed[2],
        compressed[3],
    ]) as usize;
    if declared > max_bytes {
        return Err(format!(
            "LZ4 payload exceeds maximum allowed size ({} > {} bytes)",
            declared, max_bytes
        ));
    }
    lz4_flex::decompress_size_prepended(compressed)
        .map_err(|e| format!("LZ4 decompression failed: {}", e))
}

// ---- 64-byte (512-bit) Case-Insensitive Trigram Bloom Filter ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrigramBloom(pub [u8; 64]);

impl Default for TrigramBloom {
    fn default() -> Self {
        Self([0u8; 64])
    }
}

impl TrigramBloom {
    pub fn match_all() -> Self {
        Self([0xFF; 64])
    }

    #[inline]
    fn hash_trigram(a: u8, b: u8, c: u8) -> (usize, usize) {
        let v = (a as u32) | ((b as u32) << 8) | ((c as u32) << 16);
        let h1 = v.wrapping_mul(0x9E37_79B1) ^ (v >> 7);
        let h2 = v.wrapping_mul(0x85EB_CA77).rotate_left(13) ^ (v >> 5);
        ((h1 as usize) & 511, (h2 as usize) & 511)
    }

    #[inline]
    fn set_bit(&mut self, bit: usize) {
        self.0[bit >> 3] |= 1u8 << (bit & 7);
    }

    #[inline]
    fn has_bit(&self, bit: usize) -> bool {
        (self.0[bit >> 3] & (1u8 << (bit & 7))) != 0
    }

    pub fn insert_bytes_ci(&mut self, data: &[u8]) {
        if data.len() < 3 {
            return;
        }
        let mut a = data[0].to_ascii_lowercase();
        let mut b = data[1].to_ascii_lowercase();
        for &raw_c in &data[2..] {
            let c = raw_c.to_ascii_lowercase();
            let (b1, b2) = Self::hash_trigram(a, b, c);
            self.set_bit(b1);
            self.set_bit(b2);
            a = b;
            b = c;
        }
    }

    pub fn from_http_bytes(req: Option<&[u8]>, resp: Option<&[u8]>) -> Self {
        let total = req.map(|r| r.len()).unwrap_or(0) + resp.map(|r| r.len()).unwrap_or(0);
        if total > BLOOM_MAX_INDEXED_BYTES {
            // Guarantee zero false negatives for very large payloads.
            return Self::match_all();
        }
        let mut bloom = Self::default();
        if let Some(r) = req {
            bloom.insert_bytes_ci(r);
        }
        if let Some(r) = resp {
            bloom.insert_bytes_ci(r);
        }
        bloom
    }

    /// Returns `false` ONLY when `needle` is provably absent from the indexed request/response bytes.
    /// Guarantees 0% false negatives: returns `true` for needles shorter than 3 bytes OR any
    /// non-ASCII needle (since HTTP responses may use EUC-KR/Shift-JIS/GBK/Latin-1 or Unicode
    /// case-folding whose wire bytes differ from UTF-8 `needle.as_bytes()`).
    pub fn might_contain_ci(&self, needle: &str) -> bool {
        let bytes = needle.as_bytes();
        if bytes.len() < 3 || !needle.is_ascii() {
            return true;
        }
        let mut a = bytes[0].to_ascii_lowercase();
        let mut b = bytes[1].to_ascii_lowercase();
        for &raw_c in &bytes[2..] {
            let c = raw_c.to_ascii_lowercase();
            let (b1, b2) = Self::hash_trigram(a, b, c);
            if !self.has_bit(b1) || !self.has_bit(b2) {
                return false;
            }
            a = b;
            b = c;
        }
        true
    }

    pub fn from_slice(slice: &[u8]) -> Self {
        if slice.len() == 64 {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(slice);
            Self(arr)
        } else {
            Self::match_all()
        }
    }
}

// ---- Stored Binary / JSON Record Types ----

#[derive(Clone, Debug, Default)]
pub struct StoredHttpBodies {
    pub req: Option<Vec<u8>>,
    pub resp: Option<Vec<u8>>,
    pub orig_req: Option<Vec<u8>>,
    pub orig_resp: Option<Vec<u8>>,
}

impl StoredHttpBodies {
    pub fn from_log_entry(entry: &LogEntry) -> Self {
        Self {
            req: entry.request().map(|m| m.raw().to_vec()),
            resp: entry.response().map(|m| m.raw().to_vec()),
            orig_req: entry.original_request().map(|m| m.raw().to_vec()),
            orig_resp: entry.original_response().map(|m| m.raw().to_vec()),
        }
    }

    pub fn get_part(&self, part: EntryBodyPart) -> Option<Vec<u8>> {
        match part {
            EntryBodyPart::Request => self.req.clone(),
            EntryBodyPart::Response => self.resp.clone(),
            EntryBodyPart::OriginalRequest => self.orig_req.clone(),
            EntryBodyPart::OriginalResponse => self.orig_resp.clone(),
        }
    }

    pub fn encode_lz4(&self) -> Vec<u8> {
        let cap = 16
            + self.req.as_ref().map(|v| v.len()).unwrap_or(0)
            + self.resp.as_ref().map(|v| v.len()).unwrap_or(0)
            + self.orig_req.as_ref().map(|v| v.len()).unwrap_or(0)
            + self.orig_resp.as_ref().map(|v| v.len()).unwrap_or(0);
        let mut raw = Vec::with_capacity(cap);
        for part in [&self.req, &self.resp, &self.orig_req, &self.orig_resp] {
            match part {
                Some(b) => {
                    let len = u32::try_from(b.len()).unwrap_or(u32::MAX - 1);
                    raw.extend_from_slice(&len.to_le_bytes());
                    raw.extend_from_slice(&b[..len as usize]);
                }
                None => raw.extend_from_slice(&u32::MAX.to_le_bytes()),
            }
        }
        lz4_compress(&raw)
    }

    pub fn decode_lz4(compressed: &[u8]) -> Result<Self, String> {
        let raw = lz4_decompress_bounded(compressed, MAX_DECOMPRESSED_BODY_BLOB)?;
        let mut pos = 0usize;
        let mut parts: [Option<Vec<u8>>; 4] = [None, None, None, None];
        for slot in &mut parts {
            if pos + 4 > raw.len() {
                return Err("Truncated StoredHttpBodies header".to_string());
            }
            let len = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            pos += 4;
            if len == u32::MAX {
                *slot = None;
            } else {
                let n = len as usize;
                let end = pos
                    .checked_add(n)
                    .ok_or_else(|| "Overflow in StoredHttpBodies length".to_string())?;
                if end > raw.len() {
                    return Err("Truncated StoredHttpBodies payload".to_string());
                }
                *slot = Some(raw[pos..end].to_vec());
                pos = end;
            }
        }
        let [req, resp, orig_req, orig_resp] = parts;
        Ok(Self {
            req,
            resp,
            orig_req,
            orig_resp,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectDbHeader {
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectDbStateSnapshot {
    pub scope_rules: Vec<ScopeRuleDto>,
    #[serde(default)]
    pub advanced_scope_rules: Vec<SavedAdvancedScopeRuleRecord>,
    pub match_replace_rules: Vec<MatchReplaceRuleDto>,
    pub proxy_options: ProxyOptionsDto,
    pub tls_passthrough: TlsPassthroughConfigDto,
    pub logger_config: LoggerConfigDto,
    pub organizer_collections: Vec<String>,
    pub browser_noise_enabled: bool,
    pub browser_noise_hosts: Vec<String>,
    pub browser_start_url: String,
    pub workspace_state: serde_json::Value,
    #[serde(default)]
    pub tcp_session_meta: Option<crate::tcp_proxy::SavedTcpSessionDto>,
    #[serde(default)]
    pub attack_surface: Option<crate::attack_surface::SavedAttackSurfaceStateDto>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredHttpMetaRow {
    id: u64,
    highlight: Option<String>,
    index_meta_json: String,
    #[serde(default)]
    bloom: Vec<u8>,
}

/// All lightweight metadata reconstructed on opening a `.rsuite` v2 file (zero HTTP/WS body reads).
pub struct LoadedV2Project {
    pub header: ProjectDbHeader,
    pub state: ProjectDbStateSnapshot,
    pub entries: Vec<(u64, Option<String>, LogEntry)>,
    pub ws_frames: Vec<(u64, WebSocketMessage)>,
    pub organizer_items: Vec<SavedOrganizerRecord>,
    pub tcp_packets: Vec<crate::tcp_proxy::TcpPacketDto>,
}

// ---- Background Batch Writer Ops ----

enum DbWriteOp {
    PutHttpEntry {
        id: u64,
        meta_lz4: Vec<u8>,
        bodies_lz4: Vec<u8>,
    },
    UpdateHttpMeta {
        id: u64,
        meta_lz4: Vec<u8>,
    },
    DeleteHttpEntry {
        id: u64,
    },
    ClearHttpHistory,
    PutWsFrame {
        id: u64,
        meta_bytes: Vec<u8>,
        payload_lz4: Vec<u8>,
    },
    PutOrganizerItem {
        id: u64,
        record_lz4: Vec<u8>,
    },
    DeleteOrganizerItem {
        id: u64,
    },
    PutTcpPacket {
        id: u64,
        packet_lz4: Vec<u8>,
    },
    ClearTcpHistory,
    SaveState {
        header_lz4: Vec<u8>,
        state_lz4: Vec<u8>,
    },
    Flush {
        reply: mpsc::SyncSender<Result<u64, String>>,
    },
    Shutdown {
        reply: mpsc::SyncSender<()>,
    },
}

// ---- ProjectDbSession & Loader ----

pub struct ProjectDbSession {
    db_slot: Arc<RwLock<Option<Arc<Database>>>>,
    path: PathBuf,
    is_temp: bool,
    tx: mpsc::SyncSender<DbWriteOp>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
    pending_http_bodies: Arc<RwLock<HashMap<u64, Arc<StoredHttpBodies>>>>,
    pending_ws_payloads: Arc<RwLock<HashMap<u64, Arc<Vec<u8>>>>>,
    bloom_index: Arc<RwLock<HashMap<u64, TrigramBloom>>>,
}

/// Lightweight handle bound to `LogEntry` / `WebSocketMessage` for transparent on-demand body reads.
/// Uses an `Option<Arc<Database>>` slot so closing/switching projects immediately drops the OS file
/// handle and `redb` advisory lock even if a stale `LogEntry` clone is still alive elsewhere.
pub struct ProjectDbLoader {
    db_slot: Arc<RwLock<Option<Arc<Database>>>>,
    pending_http_bodies: Arc<RwLock<HashMap<u64, Arc<StoredHttpBodies>>>>,
    pending_ws_payloads: Arc<RwLock<HashMap<u64, Arc<Vec<u8>>>>>,
}

impl ExternalBodyLoader for ProjectDbLoader {
    fn load_entry_body(&self, entry_id: u64, part: EntryBodyPart) -> Option<Vec<u8>> {
        if let Some(staged) = self
            .pending_http_bodies
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&entry_id)
            .cloned()
        {
            return staged.get_part(part);
        }
        let db = self
            .db_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()?;
        let rtx = db.begin_read().ok()?;
        let table = rtx.open_table(HTTP_BODIES).ok()?;
        let guard = table.get(entry_id).ok()??;
        let bodies = StoredHttpBodies::decode_lz4(guard.value()).ok()?;
        bodies.get_part(part)
    }
}

impl ExternalWsPayloadLoader for ProjectDbLoader {
    fn load_ws_payload(&self, frame_id: u64) -> Option<Vec<u8>> {
        if let Some(staged) = self
            .pending_ws_payloads
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&frame_id)
            .cloned()
        {
            return Some((*staged).clone());
        }
        let db = self
            .db_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()?;
        let rtx = db.begin_read().ok()?;
        let table = rtx.open_table(WS_PAYLOADS).ok()?;
        let guard = table.get(frame_id).ok()??;
        lz4_decompress_bounded(guard.value(), MAX_DECOMPRESSED_BODY_BLOB).ok()
    }
}

fn init_empty_tables(db: &Database) -> Result<(), String> {
    let mut wtx = db
        .begin_write()
        .map_err(|e| format!("Failed to begin redb init transaction: {}", e))?;
    wtx.set_durability(Durability::Immediate);
    {
        let mut meta = wtx
            .open_table(META_KV)
            .map_err(|e| format!("Failed to create meta_kv table: {}", e))?;
        meta.insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
            .map_err(|e| e.to_string())?;
        meta.insert(KEY_VERSION, PROJECT_DB_FORMAT_VERSION.to_string().as_bytes())
            .map_err(|e| e.to_string())?;
        let _ = wtx.open_table(HTTP_META).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(HTTP_BODIES).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(WS_META).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(WS_PAYLOADS).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(ORGANIZER_ITEMS).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(TCP_PACKETS).map_err(|e| e.to_string())?;
    }
    wtx.commit()
        .map_err(|e| format!("Failed to commit redb init transaction: {}", e))?;
    Ok(())
}

fn ensure_owner_only_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn rename_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..8 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let retryable = e.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(5 | 32 | 33));
                    last_err = Some(e);
                    if !retryable || attempt == 7 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20 * (attempt + 1) as u64));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

fn unique_sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project.rsuite");
    let seq = TEMP_DB_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let rand_hex = u32::from_le_bytes(rnd);
    parent.join(format!(
        ".{}.{}.{}-{}-{:08x}.tmp",
        stem,
        tag,
        std::process::id(),
        seq,
        rand_hex
    ))
}

fn create_secure_redb_file(path: &Path) -> Result<Database, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;
    }
    // Pre-create empty file with owner-only mode 0600 on Unix before redb formats it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed to create project DB {}: {}", path.display(), e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("Failed to create project DB {}: {}", path.display(), e))?;
    }
    let db = Database::create(path)
        .map_err(|e| format!("Failed to initialize redb project {}: {}", path.display(), e))?;
    ensure_owner_only_file(path);
    init_empty_tables(&db)?;
    Ok(db)
}

impl ProjectDbSession {
    fn spawn(
        db: Arc<Database>,
        path: PathBuf,
        is_temp: bool,
        initial_blooms: HashMap<u64, TrigramBloom>,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<DbWriteOp>(WRITER_CHANNEL_CAPACITY);
        let pending_http_bodies = Arc::new(RwLock::new(HashMap::new()));
        let pending_ws_payloads = Arc::new(RwLock::new(HashMap::new()));
        let bloom_index = Arc::new(RwLock::new(initial_blooms));

        let db_slot = Arc::new(RwLock::new(Some(Arc::clone(&db))));
        let db_w = db;
        let path_w = path.clone();
        let pending_http_w = Arc::clone(&pending_http_bodies);
        let pending_ws_w = Arc::clone(&pending_ws_payloads);

        let handle = thread::Builder::new()
            .name("rust-suite-project-db-writer".to_string())
            .spawn(move || {
                run_writer_loop(
                    db_w,
                    path_w,
                    is_temp,
                    rx,
                    pending_http_w,
                    pending_ws_w,
                );
            })
            .expect("spawn project_db writer thread");

        Arc::new(Self {
            db_slot,
            path,
            is_temp,
            tx,
            writer_handle: Mutex::new(Some(handle)),
            pending_http_bodies,
            pending_ws_payloads,
            bloom_index,
        })
    }

    pub fn open_temporary(temp_root: &Path) -> Result<Arc<Self>, String> {
        PrivateFiles::ensure_directory(temp_root)
            .map_err(|e| format!("Failed to create temp project dir: {}", e))?;
        sweep_dead_temp_dbs(temp_root);
        let seq = TEMP_DB_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let path = temp_root.join(format!(
            "session-{}-{}-{:08x}.rsuite",
            std::process::id(),
            seq,
            u32::from_le_bytes(rnd)
        ));
        let db = create_secure_redb_file(&path)?;
        Ok(Self::spawn(Arc::new(db), path, true, HashMap::new()))
    }

    /// Stages an empty initialized v2 `.rsuite` redb file at a unique sibling temporary path
    /// without touching `target` yet. Callers overwriting an active Windows DB can release the
    /// old `LockFileEx` handle only after staging succeeds, then call `finalize_staged_disk`.
    pub fn stage_empty_disk_temp(
        target: &Path,
        header: &ProjectDbHeader,
        state: &ProjectDbStateSnapshot,
    ) -> Result<PathBuf, String> {
        let tmp = unique_sibling_temp_path(target, "create");
        let res = (|| -> Result<(), String> {
            let db = create_secure_redb_file(&tmp)?;
            write_header_and_state(&db, header, state)?;
            drop(db);
            ensure_owner_only_file(&tmp);
            Ok(())
        })();
        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(tmp)
    }

    pub fn finalize_staged_disk(tmp: &Path, target: &Path) -> Result<Arc<Self>, String> {
        if let Err(e) = rename_replace_file(tmp, target) {
            let _ = fs::remove_file(tmp);
            return Err(format!(
                "Failed to move project DB to {}: {}",
                target.display(),
                e
            ));
        }
        let db = Database::open(target)
            .map_err(|e| format!("Failed to open created project DB {}: {}", target.display(), e))?;
        let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        Ok(Self::spawn(Arc::new(db), canonical, false, HashMap::new()))
    }

    pub fn open_existing_disk(path: &Path) -> Result<(Arc<Self>, LoadedV2Project), String> {
        if !is_redb_project_file(path) {
            return Err("Not a Rust Suite v2 (redb) project file".to_string());
        }
        let db = Arc::new(
            Database::open(path)
                .map_err(|e| format!("Failed to open Rust Suite DB {}: {}", path.display(), e))?,
        );

        let rtx = db
            .begin_read()
            .map_err(|e| format!("Failed to read project DB: {}", e))?;

        let meta_kv = rtx
            .open_table(META_KV)
            .map_err(|e| format!("Corrupt project DB (missing meta_kv): {}", e))?;
        let fmt_bytes = meta_kv
            .get(KEY_FORMAT)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Missing project format marker".to_string())?;
        let fmt_str = std::str::from_utf8(fmt_bytes.value()).unwrap_or("");
        if fmt_str != PROJECT_FORMAT_ID {
            return Err(format!(
                "Unsupported project format '{}' (expected '{}').",
                fmt_str, PROJECT_FORMAT_ID
            ));
        }
        if let Some(ver_bytes) = meta_kv.get(KEY_VERSION).map_err(|e| e.to_string())? {
            if let Ok(ver_str) = std::str::from_utf8(ver_bytes.value()) {
                if let Ok(ver) = ver_str.trim().parse::<u32>() {
                    if ver > PROJECT_DB_FORMAT_VERSION {
                        return Err(format!(
                            "Project file uses newer format version {} (this build supports up to {}). Please upgrade Rust Suite.",
                            ver, PROJECT_DB_FORMAT_VERSION
                        ));
                    }
                }
            }
        }

        let header_lz4 = meta_kv
            .get(KEY_HEADER)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Missing project header".to_string())?;
        let header_json = lz4_decompress_bounded(header_lz4.value(), MAX_DECOMPRESSED_META_BLOB)?;
        let header: ProjectDbHeader = serde_json::from_slice(&header_json)
            .map_err(|e| format!("Invalid project DB header: {}", e))?;

        let state_lz4 = meta_kv
            .get(KEY_STATE)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Missing project state snapshot".to_string())?;
        let state_json = lz4_decompress_bounded(state_lz4.value(), MAX_DECOMPRESSED_META_BLOB)?;
        let state: ProjectDbStateSnapshot = serde_json::from_slice(&state_json)
            .map_err(|e| format!("Invalid project DB state: {}", e))?;

        let mut initial_blooms = HashMap::new();
        let mut raw_http_rows: Vec<(u64, Option<String>, Vec<u8>)> = Vec::new();
        if let Ok(http_meta) = rtx.open_table(HTTP_META) {
            for item in http_meta.iter().map_err(|e| e.to_string())? {
                let (k, v) = item.map_err(|e| e.to_string())?;
                let id = k.value();
                if let Ok(json_bytes) =
                    lz4_decompress_bounded(v.value(), MAX_DECOMPRESSED_META_BLOB)
                {
                    if let Ok(row) = serde_json::from_slice::<StoredHttpMetaRow>(&json_bytes) {
                        initial_blooms.insert(id, TrigramBloom::from_slice(&row.bloom));
                        raw_http_rows.push((id, row.highlight, row.index_meta_json.into_bytes()));
                    }
                }
            }
        }

        let mut raw_ws_rows: Vec<(u64, Vec<u8>)> = Vec::new();
        if let Ok(ws_meta) = rtx.open_table(WS_META) {
            for item in ws_meta.iter().map_err(|e| e.to_string())? {
                let (k, v) = item.map_err(|e| e.to_string())?;
                raw_ws_rows.push((k.value(), v.value().to_vec()));
            }
        }

        let mut organizer_items = Vec::new();
        if let Ok(org_tbl) = rtx.open_table(ORGANIZER_ITEMS) {
            for item in org_tbl.iter().map_err(|e| e.to_string())? {
                let (_, v) = item.map_err(|e| e.to_string())?;
                if let Ok(json_bytes) =
                    lz4_decompress_bounded(v.value(), MAX_DECOMPRESSED_BODY_BLOB)
                {
                    if let Ok(rec) = serde_json::from_slice::<SavedOrganizerRecord>(&json_bytes) {
                        organizer_items.push(rec);
                    }
                }
            }
        }

        let mut tcp_packets = Vec::new();
        if let Ok(tcp_tbl) = rtx.open_table(TCP_PACKETS) {
            for item in tcp_tbl.iter().map_err(|e| e.to_string())? {
                let (_, v) = item.map_err(|e| e.to_string())?;
                if let Ok(json_bytes) =
                    lz4_decompress_bounded(v.value(), MAX_DECOMPRESSED_BODY_BLOB)
                {
                    if let Ok(pkt) =
                        serde_json::from_slice::<crate::tcp_proxy::TcpPacketDto>(&json_bytes)
                    {
                        tcp_packets.push(pkt);
                    }
                }
            }
        }

        drop(rtx);

        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let session = Self::spawn(Arc::clone(&db), canonical, false, initial_blooms);
        let loader = session.loader();
        let entry_loader: Arc<dyn ExternalBodyLoader> = loader.clone();
        let ws_loader: Arc<dyn ExternalWsPayloadLoader> = loader;

        let mut entries = Vec::with_capacity(raw_http_rows.len());
        for (id, hl, meta_bytes) in raw_http_rows {
            if let Ok(entry) =
                LogEntry::from_index_with_external_loader(&meta_bytes, id, Arc::clone(&entry_loader))
            {
                entries.push((id, hl, entry));
            }
        }

        let mut ws_frames = Vec::with_capacity(raw_ws_rows.len());
        for (id, meta_bytes) in raw_ws_rows {
            if let Ok(frame) = WebSocketMessage::from_index_with_external_loader(
                &meta_bytes,
                id,
                Arc::clone(&ws_loader),
            ) {
                ws_frames.push((id, frame));
            }
        }
        Ok((
            session,
            LoadedV2Project {
                header,
                state,
                entries,
                ws_frames,
                organizer_items,
                tcp_packets,
            },
        ))
    }

    pub fn loader(&self) -> Arc<ProjectDbLoader> {
        Arc::new(ProjectDbLoader {
            db_slot: Arc::clone(&self.db_slot),
            pending_http_bodies: Arc::clone(&self.pending_http_bodies),
            pending_ws_payloads: Arc::clone(&self.pending_ws_payloads),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_temp(&self) -> bool {
        self.is_temp
    }

    pub fn bloom_might_contain(&self, id: u64, needle: &str) -> bool {
        if needle.len() < 3 {
            return true;
        }
        let guard = self.bloom_index.read().unwrap_or_else(|e| e.into_inner());
        match guard.get(&id) {
            Some(bloom) => bloom.might_contain_ci(needle),
            None => true,
        }
    }

    pub fn put_http_entry(&self, id: u64, highlight: Option<String>, entry: &LogEntry) {
        let bodies = StoredHttpBodies::from_log_entry(entry);
        let bloom = TrigramBloom::from_http_bytes(bodies.req.as_deref(), bodies.resp.as_deref());
        let Ok(meta_json_bytes) = entry.index_bytes_metadata_only() else {
            return;
        };
        let Ok(index_meta_json) = String::from_utf8(meta_json_bytes) else {
            return;
        };
        let row = StoredHttpMetaRow {
            id,
            highlight,
            index_meta_json,
            bloom: bloom.0.to_vec(),
        };
        let Ok(meta_raw) = serde_json::to_vec(&row) else {
            return;
        };
        let meta_lz4 = lz4_compress(&meta_raw);
        let bodies_lz4 = bodies.encode_lz4();

        let mut guard = self.bloom_index.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(id, bloom);
        drop(guard);
        self.pending_http_bodies
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::new(bodies));

        let _ = self.tx.send(DbWriteOp::PutHttpEntry {
            id,
            meta_lz4,
            bodies_lz4,
        });
    }

    pub fn has_http_entry(&self, id: u64) -> bool {
        self.bloom_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&id)
    }

    pub fn snapshot_blooms(&self) -> HashMap<u64, TrigramBloom> {
        self.bloom_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn open_disk_reusing_blooms(
        path: &Path,
        blooms: HashMap<u64, TrigramBloom>,
    ) -> Result<Arc<Self>, String> {
        let db = Database::open(path)
            .map_err(|e| format!("Failed to open Rust Suite DB {}: {}", path.display(), e))?;
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Ok(Self::spawn(Arc::new(db), canonical, false, blooms))
    }

    pub fn update_http_meta(&self, id: u64, highlight: Option<String>, entry: &LogEntry) {
        let Ok(meta_json_bytes) = entry.index_bytes_metadata_only() else {
            return;
        };
        let Ok(index_meta_json) = String::from_utf8(meta_json_bytes) else {
            return;
        };
        let bloom = self
            .bloom_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .copied()
            .unwrap_or_else(TrigramBloom::match_all);
        let row = StoredHttpMetaRow {
            id,
            highlight,
            index_meta_json,
            bloom: bloom.0.to_vec(),
        };
        let Ok(meta_raw) = serde_json::to_vec(&row) else {
            return;
        };
        let _ = self.tx.send(DbWriteOp::UpdateHttpMeta {
            id,
            meta_lz4: lz4_compress(&meta_raw),
        });
    }

    pub fn delete_http_entry(&self, id: u64) {
        self.bloom_index
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        self.pending_http_bodies
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        let _ = self.tx.send(DbWriteOp::DeleteHttpEntry { id });
    }

    pub fn clear_http_history(&self) {
        self.bloom_index
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.pending_http_bodies
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let _ = self.tx.send(DbWriteOp::ClearHttpHistory);
    }

    pub fn put_ws_frame(&self, id: u64, frame: &WebSocketMessage) {
        let payload = frame.payload();
        let Ok(meta_bytes) = frame.index_bytes_metadata_only() else {
            return;
        };
        let payload_lz4 = lz4_compress(&payload);
        self.pending_ws_payloads
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::new(payload));
        let _ = self.tx.send(DbWriteOp::PutWsFrame {
            id,
            meta_bytes,
            payload_lz4,
        });
    }

    pub fn put_organizer_item(&self, rec: &SavedOrganizerRecord) {
        if let Ok(raw) = serde_json::to_vec(rec) {
            let _ = self.tx.send(DbWriteOp::PutOrganizerItem {
                id: rec.id,
                record_lz4: lz4_compress(&raw),
            });
        }
    }

    pub fn delete_organizer_item(&self, id: u64) {
        let _ = self.tx.send(DbWriteOp::DeleteOrganizerItem { id });
    }

    pub fn put_tcp_packet(&self, pkt: &crate::tcp_proxy::TcpPacketDto) {
        if let Ok(raw) = serde_json::to_vec(pkt) {
            let _ = self.tx.send(DbWriteOp::PutTcpPacket {
                id: pkt.id,
                packet_lz4: lz4_compress(&raw),
            });
        }
    }

    pub fn clear_tcp_history(&self) {
        let _ = self.tx.send(DbWriteOp::ClearTcpHistory);
    }

    pub fn save_state_and_flush(
        &self,
        header: &ProjectDbHeader,
        state: &ProjectDbStateSnapshot,
    ) -> Result<u64, String> {
        let header_lz4 = lz4_compress(
            &serde_json::to_vec(header)
                .map_err(|e| format!("Failed to serialize project header: {}", e))?,
        );
        let state_lz4 = lz4_compress(
            &serde_json::to_vec(state)
                .map_err(|e| format!("Failed to serialize project state: {}", e))?,
        );
        self.tx
            .send(DbWriteOp::SaveState {
                header_lz4,
                state_lz4,
            })
            .map_err(|_| "Project DB writer thread stopped".to_string())?;
        self.flush()
    }

    pub fn flush(&self) -> Result<u64, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbWriteOp::Flush { reply: reply_tx })
            .map_err(|_| "Project DB writer thread stopped".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "Project DB writer did not acknowledge flush".to_string())?
    }

    /// MVCC-consistent, compacted atomic export of this session to a new `.rsuite` v2 path.
    /// Used for Save As, Temporary->Disk promotion, and v1->v2 upgrade without ever risking a half-written file.
    pub fn export_compacted_to_path(
        &self,
        dest: &Path,
        header: &ProjectDbHeader,
        state: &ProjectDbStateSnapshot,
    ) -> Result<u64, String> {
        let _ = self.flush()?;
        let db = self
            .db_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
            .ok_or_else(|| "Project DB session is already closed".to_string())?;
        let tmp = unique_sibling_temp_path(dest, "export");
        let res = (|| -> Result<u64, String> {
            let new_db = create_secure_redb_file(&tmp)?;
            let rtx = db
                .begin_read()
                .map_err(|e| format!("Failed to open source snapshot: {}", e))?;
            let mut wtx = new_db
                .begin_write()
                .map_err(|e| format!("Failed to begin export write transaction: {}", e))?;
            wtx.set_durability(Durability::Immediate);
            {
                let mut meta = wtx.open_table(META_KV).map_err(|e| e.to_string())?;
                meta.insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
                    .map_err(|e| e.to_string())?;
                meta.insert(KEY_VERSION, PROJECT_DB_FORMAT_VERSION.to_string().as_bytes())
                    .map_err(|e| e.to_string())?;
                let header_lz4 = lz4_compress(
                    &serde_json::to_vec(header).map_err(|e| e.to_string())?,
                );
                let state_lz4 = lz4_compress(
                    &serde_json::to_vec(state).map_err(|e| e.to_string())?,
                );
                meta.insert(KEY_HEADER, header_lz4.as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert(KEY_STATE, state_lz4.as_slice())
                    .map_err(|e| e.to_string())?;
                drop(meta);

                copy_u64_table(&rtx, &wtx, HTTP_META)?;
                copy_u64_table(&rtx, &wtx, HTTP_BODIES)?;
                copy_u64_table(&rtx, &wtx, WS_META)?;
                copy_u64_table(&rtx, &wtx, WS_PAYLOADS)?;
                copy_u64_table(&rtx, &wtx, ORGANIZER_ITEMS)?;
                copy_u64_table(&rtx, &wtx, TCP_PACKETS)?;
            }
            wtx.commit()
                .map_err(|e| format!("Failed to commit exported project DB: {}", e))?;
            drop(rtx);
            drop(new_db);
            ensure_owner_only_file(&tmp);
            rename_replace_file(&tmp, dest).map_err(|e| {
                format!(
                    "Failed to atomically move project DB to {}: {}",
                    dest.display(),
                    e
                )
            })?;
            Ok(fs::metadata(dest).map(|m| m.len()).unwrap_or(0))
        })();
        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        res
    }

    pub fn shutdown_writer(&self) {
        let handle = self
            .writer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            if self.tx.send(DbWriteOp::Shutdown { reply: reply_tx }).is_ok() {
                let _ = reply_rx.recv_timeout(Duration::from_secs(5));
            }
            let _ = h.join();
        }
        // Release the shared `Arc<Database>` immediately after the writer thread exits so
        // `redb`'s OS advisory lock is freed right away (even if detached `LogEntry` handles remain).
        *self.db_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
        // Clean up temporary session files immediately on shutdown (since `AppState` is held
        // by Tauri/signal guard threads and `Drop` never runs on clean process exit).
        if self.is_temp {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for ProjectDbSession {
    fn drop(&mut self) {
        self.shutdown_writer();
        if self.is_temp {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn copy_u64_table(
    rtx: &redb::ReadTransaction,
    wtx: &redb::WriteTransaction,
    def: TableDefinition<u64, &[u8]>,
) -> Result<(), String> {
    let mut dst = wtx.open_table(def).map_err(|e| e.to_string())?;
    if let Ok(src) = rtx.open_table(def) {
        for item in src.iter().map_err(|e| e.to_string())? {
            let (k, v) = item.map_err(|e| e.to_string())?;
            dst.insert(k.value(), v.value())
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn write_header_and_state(
    db: &Database,
    header: &ProjectDbHeader,
    state: &ProjectDbStateSnapshot,
) -> Result<(), String> {
    let header_lz4 = lz4_compress(&serde_json::to_vec(header).map_err(|e| e.to_string())?);
    let state_lz4 = lz4_compress(&serde_json::to_vec(state).map_err(|e| e.to_string())?);
    let mut wtx = db.begin_write().map_err(|e| e.to_string())?;
    wtx.set_durability(Durability::Immediate);
    {
        let mut meta = wtx.open_table(META_KV).map_err(|e| e.to_string())?;
        meta.insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
            .map_err(|e| e.to_string())?;
        meta.insert(KEY_VERSION, PROJECT_DB_FORMAT_VERSION.to_string().as_bytes())
            .map_err(|e| e.to_string())?;
        meta.insert(KEY_HEADER, header_lz4.as_slice())
            .map_err(|e| e.to_string())?;
        meta.insert(KEY_STATE, state_lz4.as_slice())
            .map_err(|e| e.to_string())?;
    }
    wtx.commit().map_err(|e| e.to_string())
}

// ---- Background Batch Writer Loop ----

fn run_writer_loop(
    db: Arc<Database>,
    path: PathBuf,
    is_temp: bool,
    rx: mpsc::Receiver<DbWriteOp>,
    pending_http_bodies: Arc<RwLock<HashMap<u64, Arc<StoredHttpBodies>>>>,
    pending_ws_payloads: Arc<RwLock<HashMap<u64, Arc<Vec<u8>>>>>,
) {
    let mut batch: Vec<DbWriteOp> = Vec::with_capacity(WRITER_MAX_BATCH_OPS);
    loop {
        let first = match rx.recv() {
            Ok(op) => op,
            Err(_) => break,
        };
        let mut flush_replies: Vec<mpsc::SyncSender<Result<u64, String>>> = Vec::new();
        let mut shutdown_reply: Option<mpsc::SyncSender<()>> = None;
        let mut needs_immediate = false;

        match first {
            DbWriteOp::Flush { reply } => {
                needs_immediate = true;
                flush_replies.push(reply);
            }
            DbWriteOp::Shutdown { reply } => {
                needs_immediate = !is_temp;
                shutdown_reply = Some(reply);
            }
            other => batch.push(other),
        }

        // Coalesce subsequent ops within WRITER_BATCH_WINDOW unless Flush/Shutdown already arrived.
        if flush_replies.is_empty() && shutdown_reply.is_none() {
            let deadline = Instant::now() + WRITER_BATCH_WINDOW;
            while batch.len() < WRITER_MAX_BATCH_OPS {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match rx.recv_timeout(remaining) {
                    Ok(DbWriteOp::Flush { reply }) => {
                        needs_immediate = true;
                        flush_replies.push(reply);
                        break;
                    }
                    Ok(DbWriteOp::Shutdown { reply }) => {
                        needs_immediate = !is_temp;
                        shutdown_reply = Some(reply);
                        break;
                    }
                    Ok(op) => batch.push(op),
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }
        // Drain any immediately queued ops (non-blocking) before committing on Flush/Shutdown.
        while batch.len() < WRITER_MAX_BATCH_OPS * 2 {
            match rx.try_recv() {
                Ok(DbWriteOp::Flush { reply }) => {
                    needs_immediate = true;
                    flush_replies.push(reply);
                }
                Ok(DbWriteOp::Shutdown { reply }) => {
                    needs_immediate = !is_temp;
                    shutdown_reply = Some(reply);
                    break;
                }
                Ok(op) => batch.push(op),
                Err(_) => break,
            }
        }

        let commit_res = if !batch.is_empty() || needs_immediate {
            apply_batch(
                &db,
                &path,
                is_temp,
                needs_immediate,
                &mut batch,
                &pending_http_bodies,
                &pending_ws_payloads,
            )
        } else {
            Ok(fs::metadata(&path).map(|m| m.len()).unwrap_or(0))
        };

        for r in flush_replies {
            let _ = r.send(commit_res.clone());
        }
        if let Some(r) = shutdown_reply {
            let _ = r.send(());
            break;
        }
    }
}

fn apply_batch(
    db: &Database,
    path: &Path,
    is_temp: bool,
    immediate: bool,
    batch: &mut Vec<DbWriteOp>,
    pending_http_bodies: &Arc<RwLock<HashMap<u64, Arc<StoredHttpBodies>>>>,
    pending_ws_payloads: &Arc<RwLock<HashMap<u64, Arc<Vec<u8>>>>>,
) -> Result<u64, String> {
    let mut committed_http_ids: Vec<u64> = Vec::new();
    let mut committed_ws_ids: Vec<u64> = Vec::new();

    let mut wtx = db
        .begin_write()
        .map_err(|e| format!("redb begin_write failed: {}", e))?;
    // Temporary DBs never need F_FULLFSYNC unless explicitly flushed; disk DBs use Eventual
    // for zero-stutter background batches and Immediate on Flush/Save/Shutdown.
    let durability = if immediate {
        Durability::Immediate
    } else if is_temp {
        Durability::Eventual
    } else {
        Durability::Eventual
    };
    wtx.set_durability(durability);

    {
        let mut meta_kv = wtx.open_table(META_KV).map_err(|e| e.to_string())?;
        let mut http_meta = wtx.open_table(HTTP_META).map_err(|e| e.to_string())?;
        let mut http_bodies = wtx.open_table(HTTP_BODIES).map_err(|e| e.to_string())?;
        let mut ws_meta = wtx.open_table(WS_META).map_err(|e| e.to_string())?;
        let mut ws_payloads = wtx.open_table(WS_PAYLOADS).map_err(|e| e.to_string())?;
        let mut organizer = wtx.open_table(ORGANIZER_ITEMS).map_err(|e| e.to_string())?;
        let mut tcp_pkts = wtx.open_table(TCP_PACKETS).map_err(|e| e.to_string())?;

        for op in batch.drain(..) {
            match op {
                DbWriteOp::PutHttpEntry {
                    id,
                    meta_lz4,
                    bodies_lz4,
                } => {
                    http_meta
                        .insert(id, meta_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                    http_bodies
                        .insert(id, bodies_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                    committed_http_ids.push(id);
                }
                DbWriteOp::UpdateHttpMeta { id, meta_lz4 } => {
                    http_meta
                        .insert(id, meta_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                DbWriteOp::DeleteHttpEntry { id } => {
                    let _ = http_meta.remove(id).map_err(|e| e.to_string())?;
                    let _ = http_bodies.remove(id).map_err(|e| e.to_string())?;
                }
                DbWriteOp::ClearHttpHistory => {
                    http_meta.retain(|_, _| false).map_err(|e| e.to_string())?;
                    http_bodies
                        .retain(|_, _| false)
                        .map_err(|e| e.to_string())?;
                }
                DbWriteOp::PutWsFrame {
                    id,
                    meta_bytes,
                    payload_lz4,
                } => {
                    ws_meta
                        .insert(id, meta_bytes.as_slice())
                        .map_err(|e| e.to_string())?;
                    ws_payloads
                        .insert(id, payload_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                    committed_ws_ids.push(id);
                }
                DbWriteOp::PutOrganizerItem { id, record_lz4 } => {
                    organizer
                        .insert(id, record_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                DbWriteOp::DeleteOrganizerItem { id } => {
                    let _ = organizer.remove(id).map_err(|e| e.to_string())?;
                }
                DbWriteOp::PutTcpPacket { id, packet_lz4 } => {
                    tcp_pkts
                        .insert(id, packet_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                DbWriteOp::ClearTcpHistory => {
                    tcp_pkts.retain(|_, _| false).map_err(|e| e.to_string())?;
                }
                DbWriteOp::SaveState {
                    header_lz4,
                    state_lz4,
                } => {
                    meta_kv
                        .insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
                        .map_err(|e| e.to_string())?;
                    meta_kv
                        .insert(KEY_VERSION, PROJECT_DB_FORMAT_VERSION.to_string().as_bytes())
                        .map_err(|e| e.to_string())?;
                    meta_kv
                        .insert(KEY_HEADER, header_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                    meta_kv
                        .insert(KEY_STATE, state_lz4.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                DbWriteOp::Flush { .. } | DbWriteOp::Shutdown { .. } => {}
            }
        }
    }

    wtx.commit()
        .map_err(|e| format!("redb commit failed: {}", e))?;

    // Only drop staged in-flight bodies AFTER commit has durably published them to redb.
    if !committed_http_ids.is_empty() {
        let mut guard = pending_http_bodies
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for id in committed_http_ids {
            guard.remove(&id);
        }
    }
    if !committed_ws_ids.is_empty() {
        let mut guard = pending_ws_payloads
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for id in committed_ws_ids {
            guard.remove(&id);
        }
    }

    Ok(fs::metadata(path).map(|m| m.len()).unwrap_or(0))
}

fn sweep_dead_temp_dbs(temp_root: &Path) {
    let Ok(rd) = fs::read_dir(temp_root) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("session-") || !name.ends_with(".rsuite") {
            continue;
        }
        let pid_part = name
            .trim_start_matches("session-")
            .split('-')
            .next()
            .and_then(|s| s.parse::<u32>().ok());
        if let Some(pid) = pid_part {
            if pid != my_pid && !crate::platform_proxy::is_pid_alive(pid) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

// ---- Top-Level Manager Held in AppState ----

pub struct ProjectDbManager {
    temp_root: PathBuf,
    active: RwLock<Arc<ProjectDbSession>>,
}

impl ProjectDbManager {
    pub fn new(temp_root: PathBuf) -> Result<Self, String> {
        let session = ProjectDbSession::open_temporary(&temp_root)?;
        Ok(Self {
            temp_root,
            active: RwLock::new(session),
        })
    }

    /// Fallback constructor for unit tests / unusual environments using OS temp dir.
    pub fn new_ephemeral_for_tests() -> Self {
        let seq = TEMP_DB_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-suite-test-dbs-{}-{}",
            std::process::id(),
            seq
        ));
        let session = ProjectDbSession::open_temporary(&root)
            .expect("create temporary test project redb");
        Self {
            temp_root: root,
            active: RwLock::new(session),
        }
    }

    pub fn active(&self) -> Arc<ProjectDbSession> {
        Arc::clone(&self.active.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn loader(&self) -> Arc<ProjectDbLoader> {
        self.active().loader()
    }

    #[cfg(test)]
    pub fn temp_root(&self) -> &Path {
        &self.temp_root
    }

    pub fn swap_session(&self, next: Arc<ProjectDbSession>) -> Arc<ProjectDbSession> {
        let mut guard = self.active.write().unwrap_or_else(|e| e.into_inner());
        let old = Arc::clone(&*guard);
        *guard = next;
        old
    }

    pub fn create_fresh_temporary(&self) -> Result<Arc<ProjectDbSession>, String> {
        ProjectDbSession::open_temporary(&self.temp_root)
    }

    pub fn reset_to_fresh_temporary(&self) -> Result<Arc<ProjectDbSession>, String> {
        let fresh = self.create_fresh_temporary()?;
        let old = self.swap_session(Arc::clone(&fresh));
        old.shutdown_writer();
        Ok(fresh)
    }

    pub fn bloom_might_contain(&self, id: u64, needle: &str) -> bool {
        self.active().bloom_might_contain(id, needle)
    }

    pub fn put_http_entry(&self, id: u64, highlight: Option<String>, entry: &LogEntry) {
        self.active().put_http_entry(id, highlight, entry);
    }

    pub fn update_http_meta(&self, id: u64, highlight: Option<String>, entry: &LogEntry) {
        self.active().update_http_meta(id, highlight, entry);
    }

    pub fn delete_http_entry(&self, id: u64) {
        self.active().delete_http_entry(id);
    }

    pub fn clear_http_history(&self) {
        self.active().clear_http_history();
    }

    pub fn put_ws_frame(&self, id: u64, frame: &WebSocketMessage) {
        self.active().put_ws_frame(id, frame);
    }

    pub fn put_organizer_item(&self, rec: &SavedOrganizerRecord) {
        self.active().put_organizer_item(rec);
    }

    pub fn delete_organizer_item(&self, id: u64) {
        self.active().delete_organizer_item(id);
    }

    pub fn put_tcp_packet(&self, pkt: &crate::tcp_proxy::TcpPacketDto) {
        self.active().put_tcp_packet(pkt);
    }

    pub fn clear_tcp_history(&self) {
        self.active().clear_tcp_history();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustsuite_core::core::http_message::HttpMessage;
    use rustsuite_core::core::http_service::HttpService;

    fn sample_header(name: &str) -> ProjectDbHeader {
        ProjectDbHeader {
            name: name.to_string(),
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_001_000,
        }
    }

    fn sample_state() -> ProjectDbStateSnapshot {
        ProjectDbStateSnapshot {
            scope_rules: Vec::new(),
            advanced_scope_rules: Vec::new(),
            match_replace_rules: Vec::new(),
            proxy_options: ProxyOptionsDto::default(),
            tls_passthrough: TlsPassthroughConfigDto {
                rules: Vec::new(),
                auto_add: false,
            },
            logger_config: LoggerConfigDto::default(),
            organizer_collections: vec!["Inbox".to_string()],
            browser_noise_enabled: true,
            browser_noise_hosts: Vec::new(),
            browser_start_url: "about:blank".to_string(),
            workspace_state: serde_json::json!({ "activeTool": "proxy" }),
            tcp_session_meta: None,
            attack_surface: None,
        }
    }

    #[test]
    fn trigram_bloom_has_zero_false_negatives_and_skips_non_matches() {
        let req = b"POST /api/v2/users HTTP/1.1\r\nHost: shop.example.com\r\nAuthorization: Bearer secret_token_xyz\r\n\r\n{\"email\":\"alice@example.com\"}";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"orderId\":\"ORD-99182\",\"status\":\"shipped\"}";
        let bloom = TrigramBloom::from_http_bytes(Some(req), Some(resp));

        // Zero false negatives (case-insensitive)
        assert!(bloom.might_contain_ci("secret_token_xyz"));
        assert!(bloom.might_contain_ci("SECRET_TOKEN_XYZ"));
        assert!(bloom.might_contain_ci("ORD-99182"));
        assert!(bloom.might_contain_ci("alice@example.com"));
        assert!(bloom.might_contain_ci("ab")); // < 3 bytes always passes

        // High rejection rate for unrelated needles
        let mut rejected = 0usize;
        for i in 0..200 {
            let probe = format!("unrelated_probe_xyz_{:04}", i);
            if !bloom.might_contain_ci(&probe) {
                rejected += 1;
            }
        }
        assert!(
            rejected >= 190,
            "expected >=95% bloom rejection rate, got {}/200",
            rejected
        );
    }

    #[test]
    fn lz4_decompression_rejects_oversized_declared_length() {
        let mut bomb = Vec::new();
        // Declare 200 MiB (> 64 MiB cap) in the 4-byte LE size prefix.
        bomb.extend_from_slice(&(200u32 * 1024 * 1024).to_le_bytes());
        bomb.extend_from_slice(&[0u8; 32]);
        let err = StoredHttpBodies::decode_lz4(&bomb).unwrap_err();
        assert!(err.contains("exceeds maximum allowed size"), "err={}", err);
    }

    #[test]
    fn redb_roundtrip_offload_inflight_read_and_export_compaction() {
        let mgr = ProjectDbManager::new_ephemeral_for_tests();
        let loader: Arc<dyn ExternalBodyLoader> = mgr.loader();

        let svc = HttpService::new("api.target.local".to_string(), 443, true);
        let req = HttpMessage::new(
            b"POST /graphql HTTP/1.1\r\nHost: api.target.local\r\n\r\n{\"query\":\"{ viewer { id } }\"}"
                .to_vec(),
        );
        let resp = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"viewer\":{\"id\":\"usr_42\"}}}"
                .to_vec(),
        );
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
        entry.set_response(Some(resp));

        // 1. Enqueue into background writer and IMMEDIATELY detach in-heap bodies before commit!
        mgr.put_http_entry(101, Some("cyan".to_string()), &entry);
        entry.detach_bodies_for_external(101, Arc::clone(&loader));
        assert_eq!(entry.resident_bytes(), 0);
        assert_eq!(entry.method(), "POST");
        assert_eq!(entry.status(), 200);
        assert!(entry.request_total_bytes() > 40);
        assert!(entry.response_total_bytes() > 40);

        // Must read cleanly from in-flight staging BEFORE background commit finishes!
        let loaded_resp = entry.response().expect("in-flight body load");
        assert!(String::from_utf8_lossy(loaded_resp.raw()).contains("usr_42"));

        // 2. Flush to redb and verify post-commit on-demand read from disk!
        let _sz = mgr
            .active()
            .save_state_and_flush(&sample_header("Temp"), &sample_state())
            .expect("flush temp db");
        let loaded_req_disk = entry.request().expect("disk body load");
        assert!(String::from_utf8_lossy(loaded_req_disk.raw()).contains("/graphql"));
        assert!(mgr.bloom_might_contain(101, "usr_42"));
        assert!(!mgr.bloom_might_contain(101, "definitely_missing_token_99999"));

        // 3. Export compacted single-file `.rsuite` v2 and reopen cleanly without loading bodies!
        let export_path = mgr.temp_root().join("exported_v2.rsuite");
        let exported_size = mgr
            .active()
            .export_compacted_to_path(&export_path, &sample_header("Exported"), &sample_state())
            .expect("export compacted v2");
        assert!(exported_size > 0);
        assert!(is_redb_project_file(&export_path));

        let (opened_session, loaded) =
            ProjectDbSession::open_existing_disk(&export_path).expect("open v2");
        assert_eq!(loaded.header.name, "Exported");
        assert_eq!(loaded.entries.len(), 1);
        let (rid, hl, restored_entry) = &loaded.entries[0];
        assert_eq!(*rid, 101);
        assert_eq!(hl.as_deref(), Some("cyan"));
        // Opened with ZERO resident body bytes in RAM!
        assert_eq!(restored_entry.resident_bytes(), 0);
        assert_eq!(restored_entry.method(), "POST");
        assert_eq!(restored_entry.status(), 200);
        // On-demand lazy body load works transparently!
        let lazy_resp = restored_entry.response().expect("lazy load from v2 redb");
        assert!(String::from_utf8_lossy(lazy_resp.raw()).contains("usr_42"));

        opened_session.shutdown_writer();
        drop(opened_session);
        let _ = fs::remove_file(&export_path);
        let _ = fs::remove_dir_all(mgr.temp_root());
    }

    #[test]
    fn redb_scale_2000_entries_zero_ram_open_fast_flush_and_bloom_skip() {
        let mgr = ProjectDbManager::new_ephemeral_for_tests();
        let loader: Arc<dyn ExternalBodyLoader> = mgr.loader();
        let disk_path = mgr.temp_root().join("scale_2000.rsuite");

        let filler = "A".repeat(3500);
        let t_write = Instant::now();
        for i in 1u64..=2000 {
            let svc = HttpService::new(format!("svc{}.target.test", i % 10), 443, true);
            let req = HttpMessage::new(
                format!(
                    "GET /api/v1/items/{} HTTP/1.1\r\nHost: svc{}.target.test\r\n\r\n",
                    i,
                    i % 10
                )
                .into_bytes(),
            );
            let secret = if i == 1337 {
                "UNIQUE_MARKER_NEEDLE_778899"
            } else {
                "normal_payload_content"
            };
            let resp = HttpMessage::new(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"id\":{},\"tag\":\"{}\",\"pad\":\"{}\"}}",
                    i, secret, filler
                )
                .into_bytes(),
            );
            let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
            entry.set_response(Some(resp));
            mgr.put_http_entry(i, None, &entry);
            entry.detach_bodies_for_external(i, Arc::clone(&loader));
            assert_eq!(entry.resident_bytes(), 0);
        }
        let _ = mgr
            .active()
            .export_compacted_to_path(&disk_path, &sample_header("Scale2k"), &sample_state())
            .expect("export 2000 entries");
        let write_ms = t_write.elapsed().as_millis();

        // Measure cold reopen of 2,000 entries (~7.5 MB raw bodies) without loading ANY body into RAM
        let t_open = Instant::now();
        let (opened, loaded) =
            ProjectDbSession::open_existing_disk(&disk_path).expect("cold open 2k");
        let open_ms = t_open.elapsed().as_millis();
        assert_eq!(loaded.entries.len(), 2000);
        let total_resident: usize = loaded.entries.iter().map(|(_, _, e)| e.resident_bytes()).sum();
        assert_eq!(total_resident, 0, "cold open must hold 0 body bytes in RAM");

        // Measure incremental state-only flush (equivalent to 30s auto-save)
        let t_flush = Instant::now();
        let _ = opened
            .save_state_and_flush(&sample_header("Scale2k"), &sample_state())
            .expect("incremental state flush");
        let flush_ms = t_flush.elapsed().as_millis();

        // Measure Bloom pre-filter + on-demand lazy LZ4 body read for a single needle across 2,000 entries
        let t_search = Instant::now();
        let mut candidates = 0usize;
        let mut found_ids = Vec::new();
        for (id, _, entry) in &loaded.entries {
            if opened.bloom_might_contain(*id, "UNIQUE_MARKER_NEEDLE_778899") {
                candidates += 1;
                if let Some(resp) = entry.response() {
                    if String::from_utf8_lossy(resp.raw()).contains("UNIQUE_MARKER_NEEDLE_778899") {
                        found_ids.push(*id);
                    }
                }
            }
        }
        let search_ms = t_search.elapsed().as_millis();
        assert_eq!(found_ids, vec![1337]);
        assert!(
            candidates <= 20,
            "bloom should skip >99% of 2000 non-matching entries, got {} candidates",
            candidates
        );
        eprintln!(
            "[project_db scale 2000 entries] write+export={}ms, cold_open={}ms, incremental_flush={}ms, bloom_search={}ms (candidates={}/2000)",
            write_ms, open_ms, flush_ms, search_ms, candidates
        );

        opened.shutdown_writer();
        drop(opened);
        let _ = fs::remove_file(&disk_path);
        let _ = fs::remove_dir_all(mgr.temp_root());
    }
}
