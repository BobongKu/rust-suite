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

mod export;
mod files;
mod manager;
mod open;
#[cfg(test)]
mod tests;
mod writer;

use export::write_header_and_state;
use files::{
    create_secure_redb_file, publish_project, sweep_dead_temp_dbs, unique_sibling_temp_path,
};
pub(crate) use manager::ProjectDbManager;
use writer::{run_writer_loop, DbWriteOp, WRITER_CHANNEL_CAPACITY};

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rand::RngCore;
use redb::{Database, TableDefinition};
use serde::{Deserialize, Serialize};

use rustsuite_core::core::log_entry::{EntryBodyPart, ExternalBodyLoader, LogEntry};
use rustsuite_core::core::private_files::PrivateFiles;
use rustsuite_core::core::web_socket_message::{ExternalWsPayloadLoader, WebSocketMessage};

use crate::project_format::{
    ProjectDbHeader, ProjectDbStateSnapshot, SavedOrganizerRecord, PROJECT_DB_FORMAT_VERSION,
    PROJECT_FORMAT_ID,
};

/// `redb` 2.x on-disk 9-byte file header magic (`redb\x1A\n\xA9\r\n`).
pub const REDB_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];

/// Cap decompressed single-entry body blob (protects against crafted `.rsuite` decompression bombs).
const MAX_DECOMPRESSED_BODY_BLOB: usize = 64 * 1024 * 1024;
/// Cap decompressed metadata/state record.
const MAX_DECOMPRESSED_META_BLOB: usize = 64 * 1024 * 1024;
/// Above this combined byte size, the 64-byte trigram bloom saturates to all-1s (0% false negatives).
const BLOOM_MAX_INDEXED_BYTES: usize = 512 * 1024;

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

/// Organizer edits live in the open document until a successful save. The
/// complete table belongs to the same transaction as the document metadata.
#[derive(Default)]
pub(crate) struct OrganizerSnapshot(Vec<(u64, Vec<u8>)>);

impl OrganizerSnapshot {
    pub fn encode(items: impl Iterator<Item = SavedOrganizerRecord>) -> Result<Self, String> {
        items
            .map(|item| Ok((item.id, encode_metadata(&item)?)))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn write_to(&self, table: &mut redb::Table<'_, u64, &[u8]>) -> Result<(), String> {
        table.retain(|_, _| false).map_err(|e| e.to_string())?;
        for (id, data) in &self.0 {
            table
                .insert(*id, data.as_slice())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn encode_metadata(value: &impl Serialize) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if json.len() > MAX_DECOMPRESSED_META_BLOB {
        return Err(format!(
            "Project metadata exceeds the 64 MiB limit ({} bytes). Reduce the workspace before saving.",
            json.len()
        ));
    }
    Ok(lz4_compress(&json))
}

fn lz4_decompress_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    if compressed.len() < 4 {
        return Err("Truncated LZ4 payload".to_string());
    }
    let declared =
        u32::from_le_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]) as usize;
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
                run_writer_loop(db_w, path_w, is_temp, rx, pending_http_w, pending_ws_w);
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

    pub fn create_disk(
        target: &Path,
        header: &ProjectDbHeader,
        state: &ProjectDbStateSnapshot,
    ) -> Result<Arc<Self>, String> {
        let tmp = unique_sibling_temp_path(target, "create");
        let res = (|| {
            let db = create_secure_redb_file(&tmp)?;
            write_header_and_state(&db, header, state)?;
            drop(db);
            publish_project(&tmp, target, false)?;
            Self::open_disk_reusing_blooms(target, HashMap::new())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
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
        organizer: OrganizerSnapshot,
    ) -> Result<u64, String> {
        self.enqueue_state(header, state, organizer)?;
        self.flush()
    }

    fn enqueue_state(
        &self,
        header: &ProjectDbHeader,
        state: &ProjectDbStateSnapshot,
        organizer: OrganizerSnapshot,
    ) -> Result<(), String> {
        let header_lz4 = encode_metadata(header)?;
        let state_lz4 = encode_metadata(state)?;
        self.tx
            .send(DbWriteOp::SaveState {
                header_lz4,
                state_lz4,
                organizer,
            })
            .map_err(|_| "Project DB writer thread stopped".to_string())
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

    pub fn shutdown_writer(&self) {
        let handle = self
            .writer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            if self
                .tx
                .send(DbWriteOp::Shutdown { reply: reply_tx })
                .is_ok()
            {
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
