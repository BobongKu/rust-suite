use super::{
    StoredHttpBodies, HTTP_BODIES, HTTP_META, KEY_FORMAT, KEY_HEADER, KEY_STATE, KEY_VERSION,
    META_KV, ORGANIZER_ITEMS, PROJECT_DB_FORMAT_VERSION, PROJECT_FORMAT_ID, TCP_PACKETS, WS_META,
    WS_PAYLOADS,
};
use redb::{Database, Durability};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, RwLock};
use std::time::{Duration, Instant};

/// Max write ops coalesced into one `redb` transaction.
const WRITER_MAX_BATCH_OPS: usize = 128;
/// Max coalescing window before committing a non-empty background batch.
const WRITER_BATCH_WINDOW: Duration = Duration::from_millis(150);
/// Bounded channel capacity between live capture and background writer.
pub(super) const WRITER_CHANNEL_CAPACITY: usize = 4096;

pub(super) enum DbWriteOp {
    #[cfg(test)]
    FailOnce(std::sync::atomic::AtomicBool, mpsc::SyncSender<()>),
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
        organizer: super::OrganizerSnapshot,
    },
    Flush {
        reply: mpsc::SyncSender<Result<u64, String>>,
    },
    Shutdown {
        reply: mpsc::SyncSender<()>,
    },
}

pub(super) fn run_writer_loop(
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
                &batch,
                &pending_http_bodies,
                &pending_ws_payloads,
            )
        } else {
            Ok(fs::metadata(&path).map(|m| m.len()).unwrap_or(0))
        };

        // A failed transaction leaves every operation pending, in original order.
        // Retry on the next write/flush. Persistent failures are bounded by
        // the channel capacity and disconnect the writer on exhaustion.
        if commit_res.is_ok() {
            batch.clear();
        }
        for r in flush_replies {
            let _ = r.send(commit_res.clone());
        }
        if let Some(r) = shutdown_reply {
            if let Err(err) = commit_res {
                eprintln!("Failed to commit project at shutdown: {err}");
            }
            let _ = r.send(());
            break;
        }
        if batch.len() >= WRITER_CHANNEL_CAPACITY {
            eprintln!("Project writer stopped after repeated write failures: {commit_res:?}");
            break;
        }
    }
}

fn apply_batch(
    db: &Database,
    path: &Path,
    is_temp: bool,
    immediate: bool,
    batch: &[DbWriteOp],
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

        for op in batch {
            match op {
                #[cfg(test)]
                DbWriteOp::FailOnce(fail, attempted) => {
                    if fail.swap(false, Ordering::SeqCst) {
                        attempted.send(()).unwrap();
                        return Err("simulated transaction failure".into());
                    }
                }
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
                    committed_http_ids.push(*id);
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
                    committed_ws_ids.push(*id);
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
                    organizer: saved_items,
                } => {
                    saved_items.write_to(&mut organizer)?;
                    meta_kv
                        .insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
                        .map_err(|e| e.to_string())?;
                    meta_kv
                        .insert(
                            KEY_VERSION,
                            PROJECT_DB_FORMAT_VERSION.to_string().as_bytes(),
                        )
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
