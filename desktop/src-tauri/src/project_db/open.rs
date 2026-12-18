use super::{
    is_redb_project_file, lz4_decompress_bounded, LoadedV2Project, ProjectDbHeader,
    ProjectDbSession, ProjectDbStateSnapshot, SavedOrganizerRecord, StoredHttpMetaRow,
    TrigramBloom, HTTP_META, KEY_FORMAT, KEY_HEADER, KEY_STATE, KEY_VERSION,
    MAX_DECOMPRESSED_BODY_BLOB, MAX_DECOMPRESSED_META_BLOB, META_KV, ORGANIZER_ITEMS,
    PROJECT_DB_FORMAT_VERSION, PROJECT_FORMAT_ID, TCP_PACKETS, WS_META,
};
use redb::Database;
use redb::ReadableTable;
use rustsuite_core::core::log_entry::{ExternalBodyLoader, LogEntry};
use rustsuite_core::core::web_socket_message::{ExternalWsPayloadLoader, WebSocketMessage};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

impl ProjectDbSession {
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
            if let Ok(entry) = LogEntry::from_index_with_external_loader(
                &meta_bytes,
                id,
                Arc::clone(&entry_loader),
            ) {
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
}
