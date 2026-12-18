use super::files::{
    create_secure_redb_file, ensure_owner_only_file, publish_project, unique_sibling_temp_path,
};
use super::{
    encode_metadata, ProjectDbHeader, ProjectDbSession, ProjectDbStateSnapshot, HTTP_BODIES,
    HTTP_META, KEY_FORMAT, KEY_HEADER, KEY_STATE, KEY_VERSION, META_KV, ORGANIZER_ITEMS,
    PROJECT_DB_FORMAT_VERSION, PROJECT_FORMAT_ID, TCP_PACKETS, WS_META, WS_PAYLOADS,
};
use redb::ReadableTable;
use redb::{Database, Durability, TableDefinition};
use std::fs;
use std::path::Path;

impl ProjectDbSession {
    /// MVCC-consistent, compacted atomic export of this session to a new `.rsuite` v2 path.
    /// Used for Save As, Temporary->Disk promotion, and v1->v2 upgrade without ever risking a half-written file.
    pub fn export_compacted_to_path(
        &self,
        dest: &Path,
        header: &ProjectDbHeader,
        state: &ProjectDbStateSnapshot,
        organizer: &super::OrganizerSnapshot,
        overwrite: bool,
    ) -> Result<u64, String> {
        let header_lz4 = encode_metadata(header)?;
        let state_lz4 = encode_metadata(state)?;
        self.flush()?;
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
                meta.insert(
                    KEY_VERSION,
                    PROJECT_DB_FORMAT_VERSION.to_string().as_bytes(),
                )
                .map_err(|e| e.to_string())?;
                meta.insert(KEY_HEADER, header_lz4.as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert(KEY_STATE, state_lz4.as_slice())
                    .map_err(|e| e.to_string())?;
                drop(meta);

                copy_u64_table(&rtx, &wtx, HTTP_META)?;
                copy_u64_table(&rtx, &wtx, HTTP_BODIES)?;
                copy_u64_table(&rtx, &wtx, WS_META)?;
                copy_u64_table(&rtx, &wtx, WS_PAYLOADS)?;
                let mut items = wtx.open_table(ORGANIZER_ITEMS).map_err(|e| e.to_string())?;
                organizer.write_to(&mut items)?;
                copy_u64_table(&rtx, &wtx, TCP_PACKETS)?;
            }
            wtx.commit()
                .map_err(|e| format!("Failed to commit exported project DB: {}", e))?;
            drop(rtx);
            drop(new_db);
            ensure_owner_only_file(&tmp);
            publish_project(&tmp, dest, overwrite)?;
            Ok(fs::metadata(dest).map(|m| m.len()).unwrap_or(0))
        })();
        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        res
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

pub(super) fn write_header_and_state(
    db: &Database,
    header: &ProjectDbHeader,
    state: &ProjectDbStateSnapshot,
) -> Result<(), String> {
    let header_lz4 = encode_metadata(header)?;
    let state_lz4 = encode_metadata(state)?;
    let mut wtx = db.begin_write().map_err(|e| e.to_string())?;
    wtx.set_durability(Durability::Immediate);
    {
        let mut meta = wtx.open_table(META_KV).map_err(|e| e.to_string())?;
        meta.insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
            .map_err(|e| e.to_string())?;
        meta.insert(
            KEY_VERSION,
            PROJECT_DB_FORMAT_VERSION.to_string().as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        meta.insert(KEY_HEADER, header_lz4.as_slice())
            .map_err(|e| e.to_string())?;
        meta.insert(KEY_STATE, state_lz4.as_slice())
            .map_err(|e| e.to_string())?;
    }
    wtx.commit().map_err(|e| e.to_string())
}
