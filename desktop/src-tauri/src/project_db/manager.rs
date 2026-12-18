use super::{
    OrganizerSnapshot, ProjectDbHeader, ProjectDbLoader, ProjectDbSession, ProjectDbStateSnapshot,
    SavedOrganizerRecord, TEMP_DB_SEQ,
};
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::web_socket_message::WebSocketMessage;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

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
        let session =
            ProjectDbSession::open_temporary(&root).expect("create temporary test project redb");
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

    fn current(&self) -> std::sync::RwLockReadGuard<'_, Arc<ProjectDbSession>> {
        self.active.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep writes on one side of the export snapshot. Never acquire app locks
    /// while holding the session lock. The old DB remains live on every error.
    pub fn export_and_switch(
        &self,
        dest: &Path,
        header: &ProjectDbHeader,
        snapshot: &ProjectDbStateSnapshot,
        organizer: &OrganizerSnapshot,
        overwrite: bool,
    ) -> Result<(Arc<ProjectDbSession>, u64), String> {
        let mut current = self.active.write().unwrap_or_else(|e| e.into_inner());
        let size =
            current.export_compacted_to_path(dest, header, snapshot, organizer, overwrite)?;
        let next = ProjectDbSession::open_disk_reusing_blooms(dest, current.snapshot_blooms())?;
        *current = Arc::clone(&next);
        Ok((next, size))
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
        self.current().put_http_entry(id, highlight, entry);
    }

    pub fn update_http_meta(&self, id: u64, highlight: Option<String>, entry: &LogEntry) {
        self.current().update_http_meta(id, highlight, entry);
    }

    pub fn delete_http_entry(&self, id: u64) {
        self.current().delete_http_entry(id);
    }

    pub fn clear_http_history(&self) {
        self.current().clear_http_history();
    }

    pub fn put_ws_frame(&self, id: u64, frame: &WebSocketMessage) {
        self.current().put_ws_frame(id, frame);
    }

    pub fn put_organizer_item(&self, rec: &SavedOrganizerRecord) {
        self.current().put_organizer_item(rec);
    }

    pub fn delete_organizer_item(&self, id: u64) {
        self.current().delete_organizer_item(id);
    }

    pub fn put_tcp_packet(&self, pkt: &crate::tcp_proxy::TcpPacketDto) {
        self.current().put_tcp_packet(pkt);
    }

    pub fn clear_tcp_history(&self) {
        self.current().clear_tcp_history();
    }
}
