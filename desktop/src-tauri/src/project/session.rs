//! Session state and the data returned to the desktop UI.

use crate::AppState;
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSessionState {
    pub mode: String, // "temporary" | "disk"
    pub name: String,
    pub file_path: Option<String>,
    pub auto_save: bool,
    pub dirty: bool,
    pub created_at: i64,
    pub last_saved_at_ms: Option<i64>,
    pub file_size_bytes: u64,
}

impl Default for ProjectSessionState {
    fn default() -> Self {
        let now = now_epoch_ms();
        Self {
            mode: "temporary".to_string(),
            name: "Temporary project".to_string(),
            file_path: None,
            auto_save: false,
            dirty: false,
            created_at: now,
            last_saved_at_ms: None,
            file_size_bytes: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSessionDto {
    pub mode: String,
    pub name: String,
    pub file_path: Option<String>,
    pub auto_save: bool,
    pub dirty: bool,
    pub last_saved_at: Option<String>,
    pub entry_count: usize,
    pub ws_count: usize,
    pub organizer_count: usize,
    pub file_size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentProjectDto {
    #[serde(default)]
    pub auto_save: bool,
    pub name: String,
    pub file_path: String,
    pub last_accessed_ms: i64,
    pub last_accessed_label: String,
    pub file_size_bytes: u64,
    pub entry_count: usize,
    pub exists: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStartupInfoDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_projects_error: Option<String>,
    pub default_dir: String,
    pub default_project_name: String,
    pub current_session: ProjectSessionDto,
    pub recent_projects: Vec<RecentProjectDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectOpenResultDto {
    pub session: ProjectSessionDto,
    pub workspace_state: serde_json::Value,
    pub recent_projects: Vec<RecentProjectDto>,
}

pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn format_clock_label(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%H:%M:%S").to_string(),
        None => String::new(),
    }
}

pub fn mark_project_dirty(state: &AppState) {
    let mut proj = state.project.write().unwrap();
    proj.dirty = true;
}

pub fn current_session_dto(state: &AppState) -> ProjectSessionDto {
    let proj = state.project.read().unwrap().clone();
    let deleted = state.deleted_ids.read().unwrap().clone();
    let entry_count = state
        .entry_index
        .lock()
        .unwrap()
        .iter()
        .filter(|(id, _)| !deleted.contains(id))
        .count();
    let ws_count = state.ws_index.lock().unwrap().len();
    let organizer_count = state.organizer_index.lock().unwrap().len();
    ProjectSessionDto {
        mode: proj.mode,
        name: proj.name,
        file_path: proj.file_path,
        auto_save: proj.auto_save,
        dirty: proj.dirty,
        last_saved_at: proj.last_saved_at_ms.map(format_clock_label),
        entry_count,
        ws_count,
        organizer_count,
        file_size_bytes: proj.file_size_bytes,
    }
}
