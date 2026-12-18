//! Desktop project commands and session transitions.

mod load;
mod paths;
mod picker;
#[cfg(test)]
pub(crate) mod project_tests;
#[cfg(target_os = "macos")]
pub(crate) mod quit;
mod recents;
mod save;
mod session;
mod snapshot;

pub(crate) use load::load_project_from_path;
#[cfg(test)]
pub(crate) use project_tests::unique_test_temp_dir;
pub(crate) use save::{auto_save_on_exit, save_project_to_path};
pub(crate) use session::{
    current_session_dto, mark_project_dirty, now_epoch_ms, ProjectSessionState,
};
pub(crate) use snapshot::{
    append_scope_rules, apply_scope_rules, organizer_item_to_saved_record, snapshot_scope_rules,
};

use crate::AppState;
use paths::{
    default_project_name, default_projects_dir, display_canonical_path, normalize_project_path,
    project_display_name,
};
use picker::project_pick_file_blocking;
use recents::{
    load_recent_entries_from, recent_projects_store_path, record_recent_entry_in,
    remove_recent_entry_from,
};
use save::{prepare_switch_locked, save_project_locked};
use session::{ProjectOpenResultDto, ProjectSessionDto, ProjectStartupInfoDto, RecentProjectDto};
use snapshot::{build_project_db_state_snapshot, clear_live_session_stores};
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tauri::State;

pub(crate) static PROJECT_SAVE_LOCK: Mutex<()> = Mutex::new(());

// ---- Tauri Commands ----

#[tauri::command]
pub fn project_startup_info(state: State<'_, Arc<AppState>>) -> ProjectStartupInfoDto {
    let (recents, recent_projects_error) =
        match recents::try_load_recent_entries_from(&recent_projects_store_path()) {
            Ok(entries) => (entries, None),
            Err(error) => (Vec::new(), Some(error)),
        };
    ProjectStartupInfoDto {
        recent_projects_error,
        default_dir: default_projects_dir().to_string_lossy().to_string(),
        default_project_name: default_project_name(),
        current_session: current_session_dto(&state),
        recent_projects: recents,
    }
}

fn restore_managed_tcp_capture_if_enabled(state: &Arc<AppState>) {
    // Retire any legacy separate :1080 listener from older project files; unified :8080 handles all protocols
    crate::tcp_proxy::stop_managed_socks5_listener(state);
    crate::mcp::notify_proxy_topology_changed(state);
}

#[tauri::command]
pub fn project_start_temporary(
    state: State<'_, Arc<AppState>>,
    pause_intercept: bool,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    prepare_switch_locked(&state, None)?;
    let fresh_temp = state.project_db.create_fresh_temporary()?;
    let old_session = state.project_db.swap_session(fresh_temp);
    clear_live_session_stores(&state);
    old_session.shutdown_writer();
    restore_managed_tcp_capture_if_enabled(&state);
    if pause_intercept {
        state
            .proxy
            .intercepting_enabled
            .store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }
    let now = now_epoch_ms();
    {
        let mut proj = state.project.write().unwrap();
        *proj = ProjectSessionState {
            mode: "temporary".to_string(),
            name: "Temporary project".to_string(),
            file_path: None,
            auto_save: false,
            dirty: false,
            created_at: now,
            last_saved_at_ms: None,
            file_size_bytes: 0,
        };
    }
    Ok(ProjectOpenResultDto {
        session: current_session_dto(&state),
        workspace_state: serde_json::Value::Null,
        recent_projects: load_recent_entries_from(&recent_projects_store_path()),
    })
}

fn create_disk_project_at_path(
    state: &Arc<AppState>,
    name: &str,
    target: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_epoch_ms();
    let display_name = project_display_name(name, target);
    if target.is_file() {
        return Err("PROJECT_FILE_EXISTS".into());
    }
    prepare_switch_locked(state, recent_store)?;
    let header = crate::project_format::ProjectDbHeader {
        name: display_name.clone(),
        created_at: now,
        updated_at: now,
    };
    let empty_state = build_project_db_state_snapshot(state, true);
    let next_session =
        crate::project_db::ProjectDbSession::create_disk(target, &header, &empty_state)?;

    let canonical = display_canonical_path(target);
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);

    let old_session = state.project_db.swap_session(next_session);
    clear_live_session_stores(state);
    old_session.shutdown_writer();
    restore_managed_tcp_capture_if_enabled(state);
    if pause_intercept {
        state
            .proxy
            .intercepting_enabled
            .store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }
    {
        let mut proj = state.project.write().unwrap();
        *proj = ProjectSessionState {
            mode: "disk".to_string(),
            name: display_name.clone(),
            file_path: Some(canonical.to_string_lossy().to_string()),
            auto_save,
            dirty: false,
            created_at: now,
            last_saved_at_ms: Some(now),
            file_size_bytes: file_size,
        };
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(&store_path, &display_name, &canonical, 0, auto_save);
    Ok(ProjectOpenResultDto {
        session: current_session_dto(state),
        workspace_state: serde_json::Value::Null,
        recent_projects: load_recent_entries_from(&store_path),
    })
}

#[tauri::command]
pub fn project_create_disk(
    state: State<'_, Arc<AppState>>,
    name: String,
    file_path: String,
    auto_save: bool,
    pause_intercept: bool,
) -> Result<ProjectOpenResultDto, String> {
    let target = normalize_project_path(&file_path)?;
    create_disk_project_at_path(&state, &name, &target, auto_save, pause_intercept, None)
}

#[tauri::command]
pub fn project_open_disk(
    state: State<'_, Arc<AppState>>,
    file_path: String,
    auto_save: bool,
    pause_intercept: bool,
) -> Result<ProjectOpenResultDto, String> {
    let target = normalize_project_path(&file_path)?;
    let res = load_project_from_path(&state, &target, auto_save, pause_intercept, None)?;
    restore_managed_tcp_capture_if_enabled(&state);
    Ok(res)
}

#[tauri::command]
pub fn project_save(
    state: State<'_, Arc<AppState>>,
    workspace_state: Option<serde_json::Value>,
) -> Result<ProjectSessionDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ws) = workspace_state {
        *state.workspace_state.write().unwrap() = ws;
    }
    let (mode, path_opt, name, auto_save) = {
        let proj = state.project.read().unwrap();
        (
            proj.mode.clone(),
            proj.file_path.clone(),
            proj.name.clone(),
            proj.auto_save,
        )
    };
    if mode != "disk" {
        return Err("Temporary project has no disk file yet. Use Save As.".to_string());
    }
    let path_str = path_opt.ok_or_else(|| "Project file path is missing.".to_string())?;
    save_project_locked(&state, Path::new(&path_str), &name, auto_save, None, true)
}

#[tauri::command]
pub fn project_save_as(
    state: State<'_, Arc<AppState>>,
    name: String,
    file_path: String,
    auto_save: bool,
    overwrite: Option<bool>,
    workspace_state: Option<serde_json::Value>,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ws) = workspace_state {
        *state.workspace_state.write().unwrap() = ws;
    }
    let target = normalize_project_path(&file_path)?;
    let overwrite = overwrite.unwrap_or(false);
    if !overwrite && target.is_file() {
        return Err("PROJECT_FILE_EXISTS".into());
    }
    let session = save_project_locked(&state, &target, &name, auto_save, None, overwrite)?;
    let ws = state.workspace_state.read().unwrap().clone();
    Ok(ProjectOpenResultDto {
        session,
        workspace_state: ws,
        recent_projects: load_recent_entries_from(&recent_projects_store_path()),
    })
}

#[tauri::command]
pub fn project_sync_workspace(state: State<'_, Arc<AppState>>, workspace_state: serde_json::Value) {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    *state.workspace_state.write().unwrap() = workspace_state;
    mark_project_dirty(&state);
}

#[tauri::command]
pub fn project_remove_recent(file_path: String) -> Result<Vec<RecentProjectDto>, String> {
    remove_recent_entry_from(&recent_projects_store_path(), &file_path)
}

#[tauri::command]
pub async fn project_pick_file(
    mode: String,
    default_name: Option<String>,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        project_pick_file_blocking(mode, default_name, default_dir)
    })
    .await
    .map_err(|e| format!("File picker task failed: {}", e))?
}
