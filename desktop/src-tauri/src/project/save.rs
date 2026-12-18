//! Save and switch preparation under the shared project lock.

use super::paths::{display_canonical_path, project_display_name, same_path};
use super::recents::{recent_projects_store_path, record_recent_entry_in};
use super::session::{current_session_dto, now_epoch_ms, ProjectSessionDto};
use super::snapshot::{
    build_project_db_state_snapshot, rebind_all_entries_to_session, sync_live_stores_to_db,
};
use super::PROJECT_SAVE_LOCK;
use crate::AppState;
use std::fs;
use std::path::Path;

pub fn save_project_to_path(
    state: &AppState,
    path: &Path,
    name: &str,
    auto_save: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectSessionDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let current = state.project.read().unwrap().clone();
    let overwrite = current
        .file_path
        .as_deref()
        .is_some_and(|file| same_path(Path::new(file), path));
    save_project_locked(state, path, name, auto_save, recent_store, overwrite)
}

// The caller holds PROJECT_SAVE_LOCK through the entire save or session change.
pub(super) fn save_project_locked(
    state: &AppState,
    path: &Path,
    name: &str,
    auto_save: bool,
    recent_store: Option<&Path>,
    overwrite: bool,
) -> Result<ProjectSessionDto, String> {
    let created_at = state.project.read().unwrap().created_at;
    let display_name = project_display_name(name, path);
    let now = now_epoch_ms();
    let header = crate::project_format::ProjectDbHeader {
        name: display_name.clone(),
        created_at,
        updated_at: now,
    };
    let state_snap = build_project_db_state_snapshot(state, false);
    let organizer = super::snapshot::snapshot_organizer(state)?;
    let entry_count = sync_live_stores_to_db(state);

    let active = state.project_db.active();
    let file_size = if !active.is_temp() && same_path(active.path(), path) {
        // Commit document metadata and notes together to the current file.
        active.save_state_and_flush(&header, &state_snap, organizer)?
    } else {
        let (next, size) = state.project_db.export_and_switch(
            path,
            &header,
            &state_snap,
            &organizer,
            overwrite,
        )?;
        rebind_all_entries_to_session(state, &next);
        active.shutdown_writer();
        size
    };

    let canonical = display_canonical_path(path);
    let actual_size = fs::metadata(&canonical)
        .map(|m| m.len())
        .unwrap_or(file_size);
    {
        let mut proj = state.project.write().unwrap();
        proj.mode = "disk".to_string();
        proj.name = display_name.clone();
        proj.file_path = Some(canonical.to_string_lossy().to_string());
        proj.auto_save = auto_save;
        proj.dirty = false;
        proj.last_saved_at_ms = Some(now);
        proj.file_size_bytes = actual_size;
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(
        &store_path,
        &display_name,
        &canonical,
        entry_count,
        auto_save,
    );
    Ok(current_session_dto(state))
}

pub(super) fn prepare_switch_locked(
    state: &AppState,
    recent_store: Option<&Path>,
) -> Result<(), String> {
    let current = state.project.read().unwrap().clone();
    if current.mode == "disk" {
        if current.auto_save && current.dirty {
            let path = current
                .file_path
                .as_deref()
                .ok_or("Project file path is missing.")?;
            save_project_locked(
                state,
                Path::new(path),
                &current.name,
                true,
                recent_store,
                true,
            )?;
        } else {
            state.project_db.active().flush()?;
        }
    }
    Ok(())
}

pub fn auto_save_on_exit(state: &AppState) {
    // Read the path only after any in-flight switch or Save As has completed.
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (is_disk, auto_save, path_opt, name) = {
        let proj = state.project.read().unwrap();
        (
            proj.mode == "disk",
            proj.auto_save,
            proj.file_path.clone(),
            proj.name.clone(),
        )
    };
    if is_disk && auto_save {
        if let Some(p) = path_opt {
            if let Err(err) =
                save_project_locked(state, Path::new(&p), &name, auto_save, None, true)
            {
                eprintln!("Failed to save project on exit: {err}");
            }
        }
    }
    state.project_db.active().shutdown_writer();
}
