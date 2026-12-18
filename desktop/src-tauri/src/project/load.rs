//! Open an existing database or import a legacy project under the project lock.

use super::paths::{display_canonical_path, project_display_name, same_path};
use super::recents::{
    load_recent_entries_from, recent_projects_store_path, record_recent_entry_in,
};
use super::save::prepare_switch_locked;
use super::session::{current_session_dto, ProjectOpenResultDto};
use super::snapshot::{
    apply_match_replace, apply_proxy_options, apply_scope_rules_full, clear_live_session_stores,
    sync_live_stores_to_db,
};
use super::PROJECT_SAVE_LOCK;
use crate::project_format::{LegacyProjectFile, PROJECT_FORMAT_ID};
use crate::{
    ensure_collection_registered, normalize_highlight_color, normalize_noise_hosts,
    sync_effective_tls_passthrough, AppState,
};
use base64::Engine as _;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::web_socket_message::WebSocketMessage;
use rustsuite_core::organizer::organizer_item::OrganizerItem;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

const MAX_PROJECT_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PROJECT_JSON_BYTES: usize = 512 * 1024 * 1024;

pub(super) fn read_project_file_bounded(
    path: &Path,
    max_file_bytes: u64,
    max_json_bytes: usize,
) -> Result<LegacyProjectFile, String> {
    let file = fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("Project file not found: {}", path.display())
        } else {
            format!("Failed to open project file {}: {}", path.display(), e)
        }
    })?;
    let meta = file.metadata().map_err(|e| {
        format!(
            "Failed to read project file metadata {}: {}",
            path.display(),
            e
        )
    })?;
    if !meta.is_file() {
        return Err(format!("Project file not found: {}", path.display()));
    }
    if meta.len() > max_file_bytes {
        return Err(format!(
            "Project file {} ({} bytes) exceeds maximum allowed size ({} bytes).",
            path.display(),
            meta.len(),
            max_file_bytes
        ));
    }

    let mut reader = std::io::BufReader::new(file);
    let peek = std::io::BufRead::fill_buf(&mut reader)
        .map_err(|e| format!("Failed to read project file {}: {}", path.display(), e))?;
    let is_gzip = peek.len() >= 2 && peek[0] == 0x1f && peek[1] == 0x8b;

    let mut json_bytes = Vec::new();
    let cap = (max_json_bytes as u64).saturating_add(1);
    if is_gzip {
        let dec = flate2::read::GzDecoder::new(reader);
        std::io::Read::read_to_end(&mut std::io::Read::take(dec, cap), &mut json_bytes).map_err(
            |e| {
                format!(
                    "Failed to decompress project file {}: {}",
                    path.display(),
                    e
                )
            },
        )?;
    } else {
        std::io::Read::read_to_end(&mut std::io::Read::take(reader, cap), &mut json_bytes)
            .map_err(|e| format!("Failed to read project file {}: {}", path.display(), e))?;
    }
    if json_bytes.len() > max_json_bytes {
        return Err(format!(
            "Project file {} exceeds maximum uncompressed size ({} bytes).",
            path.display(),
            max_json_bytes
        ));
    }
    serde_json::from_slice(&json_bytes)
        .map_err(|e| format!("Invalid Rust Suite project file: {}", e))
}

pub fn load_project_from_path(
    state: &AppState,
    path: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !path.is_file() {
        return Err(format!("Project file not found: {}", path.display()));
    }
    // Saving an active legacy project may upgrade it to v2. Detect format afterwards.
    prepare_switch_locked(state, recent_store)?;
    // On Windows, `redb` holds a mandatory byte-range lock (`LockFileEx`) on the active DB file,
    // so opening a second handle in `is_redb_project_file()` fails with `ERROR_LOCK_VIOLATION (33)`
    // when reopening the currently active disk project. Route directly to v2 reload so it releases
    // the active lock before probing and reopening the file.
    let reopening_active_v2 = {
        let active = state.project_db.active();
        !active.is_temp() && same_path(active.path(), path)
    };
    if reopening_active_v2 || crate::project_db::is_redb_project_file(path) {
        return load_project_v2_from_path(state, path, auto_save, pause_intercept, recent_store);
    }
    load_project_v1_from_path(state, path, auto_save, pause_intercept, recent_store)
}

fn load_project_v2_from_path(
    state: &AppState,
    path: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    // If reopening the currently active disk DB path, release its redb advisory lock first.
    let mut released_active_disk = false;
    {
        let active = state.project_db.active();
        if !active.is_temp() && same_path(active.path(), path) {
            state.project_db.reset_to_fresh_temporary()?;
            released_active_disk = true;
        }
    }

    let (next_session, loaded) = match crate::project_db::ProjectDbSession::open_existing_disk(path)
    {
        Ok(res) => res,
        Err(err) => {
            if released_active_disk {
                // Prevent 30s auto-save from overwriting the target file from the empty temp DB.
                let mut proj = state.project.write().unwrap();
                proj.mode = "temporary".to_string();
                proj.file_path = None;
                proj.auto_save = false;
            }
            return Err(err);
        }
    };

    // Pre-compute max_id and swap the new DB in BEFORE clearing live stores so any concurrent
    // traffic captured during reload writes to `next_session` with non-colliding IDs.
    let mut pre_max_id: u64 = 100;
    for (id, _, _) in &loaded.entries {
        pre_max_id = pre_max_id.max(id.saturating_add(1));
    }
    for (id, _) in &loaded.ws_frames {
        pre_max_id = pre_max_id.max(id.saturating_add(1));
    }
    for item in &loaded.organizer_items {
        pre_max_id = pre_max_id.max(item.id.saturating_add(1));
    }

    let old_session = state.project_db.swap_session(next_session);
    clear_live_session_stores(state);
    state.next_id.store(pre_max_id, Ordering::SeqCst);
    old_session.shutdown_writer();

    let mut max_id: u64 = 100;
    let mut restored_entries: Vec<(u64, LogEntry)> = Vec::with_capacity(loaded.entries.len());
    let mut core_entries: Vec<LogEntry> = Vec::with_capacity(loaded.entries.len());
    let mut highlights_map: HashMap<u64, Option<String>> = HashMap::new();
    let mut max_entry_num: i32 = 0;

    for (id, hl_opt, entry) in loaded.entries {
        max_id = max_id.max(id.saturating_add(1));
        max_entry_num = max_entry_num.max(entry.number());
        if let Some(hl) = hl_opt {
            let norm = normalize_highlight_color(Some(hl));
            entry.set_highlight(norm.clone());
            highlights_map.insert(id, norm);
        }
        core_entries.push(entry.clone());
        restored_entries.push((id, entry));
    }
    if max_entry_num > 0 {
        LogEntry::set_counter(max_entry_num);
    }
    let entry_count = restored_entries.len();
    *state.entry_index.lock().unwrap() = restored_entries;
    *state.highlights.write().unwrap() = highlights_map;
    state.ctx.store().replace_all(core_entries);

    let mut restored_ws: Vec<(u64, WebSocketMessage)> = Vec::with_capacity(loaded.ws_frames.len());
    let mut core_ws: Vec<WebSocketMessage> = Vec::with_capacity(loaded.ws_frames.len());
    for (id, frame) in loaded.ws_frames {
        max_id = max_id.max(id.saturating_add(1));
        core_ws.push(frame.clone());
        restored_ws.push((id, frame));
    }
    *state.ws_index.lock().unwrap() = restored_ws;
    state.ctx.ws_store().replace_all(Some(core_ws));

    let st = loaded.state;
    apply_scope_rules_full(state, &st.scope_rules, &st.advanced_scope_rules);
    apply_match_replace(state, &st.match_replace_rules);
    apply_proxy_options(state, &st.proxy_options);
    if pause_intercept {
        state
            .proxy
            .intercepting_enabled
            .store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }

    let (cleaned_pt_rules, _) =
        crate::strip_poisoned_builtin_passthrough_rules(st.tls_passthrough.rules.clone());
    *state.tls_passthrough.write().unwrap() = cleaned_pt_rules;
    state
        .tls_passthrough_auto_add
        .store(st.tls_passthrough.auto_add, Ordering::SeqCst);
    *state.logger_config.write().unwrap() = st.logger_config.clone();

    let mut cols = st.organizer_collections.clone();
    if !cols.iter().any(|c| c.eq_ignore_ascii_case("inbox")) {
        cols.insert(0, "Inbox".to_string());
    }
    *state.organizer_collections.write().unwrap() = cols;

    let mut org_idx: Vec<(u64, Arc<OrganizerItem>)> =
        Vec::with_capacity(loaded.organizer_items.len());
    let mut org_core: Vec<Arc<OrganizerItem>> = Vec::with_capacity(loaded.organizer_items.len());
    let mut org_col_map: HashMap<u64, String> = HashMap::new();
    for item in &loaded.organizer_items {
        max_id = max_id.max(item.id.saturating_add(1));
        let col = if item.collection.trim().is_empty() {
            "Inbox".to_string()
        } else {
            item.collection.trim().to_string()
        };
        ensure_collection_registered(state, &col);
        let req_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.request_raw_b64.as_bytes())
            .unwrap_or_default();
        let resp_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.response_raw_b64.as_bytes())
            .unwrap_or_default();
        let mut org = OrganizerItem::new();
        org.collection = Some(col.clone());
        org.source_tool = item.tool.clone();
        org.status = Some(item.status.clone());
        org.notes = item.notes.clone();
        org.service = HttpService::parse(&item.host);
        org.request = Some(HttpMessage::new(req_bytes));
        org.response = Some(HttpMessage::new(resp_bytes));
        org.time = item.time;
        let arc = Arc::new(org);
        org_col_map.insert(item.id, col);
        org_core.push(Arc::clone(&arc));
        org_idx.push((item.id, arc));
    }
    *state.organizer_item_collection.write().unwrap() = org_col_map;
    *state.organizer_index.lock().unwrap() = org_idx;
    state.ctx.organizer().restore(Some(&org_core));

    state
        .browser_noise_enabled
        .store(st.browser_noise_enabled, Ordering::SeqCst);
    *state.browser_noise_hosts.write().unwrap() =
        normalize_noise_hosts(st.browser_noise_hosts.clone());
    let restored_start = st.browser_start_url.trim();
    *state.browser_start_url.write().unwrap() =
        if restored_start.is_empty() || restored_start.eq_ignore_ascii_case("about:blank") {
            crate::browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
        } else {
            restored_start.to_string()
        };
    sync_effective_tls_passthrough(state);

    state.next_id.store(max_id, Ordering::SeqCst);
    *state.workspace_state.write().unwrap() = st.workspace_state.clone();
    if let Some(mut tcp_saved) = st.tcp_session_meta {
        if tcp_saved.packets.is_empty() && !loaded.tcp_packets.is_empty() {
            tcp_saved.packets = loaded.tcp_packets;
        }
        crate::tcp_proxy::restore_tcp_session(state, &tcp_saved);
    } else if !loaded.tcp_packets.is_empty() {
        let tcp_saved = crate::tcp_proxy::SavedTcpSessionDto {
            packets: loaded.tcp_packets,
            ..crate::tcp_proxy::SavedTcpSessionDto::default()
        };
        crate::tcp_proxy::restore_tcp_session(state, &tcp_saved);
    }
    if let Some(ref surface_saved) = st.attack_surface {
        state.attack_surface.restore_saved(surface_saved);
    } else {
        state.attack_surface.bump_and_emit("project_loaded");
    }

    let canonical = display_canonical_path(path);
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);
    let display_name = project_display_name(&loaded.header.name, &canonical);
    {
        let mut proj = state.project.write().unwrap();
        proj.mode = "disk".to_string();
        proj.name = display_name.clone();
        proj.file_path = Some(canonical.to_string_lossy().to_string());
        proj.auto_save = auto_save;
        proj.dirty = false;
        proj.created_at = loaded.header.created_at;
        proj.last_saved_at_ms = Some(loaded.header.updated_at);
        proj.file_size_bytes = file_size;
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

    Ok(ProjectOpenResultDto {
        session: current_session_dto(state),
        workspace_state: st.workspace_state,
        recent_projects: load_recent_entries_from(&store_path),
    })
}

fn load_project_v1_from_path(
    state: &AppState,
    path: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    let parsed = read_project_file_bounded(path, MAX_PROJECT_FILE_BYTES, MAX_PROJECT_JSON_BYTES)?;
    if parsed.format != PROJECT_FORMAT_ID {
        return Err(format!(
            "Unsupported project format '{}' (expected '{}').",
            parsed.format, PROJECT_FORMAT_ID
        ));
    }

    // Create the fresh temporary backing DB BEFORE mutating live stores so any I/O error
    // leaves the active session completely intact.
    let fresh_temp = state.project_db.create_fresh_temporary()?;
    let mut pre_max_id: u64 = 100;
    for rec in &parsed.entries {
        pre_max_id = pre_max_id.max(rec.id.saturating_add(1));
    }
    for rec in &parsed.ws_frames {
        pre_max_id = pre_max_id.max(rec.id.saturating_add(1));
    }
    for item in &parsed.organizer_items {
        pre_max_id = pre_max_id.max(item.id.saturating_add(1));
    }

    let old_session = state.project_db.swap_session(fresh_temp);
    clear_live_session_stores(state);
    state.next_id.store(pre_max_id, Ordering::SeqCst);
    old_session.shutdown_writer();

    let mut max_id: u64 = 100;
    let mut restored_entries: Vec<(u64, LogEntry)> = Vec::with_capacity(parsed.entries.len());
    let mut core_entries: Vec<LogEntry> = Vec::with_capacity(parsed.entries.len());
    let mut highlights_map: HashMap<u64, Option<String>> = HashMap::new();
    let mut max_entry_num: i32 = 0;

    for rec in &parsed.entries {
        if let Ok(entry) = LogEntry::from_index(rec.index_json.as_bytes(), None) {
            max_id = max_id.max(rec.id.saturating_add(1));
            max_entry_num = max_entry_num.max(entry.number());
            if let Some(ref hl) = rec.highlight {
                let norm = normalize_highlight_color(Some(hl.clone()));
                entry.set_highlight(norm.clone());
                highlights_map.insert(rec.id, norm);
            }
            core_entries.push(entry.clone());
            restored_entries.push((rec.id, entry));
        }
    }
    if max_entry_num > 0 {
        LogEntry::set_counter(max_entry_num);
    }
    *state.entry_index.lock().unwrap() = restored_entries;
    *state.highlights.write().unwrap() = highlights_map;
    state.ctx.store().replace_all(core_entries);

    let mut restored_ws: Vec<(u64, WebSocketMessage)> = Vec::with_capacity(parsed.ws_frames.len());
    let mut core_ws: Vec<WebSocketMessage> = Vec::with_capacity(parsed.ws_frames.len());
    for rec in &parsed.ws_frames {
        if let Ok(frame) = WebSocketMessage::from_index(rec.index_json.as_bytes(), None) {
            max_id = max_id.max(rec.id.saturating_add(1));
            core_ws.push(frame.clone());
            restored_ws.push((rec.id, frame));
        }
    }
    *state.ws_index.lock().unwrap() = restored_ws;
    state.ctx.ws_store().replace_all(Some(core_ws));

    apply_scope_rules_full(state, &parsed.scope_rules, &parsed.advanced_scope_rules);
    apply_match_replace(state, &parsed.match_replace_rules);
    apply_proxy_options(state, &parsed.proxy_options);
    if pause_intercept {
        state
            .proxy
            .intercepting_enabled
            .store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }

    let (cleaned_pt_rules, _) =
        crate::strip_poisoned_builtin_passthrough_rules(parsed.tls_passthrough.rules.clone());
    *state.tls_passthrough.write().unwrap() = cleaned_pt_rules;
    state
        .tls_passthrough_auto_add
        .store(parsed.tls_passthrough.auto_add, Ordering::SeqCst);
    *state.logger_config.write().unwrap() = parsed.logger_config.clone();

    let mut cols = parsed.organizer_collections.clone();
    if !cols.iter().any(|c| c.eq_ignore_ascii_case("inbox")) {
        cols.insert(0, "Inbox".to_string());
    }
    *state.organizer_collections.write().unwrap() = cols;

    let mut org_idx: Vec<(u64, Arc<OrganizerItem>)> =
        Vec::with_capacity(parsed.organizer_items.len());
    let mut org_core: Vec<Arc<OrganizerItem>> = Vec::with_capacity(parsed.organizer_items.len());
    let mut org_col_map: HashMap<u64, String> = HashMap::new();
    for item in &parsed.organizer_items {
        max_id = max_id.max(item.id.saturating_add(1));
        let col = if item.collection.trim().is_empty() {
            "Inbox".to_string()
        } else {
            item.collection.trim().to_string()
        };
        ensure_collection_registered(state, &col);
        let req_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.request_raw_b64.as_bytes())
            .unwrap_or_default();
        let resp_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.response_raw_b64.as_bytes())
            .unwrap_or_default();
        let mut org = OrganizerItem::new();
        org.collection = Some(col.clone());
        org.source_tool = item.tool.clone();
        org.status = Some(item.status.clone());
        org.notes = item.notes.clone();
        org.service = HttpService::parse(&item.host);
        org.request = Some(HttpMessage::new(req_bytes));
        org.response = Some(HttpMessage::new(resp_bytes));
        org.time = item.time;
        let arc = Arc::new(org);
        org_col_map.insert(item.id, col);
        org_core.push(Arc::clone(&arc));
        org_idx.push((item.id, arc));
    }
    *state.organizer_item_collection.write().unwrap() = org_col_map;
    *state.organizer_index.lock().unwrap() = org_idx;
    state.ctx.organizer().restore(Some(&org_core));

    state
        .browser_noise_enabled
        .store(parsed.browser_noise_enabled, Ordering::SeqCst);
    *state.browser_noise_hosts.write().unwrap() =
        normalize_noise_hosts(parsed.browser_noise_hosts.clone());
    let restored_start = parsed.browser_start_url.trim();
    *state.browser_start_url.write().unwrap() =
        if restored_start.is_empty() || restored_start.eq_ignore_ascii_case("about:blank") {
            crate::browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
        } else {
            restored_start.to_string()
        };
    sync_effective_tls_passthrough(state);

    state.next_id.store(max_id, Ordering::SeqCst);
    *state.workspace_state.write().unwrap() = parsed.workspace_state.clone();
    if let Some(ref tcp_saved) = parsed.tcp_session {
        crate::tcp_proxy::restore_tcp_session(state, tcp_saved);
    }
    if let Some(ref surface_saved) = parsed.attack_surface {
        state.attack_surface.restore_saved(surface_saved);
    } else {
        state.attack_surface.bump_and_emit("project_loaded");
    }

    // Persist restored v1 entries into the fresh temporary redb store so live body offloading
    // works immediately; the original v1 file on disk stays untouched until the user saves,
    // at which point save_project_to_path atomically upgrades it to compacted .rsuite v2.
    let _ = sync_live_stores_to_db(state);

    let canonical = display_canonical_path(path);
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);
    let display_name = project_display_name(&parsed.name, &canonical);
    {
        let mut proj = state.project.write().unwrap();
        proj.mode = "disk".to_string();
        proj.name = display_name.clone();
        proj.file_path = Some(canonical.to_string_lossy().to_string());
        proj.auto_save = auto_save;
        proj.dirty = false;
        proj.created_at = parsed.created_at;
        proj.last_saved_at_ms = Some(parsed.updated_at);
        proj.file_size_bytes = file_size;
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(
        &store_path,
        &display_name,
        &canonical,
        parsed.entries.len(),
        auto_save,
    );

    Ok(ProjectOpenResultDto {
        session: current_session_dto(state),
        workspace_state: parsed.workspace_state,
        recent_projects: load_recent_entries_from(&store_path),
    })
}
