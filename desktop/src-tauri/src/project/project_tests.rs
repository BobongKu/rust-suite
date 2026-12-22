use super::load::{load_project_from_path, read_project_file_bounded};
use super::paths::{display_canonical_path, normalize_project_path, same_path};
use super::recents::{load_recent_entries_from, remove_recent_entry_from};
use super::save::{save_project_locked, save_project_to_path};
use super::session::{current_session_dto, mark_project_dirty, now_epoch_ms, ProjectSessionState};
use super::snapshot::{
    append_scope_rules, apply_scope_rules, snapshot_match_replace, snapshot_proxy_options,
    snapshot_scope_rules, snapshot_scope_rules_split,
};
use super::{create_disk_project_at_path, PROJECT_SAVE_LOCK};
use crate::project_format::{
    LegacyProjectFile, SavedHttpEntryRecord, SavedOrganizerRecord, SavedWsFrameRecord,
    LEGACY_FORMAT_VERSION, PROJECT_FORMAT_ID,
};
use crate::{
    default_browser_noise_hosts, AppState, LoggerConfigDto, ScopeRuleDto, TlsPassthroughConfigDto,
};
use base64::Engine as _;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::scope::Rule as ScopeRule;
use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::core::web_socket_message::{
    Direction as WsDirection, Op as WsOp, WebSocketMessage,
};
use rustsuite_core::proxy::proxy_server::ProxyServer;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub(crate) fn unique_test_temp_dir(prefix: &str) -> PathBuf {
    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "{}-{}-{}-{}",
        prefix,
        std::process::id(),
        now_epoch_ms(),
        seq
    ))
}

fn build_project_file_snapshot(state: &AppState, name: &str, created_at: i64) -> LegacyProjectFile {
    let deleted = state.deleted_ids.read().unwrap().clone();
    let highlights = state.highlights.read().unwrap().clone();
    let entries: Vec<SavedHttpEntryRecord> = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter()
            .filter(|(id, _)| !deleted.contains(id))
            .filter_map(|(id, e)| {
                let resident = e.materialise();
                let bytes = resident.index_bytes().ok()?;
                let index_json = String::from_utf8(bytes).ok()?;
                let hl = highlights.get(id).cloned().flatten().or_else(|| {
                    let h = e.highlight();
                    if h.trim().is_empty() {
                        None
                    } else {
                        Some(h)
                    }
                });
                Some(SavedHttpEntryRecord {
                    id: *id,
                    highlight: hl,
                    index_json,
                })
            })
            .collect()
    };

    let ws_frames: Vec<SavedWsFrameRecord> = {
        let idx = state.ws_index.lock().unwrap();
        idx.iter()
            .filter_map(|(id, m)| {
                let bytes = m.index_bytes().ok()?;
                let index_json = String::from_utf8(bytes).ok()?;
                Some(SavedWsFrameRecord {
                    id: *id,
                    index_json,
                })
            })
            .collect()
    };

    let organizer_collections = state.organizer_collections.read().unwrap().clone();
    let org_col_map = state.organizer_item_collection.read().unwrap().clone();
    let organizer_items: Vec<SavedOrganizerRecord> = {
        let idx = state.organizer_index.lock().unwrap();
        idx.iter()
            .map(|(id, it)| {
                let col = org_col_map
                    .get(id)
                    .cloned()
                    .or_else(|| it.collection.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Inbox".to_string());
                let req_bytes = it
                    .request
                    .as_ref()
                    .map(|m| m.raw().to_vec())
                    .unwrap_or_default();
                let resp_bytes = it
                    .response
                    .as_ref()
                    .map(|m| m.raw().to_vec())
                    .unwrap_or_default();
                SavedOrganizerRecord {
                    id: *id,
                    collection: col,
                    tool: it.source_tool.clone(),
                    host: it.service.as_ref().map(|s| s.url()).unwrap_or_default(),
                    status: it.status.clone().unwrap_or_else(|| "New".to_string()),
                    notes: it.notes.clone(),
                    time: it.time,
                    request_raw_b64: base64::engine::general_purpose::STANDARD.encode(req_bytes),
                    response_raw_b64: base64::engine::general_purpose::STANDARD.encode(resp_bytes),
                }
            })
            .collect()
    };

    let tls_passthrough = TlsPassthroughConfigDto {
        rules: state.tls_passthrough.read().unwrap().clone(),
        auto_add: state.tls_passthrough_auto_add.load(Ordering::SeqCst),
    };

    let (scope_rules, advanced_scope_rules) = snapshot_scope_rules_split(state);

    LegacyProjectFile {
        format: PROJECT_FORMAT_ID.to_string(),
        version: LEGACY_FORMAT_VERSION,
        name: name.to_string(),
        created_at,
        updated_at: now_epoch_ms(),
        entries,
        ws_frames,
        scope_rules,
        advanced_scope_rules,
        match_replace_rules: snapshot_match_replace(state),
        proxy_options: snapshot_proxy_options(state),
        tls_passthrough,
        logger_config: state.logger_config.read().unwrap().clone(),
        organizer_collections,
        organizer_items,
        browser_noise_enabled: state.browser_noise_enabled.load(Ordering::SeqCst),
        browser_noise_hosts: state.browser_noise_hosts.read().unwrap().clone(),
        browser_start_url: state.browser_start_url.read().unwrap().clone(),
        workspace_state: state.workspace_state.read().unwrap().clone(),
        tcp_session: Some(crate::tcp_proxy::snapshot_tcp_session(state)),
        attack_surface: Some(state.attack_surface.snapshot_saved()),
    }
}

fn encode_project_file(snapshot: &LegacyProjectFile) -> Result<Vec<u8>, String> {
    let json_bytes = serde_json::to_vec(snapshot)
        .map_err(|e| format!("Failed to serialize project session: {}", e))?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &json_bytes)
        .map_err(|e| format!("Failed to compress project session: {}", e))?;
    gz.finish()
        .map_err(|e| format!("Failed to finalize compressed project session: {}", e))
}

pub(crate) fn make_test_state() -> Arc<AppState> {
    rustsuite_core::core::settings::Settings::enable_test_store();
    let ctx = SuiteContext::new_isolated();
    let tmp_ca = unique_test_temp_dir("rustsuite-proj-ca");
    let _ = fs::create_dir_all(&tmp_ca);
    let proxy = ProxyServer::new(ctx.clone(), &tmp_ca).expect("proxy init");
    Arc::new(AppState {
        ctx,
        proxy: Arc::clone(&proxy),
        next_id: AtomicU64::new(100),
        entry_index: Mutex::new(Vec::new()),
        ws_index: Mutex::new(Vec::new()),
        pending_index: Mutex::new(Vec::new()),
        organizer_index: Mutex::new(Vec::new()),
        active_attacks: Mutex::new(HashMap::new()),
        logging_enabled: AtomicBool::new(true),
        highlights: RwLock::new(HashMap::new()),
        deleted_ids: RwLock::new(HashSet::new()),
        tls_passthrough: RwLock::new(Vec::new()),
        tls_passthrough_auto_add: AtomicBool::new(false),
        logger_config: RwLock::new(LoggerConfigDto::default()),
        listener_ids: Mutex::new(vec![0]),
        listener_meta: RwLock::new(HashMap::new()),
        organizer_collections: RwLock::new(vec!["Inbox".to_string()]),
        organizer_item_collection: RwLock::new(HashMap::new()),
        sni_override_lock: Mutex::new(()),
        browser_noise_enabled: AtomicBool::new(true),
        browser_noise_hosts: RwLock::new(default_browser_noise_hosts()),
        browser_start_url: RwLock::new("about:blank".to_string()),
        browser_cdp: Arc::new(crate::browser_cdp::BrowserCdpState::default()),
        suppressed_noise_count: AtomicU64::new(0),
        project: RwLock::new(ProjectSessionState::default()),
        project_db: Arc::new(crate::project_db::ProjectDbManager::new_ephemeral_for_tests()),
        workspace_state: RwLock::new(serde_json::Value::Null),
        mcp: Arc::new(crate::mcp::McpManager::new(
            crate::mcp::McpConfigDto::default(),
        )),
        tcp: Arc::new(crate::tcp_proxy::TcpProxyManager::new()),
        attack_surface: Arc::new(crate::attack_surface::AttackSurfaceManager::new()),
        tun: Arc::new(crate::tun_capture::TunManager::new(false)),
        mobile: Arc::new(crate::mobile::MobileManager::new()),
    })
}

#[test]
fn project_round_trip_persists_entries_scope_organizer_and_workspace() {
    let dir = unique_test_temp_dir("rustsuite-proj-test");
    fs::create_dir_all(&dir).unwrap();
    let proj_file = dir.join("acme-engagement.rsuite");
    let recent_store = dir.join("recent.json");

    let state_a = make_test_state();
    let svc = HttpService::new("api.acme.test".to_string(), 443, true);
    let req = HttpMessage::new(
        b"POST /v1/login HTTP/1.1\r\nHost: api.acme.test\r\n\r\n{\"u\":\"admin\"}".to_vec(),
    );
    let resp = HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}".to_vec(),
    );
    let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
    entry.set_response(Some(resp));
    entry.set_notes(Some("Verify MFA bypass".to_string()));
    entry.set_highlight(Some("orange".to_string()));
    state_a
        .entry_index
        .lock()
        .unwrap()
        .push((105, entry.clone()));
    state_a
        .highlights
        .write()
        .unwrap()
        .insert(105, Some("orange".to_string()));

    let ws = WebSocketMessage::new(
        7,
        Some("wss://api.acme.test".to_string()),
        WsDirection::C2s,
        WsOp::Text,
        Some(b"{\"ping\":1}".to_vec()),
        false,
    );
    state_a.ws_index.lock().unwrap().push((106, ws));

    apply_scope_rules(
        &state_a,
        &[ScopeRuleDto {
            id: "inc-0".to_string(),
            enabled: true,
            kind: "include".to_string(),
            prefix: "https://api.acme.test".to_string(),
            include_subdomains: true,
        }],
    );
    *state_a.workspace_state.write().unwrap() = serde_json::json!({
        "activeTool": "repeater",
        "repeaterTabs": [{ "id": "rep-1", "title": "Login probe" }]
    });

    // Also seed a TCP listener with custom XOR codec + per-connection override to verify .rsuite TCP persistence!
    let mut hts_codec = crate::tcp_proxy::TcpCodecConfigDto::default();
    hts_codec.enabled = true;
    hts_codec.both.stages = vec![crate::tcp_proxy::TcpCodecStageDto {
        kind: "xor".to_string(),
        key: "hts-key-2026".to_string(),
        ..crate::tcp_proxy::TcpCodecStageDto::default()
    }];
    let tcp_l = crate::tcp_proxy::add_and_start_listener(
        &state_a,
        crate::tcp_proxy::TcpListenerConfigDto {
            name: "HTS Encrypted".to_string(),
            mode: "forward".to_string(),
            bind_host: "127.0.0.1".to_string(),
            listen_port: 9100,
            target_host: "hts.internal".to_string(),
            target_port: 9100,
            client_tls: false,
            upstream_tls: false,
            protocol: "raw".to_string(),
            framing: "len2_be".to_string(),
            codec: hts_codec,
        },
        false,
    )
    .expect("seed tcp listener");
    let mut conn_ov = std::collections::BTreeMap::new();
    conn_ov.insert(
        "session_key".to_string(),
        crate::tcp_proxy::TcpKeyValueDto {
            value: "deadbeef".to_string(),
            encoding: "hex".to_string(),
        },
    );
    let _ = crate::tcp_proxy::set_tcp_connection_keys(&state_a, 7, conn_ov, false);

    let saved = save_project_to_path(
        &state_a,
        &proj_file,
        "Acme Pentest",
        true,
        Some(&recent_store),
    )
    .expect("save should succeed");
    assert_eq!(saved.mode, "disk");
    assert_eq!(saved.name, "Acme Pentest");
    assert_eq!(saved.entry_count, 1);
    assert_eq!(saved.ws_count, 1);
    assert!(!saved.dirty);
    assert!(saved.file_size_bytes > 0);

    // Also verify legacy v1 gzip-compressed AND uncompressed plain-JSON .rsuite files still load cleanly!
    let legacy_snap = build_project_file_snapshot(&state_a, "Legacy Acme", now_epoch_ms());
    let legacy_gz_bytes = encode_project_file(&legacy_snap).expect("encode legacy v1 gz");
    assert!(legacy_gz_bytes.len() >= 2 && legacy_gz_bytes[0] == 0x1f && legacy_gz_bytes[1] == 0x8b);
    let legacy_gz_file = dir.join("legacy-v1-gz.rsuite");
    fs::write(&legacy_gz_file, &legacy_gz_bytes).unwrap();
    let legacy_plain_file = dir.join("legacy-v1-plain.rsuite");
    let plain_json = serde_json::to_vec(&legacy_snap).unwrap();
    fs::write(&legacy_plain_file, &plain_json).unwrap();
    let legacy_recent = dir.join("recent-legacy.json");
    let state_legacy_gz = make_test_state();
    let loaded_legacy_gz = load_project_from_path(
        &state_legacy_gz,
        &legacy_gz_file,
        false,
        true,
        Some(&legacy_recent),
    )
    .expect("legacy v1 gzip .rsuite must load cleanly");
    assert_eq!(loaded_legacy_gz.session.entry_count, 1);
    let state_legacy = make_test_state();
    let loaded_legacy = load_project_from_path(
        &state_legacy,
        &legacy_plain_file,
        false,
        true,
        Some(&legacy_recent),
    )
    .expect("legacy plain JSON .rsuite must load cleanly");
    assert_eq!(loaded_legacy.session.entry_count, 1);

    // Close state_a's disk DB handle (simulating app exit) before probing magic bytes
    // (Windows redb holds a mandatory LockFileEx lock while open) and reopening from a fresh AppState
    state_a.project_db.reset_to_fresh_temporary().unwrap();
    // Saved .rsuite v2 files must be single-file redb databases (magic `redb\x1A\n\xA9\r\n`)
    assert!(crate::project_db::is_redb_project_file(&proj_file));

    let state_b = make_test_state();
    let loaded = load_project_from_path(&state_b, &proj_file, true, true, Some(&recent_store))
        .expect("load should succeed");
    assert_eq!(loaded.session.name, "Acme Pentest");
    assert_eq!(loaded.session.entry_count, 1);
    assert_eq!(loaded.session.ws_count, 1);
    assert_eq!(
        loaded.workspace_state["activeTool"].as_str(),
        Some("repeater")
    );

    let idx_b = state_b.entry_index.lock().unwrap();
    assert_eq!(idx_b.len(), 1);
    assert_eq!(idx_b[0].0, 105);
    // v2 redb open must keep HTTP body bytes off the heap until requested on demand!
    assert_eq!(idx_b[0].1.resident_bytes(), 0);
    assert_eq!(idx_b[0].1.notes(), "Verify MFA bypass");
    assert_eq!(idx_b[0].1.status(), 200);
    assert_eq!(idx_b[0].1.method(), "POST");
    let lazy_req = idx_b[0].1.request().expect("on-demand lazy request load");
    assert!(String::from_utf8_lossy(lazy_req.raw()).contains("/v1/login"));

    let scope_b = snapshot_scope_rules(&state_b);
    assert_eq!(scope_b.len(), 1);
    assert_eq!(scope_b[0].kind, "include");

    let tcp_listeners_b = crate::tcp_proxy::list_tcp_listeners(&state_b);
    assert_eq!(tcp_listeners_b.len(), 1);
    assert_eq!(tcp_listeners_b[0].id, tcp_l.id);
    assert_eq!(tcp_listeners_b[0].name, "HTS Encrypted");
    assert!(tcp_listeners_b[0].codec.enabled);
    assert_eq!(tcp_listeners_b[0].codec_summary, "XOR");
    let conn_keys_b = crate::tcp_proxy::get_tcp_connection_keys(&state_b, 7);
    assert_eq!(
        conn_keys_b.overrides.get("session_key").unwrap().value,
        "deadbeef"
    );

    let recents = load_recent_entries_from(&recent_store);
    assert_eq!(recents.len(), 1);
    assert!(recents[0].exists);
    assert_eq!(recents[0].entry_count, 1);

    let after_rm = remove_recent_entry_from(&recent_store, &recents[0].file_path).unwrap();
    assert!(after_rm.is_empty());

    let _ = state_b.project_db.reset_to_fresh_temporary();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn desktop_create_collision_and_switch_preserve_workspace() {
    let dir = unique_test_temp_dir("rsuite-switch");
    let first = dir.join("first.rsuite");
    let second = dir.join("second.rsuite");
    let recent = dir.join("recent.json");
    let state = make_test_state();
    create_disk_project_at_path(&state, "first", &first, true, false, Some(&recent)).unwrap();
    let workspace = serde_json::json!({"activeTool": "organizer"});
    *state.workspace_state.write().unwrap() = workspace.clone();
    mark_project_dirty(&state);

    let duplicate = create_disk_project_at_path(&state, "new", &first, true, false, Some(&recent));
    assert_eq!(duplicate.err().as_deref(), Some("PROJECT_FILE_EXISTS"));
    assert_eq!(*state.workspace_state.read().unwrap(), workspace);
    create_disk_project_at_path(&state, "second", &second, true, false, Some(&recent)).unwrap();
    let collision = create_disk_project_at_path(&state, "new", &first, true, false, Some(&recent));
    assert_eq!(collision.err().as_deref(), Some("PROJECT_FILE_EXISTS"));
    let opened = load_project_from_path(&state, &first, true, false, Some(&recent)).unwrap();
    assert_eq!(opened.workspace_state, workspace);
    state.project_db.reset_to_fresh_temporary().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn desktop_save_as_failure_keeps_active_file_and_destination() {
    let dir = unique_test_temp_dir("rsuite-export");
    let file = dir.join("source.rsuite");
    let target = dir.join("existing.rsuite");
    let recent = dir.join("recent.json");
    let state = make_test_state();
    create_disk_project_at_path(&state, "source", &file, true, false, Some(&recent)).unwrap();
    fs::write(&target, b"original").unwrap();
    let _guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let err = save_project_locked(&state, &target, "copy", true, Some(&recent), false).unwrap_err();
    assert_eq!(err, "PROJECT_FILE_EXISTS");
    assert_eq!(fs::read(&target).unwrap(), b"original");
    assert!(same_path(state.project_db.active().path(), &file));
    assert_eq!(current_session_dto(&state).name, "source");
    save_project_locked(&state, &target, "copy", true, Some(&recent), true).unwrap();
    assert!(same_path(state.project_db.active().path(), &target));
    assert_eq!(current_session_dto(&state).name, "copy");
    state.project_db.reset_to_fresh_temporary().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn normalize_project_path_appends_rsuite_extension() {
    let p = normalize_project_path("/tmp/demo-engagement").unwrap();
    assert_eq!(p.extension().and_then(|s| s.to_str()), Some("rsuite"));
    let p2 = normalize_project_path("/tmp/custom.json").unwrap();
    assert_eq!(p2.extension().and_then(|s| s.to_str()), Some("json"));
    assert!(normalize_project_path("   ").is_err());
}

#[test]
fn create_disk_failure_preserves_live_session_and_previous_disk_project_pointer() {
    let dir = unique_test_temp_dir("rustsuite-proj-create-fail");
    fs::create_dir_all(&dir).unwrap();
    let old_proj = dir.join("existing.rsuite");
    let recent_store = dir.join("recent.json");

    let state = make_test_state();
    let svc = HttpService::new("bank.example.test".to_string(), 443, true);
    let req =
        HttpMessage::new(b"GET /account HTTP/1.1\r\nHost: bank.example.test\r\n\r\n".to_vec());
    let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
    state.entry_index.lock().unwrap().push((501, entry));
    save_project_to_path(
        &state,
        &old_proj,
        "Existing Engagement",
        true,
        Some(&recent_store),
    )
    .expect("save existing project");
    let old_len_before = fs::metadata(&old_proj).unwrap().len();

    // Attempt to create a new disk project at a target path that is an existing directory (forces rename failure)
    let bad_target = dir.join("not-a-file.rsuite");
    fs::create_dir_all(&bad_target).unwrap();
    let err = create_disk_project_at_path(
        &state,
        "Broken New",
        &bad_target,
        true,
        true,
        Some(&recent_store),
    );
    assert!(err.is_err(), "creating project over directory must fail");

    // Live session stores and previous disk pointer must be completely intact
    assert_eq!(state.entry_index.lock().unwrap().len(), 1);
    let proj = state.project.read().unwrap().clone();
    assert_eq!(proj.mode, "disk");
    assert_eq!(proj.name, "Existing Engagement");
    assert_eq!(
        proj.file_path.as_deref(),
        Some(display_canonical_path(&old_proj).to_string_lossy().as_ref())
    );

    // Simulating auto-save on exit must keep the existing entry rather than wiping the previous .rsuite file
    save_project_to_path(
        &state,
        &old_proj,
        &proj.name,
        proj.auto_save,
        Some(&recent_store),
    )
    .expect("re-saving previous project must keep live entries");
    state.project_db.reset_to_fresh_temporary().unwrap();
    let verify_state = make_test_state();
    let reopened =
        load_project_from_path(&verify_state, &old_proj, false, true, Some(&recent_store))
            .expect("existing .rsuite must remain intact");
    assert_eq!(reopened.session.entry_count, 1);
    assert!(old_len_before > 0);

    verify_state.project_db.reset_to_fresh_temporary().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_project_rejects_gzip_decompression_bomb() {
    let dir = unique_test_temp_dir("rustsuite-proj-gzbomb");
    fs::create_dir_all(&dir).unwrap();
    let bomb_path = dir.join("bomb.rsuite");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let zeros = vec![b' '; 256 * 1024];
    std::io::Write::write_all(&mut gz, &zeros).unwrap();
    let compressed = gz.finish().unwrap();
    assert!(compressed.len() < 4096, "compressed bomb should be tiny");
    fs::write(&bomb_path, &compressed).unwrap();

    let res = read_project_file_bounded(&bomb_path, 1024 * 1024, 32 * 1024);
    assert!(res.is_err());
    let msg = res.err().unwrap();
    assert!(
        msg.contains("maximum uncompressed size"),
        "unexpected error: {}",
        msg
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scope_roundtrip_and_append_preserve_subdomains_flag_and_advanced_rules() {
    let dir = unique_test_temp_dir("rustsuite-proj-scope");
    fs::create_dir_all(&dir).unwrap();
    let proj_file = dir.join("scope.rsuite");
    let recent_store = dir.join("recent.json");

    let state_a = make_test_state();
    apply_scope_rules(
        &state_a,
        &[
            ScopeRuleDto {
                id: "inc-0".to_string(),
                enabled: true,
                kind: "include".to_string(),
                prefix: "https://exact.example.test".to_string(),
                include_subdomains: false,
            },
            ScopeRuleDto {
                id: "exc-0".to_string(),
                enabled: true,
                kind: "exclude".to_string(),
                prefix: "https://exact.example.test/logout".to_string(),
                include_subdomains: false,
            },
        ],
    );
    // Add an advanced regex exclude rule directly to Scope
    state_a
        .ctx
        .scope()
        .exclude()
        .write()
        .unwrap()
        .push(ScopeRule::of(
            "https",
            r"^exact\.example\.test$",
            "^443$",
            r"/admin/.*",
        ));

    // snapshot_scope_rules must report include_subdomains: false (not hardcoded true)
    let snap = snapshot_scope_rules(&state_a);
    assert_eq!(snap.len(), 3);
    assert!(!snap[0].include_subdomains);
    assert!(!snap[1].include_subdomains);

    // append_scope_rules must preserve both exact-host and advanced rules
    append_scope_rules(
        &state_a,
        &[ScopeRuleDto {
            id: "inc-1".to_string(),
            enabled: true,
            kind: "include".to_string(),
            prefix: "https://api.example.test".to_string(),
            include_subdomains: true,
        }],
    );
    assert_eq!(state_a.ctx.scope().include().read().unwrap().len(), 2);
    assert_eq!(state_a.ctx.scope().exclude().read().unwrap().len(), 2);

    // Save and reload .rsuite
    save_project_to_path(
        &state_a,
        &proj_file,
        "Scope Test",
        false,
        Some(&recent_store),
    )
    .expect("save");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&proj_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".rsuite file must be owner-only 0600");
    }

    state_a.project_db.reset_to_fresh_temporary().unwrap();
    let state_b = make_test_state();
    load_project_from_path(&state_b, &proj_file, false, true, Some(&recent_store)).expect("load");
    let scope_b = state_b.ctx.scope();
    let exact_svc = HttpService::new("exact.example.test".to_string(), 443, true);
    let sub_svc = HttpService::new("sub.exact.example.test".to_string(), 443, true);
    assert!(scope_b.is_in_scope(Some(&exact_svc), Some("/home")));
    assert!(
        !scope_b.is_in_scope(Some(&sub_svc), Some("/home")),
        "include_subdomains=false must NOT widen to subdomains after save/load"
    );
    assert!(
        !scope_b.is_in_scope(Some(&exact_svc), Some("/admin/delete")),
        "advanced regex exclude rule must survive save/load"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn desktop_organizer_save_as_and_discard_keep_source_notes() {
    use rustsuite_core::organizer::organizer_item::OrganizerItem;
    let dir = unique_test_temp_dir("rsuite-notes");
    let first = dir.join("original.rsuite");
    let second = dir.join("copy.rsuite");
    let recent = dir.join("recent.json");
    let state = make_test_state();
    create_disk_project_at_path(&state, "original", &first, false, false, Some(&recent)).unwrap();
    let edit = |notes: &str| {
        let mut item = OrganizerItem::new();
        item.notes = notes.to_string();
        *state.organizer_index.lock().unwrap() = vec![(101, Arc::new(item))];
        mark_project_dirty(&state);
    };
    let reopen = |path: &std::path::Path| {
        load_project_from_path(&state, path, false, false, Some(&recent)).unwrap();
        state
            .organizer_index
            .lock()
            .unwrap()
            .iter()
            .map(|(_, item)| item.notes.clone())
            .collect::<Vec<_>>()
    };
    edit("원문");
    save_project_to_path(&state, &first, "original", false, Some(&recent)).unwrap();
    edit("사본");
    save_project_to_path(&state, &second, "copy", false, Some(&recent)).unwrap();
    assert_eq!(reopen(&first), ["원문"]);
    edit("버릴 편집");
    assert_eq!(reopen(&second), ["사본"]);
    state.organizer_index.lock().unwrap().clear();
    mark_project_dirty(&state);
    save_project_to_path(&state, &second, "copy", false, Some(&recent)).unwrap();
    assert_eq!(reopen(&first), ["원문"]);
    assert!(reopen(&second).is_empty());
    let recents = load_recent_entries_from(&recent);
    assert_eq!(recents.len(), 2);
    assert!(recents.iter().all(|project| !project.auto_save));
    state.project_db.reset_to_fresh_temporary().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
