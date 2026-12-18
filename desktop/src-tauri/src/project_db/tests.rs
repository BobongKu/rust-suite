use super::*;
use crate::{LoggerConfigDto, ProxyOptionsDto, TlsPassthroughConfigDto};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use std::time::Instant;

fn sample_header(name: &str) -> ProjectDbHeader {
    ProjectDbHeader {
        name: name.to_string(),
        created_at: 1_700_000_000_000,
        updated_at: 1_700_000_001_000,
    }
}

fn sample_state() -> ProjectDbStateSnapshot {
    ProjectDbStateSnapshot {
        scope_rules: Vec::new(),
        advanced_scope_rules: Vec::new(),
        match_replace_rules: Vec::new(),
        proxy_options: ProxyOptionsDto::default(),
        tls_passthrough: TlsPassthroughConfigDto {
            rules: Vec::new(),
            auto_add: false,
        },
        logger_config: LoggerConfigDto::default(),
        organizer_collections: vec!["Inbox".to_string()],
        browser_noise_enabled: true,
        browser_noise_hosts: Vec::new(),
        browser_start_url: "about:blank".to_string(),
        workspace_state: serde_json::json!({ "activeTool": "proxy" }),
        tcp_session_meta: None,
        attack_surface: None,
    }
}

#[test]
fn desktop_metadata_limit_preserves_last_readable_state() {
    let mgr = ProjectDbManager::new_ephemeral_for_tests();
    let target = mgr.temp_root().join("bounded.rsuite");
    let hdr = sample_header("bounded");
    let mut state = sample_state();
    let db = ProjectDbSession::create_disk(&target, &hdr, &state).unwrap();
    assert!(ProjectDbSession::create_disk(&target, &sample_header("new"), &state).is_err());
    state.workspace_state = serde_json::Value::String("x".repeat(MAX_DECOMPRESSED_META_BLOB));
    assert!(db
        .save_state_and_flush(&hdr, &state, OrganizerSnapshot::default())
        .unwrap_err()
        .contains("64 MiB"));
    assert!(db
        .export_compacted_to_path(&target, &hdr, &state, &OrganizerSnapshot::default(), true)
        .is_err());
    db.shutdown_writer();
    let (disk, loaded) = ProjectDbSession::open_existing_disk(&target).unwrap();
    assert_eq!(loaded.header.name, "bounded");
    assert_eq!(loaded.state.workspace_state, sample_state().workspace_state);
    disk.shutdown_writer();
    mgr.active().shutdown_writer();
    fs::remove_dir_all(mgr.temp_root()).unwrap();
}

#[test]
fn desktop_writer_retries_a_failed_transaction_in_order() {
    let mgr = ProjectDbManager::new_ephemeral_for_tests();
    let target = mgr.temp_root().join("retry.rsuite");
    let hdr = sample_header("retry");
    let state = sample_state();
    let db = ProjectDbSession::create_disk(&target, &hdr, &state).unwrap();
    let notes = OrganizerSnapshot::encode(std::iter::once(SavedOrganizerRecord {
        id: 7,
        notes: "one".into(),
        time: 1,
        collection: "Inbox".into(),
        host: String::new(),
        status: String::new(),
        tool: String::new(),
        request_raw_b64: String::new(),
        response_raw_b64: String::new(),
    }))
    .unwrap();
    db.save_state_and_flush(&hdr, &state, notes).unwrap();
    // No Flush is waiting when this transaction fails.
    let (tx, rx) = mpsc::sync_channel(1);
    db.enqueue_state(&hdr, &state, OrganizerSnapshot::default())
        .unwrap();
    db.tx
        .send(DbWriteOp::FailOnce(
            std::sync::atomic::AtomicBool::new(true),
            tx,
        ))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    db.flush().unwrap();
    db.shutdown_writer();
    let (disk, loaded) = ProjectDbSession::open_existing_disk(&target).unwrap();
    assert!(loaded.organizer_items.is_empty());
    disk.shutdown_writer();
    mgr.active().shutdown_writer();
    fs::remove_dir_all(mgr.temp_root()).unwrap();
}

#[test]
fn trigram_bloom_has_zero_false_negatives_and_skips_non_matches() {
    let req = b"POST /api/v2/users HTTP/1.1\r\nHost: shop.example.com\r\nAuthorization: Bearer secret_token_xyz\r\n\r\n{\"email\":\"alice@example.com\"}";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"orderId\":\"ORD-99182\",\"status\":\"shipped\"}";
    let bloom = TrigramBloom::from_http_bytes(Some(req), Some(resp));

    // Zero false negatives (case-insensitive)
    assert!(bloom.might_contain_ci("secret_token_xyz"));
    assert!(bloom.might_contain_ci("SECRET_TOKEN_XYZ"));
    assert!(bloom.might_contain_ci("ORD-99182"));
    assert!(bloom.might_contain_ci("alice@example.com"));
    assert!(bloom.might_contain_ci("ab")); // < 3 bytes always passes

    // High rejection rate for unrelated needles
    let mut rejected = 0usize;
    for i in 0..200 {
        let probe = format!("unrelated_probe_xyz_{:04}", i);
        if !bloom.might_contain_ci(&probe) {
            rejected += 1;
        }
    }
    assert!(
        rejected >= 190,
        "expected >=95% bloom rejection rate, got {}/200",
        rejected
    );
}

#[test]
fn lz4_decompression_rejects_oversized_declared_length() {
    let mut bomb = Vec::new();
    // Declare 200 MiB (> 64 MiB cap) in the 4-byte LE size prefix.
    bomb.extend_from_slice(&(200u32 * 1024 * 1024).to_le_bytes());
    bomb.extend_from_slice(&[0u8; 32]);
    let err = StoredHttpBodies::decode_lz4(&bomb).unwrap_err();
    assert!(err.contains("exceeds maximum allowed size"), "err={}", err);
}

#[test]
fn redb_roundtrip_offload_inflight_read_and_export_compaction() {
    let mgr = ProjectDbManager::new_ephemeral_for_tests();
    let loader: Arc<dyn ExternalBodyLoader> = mgr.loader();

    let svc = HttpService::new("api.target.local".to_string(), 443, true);
    let req = HttpMessage::new(
        b"POST /graphql HTTP/1.1\r\nHost: api.target.local\r\n\r\n{\"query\":\"{ viewer { id } }\"}"
            .to_vec(),
    );
    let resp = HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"viewer\":{\"id\":\"usr_42\"}}}"
            .to_vec(),
    );
    let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
    entry.set_response(Some(resp));

    // 1. Enqueue into background writer and IMMEDIATELY detach in-heap bodies before commit!
    mgr.put_http_entry(101, Some("cyan".to_string()), &entry);
    entry.detach_bodies_for_external(101, Arc::clone(&loader));
    assert_eq!(entry.resident_bytes(), 0);
    assert_eq!(entry.method(), "POST");
    assert_eq!(entry.status(), 200);
    assert!(entry.request_total_bytes() > 40);
    assert!(entry.response_total_bytes() > 40);

    // Must read cleanly from in-flight staging BEFORE background commit finishes!
    let loaded_resp = entry.response().expect("in-flight body load");
    assert!(String::from_utf8_lossy(loaded_resp.raw()).contains("usr_42"));

    // 2. Flush to redb and verify post-commit on-demand read from disk!
    let _sz = mgr
        .active()
        .save_state_and_flush(
            &sample_header("Temp"),
            &sample_state(),
            OrganizerSnapshot::default(),
        )
        .expect("flush temp db");
    let loaded_req_disk = entry.request().expect("disk body load");
    assert!(String::from_utf8_lossy(loaded_req_disk.raw()).contains("/graphql"));
    assert!(mgr.bloom_might_contain(101, "usr_42"));
    assert!(!mgr.bloom_might_contain(101, "definitely_missing_token_99999"));

    // 3. Export compacted single-file `.rsuite` v2 and reopen cleanly without loading bodies!
    let export_path = mgr.temp_root().join("exported_v2.rsuite");
    let exported_size = mgr
        .active()
        .export_compacted_to_path(
            &export_path,
            &sample_header("Exported"),
            &sample_state(),
            &OrganizerSnapshot::default(),
            false,
        )
        .expect("export compacted v2");
    assert!(exported_size > 0);
    assert!(is_redb_project_file(&export_path));

    let (opened_session, loaded) =
        ProjectDbSession::open_existing_disk(&export_path).expect("open v2");
    assert_eq!(loaded.header.name, "Exported");
    assert_eq!(loaded.entries.len(), 1);
    let (rid, hl, restored_entry) = &loaded.entries[0];
    assert_eq!(*rid, 101);
    assert_eq!(hl.as_deref(), Some("cyan"));
    // Opened with ZERO resident body bytes in RAM!
    assert_eq!(restored_entry.resident_bytes(), 0);
    assert_eq!(restored_entry.method(), "POST");
    assert_eq!(restored_entry.status(), 200);
    // On-demand lazy body load works transparently!
    let lazy_resp = restored_entry.response().expect("lazy load from v2 redb");
    assert!(String::from_utf8_lossy(lazy_resp.raw()).contains("usr_42"));

    opened_session.shutdown_writer();
    drop(opened_session);
    let _ = fs::remove_file(&export_path);
    let _ = fs::remove_dir_all(mgr.temp_root());
}

#[test]
fn redb_scale_2000_entries_zero_ram_open_fast_flush_and_bloom_skip() {
    let mgr = ProjectDbManager::new_ephemeral_for_tests();
    let loader: Arc<dyn ExternalBodyLoader> = mgr.loader();
    let disk_path = mgr.temp_root().join("scale_2000.rsuite");

    let filler = "A".repeat(3500);
    let t_write = Instant::now();
    for i in 1u64..=2000 {
        let svc = HttpService::new(format!("svc{}.target.test", i % 10), 443, true);
        let req = HttpMessage::new(
            format!(
                "GET /api/v1/items/{} HTTP/1.1\r\nHost: svc{}.target.test\r\n\r\n",
                i,
                i % 10
            )
            .into_bytes(),
        );
        let secret = if i == 1337 {
            "UNIQUE_MARKER_NEEDLE_778899"
        } else {
            "normal_payload_content"
        };
        let resp = HttpMessage::new(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"id\":{},\"tag\":\"{}\",\"pad\":\"{}\"}}",
                i, secret, filler
            )
            .into_bytes(),
        );
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
        entry.set_response(Some(resp));
        mgr.put_http_entry(i, None, &entry);
        entry.detach_bodies_for_external(i, Arc::clone(&loader));
        assert_eq!(entry.resident_bytes(), 0);
    }
    let _ = mgr
        .active()
        .export_compacted_to_path(
            &disk_path,
            &sample_header("Scale2k"),
            &sample_state(),
            &OrganizerSnapshot::default(),
            false,
        )
        .expect("export 2000 entries");
    let write_ms = t_write.elapsed().as_millis();

    // Measure cold reopen of 2,000 entries (~7.5 MB raw bodies) without loading ANY body into RAM
    let t_open = Instant::now();
    let (opened, loaded) = ProjectDbSession::open_existing_disk(&disk_path).expect("cold open 2k");
    let open_ms = t_open.elapsed().as_millis();
    assert_eq!(loaded.entries.len(), 2000);
    let total_resident: usize = loaded
        .entries
        .iter()
        .map(|(_, _, e)| e.resident_bytes())
        .sum();
    assert_eq!(total_resident, 0, "cold open must hold 0 body bytes in RAM");

    // Measure incremental state-only flush (equivalent to 30s auto-save)
    let t_flush = Instant::now();
    let _ = opened
        .save_state_and_flush(
            &sample_header("Scale2k"),
            &sample_state(),
            OrganizerSnapshot::default(),
        )
        .expect("incremental state flush");
    let flush_ms = t_flush.elapsed().as_millis();

    // Measure Bloom pre-filter + on-demand lazy LZ4 body read for a single needle across 2,000 entries
    let t_search = Instant::now();
    let mut candidates = 0usize;
    let mut found_ids = Vec::new();
    for (id, _, entry) in &loaded.entries {
        if opened.bloom_might_contain(*id, "UNIQUE_MARKER_NEEDLE_778899") {
            candidates += 1;
            if let Some(resp) = entry.response() {
                if String::from_utf8_lossy(resp.raw()).contains("UNIQUE_MARKER_NEEDLE_778899") {
                    found_ids.push(*id);
                }
            }
        }
    }
    let search_ms = t_search.elapsed().as_millis();
    assert_eq!(found_ids, vec![1337]);
    assert!(
        candidates <= 20,
        "bloom should skip >99% of 2000 non-matching entries, got {} candidates",
        candidates
    );
    eprintln!(
        "[project_db scale 2000 entries] write+export={}ms, cold_open={}ms, incremental_flush={}ms, bloom_search={}ms (candidates={}/2000)",
        write_ms, open_ms, flush_ms, search_ms, candidates
    );

    opened.shutdown_writer();
    drop(opened);
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(mgr.temp_root());
}
