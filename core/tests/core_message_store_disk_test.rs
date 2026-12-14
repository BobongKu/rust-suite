//! The disk-backed store (issue #37): recorded bodies move to disk off the
//! recording thread, every history column is still served from the heap, the
//! bytes reload exactly on demand, audit traffic is left in memory, and a save
//! copy carries the full bodies back.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::message_store::MessageStore;
use rustsuite_core::core::project_options::ProjectOptions;

// Note: Java holds `private static final HttpService SVC`; HttpService does not implement
// Clone/Copy and LogEntry::new takes it by value, so a helper builds the same value per call.
fn svc() -> HttpService {
    HttpService::new("example.com".to_string(), 80, false)
}

fn entry(tool: &str, target: &str, ct: &str, body: &str) -> LogEntry {
    let req = format!("GET {} HTTP/1.1\r\nHost: example.com\r\n\r\n", target);
    let e = LogEntry::new(
        tool.to_string(),
        svc(),
        Some(HttpMessage::new(bytes(Some(&req)))),
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n{}",
        ct, body
    );
    e.set_response(Some(HttpMessage::new(bytes(Some(&resp)))));
    e
}

fn await_offload(e: &LogEntry) {
    let deadline = Instant::now() + Duration::from_millis(5000);
    while !e.offloaded() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
}

// Note: Files.createTempDirectory(tag) and deleteOnExit have no std equivalent;
// unique directories with the same prefix are created under the process temp directory
// and removed when each test finishes.
fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("{}{}-{}-{}", tag, std::process::id(), nanos, n));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn an_offloaded_entry_keeps_every_column_and_reloads_its_bytes_exactly() {
    let dir = temp_dir("mstore-cols-");
    {
        let store = MessageStore::new();
        store.use_disk_store(&dir);
        let e = entry(
            "proxy",
            "/app/page.html?q=1",
            "text/html",
            "<html><head><title>Hi there</title></head>x</html>",
        );
        let req_raw = e.request().unwrap().raw().to_vec();
        let resp_raw = e.response().unwrap().raw().to_vec();
        store.add(e.clone());
        await_offload(&e);

        assert!(e.offloaded(), "expected the entry's bodies moved to disk");
        // Every history column, served from the index without a disk load.
        assert_eq!(e.method(), "GET", "method from the index");
        assert_eq!(
            e.path_and_query(),
            "/app/page.html?q=1",
            "path and query from the index"
        );
        assert_eq!(e.request_path(), "/app/page.html", "site-map path from the index");
        assert_eq!(e.request_query(), "q=1", "site-map query from the index");
        assert!(
            e.has_parameters(),
            "expected a query parameter is still reported"
        );
        assert_eq!(e.file_extension(), "html", "extension from the index");
        assert_eq!(e.status(), 200, "status from the index");
        assert_eq!(e.mime_type(), "HTML", "MIME from the index");
        assert_eq!(e.title(), "Hi there", "title from the index");
        assert_eq!(e.cookies(), "sid", "cookie name from the index");
        assert!(e.has_response(), "expected a response is reported present");
        assert_eq!(
            e.response_len(),
            resp_raw.len() as i32,
            "response length from the index"
        );
        assert_eq!(
            e.url(),
            "http://example.com/app/page.html?q=1",
            "URL from the index"
        );

        // The full bytes reload byte-exact on demand (the detail view).
        assert!(
            e.request().unwrap().raw() == req_raw.as_slice(),
            "expected request reloads byte-exact"
        );
        assert!(
            e.response().unwrap().raw() == resp_raw.as_slice(),
            "expected response reloads byte-exact"
        );
        store.close_store();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_size_breakdown_is_served_from_the_index_not_the_bodies() {
    let dir = temp_dir("mstore-size-");
    {
        let store = MessageStore::new();
        store.use_disk_store(&dir);
        let e = entry("proxy", "/a", "application/json", "{\"k\":\"vvvvvvvvvv\"}");
        let req_hdr = e.request().unwrap().body_offset();
        let resp_hdr = e.response().unwrap().body_offset();
        let resp_body = e.response().unwrap().length() - resp_hdr;
        store.add(e.clone());
        await_offload(&e);
        assert_eq!(
            e.request_header_bytes(),
            req_hdr,
            "request header bytes from the index"
        );
        assert_eq!(
            e.response_header_bytes(),
            resp_hdr,
            "response header bytes from the index"
        );
        assert_eq!(
            e.response_body_bytes(),
            resp_body,
            "response body bytes from the index"
        );
        store.close_store();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_traffic_stays_in_the_heap_never_offloaded() {
    let dir = temp_dir("mstore-audit-");
    {
        let store = MessageStore::new();
        store.use_disk_store(&dir);
        let a = entry(
            ProjectOptions::AUDIT_TOOL,
            "/probe",
            "text/html",
            &"x".repeat(2000),
        );
        store.add(a.clone());
        // Give the writer thread ample time; an audit entry must still not move.
        thread::sleep(Duration::from_millis(300));
        assert!(
            !a.offloaded(),
            "expected not an audit probe is not written to disk"
        );
        assert!(
            a.request().is_some(),
            "its request stays resident: expected a value but was null"
        );
        assert!(
            a.response().is_some(),
            "its response stays resident: expected a value but was null"
        );
        store.close_store();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_pre_modification_original_response_offloads_and_reloads() {
    let dir = temp_dir("mstore-orig-");
    {
        let store = MessageStore::new();
        store.use_disk_store(&dir);
        let e = entry("proxy", "/x", "text/html", "modified body");
        let orig = HttpMessage::new(bytes(Some(
            "HTTP/1.1 200 OK\r\nServer: real\r\nSecret: keep\r\n\r\nthe original body",
        )));
        let orig_raw = orig.raw().to_vec();
        e.set_original_response(Some(orig));
        store.add(e.clone());
        await_offload(&e);
        assert!(
            e.original_response().unwrap().raw() == orig_raw.as_slice(),
            "expected the original reloads byte-exact"
        );
        assert!(
            e.response_for_scanning().unwrap().raw() == orig_raw.as_slice(),
            "expected the scanner audits the original"
        );
        store.close_store();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_materialised_copy_carries_the_bodies_back_for_a_save() {
    let dir = temp_dir("mstore-save-");
    {
        let store = MessageStore::new();
        store.use_disk_store(&dir);
        let e = entry("proxy", "/x", "application/json", "{\"a\":1}");
        let req_raw = e.request().unwrap().raw().to_vec();
        let resp_raw = e.response().unwrap().raw().to_vec();
        store.add(e.clone());
        await_offload(&e);
        let m = e.materialise();
        assert!(
            !m.offloaded(),
            "expected not the save copy is resident, not offloaded"
        );
        assert!(
            m.request().unwrap().raw() == req_raw.as_slice(),
            "expected save copy holds the full request"
        );
        assert!(
            m.response().unwrap().raw() == resp_raw.as_slice(),
            "expected save copy holds the full response"
        );
        store.close_store();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
