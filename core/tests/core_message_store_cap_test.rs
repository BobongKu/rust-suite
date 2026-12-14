use std::sync::{Arc, Mutex};

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::message_store::{Listener, MessageStore};

fn entry(tool: &str, body_len: usize) -> LogEntry {
    let svc = HttpService::new("example.com".to_string(), 80, false);
    let e = LogEntry::new(
        tool.to_string(),
        svc,
        Some(HttpMessage::new(bytes(Some(
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )))),
    );
    let response = format!("HTTP/1.1 200 OK\r\n\r\n{}", "y".repeat(body_len));
    e.set_response(Some(HttpMessage::new(bytes(Some(&response)))));
    e
}

struct Removed(Arc<Mutex<Vec<LogEntry>>>);

impl Listener for Removed {
    fn entry_added(&self, _e: &LogEntry) {}
    fn entry_updated(&self, _e: &LogEntry) {}
    fn entry_removed(&self, e: &LogEntry) {
        self.0.lock().unwrap().push(e.clone());
    }
}

#[test]
fn oldest_audit_probes_go_first_other_tools_never_do() {
    let store = MessageStore::new();
    let removed = Arc::new(Mutex::new(Vec::new()));
    store.add_listener(Arc::new(Removed(Arc::clone(&removed))));
    store.set_audit_cap_bytes(3500);
    let proxy = entry("proxy", 5000);
    store.add(proxy.clone());
    let a1 = entry("audit", 1000);
    let a1n = a1.number();
    let a2 = entry("audit", 1000);
    let a3 = entry("audit", 1000);
    let a4 = entry("audit", 1000);
    store.add(a1);
    store.add(a2);
    store.add(a3);
    assert_eq!(removed.lock().unwrap().len(), 0, "within the cap nothing is dropped");
    store.add(a4.clone());
    let got = removed.lock().unwrap();
    assert_eq!(got.len(), 1, "one probe dropped");
    assert_eq!(got[0].number(), a1n, "the oldest probe");
    let all = store.all();
    assert!(all.iter().any(|e| e.number() == proxy.number()), "the proxy entry stays");
    assert!(!all.iter().any(|e| e.number() == a1n), "the dropped probe is gone");
    assert!(all.iter().any(|e| e.number() == a4.number()), "the newest probe stays");
    assert!(store.audit_bytes() <= 3500, "audit bytes within the cap");
}

#[test]
fn lowering_the_cap_trims_at_once_zero_means_no_cap() {
    let store = MessageStore::new();
    store.set_audit_cap_bytes(0);
    for _ in 0..20 {
        store.add(entry("audit", 1000));
    }
    assert_eq!(store.size(), 20, "no cap keeps everything");
    store.set_audit_cap_bytes(2500);
    assert_eq!(store.size(), 2, "trimmed to fit");
}

#[test]
fn a_restored_history_counts_its_audit_bytes() {
    let store = MessageStore::new();
    let list = vec![entry("audit", 100), entry("proxy", 100)];
    store.replace_all(list);
    assert!(
        store.audit_bytes() > 100 && store.audit_bytes() < 300,
        "only the audit entry counted"
    );
}
