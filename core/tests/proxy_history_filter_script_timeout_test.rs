//! A filter script runs once per history row, on the thread that filters the
//! table. One that never ends must not hold that thread for good.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::proxy::history_filter::HistoryFilter;

#[test]
fn a_filter_script_that_never_ends_does_not_hang_the_filtering_thread() {
    let mut f = HistoryFilter::new();
    f.script_mode = true;
    // Note: the original `while (true) { }` is already valid Rhai syntax.
    f.script = Some("while (true) { }".to_string());
    assert!(f.apply_script(), "the script compiles");
    let e = LogEntry::new(
        "proxy".to_string(),
        HttpService::new("example.com".to_string(), 443, true),
        Some(HttpMessage::new(bytes::bytes(Some(
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )))),
    );
    let (tx, rx) = mpsc::channel();
    let t = thread::Builder::new()
        .name("filter-under-test".to_string())
        .spawn(move || {
            f.test(&e);
            let _ = tx.send(());
        })
        .expect("filter-under-test");
    // Note: Rust has no Thread.join(timeout) or daemon flag. recv_timeout supplies the same
    // 15-second bound; a timed-out handle is dropped (detached), as a daemon is left running.
    let returned = rx.recv_timeout(Duration::from_millis(15_000)).is_ok();
    if returned {
        t.join().expect("filter-under-test panicked");
    }
    assert!(
        returned,
        "HistoryFilter.test returned within 15 s for a script that loops forever"
    );
}
