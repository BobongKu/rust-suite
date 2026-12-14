//! Find comments and Find scripts run on the event thread over responses a
//! server chose. A page of many opening tags that never close must not take
//! quadratic time: each "<!--" or "<script>" scanned to the end of the body
//! freezes the window for seconds to minutes.

use std::sync::mpsc;
use std::time::Duration;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::engagement::content_finder::ContentFinder;

fn html(body: &str) -> HttpMessage {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let raw = head.to_string() + body;
    HttpMessage::new(bytes(Some(&raw)))
}

/// Run `r` on a daemon thread and give it `ms` to finish.
// Note: Java's Thread.join(ms) has no std counterpart; a channel receive timeout
// reports the same "finished within ms". A detached thread is Java's daemon thread.
fn finishes_within<F: FnOnce() + Send + 'static>(r: F, ms: u64) -> bool {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("content-finder-probe".to_string())
        .spawn(move || {
            r();
            let _ = tx.send(());
        })
        .unwrap();
    match rx.recv_timeout(Duration::from_millis(ms)) {
        Ok(()) => true,
        // Note: a panicking probe drops the sender, which Java sees as !isAlive().
        Err(mpsc::RecvTimeoutError::Timeout) => false,
        Err(mpsc::RecvTimeoutError::Disconnected) => true,
    }
}

#[test]
fn a_page_of_40000_unclosed_html_comments_160_kb_is_searched_quickly() {
    let r = html("<!--".repeat(40_000).as_str());
    // Note: Rust assert! preserves Expect.isTrue's comparison and exact failure message.
    assert!(
        finishes_within(
            move || {
                let _ = ContentFinder::comments(&r);
            },
            3000
        ),
        "comments() finished within 3 s on 160 KB of \"<!--\""
    );
}

#[test]
fn a_page_of_20000_unclosed_script_tags_160_kb_is_searched_quickly() {
    let r = html("<script>".repeat(20_000).as_str());
    // Note: Rust assert! preserves Expect.isTrue's comparison and exact failure message.
    assert!(
        finishes_within(
            move || {
                let _ = ContentFinder::scripts(&r);
            },
            3000
        ),
        "scripts() finished within 3 s on 160 KB of \"<script>\""
    );
}
