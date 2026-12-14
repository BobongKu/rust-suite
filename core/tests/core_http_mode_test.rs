//! Tests the HTTP mode plumbing without a network: the default stays the raw
//! HTTP/1.x path, and selecting an HTTP/2 mode routes through the HTTP/2
//! transport and fails gracefully (no panic) when the target cannot be reached.

use rustsuite_core::core::http_client::{HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;

#[test]
fn the_default_send_mode_is_raw_http1() {
    assert_eq!(Options::default().mode, HttpMode::Http1, "default mode");
}

#[test]
fn an_http2_send_to_a_closed_port_returns_an_error_not_an_exception() {
    // Nothing is listening on port 1.
    let svc = HttpService::new("127.0.0.1".to_string(), 1, false);
    let req = HttpMessage::new(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
    let mut opt = Options::default();
    opt.mode = HttpMode::Http2;
    let r = HttpClient::default().send(&svc, &req, &opt);
    assert!(!r.ok(), "send to a closed port is not ok");
    assert!(!r.error.is_empty(), "an error message is set");
}

#[test]
fn mode_labels_read_cleanly_for_the_ui() {
    assert_eq!(HttpMode::Http2.to_string(), "HTTP/2", "http2 label");
    assert_eq!(HttpMode::Auto.to_string(), "auto", "auto label");
}
