//! The HTTP/2 client refuses an answer carrying a header HTTP/2 does not allow
//! (issue 82: "Prohibited header name 'keep-alive'"). A request that is safe to
//! repeat is sent again over HTTP/1.1; any other is never sent twice.

use std::io::{Read, Write};

use rustsuite_core::core::http_client::{self, HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;

const REFUSED: &str = "malformed response: Prohibited header name 'keep-alive'";

#[test]
fn the_refused_header_is_read_from_the_client_s_error() {
    assert_eq!(
        HttpClient::refused_header(Some(
            "malformed response: Prohibited header name 'keep-alive'"
        ))
        .as_deref(),
        Some("keep-alive"),
        "keep-alive"
    );
    assert_eq!(
        HttpClient::refused_header(Some("Prohibited header name 'transfer-encoding'")).as_deref(),
        Some("transfer-encoding"),
        "transfer-encoding"
    );
    assert!(
        HttpClient::refused_header(Some("Connection refused")).is_none(),
        "another error"
    );
    assert!(
        HttpClient::refused_header(None).is_none(),
        "no error"
    );
}

#[test]
fn a_post_is_not_sent_again_and_the_error_says_why_and_what_to_do() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // Note: Java puts a 300 ms timeout on the listening socket; a non-blocking listener and a
    // wait of the same length answer the same question — did anything connect?
    listener.set_nonblocking(true).unwrap();
    let svc = HttpService::new("127.0.0.1".to_string(), port as i32, false);
    let mut opt = Options::default();
    opt.mode = HttpMode::Http2;
    let post = HttpMessage::new(
        b"POST /pay HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\na".to_vec(),
    );
    let mut refused = http_client::Result::new();
    refused.error = REFUSED.to_string();
    let r = HttpClient::default().over_http1_if_refused(&svc, &post, &opt, refused);
    assert!(!r.ok(), "no answer");
    assert!(
        r.error.contains("'keep-alive'"),
        "names the header: {}",
        r.error
    );
    assert!(
        r.error.contains("did reach the server"),
        "says the request arrived"
    );
    assert!(r.error.contains("HTTP/1.1"), "says how to see the answer");
    std::thread::sleep(std::time::Duration::from_millis(300));
    let connected = listener.accept().is_ok();
    assert!(!connected, "nothing was sent again");
}

#[test]
fn a_get_is_sent_again_over_http11_and_the_answer_carries_a_note() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        if let Ok((mut c, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ = c.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
        }
    });
    let svc = HttpService::new("127.0.0.1".to_string(), port as i32, false);
    let mut opt = Options::default();
    opt.mode = HttpMode::Http2;
    let get = HttpMessage::new(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
    let mut refused = http_client::Result::new();
    refused.error = REFUSED.to_string();
    let r = HttpClient::default().over_http1_if_refused(&svc, &get, &opt, refused);
    let _ = server.join();
    assert!(r.ok(), "answered: {}", r.error);
    assert!(
        r.response.as_ref().unwrap().raw().ends_with(b"ok"),
        "the HTTP/1.1 answer"
    );
    assert!(
        r.note.contains("'keep-alive'") && r.note.contains("HTTP/1.1"),
        "note: {}",
        r.note
    );
}
