//! The HTTP/2 path hands the body to the library client, whose request timeout
//! ends once the headers have arrived. A server that sends its headers and then
//! goes quiet must still be given up on after the read timeout, as over HTTP/1,
//! rather than holding the sending thread for good.

use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use rustsuite_core::core::http2_client::Http2Client;
use rustsuite_core::core::http_client::Options;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;

#[test]
fn a_send_whose_body_stalls_ends_after_the_read_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        if let Ok((mut c, _)) = listener.accept() {
            let mut buf = [0u8; 8192];
            let _ = c.read(&mut buf);
            // Ten bytes promised, three sent, then silence with the connection held open.
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
            let _ = c.flush();
            let _ = done_rx.recv_timeout(Duration::from_secs(20));
        }
    });

    let svc = HttpService::new("127.0.0.1".to_string(), port as i32, false);
    let get = HttpMessage::new(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // Note: Java's Options is a plain bag of fields and can be handed to a thread; the
        // Rust one holds trait objects without a Send bound, so it is built inside the thread.
        let mut opt = Options::default();
        opt.mode = HttpMode::Http2;
        opt.h2_reuse = false;
        opt.read_timeout_ms = 1000;
        let _ = tx.send(Http2Client::send(&svc, &get, &opt));
    });

    let got = rx.recv_timeout(Duration::from_secs(8));
    let hung = got.is_err();
    let _ = done_tx.send(());
    assert!(
        !hung,
        "the send returned within the read timeout; it was still waiting after 8 s"
    );
    let r = got.unwrap();
    assert!(!r.ok(), "a stalled body is an error, not an answer");
    assert_eq!(r.error, "timeout", "says it timed out, as over HTTP/1");
}
