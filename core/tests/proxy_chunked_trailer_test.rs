use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_client::{HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::proxy::proxy_server::ProxyServer;

#[test]
fn a_chunked_response_with_a_trailer_does_not_corrupt_the_next_response_on_a_kept_connection() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let responses = Arc::new(AtomicI32::new(0));
    let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = upstream.local_addr().unwrap().port() as i32;
    upstream.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let seen_srv = Arc::clone(&seen);
    let resp_srv = Arc::clone(&responses);

    thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            match upstream.accept() {
                Ok((c, _)) => {
                    let _ = c.set_nonblocking(false);
                    serve(c, &seen_srv, &resp_srv);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let client = HttpClient::default();
    let svc = HttpService::new("127.0.0.1".to_string(), port, false);
    for i in 0..2 {
        let mut opt = Options::default();
        opt.keep_alive = true;
        let request = HttpMessage::new(bytes::bytes(Some(&format!(
            "GET /{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
            i + 1,
            svc.host(),
            svc.port()
        ))));
        let r = client.send(&svc, &request, &opt);
        assert!(r.ok(), "request {} is answered: {}", i + 1, r.error);
        let resp = r.response.as_ref().unwrap();
        assert_eq!(resp.status_code(), 200, "request {} is a 200", i + 1);
        assert_eq!(
            resp.body_text(),
            if i == 0 { "hello" } else { "second" },
            "request {} has its own body",
            i + 1
        );
    }
    stop.store(true, Ordering::SeqCst);
    assert_eq!(seen.lock().unwrap().len(), 2, "both requests reach the server");
}

#[test]
fn a_chunked_request_body_with_a_trailer_leaves_nothing_on_the_connection() {
    let wire = "5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\nGET /two HTTP/1.1\r\nHost: example\r\n\r\n";
    let mut input = Cursor::new(bytes::bytes(Some(wire)));
    let head = HttpMessage::new(bytes::bytes(Some(
        "POST /one HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n",
    )));
    let body = ProxyServer::read_body(&mut input, &head).unwrap();
    let mut rest = Vec::new();
    input.read_to_end(&mut rest).unwrap();
    assert_eq!(
        bytes::str(Some(&rest)),
        "GET /two HTTP/1.1\r\nHost: example\r\n\r\n",
        "the next request, whole, is all that is left"
    );
    assert_eq!(
        bytes::str(Some(&body)),
        "5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n",
        "the forwarded body is the chunked message with its trailer and terminator"
    );
}

fn serve(mut c: TcpStream, seen: &Mutex<Vec<String>>, responses: &AtomicI32) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
    loop {
        let head = read_head(&mut c);
        if head.is_empty() {
            return;
        }
        seen.lock().unwrap().push(head);
        let reply = if responses.fetch_add(1, Ordering::SeqCst) == 0 {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n"
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nsecond"
        };
        if c.write_all(reply.as_bytes()).is_err() || c.flush().is_err() {
            return;
        }
    }
}

fn read_head(input: &mut dyn Read) -> String {
    let mut sb = String::new();
    let mut one = [0u8; 1];
    while let Ok(n) = input.read(&mut one) {
        if n == 0 {
            break;
        }
        sb.push(one[0] as char);
        if sb.ends_with("\r\n\r\n") {
            break;
        }
    }
    sb
}
