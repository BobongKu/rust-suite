//! What a server on the other end must not be able to do: be handed another host's credentials by
//! a redirect, make room be set aside on its word alone, or be reached past the user's proxy.
//! Everything here talks to this machine only.

use std::io::{self, Cursor, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use rustsuite_core::core::bytes;
use rustsuite_core::core::http_client::{self, CappedBody, HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::project_store;
use rustsuite_core::core::scope::{Rule, Scope};
use rustsuite_core::core::upstream_proxy::UpstreamProxy;
use rustsuite_core::proxy::web_socket_frame::{WebSocketFrame, MAX_PAYLOAD};
use rustsuite_core::session::cookie_jar::CookieJar;

// Note: Java's Harness runs one test at a time; these cases change process-wide limits and
// proxy settings, so this file is an independent test binary and every case takes this lock.
static LOCK: Mutex<()> = Mutex::new(());

fn guard() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// Note: Drop restores a static on both the ordinary path and unwinding, as Java's finally does.
struct Restore<F: FnOnce()> {
    action: Option<F>,
}

impl<F: FnOnce()> Restore<F> {
    fn new(action: F) -> Self {
        Self {
            action: Some(action),
        }
    }
}

impl<F: FnOnce()> Drop for Restore<F> {
    fn drop(&mut self) {
        if let Some(action) = self.action.take() {
            action();
        }
    }
}

fn request(host: &str, extra: &str) -> HttpMessage {
    HttpMessage::new(bytes::bytes(Some(&format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n"
    ))))
}

/// A server that notes the head of each request and gives one fixed answer.
struct TestServer {
    port: i32,
    stop: Arc<AtomicBool>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

// Note: ServerSocket(0, 50, loopback) maps to std's loopback TcpListener; std does not expose
// the backlog argument. A non-blocking accept loop and Drop flag stand in for closing ServerSocket,
// and detaching the named thread has the daemon thread's process-exit behavior.
fn serve<F>(heads: Arc<Mutex<Vec<String>>>, answer: F) -> io::Result<TestServer>
where
    F: Fn() -> String + Send + Sync + 'static,
{
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port() as i32;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let running = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("test-server".to_string())
        .spawn(move || {
            while !running.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        // A listening socket polled without blocking can hand its flag to the
                        // accepted connection on this platform, so restore Java's blocking socket.
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(3000)));
                        let mut head = Vec::new();
                        let mut one = [0u8; 1];
                        let mut run = 0;
                        while run < 4 {
                            match s.read(&mut one) {
                                Ok(0) => break,
                                Ok(_) => {
                                    let c = one[0];
                                    head.push(c);
                                    run = if (c == b'\r' && run % 2 == 0)
                                        || (c == b'\n' && run % 2 == 1)
                                    {
                                        run + 1
                                    } else {
                                        0
                                    };
                                }
                                // What came is noted.
                                Err(_) => break,
                            }
                        }
                        heads
                            .lock()
                            .unwrap()
                            .push(bytes::str(Some(head.as_slice())));
                        let answer = bytes::bytes(Some(&answer()));
                        if s.write_all(&answer).is_err() {
                            return;
                        }
                        if s.flush().is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            }
        })?;
    Ok(TestServer { port, stop })
}

const CREDENTIALS: &str = "Authorization: Bearer test-token\r\nProxy-Authorization: Basic cHJveHk=\r\nCookie: session=secret\r\n";
const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

#[test]
fn a_redirect_to_another_host_is_followed_without_the_request_s_credentials_or_cookies() {
    let _guard = guard();
    let other = Arc::new(Mutex::new(Vec::new()));
    let first = Arc::new(Mutex::new(Vec::new()));
    let b = serve(Arc::clone(&other), || OK.to_string()).unwrap();
    let b_port = b.port;
    // 127.0.0.1 redirecting to localhost: another host by name, and the cookie it sets is its own.
    let a = serve(Arc::clone(&first), move || {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://localhost:{b_port}/landed\r\nSet-Cookie: fresh=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .unwrap();
    for cookies in [false, true] {
        other.lock().unwrap().clear();
        let mut o = Options::default();
        o.follow_redirects = true;
        o.cookies_in_redirects = cookies;
        let r = HttpClient::default().send(
            &HttpService::new("127.0.0.1".to_string(), a.port, false),
            &request(&format!("127.0.0.1:{}", a.port), CREDENTIALS),
            &o,
        );
        assert_eq!(r.redirects_followed, 1, "the redirect was followed");
        assert_eq!(
            other.lock().unwrap().len(),
            1,
            "the other host was asked once"
        );
        let got = other.lock().unwrap()[0].clone();
        assert!(
            got.starts_with("GET /landed "),
            "expected for the page the redirect named"
        );
        for secret in ["test-token", "cHJveHk=", "session=secret", "fresh=1"] {
            assert!(
                !got.contains(secret),
                "expected not {secret} did not travel (carry cookies {})",
                if cookies { "on" } else { "off" }
            );
        }
    }
}

#[test]
fn a_redirect_within_the_same_host_keeps_the_credentials_and_carries_cookies_when_asked() {
    let _guard = guard();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let answering = Arc::clone(&seen);
    let a = serve(Arc::clone(&seen), move || {
        if answering.lock().unwrap().len() == 1 {
            "HTTP/1.1 302 Found\r\nLocation: /next\r\nSet-Cookie: fresh=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        } else {
            OK.to_string()
        }
    })
    .unwrap();
    let mut o = Options::default();
    o.follow_redirects = true;
    o.cookies_in_redirects = true;
    HttpClient::default().send(
        &HttpService::new("127.0.0.1".to_string(), a.port, false),
        &request(&format!("127.0.0.1:{}", a.port), CREDENTIALS),
        &o,
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "two requests to the one host"
    );
    let second = seen.lock().unwrap()[1].clone();
    assert!(
        second.starts_with("GET /next "),
        "expected the second is the redirect's"
    );
    for kept in ["test-token", "cHJveHk=", "session=secret", "fresh=1"] {
        assert!(second.contains(kept), "expected {kept} is still sent");
    }
}

#[test]
fn same_host_port_and_scheme_is_the_only_same_origin() {
    let _guard = guard();
    let a = HttpService::new("a.test".to_string(), 443, true);
    assert!(
        HttpClient::same_origin(&a, &HttpService::new("A.TEST".to_string(), 443, true)),
        "expected case of the name aside"
    );
    assert!(
        !HttpClient::same_origin(&a, &HttpService::new("b.test".to_string(), 443, true)),
        "expected not another host"
    );
    assert!(
        !HttpClient::same_origin(&a, &HttpService::new("a.test".to_string(), 8443, true)),
        "expected not another port"
    );
    assert!(
        !HttpClient::same_origin(&a, &HttpService::new("a.test".to_string(), 443, false)),
        "expected not another scheme"
    );
}

#[test]
fn an_endless_chunk_size_line_is_refused_once_it_passes_the_limit_not_read_until_memory_runs_out() {
    let _guard = guard();
    struct Endless {
        served: usize,
    }
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.served += 1;
            buf[0] = b'a';
            Ok(1)
        }
    }
    let mut endless = Endless { served: 0 };
    match http_client::read_chunk_line(&mut endless) {
        Ok(_) => panic!("expected an endless line was accepted"),
        Err(_) => assert!(
            endless.served <= http_client::CHUNK_LINE_LIMIT + 1,
            "expected stopped at the limit, read {}",
            endless.served
        ),
    }
    let mut ordinary = Cursor::new(b"1a;name=value\r\n".to_vec());
    assert_eq!(
        http_client::read_chunk_line(&mut ordinary)
            .unwrap()
            .as_deref(),
        Some("1a;name=value\r"),
        "an ordinary line with an extension is read"
    );
}

#[test]
fn a_web_socket_frame_that_declares_a_huge_length_is_refused_before_room_is_made_for_it() {
    let _guard = guard();
    let head = [0x82, 127, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xf0];
    let refused = WebSocketFrame::read(&mut Cursor::new(head))
        .err()
        .map(|e| e.to_string());
    assert!(refused.is_some(), "refused: expected a value but was null");
    assert!(
        refused.as_ref().unwrap().contains("frame too large"),
        "expected as too large"
    );
    // One byte over the limit goes the same way; an ordinary frame is still read.
    let over = MAX_PAYLOAD + 1;
    let just_over = [
        0x82,
        127,
        0,
        0,
        0,
        0,
        (over >> 24) as u8,
        (over >> 16) as u8,
        (over >> 8) as u8,
        over as u8,
    ];
    let thrown = WebSocketFrame::read(&mut Cursor::new(just_over)).is_err();
    assert!(thrown, "expected one byte over is refused");
    let f = WebSocketFrame::read(&mut Cursor::new([0x81, 2, b'h', b'i']))
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&f.payload),
        "hi",
        "a small frame is read as before"
    );
}

#[test]
fn a_body_that_unpacks_past_the_limit_is_left_as_it_was_received() {
    let _guard = guard();
    let was = http_client::unpack_limit_bytes();
    let _restore = Restore::new(move || http_client::set_unpack_limit_bytes(was));
    http_client::set_unpack_limit_bytes(1 << 20);
    for megabytes in [8usize, 0] {
        // 8 MB of noughts, then half a megabyte.
        let plain = vec![
            0u8;
            if megabytes == 0 {
                1 << 19
            } else {
                megabytes << 20
            }
        ];
        let mut z = Vec::new();
        {
            let mut g = GzEncoder::new(&mut z, Compression::default());
            g.write_all(&plain).unwrap();
            g.finish().unwrap();
        }
        let body = z;
        let mut m = HttpMessage::new(bytes::bytes(Some(&format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ))));
        m.set_body(&body);
        http_client::unpack(&mut m);
        if megabytes > 0 {
            assert_eq!(
                m.header("Content-Encoding").as_deref(),
                Some("gzip"),
                "still marked as encoded"
            );
            assert_eq!(
                m.body().len(),
                body.len(),
                "and the body is the one received"
            );
        } else {
            assert!(
                m.header("Content-Encoding").is_none(),
                "one inside the limit is unpacked: expected null"
            );
            assert_eq!(m.body().len(), 1 << 19, "to its full length");
        }
    }
}

// Note: Java's ProxyProvider is a functional interface, so the test can pass a lambda;
// a Rust trait needs a type, and this is that type.
struct FixedProxy(UpstreamProxy);

impl http_client::ProxyProvider for FixedProxy {
    fn proxy_for(&self, _svc: &HttpService) -> Option<UpstreamProxy> {
        Some(self.0.clone())
    }
}

#[test]
fn a_host_the_settings_send_through_an_upstream_proxy_is_not_reached_past_it_over_http2() {
    let _guard = guard();
    let at_proxy = Arc::new(Mutex::new(Vec::new()));
    let restore_proxy = Restore::new(|| http_client::set_proxy_provider(None));
    {
        let p = serve(Arc::clone(&at_proxy), || {
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        })
        .unwrap();
        let mut up = UpstreamProxy::new();
        up.host = Some("127.0.0.1".to_string());
        up.port = p.port;
        http_client::set_proxy_provider(Some(Arc::new(FixedProxy(up))));
        // A name that resolves nowhere.
        let target = HttpService::new("h2.invalid".to_string(), 443, true);
        assert!(
            HttpClient::rerouted(&target),
            "expected the host is one the settings route"
        );
        let mut o = Options::default();
        o.mode = HttpMode::Http2;
        o.connect_timeout_ms = 3000;
        o.read_timeout_ms = 3000;
        let r = HttpClient::default().send(&target, &request("h2.invalid", ""), &o);
        assert_eq!(at_proxy.lock().unwrap().len(), 1, "the proxy was asked");
        assert!(
            at_proxy.lock().unwrap()[0].starts_with("CONNECT h2.invalid:443 "),
            "expected for a tunnel to the host"
        );
        assert!(
            r.note.contains("HTTP/1"),
            "expected and the result says HTTP/1 was used"
        );
    }
    drop(restore_proxy);
    assert!(
        !HttpClient::rerouted(&HttpService::new("h2.invalid".to_string(), 443, true)),
        "expected not with no proxy set the host is not routed"
    );
}

#[test]
fn a_response_body_past_the_limit_is_cut_there_and_the_caller_told() {
    let _guard = guard();
    let was = http_client::body_limit_bytes();
    let _restore = Restore::new(move || http_client::set_body_limit_bytes(was));
    http_client::set_body_limit_bytes(1 << 20);
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port() as i32;
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = server.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            if s.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", 8 << 20).as_bytes(),
            )
            .is_err()
            {
                return;
            }
            let zero = [0u8; 65536];
            for _ in 0..128 {
                if s.write_all(&zero).is_err() {
                    return;
                }
            }
        }
    });
    let r = HttpClient::default().send(
        &HttpService::new("127.0.0.1".to_string(), port, false),
        &request("127.0.0.1", ""),
        &Options::default(),
    );
    assert!(
        r.response.is_some(),
        "a response came back: expected a value but was null"
    );
    assert_eq!(
        r.response.as_ref().unwrap().body().len(),
        1 << 20,
        "with the body cut at the limit"
    );
    assert!(
        r.note.contains("only the first"),
        "expected and a note saying so"
    );
}

#[test]
fn a_capped_buffer_keeps_what_fits_and_then_refuses() {
    let _guard = guard();
    let mut b = CappedBody::new(10);
    b.write(&[0u8; 6]).unwrap();
    let refused = b.write(&[0u8; 6]).is_err();
    assert!(refused, "expected the write past the limit is refused");
    assert_eq!(b.size(), 10, "and what fitted is kept");
}

#[test]
fn a_project_record_that_unpacks_past_the_limit_is_refused_not_unpacked() {
    let _guard = guard();
    let was = project_store::UNPACK_LIMIT.load(Ordering::SeqCst);
    let _restore = Restore::new(move || project_store::UNPACK_LIMIT.store(was, Ordering::SeqCst));
    project_store::UNPACK_LIMIT.store(1 << 20, Ordering::SeqCst);
    let mut d = ZlibEncoder::new(Vec::new(), Compression::new(9));
    d.write_all(&vec![0u8; 8 << 20]).unwrap();
    let z = d.finish().unwrap();
    let refused = project_store::inflate(&z).is_err();
    assert!(
        refused,
        "expected an 8 MB record is refused with a 1 MB limit"
    );
}

#[test]
fn a_scope_pattern_that_would_run_for_ever_gives_up_and_counts_as_not_matching() {
    let _guard = guard();
    let sc = Scope::new();
    sc.include()
        .write()
        .unwrap()
        .push(Rule::of("", "", "", "(.*a){20}b"));
    let t0 = std::time::Instant::now();
    let in_scope = sc.is_in_scope(
        Some(&HttpService::new("x.test".to_string(), 80, false)),
        Some(&format!("/{}", "a".repeat(40))),
    );
    let ms = t0.elapsed().as_millis();
    assert!(!in_scope, "expected not the address is not in scope");
    assert!(ms < 3000, "expected and the check ended quickly ({ms} ms)");
    let plain = Scope::new();
    plain
        .include()
        .write()
        .unwrap()
        .push(Rule::of("", "", "", "^/aa+b$"));
    assert!(
        plain.is_in_scope(
            Some(&HttpService::new("x.test".to_string(), 80, false)),
            Some("/aab")
        ),
        "expected an ordinary pattern still matches"
    );
}

#[test]
fn one_site_cannot_set_cookies_for_another_or_for_every_site() {
    let _guard = guard();
    let mut jar = CookieJar::new();
    jar.update_from(
        Some(&HttpService::new("attacker.test".to_string(), 80, false)),
        Some(&HttpMessage::new(bytes::bytes(Some(
            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=PLANTED; Domain=victim.test; Path=/\r\nSet-Cookie: all=EVERYWHERE; Domain=; Path=/\r\nSet-Cookie: tld=X; Domain=test\r\nContent-Length: 0\r\n\r\n",
        )))),
    );
    let req = request("victim.test", "");
    assert!(
        jar.header_for(
            &HttpService::new("victim.test".to_string(), 80, false),
            Some(&req),
            None,
        )
        .is_none(),
        "nothing is sent to victim.test: expected null"
    );
    assert_eq!(
        jar.header_for(
            &HttpService::new("attacker.test".to_string(), 80, false),
            Some(&request("attacker.test", "")),
            None,
        )
        .as_deref(),
        Some("all=EVERYWHERE"),
        "the empty Domain cookie stays with the host that set it"
    );
    jar.update_from(
        Some(&HttpService::new("www.example.test".to_string(), 80, false)),
        Some(&HttpMessage::new(bytes::bytes(Some(
            "HTTP/1.1 200 OK\r\nSet-Cookie: s=1; Domain=.example.test\r\nContent-Length: 0\r\n\r\n",
        )))),
    );
    assert_eq!(
        jar.header_for(
            &HttpService::new("api.example.test".to_string(), 80, false),
            Some(&request("api.example.test", "")),
            None,
        )
        .as_deref(),
        Some("s=1"),
        "a parent domain of the host is still allowed"
    );
}
