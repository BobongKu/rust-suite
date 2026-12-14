//! The send options Repeater's settings drive: redirects, cookies, connection reuse, streaming.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_client::{self, HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;

/// A small server: each request is answered by `reply`, on a connection kept open between requests.
type Reply = Arc<dyn Fn(&str, &mut dyn Write) -> io::Result<()> + Send + Sync>;

struct Server {
    port: u16,
    done: Arc<AtomicBool>,
    connections: Arc<AtomicI32>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn new(reply: Reply) -> Server {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicI32::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (d, c, r) = (Arc::clone(&done), Arc::clone(&connections), Arc::clone(&requests));
        std::thread::spawn(move || {
            while !d.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // A listening socket that is polled without blocking hands its flag to what it
                        // accepts on this platform, so the connection is put back to blocking.
                        let _ = stream.set_nonblocking(false);
                        c.fetch_add(1, Ordering::SeqCst);
                        let reply = Arc::clone(&reply);
                        let reqs = Arc::clone(&r);
                        std::thread::spawn(move || serve(stream, reply, reqs));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            }
        });
        Server {
            port,
            done,
            connections,
            requests,
        }
    }

    fn service(&self) -> HttpService {
        HttpService::new("127.0.0.1".to_string(), self.port as i32, false)
    }

    fn connection_count(&self) -> i32 {
        self.connections.load(Ordering::SeqCst)
    }

    fn last_request(&self) -> String {
        self.requests.lock().unwrap().last().cloned().unwrap_or_default()
    }

    fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

/// The request head, up to and including the blank line; None at end of stream.
fn read_head(stream: &mut std::net::TcpStream) -> io::Result<Option<String>> {
    let mut b = [0u8; 1];
    let mut head: Vec<u8> = Vec::new();
    loop {
        match stream.read(&mut b) {
            Ok(0) => {
                return if head.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "cut short"))
                }
            }
            Ok(_) => {
                head.push(b[0]);
                if head.ends_with(b"\r\n\r\n") {
                    return Ok(Some(String::from_utf8_lossy(&head).to_string()));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn serve(mut stream: std::net::TcpStream, reply: Reply, requests: Arc<Mutex<Vec<String>>>) {
    loop {
        let head = match read_head(&mut stream) {
            Ok(Some(head)) => head,
            _ => return,
        };
        requests.lock().unwrap().push(head.clone());
        let mut out = match stream.try_clone() {
            Ok(out) => out,
            Err(_) => return,
        };
        // Note: Java throws from the reply to drop the connection after answering.
        if reply(&head, &mut out).is_err() {
            return;
        }
        let _ = out.flush();
    }
}

fn get(path: &str) -> HttpMessage {
    HttpMessage::new(
        bytes::bytes(Some(&format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        ))),
    )
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

#[test]
fn line_endings_are_made_crlf_in_the_headers_and_the_body_is_left_alone() {
    let out = HttpClient::normalise_line_endings(&bytes::bytes(Some(
        "POST / HTTP/1.1\nHost: a\r\nX: y\n\na\nb",
    )));
    let got = text(&out);
    assert_eq!(
        got,
        "POST / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\na\nb",
        "got {}",
        got.replace('\r', "<CR>").replace('\n', "<LF>")
    );
}

#[test]
fn a_redirect_s_cookies_are_carried_forward_over_the_request_s_own() {
    let resp = HttpMessage::new(bytes::bytes(Some(
        "HTTP/1.1 302 Found\r\nSet-Cookie: b=2; Path=/\r\nSet-Cookie: a=9\r\n\r\n",
    )));
    let got = http_client::merge_cookies(Some("a=1; c=3"), &resp);
    assert_eq!(got, "a=9; c=3; b=2", "got {got}");
}

#[test]
fn the_redirect_filter_decides_which_redirects_are_followed() {
    let far = Server::new(Arc::new(|_req: &str, out: &mut dyn Write| {
        out.write_all(OK.as_bytes())
    }));
    let far_port = far.port as i32;
    let near = Server::new(Arc::new(move |req: &str, out: &mut dyn Write| {
            if req.starts_with("GET /away") {
                out.write_all(
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{far_port}/\r\nContent-Length: 0\r\n\r\n"
                    )
                    .as_bytes(),
                )
            } else if req.starts_with("GET /here") {
                out.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /done\r\nSet-Cookie: sid=7\r\nContent-Length: 0\r\n\r\n",
                )
            } else {
                out.write_all(OK.as_bytes())
            }
    }));

    let mut opt = Options::default();
    opt.follow_redirects = true;
    opt.cookies_in_redirects = true;
    opt.redirect_filter = Some(Arc::new(|from: &HttpService, to: &HttpService| {
        from.port() == to.port()
    }));
    let away = HttpClient::default().send(&near.service(), &get("/away"), &opt);
    assert!(
        away.ok()
            && away.response.as_ref().unwrap().status_code() == 302
            && away.redirects_followed == 0,
        "the off-site redirect is not followed"
    );
    assert_eq!(far.request_count(), 0, "and the other server hears nothing");
    let here = HttpClient::default().send(&near.service(), &get("/here"), &opt);
    assert!(
        here.ok()
            && here.response.as_ref().unwrap().status_code() == 200
            && here.redirects_followed == 1,
        "the on-site redirect is followed"
    );
    let last = near.last_request();
    assert!(
        last.starts_with("GET /done") && last.contains("Cookie: sid=7"),
        "with the cookie it set: {last}"
    );
}

#[test]
fn a_redirect_to_a_query_alone_keeps_the_request_s_path() {
    let s = Server::new(Arc::new(|req: &str, out: &mut dyn Write| {
        if req.starts_with("GET /login ") {
            out.write_all(b"HTTP/1.1 302 Found\r\nLocation: ?step=2\r\nContent-Length: 0\r\n\r\n")
        } else {
            out.write_all(OK.as_bytes())
        }
    }));
    let mut opt = Options::default();
    opt.follow_redirects = true;
    let r = HttpClient::default().send(&s.service(), &get("/login"), &opt);
    assert!(
        r.ok() && r.redirects_followed == 1,
        "the redirect is followed: {}",
        r.error
    );
    let last = s.last_request();
    let first_line = last.split("\r\n").next().unwrap_or("");
    assert!(
        last.starts_with("GET /login?step=2 "),
        "to the same path with the new query: {first_line}"
    );
}

#[test]
fn connection_reuse_sends_a_second_request_down_the_first_connection() {
    let s = Server::new(Arc::new(|_req: &str, out: &mut dyn Write| {
        out.write_all(OK.as_bytes())
    }));
    let opt = Options::default();
    HttpClient::default().send(&s.service(), &get("/1"), &opt);
    HttpClient::default().send(&s.service(), &get("/2"), &opt);
    assert_eq!(
        s.connection_count(),
        2,
        "without reuse each send connects, got {}",
        s.connection_count()
    );
    let mut opt = Options::default();
    opt.keep_alive = true;
    let a = HttpClient::default().send(&s.service(), &get("/3"), &opt);
    let b = HttpClient::default().send(&s.service(), &get("/4"), &opt);
    assert!(
        a.ok()
            && b.ok()
            && text(&b.response.as_ref().unwrap().body()) == "ok",
        "both answered"
    );
    assert_eq!(
        s.connection_count(),
        3,
        "with reuse the two share one, got {}",
        s.connection_count()
    );
}

#[test]
fn a_kept_connection_the_server_has_dropped_is_replaced_not_reported() {
    let served = Arc::new(AtomicI32::new(0));
    let counter = Arc::clone(&served);
    let s = Server::new(Arc::new(move |_req: &str, out: &mut dyn Write| {
        out.write_all(OK.as_bytes())?;
        out.flush()?;
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            // drop the connection after the first reply
            return Err(io::Error::other("drop the connection after the first reply"));
        }
        Ok(())
    }));
    let mut opt = Options::default();
    opt.keep_alive = true;
    HttpClient::default().send(&s.service(), &get("/1"), &opt);
    std::thread::sleep(std::time::Duration::from_millis(150));
    let again = HttpClient::default().send(&s.service(), &get("/2"), &opt);
    assert!(again.ok(), "the second send succeeds: {}", again.error);
}

#[test]
fn a_streaming_response_is_returned_as_far_as_it_got_when_its_timeout_passes() {
    let s = Server::new(Arc::new(|_req: &str, out: &mut dyn Write| {
        out.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: one\n\n")?;
        out.flush()?;
        std::thread::sleep(std::time::Duration::from_millis(5000));
        Ok(())
    }));
    let mut opt = Options::default();
    opt.read_timeout_ms = 20_000;
    opt.stream_timeout_ms = 600;
    let t0 = std::time::Instant::now();
    let r = HttpClient::default().send(&s.service(), &get("/events"), &opt);
    let took = t0.elapsed().as_millis() as i64;
    assert!(
        r.ok() && text(&r.response.as_ref().unwrap().body()).contains("data: one"),
        "the part that arrived is kept: {}",
        r.error
    );
    assert!(
        (500..3000).contains(&took),
        "and it stopped at the timeout, took {took} ms"
    );
}

#[test]
fn the_time_to_the_first_byte_is_told_apart_from_the_time_to_the_whole_response() {
    let s = Server::new(Arc::new(|_req: &str, out: &mut dyn Write| {
        out.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")?;
        out.flush()?;
        std::thread::sleep(std::time::Duration::from_millis(400));
        out.write_all(b"body")?;
        out.flush()?;
        Ok(())
    }));
    let before = now_millis();
    let r = HttpClient::default().send(&s.service(), &get("/slow"), &Options::default());
    assert!(
        r.ok() && text(&r.response.as_ref().unwrap().body()) == "body",
        "the response arrives whole: {}",
        r.error
    );
    assert!(
        r.sent_at >= before && r.sent_at <= now_millis(),
        "the sending time is noted"
    );
    assert!(
        r.first_byte_millis >= 0 && r.first_byte_millis < 300,
        "the first byte came at once, after {} ms",
        r.first_byte_millis
    );
    assert!(
        r.millis >= 350,
        "and the whole took the server's pause, {} ms",
        r.millis
    );
}

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
