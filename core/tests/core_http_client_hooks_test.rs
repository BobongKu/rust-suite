//! The two optional hooks a caller can give a send: how the request bytes are written, and when
//! the send may start.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_client::{HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::request_writer::RequestWriter;
use rustsuite_core::core::start_gate::StartGate;

/// Answers each request with a 200, or a 302 to /next for a path of /redirect; records what it read.
struct Server {
    port: u16,
    done: Arc<AtomicBool>,
    connections: Arc<AtomicI32>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn new() -> Server {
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
                        let reqs = Arc::clone(&r);
                        std::thread::spawn(move || serve(stream, reqs));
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

    fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn request(&self, i: usize) -> String {
        self.requests
            .lock()
            .unwrap()
            .get(i)
            .cloned()
            .unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

fn serve(mut stream: std::net::TcpStream, requests: Arc<Mutex<Vec<String>>>) {
    let mut got: Vec<u8> = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match stream.read(&mut b) {
            Ok(0) => return,
            Ok(_) => {
                got.push(b[0]);
                if got.ends_with(b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&got).to_string();
                    let reply: &[u8] = if head.starts_with("GET /redirect") {
                        b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    requests.lock().unwrap().push(head);
                    let mut out = match stream.try_clone() {
                        Ok(out) => out,
                        Err(_) => return,
                    };
                    let _ = out.write_all(reply);
                    let _ = out.flush();
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

fn get(path: &str) -> HttpMessage {
    HttpMessage::new(bytes::bytes(Some(&format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    ))))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

/// Records what it was given, then writes all but the last byte, flushes, and writes the last.
struct SplitWriter {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    writes: Arc<AtomicI32>,
}

impl RequestWriter for SplitWriter {
    fn write(&self, out: &mut dyn Write, request: &[u8]) -> io::Result<()> {
        self.seen.lock().unwrap().push(request.to_vec());
        out.write_all(&request[..request.len() - 1])?;
        out.flush()?;
        out.write_all(&request[request.len() - 1..])?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Counts its writes and passes them straight through.
struct CountingWriter {
    calls: Arc<AtomicI32>,
}

impl RequestWriter for CountingWriter {
    fn write(&self, out: &mut dyn Write, request: &[u8]) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        out.write_all(request)
    }
}

/// Notes how many waits it was asked for, and how many connections there were at that moment.
struct CountingGate {
    waits: Arc<AtomicI32>,
    connections: Arc<AtomicI32>,
    connections_at_gate: Arc<AtomicI32>,
}

impl StartGate for CountingGate {
    fn r#await(&self) -> io::Result<()> {
        self.waits.fetch_add(1, Ordering::SeqCst);
        self.connections_at_gate
            .store(self.connections.load(Ordering::SeqCst), Ordering::SeqCst);
        Ok(())
    }
}

/// Refuses to start, as an interrupted wait does.
struct CancelGate;

impl StartGate for CancelGate {
    fn r#await(&self) -> io::Result<()> {
        Err(io::Error::other("cancelled"))
    }
}

#[test]
fn without_hooks_a_send_behaves_as_before() {
    let s = Server::new();
    let r = HttpClient::default().send(&s.service(), &get("/"), &Options::default());
    assert!(
        r.ok() && r.response.as_ref().unwrap().status_code() == 200,
        "answered: {}",
        r.error
    );
    assert_eq!(s.request_count(), 1, "the server read one request");
}

#[test]
fn a_writer_is_given_the_whole_request_and_decides_how_the_bytes_go() {
    let s = Server::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let writes = Arc::new(AtomicI32::new(0));
    let mut opt = Options::default();
    opt.writer = Some(Arc::new(SplitWriter {
        seen: Arc::clone(&seen),
        writes: Arc::clone(&writes),
    }));
    let r = HttpClient::default().send(&s.service(), &get("/split"), &opt);
    assert!(
        r.ok() && r.response.as_ref().unwrap().status_code() == 200,
        "answered: {}",
        r.error
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "the writer was called once");
    assert_eq!(
        seen.lock().unwrap()[0],
        get("/split").raw(),
        "it got the whole request"
    );
    assert_eq!(
        s.request(0),
        text(&get("/split").raw()),
        "the server read every byte"
    );
}

#[test]
fn the_hooks_are_carried_into_a_redirect_s_send() {
    let s = Server::new();
    let calls = Arc::new(AtomicI32::new(0));
    let mut opt = Options::default();
    opt.follow_redirects = true;
    opt.writer = Some(Arc::new(CountingWriter {
        calls: Arc::clone(&calls),
    }));
    let r = HttpClient::default().send(&s.service(), &get("/redirect"), &opt);
    assert!(
        r.ok() && r.redirects_followed == 1,
        "the redirect was followed: {}",
        r.error
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the writer saw both exchanges");
}

#[test]
fn a_gate_is_awaited_once_before_anything_is_connected() {
    let s = Server::new();
    let waits = Arc::new(AtomicI32::new(0));
    let connections_at_gate = Arc::new(AtomicI32::new(-1));
    let mut opt = Options::default();
    opt.gate = Some(Arc::new(CountingGate {
        waits: Arc::clone(&waits),
        connections: Arc::clone(&s.connections),
        connections_at_gate: Arc::clone(&connections_at_gate),
    }));
    let r = HttpClient::default().send(&s.service(), &get("/"), &opt);
    assert!(r.ok(), "answered: {}", r.error);
    assert_eq!(waits.load(Ordering::SeqCst), 1, "awaited once");
    assert_eq!(
        connections_at_gate.load(Ordering::SeqCst),
        0,
        "nothing was connected yet"
    );
}

#[test]
fn a_gate_that_is_interrupted_ends_the_send_without_connecting() {
    let s = Server::new();
    let mut opt = Options::default();
    opt.gate = Some(Arc::new(CancelGate));
    let r = HttpClient::default().send(&s.service(), &get("/"), &opt);
    assert!(!r.ok(), "no response");
    assert!(r.error.contains("cancel"), "the error says so: {}", r.error);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(s.connection_count(), 0, "the server saw no connection");
    // Note: Java's checked InterruptedException also checks that the caller's thread was not
    // left interrupted; a Rust thread carries no such status, so there is nothing to clear.
}
