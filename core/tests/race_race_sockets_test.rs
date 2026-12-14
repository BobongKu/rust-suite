use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_client::{HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::race::last_byte_release::LastByteRelease;
use rustsuite_core::race::outcome::Outcome;
use rustsuite_core::race::race_request::RaceRequest;
use rustsuite_core::race::race_runner::RaceRunner;
use rustsuite_core::race::sender;

/// Reads each request in two steps, as a server racing the client would: everything but its last byte,
/// then, after a pause, whether more has arrived. It then reads the rest and answers with the path.
struct Server {
    socket: TcpListener,
    #[allow(dead_code)]
    request_length: usize,
    extra_after_head: Arc<Mutex<Vec<String>>>,
    #[allow(dead_code)]
    connections: Arc<AtomicI32>,
    closed: Arc<AtomicBool>,
}

impl Server {
    fn new(request_length: usize, answer: bool) -> Server {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker_socket = socket.try_clone().unwrap();
        let extra_after_head = Arc::new(Mutex::new(Vec::new()));
        let worker_extra = Arc::clone(&extra_after_head);
        let connections = Arc::new(AtomicI32::new(0));
        let worker_connections = Arc::clone(&connections);
        let closed = Arc::new(AtomicBool::new(false));
        let worker_closed = Arc::clone(&closed);
        // Note: Rust threads do not keep the process alive after the test exits, as Java's
        // daemon threads do, so their join handles are deliberately detached.
        thread::spawn(move || {
            while !worker_closed.load(Ordering::SeqCst) {
                match worker_socket.accept() {
                    Ok((c, _)) => {
                        if worker_closed.load(Ordering::SeqCst) {
                            return;
                        }
                        worker_connections.fetch_add(1, Ordering::SeqCst);
                        let extra = Arc::clone(&worker_extra);
                        thread::spawn(move || Server::serve(c, answer, request_length, extra));
                    }
                    Err(_) => return,
                }
            }
        });
        Server {
            socket,
            request_length,
            extra_after_head,
            connections,
            closed,
        }
    }

    fn serve(
        mut c: TcpStream,
        answer: bool,
        request_length: usize,
        extra_after_head: Arc<Mutex<Vec<String>>>,
    ) {
        // Note: the daemon owns the copied request length and shared list instead of borrowing
        // the Server, whose close must not wait for a connection's 30-second sleep. The closure's
        // discarded result corresponds to Java's catch (Exception ignored).
        let _ = (|| -> io::Result<()> {
            let mut buf = vec![0u8; request_length];
            let mut got = 0;
            while got < request_length - 1 {
                let n = c.read(&mut buf[got..request_length - 1])?;
                if n == 0 {
                    return Ok(());
                }
                got += n;
            }
            thread::sleep(Duration::from_millis(250));
            // Note: Rust has no InputStream.available(). A nonblocking peek is the same check
            // for bytes already received; blocking mode is restored before reading the final byte.
            c.set_nonblocking(true)?;
            let mut one = [0u8; 1];
            let peeked = c.peek(&mut one);
            c.set_nonblocking(false)?;
            let arrived = match peeked {
                Ok(n) => n > 0,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
                Err(e) => return Err(e),
            };
            extra_after_head
                .lock()
                .unwrap()
                .push(if arrived { "arrived" } else { "held" }.to_string());
            while got < request_length {
                let n = c.read(&mut buf[got..request_length])?;
                if n == 0 {
                    return Ok(());
                }
                got += n;
            }
            if !answer {
                thread::sleep(Duration::from_millis(30_000));
                return Ok(());
            }
            let text = bytes::str(Some(&buf));
            let path = match text.split(' ').nth(1) {
                Some(path) => path,
                None => return Ok(()),
            };
            let body = format!("id{}", path);
            c.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )?;
            c.flush()?;
            Ok(())
        })();
    }

    fn service(&self) -> HttpService {
        HttpService::new(
            "127.0.0.1".to_string(),
            self.socket.local_addr().unwrap().port() as i32,
            false,
        )
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        // Note: closing a TcpListener does not wake accept on every platform; a loopback
        // connection wakes it so the accept thread observes closed and exits.
        if let Ok(addr) = self.socket.local_addr() {
            let _ = TcpStream::connect(addr);
        }
    }
}

fn requests(svc: &HttpService, n: usize) -> Vec<RaceRequest> {
    let mut list = Vec::new();
    for i in 0..n {
        let m = HttpMessage::new(bytes::bytes(Some(&format!(
            "GET /{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            i
        ))));
        list.push(RaceRequest {
            label: format!("tab {}", i + 1),
            service: HttpService::new(svc.host().to_string(), svc.port(), svc.secure()),
            request: m,
            options: Options::default(),
        });
    }
    list
}

#[test]
fn the_last_byte_of_every_request_is_held_until_the_slowest_request_is_ready_then_each_gets_its_own_answer(
) {
    let len = "GET /0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".len();
    let s = Server::new(len, true);
    // The third request is made late; the first two must be held in the meantime.
    let slow_third = |svc: &HttpService, req: &HttpMessage, opt: &Options| {
        if req.path() == "/2" {
            thread::sleep(Duration::from_millis(500));
        }
        HttpClient::default().send(svc, req, opt)
    };
    let rep = RaceRunner::new(
        Arc::new(slow_third),
        Arc::new(LastByteRelease),
        10_000,
        10_000,
    )
    .run(&requests(&s.service(), 3), 1, None);
    let r = &rep.rounds[0];
    assert!(
        r.outcomes.iter().all(Outcome::answered),
        "expected all answered: {:?}",
        r.outcomes
            .iter()
            .map(|o| o.label.as_str())
            .collect::<Vec<_>>()
    );
    for i in 0..3 {
        let response = r.outcomes[i]
            .result
            .as_ref()
            .unwrap()
            .response
            .as_ref()
            .unwrap();
        let body = response.body();
        let actual = bytes::str(Some(&body));
        let expected = format!("id/{}", i);
        assert!(
            actual == expected,
            "request {} got its own answer: expected <{}> but was <{}>",
            i,
            expected,
            actual
        );
    }
    assert!(!r.timed_out, "expected not no timeout");
    let extra_after_head = s.extra_after_head.lock().unwrap();
    let held = extra_after_head
        .iter()
        .filter(|status| status.as_str() == "held")
        .count();
    assert!(
        held >= 2,
        "expected the two early requests were still missing their last byte after a pause ([{}])",
        extra_after_head.join(", ")
    );
}

#[test]
fn a_refused_connection_fails_one_request_and_the_others_still_complete() {
    let len = "GET /0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".len();
    let s = Server::new(len, true);
    let mut rs = requests(&s.service(), 3);
    let dead = {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        tmp.local_addr().unwrap().port() as i32
    };
    rs[1] = RaceRequest {
        label: "dead".to_string(),
        service: HttpService::new("127.0.0.1".to_string(), dead, false),
        request: rs[1].request.copy(),
        options: Options::default(),
    };
    let rep = RaceRunner::new(sender::http(), Arc::new(LastByteRelease), 10_000, 10_000)
        .run(&rs, 1, None);
    let r = &rep.rounds[0];
    assert!(
        !r.outcomes[1].answered(),
        "expected not the dead one has no answer"
    );
    assert!(
        r.outcomes[0].answered() && r.outcomes[2].answered(),
        "expected the others answered"
    );
    assert!(
        !r.timed_out,
        "expected not they were not held until the limit"
    );
}

#[test]
fn a_server_that_never_answers_ends_at_the_read_limit_and_closes_its_sockets() {
    let len = "GET /0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".len();
    let s = Server::new(len, false);
    let mut rs = requests(&s.service(), 2);
    for q in &mut rs {
        q.options.read_timeout_ms = 600;
    }
    let rep = RaceRunner::new(sender::http(), Arc::new(LastByteRelease), 10_000, 10_000)
        .run(&rs, 1, None);
    let r = &rep.rounds[0];
    assert!(
        !r.outcomes.iter().any(Outcome::answered),
        "expected no answers"
    );
    let error = r.outcomes[0].error.as_deref().unwrap_or("null");
    assert!(
        error == "timeout",
        "reported as a timeout: expected <timeout> but was <{}>",
        error
    );
}
