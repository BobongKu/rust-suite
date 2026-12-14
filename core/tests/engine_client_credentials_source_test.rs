use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;

use rustsuite_core::engine::client_credentials_source::ClientCredentialsSource;
use rustsuite_core::engine::token_source::{Token, TokenSource};

struct Endpoint {
    addr: SocketAddr,
    body: Arc<Mutex<String>>,
    auth: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
}

impl Endpoint {
    fn new(status: u16, answer: &str) -> Endpoint {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = Arc::new(Mutex::new(String::new()));
        let auth = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let answer = answer.to_string();
        let thread_body = Arc::clone(&body);
        let thread_auth = Arc::clone(&auth);
        let thread_stop = Arc::clone(&stop);
        thread::spawn(move || loop {
            if thread_stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if thread_stop.load(Ordering::SeqCst) {
                break;
            }
            handle(&mut stream, status, &answer, &thread_body, &thread_auth);
        });
        Endpoint {
            addr,
            body,
            auth,
            stop,
        }
    }

    fn url(&self) -> String {
        format!("http://{}/token", self.addr)
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

fn handle(
    stream: &mut TcpStream,
    status: u16,
    answer: &str,
    body: &Arc<Mutex<String>>,
    auth: &Arc<Mutex<Option<String>>>,
) {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        if find(&data, b"\r\n\r\n").is_some() {
            break;
        }
    }
    let header_end = find(&data, b"\r\n\r\n").map(|i| i + 4).unwrap_or(data.len());
    let headers = String::from_utf8_lossy(&data[..header_end]).to_string();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while data.len() < header_end + content_length {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let end = (header_end + content_length).min(data.len());
    *body.lock().unwrap() =
        String::from_utf8_lossy(&data[header_end..end]).to_string();
    *auth.lock().unwrap() = headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case("authorization") {
            Some(value.trim().to_string())
        } else {
            None
        }
    });
    let response = format!(
        "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        answer.as_bytes().len(),
        answer
    );
    let _ = stream.write_all(response.as_bytes());
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn failure(source: &ClientCredentialsSource) -> Option<String> {
    source.fetch().err().map(|e| e.to_string())
}

fn get(source: &ClientCredentialsSource) -> Token {
    source.fetch().unwrap()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[test]
fn fetch_returns_the_token_and_an_expiry_from_expires_in() {
    let e = Endpoint::new(200, "{\"access_token\":\"abc\",\"expires_in\":120}");
    let before = now();
    let t = get(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "secret".to_string(),
        Vec::new(),
    ));
    assert_eq!(t.value, "abc", "token value");
    assert!(
        (t.expires_at_millis - (before + 120_000)).abs() < 2_000,
        "expiry is about 120 s ahead"
    );
    e.stop();
}

#[test]
fn fetch_sends_grant_type_and_scope_and_leaves_scope_out_when_there_are_none() {
    let e = Endpoint::new(200, "{\"access_token\":\"abc\",\"expires_in\":120}");
    get(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "secret".to_string(),
        vec!["a".to_string(), "b".to_string()],
    ));
    assert!(
        e.body.lock().unwrap().contains("grant_type=client_credentials"),
        "grant type sent"
    );
    assert!(
        e.body.lock().unwrap().contains("scope=a+b"),
        "scopes joined by a space"
    );
    get(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "secret".to_string(),
        Vec::new(),
    ));
    assert!(
        !e.body.lock().unwrap().contains("scope"),
        "no scope parameter without scopes"
    );
    e.stop();
}

#[test]
fn fetch_defaults_the_expiry_to_300_s_when_expires_in_is_missing() {
    let e = Endpoint::new(200, "{\"access_token\":\"abc\"}");
    let before = now();
    let t = get(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "secret".to_string(),
        Vec::new(),
    ));
    assert!(
        (t.expires_at_millis - (before + 300_000)).abs() < 2_000,
        "expiry is about 300 s ahead"
    );
    e.stop();
}

#[test]
fn fetch_never_gives_a_lifetime_under_60_s() {
    let e = Endpoint::new(200, "{\"access_token\":\"abc\",\"expires_in\":0}");
    let before = now();
    let t = get(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "secret".to_string(),
        Vec::new(),
    ));
    assert!(
        t.expires_at_millis - before >= 59_000,
        "at least 60 s"
    );
    e.stop();
}

#[test]
fn fetch_fails_on_a_401_and_the_message_leaves_out_the_secret() {
    let e = Endpoint::new(401, "{\"error\":\"invalid_client\"}");
    let msg = failure(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "s3cr3t".to_string(),
        Vec::new(),
    ));
    let msg = msg.expect("fails");
    assert!(msg.contains("401"), "names the status");
    assert!(!msg.contains("s3cr3t"), "secret not shown");
    e.stop();
}

#[test]
fn fetch_fails_when_the_answer_has_no_access_token() {
    let e = Endpoint::new(200, "{\"token_type\":\"bearer\"}");
    let msg = failure(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "secret".to_string(),
        Vec::new(),
    ))
    .expect("fails");
    assert!(msg.contains("access_token"), "says what is missing");
    e.stop();
}

#[test]
fn the_id_and_secret_are_form_encoded_before_the_basic_header() {
    let e = Endpoint::new(200, "{\"access_token\":\"abc\",\"expires_in\":120}");
    get(&ClientCredentialsSource::new(
        e.url(),
        "my id".to_string(),
        "p+w&d".to_string(),
        Vec::new(),
    ));
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("my+id:p%2Bw%26d")
    );
    assert_eq!(
        e.auth.lock().unwrap().as_deref(),
        Some(expected.as_str()),
        "encoded"
    );
    e.stop();
}

#[test]
fn a_token_url_that_is_not_http_or_https_is_refused_with_no_secret_in_the_message() {
    for bad in [
        "file:///etc/passwd",
        "/token",
        "http://user:s3cr3t@ba d/",
        "ftp://x/t",
    ] {
        let msg = failure(&ClientCredentialsSource::new(
            bad.to_string(),
            "id".to_string(),
            "s3cr3t".to_string(),
            Vec::new(),
        ));
        assert!(msg.is_some(), "refused: {}", bad);
        assert!(
            !msg.unwrap().contains("s3cr3t"),
            "secret not shown for {}",
            bad
        );
    }
}

#[test]
fn an_answer_that_is_not_json_fails_with_a_plain_message() {
    let e = Endpoint::new(200, "<html>nope</html>");
    let msg = failure(&ClientCredentialsSource::new(
        e.url(),
        "id".to_string(),
        "s".to_string(),
        Vec::new(),
    ))
    .expect("fails");
    assert!(msg.contains("not JSON"), "not JSON");
    e.stop();
}
