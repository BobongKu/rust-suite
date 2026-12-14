use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::discovery::content_discovery::{ContentDiscovery, Listener};
use rustsuite_core::discovery::wordlist::Wordlist;

#[test]
fn candidates_add_extensions_only_to_extensionless_words_and_dedupe() {
    let c = Wordlist::candidates(
        &[Some("admin"), Some("robots.txt"), Some("#comment"), Some("/api")],
        &["php", ".bak"],
    );
    assert!(c.contains(&"/admin".to_string()), "bare word");
    assert!(c.contains(&"/admin.php".to_string()), "word + ext");
    assert!(c.contains(&"/admin.bak".to_string()), "leading dot in ext handled");
    assert!(c.contains(&"/robots.txt".to_string()), "word with its own extension kept");
    assert!(
        !c.contains(&"/robots.txt.php".to_string()),
        "no extension added to a dotted word"
    );
    assert!(c.contains(&"/api".to_string()), "leading slash stripped then re-added");
    assert!(!c.contains(&"/#comment".to_string()), "comment skipped");
}

#[test]
fn the_hit_rule_accepts_everything_except_404_and_errors() {
    assert!(ContentDiscovery::is_hit(200), "200 is a hit");
    assert!(ContentDiscovery::is_hit(302), "302 is a hit");
    assert!(ContentDiscovery::is_hit(401), "401 is a hit");
    assert!(!ContentDiscovery::is_hit(404), "404 is not");
    assert!(!ContentDiscovery::is_hit(0), "error is not");
}

#[test]
fn a_live_run_finds_the_served_paths_and_skips_the_404s() {
    let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = server.local_addr().unwrap().port() as i32;
    server.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let _srv = thread::Builder::new()
        .name("disco-fake".to_string())
        .spawn(move || serve(server, stop_srv))
        .unwrap();

    let disco = ContentDiscovery::new(None); // null ctx: no store side effects
    let hits = Arc::new(Mutex::new(HashMap::<String, i32>::new()));
    let (done_tx, done_rx) = mpsc::channel::<()>();

    struct TestListener {
        hits: Arc<Mutex<HashMap<String, i32>>>,
        done: Mutex<Option<mpsc::Sender<()>>>,
    }
    impl Listener for TestListener {
        fn hit(&self, path: &str, status: i32, _length: i32) {
            self.hits.lock().unwrap().insert(path.to_string(), status);
        }
        fn progress(&self, _d: i32, _total: i32) {}
        fn finished(&self) {
            if let Some(tx) = self.done.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    }

    let paths = vec![
        "/admin".to_string(),
        "/robots.txt".to_string(),
        "/missing".to_string(),
        "/nope".to_string(),
        "/login".to_string(),
    ];
    disco.start(
        HttpService::new("127.0.0.1".to_string(), port, false),
        paths,
        3,
        0,
        Arc::new(TestListener {
            hits: Arc::clone(&hits),
            done: Mutex::new(Some(done_tx)),
        }),
    );
    assert!(
        done_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
        "run finished in time"
    );
    stop.store(true, Ordering::SeqCst);

    let hits = hits.lock().unwrap();
    assert!(hits.contains_key("/admin"), "/admin found");
    assert!(hits.contains_key("/login"), "/login found");
    assert!(hits.contains_key("/robots.txt"), "/robots.txt found");
    assert!(!hits.contains_key("/missing"), "/missing (404) not reported");
    assert!(!hits.contains_key("/nope"), "/nope (404) not reported");
}

// A tiny server: 200 for /admin, /login, /robots.txt; 404 for everything else.
fn serve(server: TcpListener, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        match server.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                thread::spawn(move || handle(stream));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return,
        }
    }
}

fn handle(mut s: TcpStream) {
    let mut head = String::new();
    let mut state = 0;
    let mut buf = [0u8; 1];
    while state < 4 {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let b = buf[0];
                head.push(b as char);
                if (state == 0 || state == 2) && b == 13 {
                    state += 1;
                } else if (state == 1 || state == 3) && b == 10 {
                    state += 1;
                } else {
                    state = 0;
                }
            }
        }
    }
    let first = head.split("\r\n").next().unwrap_or("");
    let parts: Vec<&str> = first.split(' ').collect();
    let path = if parts.len() >= 2 { parts[1] } else { "/" };
    let ok = path == "/admin" || path == "/login" || path == "/robots.txt";
    let body = if ok { "found" } else { "nope" };
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        if ok { "200 OK" } else { "404 Not Found" },
        body.len(),
        body
    );
    let _ = s.write_all(resp.as_bytes());
    let _ = s.flush();
}
