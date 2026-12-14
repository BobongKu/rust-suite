use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::proxy::proxy_server::ProxyServer;
use rustsuite_core::proxy::web_socket_connection::{WebSocketConnection, INTERCEPTING};
use rustsuite_core::proxy::web_socket_frame::WebSocketFrame;

#[test]
fn a_relayed_web_socket_has_no_read_timeout_on_the_browser_s_side() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let was_intercepting = INTERCEPTING.swap(false, Ordering::SeqCst);
    let slow = std::env::var("opensuite.test.wsIdleSlow")
        .is_ok_and(|v| v.eq_ignore_ascii_case("true"));
    let push_after: u64 = if slow { 125_000 } else { 0 };

    let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    thread::Builder::new()
        .name("ws-feed-server".to_string())
        .spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let _ = read_until_blank_line(&mut s);
                let _ = s.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
                );
                let _ = s.flush();
                if push_after > 0 {
                    thread::sleep(Duration::from_millis(push_after));
                }
                let _ = s.write_all(&WebSocketFrame::encode(true, 1, Some(b"tick"), false));
                let _ = s.flush();
                thread::sleep(Duration::from_secs(10));
            }
        })
        .unwrap();

    let port = {
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        probe.local_addr().unwrap().port() as i32
    };
    let ca_dir = std::env::temp_dir().join(format!("ot-ws-idle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ca_dir);
    fs::create_dir_all(&ca_dir).unwrap();
    let server = ProxyServer::new(SuiteContext::new(), &ca_dir).unwrap();
    server.listeners().lock().unwrap()[0].lock().unwrap().port = port;
    server.start_all();

    let before = WebSocketConnection::live().len();
    let mut c = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(push_after + 10_000)))
        .unwrap();
    let host = format!("127.0.0.1:{}", up_port);
    c.write_all(
        format!(
            "GET http://{}/feed HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            host, host
        )
        .as_bytes(),
    )
    .unwrap();
    c.flush().unwrap();

    let head = read_until_blank_line(&mut c).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is relayed");

    if slow {
        let f = WebSocketFrame::read(&mut c).ok().flatten();
        drop(c);
        server.stop_all();
        INTERCEPTING.store(was_intercepting, Ordering::SeqCst);
        let _ = fs::remove_dir_all(&ca_dir);
        assert!(
            f.is_some(),
            "the server's message, pushed after 125 s of browser silence, arrives"
        );
        return;
    }

    let end = Instant::now() + Duration::from_secs(3);
    while WebSocketConnection::live().len() <= before && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
    let live = WebSocketConnection::live();
    assert!(live.len() > before, "the relay is live");
    let relay = live.last().unwrap();
    // Note: client_side_read_timeout() exposes TcpStream::read_timeout() without JVM reflection;
    // None corresponds to Java's Socket.getSoTimeout() == 0 (no timeout).
    let timeout = relay.client_side_read_timeout();
    drop(c);

    server.stop_all();
    INTERCEPTING.store(was_intercepting, Ordering::SeqCst);
    let _ = fs::remove_dir_all(&ca_dir);

    assert_eq!(
        timeout, None,
        "the browser's side of a live WebSocket has no read timeout (ms)"
    );
}

fn read_until_blank_line(input: &mut dyn Read) -> io::Result<String> {
    let mut sb = String::new();
    let mut one = [0u8; 1];
    while input.read(&mut one)? > 0 {
        sb.push(one[0] as char);
        if sb.ends_with("\r\n\r\n") {
            break;
        }
    }
    Ok(sb)
}
