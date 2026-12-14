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
fn a_server_that_drops_its_connection_without_a_close_frame_ends_the_relay_towards_the_browser() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let was_intercepting = INTERCEPTING.swap(false, Ordering::SeqCst);

    let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    thread::Builder::new()
        .name("ws-dropping-server".to_string())
        .spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let _ = read_until_blank_line(&mut s);
                let _ = s.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
                );
                let _ = s.write_all(&WebSocketFrame::encode(true, 1, Some(b"hi"), false));
                let _ = s.flush();
            }
        })
        .unwrap();

    let port = {
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        probe.local_addr().unwrap().port() as i32
    };
    let ca_dir = std::env::temp_dir().join(format!("ot-ws-close-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ca_dir);
    fs::create_dir_all(&ca_dir).unwrap();
    let ctx = SuiteContext::new();
    let server = ProxyServer::new(ctx, &ca_dir).unwrap();
    server.listeners().lock().unwrap()[0].lock().unwrap().port = port;
    server.start_all();

    let before = WebSocketConnection::live().len();
    let mut c = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let host = format!("127.0.0.1:{}", up_port);
    c.write_all(
        format!(
            "GET http://{}/ws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            host, host
        )
        .as_bytes(),
    )
    .unwrap();
    c.flush().unwrap();

    let head = read_until_blank_line(&mut c).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is relayed");
    let f = WebSocketFrame::read(&mut c).unwrap().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&f.payload),
        "hi",
        "the server's message arrives"
    );

    let mut one = [0u8; 1];
    let ended = match c.read(&mut one) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e)
            if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
        {
            false
        }
        Err(_) => true,
    };
    assert!(
        ended,
        "the browser's connection ends within 5 s of the server dropping"
    );
    drop(c);

    let end = Instant::now() + Duration::from_secs(3);
    while WebSocketConnection::live().len() > before && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
    let after = WebSocketConnection::live().len();

    server.stop_all();
    INTERCEPTING.store(was_intercepting, Ordering::SeqCst);
    let _ = fs::remove_dir_all(&ca_dir);

    assert_eq!(after, before, "the connection is no longer listed as live");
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
