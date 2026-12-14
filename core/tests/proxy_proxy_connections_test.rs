use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::proxy::proxy_server::ProxyServer;
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

/// More than the old pool held, plus its listen backlog of 100.
const IDLE: usize = 520;

#[test]
fn hundreds_of_idle_connections_do_not_keep_a_new_request_waiting() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ca_dir = std::env::temp_dir().join(format!("opensuite-conn-ca-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ca_dir);
    fs::create_dir_all(&ca_dir).unwrap();

    let echo = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Ok((mut c, _)) = echo.accept() {
            let mut buf = [0u8; 1024];
            while let Ok(n) = c.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if c.write_all(&buf[..n]).is_err() || c.flush().is_err() {
                    break;
                }
            }
        }
    });

    let port = {
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        probe.local_addr().unwrap().port() as i32
    };
    let ctx = SuiteContext::new();
    let target = format!("127.0.0.1:{}", echo_port);
    TlsPassThrough::add(&ctx.settings(), &target);
    let server = ProxyServer::new(ctx.clone(), &ca_dir).unwrap();
    server.listeners().lock().unwrap()[0].lock().unwrap().port = port;
    server.start_all();

    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let mut held = Vec::with_capacity(IDLE);
    for i in 0..IDLE {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(s) => held.push(s),
            Err(e) => {
                drop(held);
                server.stop_all();
                ctx.settings().remove(TlsPassThrough::LIST_KEY);
                let _ = fs::remove_dir_all(&ca_dir);
                panic!("the proxy stopped taking connections after {}: {}", i, e);
            }
        }
    }

    let reply = (|| {
        let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(
            format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", target, target).as_bytes(),
        )
        .unwrap();
        c.flush().unwrap();
        match read_until_blank_line(&mut c) {
            Ok(r) => r,
            Err(_) => "(no answer in 5 s)".to_string(),
        }
    })();

    drop(held);
    server.stop_all();
    ctx.settings().remove(TlsPassThrough::LIST_KEY);
    let _ = fs::remove_dir_all(&ca_dir);

    assert!(
        reply.starts_with("HTTP/1.1 200"),
        "the new connection is answered: {}",
        reply.lines().next().unwrap_or("")
    );
}

fn read_until_blank_line(input: &mut dyn Read) -> std::io::Result<String> {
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
