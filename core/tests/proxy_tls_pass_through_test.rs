use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use rustsuite_core::core::bytes;
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::proxy::proxy_server::ProxyServer;
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

// Note: tests sharing process-global Settings serialize on this lock.
static TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn an_entry_covers_its_host_on_every_port_or_one_port_when_given() {
    assert!(
        TlsPassThrough::matches_one("api.example.com", "API.example.com", 443),
        "host, any case"
    );
    assert!(
        TlsPassThrough::matches_one("api.example.com", "api.example.com", 8443),
        "no port covers every port"
    );
    assert!(
        TlsPassThrough::matches_one("api.example.com:8443", "api.example.com", 8443),
        "matching port"
    );
    assert!(
        !TlsPassThrough::matches_one("api.example.com:8443", "api.example.com", 443),
        "other port"
    );
    assert!(
        !TlsPassThrough::matches_one("api.example.com", "xapi.example.com", 443),
        "no partial match"
    );
    assert!(
        !TlsPassThrough::matches_one("", "api.example.com", 443),
        "an empty entry covers nothing"
    );
}

#[test]
fn wildcards_cover_subdomains_and_star_dot_covers_the_bare_domain_too() {
    assert!(
        TlsPassThrough::matches_one("*.example.com", "a.b.example.com", 443),
        "nested subdomain"
    );
    assert!(
        TlsPassThrough::matches_one("*.example.com", "example.com", 443),
        "bare domain"
    );
    assert!(
        !TlsPassThrough::matches_one("*.example.com", "badexample.com", 443),
        "different domain"
    );
    assert!(
        TlsPassThrough::matches_one("cdn*.example.*", "cdn42.example.net", 443),
        "wildcards anywhere"
    );
    assert!(
        TlsPassThrough::matches_one("*", "anything.test", 1),
        "a lone star covers everything"
    );
}

#[test]
fn the_list_is_stored_in_settings_tidied_and_free_of_duplicates() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let s = Settings::new();
    s.remove(TlsPassThrough::LIST_KEY);
    assert!(TlsPassThrough::entries(&s).is_empty(), "empty by default");
    assert!(
        TlsPassThrough::add(&s, " https://Pinned.example.com:8443/path "),
        "added"
    );
    assert!(
        !TlsPassThrough::add(&s, "pinned.example.com:8443"),
        "duplicate ignored"
    );
    assert!(!TlsPassThrough::add(&s, "   "), "blank ignored");
    assert_eq!(
        TlsPassThrough::entries(&s),
        vec!["Pinned.example.com:8443".to_string()],
        "URL reduced to host and port"
    );
    assert!(
        TlsPassThrough::matches(&TlsPassThrough::entries(&s), "pinned.example.com", 8443),
        "list match"
    );
    assert!(
        !TlsPassThrough::matches(&TlsPassThrough::entries(&s), "other.example.com", 8443),
        "list miss"
    );
    s.remove(TlsPassThrough::LIST_KEY);
}

#[test]
fn a_passed_through_tunnel_is_relayed_untouched_and_kept_out_of_the_history() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ca_dir = std::env::temp_dir().join(format!("opensuite-pt-ca-{}", std::process::id()));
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

    let mut c = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", target, target).as_bytes())
        .unwrap();
    c.flush().unwrap();
    let reply = read_until_blank_line(&mut c).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "tunnel established");

    let sent = bytes::bytes(Some("\x01\x02not-tls\r\n\r\nraw bytes"));
    c.write_all(&sent).unwrap();
    c.flush().unwrap();
    let mut got = vec![0u8; sent.len()];
    c.read_exact(&mut got).unwrap();
    drop(c);

    server.stop_all();
    ctx.settings().remove(TlsPassThrough::LIST_KEY);
    let _ = fs::remove_dir_all(&ca_dir);

    assert_eq!(
        bytes::str(Some(&got)),
        bytes::str(Some(&sent)),
        "bytes relayed both ways unchanged"
    );
    assert_eq!(ctx.store().size(), 0, "nothing recorded in the history");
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
