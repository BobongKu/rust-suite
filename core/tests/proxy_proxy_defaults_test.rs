use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;

use rustsuite_core::core::bytes;
use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::proxy::local_addresses::LocalAddresses;
use rustsuite_core::proxy::proxy_listener::{Bind, ProxyListener};
use rustsuite_core::proxy::proxy_server::ProxyServer;

// Note: Java's Harness runs sequentially; tests mutating opensuite.port serialize on this lock.
static PORT_ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn a_new_listener_is_on_port_8080_and_set_to_run() {
    let l = ProxyListener::new();
    assert_eq!(l.port, 8080, "default listener port");
    assert!(l.running, "listener enabled by default");
}

#[test]
fn the_startup_listener_uses_8080_when_no_port_is_configured() {
    let _g = PORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("opensuite.port");
    assert_eq!(ProxyServer::default_port(), 8080, "startup port");
}

#[test]
fn the_opensuite_port_property_overrides_the_default() {
    let _g = PORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("opensuite.port", "9090");
    let p = ProxyServer::default_port();
    std::env::remove_var("opensuite.port");
    assert_eq!(p, 9090, "startup port");
}

#[test]
fn an_invalid_opensuite_port_falls_back_to_8080() {
    let _g = PORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("opensuite.port", "not-a-port");
    let p = ProxyServer::default_port();
    std::env::remove_var("opensuite.port");
    assert_eq!(p, 8080, "startup port");
}

#[test]
fn the_status_line_names_the_address_and_port_that_is_listening() {
    let l = ProxyListener::new();
    assert_eq!(
        ProxyServer::summary(&[l]),
        "listening on 127.0.0.1:8080",
        "status line"
    );
}

#[test]
fn the_status_line_lists_every_running_listener_and_skips_stopped_ones() {
    let a = ProxyListener::new_with_port(8080);
    let mut b = ProxyListener::new_with_port(8081);
    b.bind = Bind::All;
    let mut c = ProxyListener::new_with_port(9000);
    c.running = false;
    assert_eq!(
        ProxyServer::summary(&[a, b, c]),
        "listening on 127.0.0.1:8080, 0.0.0.0:8081",
        "status line"
    );
}

#[test]
fn a_listener_names_the_address_it_is_bound_to() {
    let mut l = ProxyListener::new_with_port(8081);
    assert_eq!(l.interface_label(), "127.0.0.1:8081", "loopback is the default");

    l.bind = Bind::All;
    assert_eq!(l.interface_label(), "0.0.0.0:8081", "all interfaces");

    l.bind = Bind::Specific;
    l.bind_address = "192.168.21.227".to_string();
    assert_eq!(l.interface_label(), "192.168.21.227:8081", "a specific address");

    // A specific bind with nothing chosen must not produce "null:8081".
    l.bind_address = String::new();
    assert_eq!(l.interface_label(), "0.0.0.0:8081", "a specific bind with no address");
}

#[test]
fn an_edit_is_only_kept_when_the_dialog_is_accepted() {
    let original = ProxyListener::new_with_port(8080);
    let mut working = original.copy();
    working.port = 9999;
    working.bind = Bind::All;
    assert_eq!(original.port, 8080, "the original port is untouched");
    assert!(
        original.bind == Bind::Loopback,
        "the original bind mode is untouched"
    );
}

#[test]
fn the_machine_offers_at_least_loopback_to_bind_to() {
    let all = LocalAddresses::all();
    assert!(all.contains(&"127.0.0.1".to_string()), "loopback is always offered");
    assert!(
        all.iter().position(|a| a == "127.0.0.1").is_some(),
        "loopback is in the list"
    );
}

#[test]
fn tidying_new_lines_leaves_one_blank_line_before_the_body() {
    let messy = bytes::bytes(Some("POST /x HTTP/1.1\r\nHost: h\r\n\r\na=1\r\n\r\n\r\n"));
    let tidy = bytes::str(Some(&ProxyServer::tidy_trailing_newlines(&messy)));
    assert_eq!(
        tidy,
        "POST /x HTTP/1.1\r\nHost: h\r\n\r\na=1",
        "trailing new lines removed"
    );

    let no_body = bytes::bytes(Some("GET / HTTP/1.1\r\nHost: h\r\n\r\n"));
    assert_eq!(
        bytes::str(Some(&ProxyServer::tidy_trailing_newlines(&no_body))),
        "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        "a body-less request keeps its separator"
    );

    let headers_only = bytes::bytes(Some("not a message"));
    assert_eq!(
        ProxyServer::tidy_trailing_newlines(&headers_only).len(),
        headers_only.len(),
        "something with no header separator is left alone"
    );
}

#[test]
fn the_status_line_says_plainly_when_nothing_is_listening() {
    let mut l = ProxyListener::new();
    l.running = false;
    assert_eq!(
        ProxyServer::summary(&[l]),
        "no proxy listeners are running - add one on the options tab",
        "status line"
    );
    assert_eq!(
        ProxyServer::summary(&[]),
        "no proxy listeners are running - add one on the options tab",
        "status line"
    );
}

#[test]
fn public_ca_pem_and_bundle_files_and_http_cert_endpoints_work_without_leaking_keys() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let dir = std::env::temp_dir().join(format!(
        "rustsuite-ca-pub-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let ctx = SuiteContext::new();
    let srv = ProxyServer::new(ctx, &dir).expect("proxy server init");

    // Public CA PEM and bundle files exist inside public/ and contain no private key
    let ca_pem_path = srv.ca().public_ca_pem_path();
    let ca_bundle_path = srv.ca().public_ca_bundle_path();
    assert!(ca_pem_path.exists(), "ca.pem should be exported");
    assert!(ca_bundle_path.exists(), "ca-bundle.pem should be exported");
    let pem = std::fs::read_to_string(&ca_pem_path).unwrap();
    let bundle = std::fs::read_to_string(&ca_bundle_path).unwrap();
    assert!(pem.contains("-----BEGIN CERTIFICATE-----"));
    assert!(!pem.contains("PRIVATE KEY"));
    assert!(bundle.contains(&pem));
    assert!(!bundle.contains("PRIVATE KEY"));
    #[cfg(target_os = "windows")]
    {
        let cert_count = bundle.matches("-----BEGIN CERTIFICATE-----").count();
        assert!(
            cert_count > 5,
            "Windows ca-bundle.pem must include OS Root/AuthRoot CAs alongside Rust Suite CA, found {}",
            cert_count
        );
    }

    // Pick an available ephemeral loopback port and test /cert/pem, /cert/bundle.pem, /cert/spki
    let free_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port() as i32
    };
    let mut cfg = ProxyListener::new();
    cfg.port = free_port;
    let handle = std::sync::Arc::new(std::sync::Mutex::new(cfg));
    srv.listeners().lock().unwrap().push(std::sync::Arc::clone(&handle));
    assert!(srv.start(&handle));
    let port = free_port;

    let fetch = |path: &str| -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            path, port
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };

    let r_pem = fetch("/cert/pem");
    assert!(r_pem.starts_with("HTTP/1.1 200 OK"), "{}", r_pem);
    assert!(r_pem.contains(&pem));

    let r_bundle = fetch("/cert/bundle.pem");
    assert!(r_bundle.starts_with("HTTP/1.1 200 OK"), "{}", r_bundle);
    assert!(r_bundle.contains(&pem));

    let r_spki = fetch("/cert/spki");
    assert!(r_spki.starts_with("HTTP/1.1 200 OK"), "{}", r_spki);
    let expected_spki = srv.ca().spki_fingerprint().unwrap();
    assert!(r_spki.ends_with(&expected_spki));

    srv.stop_all();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tls_passthrough_auto_add_skips_in_scope_targets_and_allows_out_of_scope() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    use rustsuite_core::core::scope::Rule as ScopeRule;
    use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let ctx = SuiteContext::new();
    ctx.settings().set(TlsPassThrough::AUTO_ADD_KEY, "true");
    ctx.scope()
        .include()
        .write()
        .unwrap()
        .push(ScopeRule::prefix("https://inscope.example.test", false).unwrap());

    let dir = std::env::temp_dir().join(format!(
        "rustsuite-autoadd-scope-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let srv = ProxyServer::new(ctx.clone(), &dir).expect("proxy server init");

    let free_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port() as i32
    };
    let mut cfg = ProxyListener::new();
    cfg.port = free_port;
    let handle = std::sync::Arc::new(std::sync::Mutex::new(cfg));
    srv.listeners().lock().unwrap().push(std::sync::Arc::clone(&handle));
    assert!(srv.start(&handle));

    // Trigger a failed TLS handshake after CONNECT (0x16 TLS record header followed by malformed record + close)
    let trigger_failed_tls = |host: &str| {
        let mut s = TcpStream::connect(("127.0.0.1", free_port as u16)).unwrap();
        let req = format!("CONNECT {}:443 HTTP/1.1\r\nHost: {}:443\r\n\r\n", host, host);
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.contains("200 Connection established"), "{}", resp);
        // Send TLS ClientHello record marker (0x16) with invalid handshake bytes, then close
        let _ = s.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        let _ = s.shutdown(std::net::Shutdown::Both);
        // Give the proxy handler thread a brief moment to process the TLS failure
        std::thread::sleep(std::time::Duration::from_millis(120));
    };

    trigger_failed_tls("inscope.example.test");
    trigger_failed_tls("outofscope.example.test");

    let entries = TlsPassThrough::entries(&ctx.settings());
    let proc_entries = srv.auto_tls_passthrough_entries();
    assert!(
        !entries.iter().any(|h| h == "inscope.example.test")
            && !proc_entries.iter().any(|(_, h)| h == "inscope.example.test"),
        "in-scope target must NEVER be silently auto-added (global or per-process): global={:?}, per_proc={:?}",
        entries,
        proc_entries
    );
    assert!(
        entries.iter().any(|h| h == "outofscope.example.test")
            || proc_entries.iter().any(|(_, h)| h == "outofscope.example.test"),
        "out-of-scope host should be isolated per-process (or global when unattributed) when auto-add is enabled: global={:?}, per_proc={:?}",
        entries,
        proc_entries
    );

    srv.stop_all();
    let _ = std::fs::remove_dir_all(&dir);
}
