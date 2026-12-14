//! Settings > Network as the HTTP client applies it.
//!
//! Note: NetworkConfig is exposed as a module of free functions.
//! functions rather than a type; the test calls them through the module.

use std::io::Read;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use rustsuite_core::core::http_client::{self, HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::network_config as net;
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::upstream_proxy::Type;

// Note: Java's Harness runs one test at a time; the settings this class reads are process-wide,
// so the cases take this lock rather than running beside each other.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn bind(s: &Arc<Settings>) {
    net::bind(Some(Arc::clone(s)));
}

fn test_settings() -> Settings {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    Settings::new()
}

fn response(head: &str, body: &str) -> HttpMessage {
    HttpMessage::new(
        format!("{head}\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).into_bytes(),
    )
}

#[test]
fn a_hostname_override_gives_the_address_and_keeps_the_name() {
    let _guard = guard();
    let rows = "true\tapp.test\t10.1.2.3\nfalse\toff.test\t10.9.9.9\ntrue\tbad.test\tnot-an-ip.example\n";
    assert_eq!(
        net::override_rows(rows, "APP.test").as_deref(),
        Some("10.1.2.3"),
        "matched whatever the case"
    );
    assert!(
        net::override_rows(rows, "off.test").is_none(),
        "a disabled row is ignored"
    );
    assert!(
        net::override_rows(rows, "bad.test").is_none(),
        "only a literal address is taken"
    );
    assert!(
        net::override_rows(rows, "other.test").is_none(),
        "no row, no override"
    );
    let s = Arc::new(test_settings());
    s.set(net::DNS_OVERRIDES, rows);
    bind(&s);
    let a = net::resolve("app.test").unwrap();
    assert_eq!(a.addr.to_string(), "10.1.2.3");
    assert_eq!(a.host, "app.test");
    s.remove(net::DNS_OVERRIDES);
    net::bind(None);
}

#[test]
fn the_preferred_address_family_comes_first_when_there_is_one() {
    let _guard = guard();
    let v4: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let v6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
    let both = vec![v6, v4];
    assert_eq!(net::prefer(&both, "ipv4"), Some(v4), "IPv4 preferred");
    assert_eq!(net::prefer(&both, "ipv6"), Some(v6), "IPv6 preferred");
    assert_eq!(
        net::prefer(&both, "system"),
        Some(v6),
        "the system's order otherwise"
    );
    assert_eq!(
        net::prefer(&[v6], "ipv4"),
        Some(v6),
        "none of the family: the first there is"
    );
}

#[test]
fn the_socks_proxy_is_used_unless_switched_off_or_the_host_bypasses_it() {
    let _guard = guard();
    let s = Arc::new(test_settings());
    bind(&s);
    s.set(net::SOCKS_HOST, "127.0.0.1");
    s.set(net::SOCKS_PORT, "9050");
    assert!(
        net::socks_for("a.test").is_none(),
        "off"
    );
    s.set_bool(net::SOCKS_ON, true);
    let p = net::socks_for("a.test").expect("on");
    assert_eq!(p.r#type, Some(Type::SOCKS));
    assert_eq!(p.port, 9050);
    s.set(net::SOCKS_BYPASS, "*.internal.test\nlocalhost\n");
    assert!(
        net::socks_for("db.internal.test").is_none()
            && net::socks_for("localhost").is_none(),
        "bypassed"
    );
    assert!(
        net::socks_for("a.test").is_some(),
        "others still go through it"
    );
    assert!(
        net::socks_login(Some("127.0.0.1")).is_none(),
        "no login without a username"
    );
    s.set(net::SOCKS_USER, "u");
    s.set(net::SOCKS_PASSWORD, "p");
    assert!(
        net::socks_login(Some("127.0.0.1")).is_some()
            && net::socks_login(Some("elsewhere.test")).is_none(),
        "the login goes to the configured proxy only"
    );
    for k in [
        net::SOCKS_HOST,
        net::SOCKS_PORT,
        net::SOCKS_ON,
        net::SOCKS_BYPASS,
        net::SOCKS_USER,
        net::SOCKS_PASSWORD,
    ] {
        s.remove(k);
    }
    net::bind(None);
}

#[test]
fn custom_protocols_and_ciphers_are_the_chosen_ones_that_the_runtime_supports() {
    let _guard = guard();
    let supported: Vec<String> = [
        "SSLv2Hello",
        "TLSv1.2",
        "TLSv1.3",
        "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let all = net::usable(&supported, None);
    assert!(
        all.len() == 2
            && net::has(&all, "TLSv1.2")
            && net::has(&all, "TLSv1.3"),
        "all usable ones"
    );
    let one = net::usable(&supported, Some("TLSv1.3, TLSv9"));
    assert!(
        one.len() == 1 && one[0] == "TLSv1.3",
        "only what is both chosen and supported"
    );
}

#[test]
fn a_client_certificate_row_is_picked_by_host_first_match_first() {
    let _guard = guard();
    let rows = "true\t*.corp.test\tPKCS12\ta\ts\ti\t\tRSA\t/x/one.p12\tpw\nfalse\t*\tPKCS12\ta\ts\ti\t\tRSA\t/x/off.p12\tpw\ntrue\t\tPKCS12\ta\ts\ti\t\tRSA\t/x/any.p12\tpw\n";
    assert_eq!(
        net::client_row(rows, "app.corp.test").unwrap()[8],
        "/x/one.p12",
        "the host's own row"
    );
    assert_eq!(
        net::client_row(rows, "other.test").unwrap()[8],
        "/x/any.p12",
        "a row with no host serves every host"
    );
    assert!(
        net::client_row("", "other.test").is_none(),
        "no rows"
    );
}

#[test]
fn a_redirect_is_followed_only_if_its_kind_is_allowed() {
    let _guard = guard();
    let s = Arc::new(test_settings());
    let keys = [
        "http.redirect.3xx",
        "http.redirect.anyLocation",
        "http.redirect.refreshHeader",
        "http.redirect.metaRefresh",
        "http.redirect.javascript",
    ];
    let found = response("HTTP/1.1 302 Found\r\nLocation: /next", "");
    let created = response("HTTP/1.1 201 Created\r\nLocation: /made", "");
    let header = response("HTTP/1.1 200 OK\r\nRefresh: 0; url=/by-header", "");
    let meta = response(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html",
        "<html><head><meta http-equiv=\"refresh\" content=\"0;URL='/by-meta?a=1&amp;b=2'\"></head></html>",
    );
    let script = response(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html",
        "<script>window.location.href = '/by-script';</script>",
    );
    let json = response(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json",
        "{\"x\":\"location = '/not-a-page'\"}",
    );
    bind(&s);
    assert_eq!(
        net::redirect_target(Some(&found)).as_deref(),
        Some("/next"),
        "3xx with Location, on by default"
    );
    assert!(
        net::redirect_target(Some(&created)).is_none(),
        "any status with Location, off by default"
    );
    assert_eq!(
        net::redirect_target(Some(&header)).as_deref(),
        Some("/by-header"),
        "Refresh header, on by default"
    );
    assert_eq!(
        net::redirect_target(Some(&meta)).as_deref(),
        Some("/by-meta?a=1&b=2"),
        "meta refresh, on by default"
    );
    assert!(
        net::redirect_target(Some(&script)).is_none(),
        "JavaScript-driven, off by default"
    );
    s.set_bool("http.redirect.javascript", true);
    s.set_bool("http.redirect.anyLocation", true);
    assert_eq!(
        net::redirect_target(Some(&script)).as_deref(),
        Some("/by-script"),
        "JavaScript-driven once allowed"
    );
    assert!(
        net::redirect_target(Some(&json)).is_none(),
        "but only in a page"
    );
    assert_eq!(
        net::redirect_target(Some(&created)).as_deref(),
        Some("/made"),
        "any status once allowed"
    );
    s.set_bool("http.redirect.3xx", false);
    s.set_bool("http.redirect.anyLocation", false);
    s.set_bool("http.redirect.refreshHeader", false);
    s.set_bool("http.redirect.metaRefresh", false);
    assert!(
        net::redirect_target(Some(&found)).is_none()
            && net::redirect_target(Some(&header)).is_none()
            && net::redirect_target(Some(&meta)).is_none(),
        "each kind can be switched off"
    );
    for k in keys {
        s.remove(k);
    }
    net::bind(None);
}

#[test]
fn a_100_continue_is_passed_over_for_the_response_that_follows_it() {
    let _guard = guard();
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut c, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
            let _ = c.write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            );
            let _ = c.flush();
        }
    });
    let req = HttpMessage::new(
        b"POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\na".to_vec(),
    );
    let r = HttpClient::default().send(
        &HttpService::new("127.0.0.1".to_string(), port as i32, false),
        &req,
        &Options::default(),
    );
    assert!(
        r.ok() && r.response.as_ref().unwrap().status_code() == 200,
        "the real response: {}",
        r.error
    );
    assert!(
        r.interim
            .as_ref()
            .is_some_and(|i| i.starts_with(b"HTTP/1.1 100")),
        "and the interim one is kept beside it"
    );
}

#[test]
fn verification_is_off_unless_asked_for_and_then_uses_a_checking_context() {
    let _guard = guard();
    let s = Arc::new(test_settings());
    bind(&s);
    assert!(
        !net::verifies() && !net::special("a.test"),
        "off by default, as the reference"
    );
    let open = net::context("a.test", &[]).unwrap();
    s.set_bool(net::TLS_VERIFY, true);
    let checking = net::context("a.test", &[]).unwrap();
    assert!(
        net::verifies() && net::special("a.test"),
        "a context of its own when verifying"
    );
    assert!(
        !Arc::ptr_eq(&checking, &open),
        "a context of its own when verifying"
    );
    s.remove(net::TLS_VERIFY);
    net::bind(None);
}

#[test]
fn a_streaming_response_loses_its_chunk_sizes_unless_asked_to_keep_them() {
    let _guard = guard();
    let wire = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n";
    let s = Arc::new(test_settings());
    bind(&s);
    let mut framed = [false; 2];
    let stripped = http_client::read_response(
        &mut std::io::Cursor::new(wire.as_bytes()),
        "GET",
        None,
        -1,
        Some(&mut framed),
        true,
    )
    .unwrap();
    let plain = HttpMessage::new(stripped);
    assert_eq!(plain.body_text(), "helloabc", "sizes gone");
    assert!(plain.header("Transfer-Encoding").is_none(), "no longer chunked");
    s.set_bool("http.streaming.stripChunked", false);
    let mut framed = [false; 2];
    let kept = http_client::read_response(
        &mut std::io::Cursor::new(wire.as_bytes()),
        "GET",
        None,
        -1,
        Some(&mut framed),
        true,
    )
    .unwrap();
    let framed_message = HttpMessage::new(kept);
    assert_eq!(
        framed_message.body_text(),
        "5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n",
        "as the server sent it"
    );
    assert_eq!(
        framed_message.header("Transfer-Encoding").as_deref(),
        Some("chunked"),
        "still chunked"
    );
    net::bind(Some(Arc::new(test_settings())));
}

#[test]
fn a_new_request_starts_on_http2_only_when_asked_over_tls_to_a_server_that_speaks_it() {
    let _guard = guard();
    assert_eq!(
        net::default_mode_for(true, true, true),
        HttpMode::Http2,
        "all three"
    );
    assert_eq!(
        net::default_mode_for(false, true, true),
        HttpMode::Http1,
        "setting off"
    );
    assert_eq!(
        net::default_mode_for(true, false, true),
        HttpMode::Http1,
        "plain HTTP"
    );
    assert_eq!(
        net::default_mode_for(true, true, false),
        HttpMode::Http1,
        "server is HTTP/1 only"
    );
}

#[test]
fn the_server_is_asked_once_and_the_answer_kept() {
    let _guard = guard();
    let asked = Arc::new(AtomicI32::new(0));
    let counter = Arc::clone(&asked);
    net::set_http2_probe(Some(Arc::new(move |svc: &HttpService| {
        counter.fetch_add(1, Ordering::SeqCst);
        svc.host() == "h2.test"
    })));
    let two = HttpService::new("h2.test".to_string(), 443, true);
    let one = HttpService::new("h1.test".to_string(), 443, true);
    assert!(
        net::speaks_http2(Some(&two)) && net::speaks_http2(Some(&two)),
        "speaks it"
    );
    assert!(
        !net::speaks_http2(Some(&one)),
        "does not"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2, "one handshake a server");
    assert!(
        !net::speaks_http2(Some(&HttpService::new(
            "h2.test".to_string(),
            80,
            false
        ))),
        "plain HTTP is never asked"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2, "still two");
    net::set_http2_probe(None);
}
