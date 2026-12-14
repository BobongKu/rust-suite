//! Tests upstream-proxy routing: destination host matching, and that an HTTP
//! proxy rule makes the client open a CONNECT tunnel to the proxy (verified with
//! a local fake proxy, no external network).

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use rustsuite_core::core::http_client as http;
use rustsuite_core::core::http_client::{HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::upstream_proxy::{Type, UpstreamProxy};

/// Note: Java's ProxyProvider is a functional interface, so the test can pass a lambda;
/// a Rust trait needs a type, and this is that type.
struct FixedProxy(UpstreamProxy);

impl http::ProxyProvider for FixedProxy {
    fn proxy_for(&self, _svc: &HttpService) -> Option<UpstreamProxy> {
        Some(self.0.clone())
    }
}

fn read_head(input: &mut dyn Read) -> String {
    let mut sb = String::new();
    let mut state = 0;
    let mut one = [0u8; 1];
    while state < 4 {
        match input.read(&mut one) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let b = one[0];
        sb.push(b as char);
        if (state == 0 || state == 2) && b == 13 {
            state += 1;
        } else if (state == 1 || state == 3) && b == 10 {
            state += 1;
        } else {
            state = 0;
        }
    }
    sb
}

#[test]
fn destination_host_matching_honours_globs_and_the_enabled_flag() {
    let mut p = UpstreamProxy::new();
    p.host = Some("127.0.0.1".to_string());
    p.port = 8080;
    p.host_pattern = Some("*.example.com".to_string());
    assert!(
        p.matches(Some(&HttpService::new(
            "api.example.com".to_string(),
            443,
            true
        ))),
        "subdomain matches"
    );
    assert!(
        !p.matches(Some(&HttpService::new(
            "example.org".to_string(),
            443,
            true
        ))),
        "other host does not"
    );
    p.enabled = false;
    assert!(
        !p.matches(Some(&HttpService::new(
            "api.example.com".to_string(),
            443,
            true
        ))),
        "disabled never matches"
    );
}

#[test]
fn a_destination_of_star_matches_every_host() {
    let mut p = UpstreamProxy::new();
    p.host = Some("127.0.0.1".to_string());
    p.port = 8080;
    p.host_pattern = Some("*".to_string());
    assert!(
        p.matches(Some(&HttpService::new(
            "example.com".to_string(),
            443,
            true
        ))),
        "a bare domain matches *"
    );
    assert!(
        p.matches(Some(&HttpService::new(
            "api.example.com".to_string(),
            80,
            false
        ))),
        "another host matches *"
    );
    p.host_pattern = Some("**".to_string());
    assert!(
        p.matches(Some(&HttpService::new(
            "example.com".to_string(),
            443,
            true
        ))),
        "a run of stars matches everything"
    );
    p.host_pattern = Some("*example.com".to_string());
    assert!(
        p.matches(Some(&HttpService::new(
            "www.example.com".to_string(),
            443,
            true
        ))),
        "a leading star matches a host ending that way"
    );
}

#[test]
fn an_http_proxy_rule_routes_the_request_through_a_connect_tunnel() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let connect_line = Arc::new(Mutex::new(String::new()));
    let seen = Arc::clone(&connect_line);
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            // CONNECT target:80 ...
            *seen.lock().unwrap() = read_head(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
            let _ = s.flush();
            // the tunnelled GET
            read_head(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
            let _ = s.flush();
        }
    });

    let mut rule = UpstreamProxy::new();
    rule.r#type = Some(Type::HTTP);
    rule.host = Some("127.0.0.1".to_string());
    rule.port = proxy_port as i32;
    http::set_proxy_provider(Some(Arc::new(FixedProxy(rule))));
    let target = HttpService::new("target.test".to_string(), 80, false);
    let req = HttpMessage::new(b"GET / HTTP/1.1\r\nHost: target.test\r\n\r\n".to_vec());
    let r = HttpClient::default().send(&target, &req, &Options::default());
    assert!(r.ok(), "response received through the proxy: {}", r.error);
    assert_eq!(
        r.response.as_ref().unwrap().body_text(),
        "hi",
        "body came back through the tunnel"
    );
    assert!(
        connect_line
            .lock()
            .unwrap()
            .starts_with("CONNECT target.test:80"),
        "proxy saw a CONNECT to the target"
    );
    http::set_proxy_provider(None);
}
