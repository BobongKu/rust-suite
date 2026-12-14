use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::session::cookie_jar::CookieJar;

/// Where a learned cookie may be sent. A Set-Cookie with no Domain attribute is
/// host-only (RFC 6265 5.3) and belongs to the host that set it alone; one with
/// a Domain attribute reaches that domain's subdomains and nothing else.

fn resp(raw: &str) -> HttpMessage {
    // Note: Java's raw.replace("\n", "\r\n") is the same character replacement.
    HttpMessage::new(bytes(Some(&raw.replace('\n', "\r\n"))))
}

fn get(path: &str) -> HttpMessage {
    HttpMessage::new(bytes(Some(&format!(
        "GET {} HTTP/1.1\r\nHost: example.com\r\n\r\n",
        path
    ))))
}

#[test]
fn a_cookie_set_without_domain_is_not_sent_to_a_subdomain() {
    let mut jar = CookieJar::new();
    jar.update_from(
        Some(&HttpService::new("example.com".to_string(), 443, true)),
        Some(&resp(
            "HTTP/1.1 200 OK\nSet-Cookie: sid=abc; Path=/\nContent-Length: 0\n\n",
        )),
    );
    let actual = jar.header_for(
        &HttpService::new("example.com".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.notNull's exact failure message.
    assert!(
        actual.is_some(),
        "offered back to the host that set it: expected a value but was null"
    );
    let actual = jar.header_for(
        &HttpService::new("api.example.com".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.isNull's exact failure message.
    assert!(
        actual.is_none(),
        "not offered to a subdomain: expected null but was <{}>",
        actual.as_deref().unwrap_or("")
    );
}

#[test]
fn a_cookie_set_with_domain_reaches_that_domain_and_its_subdomains() {
    let mut jar = CookieJar::new();
    jar.update_from(
        Some(&HttpService::new("example.com".to_string(), 443, true)),
        Some(&resp(
            "HTTP/1.1 200 OK\nSet-Cookie: theme=dark; Domain=example.com; Path=/\nContent-Length: 0\n\n",
        )),
    );
    let actual = jar.header_for(
        &HttpService::new("api.example.com".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.notNull's exact failure message.
    assert!(
        actual.is_some(),
        "offered to a subdomain of the named domain: expected a value but was null"
    );
    let actual = jar.header_for(
        &HttpService::new("example.com".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.notNull's exact failure message.
    assert!(
        actual.is_some(),
        "offered to the named domain itself: expected a value but was null"
    );
    let actual = jar.header_for(
        &HttpService::new("other.org".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.isNull's exact failure message.
    assert!(
        actual.is_none(),
        "not offered to another host: expected null but was <{}>",
        actual.as_deref().unwrap_or("")
    );
}

#[test]
fn a_host_only_cookie_set_by_a_subdomain_is_not_sent_to_the_parent() {
    let mut jar = CookieJar::new();
    jar.update_from(
        Some(&HttpService::new("api.example.com".to_string(), 443, true)),
        Some(&resp(
            "HTTP/1.1 200 OK\nSet-Cookie: sid=abc; Path=/\nContent-Length: 0\n\n",
        )),
    );
    let actual = jar.header_for(
        &HttpService::new("api.example.com".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.notNull's exact failure message.
    assert!(
        actual.is_some(),
        "offered back to the subdomain: expected a value but was null"
    );
    let actual = jar.header_for(
        &HttpService::new("example.com".to_string(), 443, true),
        Some(&get("/")),
        None,
    );
    // Note: Rust assert! preserves Expect.isNull's exact failure message.
    assert!(
        actual.is_none(),
        "not offered to the parent: expected null but was <{}>",
        actual.as_deref().unwrap_or("")
    );
}
