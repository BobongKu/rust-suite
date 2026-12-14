//! Tests the session-handling engine headless: the cookie jar's parsing and
//! matching, value extraction, rule scoping and triggers, and the manager's
//! learn-cookies / re-authenticate-and-retry decision.

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::session_hook::SessionHook;
use rustsuite_core::session::cookie::Cookie;
use rustsuite_core::session::cookie_jar::CookieJar;
use rustsuite_core::session::extraction::{Extraction, From};
use rustsuite_core::session::r#macro::Macro;
use rustsuite_core::session::session_manager::SessionManager;
use rustsuite_core::session::session_rule::{SessionRule, Trigger};

fn resp(raw: &str) -> HttpMessage {
    HttpMessage::new(bytes(Some(&raw.replace('\n', "\r\n"))))
}

fn get(path: &str, host: &str) -> HttpMessage {
    HttpMessage::new(bytes(Some(&format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        path, host
    ))))
}

#[test]
fn set_cookie_headers_are_learned_and_offered_back_on_matching_requests() {
    let mut jar = CookieJar::new();
    let svc = HttpService::new("example.com".to_string(), 443, true);
    jar.update_from(
        Some(&svc),
        Some(&resp(
            "HTTP/1.1 200 OK\nSet-Cookie: sid=abc; Path=/\n\
             Set-Cookie: theme=dark; Domain=example.com\nContent-Length: 0\n\n",
        )),
    );
    assert!(
        jar.size() == 2,
        "cookies learned: expected <2> but was <{}>",
        jar.size()
    );
    let h = jar.header_for(&svc, Some(&get("/", "example.com")), None);
    assert!(
        h.as_deref().unwrap_or("").contains("sid=abc"),
        "expected sid offered"
    );
    assert!(
        h.as_deref().unwrap_or("").contains("theme=dark"),
        "expected theme offered"
    );
}

#[test]
fn secure_cookies_are_withheld_from_plain_http() {
    let mut jar = CookieJar::new();
    jar.set(Some(Cookie::of(
        Some("sid"),
        Some("abc"),
        Some("example.com"),
        Some("/"),
        true,
        0,
    )));
    let plain = jar.header_for(
        &HttpService::new("example.com".to_string(), 80, false),
        Some(&get("/", "example.com")),
        None,
    );
    assert!(
        plain.is_none(),
        "no cookie over http: expected null but was <{}>",
        plain.as_deref().unwrap_or("")
    );
    let secure = jar.header_for(
        &HttpService::new("example.com".to_string(), 443, true),
        Some(&get("/", "example.com")),
        None,
    );
    assert!(
        secure.is_some(),
        "cookie over https: expected a value but was null"
    );
}

#[test]
fn path_scoped_cookies_only_match_under_their_path() {
    let mut jar = CookieJar::new();
    jar.set(Some(Cookie::of(
        Some("adm"),
        Some("1"),
        Some("example.com"),
        Some("/admin"),
        false,
        0,
    )));
    let svc = HttpService::new("example.com".to_string(), 80, false);
    let public = jar.header_for(&svc, Some(&get("/public", "example.com")), None);
    assert!(
        public.is_none(),
        "not on /public: expected null but was <{}>",
        public.as_deref().unwrap_or("")
    );
    let admin = jar.header_for(&svc, Some(&get("/admin/panel", "example.com")), None);
    assert!(
        admin.is_some(),
        "on /admin/panel: expected a value but was null"
    );
}

#[test]
fn the_jar_wins_over_a_cookie_already_on_the_request() {
    let mut jar = CookieJar::new();
    jar.set(Some(Cookie::of(
        Some("sid"),
        Some("fresh"),
        Some("example.com"),
        Some("/"),
        false,
        0,
    )));
    let h = jar.header_for(
        &HttpService::new("example.com".to_string(), 80, false),
        Some(&get("/", "example.com")),
        Some("sid=stale; other=keep"),
    );
    assert!(
        h.as_deref().unwrap_or("").contains("sid=fresh"),
        "expected jar value used"
    );
    assert!(
        h.as_deref().unwrap_or("").contains("other=keep"),
        "expected unrelated cookie preserved"
    );
}

#[test]
fn extraction_reads_regex_header_and_cookie_sources() {
    let mut jar = CookieJar::new();
    jar.set(Some(Cookie::of(
        Some("auth"),
        Some("tok123"),
        Some("example.com"),
        Some("/"),
        false,
        0,
    )));
    let r = resp(
        "HTTP/1.1 200 OK\nX-CSRF: hdrtok\nContent-Length: 34\n\n<input name=csrf value=\"body-tok\">",
    );
    let actual = Extraction::of("c", From::REGEX, "value=\"([^\"]+)\"").extract(Some(&r), &jar);
    assert!(
        actual.as_deref() == Some("body-tok"),
        "regex group: expected <body-tok> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = Extraction::of("h", From::HEADER, "X-CSRF").extract(Some(&r), &jar);
    assert!(
        actual.as_deref() == Some("hdrtok"),
        "header: expected <hdrtok> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = Extraction::of("k", From::COOKIE, "auth").extract(Some(&r), &jar);
    assert!(
        actual.as_deref() == Some("tok123"),
        "cookie: expected <tok123> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
}

#[test]
fn rule_scoping_matches_host_globs_and_tools() {
    let mut r = SessionRule::new();
    r.host_pattern = Some("*.example.com".to_string());
    r.tools.push("repeater".to_string());
    assert!(
        r.applies_to(
            Some("repeater"),
            Some(&HttpService::new("app.example.com".to_string(), 443, true))
        ),
        "expected subdomain + tool"
    );
    assert!(
        !r.applies_to(
            Some("intruder"),
            Some(&HttpService::new("app.example.com".to_string(), 443, true))
        ),
        "expected not wrong tool"
    );
    assert!(
        !r.applies_to(
            Some("repeater"),
            Some(&HttpService::new("other.org".to_string(), 443, true))
        ),
        "expected not wrong host"
    );
}

#[test]
fn status_and_content_triggers_fire_on_the_right_responses() {
    let mut r = SessionRule::new();
    r.macro_name = Some("login".to_string());
    r.trigger = Some(Trigger::STATUS);
    r.trigger_value = Some("401,403".to_string());
    assert!(
        r.triggered(Some(&resp(
            "HTTP/1.1 401 Unauthorized\nContent-Length: 0\n\n"
        ))),
        "expected 401 fires"
    );
    assert!(
        !r.triggered(Some(&resp("HTTP/1.1 200 OK\nContent-Length: 0\n\n"))),
        "expected not 200 does not"
    );
    r.trigger = Some(Trigger::CONTAINS);
    r.trigger_value = Some("Please log in".to_string());
    assert!(
        r.triggered(Some(&resp(
            "HTTP/1.1 200 OK\nContent-Length: 11\n\nPlease log in"
        ))),
        "expected body text fires"
    );
}

#[test]
fn the_manager_learns_cookies_and_asks_for_a_retry_only_when_a_rule_triggers() {
    let sm = SessionManager::new(None);
    let mut r = SessionRule::new();
    r.name = Some("reauth".to_string());
    r.host_pattern = Some("example.com".to_string());
    r.macro_name = Some("login".to_string());
    r.trigger = Some(Trigger::STATUS);
    r.trigger_value = Some("401".to_string());
    sm.rules().push(r);
    sm.macros().push(Macro::named("login")); // empty: re-run does no network in the test

    let svc = HttpService::new("example.com".to_string(), 443, true);
    let req = get("/", "example.com");
    let retry = sm.after_response(
        Some("repeater"),
        Some(&svc),
        Some(&req),
        Some(&resp(
            "HTTP/1.1 401 Unauthorized\nSet-Cookie: sid=learned; Path=/\nContent-Length: 0\n\n",
        )),
    );
    assert!(retry, "expected 401 asks for a retry");
    assert!(
        sm.jar().size() >= 1,
        "expected cookie learned from the response"
    );

    let no_retry = sm.after_response(
        Some("repeater"),
        Some(&svc),
        Some(&req),
        Some(&resp("HTTP/1.1 200 OK\nContent-Length: 0\n\n")),
    );
    assert!(!no_retry, "expected not 200 does not retry");
}

#[test]
fn before_send_applies_jar_cookies_when_a_rule_governs_the_request() {
    let sm = SessionManager::new(None);
    let mut r = SessionRule::new();
    r.host_pattern = Some("example.com".to_string());
    r.use_cookie_jar = true;
    sm.rules().push(r);
    sm.jar().set(Some(Cookie::of(
        Some("sid"),
        Some("abc"),
        Some("example.com"),
        Some("/"),
        false,
        0,
    )));

    let mut req = get("/", "example.com");
    sm.before_send(
        Some("repeater"),
        Some(&HttpService::new("example.com".to_string(), 80, false)),
        Some(&mut req),
    );
    assert!(
        req.header("Cookie").is_some()
            && req
                .header("Cookie")
                .as_deref()
                .unwrap_or("")
                .contains("sid=abc"),
        "expected cookie applied"
    );

    let mut untouched = get("/", "other.org");
    sm.before_send(
        Some("repeater"),
        Some(&HttpService::new("other.org".to_string(), 80, false)),
        Some(&mut untouched),
    );
    let cookie = untouched.header("Cookie");
    assert!(
        cookie.is_none(),
        "no cookie for an unmatched host: expected null but was <{}>",
        cookie.as_deref().unwrap_or("")
    );
}
