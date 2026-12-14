// Rust static here, so each test builds the same service it uses.
use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::proxy::intercept_exclusion::{add, applies, directory, rule, Kind};
use rustsuite_core::proxy::proxy_rule::ProxyRule;

/// Tests the proxy "Don't intercept requests" quick rules.

fn req(target: &str) -> HttpMessage {
    let raw = format!("GET {} HTTP/1.1\r\nHost: shop.test\r\n\r\n", target);
    HttpMessage::new(bytes(Some(&raw)))
}

#[test]
fn a_host_rule_excludes_only_that_host_and_is_added_as_an_and_clause() {
    let svc = HttpService::new("shop.test".to_string(), 443, true);
    let r = rule(Kind::HOST, &svc, Some(&req("/a"))).unwrap();
    assert!(
        r.match_item == "domain name",
        "matches on the domain: expected <domain name> but was <{}>",
        r.match_item
    );
    assert!(
        r.boolean_op == "and",
        "folded as an AND clause: expected <and> but was <{}>",
        r.boolean_op
    );
    assert!(
        r.relationship == "does not match",
        "negated: expected <does not match> but was <{}>",
        r.relationship
    );
    assert!(
        !r.test(Some(&svc), Some(&req("/a")), None, Some(""), false, false, None),
        "expected not the request's own host is excluded"
    );
    assert!(
        r.test(
            Some(&HttpService::new("other.test".to_string(), 443, true)),
            Some(&req("/a")),
            None,
            Some(""),
            false,
            false,
            None
        ),
        "expected a different host is still intercepted"
    );
}

#[test]
fn an_extension_rule_matches_the_extension_exactly_and_only_when_there_is_one() {
    let svc = HttpService::new("shop.test".to_string(), 443, true);
    assert!(
        !applies(Kind::EXTENSION, Some(&req("/page"))),
        "expected not no extension"
    );
    let r = rule(Kind::EXTENSION, &svc, Some(&req("/page")));
    // Note: Expect.isNull's message renders the value Java would have seen; ProxyRule has
    // no Display, so its class name stands in for Java's identity string.
    assert!(
        r.is_none(),
        "no rule without one: expected null but was <{}>",
        r.as_ref().map(|_| "ProxyRule").unwrap_or("null")
    );
    let r = rule(Kind::EXTENSION, &svc, Some(&req("/app.js"))).unwrap();
    assert!(
        !r.test(Some(&svc), Some(&req("/x.js")), None, Some(""), false, false, None),
        "expected not a .js request is excluded"
    );
    assert!(
        r.test(Some(&svc), Some(&req("/x.json")), None, Some(""), false, false, None),
        "expected a .json request is not"
    );
}

#[test]
fn a_directory_rule_covers_the_folder_and_below_but_not_a_sibling() {
    let svc = HttpService::new("shop.test".to_string(), 443, true);
    let r = rule(Kind::DIRECTORY, &svc, Some(&req("/admin/users?id=1"))).unwrap();
    let actual = directory(Some(&req("/admin/users?id=1")));
    assert!(
        actual == "/admin/",
        "directory of the target: expected </admin/> but was <{}>",
        actual
    );
    assert!(
        !r.test(Some(&svc), Some(&req("/admin/roles")), None, Some(""), false, false, None),
        "expected not a file in the folder is excluded"
    );
    assert!(
        r.test(Some(&svc), Some(&req("/administrator")), None, Some(""), false, false, None),
        "expected a sibling is not excluded"
    );
}

#[test]
fn adding_to_the_chain_skips_a_rule_already_present() {
    let svc = HttpService::new("shop.test".to_string(), 443, true);
    let mut chain: Vec<ProxyRule> = Vec::new();
    assert!(
        add(&mut chain, Kind::HOST, &svc, Some(&req("/a"))),
        "expected added"
    );
    assert!(
        !add(&mut chain, Kind::HOST, &svc, Some(&req("/b"))),
        "expected not same host, not added twice"
    );
    assert!(
        chain.len() == 1,
        "one rule: expected <1> but was <{}>",
        chain.len()
    );
}
