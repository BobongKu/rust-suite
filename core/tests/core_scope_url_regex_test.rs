use fancy_regex::Regex;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::scope::{Rule, Scope};

/// The scope handed to the scan engine is a set of whole-URL regexes built from
/// the suite's rules. The engine matches them with `matches()` over the
/// full URL, so that is what is checked here: a URL the rule covers must match,
/// and one it does not must not.

// Note: Pattern.compile(re).matcher(url).matches() → fancy-regex, the approved engine for
// the lookahead urlRegex emits; is_match is the whole-URL match matches() requires.
fn hits(r: &Rule, url: &str) -> bool {
    let re = r.url_regex();
    match re {
        None => false,
        Some(re) => Regex::new(&re).unwrap().is_match(url).unwrap(),
    }
}

#[test]
fn a_host_prefix_covers_the_host_on_either_default_port_not_other_hosts() {
    let r = Rule::prefix("http://testaspnet.vulnweb.com", false).unwrap();
    assert!(
        hits(&r, "http://testaspnet.vulnweb.com/"),
        "expected the root"
    );
    assert!(
        hits(&r, "http://testaspnet.vulnweb.com/ReadNews.aspx?id=2"),
        "expected a page with a query"
    );
    assert!(
        hits(&r, "http://testaspnet.vulnweb.com:80/x"),
        "expected the default port spelled out"
    );
    assert!(
        !hits(&r, "https://testaspnet.vulnweb.com/"),
        "expected not another scheme"
    );
    assert!(!hits(&r, "http://example.com/"), "expected not another host");
    assert!(
        !hits(&r, "http://testaspnet.vulnweb.com.evil.example/"),
        "expected not a host that starts the same"
    );
    assert!(
        !hits(&r, "http://www.testaspnet.vulnweb.com/"),
        "expected not a subdomain when not asked for"
    );
}

#[test]
fn a_site_on_a_port_of_its_own_is_that_port_only() {
    let r = Rule::prefix("http://app.test:8080", false).unwrap();
    assert!(hits(&r, "http://app.test:8080/x"), "expected its own port");
    assert!(!hits(&r, "http://app.test/x"), "expected not port 80, left out");
    assert!(
        !hits(&r, "http://app.test:80/x"),
        "expected not port 80, spelled out"
    );
    let tls = Rule::prefix("https://app.test:8443", false).unwrap();
    assert!(
        hits(&tls, "https://app.test:8443/x"),
        "expected its own port over https"
    );
    assert!(
        !hits(&tls, "https://app.test/x"),
        "expected not port 443, left out"
    );
    for p in ["http://app.test", "http://app.test:80"] {
        let d = Rule::prefix(p, false).unwrap();
        assert!(
            hits(&d, "http://app.test/x"),
            "expected {}: the default port left out",
            p
        );
        assert!(
            hits(&d, "http://app.test:80/x"),
            "expected {}: the default port spelled out",
            p
        );
        assert!(
            !hits(&d, "http://app.test:8080/x"),
            "expected not {}: another port",
            p
        );
    }
}

#[test]
fn an_advanced_rule_leaves_out_only_its_own_schemes_default_port() {
    let r = Rule::of("https", r"^\Qapp.test\E$", r"^80\d*$", "");
    assert!(
        hits(&r, "https://app.test:8080/x"),
        "expected a port the pattern admits"
    );
    assert!(
        !hits(&r, "https://app.test/x"),
        "expected not port 443, left out"
    );
    let http = Rule::of("http", r"^\Qapp.test\E$", "80|8080", "");
    assert!(
        hits(&http, "http://app.test/x"),
        "expected port 80, left out"
    );
    assert!(
        hits(&http, "http://app.test:8080/x"),
        "expected another port the pattern admits"
    );
}

#[test]
fn include_subdomains_admits_them_and_a_path_prefix_stays_a_prefix() {
    let r = Rule::prefix("https://example.com/app", true).unwrap();
    assert!(
        hits(&r, "https://example.com/app"),
        "expected the prefix itself"
    );
    assert!(
        hits(&r, "https://example.com/app/login"),
        "expected below it"
    );
    assert!(
        hits(&r, "https://example.com/application"),
        "expected a plain string prefix"
    );
    assert!(
        hits(&r, "https://api.example.com/app/x"),
        "expected a subdomain"
    );
    assert!(
        !hits(&r, "https://example.com/admin"),
        "expected not another path"
    );
    assert!(!hits(&r, "https://example.com/"), "expected not the root");
}

#[test]
fn a_scheme_less_host_prefix_takes_any_scheme_and_port() {
    let s = Scope::new();
    let mut bare = Rule::new();
    bare.prefix = Some("shop.example".to_string());
    s.include().write().unwrap().push(bare);
    // Note: List.get(0) → indexing the Vec the lock guards.
    let include = s.include().read().unwrap();
    let r = &include[0];
    assert!(
        hits(r, "https://shop.example:8443/cart"),
        "expected the port it was seen on"
    );
    assert!(hits(r, "http://shop.example/"), "expected plain http");
    assert!(
        !hits(r, "http://shop.example.evil/"),
        "expected not another host"
    );
}

#[test]
fn a_file_rule_for_logout_matches_anywhere_in_the_path_on_any_host() {
    assert!(
        Scope::new().exclude().read().unwrap().is_empty(),
        "expected a new scope excludes nothing"
    );
    let logout = Rule::of("any", "", "", "logout");
    assert!(
        hits(&logout, "http://testaspnet.vulnweb.com/logout.aspx"),
        "expected a logout page"
    );
    assert!(
        hits(&logout, "https://a.example/account/Logout?next=/"),
        "expected deeper, other case, with a query"
    );
    assert!(
        !hits(&logout, "http://testaspnet.vulnweb.com/login.aspx"),
        "expected not a login page"
    );
    assert!(
        !hits(&logout, "http://logout.example/"),
        "expected not the word in the host only"
    );
}

#[test]
fn an_advanced_rule_keeps_a_literal_host_and_an_anchored_file_pattern() {
    let r = Rule::of("https", r"^\Qexample.com\E$", "", "^/admin");
    assert!(
        hits(&r, "https://example.com/admin/users"),
        "expected under the path"
    );
    assert!(
        !hits(&r, "https://example.com/x/admin"),
        "expected not the path elsewhere, anchored"
    );
    assert!(
        !hits(&r, "http://example.com/admin"),
        "expected not the wrong scheme"
    );
    assert!(
        !hits(&r, "https://other.example/admin"),
        "expected not another host"
    );
}

#[test]
fn a_file_pattern_that_ends_in_dollar_ends_with_the_path_not_the_query() {
    // The suite matches the file pattern against the path alone, so a
    // page with a query is in scope; the engine's URLs keep the query.
    let s = Scope::new();
    s.include()
        .write()
        .unwrap()
        .push(Rule::of("any", "", "", r"\.aspx$"));
    let site = HttpService::new("testaspnet.vulnweb.com".to_string(), 80, false);
    assert!(
        s.is_in_scope(Some(&site), Some("/ReadNews.aspx")),
        "expected the suite takes the page in"
    );
    // Note: Java keeps using the rule object it added; Rust reads it back out of the list.
    let include = s.include().read().unwrap();
    let aspx = &include[0];
    assert!(
        hits(aspx, "http://testaspnet.vulnweb.com/ReadNews.aspx?id=2"),
        "expected the page with a query"
    );
    assert!(
        hits(aspx, "http://testaspnet.vulnweb.com/ReadNews.aspx"),
        "expected the page without one"
    );
    assert!(
        !hits(aspx, "http://testaspnet.vulnweb.com/ReadNews.aspx.bak"),
        "expected not a path that goes on"
    );
    let logout = Rule::of("https", r"^\Qapp.test\E$", "", "^/logout$");
    assert!(
        hits(&logout, "https://app.test/logout?next=/"),
        "expected an anchored path with a query"
    );
    assert!(
        !hits(&logout, "https://app.test/logout/now"),
        "expected not a longer path"
    );
}

#[test]
fn a_disabled_rule_yields_nothing() {
    let mut r = Rule::prefix("https://example.com", false).unwrap();
    r.enabled = false;
    let re = r.url_regex();
    // Note: Expect.isNull's message renders the value Java would have seen.
    assert!(
        re.is_none(),
        "regex of a disabled rule: expected null but was <{}>",
        re.as_deref().unwrap_or("")
    );
}
