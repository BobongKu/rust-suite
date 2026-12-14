// Rust static here, so each test builds the same services it uses.
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::scope::{Rule, Scope};

/// Prefix scope rules: a URL prefix matches everything under it, subdomains
/// only when asked, a bare host matches any scheme and port, and the site
/// map's "remove from scope" either drops the rule or adds an exclusion.

#[test]
fn a_prefix_covers_the_path_under_it_on_that_scheme_and_host() {
    let https = HttpService::new("example.com".to_string(), 443, true);
    let http = HttpService::new("example.com".to_string(), 80, false);
    let sub = HttpService::new("api.example.com".to_string(), 443, true);
    let other = HttpService::new("example.net".to_string(), 443, true);
    let s = Scope::new();
    s.include()
        .write()
        .unwrap()
        .push(Rule::prefix("https://example.com/app", false).unwrap());
    assert!(
        s.is_in_scope(Some(&https), Some("/app")),
        "expected the prefix itself"
    );
    assert!(
        s.is_in_scope(Some(&https), Some("/app/login")),
        "expected below it"
    );
    assert!(
        s.is_in_scope(Some(&https), Some("/application")),
        "expected a plain string prefix"
    );
    assert!(
        !s.is_in_scope(Some(&https), Some("/admin")),
        "expected not another path"
    );
    assert!(
        !s.is_in_scope(Some(&http), Some("/app")),
        "expected not another scheme"
    );
    assert!(
        !s.is_in_scope(Some(&sub), Some("/app")),
        "expected not a subdomain without the option"
    );
    assert!(
        !s.is_in_scope(Some(&other), Some("/app")),
        "expected not another host"
    );
}

#[test]
fn include_subdomains_widens_the_host_match() {
    let https = HttpService::new("example.com".to_string(), 443, true);
    let sub = HttpService::new("api.example.com".to_string(), 443, true);
    let s = Scope::new();
    s.include()
        .write()
        .unwrap()
        .push(Rule::prefix("https://example.com", true).unwrap());
    assert!(
        s.is_in_scope(Some(&sub), Some("/")),
        "expected api.example.com"
    );
    assert!(
        s.is_in_scope(Some(&https), Some("/")),
        "expected the host itself"
    );
    let notexample = HttpService::new("notexample.com".to_string(), 443, true);
    assert!(
        !s.is_in_scope(Some(&notexample), Some("/")),
        "expected not not a suffix trick"
    );
}

#[test]
fn a_bare_host_matches_any_scheme_and_port() {
    let https = HttpService::new("example.com".to_string(), 443, true);
    let http = HttpService::new("example.com".to_string(), 80, false);
    let sub = HttpService::new("api.example.com".to_string(), 443, true);
    let s = Scope::new();
    let mut bare = Rule::new();
    bare.prefix = Some("example.com".to_string());
    s.include().write().unwrap().push(bare);
    assert!(
        s.is_in_scope(Some(&https), Some("/")),
        "expected https"
    );
    assert!(s.is_in_scope(Some(&http), Some("/x")), "expected http");
    let other_port = HttpService::new("example.com".to_string(), 8443, true);
    assert!(
        s.is_in_scope(Some(&other_port), Some("/")),
        "expected another port"
    );
    assert!(
        !s.is_in_scope(Some(&sub), Some("/")),
        "expected not not subdomains"
    );
}

#[test]
fn prefixes_are_normalised_and_never_added_twice() {
    let actual = Scope::normalise_prefix(" Example.COM/App ");
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // a None renders as Java's null.
    assert!(
        actual.as_deref() == Some("https://example.com/App"),
        "scheme added, host lowered, path kept: expected <https://example.com/App> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = Scope::normalise_prefix("http://example.com:80/");
    assert!(
        actual.as_deref() == Some("http://example.com"),
        "default port and bare slash dropped: expected <http://example.com> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = Scope::normalise_prefix("https://example.com:8443/a");
    assert!(
        actual.as_deref() == Some("https://example.com:8443/a"),
        "other port kept: expected <https://example.com:8443/a> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = Scope::normalise_prefix("not a url");
    // Note: Expect.isNull's message renders the value Java would have seen.
    assert!(
        actual.is_none(),
        "plain words are not a prefix: expected null but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let https = HttpService::new("example.com".to_string(), 443, true);
    let s = Scope::new();
    s.include_url(&https, Some("/app"), false);
    s.include_url(&https, Some("/app"), false);
    let size = s.include().read().unwrap().len();
    assert!(size == 1, "one rule: expected <1> but was <{}>", size);
    let include = s.include().read().unwrap();
    let prefix = include.get(0).unwrap().prefix.as_deref().unwrap_or("null");
    assert!(
        prefix == "https://example.com/app",
        "as a prefix: expected <https://example.com/app> but was <{}>",
        prefix
    );
}

#[test]
fn remove_from_scope_drops_an_exact_rule_else_excludes() {
    let https = HttpService::new("example.com".to_string(), 443, true);
    let s = Scope::new();
    s.include_url(&https, Some("/"), true);
    s.include_url(&https, Some("/app"), false);
    s.remove_url(&https, Some("/app"), false);
    let size = s.include().read().unwrap().len();
    assert!(
        size == 1,
        "the exact rule went: expected <1> but was <{}>",
        size
    );
    assert!(
        s.is_in_scope(Some(&https), Some("/app")),
        "expected still in scope through the host rule"
    );
    s.remove_url(&https, Some("/app"), false);
    assert!(
        !s.is_in_scope(Some(&https), Some("/app")),
        "expected not now excluded"
    );
    assert!(
        s.is_in_scope(Some(&https), Some("/other")),
        "expected the rest of the host stays"
    );
}

#[test]
fn rules_describe_themselves() {
    let actual = Rule::prefix("https://example.com", true).unwrap().describe();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "https://example.com",
        "a prefix: expected <https://example.com> but was <{}>",
        actual
    );
    let actual = Rule::of("any", "", "", "logout").describe();
    assert!(
        actual == "file matches logout",
        "an advanced rule: expected <file matches logout> but was <{}>",
        actual
    );
}
