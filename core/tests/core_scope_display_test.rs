use rustsuite_core::core::scope::{Rule, Scope};

/// Scope rules created from a target store the host and path as an anchored,
/// literal-quoted regex (`^\Qexample.com\E$`). Scope::display turns that
/// back into plain text so URL fields and spider defaults read "example.com",
/// not "\Qexample.com\E".

#[test]
fn a_bare_host_rule_displays_as_plain_text() {
    let scope = Scope::new();
    let mut bare = Rule::new();
    bare.prefix = Some("testaspnet.vulnweb.com".to_string());
    // Note: List.add → pushing through the lock that stands in for the list.
    scope.include().write().unwrap().push(bare);
    // Note: List.get(size - 1) → indexing the same Vec.
    let include = scope.include().read().unwrap();
    let r = &include[include.len() - 1];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        r.describe() == "testaspnet.vulnweb.com",
        "host reads cleanly: expected <testaspnet.vulnweb.com> but was <{}>",
        r.describe()
    );
    assert!(r.is_prefix(), "expected a target host is a prefix rule");
}

#[test]
fn a_dotted_host_keeps_its_dots_and_loses_the_quote_markers() {
    let actual = Scope::display(Some(r"^\Qa.b.example.com\E$"));
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "a.b.example.com",
        "dotted host: expected <a.b.example.com> but was <{}>",
        actual
    );
}

#[test]
fn anchors_alone_are_stripped_from_a_hand_written_regex() {
    let actual = Scope::display(Some(r"^.*\.example\.com$"));
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == r".*\.example\.com",
        "regex kept: expected <.*\\.example\\.com> but was <{}>",
        actual
    );
}

#[test]
fn null_and_empty_patterns_are_safe() {
    let none = Scope::display(None);
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(none == "", "null pattern: expected <> but was <{}>", none);
    let empty = Scope::display(Some(""));
    assert!(
        empty == "",
        "empty pattern: expected <> but was <{}>",
        empty
    );
}
