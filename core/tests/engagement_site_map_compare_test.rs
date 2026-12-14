use rustsuite_core::engagement::site_map_compare::{Item, Row, SiteMapCompare, Verdict};

fn find<'a>(rows: &'a [Row], url: &str) -> &'a Row {
    for r in rows {
        if r.url == url {
            return r;
        }
    }
    panic!("no row for {}", url);
}

/// Tests the Compare site maps comparison used for access-control testing.

#[test]
fn a_similar_2xx_in_session_2_is_an_access_control_concern() {
    let rows = SiteMapCompare::compare(
        Some(&[Item {
            method: "GET".to_string(),
            url: "/admin".to_string(),
            status: 200,
            length: 1000,
        }]),
        Some(&[Item {
            method: "GET".to_string(),
            url: "/admin".to_string(),
            status: 200,
            length: 1010,
        }]),
        0.05,
    );
    let r = find(&rows, "/admin");
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        r.verdict == Verdict::SIMILAR,
        "same status class, lengths within 5%: expected <SIMILAR> but was <{:?}>",
        r.verdict
    );
    // Note: Rust assert! preserves Expect.isTrue's "expected <what>" message.
    assert!(
        r.access_control_concern(),
        "expected the unauthenticated user still reached /admin"
    );
}

#[test]
fn a_different_status_is_not_a_concern() {
    let rows = SiteMapCompare::compare(
        Some(&[Item {
            method: "GET".to_string(),
            url: "/admin".to_string(),
            status: 200,
            length: 1000,
        }]),
        Some(&[Item {
            method: "GET".to_string(),
            url: "/admin".to_string(),
            status: 403,
            length: 120,
        }]),
        0.05,
    );
    let r = find(&rows, "/admin");
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        r.verdict == Verdict::DIFFERENT,
        "200 vs 403 differ: expected <DIFFERENT> but was <{:?}>",
        r.verdict
    );
    // Note: Rust assert! preserves Expect.isFalse's "expected not <what>" message.
    assert!(!r.access_control_concern(), "expected not session 2 was denied");
}

#[test]
fn length_beyond_tolerance_is_different() {
    let rows = SiteMapCompare::compare(
        Some(&[Item {
            method: "GET".to_string(),
            url: "/x".to_string(),
            status: 200,
            length: 1000,
        }]),
        Some(&[Item {
            method: "GET".to_string(),
            url: "/x".to_string(),
            status: 200,
            length: 2000,
        }]),
        0.05,
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        find(&rows, "/x").verdict == Verdict::DIFFERENT,
        "100% longer is different: expected <DIFFERENT> but was <{:?}>",
        find(&rows, "/x").verdict
    );
}

#[test]
fn urls_present_in_only_one_session_are_marked() {
    let rows = SiteMapCompare::compare(
        Some(&[Item {
            method: "GET".to_string(),
            url: "/only1".to_string(),
            status: 200,
            length: 10,
        }]),
        Some(&[Item {
            method: "GET".to_string(),
            url: "/only2".to_string(),
            status: 200,
            length: 10,
        }]),
        0.05,
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        find(&rows, "/only1").verdict == Verdict::ONLY_FIRST,
        "missing from session 2: expected <ONLY_FIRST> but was <{:?}>",
        find(&rows, "/only1").verdict
    );
    assert!(
        find(&rows, "/only2").verdict == Verdict::ONLY_SECOND,
        "missing from session 1: expected <ONLY_SECOND> but was <{:?}>",
        find(&rows, "/only2").verdict
    );
    assert!(
        !find(&rows, "/only1").access_control_concern(),
        "expected not only-in-1 is no concern"
    );
}

#[test]
fn a_similar_non_2xx_response_is_not_flagged() {
    let rows = SiteMapCompare::compare(
        Some(&[Item {
            method: "GET".to_string(),
            url: "/login".to_string(),
            status: 302,
            length: 0,
        }]),
        Some(&[Item {
            method: "GET".to_string(),
            url: "/login".to_string(),
            status: 302,
            length: 0,
        }]),
        0.05,
    );
    let r = find(&rows, "/login");
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        r.verdict == Verdict::SIMILAR,
        "both redirect identically: expected <SIMILAR> but was <{:?}>",
        r.verdict
    );
    // Note: Rust assert! preserves Expect.isFalse's "expected not <what>" message.
    assert!(
        !r.access_control_concern(),
        "expected not a 302 is not reaching protected content"
    );
}
