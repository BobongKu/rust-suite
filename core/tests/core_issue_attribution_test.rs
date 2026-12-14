use std::sync::Arc;

use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::issue::{Confidence, Issue, Severity};
use rustsuite_core::core::suite_context::SuiteContext;

// Note: test.sh supplies opensuite.test.inMemorySettings; the standalone Rust binary sets
// the equivalent environment variable before the first Settings is created.
fn context() -> SuiteContext {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    SuiteContext::new()
}

// Note: Java's static SVC contains a String and cannot be a Rust static; HttpService is an
// immutable value, so each finding receives the same service value instead.
fn finding(source: &str) -> Issue {
    let mut i = Issue::new(
        Some("SQL injection".to_string()),
        Some(Severity::High),
        Some(Confidence::Certain),
        Some(HttpService::new("example.com".to_string(), 443, true)),
        Some("/login".to_string()),
        Some("user".to_string()),
        Some("detail".to_string()),
        Some("background".to_string()),
        Some("remediation".to_string()),
        None,
        None,
    );
    i.set_source(Some(source.to_string()));
    i
}

#[test]
fn a_finding_re_raised_by_a_later_scan_is_attributed_to_that_scan_too() {
    let ctx = context();

    // The live passive poller sees it first.
    assert!(
        ctx.add_issue(Some(Arc::new(finding("Live audit")))),
        "expected the first sighting is a new issue"
    );
    // Then an audit re-raises the same finding: a de-dup hit, not a new issue.
    assert!(
        !ctx.add_issue(Some(Arc::new(finding("Scan 2")))),
        "expected not the second sighting de-duplicates"
    );
    // Then a second, later audit of the same target re-raises it again.
    assert!(
        !ctx.add_issue(Some(Arc::new(finding("Scan 5")))),
        "expected not the third sighting de-duplicates"
    );

    let size = ctx.issues().len();
    assert!(
        size == 1,
        "the store holds one de-duplicated issue: expected <1> but was <{}>",
        size
    );
    let held = ctx.issues().remove(0);
    assert!(
        held.found_by_scan(Some("Live audit")),
        "expected the passive poller is recorded as a finder"
    );
    assert!(
        held.found_by_scan(Some("Scan 2")),
        "expected the first audit is recorded as a finder"
    );
    assert!(
        held.found_by_scan(Some("Scan 5")),
        "expected the second audit is recorded as a finder, so its view is not empty"
    );
    assert!(
        !held.found_by_scan(Some("Scan 9")),
        "expected not a scan that never saw it is not a finder"
    );
}

#[test]
fn the_same_scan_re_raising_a_finding_records_it_once() {
    let ctx = context();
    ctx.add_issue(Some(Arc::new(finding("Scan 2"))));
    ctx.add_issue(Some(Arc::new(finding("Scan 2"))));
    let held = ctx.issues().remove(0);
    let size = held.found_by().len();
    assert!(
        size == 1,
        "one finder, recorded once: expected <1> but was <{}>",
        size
    );
    assert!(
        held.found_by_scan(Some("Scan 2")),
        "expected the scan is the finder"
    );
}

#[test]
fn a_finding_s_primary_source_and_finder_set_survive_a_fresh_issue() {
    let i = finding("Scan 3");
    assert!(
        i.source() == "Scan 3",
        "the primary source is the one set: expected <Scan 3> but was <{}>",
        i.source()
    );
    assert!(
        i.found_by_scan(Some("Scan 3")),
        "expected setting the source records it as a finder"
    );
}
