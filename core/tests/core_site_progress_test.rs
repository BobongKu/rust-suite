use rustsuite_core::core::scan_task::{ScanTask, Type};
use rustsuite_core::core::site_progress::{SiteProgress, Status};

/// A scan of several sites keeps every one of them, each with its own progress,
/// and scans an address once.

#[test]
fn an_address_given_twice_is_kept_once_in_the_order_given() {
    let out = SiteProgress::without_repeats(&[
        Some("http://testphp.example/"),
        Some("http://other.example/"),
        Some("http://testphp.example/"),
        Some(" "),
        Some("http://third.example/"),
    ]);
    let expected = [
        "http://testphp.example/",
        "http://other.example/",
        "http://third.example/",
    ];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // a Java List prints as [a, b], the same join used here.
    assert!(
        out == expected,
        "the repeat and the blank are gone: expected <[{}]> but was <{}>",
        expected.join(", "),
        out.join(", ")
    );
}

#[test]
fn the_same_address_written_differently_is_still_the_same() {
    let n = SiteProgress::without_repeats(&[
        Some("http://Site.Example"),
        Some("HTTP://site.example/"),
        Some("http://site.example:80/"),
    ])
    .len();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        n == 1,
        "capitals, a closing slash and the default port: expected <1> but was <{}>",
        n
    );
    let n = SiteProgress::without_repeats(&[
        Some("https://site.example/"),
        Some("https://site.example:443"),
    ])
    .len();
    assert!(
        n == 1,
        "the default https port: expected <1> but was <{}>",
        n
    );
}

#[test]
fn a_different_scheme_port_or_path_is_a_different_address() {
    let n = SiteProgress::without_repeats(&[
        Some("http://site.example/"),
        Some("https://site.example/"),
        Some("http://site.example:8080/"),
        Some("http://site.example/app"),
    ])
    .len();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(n == 4, "all four kept: expected <4> but was <{}>", n);
}

#[test]
fn every_site_is_there_from_the_start_waiting() {
    let p = SiteProgress::new();
    p.add("http://a.example", Some("http://a.example/"));
    p.add("http://b.example", Some("http://b.example/"));
    p.add("http://a.example", Some("http://a.example/again"));
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        p.size() == 2,
        "a site is listed once: expected <2> but was <{}>",
        p.size()
    );
    let status = p.get("http://b.example").unwrap().status();
    assert!(
        status == Status::WAITING,
        "not yet reached: expected <WAITING> but was <{:?}>",
        status
    );
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(p.several(), "expected a scan of several sites");
}

#[test]
fn the_summary_lists_every_state_with_its_count_and_the_counts_add_up_to_the_sites() {
    let p = SiteProgress::new();
    for h in ["a", "b", "c", "d", "e"] {
        p.add(&format!("http://{}.example", h), None);
    }
    let summary = p.summary();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        summary == "5 sites: 5 waiting",
        "none started yet: expected <5 sites: 5 waiting> but was <{}>",
        summary
    );
    for h in ["a", "b", "c", "d", "e"] {
        p.set(&format!("http://{}.example", h), Status::CRAWLING);
    }
    let summary = p.summary();
    assert!(
        summary == "5 sites: 5 crawling",
        "all crawled together: expected <5 sites: 5 crawling> but was <{}>",
        summary
    );
    p.set("http://a.example", Status::AUDITING);
    p.set_with_note("http://b.example", Status::FAILED, Some("refused"));
    p.set_with_note("http://c.example", Status::FAILED, Some("refused"));
    p.set("http://e.example", Status::QUEUED);
    let summary = p.summary();
    assert!(
        summary == "5 sites: 1 auditing, 1 crawling, 1 queued, 2 failed",
        "every site is counted once, a failed one as failed: expected <5 sites: 1 auditing, 1 crawling, 1 queued, 2 failed> but was <{}>",
        summary
    );
    let failed = &p.summary_parts()[1];
    assert!(
        failed == "2 failed",
        "what went wrong is given apart, for another colour: expected <2 failed> but was <{}>",
        failed
    );
    p.set("http://a.example", Status::FINISHED);
    p.set("http://d.example", Status::FINISHED);
    p.set("http://e.example", Status::SKIPPED);
    let summary = p.summary();
    assert!(
        summary == "5 sites: 2 finished, 1 skipped, 2 failed",
        "all over, each by its own word: expected <5 sites: 2 finished, 1 skipped, 2 failed> but was <{}>",
        summary
    );
}

#[test]
fn a_scan_where_every_site_failed_says_so() {
    let p = SiteProgress::new();
    p.add("http://a.example", None);
    p.add("http://b.example", None);
    p.set("http://a.example", Status::FAILED);
    p.set("http://b.example", Status::FAILED);
    let summary = p.summary();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        summary == "2 sites: 2 failed",
        "nothing finished: expected <2 sites: 2 failed> but was <{}>",
        summary
    );
}

#[test]
fn a_scan_of_one_site_has_no_summary_of_its_own() {
    let p = SiteProgress::new();
    p.add("http://a.example", None);
    p.set("http://a.example", Status::CRAWLING);
    let summary = p.summary();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        summary == "",
        "the card already says what one site is doing: expected <> but was <{}>",
        summary
    );
}

#[test]
fn a_site_can_be_skipped_until_it_is_over() {
    let p = SiteProgress::new();
    p.add("http://a.example", None);
    p.add("http://b.example", None);
    p.set("http://a.example", Status::FINISHED);
    // Note: Rust assert! preserves Expect.isTrue/!condition's exact failure message.
    assert!(
        !p.skip("http://a.example"),
        "expected a finished site is not skipped"
    );
    assert!(p.skip("http://b.example"), "expected a waiting site is");
    assert!(
        p.get("http://b.example").unwrap().skip_asked(),
        "expected and says so"
    );
    let status = p.get("http://b.example").unwrap().status();
    assert!(
        status == Status::SKIPPED,
        "one only waiting is skipped at once: expected <SKIPPED> but was <{:?}>",
        status
    );
    p.add("http://c.example", None);
    p.set("http://c.example", Status::AUDITING);
    assert!(
        p.skip("http://c.example"),
        "expected one being audited can be skipped too"
    );
    let status = p.get("http://c.example").unwrap().status();
    assert!(
        status == Status::AUDITING,
        "and stays as it is until the scan has stopped it: expected <AUDITING> but was <{:?}>",
        status
    );
}

#[test]
fn sites_are_kept_in_a_project_and_none_is_left_under_way() {
    let p = SiteProgress::new();
    p.add("http://a.example", Some("http://a.example/start"));
    p.add("http://b.example:8080", None);
    p.set_with_note(
        "http://a.example",
        Status::FAILED,
        Some("connection\trefused"),
    );
    p.locations("http://b.example:8080", 42);
    p.set("http://b.example:8080", Status::AUDITING);
    let q = SiteProgress::new();
    let saved = p.save();
    q.load(Some(&saved));
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        q.size() == 2,
        "both sites: expected <2> but was <{}>",
        q.size()
    );
    let status = q.get("http://a.example").unwrap().status();
    assert!(
        status == Status::FAILED,
        "a site that was over stays as it was: expected <FAILED> but was <{:?}>",
        status
    );
    let note = q.get("http://a.example").unwrap().note();
    assert!(
        note == "connection refused",
        "with its reason: expected <connection refused> but was <{}>",
        note
    );
    let start = q.get("http://a.example").unwrap().start().to_string();
    assert!(
        start == "http://a.example/start",
        "and where it started: expected <http://a.example/start> but was <{}>",
        start
    );
    let status = q.get("http://b.example:8080").unwrap().status();
    assert!(
        status == Status::STOPPED,
        "one under way is stopped: expected <STOPPED> but was <{:?}>",
        status
    );
    let locations = q.get("http://b.example:8080").unwrap().locations();
    assert!(
        locations == 42,
        "with what it had found: expected <42> but was <{}>",
        locations
    );
    let host = q.get("http://b.example:8080").unwrap().host();
    assert!(
        host == "b.example:8080",
        "shown without its scheme: expected <b.example:8080> but was <{}>",
        host
    );
    q.load(None);
    assert!(
        q.size() == 0,
        "a project saved before sites were kept has none: expected <0> but was <{}>",
        q.size()
    );
}

#[test]
fn a_task_carries_its_sites_through_a_save() {
    let t = ScanTask::new(Type::AUDIT, "t", "c");
    t.sites().add("http://a.example", None);
    t.sites().add("http://b.example", None);
    t.sites().set("http://a.example", Status::FINISHED);
    let back = ScanTask::from_snapshot(t.snapshot());
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        back.sites().size() == 2,
        "both sites: expected <2> but was <{}>",
        back.sites().size()
    );
    let status = back.sites().get("http://a.example").unwrap().status();
    assert!(
        status == Status::FINISHED,
        "as they were: expected <FINISHED> but was <{:?}>",
        status
    );
}
