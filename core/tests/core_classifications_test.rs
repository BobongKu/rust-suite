use rustsuite_core::core::classifications::Classifications;
use rustsuite_core::core::issue::{Issue, Severity};

// Note: Java's Expect.equal prints an enum by name() ("HIGH"); Rust has no enum name, so the
// name is rendered here to keep the failure text identical.
fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Information => "INFORMATION",
    }
}

#[test]
fn a_findings_cwe_and_owasp_tags_read_as_the_standards_own_titles() {
    let i = Issue::builder(Some("Cross Site Scripting (Reflected)".to_string()))
        .cwe(79)
        .tags(Some(vec![
            "OWASP_2021_A03".to_string(),
            "WSTG-v42-INPV-01".to_string(),
        ]))
        .references(Some(
            "https://example.org/a\nhttps://example.org/a\n\nhttps://example.org/b".to_string(),
        ))
        .build();
    let c = Classifications::of(Some(&i));
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        c.len() == 2,
        "its CWE entry and one Top 10 category: expected <2> but was <{}>",
        c.len()
    );
    // Note: Rust assert! preserves Expect.isTrue's comparison and exact failure message.
    assert!(
        c[0].label.starts_with("CWE-79: Improper Neutralization of Input"),
        "expected the CWE title"
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        c[0].link == "https://cwe.mitre.org/data/definitions/79.html",
        "where the CWE entry is described: expected <https://cwe.mitre.org/data/definitions/79.html> but was <{}>",
        c[0].link
    );
    assert!(
        c[1].label == "OWASP Top 10 A03:2021 Injection",
        "the Top 10 category: expected <OWASP Top 10 A03:2021 Injection> but was <{}>",
        c[1].label
    );
    assert!(
        Classifications::references(Some(&i)).len() == 2,
        "references without repeats or blank lines: expected <2> but was <{}>",
        Classifications::references(Some(&i)).len()
    );
}

#[test]
fn an_unknown_cwe_number_is_still_named_by_its_number() {
    let i = Issue::builder(Some("x".to_string())).cwe(99999).build();
    let actual = Classifications::of(Some(&i))[0].label.clone();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "CWE-99999",
        "no title, no colon: expected <CWE-99999> but was <{}>",
        actual
    );
    let i = Issue::builder(Some("x".to_string())).build();
    let actual = Classifications::of(Some(&i)).len();
    assert!(
        actual == 0,
        "nothing to classify: expected <0> but was <{}>",
        actual
    );
}

#[test]
fn a_finding_marked_false_positive_says_so_and_keeps_what_it_was_reported_as() {
    let mut i = Issue::builder(Some("x".to_string())).high().build();
    let actual = i.severity_label();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "High",
        "as reported: expected <High> but was <{}>",
        actual
    );
    i.set_false_positive(true);
    let actual = i.severity_label();
    assert!(
        actual == "False positive",
        "as the user marked it: expected <False positive> but was <{}>",
        actual
    );
    assert!(
        i.severity() == Some(Severity::High),
        "the reported severity is kept: expected <{}> but was <{}>",
        severity_name(Severity::High),
        i.severity().map(severity_name).unwrap_or("null")
    );
    assert!(
        i.attack() == "",
        "no payload unless one was sent: expected <> but was <{}>",
        i.attack()
    );
}
