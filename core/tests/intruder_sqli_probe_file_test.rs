use rustsuite_core::intruder::sqli::dbms::Dbms;
use rustsuite_core::intruder::sqli::probe::Role;
use rustsuite_core::intruder::sqli::probe_file::ProbeFile;
use rustsuite_core::intruder::sqli::technique::Technique;

fn line(fields: &[&str]) -> String {
    fields.join("\t")
}

fn s(text: &str) -> String {
    text.to_string()
}

fn parse_lines(lines: &[String]) -> Result<Dbms, String> {
    ProbeFile::parse("test", lines)
}

fn refused(lines: &[String]) -> Option<String> {
    match parse_lines(lines) {
        Ok(_) => None,
        Err(e) => Some(e),
    }
}

const TITLE: &str = "title\tTest database";

#[test]
fn a_file_gives_its_title_its_error_signatures_and_its_probes() {
    let d = parse_lines(&[
        s("# a comment"),
        s(""),
        s(TITLE),
        line(&["error", "Test syntax error", "You have an error|syntax"]),
        line(&[
            "probe",
            "ERROR",
            "single",
            "",
            "",
            "",
            "2",
            "a lone quote ends the string",
            "'",
        ]),
        line(&[
            "probe", "BOOLEAN", "single", "q1", "TRUE", "", "2", "true variant", "' AND '1'='1",
        ]),
        line(&[
            "probe", "BOOLEAN", "single", "q1", "FALSE", "", "2", "false variant", "' AND '1'='2",
        ]),
        line(&[
            "probe",
            "TIME",
            "single",
            "",
            "",
            "3",
            "2",
            "waits",
            "' AND SLEEP(3) AND '1'='1",
        ]),
    ])
    .unwrap();
    assert_eq!(d.id, "test", "id");
    assert_eq!(d.title, "Test database", "title");
    assert_eq!(d.signatures.len(), 1, "one signature");
    assert!(
        d.signatures[0]
            .pattern
            .is_match("You have an error here"),
        "the regex keeps its bar"
    );
    assert_eq!(d.probes.len(), 4, "four probes");
    let t = &d.probes[3];
    assert_eq!(t.technique, Technique::Time, "technique");
    assert_eq!(t.delay_seconds, 3, "delay");
    assert_eq!(d.probes[1].role, Some(Role::TRUE), "role");
    assert_eq!(d.probes[1].pair, "q1", "pair");
    assert_eq!(d.probes[0].priority, 2, "priority");
}

#[test]
fn a_priority_is_1_most_likely_to_show_something_to_9_and_both_variants_of_a_pair_share_one() {
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "", "0", "n", "x"]),
        ])
        .is_some(),
        "0 is too low"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "", "10", "n", "x"]),
        ])
        .is_some(),
        "10 is too high"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "", "", "n", "x"]),
        ])
        .is_some(),
        "missing"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "", "1", "n", "x"]),
        ])
        .is_none(),
        "1 is allowed"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "", "9", "n", "x"]),
        ])
        .is_none(),
        "9 is allowed"
    );
    let m = refused(&[
        s(TITLE),
        line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "1", "n", "a"]),
        line(&[
            "probe", "BOOLEAN", "single", "p", "FALSE", "", "3", "n", "b",
        ]),
    ]);
    assert!(
        m.as_deref().is_some_and(|m| m.contains("priority")),
        "pair priorities differ: {:?}",
        m
    );
}

#[test]
fn a_payload_keeps_its_bars_and_its_leading_and_trailing_spaces_exactly() {
    let d = parse_lines(&[
        s(TITLE),
        line(&[
            "probe",
            "ERROR",
            "number",
            "",
            "",
            "",
            "2",
            "concatenation",
            " ||x|| ",
        ]),
    ])
    .unwrap();
    assert_eq!(d.probes[0].text, " ||x|| ", "payload");
}

#[test]
fn a_file_without_a_title_is_refused_naming_the_line() {
    let m = refused(&[line(&[
        "probe", "ERROR", "single", "", "", "", "2", "n", "'",
    ])]);
    assert!(
        m.as_deref().is_some_and(|m| m.contains("title")),
        "got {:?}",
        m
    );
}

#[test]
fn a_bad_line_is_refused_with_its_number_and_a_reason() {
    let m = refused(&[
        s(TITLE),
        line(&["probe", "NOPE", "single", "", "", "", "2", "n", "'"]),
    ]);
    assert!(
        m.as_deref()
            .is_some_and(|m| m.contains("line 2") && m.contains("technique")),
        "got {:?}",
        m
    );
    let m = refused(&[s(TITLE), line(&["probe", "ERROR", "single"])]);
    assert!(
        m.as_deref().is_some_and(|m| m.contains("line 2")),
        "too few fields: {:?}",
        m
    );
    let m = refused(&[s(TITLE), line(&["error", "label", "([unclosed"])]);
    assert!(
        m.as_deref()
            .is_some_and(|m| m.contains("line 2") && m.contains("expression")),
        "bad regex: {:?}",
        m
    );
}

#[test]
fn delays_a_time_probe_needs_one_at_most_5_seconds_and_no_other_probe_has_one() {
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "TIME", "single", "", "", "", "2", "n", "x"]),
        ])
        .is_some(),
        "missing delay"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "TIME", "single", "", "", "6", "2", "n", "x"]),
        ])
        .is_some(),
        "over 5"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "TIME", "single", "", "", "5", "2", "n", "x"]),
        ])
        .is_none(),
        "5 is allowed"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "3", "2", "n", "x"]),
        ])
        .is_some(),
        "delay on an error probe"
    );
}

#[test]
fn a_boolean_pair_needs_one_true_and_one_false_variant() {
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "2", "n", "a"]),
        ])
        .is_some(),
        "a lone variant"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "2", "n", "a"]),
            line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "2", "n", "b"]),
        ])
        .is_some(),
        "two true variants"
    );
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "BOOLEAN", "single", "", "", "", "2", "n", "a"]),
        ])
        .is_some(),
        "a boolean probe with no pair"
    );
}

#[test]
fn a_payload_may_appear_once_in_a_file() {
    assert!(
        refused(&[
            s(TITLE),
            line(&["probe", "ERROR", "single", "", "", "", "2", "n", "'"]),
            line(&["probe", "ERROR", "double", "", "", "", "2", "n", "'"]),
        ])
        .is_some(),
        "duplicate payload"
    );
}
