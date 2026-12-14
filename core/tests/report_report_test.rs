use std::collections::HashSet;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::issue::{Issue, Severity};
use rustsuite_core::report::report::{Messages, Options, Report};

fn issue(title: &str, s: Severity, path: &str, evidence: &str) -> Issue {
    let body = format!(
        "{} before {} after {}",
        "x".repeat(2000),
        evidence,
        "y".repeat(2000)
    );
    Issue::builder(Some(title.to_string()))
        .severity(Some(s))
        .certain()
        .service(HttpService::parse("http://app.example/"))
        .path(Some(path.to_string()))
        .detail(Some(format!("Detail of {}", title)))
        .background(Some(format!("Background of {}", title)))
        .remediation(Some(format!("Fix {}", title)))
        .references(Some("https://example.org/ref".to_string()))
        .cwe(79)
        .tags(Some(vec!["OWASP_2021_A03".to_string()]))
        .evidence(Some(evidence.to_string()))
        .request(Some(HttpMessage::new(bytes(Some(&format!(
            "GET {} HTTP/1.1\r\nHost: app.example\r\n\r\n",
            path
        ))))))
        .response(Some(HttpMessage::new(bytes(Some(&format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{}",
            body
        ))))))
        .build()
}

#[test]
fn it_has_a_summary_contents_and_each_issue_with_its_parts() {
    let html = Report::html(
        &[
            issue("SQL injection", Severity::High, "/a", "syntax error"),
            issue("SQL injection", Severity::High, "/b", "syntax error"),
            issue("Cookie without flag", Severity::Low, "/", "Set-Cookie"),
        ],
        &Options::default(),
    );
    for part in [
        ">Summary<",
        ">Contents<",
        "1. SQL injection",
        "There are 2 instances of this issue",
        "Issue background",
        "Issue remediation",
        "References",
        "Vulnerability classifications",
        "CWE-79: Improper",
        "OWASP Top 10 A03:2021 Injection",
        ">Issue detail<",
        ">Request<",
        ">Response<",
        "<mark>syntax error</mark>",
        "...[SNIP]...",
    ] {
        assert!(html.contains(part), "the report has: {}", part);
    }
    assert!(
        !html.contains("x".repeat(600).as_str()),
        "the relevant extract leaves most of a long body out"
    );
    assert!(
        !html.contains("src=\"http") && !html.contains("<script"),
        "one self-contained file"
    );
}

#[test]
fn the_choices_decide_what_is_left_out() {
    let real = issue("SQL injection", Severity::High, "/a", "syntax error");
    let mut wrong = issue("Cookie without flag", Severity::Low, "/", "Set-Cookie");
    wrong.set_false_positive(true);
    let issues = vec![real, wrong];
    let mut o = Options::default();
    assert_eq!(
        Report::chosen(&issues, &o).len(),
        1,
        "false positives are left out unless asked for"
    );
    o.false_positives = true;
    assert_eq!(
        Report::chosen(&issues, &o).len(),
        2,
        "and included when asked for"
    );
    o.types = Some(HashSet::from(["Cookie without flag".to_string()]));
    assert_eq!(
        Report::chosen(&issues, &o).len(),
        1,
        "an unticked type is left out"
    );
    let mut o = Options::default();
    o.background = false;
    o.classifications = false;
    o.requests = Messages::None;
    o.responses = Messages::Full;
    o.response_limit = 100;
    let html = Report::html(&issues[0..1], &o);
    assert!(
        !html.contains("Issue background")
            && !html.contains("Vulnerability classifications")
            && !html.contains(">Request<"),
        "unticked parts are gone"
    );
    assert!(
        html.contains(">Response<") && !html.contains("x".repeat(200).as_str()),
        "the response is cut at the limit"
    );
}

#[test]
fn a_finding_from_a_custom_check_says_so_in_the_report_and_its_xml() {
    let i = Issue::builder(Some("Leaked key".to_string()))
        .severity(Some(Severity::High))
        .certain()
        .service(HttpService::parse("http://app.example/"))
        .path(Some("/a".to_string()))
        .detail(Some("d".to_string()))
        .check(Some("Leaked AWS key".to_string()))
        .build();
    let issues = vec![i];
    let o = Options::default();
    assert!(
        Report::html(&issues, &o).contains("Raised by"),
        "the report has the row"
    );
    assert!(
        Report::html(&issues, &o).contains("custom check Leaked AWS key"),
        "and the name"
    );
    assert!(
        Report::xml(&issues, &o).contains("<raisedBy>custom check Leaked AWS key</raisedBy>"),
        "the XML has it"
    );
    let plain = vec![issue("SQL injection", Severity::High, "/a", "x")];
    assert!(
        !Report::html(&plain, &o).contains("Raised by"),
        "none for a built-in finding"
    );
}

#[test]
fn issue_data_as_xml_carries_the_messages_base64_encoded_when_asked() {
    let mut o = Options::default();
    let issues = vec![issue("SQL injection", Severity::High, "/a", "syntax error")];
    let xml = Report::xml(&issues, &o);
    assert!(
        xml.contains("<name>SQL injection</name>")
            && xml.contains("<request base64=\"true\">R0VUIC9h"),
        "encoded request"
    );
    o.base64 = false;
    let plain = vec![issue("x", Severity::Low, "/a", "e")];
    assert!(
        Report::xml(&plain, &o).contains("<request base64=\"false\">GET /a HTTP/1.1"),
        "plain request"
    );
}
