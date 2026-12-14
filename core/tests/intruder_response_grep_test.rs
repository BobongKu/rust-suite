use std::any::TypeId;
use std::collections::HashMap;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::intruder::response_grep::{
    Extract, Match, Payloads, ResponseGrep, Value, PAYLOAD_COLUMN,
};

/// Tests the Intruder response analysis: grep-match, grep-extract and
/// grep-payloads, and the result columns they produce.

// Note: Java's private static final HttpMessage RESP cannot be a Rust static because
// HttpMessage::new is not const, so each use builds the same response.
fn resp() -> HttpMessage {
    HttpMessage::new(bytes(Some(
        "HTTP/1.1 200 OK\r\nServer: Demo\r\nSet-Cookie: sid=abc123; Path=/\r\n\r\n\
         <html><input name=\"csrf\" value=\"TOK99\"> Welcome admin, SQL Error near admin\nnext</html>",
    )))
}

fn delim(start: &str, end: &str, cs: bool, no_headers: bool, max: i32) -> Extract {
    Extract {
        name: Some(String::new()),
        start_after: Some(start.to_string()),
        end_at: Some(end.to_string()),
        regex: Some(String::new()),
        case_sensitive: cs,
        exclude_headers: no_headers,
        max_length: max,
    }
}

#[test]
fn simple_grep_match_is_case_insensitive_by_default_and_literal() {
    let g = ResponseGrep::new(
        Some(Match::simple(vec![
            "sql error".to_string(),
            "missing".to_string(),
            "a.c".to_string(),
        ])),
        None,
        None,
    );
    let v = g.evaluate(Some(&resp()), None);
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        v[0] == Value::Boolean(true),
        "matches ignoring case: expected <true> but was <{}>",
        v[0]
    );
    assert!(
        v[1] == Value::Boolean(false),
        "absent expression: expected <false> but was <{}>",
        v[1]
    );
    assert!(
        v[2] == Value::Boolean(false),
        "a dot is literal in a simple match: expected <false> but was <{}>",
        v[2]
    );
}

#[test]
fn grep_match_honours_case_regex_and_header_exclusion() {
    let cs = ResponseGrep::new(
        Some(Match {
            expressions: vec!["sql error".to_string()],
            regex: false,
            case_sensitive: true,
            exclude_headers: false,
        }),
        None,
        None,
    );
    let v = cs.evaluate(Some(&resp()), None);
    assert!(
        v[0] == Value::Boolean(false),
        "case sensitive miss: expected <false> but was <{}>",
        v[0]
    );
    let re = ResponseGrep::new(
        Some(Match {
            expressions: vec!["sid=[a-z]+\\d+".to_string(), "(".to_string()],
            regex: true,
            case_sensitive: false,
            exclude_headers: false,
        }),
        None,
        None,
    );
    let v = re.evaluate(Some(&resp()), None);
    assert!(
        v[0] == Value::Boolean(true),
        "regex match: expected <true> but was <{}>",
        v[0]
    );
    assert!(
        v[1] == Value::Boolean(false),
        "a bad regex never matches: expected <false> but was <{}>",
        v[1]
    );
    let body = ResponseGrep::new(
        Some(Match {
            expressions: vec!["Server: Demo".to_string()],
            regex: false,
            case_sensitive: false,
            exclude_headers: true,
        }),
        None,
        None,
    );
    let v = body.evaluate(Some(&resp()), None);
    assert!(
        v[0] == Value::Boolean(false),
        "headers excluded: expected <false> but was <{}>",
        v[0]
    );
}

#[test]
fn grep_extract_takes_the_text_between_two_delimiters() {
    let g = ResponseGrep::new(
        None,
        Some(vec![
            delim("value=\"", "\"", false, false, 100),
            delim("WELCOME ", "", false, false, 5),
            delim("WELCOME ", "", true, false, 100),
            delim("Set-Cookie: ", ";", false, true, 100),
        ]),
        None,
    );
    let v = g.evaluate(Some(&resp()), None);
    assert!(
        v[0] == Value::String("TOK99".to_string()),
        "between start and end: expected <TOK99> but was <{}>",
        v[0]
    );
    assert!(
        v[1] == Value::String("admin".to_string()),
        "to end of line, capped at the maximum length: expected <admin> but was <{}>",
        v[1]
    );
    assert!(
        v[2] == Value::String(String::new()),
        "case sensitive start not found: expected <> but was <{}>",
        v[2]
    );
    assert!(
        v[3] == Value::String(String::new()),
        "header value not visible when headers are excluded: expected <> but was <{}>",
        v[3]
    );
}

#[test]
fn grep_extract_by_regex_takes_the_first_group() {
    let g = ResponseGrep::new(
        None,
        Some(vec![
            Extract {
                name: Some("session".to_string()),
                start_after: Some(String::new()),
                end_at: Some(String::new()),
                regex: Some("sid=(\\w+)".to_string()),
                case_sensitive: false,
                exclude_headers: false,
                max_length: 0,
            },
            Extract {
                name: Some(String::new()),
                start_after: Some(String::new()),
                end_at: Some(String::new()),
                regex: Some("TOK\\d+".to_string()),
                case_sensitive: false,
                exclude_headers: false,
                max_length: 0,
            },
        ]),
        None,
    );
    let v = g.evaluate(Some(&resp()), None);
    assert!(
        v[0] == Value::String("abc123".to_string()),
        "first capture group: expected <abc123> but was <{}>",
        v[0]
    );
    assert!(
        v[1] == Value::String("TOK99".to_string()),
        "whole match when the pattern has no group: expected <TOK99> but was <{}>",
        v[1]
    );
    let expected = ["session", "TOK\\d+"];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // a Java List prints as [a, b], the same join used here.
    assert!(
        g.column_names() == expected,
        "captions fall back to the expression: expected <[{}]> but was <{}>",
        expected.join(", "),
        g.column_names().join(", ")
    );
}

#[test]
fn grep_payloads_counts_reflections_of_the_submitted_payloads() {
    let g = ResponseGrep::new(
        None,
        None,
        Some(Payloads {
            enabled: true,
            case_sensitive: false,
            exclude_headers: false,
            pre_encoded: false,
        }),
    );
    let r = resp();
    let sent = [Some("ADMIN".to_string()), None];
    let v = g.evaluate(Some(&r), Some(&sent));
    assert!(
        v[0] == Value::Integer(2),
        "counted ignoring case: expected <2> but was <{}>",
        v[0]
    );
    let sent = [Some("admin".to_string()), Some("admin".to_string())];
    let v = g.evaluate(Some(&r), Some(&sent));
    assert!(
        v[0] == Value::Integer(2),
        "a repeated payload is counted once: expected <2> but was <{}>",
        v[0]
    );
    let cs = ResponseGrep::new(
        None,
        None,
        Some(Payloads {
            enabled: true,
            case_sensitive: true,
            exclude_headers: false,
            pre_encoded: false,
        }),
    );
    let sent = [Some("ADMIN".to_string())];
    let v = cs.evaluate(Some(&r), Some(&sent));
    assert!(
        v[0] == Value::Integer(0),
        "case sensitive: expected <0> but was <{}>",
        v[0]
    );
    // The payload a&b went out as a%26b; the response echoes it once in each form and once more plain.
    let r = HttpMessage::new(bytes(Some("HTTP/1.1 200 OK\r\n\r\nq=a%26b and a&b, a&b")));
    let pre = ResponseGrep::new(
        None,
        None,
        Some(Payloads {
            enabled: true,
            case_sensitive: false,
            exclude_headers: false,
            pre_encoded: true,
        }),
    );
    pre.set_originals(Some(HashMap::from([(
        "a%26b".to_string(),
        "a&b".to_string(),
    )])));
    let sent = [Some("a%26b".to_string())];
    let v = pre.evaluate(Some(&r), Some(&sent));
    assert!(
        v[0] == Value::Integer(2),
        "pre-encoded: the payload as it was before encoding: expected <2> but was <{}>",
        v[0]
    );
    let sent_rule = ResponseGrep::new(
        None,
        None,
        Some(Payloads {
            enabled: true,
            case_sensitive: false,
            exclude_headers: false,
            pre_encoded: false,
        }),
    );
    sent_rule.set_originals(Some(HashMap::from([(
        "a%26b".to_string(),
        "a&b".to_string(),
    )])));
    let v = sent_rule.evaluate(Some(&r), Some(&sent));
    assert!(
        v[0] == Value::Integer(1),
        "otherwise: the payload exactly as sent: expected <1> but was <{}>",
        v[0]
    );
    let sent = [Some("plain".to_string())];
    let v = pre.evaluate(Some(&r), Some(&sent));
    assert!(
        v[0] == Value::Integer(0),
        "a payload that was not encoded is looked for as it is: expected <0> but was <{}>",
        v[0]
    );
}

#[test]
fn columns_line_up_with_the_values_and_survive_a_missing_response() {
    let g = ResponseGrep::new(
        Some(Match::simple(vec!["x".to_string()])),
        Some(vec![delim("a", "b", false, false, 10)]),
        Some(Payloads {
            enabled: true,
            case_sensitive: false,
            exclude_headers: false,
            pre_encoded: false,
        }),
    );
    let expected = ["x", "a", PAYLOAD_COLUMN];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // a Java List prints as [a, b], the same join used here.
    assert!(
        g.column_names() == expected,
        "column order: expected <[{}]> but was <{}>",
        expected.join(", "),
        g.column_names().join(", ")
    );
    let c = g.column_classes();
    // Note: Rust assert! preserves Expect.isTrue's "expected <what>" message; a Java
    // Class<?> is the std::any::TypeId of the same Rust type.
    assert!(
        c[0] == TypeId::of::<bool>()
            && c[1] == TypeId::of::<String>()
            && c[2] == TypeId::of::<i32>(),
        "expected column types"
    );
    let sent = [Some("p".to_string())];
    let v = g.evaluate(None, Some(&sent));
    assert!(
        v[0] == Value::Boolean(false),
        "no response, no match: expected <false> but was <{}>",
        v[0]
    );
    assert!(
        v[1] == Value::String(String::new()),
        "no response, nothing extracted: expected <> but was <{}>",
        v[1]
    );
    assert!(
        v[2] == Value::Integer(0),
        "no response, no reflections: expected <0> but was <{}>",
        v[2]
    );
    let n = ResponseGrep::none().column_count();
    assert!(
        n == 0,
        "no analysis, no columns: expected <0> but was <{}>",
        n
    );
}

#[test]
fn a_regex_that_recurses_too_deep_neither_matches_nor_drops_the_result() {
    // (.|\n)* recurses once per character in java.util.regex; on a big
    // response the StackOverflowError used to escape runOne, so the
    // attack lost the row and never logged the request.
    let raw = format!("HTTP/1.1 200 OK\r\n\r\n{}", "a".repeat(200_000));
    let big = HttpMessage::new(bytes(Some(&raw)));
    let g = ResponseGrep::new(
        Some(Match {
            expressions: vec!["(.|\n)*z".to_string()],
            regex: true,
            case_sensitive: false,
            exclude_headers: false,
        }),
        Some(vec![Extract {
            name: Some(String::new()),
            start_after: Some(String::new()),
            end_at: Some(String::new()),
            regex: Some("((.|\n)*z)".to_string()),
            case_sensitive: false,
            exclude_headers: false,
            max_length: 0,
        }]),
        None,
    );
    let v = g.evaluate(Some(&big), None);
    // Note: the fancy_regex engine cannot overflow the stack here (the linear engine
    // handles the repeated alternation), so the Java catch's "no match" is just no match.
    assert!(
        v[0] == Value::Boolean(false),
        "grep-match: no match: expected <false> but was <{}>",
        v[0]
    );
    assert!(
        v[1] == Value::String(String::new()),
        "grep-extract: nothing extracted: expected <> but was <{}>",
        v[1]
    );
}
