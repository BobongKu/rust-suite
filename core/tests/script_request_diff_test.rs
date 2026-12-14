use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::script::request_diff::RequestDiff;

fn m(s: &str) -> HttpMessage {
    HttpMessage::new(bytes(Some(s)))
}

#[test]
fn nothing_changed_is_an_empty_list() {
    let actual = RequestDiff::summarise(
        &m("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        &m("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
    );
    let expected: Vec<String> = Vec::new();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == expected,
        "diff: expected <[{}]> but was <{}>",
        expected.join(", "),
        actual.join(", ")
    );
}

#[test]
fn added_changed_and_removed_headers_then_the_body() {
    let before = m("POST /p HTTP/1.1\r\nHost: a\r\nX-Old: 1\r\nX-Ts: 1\r\n\r\nabc");
    let after = m("POST /p HTTP/1.1\r\nHost: a\r\nx-ts: 2\r\nX-Sig: f\r\n\r\nabcd");
    let actual = RequestDiff::summarise(&before, &after);
    let expected: Vec<String> = vec![
        "+ X-Sig".to_string(),
        "~ x-ts".to_string(),
        "- X-Old".to_string(),
        "body 3 -> 4 bytes".to_string(),
    ];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == expected,
        "diff: expected <[{}]> but was <{}>",
        expected.join(", "),
        actual.join(", ")
    );
}

#[test]
fn a_change_to_the_first_header_is_reported() {
    let actual = RequestDiff::summarise(
        &m("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        &m("GET / HTTP/1.1\r\nHost: b\r\n\r\n"),
    );
    let expected: Vec<String> = vec!["~ Host".to_string()];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == expected,
        "diff: expected <[{}]> but was <{}>",
        expected.join(", "),
        actual.join(", ")
    );
}

#[test]
fn a_new_request_line_is_reported() {
    let actual = RequestDiff::summarise(
        &m("GET /a HTTP/1.1\r\nHost: a\r\n\r\n"),
        &m("POST /a HTTP/1.1\r\nHost: a\r\n\r\n"),
    );
    let expected: Vec<String> = vec!["~ request line".to_string()];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == expected,
        "diff: expected <[{}]> but was <{}>",
        expected.join(", "),
        actual.join(", ")
    );
}
