use rustsuite_core::core::body_encoding::{BodyEncoding, Kind};
use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::spider::cdp::{JsonValue, Kind as JsonKind};

fn post(content_type: &str, body: &str) -> HttpMessage {
    let raw = format!(
        "POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n{}",
        content_type,
        body.len(),
        body
    );
    HttpMessage::new(bytes(Some(&raw)))
}

#[test]
fn a_form_body_becomes_json_and_comes_back_the_same() {
    let mut m = HttpMessage::new(bytes(Some(
        "POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\na=1&b=two+%26",
    )));
    assert!(
        BodyEncoding::convert(&mut m, Some(Kind::JSON), "B"),
        "converted"
    );
    assert_eq!(m.body_text(), "{\"a\":\"1\",\"b\":\"two &\"}", "json body");
    assert_eq!(
        m.header("Content-Type").as_deref(),
        Some("application/json"),
        "type"
    );
    assert_eq!(
        m.header("Content-Length").as_deref(),
        Some(m.body().len().to_string().as_str()),
        "length"
    );
    assert!(
        BodyEncoding::convert(&mut m, Some(Kind::FORM), "B"),
        "back"
    );
    assert_eq!(m.body_text(), "a=1&b=two+%26", "form body");
}

#[test]
fn json_becomes_multipart_the_encoding_it_already_has_or_a_body_that_cannot_be_read_changes_nothing() {
    let mut m = HttpMessage::new(bytes(Some(
        "POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n{\"n\":5,\"s\":\"v\"}",
    )));
    assert!(
        !BodyEncoding::convert(&mut m, Some(Kind::JSON), "B"),
        "already JSON"
    );
    assert!(
        BodyEncoding::convert(&mut m, Some(Kind::MULTIPART), "B"),
        "converted"
    );
    assert!(
        m.body_text().contains("name=\"n\"\r\n\r\n5\r\n")
            && m.body_text().contains("name=\"s\"\r\n\r\nv\r\n"),
        "parts"
    );
    let mut bad = HttpMessage::new(bytes(Some(
        "POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n[1,2",
    )));
    assert!(
        !BodyEncoding::convert(&mut bad, Some(Kind::FORM), "B"),
        "unreadable JSON"
    );
    assert_eq!(bad.body_text(), "[1,2", "left alone");
}

#[test]
fn a_url_encoded_body_becomes_multipart_with_decoded_values() {
    let mut m = post("application/x-www-form-urlencoded", "user=a+b&pw=%26x&flag");
    assert!(BodyEncoding::toggle(&mut m, "XB"), "changed");
    assert_eq!(
        m.header("Content-Type").as_deref(),
        Some("multipart/form-data; boundary=XB"),
        "content type"
    );
    assert_eq!(
        m.body_text(),
        "--XB\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\na b\r\n\
         --XB\r\nContent-Disposition: form-data; name=\"pw\"\r\n\r\n&x\r\n\
         --XB\r\nContent-Disposition: form-data; name=\"flag\"\r\n\r\n\r\n\
         --XB--\r\n",
        "multipart body"
    );
    assert_eq!(
        m.header("Content-Length").as_deref(),
        Some(m.body().len().to_string().as_str()),
        "length updated"
    );
}

#[test]
fn a_multipart_body_becomes_url_encoded_and_the_round_trip_is_lossless() {
    let mut m = post(
        "application/x-www-form-urlencoded",
        "user=a+b&pw=%26x%3D1&empty=",
    );
    BodyEncoding::toggle(&mut m, "XB");
    assert!(BodyEncoding::is_multipart(&m), "multipart after the first change");
    assert!(BodyEncoding::toggle(&mut m, "unused"), "changed back");
    assert_eq!(
        m.header("Content-Type").as_deref(),
        Some("application/x-www-form-urlencoded"),
        "content type"
    );
    assert_eq!(m.body_text(), "user=a+b&pw=%26x%3D1&empty=", "values re-encoded");
}

#[test]
fn file_parts_keep_their_field_name_and_a_quoted_boundary_is_read() {
    let body = "--b1\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n\
                Content-Type: text/plain\r\n\r\nhello\r\n--b1--\r\n";
    let mut m = post("multipart/form-data; boundary=\"b1\"", body);
    assert!(BodyEncoding::toggle(&mut m, "x"), "changed");
    assert_eq!(m.body_text(), "doc=hello", "the field name, not the file name");
}

#[test]
fn requests_with_nothing_to_convert_are_left_alone() {
    let mut get = HttpMessage::new(bytes(Some(
        "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
    )));
    assert!(!BodyEncoding::toggle(&mut get, "x"), "no body");
    let mut bad = post("multipart/form-data", "--b\r\nnot really");
    assert!(
        !BodyEncoding::toggle(&mut bad, "x"),
        "multipart with no boundary"
    );
    assert_eq!(bad.body_text(), "--b\r\nnot really", "unchanged");
}

#[test]
fn a_json_body_nested_far_too_deep_is_left_alone_not_a_stack_overflow() {
    let deep = format!(
        "{{\"a\":{}{}}}",
        "[".repeat(200_000),
        "]".repeat(200_000)
    );
    let mut m = post("application/json", &deep);
    assert!(
        !BodyEncoding::convert(&mut m, Some(Kind::FORM), "B"),
        "not converted"
    );
    assert_eq!(m.body_text(), deep, "unchanged");
    assert!(
        JsonValue::parse(&deep).is_err(),
        "the parser refuses it with a RuntimeException its callers catch"
    );
    let ordinary = format!(
        "{{\"a\":{}{}{}}}",
        "[".repeat(100),
        "1",
        "]".repeat(100)
    );
    assert_eq!(
        JsonValue::parse(&ordinary).unwrap().get("a").unwrap().kind(),
        JsonKind::Array,
        "ordinary nesting still parses"
    );
}
