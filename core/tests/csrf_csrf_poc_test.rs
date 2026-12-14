use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::csrf::csrf_poc::CsrfPoc;

fn req(raw: &str) -> HttpMessage {
    let raw = raw.replace('\n', "\r\n");
    HttpMessage::new(bytes(Some(raw.as_str())))
}

#[test]
fn a_urlencoded_post_becomes_an_auto_submitting_form() {
    let html = CsrfPoc::generate(
        &HttpService::new("bank.example.com".to_string(), 443, true),
        &req("POST /transfer HTTP/1.1\nHost: bank.example.com\nContent-Type: application/x-www-form-urlencoded\n\namount=100&to=mallory"),
    );
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(html.contains("method=\"POST\""), "POST form");
    assert!(
        html.contains("action=\"https://bank.example.com/transfer\""),
        "action url"
    );
    assert!(
        html.contains("name=\"amount\" value=\"100\""),
        "amount input"
    );
    assert!(html.contains("name=\"to\" value=\"mallory\""), "to input");
    assert!(
        html.contains("document.forms[0].submit()"),
        "auto-submit"
    );
}

#[test]
fn a_get_request_builds_a_get_form_from_the_query() {
    let html = CsrfPoc::generate(
        &HttpService::new("x.example".to_string(), 80, false),
        &req("GET /a?p=1&q=two HTTP/1.1\nHost: x.example\n\n"),
    );
    assert!(html.contains("method=\"GET\""), "GET form");
    assert!(html.contains("name=\"p\" value=\"1\""), "p input");
    assert!(html.contains("name=\"q\" value=\"two\""), "q input");
}

#[test]
fn a_json_body_becomes_a_fetch_poc_with_the_raw_body() {
    let html = CsrfPoc::generate(
        &HttpService::new("api.example".to_string(), 443, true),
        &req("POST /x HTTP/1.1\nHost: api.example\nContent-Type: application/json\n\n{\"a\":1}"),
    );
    assert!(html.contains("fetch("), "uses fetch");
    assert!(html.contains("application/json"), "content type set");
    assert!(
        html.contains("{\\\"a\\\":1}") || html.contains("{\"a\":1}"),
        "body included"
    );
}

#[test]
fn values_are_html_escaped_so_the_poc_cannot_be_broken_out_of() {
    let html = CsrfPoc::generate(
        &HttpService::new("x.example".to_string(), 80, false),
        &req("POST /a HTTP/1.1\nHost: x.example\nContent-Type: application/x-www-form-urlencoded\n\nx=%22%3E%3Cb%3E"),
    );
    assert!(
        !html.contains("\"><b>"),
        "raw break-out not present"
    );
    assert!(
        html.contains("&quot;&gt;&lt;b&gt;"),
        "escaped value"
    );
}

#[test]
fn utf_8_percent_encoded_form_values_survive_into_the_poc_not_mojibake() {
    let html = CsrfPoc::generate(
        &HttpService::new("x.example".to_string(), 80, false),
        &req("POST /a HTTP/1.1\nHost: x.example\nContent-Type: application/x-www-form-urlencoded\n\nname=caf%C3%A9"),
    );
    assert!(
        !html.contains("cafÃ©"),
        "value decoded as ISO-8859-1 mojibake"
    );
    assert!(
        html.contains("name=\"name\" value=\"café\""),
        "value decoded as UTF-8"
    );
}

#[test]
fn a_utf_8_json_body_is_reproduced_byte_for_byte_by_the_fetch_poc() {
    let mut raw = b"POST /x HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/json\r\n\r\n".to_vec();
    raw.extend_from_slice("{\"n\":\"café\"}".as_bytes());
    let html = CsrfPoc::generate(
        &HttpService::new("api.example".to_string(), 443, true),
        &HttpMessage::new(raw),
    );
    assert!(
        !html.contains("cafÃ©"),
        "JSON body decoded as ISO-8859-1 mojibake"
    );
    assert!(html.contains("café"), "JSON body kept as UTF-8 text");
}
