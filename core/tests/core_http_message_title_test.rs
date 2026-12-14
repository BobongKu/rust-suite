use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::testkit::small_stack;

/// A body an order of magnitude past what could overflow a ~1 MB stack.
const LARGE_BODY_CHARS: usize = 200_000;

fn html(body: &str) -> HttpMessage {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let raw = head.to_string() + body;
    HttpMessage::new(bytes(Some(&raw)))
}

#[test]
fn extracts_and_collapses_the_title() {
    let m = html("<html><head><TITLE id=\"t\">\n  Hello\n  there </TITLE></head><body>x</body></html>");
    let actual = m.html_title();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "Hello there",
        "title: expected <Hello there> but was <{}>",
        actual
    );
}

#[test]
fn a_body_with_no_closing_tag_yields_no_title() {
    let body = "<html><head><title>never closed".to_string()
        + "x".repeat(LARGE_BODY_CHARS).as_str()
        + "</head></html>";
    let actual = html(&body).html_title();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "",
        "no title without a closing tag: expected <> but was <{}>",
        actual
    );
}

#[test]
fn title_hunting_on_a_huge_body_holds_on_a_small_stack() {
    // The old regex overflowed hunting the closing tag across a large
    // body; the scan cannot.
    let m = html(&("<html><head><title>opened".to_string() + "x".repeat(LARGE_BODY_CHARS).as_str()));
    let escaped = small_stack::probe(move || {
        let _ = m.html_title();
    });
    // Note: Option carries SmallStack's nullable Throwable; None renders as Java's null.
    assert!(
        escaped.is_none(),
        "expected nothing escaped the scan: {}",
        escaped.as_deref().unwrap_or("null")
    );
}

#[test]
fn a_body_with_no_title_tag_and_a_non_html_body_yield_nothing() {
    let actual = html("<html><body>plain</body></html>").html_title();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "",
        "no title tag: expected <> but was <{}>",
        actual
    );
    let actual = HttpMessage::new(bytes(Some(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
    )))
    .html_title();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "",
        "non-HTML content type: expected <> but was <{}>",
        actual
    );
}
