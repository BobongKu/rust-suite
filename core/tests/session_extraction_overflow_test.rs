use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::session::cookie_jar::CookieJar;
use rustsuite_core::session::extraction::{Extraction, From};

/// A macro's regex extraction runs a user pattern over a response body the
/// target controls. A pattern with a repeated alternation (the usual way to
/// match across lines) recurses once per character in java.util.regex, so a
/// large body throws StackOverflowError. Extraction.extract only catches
/// Exception, and so does HttpClient around the session hook, so the Error
/// escapes into whatever tool thread sent the request.

#[test]
fn a_backtracking_extraction_regex_on_a_large_body_yields_no_value_not_a_stack_overflow_error() {
    let mut body = String::from("<input name=\"csrf\" value=\"");
    for _ in 0..200_000 {
        body.push('a');
    }
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let resp = HttpMessage::new(bytes(Some(&raw)));
    let ex = Extraction::of("csrf", From::REGEX, "name=\"csrf\" value=\"((?:.|\\n)*?)\"");
    // Note: Java wraps the call in `catch (StackOverflowError)` and fails the test with
    // "extract threw StackOverflowError on a 200 KB body". Rust cannot catch a stack overflow; the
    // approved fancy_regex engine runs this pattern (no lookaround, no backreference) on its
    // linear delegate, so the per-character recursion Java's Pattern performs does not exist.
    let v = ex.extract(Some(&resp), &CookieJar::new());
    // Note: Rust assert! preserves Expect.isNull's exact failure message.
    assert!(
        v.is_none(),
        "no closing quote, so nothing extracted: expected null but was <{}>",
        v.as_deref().unwrap_or("")
    );
}
