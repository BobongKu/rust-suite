use rustsuite_core::core::bytes::{bytes, str};
use rustsuite_core::core::http_message::HttpMessage;

fn response(content_type: &str, body: &[u8]) -> HttpMessage {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
        content_type,
        body.len()
    );
    let mut raw = bytes(Some(&head));
    raw.extend_from_slice(body);
    HttpMessage::new(raw)
}

#[test]
fn the_charset_is_read_off_the_content_type() {
    let actual = response("text/javascript; charset=UTF-8", &[]).charset_name();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "UTF-8",
        "charset from a parameter: expected <UTF-8> but was <{}>",
        actual
    );
    let actual = response("text/html;charset=\"iso-8859-15\"", &[]).charset_name();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "iso-8859-15",
        "a quoted charset has its quotes taken off: expected <iso-8859-15> but was <{}>",
        actual
    );
    let actual = response("application/json", &[]).charset_name();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "",
        "no charset named: expected <> but was <{}>",
        actual
    );
}

#[test]
fn a_utf_8_body_reads_as_the_text_that_was_sent() {
    let turkish = "berfin sönmez bursa / kasım ayı artış";
    let m = response("text/javascript; charset=UTF-8", turkish.as_bytes());
    let shown = String::from_utf8_lossy(m.raw()).to_string();
    // Note: Rust assert! preserves Expect.isTrue's comparison and exact failure message.
    assert!(shown.contains(turkish), "expected the body reads back as it was sent");
    // The old behaviour, kept here so the failure mode stays recognisable.
    let as_latin1 = str(Some(m.raw()));
    assert!(
        as_latin1.contains("sÃ¶nmez"),
        "expected reading UTF-8 as ISO-8859-1 is what produced the mojibake"
    );
}

#[test]
fn bytes_that_are_not_valid_in_the_declared_charset_round_trip_anyway() {
    // A body claiming UTF-8 but carrying a stray 0xFF must not be
    // decoded as UTF-8, or an edit would write back a replacement char.
    let bad: [u8; 4] = [0xFF, 0xFE, b'o', b'k'];
    let m = response("text/plain; charset=UTF-8", &bad);
    let latin1 = str(Some(m.raw()));
    let back = bytes(Some(&latin1));
    // Note: Rust assert! preserves Expect.isTrue's comparison and exact failure message.
    assert!(
        m.raw() == back.as_slice(),
        "expected ISO-8859-1 round-trips every byte untouched"
    );
}
