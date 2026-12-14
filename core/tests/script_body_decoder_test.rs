//! A check reads a response as text, whatever encoding the server used: it is
//! decoded on a copy, never in the stored entry, and never past a size limit.

use std::io::Write;
use std::time::Instant;

use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_client;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::script::body_decoder::BodyDecoder;

const LIMIT: i32 = 2 * 1024 * 1024;

fn response(encoding: Option<&str>, body: &[u8]) -> HttpMessage {
    let head = format!(
        "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\n\r\n",
        match encoding {
            None => String::new(),
            Some(e) => format!("Content-Encoding: {e}\r\n"),
        },
        body.len()
    );
    let mut raw = bytes::bytes(Some(&head));
    raw.extend_from_slice(body);
    HttpMessage::new(raw)
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut g = GzEncoder::new(&mut out, Compression::default());
    g.write_all(b).unwrap();
    g.finish().unwrap();
    out
}

fn deflate(b: &[u8], raw: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if raw {
        let mut d = DeflateEncoder::new(&mut out, Compression::default());
        d.write_all(b).unwrap();
        d.finish().unwrap();
    } else {
        let mut d = ZlibEncoder::new(&mut out, Compression::default());
        d.write_all(b).unwrap();
        d.finish().unwrap();
    }
    out
}

/// "hello" as a brotli stream.
const BROTLI_HELLO: [u8; 9] = [0x0b, 0x02, 0x80, b'h', b'e', b'l', b'l', b'o', 0x03];

#[test]
fn gzip_brotli_zlib_and_raw_deflate_bodies_are_decoded() {
    let plain = bytes::bytes(Some("key AKIAABCDEFGHIJKLMNOP here"));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("gzip", gzip(&plain)),
        ("deflate", deflate(&plain, false)),
        ("deflate", deflate(&plain, true)),
    ];
    for (encoding, body) in cases {
        let d = BodyDecoder::decode(&response(Some(encoding), &body), LIMIT);
        assert_eq!(
            d.message.body_text(),
            "key AKIAABCDEFGHIJKLMNOP here",
            "{encoding} body"
        );
        assert!(
            d.message.header("Content-Encoding").is_none(),
            "the header is gone"
        );
        let expected_length = plain.len().to_string();
        assert_eq!(
            d.message.header("Content-Length").as_deref(),
            Some(expected_length.as_str()),
            "length follows"
        );
        assert!(!d.too_large, "not too large");
    }
    assert_eq!(
        BodyDecoder::decode(&response(Some("br"), &BROTLI_HELLO), LIMIT)
            .message
            .body_text(),
        "hello",
        "brotli body"
    );
}

#[test]
fn stacked_encodings_are_undone_last_to_first() {
    let plain = bytes::bytes(Some("stacked"));
    let body = gzip(&deflate(&plain, false));
    let d = BodyDecoder::decode(&response(Some("deflate, gzip"), &body), LIMIT);
    assert_eq!(d.message.body_text(), "stacked", "both undone");
}

#[test]
fn the_stored_response_is_not_altered() {
    let stored = response(Some("gzip"), &gzip(&bytes::bytes(Some("secret"))));
    let before = stored.raw().to_vec();
    BodyDecoder::decode(&stored, LIMIT);
    assert_eq!(stored.raw(), before.as_slice(), "the bytes are the same");
    assert_eq!(
        stored.header("Content-Encoding").as_deref(),
        Some("gzip"),
        "still encoded"
    );
}

#[test]
fn a_body_that_decodes_to_far_more_than_the_limit_is_stopped_at_it() {
    let mut out = Vec::new();
    {
        let mut g = GzEncoder::new(&mut out, Compression::default());
        let zeros = vec![0u8; 1 << 20];
        for _ in 0..300 {
            g.write_all(&zeros).unwrap();
        }
        g.finish().unwrap();
    }
    let start = Instant::now();
    let d = BodyDecoder::decode(&response(Some("gzip"), &out), LIMIT);
    assert!(d.too_large, "too large");
    assert!(
        start.elapsed().as_millis() < 2000,
        "stopped early"
    );
}

#[test]
fn a_body_that_will_not_decode_is_given_as_received() {
    let junk = bytes::bytes(Some("this is not gzip"));
    let d = BodyDecoder::decode(&response(Some("gzip"), &junk), LIMIT);
    assert_eq!(d.message.body_text(), "this is not gzip", "as received");
    assert_eq!(
        d.message.header("Content-Encoding").as_deref(),
        Some("gzip"),
        "header kept"
    );
    assert!(!d.too_large, "not too large");
    assert_eq!(
        BodyDecoder::decode(&response(Some("zstd"), &junk), LIMIT)
            .message
            .body_text(),
        "this is not gzip",
        "an unknown encoding too"
    );
}

#[test]
fn an_unencoded_body_over_the_limit_is_too_large_and_one_under_it_is_not() {
    assert!(
        BodyDecoder::decode(&response(None, &vec![0u8; 3 * 1024 * 1024]), LIMIT).too_large,
        "3 MB"
    );
    assert!(
        !BodyDecoder::decode(&response(None, &vec![0u8; 1000]), LIMIT).too_large,
        "1 KB"
    );
    assert!(
        !BodyDecoder::decode(&response(Some("identity"), &vec![0u8; 1000]), LIMIT).too_large,
        "identity"
    );
}

#[test]
fn an_empty_body_that_is_said_to_be_encoded_is_left_alone() {
    let d = BodyDecoder::decode(&response(Some("gzip"), &[]), LIMIT);
    assert!(!d.too_large, "not too large");
    assert_eq!(
        d.message.header("Content-Encoding").as_deref(),
        Some("gzip"),
        "nothing was decoded"
    );
}

#[test]
fn the_rest_of_the_suite_decodes_a_body_the_same_way_and_still_leaves_one_that_will_not_decode() {
    let plain = bytes::bytes(Some("stacked"));
    let mut both = response(Some("deflate, gzip"), &gzip(&deflate(&plain, false)));
    http_client::unpack(&mut both);
    assert_eq!(both.body_text(), "stacked", "stacked encodings are undone");
    assert!(
        both.header("Content-Encoding").is_none(),
        "the header is gone"
    );
    let mut raw = response(Some("deflate"), &deflate(&plain, true));
    http_client::unpack(&mut raw);
    assert_eq!(raw.body_text(), "stacked", "a raw deflate body too");
    let mut junk = response(Some("gzip"), &bytes::bytes(Some("not gzip")));
    http_client::unpack(&mut junk);
    assert_eq!(junk.body_text(), "not gzip", "left as received");
    assert_eq!(
        junk.header("Content-Encoding").as_deref(),
        Some("gzip"),
        "with its header"
    );
}
