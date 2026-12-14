use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use rustsuite_core::core::bytes::bytes;
use rustsuite_core::decoder::transforms::{self, TransformError};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

fn dec(input: &str) -> Vec<u8> {
    transforms::decode("base64", &bytes(Some(input))).unwrap()
}

fn utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// "decoded to [...]", "refused" or "threw <kind>", so one assertion can see every outcome.
fn outcome(input: &str) -> String {
    match transforms::decode("base64", &bytes(Some(input))) {
        Ok(data) => {
            let signed = data
                .iter()
                .map(|b| (*b as i8).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!("decoded to [{}]", signed)
        }
        Err(TransformError::Failure(_)) => "refused".to_string(),
        Err(e) => {
            let kind = match e {
                TransformError::Io(_) => "IOException",
                TransformError::NoSuchAlgorithm(_) => "NoSuchAlgorithmException",
                TransformError::Failure(_) => unreachable!(),
            };
            format!("threw {}", kind)
        }
    }
}

#[test]
fn the_url_safe_alphabet_decodes_to_the_bytes_it_stands_for() {
    let data = [0xfbu8, 0xff, 0xbf];
    let standard = STANDARD.encode(data); // +/+/  - both differing characters
    let url_safe = URL_SAFE.encode(data); // -_-_
    assert!(
        standard == "+/+/",
        "the sample uses both characters that differ: expected <+/+/> but was <{}>",
        standard
    );
    assert!(
        dec(&standard).as_slice() == data.as_slice(),
        "expected standard {}",
        standard
    );
    assert!(
        dec(&url_safe).as_slice() == data.as_slice(),
        "expected url-safe {}",
        url_safe
    );
}

#[test]
fn a_url_safe_token_without_padding_decodes_to_the_text_it_holds() {
    let token = "eyJxIjoiPz8_Pj4-In0"; // base64url of {"q":"???>>>"}
    let text = "{\"q\":\"???>>>\"}";
    assert!(
        token.contains('-') && token.contains('_'),
        "expected the token holds both characters that differ"
    );
    let actual = utf8(&dec(token));
    assert!(
        actual == text,
        "payload of {}: expected <{}> but was <{}>",
        token,
        text,
        actual
    );
}

#[test]
fn url_safe_tokens_of_every_length_round_trip() {
    // Note: java.util.Random(19) maps to rand's seeded StdRng; every generated token must
    // still round-trip to exactly the bytes that produced it.
    let mut random = StdRng::seed_from_u64(19);
    for size in 0..=70usize {
        let mut data = vec![0u8; size];
        random.fill_bytes(&mut data);
        let token = URL_SAFE_NO_PAD.encode(&data);
        assert!(
            dec(&token).as_slice() == data.as_slice(),
            "expected {} bytes as {}",
            size,
            token
        );
    }
}

#[test]
fn padding_may_be_left_off_and_whitespace_may_break_the_lines() {
    let actual = utf8(&dec("aGVsbG8"));
    assert!(
        actual == "hello",
        "unpadded: expected <hello> but was <{}>",
        actual
    );
    let actual = utf8(&dec("aGVs\r\nbG8"));
    assert!(
        actual == "hello",
        "wrapped and unpadded: expected <hello> but was <{}>",
        actual
    );
    let actual = utf8(&dec(" aGVsbG8= "));
    assert!(
        actual == "hello",
        "surrounded by spaces: expected <hello> but was <{}>",
        actual
    );
    let actual = dec("").len();
    assert!(
        actual == 0,
        "empty stays empty: expected <0> but was <{}>",
        actual
    );
}

#[test]
fn what_is_not_base64_is_refused_not_skipped() {
    for bad in [
        "!!!!",
        "aGVsbG8=!!!",
        "aGVs bG8=*",
        "a",
        "aGVsbG8=x",
        "aGVsbG8=-",
        "QQ==QQ==",
        "=",
    ] {
        let actual = outcome(bad);
        assert!(
            actual == "refused",
            "'{}': expected <refused> but was <{}>",
            bad,
            actual
        );
    }
}

#[test]
fn smart_decode_recognises_a_token_in_the_url_safe_alphabet() {
    let actual = transforms::guess(Some(&bytes(Some("+_-_"))));
    assert!(
        actual.as_deref() == Some(" base64"),
        "url-safe guess: expected < base64> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
}
