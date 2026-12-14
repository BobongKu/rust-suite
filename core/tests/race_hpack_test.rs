//! HPACK, the header compression of HTTP/2 (RFC 7541).

use rustsuite_core::core::bytes;
use rustsuite_core::race::h2::hpack::{Decoder, Encoder, HpackException};

const LOCATION: &str = "https://www.example.com";
const DATE_21: &str = "Mon, 21 Oct 2013 20:13:21 GMT";
const DATE_22: &str = "Mon, 21 Oct 2013 20:13:22 GMT";
const COOKIE: &str = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1";

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = vec![0u8; digits.len() / 2];
    for i in 0..out.len() {
        out[i] = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// Header fields from alternating names and values.
fn fields(names_and_values: &[&str]) -> Vec<[String; 2]> {
    let mut out: Vec<[String; 2]> = Vec::new();
    let mut i = 0;
    while i < names_and_values.len() {
        out.push([
            names_and_values[i].to_string(),
            names_and_values[i + 1].to_string(),
        ]);
        i += 2;
    }
    out
}

fn decode(decoder: &mut Decoder, block: &str) -> Vec<[String; 2]> {
    decoder
        .decode(&hex(block))
        .unwrap_or_else(|e| panic!("decoding {block} failed: {e}"))
}

fn encode(encoder: &Encoder, headers: &[[String; 2]]) -> Vec<u8> {
    encoder
        .encode(headers)
        .unwrap_or_else(|e| panic!("encoding failed: {e}"))
}

/// The message of the refusal, or a failure if the block was accepted.
fn refused<F: FnOnce() -> Result<(), HpackException>>(body: F) -> String {
    match body() {
        Err(e) => e.to_string(),
        Ok(()) => panic!("expected an HpackException"),
    }
}

fn expect_fields(actual: &[[String; 2]], expected: &[[String; 2]], what: &str) {
    assert_eq!(actual.len(), expected.len(), "{what}: field count");
    for i in 0..expected.len() {
        assert_eq!(actual[i][0], expected[i][0], "{what}: name of field {i}");
        assert_eq!(actual[i][1], expected[i][1], "{what}: value of field {i}");
    }
}

#[test]
fn the_four_field_representations_of_c2_decode() {
    expect_fields(
        &decode(
            &mut Decoder::new(4096),
            "400a637573746f6d2d6b65790d637573746f6d2d686561646572",
        ),
        &fields(&["custom-key", "custom-header"]),
        "C.2.1 literal with indexing",
    );
    expect_fields(
        &decode(&mut Decoder::new(4096), "040c2f73616d706c652f70617468"),
        &fields(&[":path", "/sample/path"]),
        "C.2.2 literal without indexing",
    );
    expect_fields(
        &decode(
            &mut Decoder::new(4096),
            "100870617373776f726406736563726574",
        ),
        &fields(&["password", "secret"]),
        "C.2.3 literal never indexed",
    );
    expect_fields(
        &decode(&mut Decoder::new(4096), "82"),
        &fields(&[":method", "GET"]),
        "C.2.4 indexed field",
    );
    expect_fields(
        &decode(&mut Decoder::new(4096), "bd"),
        &fields(&["www-authenticate", ""]),
        "the last static entry, index 61, with no value",
    );
}

#[test]
fn the_c2_header_lists_round_trip_through_our_encoder() {
    let lists = vec![
        fields(&["custom-key", "custom-header"]),
        fields(&[":path", "/sample/path"]),
        fields(&["password", "secret"]),
        fields(&[":method", "GET"]),
    ];
    let encoder = Encoder::new(4096);
    for list in &lists {
        let block = encode(&encoder, list);
        assert_eq!(
            block[0] & 0xff,
            0,
            "a literal without indexing starts with 0x00"
        );
        expect_fields(
            &decode(&mut Decoder::new(4096), &bytes::to_hex(&block)),
            list,
            &format!("round trip of {}", list[0][0]),
        );
    }
}

#[test]
fn the_c3_requests_without_huffman_decode_in_sequence() {
    let mut decoder = Decoder::new(4096);
    expect_fields(
        &decode(
            &mut decoder,
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
        ),
        &fields(&[
            ":method",
            "GET",
            ":scheme",
            "http",
            ":path",
            "/",
            ":authority",
            "www.example.com",
        ]),
        "C.3.1 first request",
    );
    expect_fields(
        &decode(&mut decoder, "8286 84be 5808 6e6f 2d63 6163 6865"),
        &fields(&[
            ":method",
            "GET",
            ":scheme",
            "http",
            ":path",
            "/",
            ":authority",
            "www.example.com",
            "cache-control",
            "no-cache",
        ]),
        "C.3.2 second request, :authority by dynamic index",
    );
    expect_fields(
        &decode(
            &mut decoder,
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ),
        &fields(&[
            ":method",
            "GET",
            ":scheme",
            "https",
            ":path",
            "/index.html",
            ":authority",
            "www.example.com",
            "custom-key",
            "custom-value",
        ]),
        "C.3.3 third request, :authority by an older index",
    );
}

#[test]
fn the_c4_requests_with_huffman_decode_in_sequence() {
    let mut decoder = Decoder::new(4096);
    expect_fields(
        &decode(&mut decoder, "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"),
        &fields(&[
            ":method",
            "GET",
            ":scheme",
            "http",
            ":path",
            "/",
            ":authority",
            "www.example.com",
        ]),
        "C.4.1 www.example.com",
    );
    expect_fields(
        &decode(&mut decoder, "8286 84be 5886 a8eb 1064 9cbf"),
        &fields(&[
            ":method",
            "GET",
            ":scheme",
            "http",
            ":path",
            "/",
            ":authority",
            "www.example.com",
            "cache-control",
            "no-cache",
        ]),
        "C.4.2 no-cache",
    );
    expect_fields(
        &decode(
            &mut decoder,
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ),
        &fields(&[
            ":method",
            "GET",
            ":scheme",
            "https",
            ":path",
            "/index.html",
            ":authority",
            "www.example.com",
            "custom-key",
            "custom-value",
        ]),
        "C.4.3 custom-key and custom-value",
    );
}

#[test]
fn the_c5_responses_decode_with_a_table_of_256_octets() {
    let mut decoder = Decoder::new(256);
    expect_fields(
        &decode(
            &mut decoder,
            "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420\
             3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65\
             7861 6d70 6c65 2e63 6f6d",
        ),
        &fields(&[
            ":status",
            "302",
            "cache-control",
            "private",
            "date",
            DATE_21,
            "location",
            LOCATION,
        ]),
        "C.5.1 first response",
    );
    expect_fields(
        &decode(&mut decoder, "4803 3330 37c1 c0bf"),
        &fields(&[
            ":status",
            "307",
            "cache-control",
            "private",
            "date",
            DATE_21,
            "location",
            LOCATION,
        ]),
        "C.5.2 second response, :status 302 evicted",
    );
    expect_fields(
        &decode(
            &mut decoder,
            "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133\
             3a32 3220 474d 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f\
             5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076\
             6572 7369 6f6e 3d31",
        ),
        &fields(&[
            ":status",
            "200",
            "cache-control",
            "private",
            "date",
            DATE_22,
            "location",
            LOCATION,
            "content-encoding",
            "gzip",
            "set-cookie",
            COOKIE,
        ]),
        "C.5.3 third response, evictions during the block",
    );
}

#[test]
fn the_c6_responses_with_huffman_decode_with_a_table_of_256_octets() {
    let mut decoder = Decoder::new(256);
    expect_fields(
        &decode(
            &mut decoder,
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81\
             66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
        ),
        &fields(&[
            ":status",
            "302",
            "cache-control",
            "private",
            "date",
            DATE_21,
            "location",
            LOCATION,
        ]),
        "C.6.1 first response",
    );
    expect_fields(
        &decode(&mut decoder, "4883 640e ffc1 c0bf"),
        &fields(&[
            ":status",
            "307",
            "cache-control",
            "private",
            "date",
            DATE_21,
            "location",
            LOCATION,
        ]),
        "C.6.2 second response, :status 302 evicted",
    );
    expect_fields(
        &decode(
            &mut decoder,
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a\
             839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5\
             291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        ),
        &fields(&[
            ":status",
            "200",
            "cache-control",
            "private",
            "date",
            DATE_22,
            "location",
            LOCATION,
            "content-encoding",
            "gzip",
            "set-cookie",
            COOKIE,
        ]),
        "C.6.3 third response, evictions during the block",
    );
}

#[test]
fn the_encoder_writes_literal_fields_without_indexing() {
    let long = "a".repeat(200);
    let headers = fields(&[
        ":method",
        "GET",
        ":path",
        "/race",
        "x-empty",
        "",
        "x-long",
        long.as_str(),
    ]);
    let block = encode(&Encoder::new(4096), &headers);
    assert_eq!(
        block[0] & 0xff,
        0x00,
        "the block opens with the 0x00 of a literal without indexing"
    );
    expect_fields(
        &decode(&mut Decoder::new(4096), &bytes::to_hex(&block)),
        &headers,
        "the same headers back",
    );
}

#[test]
fn a_field_is_its_0x00_byte_the_name_and_the_value() {
    let block = encode(&Encoder::new(4096), &fields(&["x-empty", ""]));
    assert_eq!(
        bytes::to_hex(&block),
        "0007782d656d70747900",
        "seven name octets and an empty value"
    );
}

#[test]
fn a_length_of_127_or_more_takes_a_continuation_octet() {
    let long = "a".repeat(200);
    let block = encode(&Encoder::new(4096), &fields(&["x-long", long.as_str()]));
    assert_eq!(
        block.len(),
        210,
        "zero, lengths, six name octets and 200 value octets"
    );
    assert_eq!(block[8] & 0xff, 0x7f, "the 7-bit prefix is filled");
    assert_eq!(
        block[9] & 0xff,
        (200 - 127) as u8,
        "the rest follows in the next octet"
    );
}

#[test]
fn a_dynamic_table_size_update_evicts_and_is_honoured() {
    let mut decoder = Decoder::new(4096);
    decode(&mut decoder, "4001610131"); // a: 1, 34 octets
    decode(&mut decoder, "4001620132"); // b: 2, 34 octets
    decode(&mut decoder, "4001630133"); // c: 3, 34 octets, the table is 102
    expect_fields(
        &decode(&mut decoder, "3f45be"),
        &fields(&["c", "3"]),
        "a ceiling of 100 drops the oldest; index 62 is still the newest",
    );
    assert!(
        refused(|| decoder.decode(&hex("c0")).map(|_| ())).contains("index 64"),
        "the dropped entry can no longer be referenced"
    );
}

#[test]
fn an_index_past_the_table_is_refused() {
    assert!(
        refused(|| Decoder::new(4096).decode(&hex("be")).map(|_| ())).contains("62"),
        "index 62 with an empty dynamic table"
    );
    assert!(
        refused(|| Decoder::new(4096).decode(&hex("80")).map(|_| ())).contains("index 0"),
        "index zero is never valid"
    );
}

#[test]
fn bad_huffman_padding_is_refused() {
    assert!(
        refused(|| Decoder::new(4096).decode(&hex("00016181ff")).map(|_| ())).contains("padding"),
        "eight one-bits cannot be padding, which stops at seven"
    );
    assert!(
        refused(|| Decoder::new(4096)
            .decode(&hex("00016184ffffffff"))
            .map(|_| ()))
        .contains("EOS"),
        "the EOS code itself"
    );
}

#[test]
fn a_truncated_block_is_refused() {
    assert!(
        refused(|| Decoder::new(4096).decode(&hex("00")).map(|_| ())).contains("truncated"),
        "a name with no length"
    );
    assert!(
        refused(|| Decoder::new(4096)
            .decode(&hex("0005616263"))
            .map(|_| ()))
        .contains("truncated"),
        "a value shorter than its length"
    );
    assert!(
        refused(|| Decoder::new(4096).decode(&hex("ff")).map(|_| ())).contains("truncated"),
        "an integer with no continuation"
    );
}

#[test]
fn a_table_size_above_the_limit_or_after_a_field_is_refused() {
    assert!(
        refused(|| Decoder::new(256).decode(&hex("3fe11f")).map(|_| ())).contains("4096"),
        "a ceiling of 4096 against the allowed 256"
    );
    assert!(
        refused(|| Decoder::new(4096).decode(&hex("823f45")).map(|_| ())).contains("after"),
        "a size update after the first header field"
    );
}

#[test]
fn a_realistic_response_block_decodes() {
    let mut decoder = Decoder::new(4096);
    let date = "Mon, 08 Dec 2026 12:00:00 GMT";
    let mut block = String::from("88");
    block.push_str("5f18");
    block.push_str(&bytes::to_hex(&bytes::bytes(Some(
        "text/html; charset=utf-8",
    ))));
    block.push_str("5c04");
    block.push_str(&bytes::to_hex(&bytes::bytes(Some("1234"))));
    block.push_str("611d");
    block.push_str(&bytes::to_hex(&bytes::bytes(Some(date))));
    expect_fields(
        &decode(&mut decoder, &block),
        &fields(&[
            ":status",
            "200",
            "content-type",
            "text/html; charset=utf-8",
            "content-length",
            "1234",
            "date",
            date,
        ]),
        "the response",
    );
    expect_fields(
        &decode(&mut decoder, "bebfc0"),
        &fields(&[
            "date",
            date,
            "content-length",
            "1234",
            "content-type",
            "text/html; charset=utf-8",
        ]),
        "the same fields by dynamic index in the next block",
    );
}
