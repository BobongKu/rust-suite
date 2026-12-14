use std::io::Cursor;

use rustsuite_core::proxy::web_socket_frame::WebSocketFrame;

/// Tests the WebSocket frame codec: encode then read must round-trip the payload
/// in both masked (client-to-server) and unmasked (server-to-client) directions,
/// across the three length encodings, and masked bytes must differ on the wire.

fn round_trip(payload: &[u8], mask: bool) -> Vec<u8> {
    let wire = WebSocketFrame::encode(true, 1, Some(payload), mask);
    // Note: Java's ByteArrayInputStream maps to std::io::Cursor.
    let mut input = Cursor::new(wire);
    let f = WebSocketFrame::read(&mut input).unwrap();
    // Note: Rust's Option<T> stands in for Expect.notNull(f, "frame read back").
    match f {
        Some(frame) => frame.payload,
        None => panic!("frame read back: expected a value but was null"),
    }
}

#[test]
fn a_masked_text_frame_round_trips_to_the_same_payload() {
    let p = b"hello websocket".to_vec();
    assert!(round_trip(&p, true) == p, "expected masked round-trip");
}

#[test]
fn an_unmasked_frame_round_trips_to_the_same_payload() {
    let p = b"server says hi".to_vec();
    assert!(round_trip(&p, false) == p, "expected unmasked round-trip");
}

#[test]
fn the_16_bit_and_64_bit_length_encodings_round_trip() {
    let mut medium = vec![0u8; 1000]; // uses the 126 / 16-bit length
    let mut large = vec![0u8; 70000]; // uses the 127 / 64-bit length
    for i in 0..medium.len() {
        medium[i] = (i & 0xFF) as u8;
    }
    for i in 0..large.len() {
        large[i] = (i * 7 & 0xFF) as u8;
    }
    assert!(
        round_trip(&medium, true) == medium,
        "expected 1000-byte masked"
    );
    assert!(
        round_trip(&large, false) == large,
        "expected 70000-byte unmasked"
    );
}

#[test]
fn masking_actually_obscures_the_payload_on_the_wire() {
    let p = b"secret".to_vec();
    let wire = WebSocketFrame::encode(true, 1, Some(&p), true);
    // The literal payload must not appear verbatim in a masked frame.
    let verbatim = index_of(&wire, &p) >= 0;
    assert!(!verbatim, "expected not masked payload present verbatim");
}

fn index_of(hay: &[u8], needle: &[u8]) -> i32 {
    let mut i = 0usize;
    'outer: while i + needle.len() <= hay.len() {
        let mut j = 0usize;
        while j < needle.len() {
            if hay[i + j] != needle[j] {
                i += 1;
                continue 'outer;
            }
            j += 1;
        }
        return i as i32;
    }
    -1
}
