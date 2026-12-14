use std::time::Instant;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::decoder::transforms;

#[test]
fn html_decode_of_many_without_stays_linear() {
    // 400 KB, like "a=1&b=2&..." with 200k ampersands and no semicolon
    let input = bytes(Some(&"a&".repeat(200_000)));
    let started = Instant::now();
    let out = transforms::decode("html", &input).unwrap();
    let ms = started.elapsed().as_millis();
    assert!(
        out.len() == input.len(),
        "unchanged: expected <{}> but was <{}>",
        input.len(),
        out.len()
    );
    assert!(ms < 300, "expected html decode of 400 KB took {} ms", ms);
}
