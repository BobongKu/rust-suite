use rustsuite_core::clickjack::clickjack_poc::ClickjackPoc;

/// Tests the clickjacking proof-of-concept generator.

#[test]
fn the_target_url_is_framed_and_the_decoy_carries_the_bait_text() {
    let html = ClickjackPoc::generate(
        Some("https://example.com/account"),
        60,
        40,
        120,
        Some("Win a prize"),
    );
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(
        html.contains("<iframe id=\"target\" src=\"https://example.com/account\">"),
        "expected iframe src"
    );
    assert!(html.contains(">Win a prize</div>"), "expected decoy text");
    assert!(
        html.contains("top: 120px;") && html.contains("left: 40px;"),
        "expected offsets applied"
    );
    assert!(
        html.contains("opacity: 0.6;"),
        "expected opacity from percentage"
    );
}

#[test]
fn opacity_is_clamped_to_the_0_100_range() {
    assert!(
        ClickjackPoc::generate(Some("http://x"), 250, 0, 0, None).contains("opacity: 1.0;"),
        "expected over 100 clamps to full"
    );
    assert!(
        ClickjackPoc::generate(Some("http://x"), -20, 0, 0, None).contains("opacity: 0.0;"),
        "expected under 0 clamps to none"
    );
}

#[test]
fn a_blank_decoy_falls_back_to_default_bait() {
    assert!(
        ClickjackPoc::generate(Some("http://x"), 50, 0, 0, Some("  ")).contains(">Click here</div>"),
        "expected default bait"
    );
}

#[test]
fn markup_in_the_url_or_bait_cannot_break_out_of_the_attribute_or_element() {
    let html = ClickjackPoc::generate(
        Some("http://x/\"><script>bad()</script>"),
        50,
        0,
        0,
        Some("<b>x</b>"),
    );
    assert!(
        !html.contains("<script>bad()</script>"),
        "expected url script not literal"
    );
    assert!(
        html.contains("&quot;&gt;&lt;script&gt;"),
        "expected url escaped"
    );
    assert!(
        html.contains(">&lt;b&gt;x&lt;/b&gt;</div>"),
        "expected bait escaped"
    );
}
