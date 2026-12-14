//! Builds a clickjacking proof of concept: an HTML page that loads a target URL
//! in an iframe under a semi-transparent decoy, so a tester can see at a glance
//! whether the target refuses to be framed (a correct `X-Frame-Options` or
//! `Content-Security-Policy: frame-ancestors`) or sits inside the frame,
//! which is the finding. This is the engagement-tool equivalent of the
//! reference's clickjacking recorder, without its browser capture step.
//!
//! Pure text, no Swing or network, so it is unit tested.

/// Builds a clickjacking proof of concept.
// Note: Java's private ClickjackPoc() {} constructor has no Rust counterpart; the type has no state.
pub struct ClickjackPoc;

impl ClickjackPoc {
    /// The overlay opacity is a percentage; these keep it visible but see-through.
    pub const MIN_OPACITY: i32 = 0;
    pub const MAX_OPACITY: i32 = 100;

    /// An HTML page that frames `target_url`. `opacity` (0-100) sets
    /// how solid the decoy overlay is, `offset_x`/`offset_y` nudge it
    /// over the control the tester wants to line up, and `decoy_text` is the
    /// bait shown on the overlay.
    pub fn generate(
        target_url: Option<&str>,
        opacity: i32,
        offset_x: i32,
        offset_y: i32,
        decoy_text: Option<&str>,
    ) -> String {
        let op = Self::MIN_OPACITY.max(Self::MAX_OPACITY.min(opacity));
        let frac = op as f64 / 100.0;
        // Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
        let url = Self::esc(Some(java_trim(target_url.unwrap_or(""))));
        // Note: Java String.isBlank uses Character.isWhitespace, not Rust's Unicode White_Space.
        let bait = Self::esc(Some(match decoy_text {
            Some(t) if !java_is_blank(t) => t,
            _ => "Click here",
        }));
        let mut html = String::new();
        html.push_str("<!doctype html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n");
        html.push_str("<title>Clickjacking proof of concept</title>\n<style>\n");
        html.push_str("  body { margin: 0; font-family: sans-serif; }\n");
        html.push_str("  #decoy {\n");
        html.push_str("    position: absolute;\n");
        html.push_str("    top: ");
        html.push_str(&offset_y.to_string());
        html.push_str("px;\n");
        html.push_str("    left: ");
        html.push_str(&offset_x.to_string());
        html.push_str("px;\n");
        html.push_str("    z-index: 2;\n");
        html.push_str("    padding: 12px 20px;\n");
        html.push_str("    background: #26639c;\n");
        html.push_str("    color: #fff;\n");
        html.push_str("    font-size: 18px;\n");
        html.push_str("    border-radius: 4px;\n");
        html.push_str("    pointer-events: none;\n");
        html.push_str("  }\n");
        html.push_str("  #target {\n");
        html.push_str("    position: absolute;\n");
        html.push_str("    top: 0;\n");
        html.push_str("    left: 0;\n");
        html.push_str("    width: 100%;\n");
        html.push_str("    height: 100%;\n");
        html.push_str("    border: 0;\n");
        html.push_str("    z-index: 1;\n");
        html.push_str("    opacity: ");
        html.push_str(&Self::trim(frac));
        html.push_str(";\n");
        html.push_str("  }\n");
        html.push_str("</style>\n</head>\n<body>\n");
        html.push_str("  <div id=\"decoy\">");
        html.push_str(&bait);
        html.push_str("</div>\n");
        html.push_str("  <iframe id=\"target\" src=\"");
        html.push_str(&url);
        html.push_str("\"></iframe>\n");
        html.push_str(
            "  <p style=\"position:absolute;bottom:8px;left:8px;z-index:3;color:#555;font-size:12px\">\n",
        );
        html.push_str(
            "    If the target site appears above, it can be framed and is a clickjacking candidate.\n",
        );
        html.push_str("    If this area stays blank, the site refuses framing.\n");
        html.push_str("  </p>\n");
        html.push_str("</body>\n</html>\n");
        html
    }

    fn trim(d: f64) -> String {
        // Note: String.format("%.2f") is java.util.Locale.ROOT and HALF_UP; op/100 has at
        // most two exact decimals, so the third decimal is never a tie and the rounding mode
        // cannot differ.
        let mut s = format!("{:.2}", d);
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.push('0');
        }
        s
    }

    pub(crate) fn esc(s: Option<&str>) -> String {
        let Some(s) = s else { return String::new() };
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode
// White_Space; mirror it for exact isBlank parity.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL,
// NBSP, FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}
