//! What the request and the response read from a message in the same way.

use encoding_rs::{Encoding, UTF_8};

use crate::core::http_message::HttpMessage;

// Note: Java's package-private `final class Messages` with a private constructor becomes
// module functions; pub(crate) stands in for Java's package-private scope.

pub(crate) fn headers(m: &HttpMessage) -> Vec<String> {
    // Note: Java's List.copyOf(...) makes an unmodifiable copy; header_lines() already
    // returns an owned Vec, so there is nothing to freeze.
    m.header_lines()
}

pub(crate) fn body_text(m: &HttpMessage) -> String {
    // Note: Java's new String(bytes, charset) replaces malformed input with U+FFFD;
    // encoding_rs's decode_without_bom_handling replaces the same way. It is used instead of
    // decode() because decode() sniffs and strips a BOM, while Java's decoder for the named
    // charset keeps it (except UTF-16/UTF-32, where the BOM is part of the charset).
    let body = m.body();
    let (text, _) = charset(m).decode_without_bom_handling(&body);
    text.into_owned()
}

/// The declared charset when Java knows it, else UTF-8.
pub(crate) fn charset(m: &HttpMessage) -> &'static Encoding {
    let name = m.charset_name();
    if !name.is_empty() {
        // Note: Charset.forName throws IllegalCharsetNameException or
        // UnsupportedCharsetException (both RuntimeException) for an illegal or unknown name and
        // the catch falls through to UTF-8; Encoding::for_label returns None for the same labels.
        // encoding_rs resolves WHATWG labels, so "iso-8859-1"/"latin1" mean windows-1252 and
        // "utf-16" means UTF-16LE where Java's charsets are distinct; a label that is unknown to
        // both still falls back to UTF-8 as in Java.
        if let Some(cs) = Encoding::for_label(name.as_bytes()) {
            return cs;
        }
    }
    UTF_8
}
