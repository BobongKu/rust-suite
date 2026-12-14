//! How a request is put on the wire. HTTP/1.x is the byte-exact raw path and the
//! default; the HTTP/2 modes delegate to the JDK's HTTP client, which negotiates
//! ALPN and manages HPACK. The one exception is a parallel group send over
//! HTTP/2, which uses `opensuite.race.h2` to write its own frames so the
//! final frame of every stream can leave in one write.

use std::fmt;

// Note: Java enums carry identity equality and are never mutated; Clone/Copy/PartialEq/Eq
// give the same value semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMode {
    /// Byte-exact HTTP/1.x over a raw socket (default).
    Http1,
    /// HTTP/2, negotiated over TLS ALPN.
    Http2,
    /// HTTP/2 without requiring ALPN (prior knowledge; best effort).
    Http2IgnoreAlpn,
    /// Negotiate the best protocol, falling back to HTTP/1.1.
    Auto,
}

// Note: Java's `@Override public String toString()` maps to Display.
impl fmt::Display for HttpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HttpMode::Http1 => "HTTP/1",
            HttpMode::Http2 => "HTTP/2",
            HttpMode::Http2IgnoreAlpn => "HTTP/2 (no ALPN)",
            HttpMode::Auto => "auto",
        })
    }
}
