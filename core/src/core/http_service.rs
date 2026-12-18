//! Identifies a remote endpoint: host, port, and whether TLS is used.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use url::Url;

// Note: HttpService is an immutable Java value object; Clone avoids repeating 3-field copies.
#[derive(Clone)]
pub struct HttpService {
    host: String,
    port: i32,
    secure: bool,
    // Per-connection destination for transparent capture. Host remains the HTTP/TLS authority.
    pub(crate) original_ip: Option<std::net::IpAddr>,
}

// Note: Java's serialVersionUID has no Rust equivalent; Java serialization is not ported.
// Note: the constructor maps a null host to ""; Rust has no null, so `host` is non-nullable.
impl HttpService {
    pub fn new(host: String, port: i32, secure: bool) -> Self {
        Self { host, port, secure, original_ip: None }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> i32 {
        self.port
    }

    pub fn secure(&self) -> bool {
        self.secure
    }

    pub fn protocol(&self) -> &'static str {
        if self.secure {
            "https"
        } else {
            "http"
        }
    }

    pub fn default_port(&self) -> bool {
        self.port == if self.secure { 443 } else { 80 }
    }

    /// e.g. https://example.org or http://example.org:8080
    pub fn url(&self) -> String {
        let port = if self.default_port() {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        format!("{}://{}{}", self.protocol(), self.host, port)
    }
}

impl fmt::Display for HttpService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.url())
    }
}

// Note: Java String.equalsIgnoreCase/toLowerCase → to_lowercase comparison; host case is ignored.
impl PartialEq for HttpService {
    fn eq(&self, o: &Self) -> bool {
        self.port == o.port
            && self.secure == o.secure
            && self.host.to_lowercase() == o.host.to_lowercase()
    }
}

impl Eq for HttpService {}

// Note: Objects.hash(host.toLowerCase(), port, secure) → hashes the same three values in order.
impl Hash for HttpService {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.to_lowercase().hash(state);
        self.port.hash(state);
        self.secure.hash(state);
    }
}

// Note: Comparable<HttpService>.compareTo → Ord with the same key order
// (host ignore-case, then Integer.compare(port), then Boolean.compare(secure)).
impl Ord for HttpService {
    fn cmp(&self, o: &Self) -> Ordering {
        let c = self.host.to_lowercase().cmp(&o.host.to_lowercase());
        if c != Ordering::Equal {
            return c;
        }
        let c = self.port.cmp(&o.port);
        if c != Ordering::Equal {
            return c;
        }
        self.secure.cmp(&o.secure)
    }
}

impl PartialOrd for HttpService {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl HttpService {
    pub fn of(host: String, port: i32, secure: bool) -> Self {
        HttpService::new(host, port, secure)
    }

    /// Parse "https://host:port" style strings. Returns null when unparseable.
    // Note: java.net.URI.create → url::Url. url follows WHATWG URL, so the reported host is
    // lowercased and IDNA-normalized (Java keeps the original case); "http:example.org" parses as
    // absolute with a default host where Java has no scheme; a non-special scheme with an empty
    // authority yields host "" where Java's getHost() is null; trim() also strips Unicode
    // whitespace where Java trims only chars <= ' '. Unparseable input still yields None.
    pub fn parse(url: &str) -> Option<HttpService> {
        let input = java_trim(url);
        // Note: java.net.URI treats a scheme with no "//" as opaque; getHost() is null,
        // so HttpService.parse returns null for it, while WHATWG Url may invent an authority.
        if let Some(colon) = input.find(':') {
            if colon > 0 {
                let rest = &input[colon + 1..];
                if !rest.starts_with("//") {
                    return None;
                }
                if rest.len() == 2 || rest[2..].starts_with('/') {
                    return None;
                }
            }
        }
        let u = Url::parse(input).ok()?;
        // Note: url::Url accepts only absolute URLs, so getScheme() is never null.
        let scheme = u.scheme();
        let sec = scheme.eq_ignore_ascii_case("https");
        let mut p = match u.port() {
            Some(p) => p as i32,
            None => -1,
        };
        if p == -1 {
            p = if sec { 443 } else { 80 };
        }
        let host = u.host_str()?;
        if host.is_empty() {
            return None;
        }
        Some(HttpService::new(host.to_string(), p, sec))
    }
}

// Note: String.trim() strips every char <= U+0020; str::trim strips Unicode whitespace.
fn java_trim(url: &str) -> &str {
    url.trim_matches(|c: char| (c as u32) <= 0x20)
}
