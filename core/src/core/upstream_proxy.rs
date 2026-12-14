use std::fmt;

use regex::Regex;

use super::http_service::HttpService;

// Note: Rust has no nested enum declarations; UpstreamProxy.Type is module-level Type.
// Copy/PartialEq/Eq preserve Java enum value use, and Debug preserves its HTTP/SOCKS names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Type {
    HTTP,
    SOCKS,
}

/// One upstream-proxy rule: for destinations matching the host pattern, route
/// outbound traffic through this HTTP (CONNECT) or SOCKS proxy.
#[derive(Clone)]
pub struct UpstreamProxy {
    pub enabled: bool,
    pub r#type: Option<Type>,
    pub host: Option<String>,
    pub port: i32,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub host_pattern: Option<String>,
}

impl UpstreamProxy {
    pub fn new() -> Self {
        Self {
            enabled: true,
            r#type: Some(Type::HTTP),
            host: Some(String::new()),
            port: 8080,
            user: Some(String::new()),
            pass: Some(String::new()),
            host_pattern: Some(String::new()),
        }
    }

    // Note: Java's nullable HttpService parameter maps to Option<&HttpService>.
    pub fn matches(&self, svc: Option<&HttpService>) -> bool {
        // Note: Java's host.isEmpty() throws NPE for null; unwrap reproduces that.
        if !self.enabled || self.host.as_ref().unwrap().is_empty() || svc.is_none() {
            return false;
        }
        // Note: Java's `hostPattern == null` guard short-circuits to true before isBlank().
        let Some(host_pattern) = self.host_pattern.as_ref() else {
            return true;
        };
        if java_is_blank(host_pattern) {
            return true;
        }
        let svc = svc.unwrap();
        // Note: HttpService::host() is non-nullable, so its Java null fallback is unnecessary.
        Self::host_glob(
            &java_trim(host_pattern).to_lowercase(),
            &svc.host().to_lowercase(),
        )
    }

    fn host_glob(pat: &str, host: &str) -> bool {
        if pat.starts_with("*.") {
            let base = &pat[2..];
            return host == base || host.ends_with(&format!(".{}", base));
        }
        if pat.contains('*') {
            let mut rx = String::new();
            let pieces = pat.split('*');
            for (i, piece) in pieces.enumerate() {
                if i > 0 {
                    // Note: Java regex `.` excludes line terminators U+000A, U+000D,
                    // U+0085, U+2028, U+2029; regex `.` excludes only U+000A.
                    rx.push_str(r"[^\n\r\x{85}\x{2028}\x{2029}]*");
                }
                // Note: Pattern.quote and regex::escape both quote a literal regex fragment.
                rx.push_str(&regex::escape(piece));
            }
            // Note: Java String.matches requires a full match; \A and \z impose it here.
            return match Regex::new(&format!(r"\A(?:{})\z", rx)) {
                Ok(re) => re.is_match(host),
                Err(_) => host.contains(pat.replace('*', "").as_str()),
            };
        }
        host.contains(pat)
    }
}

impl fmt::Display for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{} {}:{}",
            if self.enabled { "" } else { "(off) " },
            java_type(self.r#type),
            java_string(self.host.as_deref()),
            self.port
        )?;
        // Note: Java's hostPattern.isBlank() throws NPE on null; unwrap reproduces that.
        let host_pattern = self.host_pattern.as_ref().unwrap();
        if java_is_blank(host_pattern) {
            write!(f, " [all]")
        } else {
            write!(f, " [{}]", host_pattern)
        }
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp
// minus no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's
// Unicode White_Space; mirror it for exact isBlank/trim parity.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL,
// NBSP, FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace()
        && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

// Note: Java string concatenation uses String.valueOf, rendering null as "null".
fn java_string(s: Option<&str>) -> &str {
    s.unwrap_or("null")
}

// Note: Java concatenates Type via String.valueOf (null → "null"); Debug keeps enum names.
fn java_type(t: Option<Type>) -> String {
    match t {
        Some(t) => format!("{:?}", t),
        None => String::from("null"),
    }
}
