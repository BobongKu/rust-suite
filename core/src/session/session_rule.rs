use std::fmt;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;

// Note: Rust has no nested enum declarations; SessionRule.Trigger is module-level Trigger.
// Copy/PartialEq/Eq preserve Java enum value use, and Debug preserves its NONE/STATUS/CONTAINS names.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Trigger {
    NONE,
    STATUS,
    CONTAINS,
}

/// A session-handling rule: which traffic it governs, whether it applies the
/// cookie jar, and the condition under which it re-runs a macro to re-authenticate.
// Note: Java's Serializable fields are carried by serde at SessionManager.State's project
// boundary; Clone provides the shallow list copy used by snapshot and CopyOnWrite iteration.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionRule {
    pub name: Option<String>,
    pub enabled: bool,
    /// substring, or a *.example glob; empty = all hosts
    pub host_pattern: Option<String>,
    /// empty = all tools
    // Note: java.util.LinkedHashSet → Vec<String> keeping insertion order; SessionRule only
    // calls isEmpty/contains on it.
    pub tools: Vec<String>,
    /// add jar cookies to outgoing requests
    pub use_cookie_jar: bool,
    /// macro run to (re)establish the session
    pub macro_name: Option<String>,
    /// when to re-run the macro
    pub trigger: Option<Trigger>,
    /// STATUS: comma-separated codes; CONTAINS: response text
    pub trigger_value: Option<String>,
}

impl SessionRule {
    // Note: Java's implicit no-arg constructor; the field initializers carry over.
    pub fn new() -> Self {
        Self {
            name: Some("rule".to_string()),
            enabled: true,
            host_pattern: Some(String::new()),
            tools: Vec::new(),
            use_cookie_jar: true,
            macro_name: Some(String::new()),
            trigger: Some(Trigger::STATUS),
            trigger_value: Some("401,403".to_string()),
        }
    }

    pub fn applies_to(&self, tool: Option<&str>, svc: Option<&HttpService>) -> bool {
        // Note: Java's nullable String/HttpService parameters map to Option.
        if !self.enabled || svc.is_none() {
            return false;
        }
        let svc = svc.unwrap();
        if !self.tools.is_empty()
            && (tool.is_none() || !self.tools.iter().any(|t| Some(t.as_str()) == tool))
        {
            return false;
        }
        // Note: Java's `hostPattern == null` guard short-circuits to true before isBlank().
        if let Some(host_pattern) = self.host_pattern.as_ref() {
            if !java_is_blank(host_pattern) {
                // Note: HttpService::host() is non-nullable, so its Java null fallback is unnecessary.
                return Self::host_glob(
                    &java_trim(host_pattern).to_lowercase(),
                    &svc.host().to_lowercase(),
                );
            }
        }
        true
    }

    fn host_glob(pat: &str, host: &str) -> bool {
        if pat.starts_with("*.") {
            let base = &pat[2..];
            return host == base || host.ends_with(&format!(".{}", base));
        }
        if pat.contains('*') {
            let mut rx = String::new();
            // Note: Java's split("\\*", -1) keeps trailing empty pieces, as split('*') does.
            for piece in pat.split('*') {
                // Note: StringBuilder.length() > 0 is String::is_empty() negated.
                if !rx.is_empty() {
                    // Note: Java regex `.` excludes line terminators U+000A, U+000D,
                    // U+0085, U+2028, U+2029; regex `.` excludes only U+000A.
                    rx.push_str(r"[^\n\r\x{85}\x{2028}\x{2029}]*");
                }
                rx.push_str(&Self::pattern_quote(piece));
            }
            // Note: Java String.matches requires a full match; \A and \z impose it here.
            return match Regex::new(&format!(r"\A(?:{})\z", rx)) {
                Ok(re) => re.is_match(host),
                Err(_) => host.contains(&pat.replace('*', "")),
            };
        }
        host.contains(pat)
    }

    // Note: Pattern.quote and regex::escape both quote a literal regex fragment; the Java
    // helper answers "" for an empty fragment.
    fn pattern_quote(s: &str) -> String {
        if s.is_empty() {
            String::new()
        } else {
            regex::escape(s)
        }
    }

    /// True when this response should trigger a macro re-run (re-authentication).
    pub fn triggered(&self, resp: Option<&HttpMessage>) -> bool {
        if resp.is_none()
            || self.trigger == Some(Trigger::NONE)
            || self.macro_name.as_ref().map_or(true, |m| java_is_blank(m))
        {
            return false;
        }
        let resp = resp.unwrap();
        if self.trigger == Some(Trigger::STATUS) {
            let sc = resp.status_code();
            // Note: Java splits triggerValue without a null check; unwrap reproduces its NPE.
            let trigger_value = self.trigger_value.as_ref().unwrap();
            // Note: Java's split(",") drops trailing empty fields; an extra empty field only
            // fails Integer.parseInt and is ignored, exactly as Java's catch does.
            for s in trigger_value.split(',') {
                // Note: Integer.parseInt reads digits through Character.digit, so it accepts
                // every Unicode decimal digit; std parses ASCII digits only, the closest std allows.
                if let Ok(n) = java_trim(s).parse::<i32>() {
                    if n == sc {
                        return true;
                    }
                }
            }
            return false;
        }
        self.trigger_value.as_ref().map_or(false, |v| {
            !v.is_empty() && resp.body_text().contains(v.as_str())
        })
    }
}

impl fmt::Display for SessionRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Note: Java returns the nullable name; String.valueOf renders null as "null".
        write!(f, "{}", self.name.as_deref().unwrap_or("null"))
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
