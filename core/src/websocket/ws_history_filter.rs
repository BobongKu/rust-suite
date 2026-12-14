use std::sync::Arc;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use url::Url;

use crate::core::http_service::HttpService;
use crate::core::scope::Scope;
use crate::core::web_socket_message::{Direction, WebSocketMessage};

/// What the WebSockets history shows, as its filter window sets it.
pub struct WsHistoryFilter {
    pub in_scope_only: bool,
    pub hide_outgoing: bool,
    pub hide_incoming: bool,
    pub search_term: String,
    pub search_regex: bool,
    pub search_case_sensitive: bool,
    pub search_negative: bool,
    pub notes_only: bool,
    pub highlighted_only: bool,
    pub port: String,
    /// The quick search beside the filter bar.
    pub quick_search: String,
    // Note: Java's `transient Scope scope` is a nullable reference shared by copies; the
    // filter is not serialised and Scope holds its rules behind locks, so a shared Arc keeps the
    // same reference semantics without a lifetime parameter.
    pub scope: Option<Arc<Scope>>,
}

impl WsHistoryFilter {
    // Note: Java's implicit no-arg constructor; the field initializers carry over.
    pub fn new() -> Self {
        Self {
            in_scope_only: false,
            hide_outgoing: false,
            hide_incoming: false,
            search_term: String::new(),
            search_regex: false,
            search_case_sensitive: false,
            search_negative: false,
            notes_only: false,
            highlighted_only: false,
            port: String::new(),
            quick_search: String::new(),
            scope: None,
        }
    }

    pub fn copy(&self) -> WsHistoryFilter {
        WsHistoryFilter {
            in_scope_only: self.in_scope_only,
            hide_outgoing: self.hide_outgoing,
            hide_incoming: self.hide_incoming,
            search_term: self.search_term.clone(),
            search_regex: self.search_regex,
            search_case_sensitive: self.search_case_sensitive,
            search_negative: self.search_negative,
            notes_only: self.notes_only,
            highlighted_only: self.highlighted_only,
            port: self.port.clone(),
            quick_search: self.quick_search.clone(),
            scope: self.scope.clone(),
        }
    }

    pub fn show_all(&mut self) {
        self.in_scope_only = false;
        self.hide_outgoing = false;
        self.hide_incoming = false;
        self.search_term = String::new();
        self.search_regex = false;
        self.search_case_sensitive = false;
        self.search_negative = false;
        self.notes_only = false;
        self.highlighted_only = false;
        self.port = String::new();
    }

    pub fn test(&self, m: Option<&WebSocketMessage>) -> bool {
        let Some(m) = m else {
            return false;
        };
        if self.hide_outgoing && m.direction == Direction::C2s {
            return false;
        }
        if self.hide_incoming && m.direction == Direction::S2c {
            return false;
        }
        if self.notes_only && java_is_blank(&m.notes()) {
            return false;
        }
        if self.highlighted_only && java_is_blank(&m.highlight()) {
            return false;
        }
        if !java_is_blank(&self.port) && java_trim(&self.port) != m.listener_port().to_string() {
            return false;
        }
        if self.in_scope_only && self.scope.is_some() && !self.in_scope(m) {
            return false;
        }
        if !java_is_blank(&self.quick_search)
            && !WsHistoryFilter::contains(m, &self.quick_search, false, false)
        {
            return false;
        }
        if !self.search_term.is_empty() {
            let hit = WsHistoryFilter::contains(
                m,
                &self.search_term,
                self.search_regex,
                self.search_case_sensitive,
            );
            if hit == self.search_negative {
                return false;
            }
        }
        true
    }

    fn in_scope(&self, m: &WebSocketMessage) -> bool {
        // Note: java.net.URI.create → url::Url::parse; a parse error is Java's
        // catch (Exception) path below. WHATWG normalisation differs from Java's raw components:
        // the path of an authority URL is at least "/" (Java's getRawPath() may be ""), dot
        // segments are removed, the host is lowercased and IDNA-normalised, a space in the text is
        // percent-encoded where Java's URI rejects it, and what Java parses as an opaque URI
        // ("http:example.org") gets an authority here. getRawPath() → Url::path(), which is never
        // null; getHost() null is the "" host Java's HttpService receives.
        let Ok(u) = Url::parse(&m.url()) else {
            return false;
        };
        let tls = u.scheme().eq_ignore_ascii_case("https");
        // Note: Url::port() is Java's getPort(), except that it reports None for the
        // scheme's default port; None is -1 here, which the > 0 test sends to the default.
        let port = match u.port() {
            Some(port) => port as i32,
            None => -1,
        };
        let p = if port > 0 {
            port
        } else if tls {
            443
        } else {
            80
        };
        // Note: Java's try block encloses the scope call, so a null scope is its caught
        // NullPointerException and counts as not in scope.
        let Some(scope) = self.scope.as_deref() else {
            return false;
        };
        let svc = HttpService::new(u.host_str().unwrap_or("").to_string(), p, tls);
        scope.is_in_scope(Some(&svc), Some(u.path()))
    }

    /// Whether the message's text, or its address, holds the term.
    fn contains(m: &WebSocketMessage, term: &str, regex: bool, case_sensitive: bool) -> bool {
        // Note: Java's new String(b, UTF_8) replaces malformed input with U+FFFD;
        // from_utf8_lossy does the same.
        WsHistoryFilter::holds(
            &String::from_utf8_lossy(&m.payload()),
            term,
            regex,
            case_sensitive,
        ) || WsHistoryFilter::holds(&m.url(), term, regex, case_sensitive)
    }

    fn holds(text: &str, term: &str, regex: bool, case_sensitive: bool) -> bool {
        if regex {
            // Note: Java compiles with Pattern.CASE_INSENSITIVE (US-ASCII folding and ASCII
            // \w \d \s \b) and calls find(), which searches anywhere; the regex crate gives that
            // with (?i-u). A lookahead, lookbehind or backreference that Pattern accepts but that
            // crate rejects is compiled with fancy_regex, which cannot disable Unicode and so
            // folds Unicode-wide. A pattern neither engine takes is Java's catch (Exception) and
            // counts as no match. These engines do not backtrack like Pattern's, so a catastrophic
            // pattern Pattern overflows the stack on has no counterpart: fancy_regex reports its
            // own runtime error, which is counted as no match like Java's catch
            // (StackOverflowError) does.
            let flags = if case_sensitive { "" } else { "(?i-u)" };
            if let Ok(re) = Regex::new(&format!("{}{}", flags, term)) {
                return re.is_match(text);
            }
            let flags = if case_sensitive { "" } else { "(?i)" };
            if let Ok(re) = FancyRegex::new(&format!("{}{}", flags, term)) {
                return re.is_match(text).unwrap_or(false);
            }
            return false;
        }
        if case_sensitive {
            return text.contains(term);
        }
        text.to_lowercase().contains(&term.to_lowercase())
    }

    /// The words on the filter bar after "Filter settings: ".
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.in_scope_only {
            parts.push("hiding out of scope items".to_string());
        }
        if self.hide_outgoing {
            parts.push("hiding outgoing messages".to_string());
        }
        if self.hide_incoming {
            parts.push("hiding incoming messages".to_string());
        }
        if !self.search_term.is_empty() {
            parts.push(format!(
                "{} items matching \"{}\"",
                if self.search_negative {
                    "hiding"
                } else {
                    "showing only"
                },
                self.search_term
            ));
        }
        if self.notes_only {
            parts.push("showing only items with notes".to_string());
        }
        if self.highlighted_only {
            parts.push("showing only highlighted items".to_string());
        }
        if !java_is_blank(&self.port) {
            parts.push(format!("showing only port {}", java_trim(&self.port)));
        }
        if parts.is_empty() {
            return "Showing all items".to_string();
        }
        let s = parts.join("; ");
        let mut chars = s.chars();
        let first = chars.next().unwrap();
        format!("{}{}", java_char_to_upper_case(first), chars.as_str())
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

// Note: Character.toUpperCase(char) is UnicodeData's simple mapping, a single code unit.
// std exposes the full mapping; where it expands (ß → "SS") UnicodeData's simple mapping is the
// character itself, so it is kept. A character whose full mapping expanded while UnicodeData
// held a different simple mapping would differ here; std has no simple-mapping table.
fn java_char_to_upper_case(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}
