use fancy_regex::{NoExpand, Regex};

use crate::core::bytes;
use crate::core::http_message::HttpMessage;

pub const REQ_HEADER: &str = "request header";
pub const REQ_BODY: &str = "request body";
pub const RESP_HEADER: &str = "response header";
pub const RESP_BODY: &str = "response body";
pub const REQ_FIRST_LINE: &str = "request first line";
pub const TYPES: [&str; 5] = [
    REQ_HEADER,
    REQ_BODY,
    RESP_HEADER,
    RESP_BODY,
    REQ_FIRST_LINE,
];

// WebSocket rules: which direction a text message must be travelling in.
pub const WS_TO_SERVER: &str = "to server";
pub const WS_TO_CLIENT: &str = "to client";
pub const WS_BOTH: &str = "both directions";
pub const WS_TYPES: [&str; 3] = [WS_BOTH, WS_TO_SERVER, WS_TO_CLIENT];

/// A match-and-replace rule over a request or response, header or body.
pub struct MatchReplaceRule {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    pub enabled: bool,
    pub r#type: String,
    pub r#match: String,
    pub replace: String,
    pub comment: String,
    /// An optional name for the rule, shown in its own column.
    pub name: String,
    /// Match the text as written rather than as a regular expression.
    pub literal: bool,
}

impl MatchReplaceRule {
    pub fn new() -> Self {
        MatchReplaceRule {
            enabled: true,
            r#type: REQ_HEADER.to_string(),
            r#match: String::new(),
            replace: String::new(),
            comment: String::new(),
            name: String::new(),
            literal: false,
        }
    }

    /// The pattern this rule searches with: its text as a regex, or quoted when literal.
    fn pattern(&self) -> String {
        if self.literal {
            // Note: Pattern.quote and regex::escape both quote a literal regex fragment.
            regex::escape(&self.r#match)
        } else {
            self.r#match.clone()
        }
    }

    /// How the type reads in a table: a leading capital, as "Request header".
    pub fn shown(r#type: &str) -> String {
        // Note: Java's `type == null` branch is unrepresentable for &str; only emptiness is left.
        if r#type.is_empty() {
            return String::new();
        }
        if WS_TO_SERVER == r#type {
            return "Client to server".to_string();
        }
        if WS_TO_CLIENT == r#type {
            return "Server to client".to_string();
        }
        let mut chars = r#type.chars();
        let first = chars.next().unwrap();
        // Note: Character.toUpperCase(char) is UnicodeData's simple mapping, one code unit.
        // std exposes the full mapping; where it expands (ß → "SS") Java keeps the character, so
        // the character is kept here too.
        let mut upper = first.to_uppercase();
        let head = match (upper.next(), upper.next()) {
            (Some(u), None) => u,
            _ => first,
        };
        format!("{}{}", head, chars.as_str())
    }

    // Note: Java overloads the constructor; Rust has no overloading, so
    // MatchReplaceRule(boolean, String, String, String, String) has its own name.
    pub fn of(enabled: bool, r#type: &str, r#match: &str, replace: &str, comment: &str) -> Self {
        MatchReplaceRule {
            enabled,
            r#type: r#type.to_string(),
            r#match: r#match.to_string(),
            replace: replace.to_string(),
            comment: comment.to_string(),
            name: String::new(),
            literal: false,
        }
    }

    pub fn applies_to_request(&self) -> bool {
        self.r#type.starts_with("request")
    }

    pub fn is_header_rule(&self) -> bool {
        self.r#type.ends_with("header")
    }

    // Note: Java's `m == null` guard maps to Option<&mut HttpMessage>; a Rust reference
    // cannot be null.
    pub fn apply_all(rules: &[MatchReplaceRule], m: Option<&mut HttpMessage>, is_request: bool) {
        let Some(m) = m else {
            return;
        };
        for r in rules {
            if !r.enabled {
                continue;
            }
            if r.applies_to_request() != is_request {
                continue;
            }
            r.apply(m);
        }
    }

    /// Run the WebSocket rules over one text message; returns the (possibly unchanged) text.
    // Note: Java's nullable text parameter maps to &str; a Rust reference cannot be null.
    pub fn apply_all_ws(rules: &[MatchReplaceRule], text: &str, to_server: bool) -> String {
        let mut out = text.to_string();
        for r in rules {
            if !r.enabled || java_is_blank(&r.r#match) {
                continue;
            }
            if WS_TO_SERVER == r.r#type && !to_server {
                continue;
            }
            if WS_TO_CLIENT == r.r#type && to_server {
                continue;
            }
            out = Self::regex_replace(&out, &r.pattern(), r.replace.as_str(), false);
        }
        out
    }

    fn apply(&self, m: &mut HttpMessage) {
        if REQ_FIRST_LINE == self.r#type {
            if java_is_blank(&self.r#match) {
                return;
            }
            let raw = m.raw().to_vec();
            let nl =
                bytes::index_of_from_start(Some(&raw[..]), Some(&bytes::bytes(Some("\r\n"))[..]));
            if nl < 0 {
                return;
            }
            let first = bytes::str(Some(&raw[..nl as usize]));
            let out = Self::regex_replace(&first, &self.pattern(), self.replace.as_str(), false);
            if out != first {
                let tail = bytes::slice(Some(&raw[..]), nl, raw.len() as i32);
                m.set_raw(bytes::concat(&[
                    Some(&bytes::bytes(Some(&out))[..]),
                    Some(&tail[..]),
                ]));
            }
            return;
        }
        if self.is_header_rule() {
            let headers = m.header_text();
            // Preserve the trailing blank line that terminates the header block.
            let trimmed = if headers.ends_with("\r\n\r\n") {
                headers[..headers.len() - 2].to_string()
            } else {
                headers
            };

            if java_is_blank(&self.r#match) {
                if !java_is_blank(&self.replace) {
                    let ins = if self.replace.ends_with("\r\n") {
                        self.replace.clone()
                    } else {
                        format!("{}\r\n", self.replace)
                    };
                    // Note: Java's substring(0, length - 2) cuts two characters; the header
                    // text is ISO-8859-1-decoded, so two chars is the same cut. Java throws for
                    // text shorter than two characters; an empty prefix is used instead.
                    let end = trimmed
                        .char_indices()
                        .rev()
                        .nth(1)
                        .map(|(i, _)| i)
                        .unwrap_or(0);
                    let trimmed = format!("{}{}\r\n", &trimmed[..end], ins);
                    let body = m.body();
                    m.set_raw(bytes::concat(&[
                        Some(&bytes::bytes(Some(&trimmed))[..]),
                        Some(&body[..]),
                    ]));
                }
                return;
            }
            let out = Self::regex_replace(&trimmed, &self.pattern(), self.replace.as_str(), true);
            // A rule with an empty replacement removes the matched header line.
            // Note: this String.replaceAll is a regex replacement (unlike the quoted ones
            // above), so "$1" is a group reference; fancy_regex expands it the same way.
            let collapse = Regex::new(r"(\r\n)\r\n(?=.)").unwrap();
            let mut out = collapse.replace_all(&out, "$1").into_owned();
            if !out.ends_with("\r\n\r\n") {
                if out.ends_with("\r\n") {
                    out.push_str("\r\n");
                } else {
                    out.push_str("\r\n\r\n");
                }
            }
            let body = m.body();
            m.set_raw(bytes::concat(&[
                Some(&bytes::bytes(Some(&out))[..]),
                Some(&body[..]),
            ]));
        } else {
            if java_is_blank(&self.r#match) {
                return;
            }
            let body = m.body_text();
            let out = Self::regex_replace(&body, &self.pattern(), self.replace.as_str(), false);
            m.set_body(&bytes::bytes(Some(&out)));
        }
    }

    // Note: Java compiles with CASE_INSENSITIVE (ASCII folding and ASCII \w \d \s \b) plus
    // MULTILINE for header rules. The engine here is fancy_regex, approved for the lookahead,
    // lookbehind and backreferences a rule may carry, and it backtracks like Java's Pattern, so
    // Java's StackOverflowError catch maps onto its runtime errors below. fancy_regex rejects
    // (?i-u) because it cannot disable Unicode, so folding and \w \d \s \b stay Unicode-wide
    // where Java's are ASCII, and its `.` as well as MULTILINE ^/$ know only \n where Java also
    // stops at \r, U+0085, U+2028 and U+2029. A Java-only construct the engine cannot parse
    // (e.g. \Q...\E) takes the literal-replacement path below.
    fn regex_replace(input: &str, pattern: &str, replacement: &str, multiline: bool) -> String {
        let flags = if multiline { "(?im)" } else { "(?i)" };
        let re = match Regex::new(&format!("{}{}", flags, pattern)) {
            Ok(re) => re,
            // Note: Java's catch (Exception e) → input.replace(pattern, replacement), a
            // literal replacement; str::replace is literal too.
            Err(_) => return input.replace(pattern, replacement),
        };
        // Note: Matcher.quoteReplacement makes the replacement literal; NoExpand does the
        // same. Java's catch (StackOverflowError e) returns the input unchanged, which
        // fancy_regex reports as a runtime error (StackOverflow/BacktrackLimitExceeded).
        match re.try_replacen(input, 0, NoExpand(replacement)) {
            Ok(out) => out.into_owned(),
            Err(_) => input.to_string(),
        }
    }

    /// The stock rules, all switched off until wanted.
    pub fn defaults() -> Vec<MatchReplaceRule> {
        let mut l: Vec<MatchReplaceRule> = Vec::new();
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^User-Agent.*$",
            "User-Agent: Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)",
            "Emulate IE",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^User-Agent.*$",
            "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 14_0_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1",
            "Emulate iOS",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^User-Agent.*$",
            "User-Agent: Mozilla/5.0 (Linux; Android 10; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
            "Emulate Android",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^If-Modified-Since.*$",
            "",
            "Require non-cached response",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^If-None-Match.*$",
            "",
            "Require non-cached response",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^Referer.*$",
            "",
            "Hide Referer header",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^Accept-Encoding.*$",
            "",
            "Require non-compressed responses",
        ));
        l.push(MatchReplaceRule::of(
            false,
            RESP_HEADER,
            "^Set-Cookie.*$",
            "",
            "Ignore cookies",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "^Host: foo.example.org$",
            "Host: bar.example.org",
            "Rewrite Host header",
        ));
        l.push(MatchReplaceRule::of(
            false,
            REQ_HEADER,
            "",
            "Origin: foo.example.org",
            "Add spoofed CORS origin",
        ));
        l.push(MatchReplaceRule::of(
            false,
            RESP_HEADER,
            r"^Strict\-Transport\-Security.*$",
            "",
            "Remove HSTS headers",
        ));
        l.push(MatchReplaceRule::of(
            false,
            RESP_HEADER,
            "",
            "X-XSS-Protection: 0",
            "Disable browser XSS protection",
        ));
        l
    }
}

// Note: Java's String.isBlank() trims Character.isWhitespace code points; char::is_whitespace
// is the close but different Unicode White_Space set, so the Java set is spelled out.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}
