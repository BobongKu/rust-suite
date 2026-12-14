//! Pulls the comments and scripts out of a response, for the Find comments and
//! Find scripts engagement tools. Pure text work with no Swing in it.

use std::sync::OnceLock;

use regex::Regex;

use crate::core::http_message::HttpMessage;

/// Pulls the comments and scripts out of a response.
// Note: Java's private ContentFinder() {} constructor has no Rust counterpart; the type has no state.
pub struct ContentFinder;

// Note: Java's static final Pattern fields are compiled once; OnceLock gives the same one-time
// compilation. Java's CASE_INSENSITIVE folds ASCII only, so the patterns carry (?i-u).
static SCRIPT_OPEN: OnceLock<Regex> = OnceLock::new();
static SCRIPT_CLOSE: OnceLock<Regex> = OnceLock::new();
static SRC: OnceLock<Regex> = OnceLock::new();

/// A script element: its attributes, its source, and where it sits in the page.
// Note: Java's private record Element is a plain private struct here.
struct Element {
    attrs: String,
    code: String,
    start: usize,
    end: usize,
}

impl ContentFinder {
    /// Every complete script element, found in one pass. The opener, its ">" and
    /// the closing tag are each looked for once going forward, and the scan stops
    /// at the first one that is missing, since none can exist after that. (A
    /// lazy regex would rescan to the end of the page from every unclosed opener.)
    fn script_elements(body: &str) -> Vec<Element> {
        let open_re = SCRIPT_OPEN.get_or_init(|| Regex::new(r"(?i-u)<script\b").unwrap());
        let close_re = SCRIPT_CLOSE.get_or_init(|| Regex::new(r"(?i-u)</script\s*>").unwrap());
        let mut out: Vec<Element> = Vec::new();
        let mut from = 0usize;
        while let Some(open) = open_re.find_at(body, from) {
            let gt = match body[open.end()..].find('>') {
                Some(k) => open.end() + k,
                None => break,
            };
            let close = match close_re.find_at(body, gt + 1) {
                Some(m) => m,
                None => break,
            };
            out.push(Element {
                attrs: body[open.end()..gt].to_string(),
                code: body[gt + 1..close.start()].to_string(),
                start: open.start(),
                end: close.end(),
            });
            from = close.end();
        }
        out
    }

    /// True when the response is itself a script rather than a page.
    // Note: Java's contentType() returns null for an absent header; Rust's content_type() returns "".
    pub(crate) fn is_script(resp: &HttpMessage) -> bool {
        let c = resp.content_type().to_lowercase();
        c.contains("javascript") || c.contains("ecmascript")
    }

    // Note: Java's `resp == null` test has no Rust counterpart; a &HttpMessage cannot be null.
    fn is_text(resp: &HttpMessage) -> bool {
        if resp.body().is_empty() {
            return false;
        }
        let c = resp.content_type().to_lowercase();
        c.is_empty()
            || c.contains("html")
            || c.contains("xml")
            || c.contains("javascript")
            || c.contains("ecmascript")
            || c.contains("json")
            || c.contains("css")
            || c.starts_with("text/")
    }

    /// Every comment in the response: HTML comments, and the block and line
    /// comments inside its scripts (or the whole body when it is a script).
    pub fn comments(resp: &HttpMessage) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if !Self::is_text(resp) {
            return out;
        }
        let body = resp.body_text();
        if Self::is_script(resp) {
            Self::script_comments(&body, &mut out);
            return out;
        }
        // Scripts are scanned with the script rules and cut out of the page, so
        // an "<!--" inside a string literal is not taken for an HTML comment.
        let mut page = String::new();
        let mut last = 0usize;
        let mut in_scripts: Vec<String> = Vec::new();
        for e in Self::script_elements(&body) {
            page.push_str(&body[last..e.start]);
            last = e.end;
            Self::script_comments(&e.code, &mut in_scripts);
        }
        page.push_str(&body[last..]);
        let mut at = 0usize;
        loop {
            let hit = match page[at..].find("<!--") {
                Some(k) => at + k,
                None => break,
            };
            let end = match page[hit + 4..].find("-->") {
                Some(k) => hit + 4 + k,
                None => break,
            };
            Self::add(&mut out, &page[hit + 4..end]);
            at = end + 3;
        }
        out.extend(in_scripts);
        out
    }

    /// Scan script source for `/* */` and `//` comments, stepping over string
    /// and template literals so their contents (a URL's `//`, for one) are not
    /// mistaken for comments.
    // Note: Java's `static void` is package-private; pub(crate) keeps it inside the crate.
    pub(crate) fn script_comments(src: &str, out: &mut Vec<String>) {
        let n = src.len();
        let mut i = 0usize;
        while i < n {
            let ch = src[i..].chars().next().unwrap();
            if ch == '"' || ch == '\'' || ch == '`' {
                i = Self::skip_string(src, i);
            } else if ch == '/' && i + 1 < n && src.as_bytes()[i + 1] == b'*' {
                let end = match src[i + 2..].find("*/") {
                    Some(k) => i + 2 + k,
                    None => n,
                };
                Self::add(out, &src[i + 2..end]);
                i = std::cmp::min(n, end + 2);
            } else if ch == '/' && i + 1 < n && src.as_bytes()[i + 1] == b'/' {
                let mut end = i + 2;
                while end < n && src.as_bytes()[end] != b'\n' && src.as_bytes()[end] != b'\r' {
                    end += 1;
                }
                Self::add(out, &src[i + 2..end]);
                i = end;
            } else {
                i += ch.len_utf8();
            }
        }
    }

    fn skip_string(src: &str, start: usize) -> usize {
        let quote = src[start..].chars().next().unwrap();
        let mut i = start + quote.len_utf8();
        while i < src.len() {
            let ch = src[i..].chars().next().unwrap();
            if ch == '\\' {
                // Java's i += 2 steps over the backslash and the character it escapes.
                i += ch.len_utf8();
                if i < src.len() {
                    i += src[i..].chars().next().unwrap().len_utf8();
                }
                continue;
            }
            if ch == quote {
                return i + ch.len_utf8();
            }
            // An unterminated quote ends at the line, except in a template literal.
            if quote != '`' && (ch == '\n' || ch == '\r') {
                return i;
            }
            i += ch.len_utf8();
        }
        src.len()
    }

    fn add(out: &mut Vec<String>, text: &str) {
        let t = strip(text);
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }
}

/// One script found in a response: an external reference, or inline source.
pub struct Script {
    pub src: Option<String>,
    pub code: String,
}

impl Script {
    pub fn external(&self) -> bool {
        self.src.is_some()
    }

    /// What the results table shows for this script.
    pub fn summary(&self) -> String {
        if self.external() {
            return self.src.clone().unwrap_or_default();
        }
        // Note: Java's String.strip() uses Character.isWhitespace and replaceAll("\\s+", " ")
        // collapses [ \t\n\x0B\f\r]+ runs; both are mirrored here for exact parity.
        let c = strip(&self.code);
        let mut collapsed = String::new();
        let mut gap = false;
        for ch in c.chars() {
            if matches!(ch, ' ' | '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r') {
                gap = true;
            } else {
                if gap && !collapsed.is_empty() {
                    collapsed.push(' ');
                }
                gap = false;
                collapsed.push(ch);
            }
        }
        if collapsed.chars().count() > 120 {
            return collapsed.chars().take(120).collect::<String>() + "...";
        }
        collapsed
    }
}

impl ContentFinder {
    /// The scripts in a response: each script element (its src, or its inline
    /// source), or the whole body when the response is itself a script.
    pub fn scripts(resp: &HttpMessage) -> Vec<Script> {
        let mut out: Vec<Script> = Vec::new();
        if !Self::is_text(resp) {
            return out;
        }
        let body = resp.body_text();
        if Self::is_script(resp) {
            if !java_is_blank(&body) {
                out.push(Script {
                    src: None,
                    code: body,
                });
            }
            return out;
        }
        let src_re = SRC.get_or_init(|| {
            Regex::new(r#"(?i-u)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
        });
        for e in Self::script_elements(&body) {
            match src_re.captures(&e.attrs) {
                Some(caps) => {
                    let v = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .or_else(|| caps.get(3))
                        .map(|m| m.as_str().to_string())
                        .unwrap_or_default();
                    out.push(Script {
                        src: Some(v),
                        code: String::new(),
                    });
                }
                None => {
                    if !java_is_blank(&e.code) {
                        out.push(Script {
                            src: None,
                            code: e.code,
                        });
                    }
                }
            }
        }
        out
    }

    /// True when the response links to the target: it mentions the full URL, or
    /// the path (with a boundary after it, so /a does not match /ab) while
    /// coming from the same host. A bare "/" target only counts in full-URL
    /// form, since every page contains a slash.
    pub fn refers_to(
        resp: &HttpMessage,
        same_host: bool,
        full_url: Option<&str>,
        path: Option<&str>,
    ) -> bool {
        if !Self::is_text(resp) {
            return false;
        }
        let body = resp.body_text();
        if let Some(full_url) = full_url {
            if !full_url.is_empty() && Self::contains_bounded(&body, full_url) {
                return true;
            }
        }
        if !same_host {
            return false;
        }
        let path = match path {
            Some(p) => p,
            None => return false,
        };
        if path.chars().count() < 2 {
            return false;
        }
        Self::contains_bounded(&body, path)
    }

    fn contains_bounded(body: &str, needle: &str) -> bool {
        let mut at = 0usize;
        while let Some(k) = body[at..].find(needle) {
            let hit = at + k;
            let end = hit + needle.len();
            if end >= body.len() || needle.ends_with('/') {
                return true;
            }
            let next = body[end..].chars().next().unwrap();
            // Note: Java's Character.isLetterOrDigit (L* | Nd) has no exact std test;
            // char::is_alphanumeric (Alphabetic | Numeric) is the closest std mapping.
            if !next.is_alphanumeric() && next != '-' && next != '_' && next != '.' && next != '/' {
                return true;
            }
            at = end;
        }
        false
    }
}

// Note: Java String.strip uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode
// White_Space; mirror it for exact strip parity.
fn strip(s: &str) -> &str {
    s.trim_matches(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL,
// NBSP, FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.isBlank uses Character.isWhitespace, not Rust's Unicode White_Space.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}
