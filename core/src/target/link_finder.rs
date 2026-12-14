use std::collections::HashSet;
use std::sync::OnceLock;

use regex::bytes::Regex;
use url::Url;

use crate::core::urls::Urls;

/// Finds the links in an HTML response, for the live passive crawl: every
/// `href`, `src` and `action` value, resolved against the page's own URL.
/// Nothing is requested; the links only tell the site map what else the
/// application has.
///
/// Pure text functions with no Swing or network in them, so they are unit tested.
pub struct LinkFinder;

// Note: Java's private LinkFinder() {} constructor has no Rust counterpart; the type has no state.

/// Bodies above this size are not searched: the cost is not worth the few links at the end.
pub(crate) const MAX_CHARS: usize = 1_000_000;

/// A page with more links than this is truncated, so one huge index page cannot flood the site map.
pub(crate) const MAX_LINKS: usize = 500;

impl LinkFinder {
    /// The absolute http(s) URLs linked from `html`, in document order and
    /// without repeats. Fragments are dropped; script, mail, data and other
    /// non-web schemes are ignored, as is anything that will not parse.
    pub fn links(base_url: Option<&str>, html: Option<&str>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let base_url = match base_url {
            Some(base_url) => base_url,
            None => return out,
        };
        let mut html = match html {
            Some(html) => html,
            None => return out,
        };
        if html.is_empty() {
            return out;
        }
        if html.chars().count() > MAX_CHARS {
            // Note: Java's String.length() and substring(0, MAX_CHARS) count UTF-16 units and
            // may cut a surrogate pair in two; here the cut is counted in chars and stays on a
            // char boundary, so the prefix can never hold half a character.
            let end = html
                .char_indices()
                .nth(MAX_CHARS)
                .map(|(i, _)| i)
                .unwrap_or(html.len());
            html = &html[..end];
        }
        // Note: java.net.URI accepts a relative base URL and url::Url requires an absolute one;
        // a link resolved against a relative base has no scheme and is dropped below, so both give
        // the same empty list.
        let base = match Url::parse(base_url) {
            Ok(base) => base,
            Err(_) => return out,
        };
        let mut seen: HashSet<String> = HashSet::new();
        static ATTR: OnceLock<Regex> = OnceLock::new();
        // Note: Java's inline (?i) is ASCII folding and its \s and negated classes are
        // ASCII, so the pattern takes (?i-u). That flag makes the classes byte-mode, which a str
        // Regex refuses, so the bytes engine runs over the same &str: every character outside the
        // ASCII delimiters is copied whole, and a capture is therefore always valid UTF-8.
        let attr = ATTR.get_or_init(|| {
            Regex::new(
                r#"(?i-u)[\s"'](?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#,
            )
            .unwrap()
        });
        for m in attr.captures_iter(html.as_bytes()) {
            if seen.len() >= MAX_LINKS {
                break;
            }
            // One of the three alternatives always matches, so the chain ends on group 3 the way
            // Java's ternary chain does.
            let v = match m.get(1).or_else(|| m.get(2)).or_else(|| m.get(3)) {
                Some(v) => v.as_bytes(),
                None => continue,
            };
            let v = std::str::from_utf8(v).unwrap();
            if let Some(abs) = Self::resolve(&base, v) {
                if seen.insert(abs.clone()) {
                    out.push(abs);
                }
            }
        }
        out
    }

    /// Resolve one attribute value, or null when it is not a web link.
    pub fn resolve(base: &Url, value: &str) -> Option<String> {
        // Note: Java's value may be null and is rejected on its first line; &str cannot be.
        // HTML lets a value be broken over several lines, and a browser removes
        // the tab and newline before reading the URL; otherwise the link is
        // lost, since a URI may not hold them.
        let v = value
            .replace('\t', "")
            .replace('\r', "")
            .replace('\n', "")
            // Note: Java's String.trim removes every char <= ' ', not just Unicode whitespace.
            .trim_matches(|c: char| c <= ' ')
            .replace("&amp;", "&");
        if v.is_empty() || v.starts_with('#') {
            return None;
        }
        let lower = v.to_lowercase();
        if lower.starts_with("javascript:")
            || lower.starts_with("mailto:")
            || lower.starts_with("data:")
            || lower.starts_with("tel:")
            || lower.starts_with("about:")
            || lower.starts_with("blob:")
        {
            return None;
        }
        let v = match v.find('#') {
            Some(hash) => &v[..hash],
            None => v.as_str(),
        };
        let u = match Urls::resolve(base, &v.replace(' ', "%20")) {
            Ok(u) => u,
            Err(_) => return None,
        };
        // Note: url::Url always carries a scheme, so Java's u.getScheme() == null cannot occur.
        let scheme = u.scheme();
        let host = match u.host_str() {
            Some(host) => host,
            None => return None,
        };
        let scheme = scheme.to_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        // Note: url::Url::path() is never null and, for a special scheme, never empty.
        let path = u.path();
        let path = if path.is_empty() { "/" } else { path };
        let query = match u.query() {
            None => String::new(),
            Some(query) => format!("?{}", query),
        };
        // Note: Java's getPort() is -1 when the URL has no port, while url::Url::port() is
        // None and also drops the scheme's own default port, so None covers both of Java's
        // default cases.
        let port = u.port();
        let default_port = port.is_none() || port == Some(if scheme == "https" { 443 } else { 80 });
        let port_part = if default_port {
            String::new()
        } else {
            format!(":{}", port.unwrap())
        };
        Some(format!(
            "{}://{}{}{}{}",
            scheme,
            host.to_lowercase(),
            port_part,
            path,
            query
        ))
    }

    /// The path and query of `url` when it is on the site at `origin`
    /// (scheme, host and port, e.g. `http://example.com`), otherwise null.
    pub fn path_on(origin: Option<&str>, url: Option<&str>) -> Option<String> {
        let origin = match origin {
            Some(origin) => origin,
            None => return None,
        };
        let url = match url {
            Some(url) => url,
            None => return None,
        };
        let o = if origin.ends_with('/') {
            &origin[..origin.len() - 1]
        } else {
            origin
        };
        let url_len = url.chars().count();
        let o_len = o.chars().count();
        // Note: Java's regionMatches(true, ...) compares a char at a time with
        // Character.toUpperCase/toLowerCase; the same two comparisons are made here.
        if url_len <= o_len
            || !url.chars().zip(o.chars()).all(|(a, b)| {
                a.to_uppercase().eq(b.to_uppercase()) || a.to_lowercase().eq(b.to_lowercase())
            })
        {
            return None;
        }
        let rest: String = url.chars().skip(o_len).collect();
        if rest.starts_with('/') {
            Some(rest)
        } else {
            None
        }
    }
}
