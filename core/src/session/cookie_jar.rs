//! The suite-wide cookie jar. Every tool that sends through the session hook
//! feeds its responses here, so cookies observed in the proxy are available to
//! Repeater and Intruder without the tester copying them by hand.

use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::session::cookie::Cookie;

// Note: Java's `synchronized` methods take &mut self where they mutate the map and &self
// where they only read it. Nullable Cookie/HttpMessage arguments and the null return map to
// Option; svc stays &HttpService because Java only dereferences it.
pub struct CookieJar {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    // Note: java.util.LinkedHashMap → Vec<(String, Cookie)>. put() replaces the value at the
    // original insertion position, and all()/headerFor() depend on that iteration order.
    cookies: Vec<(String, Cookie)>,
}

// Note: java.util.LinkedHashMap.put for the merged map in headerFor: a repeated key keeps
// its first position and takes the new value, which is the order the Cookie header is built in.
fn merged_put(merged: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(e) = merged.iter_mut().find(|(k, _)| k == key) {
        e.1 = value.to_string();
    } else {
        merged.push((key.to_string(), value.to_string()));
    }
}

impl CookieJar {
    // Note: Java's implicit no-arg constructor; the field initializer carries over.
    pub fn new() -> Self {
        Self {
            cookies: Vec::new(),
        }
    }

    // Note: Java's nullable Cookie parameter maps to Option and stores the passed reference;
    // Rust takes ownership of the Cookie and moves it into the map.
    pub fn set(&mut self, c: Option<Cookie>) {
        let Some(c) = c else { return };
        // Note: the `c.name == null` half of Java's guard is unrepresentable for a String.
        if c.name.is_empty() {
            return;
        }
        let key = c.key();
        // Note: LinkedHashMap.put replaces in place, keeping the first insertion position.
        if let Some(e) = self.cookies.iter_mut().find(|(k, _)| *k == key) {
            e.1 = c;
        } else {
            self.cookies.push((key, c));
        }
    }

    // Note: Java's nullable Cookie parameter maps to Option; null was a no-op.
    pub fn remove(&mut self, c: Option<&Cookie>) {
        if let Some(c) = c {
            let key = c.key();
            self.cookies.retain(|(k, _)| *k != key);
        }
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    pub fn all(&self) -> Vec<Cookie> {
        self.cookies.iter().map(|(_, c)| c.clone()).collect()
    }

    pub fn size(&self) -> i32 {
        self.cookies.len() as i32
    }

    /// Store every Set-Cookie from a response against the host that sent it.
    // Note: Java's nullable svc/resp parameters map to Option; the explicit null guard stays.
    pub fn update_from(&mut self, svc: Option<&HttpService>, resp: Option<&HttpMessage>) {
        let (Some(svc), Some(resp)) = (svc, resp) else {
            return;
        };
        for line in resp.header_lines() {
            // Note: Locale.ROOT lowercasing → to_lowercase(), the locale-independent mapping.
            if line.to_lowercase().starts_with("set-cookie:") {
                let c =
                    Self::parse_set_cookie(line["set-cookie:".len()..].trim(), Some(svc.host()));
                if c.is_some() {
                    self.set(c);
                }
            }
        }
    }

    /// Whether a response from `host` may set a cookie for `domain`:
    /// the host itself, or a parent of it that has a dot in it (so not a bare
    /// top-level name such as "com"). An address cannot name a parent.
    // Note: Java's package-private mayScopeTo → pub(crate), the crate-wide package scope.
    pub(crate) fn may_scope_to(host: &str, domain: &str) -> bool {
        // Note: Locale.ROOT lowercasing → to_lowercase(), the locale-independent mapping.
        let h = host.to_lowercase();
        let d = domain.to_lowercase();
        if h == d {
            return true;
        }
        // Note: Java's String.matches("[0-9.]+") is a whole-string match; \A…\z keeps that.
        if !d.contains('.') || h.contains(':') || Regex::new(r"\A[0-9.]+\z").unwrap().is_match(&h) {
            return false;
        }
        h.ends_with(&format!(".{}", d))
    }

    fn parse_set_cookie(v: &str, host: Option<&str>) -> Option<Cookie> {
        let parts: Vec<&str> = v.split(';').collect();
        // Note: split() never yields zero parts; the branch is kept for the Java shape.
        if parts.is_empty() {
            return None;
        }
        let Some(eq) = parts[0].find('=') else {
            return None;
        };
        // A cookie belongs to the host that set it; with no host there is nothing to tie it to.
        // Note: Java's host == null / host.isBlank() map to Option and a trim-empty check.
        let host = host?;
        if host.trim().is_empty() {
            return None;
        }
        let mut c = Cookie::new();
        // Note: Java substring() indexes UTF-16 units; '=' and the ASCII attribute prefixes
        // below are ASCII, so the byte offsets are the same.
        c.name = parts[0][..eq].trim().to_string();
        c.value = parts[0][eq + 1..].trim().to_string();
        c.domain = host.to_string();
        c.host_only = true; // no Domain attribute: sent back to that host alone (RFC 6265 5.3)
        c.path = "/".to_string();
        for i in 1..parts.len() {
            let a = parts[i].trim();
            let al = a.to_lowercase();
            if al.starts_with("domain=") {
                // RFC 6265 5.3: an empty Domain is ignored, and a cookie whose Domain
                // the host does not domain-match is refused, so one site cannot set
                // cookies for another or for every site.
                let mut d = a[7..].trim();
                if let Some(rest) = d.strip_prefix('.') {
                    d = rest;
                }
                if d.is_empty() {
                    continue;
                }
                if !Self::may_scope_to(host, d) {
                    return None;
                }
                c.domain = d.to_string();
                c.host_only = false;
            } else if al.starts_with("path=") {
                c.path = a[5..].trim().to_string();
            } else if al == "secure" {
                c.secure = true;
            } else if al.starts_with("max-age=") {
                // Note: Java's `catch (Exception ignored) {}` swallows a bad or overflowing
                // value; wrapping_* keeps Java's silent long overflow.
                if let Ok(secs) = a[8..].trim().parse::<i64>() {
                    // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as i64;
                    c.expires = now.wrapping_add(secs.wrapping_mul(1000));
                }
            } else if al.starts_with("expires=") {
                // Note: java.time's DateTimeFormatter.RFC_1123_DATE_TIME → chrono's RFC 2822
                // parser, the closest accepted HTTP-date format; a value it rejects leaves expires 0.
                if let Ok(t) = chrono::DateTime::parse_from_rfc2822(a[8..].trim()) {
                    c.expires = t.timestamp_millis();
                }
            }
        }
        if c.name.is_empty() {
            None
        } else {
            Some(c)
        }
    }

    /// The Cookie header value for a request: jar cookies that match the host and
    /// path, merged over any cookies already on the request (jar wins on a clash).
    /// Returns null when nothing from the jar applies and the request had none.
    // Note: Java's nullable req/existingCookie parameters and null return map to Option.
    pub fn header_for(
        &self,
        svc: &HttpService,
        req: Option<&HttpMessage>,
        existing_cookie: Option<&str>,
    ) -> Option<String> {
        let mut merged: Vec<(String, String)> = Vec::new();
        if let Some(existing_cookie) = existing_cookie {
            for p in existing_cookie.split(';') {
                let t = p.trim();
                if t.is_empty() {
                    continue;
                }
                match t.find('=') {
                    None => merged_put(&mut merged, t, ""),
                    Some(eq) => merged_put(&mut merged, t[..eq].trim(), t[eq + 1..].trim()),
                }
            }
        }
        let path = match req {
            None => "/".to_string(),
            Some(req) => req.path(),
        };
        let mut any_from_jar = false;
        for (_, c) in &self.cookies {
            if c.matches(svc, Some(&path)) {
                merged_put(&mut merged, &c.name, &c.value);
                any_from_jar = true;
            }
        }
        if !any_from_jar && existing_cookie.is_none() {
            return None;
        }
        let mut sb = String::new();
        for (key, value) in &merged {
            if !sb.is_empty() {
                sb.push_str("; ");
            }
            sb.push_str(key);
            sb.push('=');
            sb.push_str(value);
        }
        Some(sb)
    }
}
