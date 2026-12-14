//! Switches a request body between URL-encoded and multipart form encoding,
//! for the editor's "Change body encoding" action. Many applications accept
//! either, and a filter that inspects one form often misses the other.

use crate::core::bytes::bytes;
use crate::core::http_message::HttpMessage;
use crate::spider::cdp::{json_escape, JsonValue};

const FORM: &str = "application/x-www-form-urlencoded";

// Note: Java's `private BodyEncoding() {}` constructor has no Rust counterpart.
pub struct BodyEncoding;

/// What a request body can be converted to.
// Note: the variants keep Java's constant names, so callers and tests read Kind.JSON.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    FORM,
    MULTIPART,
    JSON,
}

impl BodyEncoding {
    /// True when the request's body is multipart form data.
    pub fn is_multipart(req: &HttpMessage) -> bool {
        let ct = req.header("Content-Type");
        match ct {
            Some(ct) => ct.to_lowercase().starts_with("multipart/form-data"),
            None => false,
        }
    }

    /// Convert the body to the other encoding in place, updating Content-Type
    /// and Content-Length. A request with no body is left alone. Returns true
    /// when the message changed.
    pub fn toggle(req: &mut HttpMessage, boundary: &str) -> bool {
        if !req.is_request() || req.body().is_empty() {
            return false;
        }
        if Self::is_multipart(req) {
            let fields = match Self::parse_multipart(
                &req.body_text(),
                Self::boundary_of(req.header("Content-Type").as_deref()).as_deref(),
            ) {
                Some(fields) => fields,
                None => return false,
            };
            let mut sb = String::new();
            for (name, value) in fields {
                if !sb.is_empty() {
                    sb.push('&');
                }
                sb.push_str(&encode(&name));
                sb.push('=');
                sb.push_str(&encode(&value));
            }
            req.set_body(&bytes(Some(&sb)));
            req.set_header("Content-Type", FORM);
        } else {
            let mut sb = String::new();
            for pair in req.body_text().split('&') {
                if pair.is_empty() {
                    continue;
                }
                let eq = pair.find('=');
                let name = decode(match eq {
                    Some(i) => &pair[..i],
                    None => pair,
                });
                let value = match eq {
                    Some(i) => decode(&pair[i + 1..]),
                    None => String::new(),
                };
                sb.push_str("--");
                sb.push_str(boundary);
                sb.push_str("\r\n");
                sb.push_str("Content-Disposition: form-data; name=\"");
                sb.push_str(&name.replace('"', "%22"));
                sb.push_str("\"\r\n\r\n");
                sb.push_str(&value);
                sb.push_str("\r\n");
            }
            sb.push_str("--");
            sb.push_str(boundary);
            sb.push_str("--\r\n");
            req.set_body(&bytes(Some(&sb)));
            req.set_header(
                "Content-Type",
                &format!("multipart/form-data; boundary={}", boundary),
            );
        }
        req.update_content_length();
        true
    }

    /// The encoding the body is in now, read from its Content-Type; a form when it says nothing else.
    pub fn kind_of(req: &HttpMessage) -> Kind {
        if Self::is_multipart(req) {
            return Kind::MULTIPART;
        }
        let ct = req.header("Content-Type");
        match ct {
            Some(ct) if ct.to_lowercase().contains("json") => Kind::JSON,
            _ => Kind::FORM,
        }
    }

    /// Convert the body to `target` in place, updating Content-Type and
    /// Content-Length. The body is read as names and values in the encoding it
    /// has now and written again in the other. A request with no body, one
    /// already in that encoding, or one whose body cannot be read is left
    /// alone. Returns true when the message changed.
    // Note: Java's `target == null` check is an Option<Kind> here; callers pass Some.
    pub fn convert(req: &mut HttpMessage, target: Option<Kind>, boundary: &str) -> bool {
        let Some(target) = target else {
            return false;
        };
        if !req.is_request() || req.body().is_empty() {
            return false;
        }
        let from = Self::kind_of(req);
        if from == target {
            return false;
        }
        let fields = match from {
            Kind::MULTIPART => Self::parse_multipart(
                &req.body_text(),
                Self::boundary_of(req.header("Content-Type").as_deref()).as_deref(),
            ),
            Kind::JSON => Self::parse_json(&req.body_text()),
            Kind::FORM => {
                let mut fields = Vec::new();
                for pair in req.body_text().split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let eq = pair.find('=');
                    let name = decode(match eq {
                        Some(i) => &pair[..i],
                        None => pair,
                    });
                    let value = match eq {
                        Some(i) => decode(&pair[i + 1..]),
                        None => String::new(),
                    };
                    fields.push((name, value));
                }
                Some(fields)
            }
        };
        let Some(fields) = fields else {
            return false;
        };
        let mut sb = String::new();
        match target {
            Kind::FORM => {
                for (name, value) in &fields {
                    if !sb.is_empty() {
                        sb.push('&');
                    }
                    sb.push_str(&encode(name));
                    sb.push('=');
                    sb.push_str(&encode(value));
                }
                req.set_header("Content-Type", FORM);
            }
            Kind::MULTIPART => {
                for (name, value) in &fields {
                    sb.push_str("--");
                    sb.push_str(boundary);
                    sb.push_str("\r\n");
                    sb.push_str("Content-Disposition: form-data; name=\"");
                    sb.push_str(&name.replace('"', "%22"));
                    sb.push_str("\"\r\n\r\n");
                    sb.push_str(value);
                    sb.push_str("\r\n");
                }
                sb.push_str("--");
                sb.push_str(boundary);
                sb.push_str("--\r\n");
                req.set_header(
                    "Content-Type",
                    &format!("multipart/form-data; boundary={}", boundary),
                );
            }
            Kind::JSON => {
                sb.push('{');
                for (i, (name, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        sb.push(',');
                    }
                    sb.push('"');
                    sb.push_str(&json_escape(name));
                    sb.push_str("\":\"");
                    sb.push_str(&json_escape(value));
                    sb.push('"');
                }
                sb.push('}');
                req.set_header("Content-Type", "application/json");
            }
        }
        req.set_body(&bytes(Some(&sb)));
        req.update_content_length();
        true
    }

    /// The top-level names and values of a JSON object, or None when the body is not one.
    pub(crate) fn parse_json(body: &str) -> Option<Vec<(String, String)>> {
        match JsonValue::parse(body) {
            Ok(v) => {
                if !v.is_object() {
                    return None;
                }
                let mut out = Vec::new();
                for k in v.keys() {
                    let value = v
                        .get(&k)
                        .and_then(|v| v.as_string())
                        .unwrap_or_default();
                    out.push((k, value));
                }
                Some(out)
            }
            Err(_) => None,
        }
    }

    /// A boundary unlikely to occur in a form value.
    pub fn new_boundary() -> String {
        // Note: Java uses System.nanoTime() (an arbitrary origin) only for uniqueness;
        // Rust's UNIX_EPOCH nanoseconds give the same property and hex spelling.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("----OpenSuiteFormBoundary{:x}", nanos)
    }

    pub(crate) fn boundary_of(content_type: Option<&str>) -> Option<String> {
        let content_type = content_type?;
        let lower = content_type.to_ascii_lowercase();
        let i = lower.find("boundary=")?;
        let mut b = content_type[i + 9..].trim().to_string();
        if let Some(semi) = b.find(';') {
            b = b[..semi].trim().to_string();
        }
        if b.len() >= 2 && b.starts_with('"') && b.ends_with('"') {
            b = b[1..b.len() - 1].to_string();
        }
        if b.is_empty() {
            None
        } else {
            Some(b)
        }
    }

    /// Name and value of each part, or None when the body cannot be read as multipart.
    pub(crate) fn parse_multipart(
        body: &str,
        boundary: Option<&str>,
    ) -> Option<Vec<(String, String)>> {
        let boundary = boundary?;
        let mut out = Vec::new();
        let delim = format!("--{}", boundary);
        let mut at = body.find(&delim)?;
        loop {
            let start = at + delim.len();
            if body[start..].starts_with("--") {
                break; // closing delimiter
            }
            let next = match body[start..].find(&delim) {
                Some(i) => start + i,
                None => break,
            };
            let mut part = &body[start..next];
            if let Some(p) = part.strip_prefix("\r\n") {
                part = p;
            } else if let Some(p) = part.strip_prefix('\n') {
                part = p;
            }
            let (gap, skip) = if let Some(g) = part.find("\r\n\r\n") {
                (Some(g), 4)
            } else if let Some(g) = part.find("\n\n") {
                (Some(g), 2)
            } else {
                (None, 0)
            };
            if let Some(gap) = gap {
                let head = &part[..gap];
                let mut value = &part[gap + skip..];
                if let Some(v) = value.strip_suffix("\r\n") {
                    value = v;
                } else if let Some(v) = value.strip_suffix('\n') {
                    value = v;
                }
                if let Some(name) = attribute(head, "name") {
                    out.push((name, value.to_string()));
                }
            }
            at = next;
        }
        Some(out)
    }
}

fn attribute(head: &str, attr: &str) -> Option<String> {
    let lower = head.to_ascii_lowercase();
    let key = format!("{}=\"", attr);
    let mut i = 0;
    while let Some(pos) = lower[i..].find(&key) {
        let at = i + pos;
        // "name=" must not be the tail of "filename=".
        let prev = lower[..at].chars().next_back();
        if at == 0 || !prev.map(|c| c.is_alphanumeric()).unwrap_or(false) {
            let start = at + key.len();
            let end = head[start..].find('"')?;
            return Some(head[start..start + end].to_string());
        }
        i = at + key.len();
    }
    None
}

fn encode(s: &str) -> String {
    let mut sb = String::new();
    for &b in s.as_bytes() {
        let c = b & 0xff;
        if (c.is_ascii_alphanumeric() && c < 128) || c == b'-' || c == b'_' || c == b'.' || c == b'~'
        {
            sb.push(c as char);
        } else if c == b' ' {
            sb.push('+');
        } else {
            sb.push_str(&format!("%{:02X}", c));
        }
    }
    sb
}

fn decode(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut sb = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '+' {
            sb.push(' ');
        } else if c == '%'
            && i + 2 < chars.len() + 0
            && is_hex(chars[i + 1])
            && is_hex(chars[i + 2])
        {
            let value = u8::from_str_radix(&format!("{}{}", chars[i + 1], chars[i + 2]), 16)
                .unwrap_or(0);
            sb.push(value as char);
            i += 2;
        } else {
            sb.push(c);
        }
        i += 1;
    }
    sb
}

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}
