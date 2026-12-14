//! Builds a self-submitting HTML proof-of-concept that reproduces a request as a
//! cross-site request. Form-urlencoded and multipart bodies become an auto-
//! submitting form; other bodies (JSON, etc.) become a fetch() call.

use encoding_rs::{Encoding, UTF_8};

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::param::Type;

// Note: Java's private CsrfPoc() {} constructor has no Rust counterpart; the type has no state.
pub struct CsrfPoc;

impl CsrfPoc {
    pub fn generate(svc: &HttpService, req: &HttpMessage) -> String {
        let method = if req.method().is_empty() {
            "GET".to_string()
        } else {
            req.method().to_uppercase()
        };
        let action = format!("{}{}", svc.url(), req.path());
        let ct = req.content_type();

        if method == "GET" {
            return Self::form_poc(&action, "GET", req, Type::Url, false);
        }
        if ct.contains("x-www-form-urlencoded") {
            return Self::form_poc(&action, "POST", req, Type::Body, false);
        }
        if ct.contains("multipart/") {
            return Self::form_poc(&action, "POST", req, Type::Multipart, true);
        }
        Self::fetch_poc(
            &action,
            &method,
            &ct,
            &Self::decode(&req.body(), Self::charset(req)),
        )
    }

    fn form_poc(
        action: &str,
        method: &str,
        req: &HttpMessage,
        r#type: Type,
        multipart: bool,
    ) -> String {
        let cs = Self::charset(req);
        let mut inputs = String::new();
        for p in req.parameters() {
            if *p.r#type() != r#type {
                continue;
            }
            let name = if multipart {
                Self::text(Some(p.name()), cs)
            } else {
                Self::url_decode_charset(Some(p.name()), cs)
            };
            let name = Self::esc(Some(&name));
            let value = if multipart {
                Self::text(Some(p.value()), cs)
            } else {
                Self::url_decode_charset(Some(p.value()), cs)
            };
            let value = Self::esc(Some(&value));
            inputs.push_str("    <input type=\"hidden\" name=\"");
            inputs.push_str(&name);
            inputs.push_str("\" value=\"");
            inputs.push_str(&value);
            inputs.push_str("\">\n");
        }
        let enctype = if multipart {
            " enctype=\"multipart/form-data\""
        } else {
            ""
        };
        let mut html = String::new();
        html.push_str("<!doctype html>\n<html>\n<head><meta charset=\"utf-8\"></head>\n");
        html.push_str("<body onload=\"document.forms[0].submit()\">\n");
        html.push_str("  <form action=\"");
        html.push_str(&Self::esc(Some(action)));
        html.push_str("\" method=\"");
        html.push_str(method);
        html.push_str("\"");
        html.push_str(enctype);
        html.push_str(">\n");
        html.push_str(&inputs);
        html.push_str("    <input type=\"submit\" value=\"submit\">\n");
        html.push_str("  </form>\n</body>\n</html>\n");
        html
    }

    fn fetch_poc(action: &str, method: &str, ct: &str, body: &str) -> String {
        // Note: Java's `ct == null` cannot happen for contentType(), which returns "".
        let ct = if ct.is_empty() { "text/plain" } else { ct };
        let mut html = String::new();
        html.push_str("<!doctype html>\n<html>\n<head><meta charset=\"utf-8\"></head>\n<body>\n<script>\n");
        html.push_str(&format!("fetch({}, {{\n", Self::js(Some(action))));
        html.push_str(&format!("  method: {},\n", Self::js(Some(method))));
        html.push_str("  mode: 'no-cors',\n");
        html.push_str("  credentials: 'include',\n");
        html.push_str(&format!(
            "  headers: {{ 'Content-Type': {} }},\n",
            Self::js(Some(ct))
        ));
        html.push_str(&format!("  body: {}\n", Self::js(Some(body))));
        html.push_str("});\n</script>\n</body>\n</html>\n");
        html
    }

    // ---- helpers ----

    /// The charset the request declares when Java knows it, else UTF-8.
    fn charset(req: &HttpMessage) -> &'static Encoding {
        let name = req.charset_name();
        if !name.is_empty() {
            // Note: Charset.forName throws IllegalCharsetNameException or
            // UnsupportedCharsetException (both RuntimeException) for an illegal or unknown name;
            // Encoding::for_label returns None for the same labels. encoding_rs resolves WHATWG
            // labels, so "iso-8859-1"/"latin1" mean windows-1252 and "utf-16" means UTF-16LE where
            // Java's charsets are distinct.
            if let Some(cs) = Encoding::for_label(name.as_bytes()) {
                return cs;
            }
        }
        UTF_8
    }

    /// Bytes as text in cs; bytes that are not valid in cs are kept one char each (Latin-1) rather than lost.
    fn decode(b: &[u8], cs: &'static Encoding) -> String {
        // Note: Java reports malformed/unmappable input (CodingErrorAction.REPORT) and the
        // catch falls back to new String(b, ISO_8859_1), one char per byte;
        // decode_without_bom_handling_and_without_replacement returns None in that same case.
        match cs.decode_without_bom_handling_and_without_replacement(b) {
            Some(s) => s.into_owned(),
            None => b.iter().map(|&x| x as char).collect(),
        }
    }

    /// A parsed value holds the raw bytes one char each (Latin-1); read them as cs text.
    fn text(s: Option<&str>, cs: &'static Encoding) -> String {
        let Some(s) = s else { return String::new() };
        // Note: Java's String.getBytes(ISO_8859_1) keeps the low byte of each char and maps a
        // char above U+00FF to '?' (REPLACE); the parsed value is one Latin-1 char per byte, so
        // this is the identity there.
        let raw: Vec<u8> = s
            .chars()
            .map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' })
            .collect();
        Self::decode(&raw, cs)
    }

    // Note: Rust has no overloading, so Java's urlDecode(String) keeps the name and
    // urlDecode(String, Charset) is url_decode_charset. Java's one-argument overload is
    // package-private for callers/tests outside this class; it is kept with no in-module caller.
    #[allow(dead_code)]
    pub(crate) fn url_decode(s: Option<&str>) -> String {
        Self::url_decode_charset(s, UTF_8)
    }

    pub(crate) fn url_decode_charset(s: Option<&str>, cs: &'static Encoding) -> String {
        let Some(s) = s else { return String::new() };
        let chars: Vec<char> = s.chars().collect();
        let mut out: Vec<u8> = Vec::with_capacity(s.len());
        // Note: Java walks UTF-16 code units; these strings are byte-derived Latin-1 text,
        // which is all BMP, so chars() visits the same code units.
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '+' {
                out.push(b' ');
            } else if c == '%' && i + 2 < chars.len() {
                let hi = Self::hex(chars[i + 1]);
                let lo = Self::hex(chars[i + 2]);
                if hi >= 0 && lo >= 0 {
                    out.push(((hi << 4) | lo) as u8);
                    i += 2;
                } else {
                    out.push(c as u8);
                }
            } else {
                out.push(c as u8);
            }
            i += 1;
        }
        Self::decode(&out, cs)
    }

    fn hex(c: char) -> i32 {
        if c >= '0' && c <= '9' {
            return c as i32 - '0' as i32;
        }
        if c >= 'a' && c <= 'f' {
            return c as i32 - 'a' as i32 + 10;
        }
        if c >= 'A' && c <= 'F' {
            return c as i32 - 'A' as i32 + 10;
        }
        -1
    }

    pub(crate) fn esc(s: Option<&str>) -> String {
        let Some(s) = s else { return String::new() };
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    fn js(s: Option<&str>) -> String {
        let s = s.unwrap_or("");
        let mut b = String::from("'");
        for c in s.chars() {
            match c {
                '\'' => b.push_str("\\'"),
                '\\' => b.push_str("\\\\"),
                '\n' => b.push_str("\\n"),
                '\r' => b.push_str("\\r"),
                '<' => b.push_str("\\x3c"),
                _ => b.push(c),
            }
        }
        b.push('\'');
        b
    }
}
