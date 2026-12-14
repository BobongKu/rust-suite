use std::fmt;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::OnceLock;

use regex::Regex;

use crate::core::bytes::{
    bytes, concat, index_of, index_of_from_start, index_of_ignore_case, is_printable_text, lines,
    slice, str, CRLF2,
};
use crate::core::param::{Param, Type};

/// A parsed HTTP request or response that always retains the original bytes.
///
/// Nothing here normalises the message. A testing tool must be able to send
/// deliberately malformed traffic, so parsing is advisory and the raw byte
/// array is the source of truth.
pub struct HttpMessage {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    raw: Vec<u8>,
    // Note: Java's `transient Integer bodyOffsetCache`. AtomicI32 (-1 = unset) keeps the
    // cached field updatable from &self body_offset() while making HttpMessage Send + Sync.
    body_offset_cache: AtomicI32,
}

impl HttpMessage {
    // Note: Java's `raw == null ? new byte[0] : raw` is unrepresentable for a Vec<u8>.
    pub fn new(raw: Vec<u8>) -> HttpMessage {
        HttpMessage {
            raw,
            body_offset_cache: AtomicI32::new(-1),
        }
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    // Note: Java's `b == null ? new byte[0] : b` is unrepresentable for a Vec<u8>.
    pub fn set_raw(&mut self, b: Vec<u8>) {
        self.raw = b;
        self.body_offset_cache.store(-1, Ordering::Relaxed);
    }

    pub fn length(&self) -> i32 {
        self.raw.len() as i32
    }

    /// Offset of the first body byte. Equals length() when there is no body.
    pub fn body_offset(&self) -> i32 {
        let cached = self.body_offset_cache.load(Ordering::Relaxed);
        if cached >= 0 {
            return cached;
        }
        let i = index_of_from_start(Some(&self.raw[..]), Some(&CRLF2[..]));
        if i >= 0 {
            self.body_offset_cache.store(i + 4, Ordering::Relaxed);
            return i + 4;
        }
        // Tolerate bare-LF message framing.
        let mut k: i32 = 0;
        while k + 1 < self.raw.len() as i32 {
            if self.raw[k as usize] == 10 && self.raw[(k + 1) as usize] == 10 {
                self.body_offset_cache.store(k + 2, Ordering::Relaxed);
                return k + 2;
            }
            k += 1;
        }
        let len = self.raw.len() as i32;
        self.body_offset_cache.store(len, Ordering::Relaxed);
        len
    }

    pub fn body(&self) -> Vec<u8> {
        slice(
            Some(&self.raw[..]),
            self.body_offset(),
            self.raw.len() as i32,
        )
    }

    pub fn header_text(&self) -> String {
        str(Some(&slice(Some(&self.raw[..]), 0, self.body_offset())))
    }

    pub fn body_text(&self) -> String {
        str(Some(&self.body()))
    }

    /// Header lines excluding the start line.
    pub fn header_lines(&self) -> Vec<String> {
        let all = lines(&self.header_text());
        let mut out: Vec<String> = Vec::new();
        for i in 1..all.len() {
            let l = &all[i];
            if l.is_empty() {
                break;
            }
            out.push(l.clone());
        }
        out
    }

    pub fn start_line(&self) -> String {
        let l = lines(&self.header_text());
        if l.is_empty() {
            String::new()
        } else {
            l[0].clone()
        }
    }

    // Note: Java returns null for an absent header; Option carries that here.
    pub fn header(&self, name: &str) -> Option<String> {
        let want = format!("{}:", name.to_lowercase());
        for l in self.header_lines() {
            if l.to_lowercase().starts_with(&want) {
                return Some(l[want.len()..].trim().to_string());
            }
        }
        None
    }

    pub fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }

    /// Every value of a header that may be sent more than once, in order.
    pub fn headers(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let prefix = format!("{}:", name.to_lowercase());
        for line in self.header_lines() {
            if line.to_lowercase().starts_with(&prefix) {
                out.push(line[prefix.len()..].trim().to_string());
            }
        }
        out
    }

    /// Replace a header's value, or append the header when absent.
    pub fn set_header(&mut self, name: &str, value: &str) {
        let lines = lines(&self.header_text());
        let want = format!("{}:", name.to_lowercase());
        let mut found = false;
        let mut sb = String::new();
        for (i, l) in lines.iter().enumerate() {
            if l.is_empty() {
                if !found {
                    sb.push_str(&format!("{}: {}\r\n", name, value));
                    // Java also assigns found = true here; the value is never read
                    // because this branch returns immediately.
                }
                sb.push_str("\r\n");
                // Everything after the blank line is body; stop rewriting headers.
                let rest = slice(
                    Some(&self.raw[..]),
                    self.body_offset(),
                    self.raw.len() as i32,
                );
                self.set_raw(concat(&[Some(&bytes(Some(&sb))[..]), Some(&rest)]));
                return;
            }
            if i > 0 && l.to_lowercase().starts_with(&want) {
                if !found {
                    sb.push_str(&format!("{}: {}\r\n", name, value));
                    found = true;
                }
            } else {
                sb.push_str(l);
                sb.push_str("\r\n");
            }
        }
        if !found {
            sb.push_str(&format!("{}: {}\r\n", name, value));
        }
        sb.push_str("\r\n");
        let body = self.body();
        self.set_raw(concat(&[Some(&bytes(Some(&sb))[..]), Some(&body)]));
    }

    pub fn remove_header(&mut self, name: &str) {
        let lines = lines(&self.header_text());
        let want = format!("{}:", name.to_lowercase());
        let mut sb = String::new();
        for (i, l) in lines.iter().enumerate() {
            if l.is_empty() {
                break;
            }
            if i > 0 && l.to_lowercase().starts_with(&want) {
                continue;
            }
            sb.push_str(l);
            sb.push_str("\r\n");
        }
        sb.push_str("\r\n");
        let body = self.body();
        self.set_raw(concat(&[Some(&bytes(Some(&sb))[..]), Some(&body)]));
    }

    pub fn set_body(&mut self, new_body: &[u8]) {
        let head = slice(Some(&self.raw[..]), 0, self.body_offset());
        self.set_raw(concat(&[Some(&head), Some(new_body)]));
    }

    /// Recompute Content-Length to match the actual body.
    pub fn update_content_length(&mut self) {
        if self.body_offset() >= self.raw.len() as i32 && self.header("Content-Length").is_none() {
            return;
        }
        let len = self.body().len();
        self.set_header("Content-Length", &format!("{}", len));
    }

    pub fn is_request(&self) -> bool {
        let s = self.start_line();
        !s.to_uppercase().starts_with("HTTP/")
    }

    // ---------------- request accessors ----------------

    pub fn method(&self) -> String {
        let s = self.start_line();
        match s.find(' ') {
            None => String::new(),
            Some(i) => s[..i].to_string(),
        }
    }

    /// Request target as it appears on the wire, query string included.
    pub fn request_target(&self) -> String {
        let s = self.start_line();
        let a = match s.find(' ') {
            None => return String::new(),
            Some(a) => a,
        };
        match s[a + 1..].find(' ') {
            None => s[a + 1..].to_string(),
            Some(b) => s[a + 1..a + 1 + b].to_string(),
        }
    }

    pub fn path(&self) -> String {
        let mut t = self.request_target();
        if t.starts_with("http://") || t.starts_with("https://") {
            let from = t.find("//").map_or(-1, |i| i as i32 + 2);
            let i = index_of(Some(t.as_bytes()), Some(&b"/"[..]), from);
            t = if i < 0 {
                "/".to_string()
            } else {
                t[i as usize..].to_string()
            };
        }
        match t.find('?') {
            None => t,
            Some(q) => t[..q].to_string(),
        }
    }

    pub fn query(&self) -> String {
        let t = self.request_target();
        match t.find('?') {
            None => String::new(),
            Some(q) => t[q + 1..].to_string(),
        }
    }

    pub fn set_request_target(&mut self, target: &str) {
        let s = self.start_line();
        let a = match s.find(' ') {
            None => return,
            Some(a) => a,
        };
        let b = s[a + 1..].find(' ').map(|x| a + 1 + x);
        let tail = match b {
            None => String::new(),
            Some(b) => s[b..].to_string(),
        };
        let new_line = format!("{}{}{}", &s[..a + 1], target, tail);
        let rest = slice(Some(&self.raw[..]), self.line_end(0), self.raw.len() as i32);
        self.set_raw(concat(&[Some(&bytes(Some(&new_line))[..]), Some(&rest)]));
    }

    pub fn set_method(&mut self, m: &str) {
        let s = self.start_line();
        let a = match s.find(' ') {
            None => return,
            Some(a) => a,
        };
        let new_line = format!("{}{}", m, &s[a..]);
        let rest = slice(Some(&self.raw[..]), self.line_end(0), self.raw.len() as i32);
        self.set_raw(concat(&[Some(&bytes(Some(&new_line))[..]), Some(&rest)]));
    }

    fn line_end(&self, line_index: i32) -> i32 {
        let mut pos: i32 = 0;
        let mut seen: i32 = 0;
        while pos < self.raw.len() as i32 {
            if self.raw[pos as usize] == 10 {
                if seen == line_index {
                    return pos;
                }
                seen += 1;
            }
            pos += 1;
        }
        self.raw.len() as i32
    }

    pub fn file_extension(&self) -> String {
        let p = self.path();
        let last = match p.rfind('/') {
            None => p.clone(),
            Some(slash) => p[slash + 1..].to_string(),
        };
        let dot = match last.rfind('.') {
            None => return String::new(),
            Some(dot) => dot,
        };
        if last[dot + 1..].is_empty() {
            return String::new();
        }
        let ext = &last[dot + 1..];
        static EXT: OnceLock<Regex> = OnceLock::new();
        let re = EXT.get_or_init(|| Regex::new(r"^[A-Za-z0-9]{1,8}$").unwrap());
        if re.is_match(ext) {
            ext.to_lowercase()
        } else {
            String::new()
        }
    }
    // ---------------- response accessors ----------------

    pub fn status_code(&self) -> i32 {
        let s = self.start_line();
        static CODE: OnceLock<Regex> = OnceLock::new();
        let re = CODE.get_or_init(|| {
            Regex::new(r"^HTTP/[0-9.]+[ \t\n\x0B\x0C\r]+(\d{3})").unwrap()
        });
        match re.captures(&s) {
            Some(c) => c[1].parse::<i32>().unwrap_or(0),
            None => 0,
        }
    }

    pub fn status_text(&self) -> String {
        let s = self.start_line();
        static TEXT: OnceLock<Regex> = OnceLock::new();
        let re = TEXT.get_or_init(|| {
            Regex::new(r"^HTTP/[0-9.]+[ \t\n\x0B\x0C\r]+\d{3}[ \t\n\x0B\x0C\r]*(.*)$")
                .unwrap()
        });
        match re.captures(&s) {
            Some(c) => c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(),
            None => String::new(),
        }
    }

    pub fn content_type(&self) -> String {
        let ct = match self.header("Content-Type") {
            None => return String::new(),
            Some(ct) => ct,
        };
        match ct.find(';') {
            None => ct.trim().to_lowercase(),
            Some(i) => ct[..i].trim().to_lowercase(),
        }
    }

    /// The charset named in the Content-Type header, or "" when none is given.
    /// Only the name is returned; whether the bytes are actually valid in it is
    /// the caller's business.
    pub fn charset_name(&self) -> String {
        let ct = match self.header("Content-Type") {
            None => return String::new(),
            Some(ct) => ct,
        };
        for part in ct.split(';') {
            let p = part.trim();
            // p.regionMatches(true, 0, "charset=", 0, 8)
            let head = match p.get(..8) {
                Some(head) => head,
                None => continue,
            };
            if head.eq_ignore_ascii_case("charset=") {
                let mut v = p[8..].trim();
                if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    v = &v[1..v.len() - 1];
                }
                return v.to_string();
            }
        }
        String::new()
    }

    /// Coarse MIME grouping used by the history and site map filters.
    pub fn mime_type(&self) -> String {
        let ct = self.content_type();
        if ct.is_empty() {
            let b = self.body();
            if b.is_empty() {
                return String::new();
            }
            return if is_printable_text(Some(&b[..]), 256) {
                "other text".to_string()
            } else {
                "other binary".to_string()
            };
        }
        if ct.contains("html") {
            return "HTML".to_string();
        }
        if ct.contains("javascript") || ct.contains("ecmascript") {
            return "script".to_string();
        }
        if ct.contains("json") {
            return "JSON".to_string();
        }
        if ct.contains("xml") {
            return "XML".to_string();
        }
        if ct.starts_with("image/") {
            return "images".to_string();
        }
        if ct.starts_with("audio/") || ct.starts_with("video/") {
            return "sound".to_string();
        }
        if ct.contains("css") {
            return "CSS".to_string();
        }
        if ct.starts_with("text/") {
            return "other text".to_string();
        }
        "other binary".to_string()
    }

    const TITLE_OPEN: &'static str = "<title";
    const TITLE_CLOSE: &'static str = "</title";

    pub fn html_title(&self) -> String {
        if self.mime_type() != "HTML" {
            return String::new();
        }
        // A linear scan, not a regex: "<title[^>]*>(.*?)</title>" recursed one
        // Pattern frame per position while hunting the closing tag across a
        // large body - the same event-queue stack overflow the JSON colouring
        // had. Only the title text itself is materialised.
        let r = self.raw();
        let open = index_of_ignore_case(
            Some(r),
            Some(&bytes(Some(Self::TITLE_OPEN))[..]),
            self.body_offset(),
        );
        if open < 0 {
            return String::new();
        }
        let mut gt = open;
        while gt < r.len() as i32 && r[gt as usize] != b'>' {
            gt += 1;
        }
        if gt >= r.len() as i32 {
            return String::new();
        }
        let close =
            index_of_ignore_case(Some(r), Some(&bytes(Some(Self::TITLE_CLOSE))[..]), gt + 1);
        if close < 0 || close <= gt + 1 {
            return String::new();
        }
        let title = str(Some(&slice(Some(r), gt + 1, close)));
        static WS: OnceLock<Regex> = OnceLock::new();
        let re = WS.get_or_init(|| Regex::new(r"[ \t\n\x0B\x0C\r]+").unwrap());
        let replaced = re.replace_all(&title, " ");
        replaced
            .trim_matches(|c: char| (c as u32) <= 0x20)
            .to_string()
    }

    // ---------------- parameters ----------------

    pub fn parameters(&self) -> Vec<Param> {
        let mut out: Vec<Param> = Vec::new();
        if !self.is_request() {
            return out;
        }

        // Query string parameters, offsets relative to the whole message.
        let target = self.request_target();
        let target_start = self.start_line().find(' ').map_or(0, |i| i as i32 + 1);
        let q = target.find('?');
        if let Some(q) = q {
            self.parse_pairs(
                &target[q + 1..],
                target_start + q as i32 + 1,
                &Type::Url,
                &mut out,
                '&',
            );
        }

        // Cookies.
        let cookie = self.header("Cookie");
        if let Some(cookie) = cookie {
            let base =
                index_of_ignore_case(Some(&self.raw[..]), Some(&bytes(Some("Cookie:"))[..]), 0);
            if base >= 0 {
                let mut vstart = base + "Cookie:".len() as i32;
                while vstart < self.raw.len() as i32
                    && (self.raw[vstart as usize] == b' ' || self.raw[vstart as usize] == b'\t')
                {
                    vstart += 1;
                }
                self.parse_pairs(&cookie, vstart, &Type::Cookie, &mut out, ';');
            }
        }

        // Structured bodies: form-urlencoded, JSON, XML or multipart. Body char
        // offsets map one-to-one to byte offsets because Bytes.str is ISO-8859-1.
        let ct = self.content_type();
        if ct.contains("x-www-form-urlencoded") {
            self.parse_pairs(
                &self.body_text(),
                self.body_offset(),
                &Type::Body,
                &mut out,
                '&',
            );
        } else if ct.contains("json") || (ct.is_empty() && self.looks_like_json()) {
            self.parse_json_params(&self.body_text(), self.body_offset(), &mut out);
        } else if ct.contains("xml") {
            self.parse_xml_params(&self.body_text(), self.body_offset(), &mut out);
        } else if ct.contains("multipart/") {
            self.parse_multipart_params(&mut out);
        } else if ct.is_empty() && !self.body().is_empty() && self.body_text().contains('=') {
            self.parse_pairs(
                &self.body_text(),
                self.body_offset(),
                &Type::Body,
                &mut out,
                '&',
            );
        }
        out
    }

    fn looks_like_json(&self) -> bool {
        let t = self.body_text().trim().to_string();
        !t.is_empty() && (t.starts_with('{') || t.starts_with('['))
    }

    // ---- JSON ----
    // A tolerant scalar scanner: it records one parameter per string, number or
    // boolean/null leaf, named by its enclosing object key (array elements share
    // the array's key). Malformed input stops the scan with whatever was found.

    fn parse_json_params(&self, s: &str, base: i32, out: &mut Vec<Param>) {
        // Note: Bytes.str is ISO-8859-1 and bytes() is its inverse, so indexing this
        // byte view keeps Java's char indices; the Param offsets taken from them are the
        // same message offsets the Java class records. Java also catches
        // Exception | StackOverflowError here; Rust cannot catch either, and the
        // MAX_JSON_DEPTH bound below is what keeps the recursive walk on the stack.
        let b = bytes(Some(s));
        let mut p = 0usize;
        self.json_value(&b, &mut p, base, "", out, 0);
    }

    /// JSON nesting is bounded before the recursive walk so a hostile body of
    /// deeply nested brackets cannot overflow the stack. The parameters panel
    /// runs this walk on the Swing event thread, where an overflow would kill
    /// the interface mid-paint; the belt-and-braces catch above contains
    /// anything the bound somehow misses. Real request bodies sit far below
    /// this depth.
    const MAX_JSON_DEPTH: i32 = 200;

    fn json_ws(c: char) -> bool {
        c == ' ' || c == '\t' || c == '\n' || c == '\r'
    }

    fn json_skip_ws(s: &[u8], p: &mut usize) {
        while *p < s.len() && Self::json_ws(s[*p] as char) {
            *p += 1;
        }
    }

    fn json_value(
        &self,
        s: &[u8],
        p: &mut usize,
        base: i32,
        name: &str,
        out: &mut Vec<Param>,
        depth: i32,
    ) {
        if depth > Self::MAX_JSON_DEPTH {
            return;
        }
        Self::json_skip_ws(s, p);
        if *p >= s.len() {
            return;
        }
        let c = s[*p];
        if c == b'{' {
            self.json_object(s, p, base, out, depth);
        } else if c == b'[' {
            self.json_array(s, p, base, name, out, depth);
        } else if c == b'"' {
            let mut span = [0usize; 2];
            let v = self.json_string(s, p, &mut span);
            out.push(Param::new(
                name.to_string(),
                v,
                Type::Json,
                base + span[0] as i32,
                base + span[0] as i32,
                base + span[0] as i32,
                base + span[1] as i32,
            ));
        } else {
            let start = *p;
            while *p < s.len() && b"-+.eE0123456789truefalsn".contains(&s[*p]) {
                *p += 1;
            }
            let end = *p;
            if end > start {
                out.push(Param::new(
                    name.to_string(),
                    str(Some(&s[start..end])),
                    Type::Json,
                    base + start as i32,
                    base + start as i32,
                    base + start as i32,
                    base + end as i32,
                ));
            } else {
                *p += 1; // unknown byte: advance so the scan always terminates
            }
        }
    }

    fn json_object(&self, s: &[u8], p: &mut usize, base: i32, out: &mut Vec<Param>, depth: i32) {
        *p += 1; // consume '{'
        while *p < s.len() {
            Self::json_skip_ws(s, p);
            if *p < s.len() && s[*p] == b'}' {
                *p += 1;
                return;
            }
            if *p >= s.len() || s[*p] != b'"' {
                return;
            }
            let mut span = [0usize; 2];
            let key = self.json_string(s, p, &mut span);
            Self::json_skip_ws(s, p);
            if *p < s.len() && s[*p] == b':' {
                *p += 1;
            }
            self.json_value(s, p, base, &key, out, depth + 1);
            Self::json_skip_ws(s, p);
            if *p < s.len() && s[*p] == b',' {
                *p += 1;
                continue;
            }
            if *p < s.len() && s[*p] == b'}' {
                *p += 1;
                return;
            }
            return;
        }
    }

    fn json_array(
        &self,
        s: &[u8],
        p: &mut usize,
        base: i32,
        name: &str,
        out: &mut Vec<Param>,
        depth: i32,
    ) {
        *p += 1; // consume '['
        while *p < s.len() {
            Self::json_skip_ws(s, p);
            if *p < s.len() && s[*p] == b']' {
                *p += 1;
                return;
            }
            self.json_value(s, p, base, name, out, depth + 1);
            Self::json_skip_ws(s, p);
            if *p < s.len() && s[*p] == b',' {
                *p += 1;
                continue;
            }
            if *p < s.len() && s[*p] == b']' {
                *p += 1;
                return;
            }
            return;
        }
    }

    /// Reads a JSON string at p[0]=='"'. span holds the inner content offsets.
    fn json_string(&self, s: &[u8], p: &mut usize, span: &mut [usize; 2]) -> String {
        *p += 1; // opening quote
        let start = *p;
        let mut sb: Vec<u8> = Vec::new();
        while *p < s.len() {
            let c = s[*p];
            if c == b'\\' && *p + 1 < s.len() {
                sb.push(c);
                sb.push(s[*p + 1]);
                *p += 2;
                continue;
            }
            if c == b'"' {
                break;
            }
            sb.push(c);
            *p += 1;
        }
        span[0] = start;
        span[1] = *p;
        if *p < s.len() {
            *p += 1; // closing quote
        }
        str(Some(&sb))
    }

    // ---- XML ----
    // Records element text and attribute values. Comments, CDATA, processing
    // instructions and declarations are skipped.

    fn parse_xml_params(&self, s: &str, base: i32, out: &mut Vec<Param>) {
        // Note: as in the JSON scan, indexing the ISO-8859-1 byte view keeps Java's
        // char indices so the Param offsets are message offsets. Java wraps this scan in
        // catch (Exception ignored); Rust has nothing to catch here.
        let b = bytes(Some(s));
        let n = b.len() as i32;
        let mut i: i32 = 0;
        while i < n {
            if b[i as usize] != b'<' {
                i += 1;
                continue;
            }
            if b[i as usize..].starts_with(b"<!--") {
                let e = index_of(Some(&b[..]), Some(&b"-->"[..]), i);
                i = if e < 0 { n } else { e + 3 };
                continue;
            }
            if b[i as usize..].starts_with(b"<![CDATA[") {
                let e = index_of(Some(&b[..]), Some(&b"]]>"[..]), i);
                i = if e < 0 { n } else { e + 3 };
                continue;
            }
            if b[i as usize..].starts_with(b"<?") {
                let e = index_of(Some(&b[..]), Some(&b"?>"[..]), i);
                i = if e < 0 { n } else { e + 2 };
                continue;
            }
            if b[i as usize..].starts_with(b"<!") {
                let e = index_of(Some(&b[..]), Some(&b">"[..]), i);
                i = if e < 0 { n } else { e + 1 };
                continue;
            }
            let closing = b[i as usize..].starts_with(b"</");
            let gt = index_of(Some(&b[..]), Some(&b">"[..]), i);
            if gt < 0 {
                break;
            }
            let inner_from = if closing { i + 2 } else { i + 1 };
            let raw_inner = &b[inner_from as usize..gt as usize];
            let mut ts = 0usize;
            let mut te = raw_inner.len();
            while ts < te && raw_inner[ts] <= b' ' {
                ts += 1;
            }
            while te > ts && raw_inner[te - 1] <= b' ' {
                te -= 1;
            }
            let mut inner = &raw_inner[ts..te];
            let self_close = inner.ends_with(b"/");
            if self_close {
                let sliced = &inner[..inner.len() - 1];
                let mut ts2 = 0usize;
                let mut te2 = sliced.len();
                while ts2 < te2 && sliced[ts2] <= b' ' {
                    ts2 += 1;
                }
                while te2 > ts2 && sliced[te2 - 1] <= b' ' {
                    te2 -= 1;
                }
                inner = &sliced[ts2..te2];
            }
            let sp = Self::xml_ws(inner);
            let ename = if sp < 0 { inner } else { &inner[..sp as usize] };
            if !closing {
                self.parse_xml_attrs(&b, i, gt, base, out);
            }
            i = gt + 1;
            if !closing && !self_close {
                let lt = index_of(Some(&b[..]), Some(&b"<"[..]), i);
                let text_end = if lt < 0 { n } else { lt };
                let mut ts3 = i;
                while ts3 < text_end && (b[ts3 as usize] as char).is_whitespace() {
                    ts3 += 1;
                }
                let mut tend = text_end;
                while tend > ts3 && (b[(tend - 1) as usize] as char).is_whitespace() {
                    tend -= 1;
                }
                if tend > ts3 {
                    out.push(Param::new(
                        str(Some(ename)),
                        str(Some(&b[ts3 as usize..tend as usize])),
                        Type::Xml,
                        base + ts3,
                        base + ts3,
                        base + ts3,
                        base + tend,
                    ));
                }
                i = text_end;
            }
        }
    }

    fn xml_ws(s: &[u8]) -> i32 {
        for (i, &c) in s.iter().enumerate() {
            if (c as char).is_whitespace() {
                return i as i32;
            }
        }
        -1
    }

    fn parse_xml_attrs(&self, s: &[u8], from: i32, to: i32, base: i32, out: &mut Vec<Param>) {
        let mut i = from;
        while i < to && !(s[i as usize] as char).is_whitespace() {
            i += 1; // skip the element name
        }
        while i < to {
            let eq = index_of(Some(s), Some(&b"="[..]), i);
            if eq < 0 || eq >= to {
                break;
            }
            let mut ne = eq;
            while ne > from && (s[(ne - 1) as usize] as char).is_whitespace() {
                ne -= 1;
            }
            let mut ns = ne;
            while ns > from {
                let c = s[(ns - 1) as usize] as char;
                if c.is_whitespace() || c == '<' || c == '/' || c == '"' || c == '\'' {
                    break;
                }
                ns -= 1;
            }
            let aname = str(Some(&s[ns as usize..ne as usize]));
            let mut q = eq + 1;
            while q < to && (s[q as usize] as char).is_whitespace() {
                q += 1;
            }
            if q >= to {
                break;
            }
            let quote = s[q as usize];
            if quote != b'"' && quote != b'\'' {
                i = eq + 1;
                continue;
            }
            let vs = q + 1;
            let ve = index_of(Some(s), Some(&[quote][..]), vs);
            if ve < 0 || ve > to {
                break;
            }
            if !aname.is_empty() {
                out.push(Param::new(
                    aname,
                    str(Some(&s[vs as usize..ve as usize])),
                    Type::Xml,
                    base + vs,
                    base + vs,
                    base + vs,
                    base + ve,
                ));
            }
            i = ve + 1;
        }
    }

    // ---- multipart/form-data ----

    fn parse_multipart_params(&self, out: &mut Vec<Param>) {
        let ct_full = match self.header("Content-Type") {
            None => return,
            Some(ct) => ct,
        };
        let mut boundary: Option<String> = None;
        for part in ct_full.split(';') {
            let t = part.trim();
            if t.to_lowercase().starts_with("boundary=") {
                let mut v = t["boundary=".len()..].trim().to_string();
                if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    v = v[1..v.len() - 1].to_string();
                }
                boundary = Some(v);
            }
        }
        let boundary = match boundary {
            None => return,
            Some(b) => b,
        };
        if boundary.is_empty() {
            return;
        }
        let body = self.body_text();
        let base = self.body_offset();
        let delim = format!("--{}", boundary);
        // Note: the ISO-8859-1 byte view keeps Java's char indices (see the JSON scan).
        let bb = bytes(Some(&body));
        let db = bytes(Some(&delim));
        let n = bb.len() as i32;
        let mut i = index_of(Some(&bb[..]), Some(&db[..]), 0);
        while i >= 0 {
            let part_start = i + db.len() as i32;
            let next = index_of(Some(&bb[..]), Some(&db[..]), part_start);
            let part_end = if next < 0 { n } else { next };
            let mut sep = 4i32;
            let mut hdr_end = index_of(Some(&bb[..]), Some(&b"\r\n\r\n"[..]), part_start);
            if hdr_end < 0 || hdr_end >= part_end {
                hdr_end = index_of(Some(&bb[..]), Some(&b"\n\n"[..]), part_start);
                sep = 2;
            }
            if hdr_end >= 0 && hdr_end < part_end {
                let headers = str(Some(&bb[part_start as usize..hdr_end as usize]));
                let name = Self::multipart_name(&headers);
                let vs = hdr_end + sep;
                let mut ve = part_end;
                while ve > vs && (bb[(ve - 1) as usize] == b'\n' || bb[(ve - 1) as usize] == b'\r')
                {
                    ve -= 1;
                }
                if !name.is_empty() && ve >= vs {
                    out.push(Param::new(
                        name,
                        str(Some(&bb[vs as usize..ve as usize])),
                        Type::Multipart,
                        base + vs,
                        base + vs,
                        base + vs,
                        base + ve,
                    ));
                }
            }
            if next < 0 {
                break;
            }
            i = next;
        }
    }

    fn multipart_name(headers: &str) -> String {
        static NAME: OnceLock<Regex> = OnceLock::new();
        let re = NAME.get_or_init(|| Regex::new(r#"name="([^"]*)""#).unwrap());
        for line in headers.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.to_lowercase().starts_with("content-disposition:") {
                if let Some(c) = re.captures(line) {
                    return c[1].to_string();
                }
            }
        }
        String::new()
    }
    fn parse_pairs(&self, s: &str, base: i32, r#type: &Type, out: &mut Vec<Param>, sep: char) {
        // Note: the ISO-8859-1 byte view keeps Java's char indices (see the JSON scan).
        let b = bytes(Some(s));
        let n = b.len() as i32;
        let sep = [sep as u8];
        let mut i: i32 = 0;
        while i <= n {
            let mut end = index_of(Some(&b[..]), Some(&sep[..]), i);
            if end < 0 {
                end = n;
            }
            let pair = &b[i as usize..end as usize];
            if !pair.iter().all(|&x| (x as char).is_whitespace()) {
                let mut lead = 0usize;
                while lead < pair.len() && pair[lead] == b' ' {
                    lead += 1;
                }
                let eq = index_of(Some(pair), Some(&b"="[..]), 0);
                let pair_start = base + i + lead as i32;
                if eq < 0 {
                    let mut ts = 0usize;
                    let mut te = pair.len();
                    while ts < te && pair[ts] <= b' ' {
                        ts += 1;
                    }
                    while te > ts && pair[te - 1] <= b' ' {
                        te -= 1;
                    }
                    let trimmed_len = (te - ts) as i32;
                    out.push(Param::new(
                        str(Some(&pair[ts..te])),
                        String::new(),
                        *r#type,
                        pair_start,
                        pair_start + trimmed_len,
                        pair_start + trimmed_len,
                        pair_start + trimmed_len,
                    ));
                } else {
                    let eq = eq as usize;
                    let n_name = &pair[lead..eq];
                    let v = &pair[eq + 1..];
                    let ns = pair_start;
                    let ne = ns + n_name.len() as i32;
                    let vs = ne + 1;
                    out.push(Param::new(
                        str(Some(n_name)),
                        str(Some(v)),
                        *r#type,
                        ns,
                        ne,
                        vs,
                        vs + v.len() as i32,
                    ));
                }
            }
            if end >= n {
                break;
            }
            i = end + 1;
        }
    }

    pub fn has_parameters(&self) -> bool {
        !self.parameters().is_empty()
    }

    pub fn copy(&self) -> HttpMessage {
        HttpMessage::new(self.raw.clone())
    }
}

// Note: Java's `@Override public String toString()` maps to Display; it prints the
// request line for requests and the status line for responses.
impl fmt::Display for HttpMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_request() {
            write!(f, "{} {}", self.method(), self.request_target())
        } else {
            write!(f, "{}", self.start_line())
        }
    }
}
