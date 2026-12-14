//! The decode, encode and hash operations offered by the decoder. Everything
//! works on bytes: text is only ever a 1:1 ISO-8859-1 view of those bytes, so a
//! decode followed by the matching encode gives back what you started with.

use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::LazyLock;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use md5::{Digest as _, Md5};
use regex::Regex;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use crate::core::bytes;
use crate::core::http_client;
use crate::decoder::brotli_encoder::BrotliEncoder;

pub const DECODE: &str = "decode";
pub const ENCODE: &str = "encode";
pub const HASH: &str = "hash";

/// Raised for input a decoder cannot make sense of.
#[derive(Debug)]
pub struct Failure(String);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Failure {}

// Note: Java's `throws Exception` is a Rust error enum, retaining Failure separately from I/O
// and MessageDigest algorithm lookup failures so callers can catch the same distinctions.
#[derive(Debug)]
pub enum TransformError {
    Failure(Failure),
    Io(io::Error),
    NoSuchAlgorithm(String),
}

impl std::fmt::Display for TransformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransformError::Failure(e) => e.fmt(f),
            TransformError::Io(e) => e.fmt(f),
            TransformError::NoSuchAlgorithm(name) => {
                write!(f, "{} MessageDigest not available", name)
            }
        }
    }
}

impl std::error::Error for TransformError {
    // Note: std::error::Error exposes the wrapped Java-style cause.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TransformError::Failure(e) => Some(e),
            TransformError::Io(e) => Some(e),
            TransformError::NoSuchAlgorithm(_) => None,
        }
    }
}

impl From<Failure> for TransformError {
    fn from(e: Failure) -> Self {
        TransformError::Failure(e)
    }
}

impl From<io::Error> for TransformError {
    fn from(e: io::Error) -> Self {
        TransformError::Io(e)
    }
}

/// Transform names in menu order. The leading space is the house style.
static NAMES: [&str; 11] = [
    " plain",
    " url",
    " html",
    " base64",
    " ascii hex",
    " hex",
    " octal",
    " binary",
    " gzip",
    " deflate",
    " brotli",
];

static PERCENT: LazyLock<Regex> = LazyLock::new(|| Regex::new("%[0-9a-fA-F]{2}").unwrap());
static ENTITY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]{2,10});").unwrap());

static NAMED_ENTITIES: LazyLock<HashMap<&'static str, i32>> = LazyLock::new(|| {
    let mut entities = HashMap::new();
    entities.insert("amp", 38);
    entities.insert("lt", 60);
    entities.insert("gt", 62);
    entities.insert("quot", 34);
    entities.insert("apos", 39);
    entities.insert("nbsp", 160);
    // A fuller set of common named entities beyond the original five.
    entities.insert("copy", 169);
    entities.insert("reg", 174);
    entities.insert("trade", 8482);
    entities.insert("hellip", 8230);
    entities.insert("mdash", 8212);
    entities.insert("ndash", 8211);
    entities.insert("lsquo", 8216);
    entities.insert("rsquo", 8217);
    entities.insert("ldquo", 8220);
    entities.insert("rdquo", 8221);
    entities.insert("laquo", 171);
    entities.insert("raquo", 187);
    entities.insert("euro", 8364);
    entities.insert("pound", 163);
    entities.insert("cent", 162);
    entities.insert("yen", 165);
    entities.insert("sect", 167);
    entities.insert("para", 182);
    entities.insert("middot", 183);
    entities.insert("bull", 8226);
    entities.insert("dagger", 8224);
    entities.insert("times", 215);
    entities.insert("divide", 247);
    entities.insert("deg", 176);
    entities.insert("plusmn", 177);
    entities.insert("micro", 181);
    entities.insert("frac12", 189);
    entities.insert("frac14", 188);
    entities.insert("frac34", 190);
    entities.insert("sup2", 178);
    entities.insert("sup3", 179);
    entities.insert("szlig", 223);
    entities.insert("agrave", 224);
    entities.insert("aacute", 225);
    entities.insert("eacute", 233);
    entities.insert("egrave", 232);
    entities.insert("ccedil", 231);
    entities.insert("ntilde", 241);
    entities.insert("uuml", 252);
    entities.insert("ouml", 246);
    entities.insert("auml", 228);
    entities.insert("euml", 235);
    // Names are case-sensitive (&Eacute; is not &eacute;); these are the other
    // spellings HTML defines for the names above.
    entities.insert("AMP", 38);
    entities.insert("LT", 60);
    entities.insert("GT", 62);
    entities.insert("QUOT", 34);
    entities.insert("COPY", 169);
    entities.insert("REG", 174);
    entities.insert("TRADE", 8482);
    entities.insert("Dagger", 8225);
    entities.insert("Agrave", 192);
    entities.insert("Aacute", 193);
    entities.insert("Eacute", 201);
    entities.insert("Egrave", 200);
    entities.insert("Ccedil", 199);
    entities.insert("Ntilde", 209);
    entities.insert("Uuml", 220);
    entities.insert("Ouml", 214);
    entities.insert("Auml", 196);
    entities.insert("Euml", 203);
    entities
});

pub fn decode_items() -> Vec<String> {
    items("Decode as ...")
}

pub fn encode_items() -> Vec<String> {
    items("Encode as ...")
}

fn items(first: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(NAMES.len() + 1);
    out.push(first.to_string());
    out.extend(NAMES.iter().map(|name| name.to_string()));
    out
}

// Note: Security.getAlgorithms("MessageDigest") exposes JVM-provider-specific algorithms;
// the approved md-5, sha1 and sha2 crates provide these five equivalents instead.
fn hash_names() -> [&'static str; 5] {
    ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"]
}

/// Whatever message digests this JVM actually offers, sorted.
pub fn hash_items() -> Vec<String> {
    let mut names: Vec<String> = hash_names()
        .iter()
        .map(|algorithm| format!(" {}", algorithm))
        .collect();
    names.sort();
    names.insert(0, "Hash ...".to_string());
    names
}

pub fn apply(kind: &str, name: &str, data: &[u8]) -> Result<Vec<u8>, TransformError> {
    let n = name.trim_matches(|c| c <= '\u{20}');
    match kind {
        DECODE => decode(n, data),
        ENCODE => encode(n, data),
        HASH => {
            // MessageDigest's standard algorithm names are case-insensitive.
            match n.to_ascii_uppercase().as_str() {
                "MD5" => Ok(Md5::digest(data).to_vec()),
                "SHA-1" => Ok(Sha1::digest(data).to_vec()),
                "SHA-256" => Ok(Sha256::digest(data).to_vec()),
                "SHA-384" => Ok(Sha384::digest(data).to_vec()),
                "SHA-512" => Ok(Sha512::digest(data).to_vec()),
                _ => Err(TransformError::NoSuchAlgorithm(n.to_string())),
            }
        }
        _ => Ok(data.to_vec()),
    }
}

pub fn decode(name: &str, data: &[u8]) -> Result<Vec<u8>, TransformError> {
    match name {
        "url" => Ok(url_decode(data)?),
        "html" => Ok(html_decode(data)),
        "base64" => Ok(base64_decode(data)?),
        "ascii hex" => Ok(from_base(&bytes::str(Some(data)), 16, 2)?),
        "hex" => Ok(from_base(&bytes::str(Some(data)), 16, 2)?),
        "octal" => Ok(from_base(&bytes::str(Some(data)), 8, 3)?),
        "binary" => Ok(from_base(&bytes::str(Some(data)), 2, 8)?),
        "gzip" => gunzip(data),
        "deflate" => inflate(data),
        "brotli" => unbrotli(data),
        _ => Ok(data.to_vec()),
    }
}

pub fn encode(name: &str, data: &[u8]) -> Result<Vec<u8>, TransformError> {
    match name {
        "url" => Ok(url_encode(data)),
        "html" => Ok(html_encode(data)),
        "base64" => Ok(bytes::bytes(Some(&BASE64_STANDARD.encode(data)))),
        "ascii hex" => Ok(to_base(data, 16, 2, "")),
        "hex" => Ok(to_base(data, 16, 2, " ")),
        "octal" => Ok(to_base(data, 8, 3, " ")),
        "binary" => Ok(to_base(data, 2, 8, " ")),
        "gzip" => Ok(gzip(data)?),
        "deflate" => Ok(deflate(data)?),
        "brotli" => Ok(BrotliEncoder::encode(data)),
        _ => Ok(data.to_vec()),
    }
}

// ---- smart decode ----

/// Guess one decode worth trying, as a decode menu item, or null when
/// nothing recognisable would change the data.
pub fn guess(data: Option<&[u8]>) -> Option<String> {
    let data = data?;
    if data.is_empty() {
        return None;
    }
    // gzip has an unambiguous magic number, so it is safe to recognise.
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        if let Some(hit) = if_changed("gzip", data) {
            return Some(hit);
        }
    }
    let s = bytes::str(Some(data));
    if PERCENT.is_match(&s) {
        if let Some(hit) = if_changed("url", data) {
            return Some(hit);
        }
    }
    if ENTITY.is_match(&s) {
        if let Some(hit) = if_changed("html", data) {
            return Some(hit);
        }
    }
    if looks_base64(&s) {
        if let Some(hit) = if_changed("base64", data) {
            return Some(hit);
        }
    }
    if looks_ascii_hex(&s) {
        if let Some(hit) = if_changed("ascii hex", data) {
            return Some(hit);
        }
    }
    None
}

fn if_changed(name: &str, data: &[u8]) -> Option<String> {
    match decode(name, data) {
        Ok(out) if out != data => Some(format!(" {}", name)),
        _ => None,
    }
}

fn looks_base64(s: &str) -> bool {
    let t = strip_whitespace(s);
    let length = t.chars().count();
    if length == 0 || length % 4 != 0 {
        return false;
    }
    for c in t.chars() {
        if !base64_char(c) && c != '-' && c != '_' {
            return false;
        }
    }
    true
}

fn looks_ascii_hex(s: &str) -> bool {
    let length = s.chars().count();
    if length == 0 || length % 2 != 0 {
        return false;
    }
    for c in s.chars() {
        if nibble(c) < 0 {
            return false;
        }
    }
    true
}

// ---- base64 ----

/// Base64 as it arrives from the wire: the URL-safe alphabet, which a JWT
/// is written in, and the trailing padding left off. A character outside
/// either alphabet is refused, because the MIME decoder drops what it does
/// not recognise instead, and a token holding '-' or '_' then decoded to
/// different bytes with no error at all.
fn base64_decode(data: &[u8]) -> Result<Vec<u8>, Failure> {
    let text = strip_whitespace(&bytes::str(Some(data)));
    let mut s = String::with_capacity(text.len() + 3);
    for mut c in text.chars() {
        if c == '-' {
            c = '+';
        } else if c == '_' {
            c = '/';
        }
        if !base64_char(c) {
            return Err(Failure(format!("'{}' is not a base64 character", c)));
        }
        s.push(c);
    }
    // a decoder is expected to take base64 whose padding was left off
    for _ in 0..(4 - s.len() % 4) % 4 {
        s.push('=');
    }
    BASE64_STANDARD
        .decode(s.as_bytes())
        .map_err(|_| Failure("not a whole number of base64 groups".to_string()))
}

fn base64_char(c: char) -> bool {
    c.is_ascii_uppercase()
        || c.is_ascii_lowercase()
        || c.is_ascii_digit()
        || c == '+'
        || c == '/'
        || c == '='
}

// ---- url ----

fn url_encode(data: &[u8]) -> Vec<u8> {
    let mut sb = String::with_capacity(data.len() * 3);
    for &b in data {
        let v = b as i32;
        if unreserved(v) {
            sb.push(char::from_u32(v as u32).unwrap());
        } else {
            sb.push('%');
            sb.push(upper_nibble(v >> 4));
            sb.push(upper_nibble(v & 0x0f));
        }
    }
    bytes::bytes(Some(&sb))
}

fn url_decode(data: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let v = data[i] as i32;
        if v == '+' as i32 {
            out.push(b' ');
        } else if v == '%' as i32 {
            if i + 2 >= data.len() {
                return Err(Failure(format!("truncated %-escape at offset {}", i)));
            }
            let hi = nibble(data[i + 1] as char);
            let lo = nibble(data[i + 2] as char);
            if hi < 0 || lo < 0 {
                return Err(Failure(format!("invalid %-escape at offset {}", i)));
            }
            out.push(((hi << 4) | lo) as u8);
            i += 2;
        } else {
            out.push(v as u8);
        }
        i += 1;
    }
    Ok(out)
}

fn unreserved(v: i32) -> bool {
    (v >= 'A' as i32 && v <= 'Z' as i32)
        || (v >= 'a' as i32 && v <= 'z' as i32)
        || (v >= '0' as i32 && v <= '9' as i32)
        || v == '-' as i32
        || v == '_' as i32
        || v == '.' as i32
        || v == '~' as i32
}

// ---- html ----

fn html_encode(data: &[u8]) -> Vec<u8> {
    let mut sb = String::with_capacity(data.len() * 2);
    for &b in data {
        let v = b as i32;
        match v {
            v if v == '&' as i32 => sb.push_str("&amp;"),
            v if v == '<' as i32 => sb.push_str("&lt;"),
            v if v == '>' as i32 => sb.push_str("&gt;"),
            v if v == '"' as i32 => sb.push_str("&quot;"),
            v if v == '\'' as i32 => sb.push_str("&#39;"),
            _ => {
                if v == 9 || v == 10 || v == 13 || (v >= 32 && v <= 126) {
                    sb.push(char::from_u32(v as u32).unwrap());
                } else {
                    sb.push_str(&format!("&#{};", v));
                }
            }
        }
    }
    bytes::bytes(Some(&sb))
}

fn html_decode(data: &[u8]) -> Vec<u8> {
    let s = bytes::str(Some(data));
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c != '&' {
            out.push(c as u8);
            i += 1;
            continue;
        }
        // only look a few characters ahead: scanning to the end for every "&" is quadratic
        let mut end = None;
        let stop = std::cmp::min(chars.len(), i + 13);
        for j in i + 1..stop {
            if chars[j] == ';' {
                end = Some(j);
                break;
            }
        }
        let cp = match end {
            None => -1,
            Some(end) => code_point(&chars[i + 1..end].iter().collect::<String>()),
        };
        if cp < 0 {
            // not an entity we know: an unrecognised "&" stays as it was
            out.push(c as u8);
            i += 1;
        } else {
            write_code_point(&mut out, cp);
            i = end.unwrap() + 1;
        }
    }
    out
}

fn code_point(body: &str) -> i32 {
    let parsed = if body.starts_with("#x") || body.starts_with("#X") {
        i32::from_str_radix(&body[2..], 16)
    } else if body.starts_with('#') {
        i32::from_str_radix(&body[1..], 10)
    } else {
        return NAMED_ENTITIES.get(body).copied().unwrap_or(-1);
    };
    match parsed {
        Ok(cp) => cp,
        Err(_) => -1,
    }
}

fn write_code_point(out: &mut Vec<u8>, cp: i32) {
    if cp <= 0xff {
        out.push(cp as u8);
    } else if (0..=0x10ffff).contains(&cp) {
        // outside Latin-1 there is no single byte to write, so use UTF-8
        match char::from_u32(cp as u32) {
            Some(c) => {
                let mut utf8 = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
            }
            // Note: Java UTF-8 encoding replaces an unpaired surrogate with '?'; Rust char
            // excludes surrogates, so preserve that replacement explicitly.
            None => out.push(b'?'),
        }
    }
}

// ---- numeric bases ----

fn to_base(data: &[u8], base: u32, width: usize, separator: &str) -> Vec<u8> {
    let mut sb = String::with_capacity(data.len() * (width + separator.len()));
    for &b in data {
        if !sb.is_empty() {
            sb.push_str(separator);
        }
        let v = b as i32;
        let digits = match base {
            2 => format!("{:b}", v),
            8 => format!("{:o}", v),
            16 => format!("{:x}", v),
            _ => unreachable!(),
        };
        for _ in digits.len()..width {
            sb.push('0');
        }
        sb.push_str(&digits);
    }
    bytes::bytes(Some(&sb))
}

/// Whitespace-separated groups when there is whitespace, otherwise fixed
/// width groups, so both "41 42" and "4142" read back as "AB".
fn from_base(s: &str, base: u32, width: usize) -> Result<Vec<u8>, Failure> {
    // Java String.trim removes code points no greater than U+0020.
    let t = s.trim_matches(|c| c <= '\u{20}');
    if t.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(t.chars().count() / width + 1);
    if has_whitespace(t) {
        // Java regex \s is ASCII-only without UNICODE_CHARACTER_CLASS.
        for group in t.split(|c| matches!(c, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r')) {
            if !group.is_empty() {
                out.push(self::group(group, base, width)?);
            }
        }
    } else {
        let chars: Vec<char> = t.chars().collect();
        if chars.len() % width != 0 {
            return Err(Failure(format!(
                "expected a multiple of {} digits, got {}",
                width,
                chars.len()
            )));
        }
        for i in (0..chars.len()).step_by(width) {
            let group: String = chars[i..i + width].iter().collect();
            out.push(self::group(&group, base, width)?);
        }
    }
    Ok(out)
}

fn group(group: &str, base: u32, width: usize) -> Result<u8, Failure> {
    if group.chars().count() > width {
        return Err(Failure(format!("'{}' exceeds {} digits", group, width)));
    }
    let v = match i32::from_str_radix(group, base) {
        Ok(v) => v,
        Err(_) => {
            return Err(Failure(format!(
                "'{}' is not a base {} number",
                group, base
            )));
        }
    };
    if v < 0 || v > 255 {
        return Err(Failure(format!("'{}' is outside byte range", group)));
    }
    Ok(v as u8)
}

// ---- gzip ----

fn gzip(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut g = GzEncoder::new(Vec::new(), Compression::default());
    g.write_all(data)?;
    g.finish()
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, TransformError> {
    unpack("gzip", data, None)
}

fn deflate(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut d = ZlibEncoder::new(Vec::new(), Compression::default());
    d.write_all(data)?;
    d.finish()
}

/// Inflate zlib-wrapped data, falling back to raw (headerless) deflate.
fn inflate(data: &[u8]) -> Result<Vec<u8>, TransformError> {
    unpack("deflate", data, Some("invalid deflate data"))
}

fn unbrotli(data: &[u8]) -> Result<Vec<u8>, TransformError> {
    unpack("br", data, Some("invalid brotli data"))
}

/// Undo one compression, stopping at the same limit the proxy unpacks
/// bodies to. A few kilobytes pasted here can stand for gigabytes, and
/// reading them whole on the event thread ends in an OutOfMemoryError that
/// nothing catches; past the limit the stage shows an error instead.
/// `invalid` replaces the message of a stream that does not decode,
/// or is null to pass the stream's own failure on.
fn unpack(encoding: &str, data: &[u8], invalid: Option<&str>) -> Result<Vec<u8>, TransformError> {
    let limit = http_client::unpack_limit();
    match http_client::decode_body(
        Some(encoding),
        data,
        std::cmp::min(limit, i32::MAX as i64) as i32,
    ) {
        // Note: decode_body's Option represents Java's nullable result; these three known
        // encodings always produce a body on success.
        Ok(body) => Ok(body.unwrap()),
        Err(e)
            if e.get_ref()
                .map(|inner| inner.downcast_ref::<http_client::BodyTooLarge>().is_some())
                .unwrap_or(false) =>
        {
            Err(Failure(format!("expands past the {} MB unpack limit", limit >> 20)).into())
        }
        Err(e) => match invalid {
            None => Err(e.into()),
            Some(invalid) => Err(Failure(invalid.to_string()).into()),
        },
    }
}

// ---- views used by the editors ----

/// Lowercase hex pairs with spaces, the hex view of a stage.
pub fn spaced_hex(data: &[u8]) -> String {
    bytes::str(Some(&to_base(data, 16, 2, " ")))
}

/// Read back a hex view, ignoring anything that is not a hex digit.
pub fn loose_hex(text: &str) -> Vec<u8> {
    let mut digits = String::with_capacity(text.len());
    for c in text.chars() {
        if nibble(c) >= 0 {
            digits.push(c);
        }
    }
    let chars: Vec<char> = digits.chars().collect();
    let n = chars.len() / 2;
    let mut out = vec![0u8; n];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = ((nibble(chars[i * 2]) << 4) | nibble(chars[i * 2 + 1])) as u8;
    }
    out
}

// ---- small helpers ----

fn has_whitespace(s: &str) -> bool {
    for c in s.chars() {
        if java_is_whitespace(c) {
            return true;
        }
    }
    false
}

fn strip_whitespace(s: &str) -> String {
    let mut sb = String::with_capacity(s.len());
    for c in s.chars() {
        if !java_is_whitespace(c) {
            sb.push(c);
        }
    }
    sb
}

fn upper_nibble(v: i32) -> char {
    "0123456789ABCDEF".chars().nth((v & 0x0f) as usize).unwrap()
}

fn nibble(c: char) -> i32 {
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

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00a0}' | '\u{2007}' | '\u{202f}'))
        || matches!(c, '\u{001c}'..='\u{001f}')
}
