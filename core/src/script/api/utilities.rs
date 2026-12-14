//! The helpers a script is given: output, the clipboard, encodings and hashes.
//! Hashes take and return bytes, so a signature covers exactly the bytes sent.

use std::fmt::Display;
use std::sync::Mutex;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use fancy_regex::Regex;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Digest, Sha256};

use crate::core::bytes;

/// The most a run keeps of its output.
// Note: Java declares both in one statement: `int MAX_LINES = 1000, MAX_CHARS = 64 * 1024`.
pub const MAX_LINES: i32 = 1000;
pub const MAX_CHARS: i32 = 64 * 1024;

pub struct Utilities {
    // Note: java.util.function.Consumer<String> becomes Fn(&str); Send + Sync keeps the helper
    // callable from the thread that runs the script, as a Java lambda is callable from any thread.
    clipboard: Box<dyn Fn(&str) + Send + Sync>,
    // Note: Java's synchronized log/logLines/logCut guard the log, chars and cut fields; one
    // Mutex over the three gives the same mutual exclusion. Fields stay in Java's order in State.
    state: Mutex<State>,
}

struct State {
    log: Vec<String>,
    chars: i32,
    cut: bool,
}

impl Utilities {
    /// `clipboard` is where [`Utilities::clipboard`] puts its text.
    pub fn new(clipboard: Box<dyn Fn(&str) + Send + Sync>) -> Utilities {
        Utilities {
            clipboard,
            state: Mutex::new(State {
                log: Vec::new(),
                chars: 0,
                cut: false,
            }),
        }
    }

    /// The first match of `regex` in `text`, or None. Unlike a plain
    /// `Matcher`, the search ends with a CancellationException when the
    /// thread is interrupted, so a pattern that backtracks for ever can be stopped.
    pub fn find(&self, regex: &str, text: &str) -> Option<String> {
        // Note: java.util.regex.Pattern.compile is fancy_regex::Regex, the engine approved for
        // the lookahead, lookbehind and backreferences Java's Pattern accepts and regex::Regex
        // rejects; a script hands in an arbitrary pattern. Java's unchecked PatternSyntaxException
        // is the panic below, and a construct the engine cannot parse (e.g. \Q...\E) panics where
        // Java compiles it. fancy_regex's `.` stops only at \n where Java's also stops at \r, U+0085,
        // U+2028 and U+2029, and its ^/$ in MULTILINE mode know only \n.
        let re = match Regex::new(regex) {
            Ok(re) => re,
            Err(e) => panic!("{}", e),
        };
        // Note: Java wraps the text in its private Interruptible record so a runaway backtrack
        // ends with CancellationException("interrupted") when the thread is interrupted. std has no
        // thread interruption (script_runner.rs documents the same gap), so that record and its
        // exception have no counterpart here; fancy_regex bounds the work itself and reports it as an
        // Err, which is the panic below. Java's StackOverflowError from a backtrack is unchecked too.
        match re.find(text) {
            // Note: Matcher.group() with no argument is group 0, which Match::as_str is.
            Ok(found) => found.map(|m| m.as_str().to_string()),
            Err(e) => panic!("{}", e),
        }
    }

    /// Add a line to the action's output; a line past the limit is kept up to it.
    pub fn log(&self, value: impl Display) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.cut || state.log.len() >= MAX_LINES as usize {
            state.cut = true;
            return;
        }
        // Note: Java's log(Object) renders with String.valueOf, which prints "null" for null;
        // there is no Object in Rust, so the value is anything Display, and a Java null argument has
        // no counterpart here.
        let mut s = value.to_string();
        // Note: String.length() counts UTF-16 code units, so the MAX_CHARS budget is counted in
        // encode_utf16 units. Java's substring(0, MAX_CHARS - chars) can cut a surrogate pair and keep
        // a lone high surrogate; a Rust String cannot hold one, so from_utf16_lossy writes U+FFFD in
        // its place, the same one unit Java carries.
        if state.chars + (s.encode_utf16().count() as i32) > MAX_CHARS {
            let kept: Vec<u16> = s
                .encode_utf16()
                .take((MAX_CHARS - state.chars) as usize)
                .collect();
            s = String::from_utf16_lossy(&kept);
            state.cut = true;
        }
        let len = s.encode_utf16().count() as i32;
        state.log.push(s);
        state.chars += len;
    }

    /// A copy of the output so far.
    pub fn log_lines(&self) -> Vec<String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Note: List.copyOf(log) makes an unmodifiable copy; a cloned Vec is a copy.
        state.log.clone()
    }

    /// True when output past the limit was dropped.
    pub fn log_cut(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).cut
    }

    pub fn clipboard(&self, text: Option<&str>) {
        // Note: Java's nullable String argument is an Option, and null is the empty string.
        (self.clipboard)(text.unwrap_or(""));
    }

    /// UTF-8 bytes of `s`.
    pub fn bytes(&self, s: Option<&str>) -> Vec<u8> {
        // Note: (s == null ? "" : s).getBytes(UTF_8): a Rust &str is already UTF-8, so this is
        // its bytes, and no UnsupportedEncodingException can arise.
        s.unwrap_or("").as_bytes().to_vec()
    }

    pub fn concat(&self, parts: &[Option<&[u8]>]) -> Vec<u8> {
        // Note: byte[]... parts is a slice, and a null element is a None; Bytes.concat skips the
        // null elements exactly as the Java loop does.
        bytes::concat(parts)
    }

    /// Lower-case hexadecimal.
    pub fn hex(&self, b: &[u8]) -> String {
        bytes::to_hex(b)
    }

    pub fn base64_encode(&self, b: &[u8]) -> String {
        // Note: Base64.getEncoder().encodeToString(b) is the STANDARD engine: same alphabet, same
        // padding, no line separators.
        STANDARD.encode(b)
    }

    pub fn base64_decode(&self, s: &str) -> Vec<u8> {
        // Note: Java's String.strip() removes leading/trailing Character.isWhitespace code points,
        // not Rust's White_Space; java_strip mirrors it. Java's null argument would NPE on strip().
        let s = java_strip(s);
        // Note: Base64.getDecoder() is the basic decoder, which rejects every character outside
        // the alphabet and wrong padding with IllegalArgumentException (a panic here). Java accepts a
        // missing pad, which base64's STANDARD rejects, so the no-pad engine retries it. Java also
        // ignores the unused trailing bits of the last quantum where STANDARD reports
        // InvalidLastSymbol, and Java's message ("Illegal base64 character ...") differs from the
        // crate's; both failures are unchecked and both are the panic below.
        match STANDARD.decode(s) {
            Ok(b) => b,
            Err(e) => match STANDARD_NO_PAD.decode(s) {
                Ok(b) => b,
                Err(_) => panic!("{}", e),
            },
        }
    }

    pub fn url_encode(&self, s: &str) -> String {
        // Note: URLEncoder.encode(s, UTF_8) is the application/x-www-form-urlencoded byte
        // serializer: byte_serialize keeps the same * - . 0-9 A-Z _ a-z set, writes a space as '+' and
        // percent-encodes every other UTF-8 byte in upper-case hex. URLEncoder's
        // UnsupportedEncodingException cannot arise because the charset is UTF-8.
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    }

    pub fn url_decode(&self, s: &str) -> String {
        // Note: java.net.URLDecoder has no crate in the allowed list, so the decoder is Java's own
        // algorithm traced branch for branch; the alternative, form_urlencoded::parse, also splits on
        // & and =. Java indexes UTF-16 units where this indexes code points; only a two-digit window
        // inside an escape can straddle a surrogate pair, and that window is an illegal escape in both.
        let chars: Vec<char> = s.chars().collect();
        let num_chars = chars.len();
        let mut sb = String::with_capacity(num_chars);
        let mut i = 0usize;
        let mut need_to_change = false;
        while i < num_chars {
            let mut c = chars[i];
            if c == '+' {
                sb.push(' ');
                i += 1;
                need_to_change = true;
            } else if c == '%' {
                // Starting with this instance of %, process all consecutive substrings of the form
                // %xy. Each substring %xy yields a byte of the form 0xXY.
                let mut bytes_out: Vec<u8> = Vec::new();
                while i + 2 < num_chars && c == '%' {
                    let pair = [chars[i + 1], chars[i + 2]];
                    let v = match java_parse_int_hex(&pair) {
                        Some(v) => v,
                        None => panic!(
                            "URLDecoder: Illegal hex characters in escape (%) pattern - For input string: \"{}{}\"",
                            chars[i + 1], chars[i + 2]
                        ),
                    };
                    if v < 0 {
                        panic!(
                            "URLDecoder: Illegal hex characters in escape (%) pattern - negative value : %{}{}",
                            chars[i + 1], chars[i + 2]
                        );
                    }
                    bytes_out.push(v as u8);
                    i += 3;
                    if i < num_chars {
                        c = chars[i];
                    }
                }
                // A trailing, incomplete byte encoding such as "%x" causes an exception.
                if i < num_chars && c == '%' {
                    panic!("URLDecoder: Incomplete trailing escape (%) pattern");
                }
                // Note: new String(bytes, 0, pos, UTF_8) replaces malformed input with U+FFFD;
                // from_utf8_lossy replaces the same way.
                sb.push_str(&String::from_utf8_lossy(&bytes_out));
                need_to_change = true;
            } else {
                sb.push(c);
                i += 1;
            }
        }
        if need_to_change {
            sb
        } else {
            s.to_string()
        }
    }

    pub fn sha256(&self, data: &[u8]) -> Vec<u8> {
        digest::<Sha256>(data)
    }

    pub fn md5(&self, data: &[u8]) -> Vec<u8> {
        digest::<Md5>(data)
    }

    pub fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        // Note: Mac.getInstance("HmacSHA256") with SecretKeySpec(key, "HmacSHA256") is
        // hmac::Hmac<Sha256> keyed with the same bytes. SecretKeySpec rejects a zero-length key with
        // IllegalArgumentException("Empty key") before the Mac exists; Hmac accepts any key length, so
        // that branch has no counterpart here.
        let mut mac = match Hmac::<Sha256>::new_from_slice(key) {
            Ok(mac) => mac,
            // Note: Java's catch (GeneralSecurityException e) is IllegalStateException(e); the
            // HmacSHA256 instance cannot fail, so this branch is unreachable as in Java.
            Err(e) => panic!("{}", e),
        };
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }
}

// Note: Java's private static digest(String algorithm, byte[] data) selects the algorithm by name
// through MessageDigest.getInstance and wraps GeneralSecurityException in IllegalStateException. Rust
// has no digest registry, so the algorithm is the type parameter and the exception branch cannot occur
// for SHA-256 or MD5.
fn digest<D: Digest>(data: &[u8]) -> Vec<u8> {
    let mut md = D::new();
    md.update(data);
    md.finalize().to_vec()
}

// Note: Integer.parseInt(s, from, to, 16) behind the %xy escape takes a leading '+' or '-' sign,
// so "%+1" is byte 0x01 and "%-1" takes the negative-value branch, and it accepts any character
// Character.digit maps to a hex value, including non-ASCII digits; only ASCII hex digits and the two
// signs are mirrored, so a pair such as the full-width digits in "%ＦＦ" is an illegal escape here
// where Java parses it.
fn java_parse_int_hex(pair: &[char; 2]) -> Option<i32> {
    let mut i = 0usize;
    let mut negative = false;
    if pair[i] == '+' || pair[i] == '-' {
        negative = pair[i] == '-';
        i += 1;
    }
    let mut v: i32 = 0;
    while i < pair.len() {
        let d = pair[i].to_digit(16)? as i32;
        v = v * 16 + d;
        i += 1;
    }
    Some(if negative { -v } else { v })
}

// Note: Java String.strip removes leading and trailing Character.isWhitespace code points; Rust's
// trim() uses White_Space instead. This is the mapping script::api::issue documents for the same call.
fn java_strip(s: &str) -> &str {
    s.trim_matches(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}
