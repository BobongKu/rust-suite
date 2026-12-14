//! The response analysis an attack applies to every result: grep-match flags
//! responses containing an expression, grep-extract pulls a value out of each
//! response, and grep-payloads counts how often the submitted payloads are
//! reflected. Each rule becomes one extra column in the results table.
//!
//! Pure logic with no Swing in it, so the whole of it is unit tested.

use std::any::TypeId;
use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use fancy_regex::Regex;

use crate::core::bytes::str;
use crate::core::http_message::HttpMessage;

/// The grep-match list and how its expressions are compared.
#[derive(Clone, Debug)]
pub struct Match {
    pub expressions: Vec<String>,
    pub regex: bool,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
}

impl Match {
    pub fn simple(expressions: Vec<String>) -> Match {
        Match {
            expressions,
            regex: false,
            case_sensitive: false,
            exclude_headers: false,
        }
    }
}

/// One grep-extract rule. With a regex the first capture group is taken (the
/// whole match when the pattern has no group); otherwise the text after
/// `start_after` up to `end_at`, or to the end of the line when no
/// end delimiter is given.
#[derive(Clone, Debug)]
pub struct Extract {
    pub name: Option<String>,
    pub start_after: Option<String>,
    pub end_at: Option<String>,
    pub regex: Option<String>,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
    pub max_length: i32,
}

impl Extract {
    /// The column caption: the given name, else the expression that defines the rule.
    pub fn caption(&self) -> String {
        if let Some(name) = &self.name {
            if !java_is_blank(name) {
                return java_trim(name).to_string();
            }
        }
        if let Some(regex) = &self.regex {
            if !regex.is_empty() {
                return regex.clone();
            }
        }
        self.start_after.clone().unwrap_or_default()
    }

    fn uses_regex(&self) -> bool {
        self.regex.as_deref().map_or(false, |r| !r.is_empty())
    }
}

/// The grep-payloads settings. With `pre_encoded` the response is
/// searched for each payload as it was before it was URL-encoded for the
/// request, which is how an application usually echoes it; without, for the
/// payload exactly as it was sent.
#[derive(Clone, Debug)]
pub struct Payloads {
    pub enabled: bool,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
    pub pre_encoded: bool,
}

impl Payloads {
    pub const OFF: Payloads = Payloads {
        enabled: false,
        case_sensitive: false,
        exclude_headers: false,
        pre_encoded: false,
    };
}

/// The caption of the grep-payloads column.
pub const PAYLOAD_COLUMN: &str = "Payload grep";

/// The values Java's evaluate returns: java.lang.Object has no Rust type, so each of the
/// boxed classes Java hands back is a variant.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Boolean(bool),
    String(String),
    Integer(i32),
}

// Note: java.lang.Object.toString, which Expect.equal's failure message prints; the port's
// test keeps the same message text, so Boolean prints true/false, String as itself, Integer as
// the decimal Java prints.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Boolean(b) => write!(f, "{}", b),
            Value::String(s) => write!(f, "{}", s),
            Value::Integer(i) => write!(f, "{}", i),
        }
    }
}

pub struct ResponseGrep {
    r#match: Match,
    extracts: Vec<Extract>,
    payloads: Payloads,
    match_patterns: Vec<Option<Regex>>, // None entry = expression that did not compile
    extract_patterns: Vec<Option<Regex>>, // None entry = delimiter rule, or a bad regex
    // Note: Java declares this field after countPayloads, mid-class; Rust declares every
    // field together. Java's `volatile Map` replaced by RwLock, and Map.copyOf's immutable copy
    // is the HashMap setOriginals stores.
    originals: RwLock<HashMap<String, String>>,
}

impl ResponseGrep {
    pub fn new(
        r#match: Option<Match>,
        extracts: Option<Vec<Extract>>,
        payloads: Option<Payloads>,
    ) -> ResponseGrep {
        let r#match = r#match.unwrap_or_else(|| Match::simple(Vec::new()));
        let extracts = extracts.unwrap_or_default();
        let payloads = payloads.unwrap_or(Payloads::OFF);

        let exprs = &r#match.expressions;
        let mut match_patterns: Vec<Option<Regex>> = Vec::with_capacity(exprs.len());
        for e in exprs {
            // Note: Java's Pattern.quote(e) for a literal expression; regex::escape
            // escapes the same metacharacters so the expression matches literally.
            let pattern = if r#match.regex {
                e.clone()
            } else {
                regex::escape(e)
            };
            match_patterns.push(Self::compile(&pattern, r#match.case_sensitive));
        }
        let mut extract_patterns: Vec<Option<Regex>> = vec![None; extracts.len()];
        for (i, x) in extracts.iter().enumerate() {
            if x.uses_regex() {
                extract_patterns[i] = Self::compile(x.regex.as_deref().unwrap(), x.case_sensitive);
            }
        }

        ResponseGrep {
            r#match,
            extracts,
            payloads,
            match_patterns,
            extract_patterns,
            originals: RwLock::new(HashMap::new()),
        }
    }

    /// No analysis at all: no extra columns.
    pub fn none() -> ResponseGrep {
        ResponseGrep::new(None, None, None)
    }

    // Note: Java compiles the user expression with Pattern.compile and catches Exception,
    // returning null so a bad expression never matches rather than stopping the attack.
    // fancy_regex is the approved engine for a Java Pattern: a pattern without lookaround or a
    // backreference goes to the linear regex engine, which cannot recurse per character and so
    // has no StackOverflowError to catch; a fancy pattern backtracks in fancy_regex's own VM,
    // whose overflow is a runtime error and counts as no match, the result Java's catch gives.
    // Note: Pattern.DOTALL becomes (?s). Java's CASE_INSENSITIVE is ASCII folding by
    // default, but fancy_regex rejects the `-u` that would keep it ASCII, so (?i) folds Unicode
    // case as well.
    fn compile(regex: &str, case_sensitive: bool) -> Option<Regex> {
        let pattern = if case_sensitive {
            format!("(?s){}", regex)
        } else {
            format!("(?s)(?i){}", regex)
        };
        Regex::new(&pattern).ok() // a bad expression never matches rather than stopping the attack
    }

    /// The number of extra result columns.
    pub fn column_count(&self) -> usize {
        self.r#match.expressions.len() + self.extracts.len() + usize::from(self.payloads.enabled)
    }

    /// The captions of the extra columns: match expressions, extract rules, then payload grep.
    pub fn column_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.r#match.expressions.clone();
        for x in &self.extracts {
            out.push(x.caption());
        }
        if self.payloads.enabled {
            out.push(PAYLOAD_COLUMN.to_string());
        }
        out
    }

    /// The value type of each extra column, in `column_names` order.
    // Note: java.lang.Class has no Rust type; std::any::TypeId is the same identity, so
    // Java's Boolean.class, String.class and Integer.class are bool, String and i32.
    pub fn column_classes(&self) -> Vec<TypeId> {
        let mut out: Vec<TypeId> = Vec::with_capacity(self.column_count());
        for _ in 0..self.r#match.expressions.len() {
            out.push(TypeId::of::<bool>());
        }
        for _ in 0..self.extracts.len() {
            out.push(TypeId::of::<String>());
        }
        if self.payloads.enabled {
            out.push(TypeId::of::<i32>());
        }
        out
    }

    /// Analyse one response. `sent` holds the payloads placed in the
    /// request (null entries are positions left at their base value).
    pub fn evaluate(
        &self,
        resp: Option<&HttpMessage>,
        sent: Option<&[Option<String>]>,
    ) -> Vec<Value> {
        let mut out: Vec<Value> = Vec::with_capacity(self.column_count());
        let whole = resp.map(|r| str(Some(r.raw())));
        let body = resp.map(|r| str(Some(&r.body())));

        for p in &self.match_patterns {
            let text = if self.r#match.exclude_headers {
                &body
            } else {
                &whole
            };
            out.push(Value::Boolean(match (text, p) {
                (Some(text), Some(p)) => Self::find(p, text),
                _ => false,
            }));
        }
        for (x, rule) in self.extracts.iter().enumerate() {
            let text = if rule.exclude_headers { &body } else { &whole };
            out.push(Value::String(match text {
                None => String::new(),
                Some(text) => Self::extract(rule, self.extract_patterns[x].as_ref(), text),
            }));
        }
        if self.payloads.enabled {
            let text = if self.payloads.exclude_headers {
                &body
            } else {
                &whole
            };
            out.push(Value::Integer(match text {
                None => 0,
                Some(text) => self.count_payloads(text, sent),
            }));
        }
        out
    }

    /// java.util.regex recurses once per repetition of a group with
    /// alternatives, so an expression like (.|\n)* over a large response
    /// overflows the stack. That counts as no match: the error would otherwise
    /// escape the attack worker, which catches only exceptions, and the
    /// result row and its logged request would be lost.
    // Note: Java's find(Matcher) and find(Pattern, String) collapse into this one function
    // because there is no Matcher type. A fancy pattern's runtime failure (fancy_regex's own
    // overflow) is the StackOverflowError caught here, so it also counts as no match.
    fn find(pattern: &Regex, text: &str) -> bool {
        pattern.is_match(text).unwrap_or(false)
    }

    fn extract(rule: &Extract, regex: Option<&Regex>, text: &str) -> String {
        // Note: Java indexes a String by char and Bytes.str decodes each byte to one char,
        // so the char sequence is Java's index space; Rust's UTF-8 byte offsets are not.
        let chars: Vec<char> = text.chars().collect();
        let found: String;
        if rule.uses_regex() {
            let Some(regex) = regex else {
                return String::new();
            };
            let caps = match regex.captures(text) {
                Ok(Some(caps)) => caps,
                // Note: Java's !find(m): no match, or a fancy VM overflow, extracts nothing.
                _ => return String::new(),
            };
            // Note: Java's m.groupCount() counts the pattern's capturing groups;
            // captures_len() includes the implicit group 0. Java's group(1) is null when that
            // group did not take part in the match, and group() is then the whole match.
            found = if regex.captures_len() >= 2 && caps.get(1).is_some() {
                caps.get(1).unwrap().as_str().to_string()
            } else {
                caps.get(0).unwrap().as_str().to_string()
            };
        } else {
            let start = rule.start_after.as_deref().unwrap_or("");
            let mut from: i32 = 0;
            if !start.is_empty() {
                let start: Vec<char> = start.chars().collect();
                let at = Self::index_of(&chars, &start, 0, rule.case_sensitive);
                if at < 0 {
                    return String::new();
                }
                from = at + start.len() as i32;
            }
            let end = rule.end_at.as_deref().unwrap_or("");
            let to: i32;
            if end.is_empty() {
                to = Self::line_end(&chars, from);
            } else {
                let end: Vec<char> = end.chars().collect();
                let at = Self::index_of(&chars, &end, from, rule.case_sensitive);
                to = if at < 0 { chars.len() as i32 } else { at };
            }
            found = chars[from as usize..to as usize].iter().collect();
        }
        let max = rule.max_length;
        if max > 0 && found.chars().count() > max as usize {
            found.chars().take(max as usize).collect()
        } else {
            found
        }
    }

    fn line_end(text: &[char], from: i32) -> i32 {
        let mut i = from;
        while i < text.len() as i32 {
            let c = text[i as usize];
            if c == '\r' || c == '\n' {
                return i;
            }
            i += 1;
        }
        text.len() as i32
    }

    // Note: Java's String.indexOf(text, from) for the case-sensitive branch and the
    // regionMatches(true, ...) scan for the other, on Java's char index space.
    fn index_of(text: &[char], needle: &[char], from: i32, case_sensitive: bool) -> i32 {
        let n = needle.len() as i32;
        let mut i = if from < 0 { 0 } else { from };
        if n == 0 {
            // Java's indexOf with an empty needle returns the clamped from index.
            return if i <= text.len() as i32 {
                i
            } else {
                text.len() as i32
            };
        }
        while i + n <= text.len() as i32 {
            let hit = (0..needle.len()).all(|j| {
                let c = text[(i as usize) + j];
                if case_sensitive {
                    c == needle[j]
                } else {
                    equals_ignore_case(c, needle[j])
                }
            });
            if hit {
                return i;
            }
            i += 1;
        }
        -1
    }

    fn count_payloads(&self, text: &str, sent: Option<&[Option<String>]>) -> i32 {
        let Some(sent) = sent else {
            return 0;
        };
        let mut total = 0;
        let mut seen: Vec<String> = Vec::new();
        for p in sent {
            let Some(p) = p else {
                continue;
            };
            if p.is_empty() || seen.contains(p) {
                continue;
            }
            seen.push(p.clone());
            let originals = self.originals.read().unwrap_or_else(|e| e.into_inner());
            // Java's getOrDefault(p, p): a payload that is not named is taken to be unchanged.
            let needle = if self.payloads.pre_encoded {
                originals.get(p).cloned().unwrap_or_else(|| p.clone())
            } else {
                p.clone()
            };
            if !needle.is_empty() {
                total += Self::count(text, &needle, self.payloads.case_sensitive);
            }
        }
        total
    }

    /// Tell the grep what the payloads were before encoding; one that is not named is taken to be unchanged.
    pub fn set_originals(&self, sent_to_original: Option<HashMap<String, String>>) {
        let mut originals = self.originals.write().unwrap_or_else(|e| e.into_inner());
        *originals = sent_to_original.unwrap_or_default();
    }

    fn count(text: &str, needle: &str, case_sensitive: bool) -> i32 {
        let chars: Vec<char> = text.chars().collect();
        let needle: Vec<char> = needle.chars().collect();
        let mut n = 0;
        let mut at: i32 = 0;
        loop {
            at = Self::index_of(&chars, &needle, at, case_sensitive);
            if at < 0 {
                break;
            }
            n += 1;
            at += needle.len() as i32;
        }
        n
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// U+0085 and U+00A0) and U+001C..U+001F; Rust's char::is_whitespace is Unicode White_Space;
// mirror Java for exact isBlank parity.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

// Note: String.regionMatches(true, ...) compares chars: equal chars match, else
// Character.toUpperCase(char) of each, else Character.toLowerCase(char) of those uppercases.
fn equals_ignore_case(a: char, b: char) -> bool {
    if a == b {
        return true;
    }
    let u1 = java_char_to_upper_case(a);
    let u2 = java_char_to_upper_case(b);
    if u1 == u2 {
        return true;
    }
    java_char_to_lower_case(u1) == java_char_to_lower_case(u2)
}

// Note: Character.toUpperCase(char) is UnicodeData's simple mapping, a single code unit.
// std exposes the full mapping; where it expands (ß → "SS") UnicodeData's simple mapping is the
// character itself, so it is kept.
fn java_char_to_upper_case(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

// Note: Character.toLowerCase(char) is the simple mapping too. The only unconditional
// multi-char full lowercase mapping, U+0130 "İ" → "i" plus a combining dot, has "i" as its
// simple mapping, so the first char of the full mapping is used.
fn java_char_to_lower_case(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}
