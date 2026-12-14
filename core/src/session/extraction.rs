//! A rule that pulls one named value out of a macro's response.

use std::fmt;

use fancy_regex::Regex;
use serde::{Deserialize, Serialize};

use crate::core::http_message::HttpMessage;
use crate::session::cookie_jar::CookieJar;

// Note: Rust has no nested declarations; Java's Extraction.From is this module-level enum.
// The variants keep Java's constant names, so Debug prints the word Enum.name() prints.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum From {
    COOKIE,
    REGEX,
    HEADER,
}

/// A rule that pulls one named value out of a macro's response.
// Note: Java's serialVersionUID has no Rust counterpart; Java serialization is not ported.
// Note: Java's class is Serializable and its fields are read back by the project file, so the
// same fields are cloneable and printable here.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Extraction {
    /// the name this value is remembered under
    pub name: String,
    pub from: From,
    /// COOKIE: cookie name; HEADER: header name; REGEX: group 1 (or whole match)
    pub pattern: String,
}

impl Extraction {
    // Note: Java's implicit no-arg constructor; the field initializers carry over.
    pub fn new() -> Self {
        Self {
            name: String::new(),
            from: From::REGEX,
            pattern: String::new(),
        }
    }

    // Note: Java overloads the constructor; Rust has no overloading, so the three-argument
    // form is of().
    pub fn of(name: &str, from: From, pattern: &str) -> Self {
        Self {
            name: name.to_string(),
            from,
            pattern: pattern.to_string(),
        }
    }

    // Note: Java's nullable resp parameter maps to Option; a null pattern is unrepresentable
    // for a String, so only its emptiness can be checked. Java's jar is never null-checked, so it
    // stays a plain reference: a null jar's NullPointerException is unreachable here.
    pub fn extract(&self, resp: Option<&HttpMessage>, jar: &CookieJar) -> Option<String> {
        let Some(resp) = resp else {
            return None;
        };
        if self.pattern.is_empty() {
            return None;
        }
        match self.from {
            From::HEADER => resp.header(&self.pattern),
            From::COOKIE => {
                for c in jar.all() {
                    if c.name == self.pattern {
                        return Some(c.value);
                    }
                }
                None
            }
            // Java labels this arm REGEX and default; the Rust match is exhaustive, so there is
            // no default arm.
            From::REGEX => {
                // Note: Java compiles the user pattern with Pattern.compile and catches both
                // Exception and StackOverflowError, returning null. fancy_regex is the approved
                // engine for a Java Pattern: a pattern without lookaround or a backreference (this
                // test's repeated alternation) goes to the linear regex engine, so it cannot
                // recurse per character and there is no StackOverflowError to catch; a fancy
                // pattern backtracks in fancy_regex's own VM, which reports its overflow as a
                // runtime error (Rust cannot catch a native stack overflow). A compile failure and
                // a match failure both become null, the catch's result. fancy_regex's `.` and
                // MULTILINE ^/$ know only \n where Java's Pattern also stops at \r, U+0085,
                // U+2028 and U+2029.
                let re = match Regex::new(&self.pattern) {
                    Ok(re) => re,
                    Err(_) => return None,
                };
                let body = resp.body_text();
                let m = match re.captures(&body) {
                    Ok(Some(m)) => m,
                    Ok(None) => return None,
                    Err(_) => return None,
                };
                // Note: Java's m.groupCount() counts the pattern's capturing groups;
                // captures_len() includes the implicit group 0.
                if re.captures_len() >= 2 {
                    // Java's group(1) is null when that group did not take part in the match.
                    m.get(1).map(|g| g.as_str().to_string())
                } else {
                    m.get(0).map(|g| g.as_str().to_string())
                }
            }
        }
    }
}

// Note: Java's toString override; Debug carries the enum's Java constant name.
impl fmt::Display for Extraction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:?}: {})", self.name, self.from, self.pattern)
    }
}
