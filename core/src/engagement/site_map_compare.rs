//! The comparison behind the Compare site maps engagement tool, used for
//! access-control testing: given the same URLs requested in two different
//! sessions (for example as an authenticated and an unauthenticated user), it
//! reports, per URL, what each session got back and whether the responses look
//! alike. Two URLs that return a similar, successful response in both sessions
//! are a sign that the second session reached something it should not.
//!
//! Pure logic with no Swing or network in it, so it is fully unit tested.

use std::collections::HashMap;

// Note: Java's private SiteMapCompare() {} constructor has no Rust counterpart; the type
// has no state.
pub struct SiteMapCompare;

/// One side's result for a URL: the status and body length, or absent.
///
/// Java record `Side(boolean present, int status, int length)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Side {
    pub present: bool,
    pub status: i32,
    pub length: i32,
}

impl Side {
    pub const ABSENT: Side = Side {
        present: false,
        status: 0,
        length: 0,
    };

    pub fn of(status: i32, length: i32) -> Side {
        Side {
            present: true,
            status,
            length,
        }
    }
}

// Note: Rust has no nested type declarations; Java's SiteMapCompare.Verdict is this
// module-level enum. The variant names are the Java constants, so Debug prints the same word.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    ONLY_FIRST,
    ONLY_SECOND,
    DIFFERENT,
    SIMILAR,
}

// Note: Java's enum constructor stores the label string; Rust enums have no per-variant
// constructor, so label() returns the same literals.
impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::ONLY_FIRST => "only in session 1",
            Verdict::ONLY_SECOND => "only in session 2",
            Verdict::DIFFERENT => "different",
            Verdict::SIMILAR => "similar",
        }
    }
}

/// One compared URL.
///
/// Java record `Row(String method, String url, Side first, Side second, Verdict verdict)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub method: String,
    pub url: String,
    pub first: Side,
    pub second: Side,
    pub verdict: Verdict,
}

impl Row {
    /// True when both sessions got a similar, successful response: a possible access-control failure.
    pub fn access_control_concern(&self) -> bool {
        self.verdict == Verdict::SIMILAR
            && self.second.present
            && self.second.status >= 200
            && self.second.status < 300
    }
}

/// One item fed into the comparison.
///
/// Java record `Item(String method, String url, int status, int length)`.
#[derive(Clone, Debug)]
pub struct Item {
    pub method: String,
    pub url: String,
    pub status: i32,
    pub length: i32,
}

impl SiteMapCompare {
    /// Compare two sets of results for the same URLs. The bodies are treated as
    /// similar when both responses have the same status class and their lengths
    /// are within `lengthTolerance` (a fraction, e.g. 0.05 for 5%).
    pub fn compare(
        first_session: Option<&[Item]>,
        second_session: Option<&[Item]>,
        length_tolerance: f64,
    ) -> Vec<Row> {
        let (a_keys, a) = Self::index(first_session);
        let (b_keys, b) = Self::index(second_session);
        let mut keys = a_keys;
        for k in &b_keys {
            if !a.contains_key(k) {
                keys.push(k.clone());
            }
        }

        let mut rows: Vec<Row> = Vec::new();
        for key in keys {
            let ai = a.get(&key).copied();
            let bi = b.get(&key).copied();
            let any = if ai.is_some() { ai.unwrap() } else { bi.unwrap() };
            let first = match ai {
                Some(ai) => Side::of(ai.status, ai.length),
                None => Side::ABSENT,
            };
            let second = match bi {
                Some(bi) => Side::of(bi.status, bi.length),
                None => Side::ABSENT,
            };
            let v = Self::verdict(first, second, length_tolerance);
            rows.push(Row {
                method: any.method.clone(),
                url: any.url.clone(),
                first,
                second,
                verdict: v,
            });
        }
        rows
    }

    // Note: Java's LinkedHashMap has no std equivalent; a Vec of keys beside the HashMap
    // keeps the insertion order keySet() iterates, and contains_key then insert is putIfAbsent.
    fn index<'a>(items: Option<&'a [Item]>) -> (Vec<String>, HashMap<String, &'a Item>) {
        let mut m: HashMap<String, &'a Item> = HashMap::new();
        let mut keys: Vec<String> = Vec::new();
        if let Some(items) = items {
            for i in items {
                let k = format!("{} {}", i.method, i.url);
                if !m.contains_key(&k) {
                    m.insert(k.clone(), i);
                    keys.push(k);
                }
            }
        }
        (keys, m)
    }

    fn verdict(first: Side, second: Side, tol: f64) -> Verdict {
        if !second.present {
            return Verdict::ONLY_FIRST;
        }
        if !first.present {
            return Verdict::ONLY_SECOND;
        }
        let same_class = first.status / 100 == second.status / 100;
        let max = std::cmp::max(first.length, second.length);
        // Note: Java's int subtraction wraps and Math.abs(Integer.MIN_VALUE) stays
        // MIN_VALUE; wrapping_sub/wrapping_abs keep that int result before the promotion to double.
        let diff = first.length.wrapping_sub(second.length).wrapping_abs();
        let same_length = max == 0 || (diff as f64) <= tol * (max as f64);
        if same_class && same_length {
            Verdict::SIMILAR
        } else {
            Verdict::DIFFERENT
        }
    }
}
