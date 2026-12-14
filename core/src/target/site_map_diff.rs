//! Compares two site maps item by item. Requests are paired by a key built from
//! the parts the user chose to match on; a pair whose responses differ in the
//! parts chosen for comparison is "modified", an item only in the first map is
//! "deleted" and one only in the second is "added".

use std::sync::{Arc, OnceLock};

use regex::Regex;

use crate::core::log_entry::LogEntry;

// Note: Java's private SiteMapDiff() {} constructor has no Rust counterpart; the type has no
// state, and its static methods are the associated functions below.
pub struct SiteMapDiff;

// Note: Rust has no nested type declarations; Java's SiteMapDiff.State is this module-level
// enum. The variants keep Java's constant names, and the cast below is State.ordinal().
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    SAME,
    MODIFIED,
    DELETED,
    ADDED,
}

impl State {
    // Note: Java's State.values() has no Rust counterpart; ALL is that list in that order.
    pub const ALL: [State; 4] = [State::SAME, State::MODIFIED, State::DELETED, State::ADDED];

    // Note: State.ordinal() is the declaration index, which the cast gives for a fieldless
    // enum.
    pub fn ordinal(self) -> usize {
        self as usize
    }
}

/// How requests are paired and what of their responses is compared.
// Note: Java initializes these fields where they are declared; Rust's counterpart is Default.
pub struct Options {
    pub match_method: bool,
    pub match_query: bool,
    pub match_host: bool,
    pub compare_status: bool,
    pub compare_headers: bool,
    pub compare_body: bool,
    pub ignore_whitespace: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            match_method: true,
            match_query: true,
            match_host: true,
            compare_status: true,
            compare_headers: false,
            compare_body: true,
            ignore_whitespace: true,
        }
    }
}

/// One line of the result: the item in each map (either may be missing) and what became of it.
// Note: Java record Row(String key, LogEntry one, LogEntry two, State state). Java's null
// entries are Option, and a shared entry is an Arc so a row points at the map's item rather than
// at a copy, as the Java reference does.
pub struct Row {
    pub key: String,
    pub one: Option<Arc<LogEntry>>,
    pub two: Option<Arc<LogEntry>>,
    pub state: State,
}

impl SiteMapDiff {
    // Note: Java's package-private static, so it stays inside the package (this module's
    // parent).
    pub(super) fn key(e: &LogEntry, o: &Options) -> String {
        let mut b = String::new();
        if o.match_method {
            // Note: Java's `e.request() != null` guard; the request is an Option here, and
            // request() copies the message out of the entry's lock as the other ports do.
            if let Some(request) = e.request() {
                b.push_str(&request.method());
                b.push(' ');
            }
        }
        // Note: Java also checks `e.service() != null`; the LogEntry port notes that its
        // service is not nullable in Rust, so only the option remains.
        if o.match_host {
            b.push_str(&e.service().url());
        }
        if o.match_query {
            b.push_str(&e.path_and_query());
        } else {
            b.push_str(&e.request_path());
        }
        b
    }

    pub fn compare(one: &[Arc<LogEntry>], two: &[Arc<LogEntry>], o: &Options) -> Vec<Row> {
        let a = Self::index(one, o);
        let b = Self::index(two, o);
        let mut out: Vec<Row> = Vec::new();
        for (k, v) in &a {
            // Note: Java's LinkedHashMap.get returns null for a missing key; find returns
            // None, and compare() looks the key up once as Java does.
            let other = b.iter().find(|(bk, _)| bk == k).map(|(_, bv)| bv);
            match other {
                None => out.push(Row {
                    key: k.clone(),
                    one: Some(v.clone()),
                    two: None,
                    state: State::DELETED,
                }),
                Some(other) => out.push(Row {
                    key: k.clone(),
                    one: Some(v.clone()),
                    two: Some(other.clone()),
                    state: if Self::same(v, other, o) {
                        State::SAME
                    } else {
                        State::MODIFIED
                    },
                }),
            }
        }
        for (k, v) in &b {
            if !a.iter().any(|(ak, _)| ak == k) {
                out.push(Row {
                    key: k.clone(),
                    one: None,
                    two: Some(v.clone()),
                    state: State::ADDED,
                });
            }
        }
        out
    }

    /// The latest requested exchange for each key; items that were only seen as links are left
    /// out.
    // Note: java.util.LinkedHashMap has no std equivalent; the Vec of pairs keeps the
    // insertion order compare() walks, and a put of an existing key replaces the value in place.
    fn index(items: &[Arc<LogEntry>], o: &Options) -> Vec<(String, Arc<LogEntry>)> {
        let mut m: Vec<(String, Arc<LogEntry>)> = Vec::new();
        for e in items {
            if e.request().is_none() || e.tool() == "link" {
                continue;
            }
            let k = Self::key(e, o);
            match m.iter_mut().find(|(mk, _)| mk == &k) {
                Some(entry) => entry.1 = e.clone(),
                None => m.push((k, e.clone())),
            }
        }
        m
    }

    // Note: Java's package-private static, so it stays inside the package (this module's
    // parent).
    pub(super) fn same(x: &LogEntry, y: &LogEntry, o: &Options) -> bool {
        let a = x.response();
        let b = y.response();
        if a.is_none() || b.is_none() {
            return a.is_none() && b.is_none();
        }
        let a = a.unwrap();
        let b = b.unwrap();
        if o.compare_status && a.status_code() != b.status_code() {
            return false;
        }
        if o.compare_headers && Self::tidy(&a.header_text(), o) != Self::tidy(&b.header_text(), o) {
            return false;
        }
        if o.compare_body && Self::tidy(&a.body_text(), o) != Self::tidy(&b.body_text(), o) {
            return false;
        }
        true
    }

    fn tidy(s: &str, o: &Options) -> String {
        // Note: Java's `s == null` returns ""; the HttpMessage port returns headerText and
        // bodyText as a String, never null, so only the two Java branches remain.
        if !o.ignore_whitespace {
            return s.to_string();
        }
        // Note: Java's replaceAll("\\s+", " ") with default flags matches only
        // [ \t\n\x0B\f\r]; Rust regex \s is Unicode-wide, so the Java class is spelled out.
        static WS: OnceLock<Regex> = OnceLock::new();
        let re = WS.get_or_init(|| Regex::new(r"[ \t\n\x0B\x0C\r]+").unwrap());
        // Note: Java's String.trim() strips code units <= ' '; trim_matches with that
        // predicate strips the same characters, where Rust's trim() also strips Unicode space.
        re.replace_all(s, " ")
            .trim_matches(|c: char| c <= ' ')
            .to_string()
    }

    /// How many rows are in each state, in the order of [`State`].
    pub fn counts(rows: &[Row]) -> [i32; 4] {
        // Note: Java's `new int[State.values().length]` is the fixed array ALL declares.
        let mut n = [0i32; State::ALL.len()];
        for r in rows {
            n[r.state.ordinal()] += 1;
        }
        n
    }
}
