//! Suite-wide target scope: include and exclude rules, consulted by every tool,
//! so it lives once here.
//!
//! A rule is one of two kinds. A **prefix** rule holds a URL prefix such as
//! `https://example.com/app` and matches every URL under it, optionally
//! on subdomains too; it is what the site map's "add to scope" and the simple
//! scope table create. An **advanced** rule holds a regex for each of the
//! protocol, host, port and file, as the original did.
//!
//! Read on proxy connection threads, scan threads and crawler threads while
//! being edited on the event dispatch thread, so the rule lists are copy-on-write.
//! They were plain lists, which meant editing scope while traffic flowed could
//! throw inside a connection and drop the request.
//!
//! Each advanced rule caches its compiled patterns. The scope is consulted
//! several times per request by the proxy, the passive scanner and the crawler,
//! and recompiling three regexes every time was measurable.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use regex::Regex;
use url::Url;

use crate::core::debug;
use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;

// Note: Java's serialVersionUID has no Rust equivalent; Java serialization is not ported.
// Note: Java nests Rule, its Deadline and TimeUp inside Scope; Rust items sit at module
// level, so the nested type keeps its name here.
pub struct Rule {
    pub enabled: bool,
    pub protocol: String, // any | http | https
    pub host: String,
    pub port: String,
    pub file: String,

    // A prefix rule: the URL prefix, and whether subdomains of its host count.
    // None for an advanced (regex) rule.
    pub prefix: Option<String>,
    pub subdomains: bool,

    // Note: the transient compiled patterns, compiled source texts and parsed prefix Java
    // keeps on the rule, guarded by its synchronized methods. A mutex stands in for the Rule
    // instance monitor, and the fields sit together so one guard covers them.
    cache: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    host_pattern: Option<Regex>,
    port_pattern: Option<Regex>,
    file_pattern: Option<Regex>,
    compiled_host: Option<String>,
    compiled_port: Option<String>,
    compiled_file: Option<String>,

    // The parsed prefix, rebuilt when the text changes.
    parsed_for: Option<String>,
    p_scheme: Option<String>,
    p_host: Option<String>,
    p_path: String,
    p_port: i32,
}

// Note: Java nests TimeUp and Deadline inside Rule; Rust items sit at module level.
struct TimeUp;

/// Text that stops a regular expression once its time is up; the regex engine reads it a character at a time.
// Note: charAt throws TimeUp in Java; Rust returns it in a Result. The index is a byte
// offset into the UTF-8 text rather than a UTF-16 index, since every reader here walks
// character starts.
struct Deadline<'a> {
    text: &'a str,
    until: Instant,
    reads: Cell<usize>,
}

impl<'a> Deadline<'a> {
    fn new(text: &'a str, until: Instant) -> Self {
        Self {
            text,
            until,
            reads: Cell::new(0),
        }
    }

    // Note: Deadline.charAt → char_at; a byte index stands in for Java's UTF-16 index,
    // since every reader here walks character starts.
    fn char_at(&self, i: usize) -> Result<char, TimeUp> {
        let reads = self.reads.get() + 1;
        self.reads.set(reads);
        if (reads & 0x3FF) == 0 && Instant::now() > self.until {
            return Err(TimeUp);
        }
        Ok(self.text[i..].chars().next().unwrap())
    }

    // Note: CharSequence.length → length; bytes of the UTF-8 text stand in for Java's
    // UTF-16 code units.
    fn length(&self) -> usize {
        self.text.len()
    }

    // Note: no Rust caller; subSequence is kept so the CharSequence shape matches Java's.
    #[allow(dead_code)]
    fn sub_sequence(&self, a: usize, b: usize) -> Deadline<'_> {
        Deadline::new(&self.text[a..b], self.until)
    }
}

// Note: CharSequence.toString → Display.
impl fmt::Display for Deadline<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.text)
    }
}

// Note: Java declares this set inside Rule (ConcurrentHashMap.newKeySet()); a static
// cannot live in an impl block, so it sits here.
static WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

impl Rule {
    // Note: Java overloads Rule(); Rust has no overloading, so the four-argument
    // constructor is of().
    pub fn new() -> Self {
        Self {
            enabled: true,
            protocol: "any".to_string(), // any | http | https
            host: String::new(),
            port: String::new(),
            file: String::new(),
            prefix: None,
            subdomains: false,
            cache: Mutex::new(Cache::default()),
        }
    }

    // Note: Java's Rule(String, String, String, String) constructor.
    pub fn of(protocol: &str, host: &str, port: &str, file: &str) -> Self {
        let mut r = Self::new();
        r.protocol = protocol.to_string();
        r.host = host.to_string();
        r.port = port.to_string();
        r.file = file.to_string();
        r
    }

    /// A prefix rule over `prefix`, normalised. Returns None for text that is not a URL.
    // Note: Java's nullable String parameter maps to &str; no caller passes null.
    pub fn prefix(prefix: &str, subdomains: bool) -> Option<Rule> {
        let p = Scope::normalise_prefix(prefix)?;
        let mut r = Rule::new();
        r.prefix = Some(p);
        r.subdomains = subdomains;
        Some(r)
    }

    pub fn is_prefix(&self) -> bool {
        self.prefix.is_some()
    }

    // Note: Java's package-private matches(HttpService, String); a null path maps to None.
    pub(crate) fn matches(&self, svc: &HttpService, path: Option<&str>) -> bool {
        if !self.enabled {
            return false;
        }
        if self.prefix.is_some() {
            return self.matches_prefix(svc, path);
        }
        if !self.protocol.eq_ignore_ascii_case("any") {
            let want_secure = self.protocol.eq_ignore_ascii_case("https");
            if svc.secure() != want_secure {
                return false;
            }
        }
        if !self.match_host(svc.host()) {
            return false;
        }
        if !self.match_port(&svc.port().to_string()) {
            return false;
        }
        if !self.match_file(path.unwrap_or("")) {
            return false;
        }
        true
    }

    fn matches_prefix(&self, svc: &HttpService, path: Option<&str>) -> bool {
        let (p_host, p_scheme, p_port, p_path) = {
            let mut c = self.lock();
            let prefix = self.prefix.as_deref().unwrap_or("");
            if Some(prefix) != c.parsed_for.as_deref() {
                self.parse_prefix(&mut c);
            }
            (c.p_host.clone(), c.p_scheme.clone(), c.p_port, c.p_path.clone())
        };
        let Some(p_host) = p_host else {
            return false;
        };
        if let Some(p_scheme) = &p_scheme {
            if svc.secure() != (p_scheme == "https") {
                return false;
            }
        }
        let h = svc.host().to_lowercase();
        if h != p_host && !(self.subdomains && h.ends_with(&format!(".{}", p_host))) {
            return false;
        }
        if p_port > 0 && svc.port() != p_port {
            return false;
        }
        if p_path.is_empty() || p_path == "/" {
            return true;
        }
        // A plain prefix, as the reference matches it: /app covers /app,
        // /app/login and /application alike.
        path.unwrap_or("/").starts_with(&p_path)
    }

    fn parse_prefix(&self, c: &mut Cache) {
        c.parsed_for = self.prefix.clone();
        c.p_scheme = None;
        c.p_host = None;
        c.p_path = String::new();
        c.p_port = 0;
        let Some(prefix) = self.prefix.as_deref() else {
            return;
        };
        // Note: java.net.URI → url::Url. WHATWG normalisation differs from Java's raw
        // components: the path of an authority URL is at least "/" (Java's getRawPath() may be
        // ""), dot segments are removed, the host is lowercased and IDNA-normalised, and a space
        // in the text is percent-encoded where Java's URI rejects it. getRawPath() → Url::path(),
        // which is never null; getHost() null (an unparseable host) is the None case below.
        let has_scheme = prefix.contains("://");
        let target = if has_scheme {
            prefix.to_string()
        } else {
            format!("http://{}", prefix)
        };
        let Ok(u) = Url::parse(&target) else {
            c.p_host = None;
            return;
        };
        let Some(host) = u.host_str() else {
            return;
        };
        if has_scheme {
            c.p_scheme = Some(u.scheme().to_lowercase());
        }
        c.p_host = Some(host.to_lowercase());
        // Note: url::Url::port() reports None for a scheme's default port where Java's
        // getPort() reports 80 or 443, so the default is filled in from the scheme as Java does.
        c.p_port = match u.port() {
            Some(port) => port as i32,
            None => match &c.p_scheme {
                None => 0,
                Some(scheme) => {
                    if scheme == "https" {
                        443
                    } else {
                        80
                    }
                }
            },
        };
        c.p_path = u.path().to_string();
    }

    fn match_host(&self, value: &str) -> bool {
        let mut c = self.lock();
        if java_is_blank(&self.host) {
            return true;
        }
        if Some(self.host.as_str()) != c.compiled_host.as_deref() {
            c.host_pattern = Rule::compile(&self.host);
            c.compiled_host = Some(self.host.clone());
        }
        Rule::apply(c.host_pattern.as_ref(), &self.host, value)
    }

    fn match_port(&self, value: &str) -> bool {
        let mut c = self.lock();
        if java_is_blank(&self.port) {
            return true;
        }
        if Some(self.port.as_str()) != c.compiled_port.as_deref() {
            c.port_pattern = Rule::compile(&self.port);
            c.compiled_port = Some(self.port.clone());
        }
        Rule::apply(c.port_pattern.as_ref(), &self.port, value)
    }

    fn match_file(&self, value: &str) -> bool {
        let mut c = self.lock();
        if java_is_blank(&self.file) {
            return true;
        }
        if Some(self.file.as_str()) != c.compiled_file.as_deref() {
            c.file_pattern = Rule::compile(&self.file);
            c.compiled_file = Some(self.file.clone());
        }
        Rule::apply(c.file_pattern.as_ref(), &self.file, value)
    }

    fn compile(pattern: &str) -> Option<Regex> {
        // Note: Java's Pattern.CASE_INSENSITIVE folds US-ASCII only, which is the crate's
        // (?i-u). A str Regex refuses a byte-mode dot or class ("pattern can match invalid
        // UTF-8"), so a pattern holding one — a pattern Java compiles — is compiled with the
        // plain (?i) instead: Java's compilation and its literal fallback are both preserved,
        // and only that pattern's folding, for non-ASCII text, is the Unicode one.
        Regex::new(&format!("(?i-u){}", pattern))
            .or_else(|_| Regex::new(&format!("(?i){}", pattern)))
            .ok()
    }

    /// A rule whose regex does not compile falls back to a literal substring
    /// test rather than matching nothing, so a half-typed pattern does not
    /// silently take the whole target out of scope.
    fn apply(compiled: Option<&Regex>, source: &str, value: &str) -> bool {
        let Some(re) = compiled else {
            return value.to_lowercase().contains(&source.to_lowercase());
        };
        // A pattern can be written (or arrive in a project file) that takes
        // practically forever on some input. Matching reads the text through
        // a sequence that gives up after MATCH_LIMIT_MS, and a match that
        // runs out of time counts as no match.
        // Note: java.util.regex reads a CharSequence, so Deadline can stop a backtracking
        // match from inside charAt and TimeUp ends it. The regex crate matches a &str in linear
        // time and takes no such hook, so the text is read through Deadline first — the same
        // 1024-character cadence and the same MATCH_LIMIT_MS budget — and TimeUp then counts as
        // no match, exactly as Java treats it.
        let deadline = Deadline::new(
            value,
            Instant::now() + Duration::from_millis(Rule::MATCH_LIMIT_MS as u64),
        );
        let mut at = 0;
        while at < deadline.length() {
            match deadline.char_at(at) {
                Ok(c) => at += c.len_utf8(),
                Err(_) => {
                    Rule::warn_slow(source);
                    return false;
                }
            }
        }
        re.is_match(value)
    }

    /// How long one scope pattern may take on one host, port or path.
    const MATCH_LIMIT_MS: i64 = 100;

    fn warn_slow(source: &str) {
        let added = WARNED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(source.to_string());
        if added {
            debug::log(&format!(
                "scope pattern took longer than {} ms and was treated as not matching: {}",
                Rule::MATCH_LIMIT_MS,
                source
            ));
        }
    }

    /// The rule in one readable line: the prefix itself, or for an advanced
    /// rule the parts it constrains, such as `file matches logout`.
    pub fn describe(&self) -> String {
        if let Some(prefix) = &self.prefix {
            return prefix.clone();
        }
        let mut b = String::new();
        if !self.protocol.eq_ignore_ascii_case("any") {
            b.push_str(&self.protocol);
            b.push(' ');
        }
        if !java_is_blank(&self.host) {
            b.push_str("host matches ");
            b.push_str(&Scope::display(Some(self.host.as_str())));
            b.push_str("; ");
        }
        if !java_is_blank(&self.port) {
            b.push_str("port ");
            b.push_str(&Scope::display(Some(self.port.as_str())));
            b.push_str("; ");
        }
        if !java_is_blank(&self.file) {
            b.push_str("file matches ");
            b.push_str(&Scope::display(Some(self.file.as_str())));
            b.push_str("; ");
        }
        let mut s = b.trim().to_string();
        if s.ends_with(';') {
            s.truncate(s.len() - 1);
        }
        if s.is_empty() {
            "any URL".to_string()
        } else {
            s
        }
    }

    // Note: the shared cache lock; Java's synchronized methods take the Rule monitor.
    fn lock(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// Note: Java's toString() → Display.
impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.describe())
    }
}

impl Rule {
    /// The rule as one regex over a whole URL (`scheme://host:port/path`),
    /// which is how the scan engine takes a scope. A prefix rule converts
    /// exactly. An advanced rule's three patterns are matched by search
    /// against the host, port and path, so each is embedded between
    /// wildcards; a leading `^` or trailing `$` on the file
    /// pattern keeps its anchoring. None when the rule is disabled or has no
    /// usable host.
    pub fn url_regex(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        if self.prefix.is_some() {
            let (p_host, p_scheme, p_port, p_path) = {
                let mut c = self.lock();
                let prefix = self.prefix.as_deref().unwrap_or("");
                if Some(prefix) != c.parsed_for.as_deref() {
                    self.parse_prefix(&mut c);
                }
                (c.p_host.clone(), c.p_scheme.clone(), c.p_port, c.p_path.clone())
            };
            let p_host = p_host?;
            // Note: Pattern.quote and regex::escape both quote a literal regex fragment.
            let scheme = match p_scheme.as_deref() {
                None => "https?".to_string(),
                Some(scheme) => regex::escape(scheme),
            };
            let host_part = format!(
                "{}{}",
                if self.subdomains {
                    "(?:[^/:]+\\.)?"
                } else {
                    ""
                },
                regex::escape(&p_host)
            );
            // A URL may leave out only its own scheme's default port: a
            // site on a port of its own is that port only. A rule without
            // a scheme takes either, so either default may be left out.
            let dflt = match p_scheme.as_deref() {
                None => p_port == 80 || p_port == 443,
                Some(scheme) => p_port == if scheme == "https" { 443 } else { 80 },
            };
            let port_part = if p_port > 0 {
                format!("(?::{}){}", p_port, if dflt { "?" } else { "" })
            } else {
                "(?::\\d+)?".to_string()
            };
            let path_part = if p_path.is_empty() || p_path == "/" {
                "(?:/.*)?".to_string()
            } else {
                format!("{}.*", regex::escape(&p_path))
            };
            // Note: Java's inline (?i) is CASE_INSENSITIVE and stays verbatim. The pattern
            // is a Java Pattern, compiled with fancy-regex because it may carry the lookahead
            // below; fancy-regex parses (?i) but refuses to disable Unicode, so the case folding
            // of this generated pattern is the Unicode one.
            return Some(format!(
                "(?i)^{}://{}{}{}$",
                scheme, host_part, port_part, path_part
            ));
        }
        let scheme = if self.protocol.eq_ignore_ascii_case("any") {
            "https?".to_string()
        } else {
            self.protocol.to_lowercase()
        };
        let host_part = if java_is_blank(&self.host) {
            "[^/:]+".to_string()
        } else {
            let head = self.host.starts_with('^');
            let tail = self.host.ends_with('$') && !self.host.ends_with("\\$");
            format!(
                "{}(?:{}){}",
                if head { "" } else { "[^/:]*" },
                Rule::unanchored(&self.host),
                if tail { "" } else { "[^/:]*" }
            )
        };
        let port_part = if java_is_blank(&self.port) {
            "(?::\\d+)?".to_string()
        } else {
            // A port pattern that admits the scheme's default port must
            // also accept a URL that leaves the port out, as the engine
            // writes them; "any" takes either scheme, so either default.
            let dflt = if self.protocol.eq_ignore_ascii_case("any") {
                self.match_port("80") || self.match_port("443")
            } else {
                self.match_port(if self.protocol.eq_ignore_ascii_case("https") {
                    "443"
                } else {
                    "80"
                })
            };
            format!(
                "(?::\\d*(?:{})\\d*){}",
                Rule::unanchored(&self.port),
                if dflt { "?" } else { "" }
            )
        };
        let path_part = if java_is_blank(&self.file) {
            "(?:/.*)?".to_string()
        } else {
            let mut f = self.file.clone();
            let head = f.starts_with('^');
            let tail = f.ends_with('$') && !f.ends_with("\\$");
            if head {
                f = f[1..].to_string();
            }
            if tail {
                f.truncate(f.len() - 1);
            }
            // The pattern is matched against the path, so a trailing $
            // ends the path; the engine's URL may still carry a query.
            // Note: java.util.regex's zero-width lookahead is kept as Java writes it, so a
            // URL that ends after the host and port, with no path slash, does not match a file
            // pattern. Like Java's Pattern, the returned pattern is compiled with fancy-regex,
            // the approved engine for lookahead, rather than with regex.
            format!(
                "(?=/){}(?:{}){}",
                if head { "" } else { ".*" },
                Rule::quoted(&f),
                if tail { "(?:\\?.*)?" } else { ".*" }
            )
        };
        // Note: Java's inline (?i), as the prefix branch above explains.
        Some(format!(
            "(?i)^{}://{}{}{}$",
            scheme, host_part, port_part, path_part
        ))
    }

    /// A search pattern without its outer anchors, ready to sit inside a group.
    fn unanchored(re: &str) -> String {
        let mut s = re;
        if s.starts_with('^') {
            s = &s[1..];
        }
        if s.ends_with('$') && !s.ends_with("\\$") {
            s = &s[..s.len() - 1];
        }
        Rule::quoted(s)
    }

    // Note: java.util.regex supports \Q...\E literal quoting and the regex crate does not,
    // so each quoted run is replaced by its escaped text, which is exactly what \Q...\E quotes.
    fn quoted(re: &str) -> String {
        let mut out = String::new();
        let mut rest = re;
        while let Some(start) = rest.find("\\Q") {
            out.push_str(&rest[..start]);
            let body = &rest[start + 2..];
            let (literal, after) = match body.find("\\E") {
                Some(end) => (&body[..end], &body[end + 2..]),
                None => (body, ""),
            };
            out.push_str(&regex::escape(literal));
            rest = after;
        }
        out.push_str(rest);
        out
    }
}

// Note: Java declares the rule lists as fields just after normalisePrefix; Rust needs the
// struct before its impl, so the declaration sits here with the same two fields.
pub struct Scope {
    include: RwLock<Vec<Rule>>,
    exclude: RwLock<Vec<Rule>>,
}

impl Scope {
    /// Tidy a typed prefix: trim, add `https://` when no scheme was given,
    /// lower-case the host and drop a default port. None when it is not a URL.
    // Note: Java's nullable String parameter maps to &str; Java returns null for null,
    // which has no caller.
    pub fn normalise_prefix(text: &str) -> Option<String> {
        let s = java_trim(text);
        if s.is_empty() {
            return None;
        }
        // Note: java.net.URI → url::Url; see Rule::parse_prefix for the component
        // differences. getHost() null or empty is the None case below.
        let target = if s.contains("://") {
            s.to_string()
        } else {
            format!("https://{}", s)
        };
        let u = Url::parse(&target).ok()?;
        let host = u.host_str()?;
        if host.is_empty() {
            return None;
        }
        let scheme = u.scheme().to_lowercase();
        let port = match u.port() {
            Some(port) => port as i32,
            None => -1,
        };
        let default_port = port <= 0
            || (scheme == "https" && port == 443)
            || (scheme == "http" && port == 80);
        let path = u.path();
        let path = if path == "/" { "" } else { path };
        Some(format!(
            "{}://{}{}{}",
            scheme,
            host.to_lowercase(),
            if default_port {
                String::new()
            } else {
                format!(":{}", port)
            },
            path
        ))
    }

    /// A scope starts with nothing included and nothing excluded, as the reference's does.
    pub fn new() -> Self {
        Self {
            include: RwLock::new(Vec::new()),
            exclude: RwLock::new(Vec::new()),
        }
    }

    // Note: Java returns the live CopyOnWriteArrayList; Rust returns the lock that stands
    // in for it, so a caller locks to read or to add and remove rules in the same list.
    pub fn include(&self) -> &RwLock<Vec<Rule>> {
        &self.include
    }

    pub fn exclude(&self) -> &RwLock<Vec<Rule>> {
        &self.exclude
    }

    /// Convert a stored scope pattern back to readable text, for display or for
    /// seeding a URL field. Rules created automatically from a target wrap the
    /// host or path in regex anchors and a `\Q...\E` literal quote, so the
    /// raw pattern reads `^\Qexample.com\E$`; strip those so the user sees
    /// `example.com`. A hand-written regex has no `\Q...\E` and comes
    /// back with only its anchors removed. Hosts and paths never contain the
    /// literal text `\E`, so the markers can be removed directly.
    pub fn display(pattern: Option<&str>) -> String {
        let Some(mut s) = pattern else {
            return String::new();
        };
        if s.starts_with('^') {
            s = &s[1..];
        }
        if s.ends_with('$') {
            s = &s[..s.len() - 1];
        }
        s.replace("\\Q", "").replace("\\E", "")
    }

    // Note: the nullable HttpService and path parameters map to Options, as Java's
    // isInScope(null, ...) returns false and a null path reads as "/" and "".
    pub fn is_in_scope(&self, svc: Option<&HttpService>, path: Option<&str>) -> bool {
        let Some(svc) = svc else {
            return false;
        };
        let mut inside = false;
        for r in self.include.read().unwrap_or_else(|e| e.into_inner()).iter() {
            if r.matches(svc, path) {
                inside = true;
                break;
            }
        }
        if !inside {
            return false;
        }
        for r in self.exclude.read().unwrap_or_else(|e| e.into_inner()).iter() {
            if r.matches(svc, path) {
                return false;
            }
        }
        true
    }

    // Note: Java overloads isInScope(LogEntry); Rust has no overloading, so this one is
    // is_in_scope_entry.
    pub fn is_in_scope_entry(&self, e: Option<&LogEntry>) -> bool {
        let Some(e) = e else {
            return false;
        };
        let path = match e.request() {
            None => "/".to_string(),
            Some(request) => request.path(),
        };
        self.is_in_scope(Some(e.service()), Some(path.as_str()))
    }

    /// The prefix that names a host, or a path below it, as a rule would hold it.
    pub fn prefix_for(svc: &HttpService, path: Option<&str>, whole_host: bool) -> Option<String> {
        let suffix = if whole_host || path.is_none() {
            ""
        } else {
            path.unwrap()
        };
        Scope::normalise_prefix(&(svc.url() + suffix))
    }

    /// Add an include rule covering a host, or a path prefix below it.
    pub fn include_url(&self, svc: &HttpService, path: Option<&str>, whole_host: bool) {
        let p = Scope::prefix_for(svc, path, whole_host);
        let Some(p) = p else {
            return;
        };
        {
            let mut include = self.include.write().unwrap_or_else(|e| e.into_inner());
            for r in include.iter_mut() {
                if Some(p.as_str()) == r.prefix.as_deref() {
                    r.enabled = true;
                    return;
                }
            }
            include.push(Rule::prefix(&p, false).unwrap());
        }
    }

    /// The prefixes that stand for the site a scan was started on, and for
    /// nothing wider: that scheme, host and port. A scan of one port must not
    /// put the host's other ports in scope, where another application may be
    /// running that nobody asked to have tested.
    ///
    /// A site on the usual port is covered over http and https alike (ports
    /// 80 and 443 only), since the one commonly redirects to the other and
    /// both are the same site. A site on a port of its own is that port only.
    // Note: Java's java.util.List<String> return → Vec<String>.
    pub fn site_prefixes(svc: &HttpService) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let own = Scope::prefix_for(svc, None, true);
        if let Some(own) = own {
            out.push(own);
        }
        if svc.port() == if svc.secure() { 443 } else { 80 } {
            let other = Scope::prefix_for(
                &HttpService::of(
                    svc.host().to_string(),
                    if svc.secure() { 80 } else { 443 },
                    !svc.secure(),
                ),
                None,
                true,
            );
            if let Some(other) = other {
                if !out.contains(&other) {
                    out.push(other);
                }
            }
        }
        out
    }

    /// Include the site a scan was started on: see [`Scope::site_prefixes`].
    pub fn include_site(&self, svc: &HttpService) {
        for p in Scope::site_prefixes(svc) {
            let mut have = false;
            {
                let mut include = self.include.write().unwrap_or_else(|e| e.into_inner());
                for r in include.iter_mut() {
                    if Some(p.as_str()) == r.prefix.as_deref() {
                        r.enabled = true;
                        have = true;
                    }
                }
                if !have {
                    include.push(Rule::prefix(&p, false).unwrap());
                }
            }
        }
    }

    pub fn exclude_url(&self, svc: &HttpService, path: Option<&str>, whole_host: bool) {
        let p = Scope::prefix_for(svc, path, whole_host);
        let Some(p) = p else {
            return;
        };
        let mut exclude = self.exclude.write().unwrap_or_else(|e| e.into_inner());
        for r in exclude.iter_mut() {
            if Some(p.as_str()) == r.prefix.as_deref() {
                r.enabled = true;
                return;
            }
        }
        exclude.push(Rule::prefix(&p, false).unwrap());
    }

    /// Take a host or path out of scope the way the site map menu means it: an
    /// include rule for exactly that prefix is removed; otherwise, when it is
    /// in scope through a wider rule, an exclude rule for it is added.
    pub fn remove_url(&self, svc: &HttpService, path: Option<&str>, whole_host: bool) {
        let p = Scope::prefix_for(svc, path, whole_host);
        let Some(p) = p else {
            return;
        };
        let removed = {
            let mut include = self.include.write().unwrap_or_else(|e| e.into_inner());
            let before = include.len();
            include.retain(|r| Some(p.as_str()) != r.prefix.as_deref());
            include.len() != before
        };
        let probe = if whole_host { Some("/") } else { path };
        if !removed && self.is_in_scope(Some(svc), probe) {
            self.exclude_url(svc, path, whole_host);
        }
    }

    pub fn remove_include_for(&self, svc: &HttpService, path: Option<&str>) {
        let mut include = self.include.write().unwrap_or_else(|e| e.into_inner());
        include.retain(|r| !r.matches(svc, path));
    }

    pub fn is_empty(&self) -> bool {
        self.include
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode
// White_Space; mirror it for exact isBlank parity.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL,
// NBSP, FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}
