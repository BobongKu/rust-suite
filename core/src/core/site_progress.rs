//! The sites of one scan and how far each has got. A scan of several sites is
//! one task, and every site is in it from the start: one waiting its turn is
//! shown as waiting, not left out until the scan reaches it.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, RwLock};

use url::Url;

// Note: Rust has no nested type declarations; Java's SiteProgress.Status is this
// module-level enum. The variant order follows the Java constants, so Debug prints the
// same word Enum.name() prints.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    WAITING,
    CRAWLING,
    QUEUED,
    CRAWLED,
    AUDITING,
    FINISHED,
    FAILED,
    SKIPPED,
    STOPPED,
}

impl Status {
    // Note: Java's Status(String label) constructor stores the label; this match returns
    // the same words.
    pub fn label(&self) -> &'static str {
        match self {
            Status::WAITING => "Waiting",
            Status::CRAWLING => "Crawling",
            Status::QUEUED => "Queued",
            Status::CRAWLED => "Crawled",
            Status::AUDITING => "Auditing",
            Status::FINISHED => "Finished",
            Status::FAILED => "Failed",
            Status::SKIPPED => "Skipped",
            Status::STOPPED => "Stopped",
        }
    }

    /// Whether nothing more will be done for a site in this state.
    pub fn over(&self) -> bool {
        *self == Status::FINISHED
            || *self == Status::FAILED
            || *self == Status::SKIPPED
            || *self == Status::STOPPED
    }

    // Note: Java's Enum.valueOf(String) throws IllegalArgumentException for an unknown
    // name; None is that failure path. The match is exact and case-sensitive as in Java.
    pub fn value_of(name: &str) -> Option<Status> {
        match name {
            "WAITING" => Some(Status::WAITING),
            "CRAWLING" => Some(Status::CRAWLING),
            "QUEUED" => Some(Status::QUEUED),
            "CRAWLED" => Some(Status::CRAWLED),
            "AUDITING" => Some(Status::AUDITING),
            "FINISHED" => Some(Status::FINISHED),
            "FAILED" => Some(Status::FAILED),
            "SKIPPED" => Some(Status::SKIPPED),
            "STOPPED" => Some(Status::STOPPED),
            _ => None,
        }
    }
}

// Note: Java hands out Site references from its CopyOnWriteArrayList; the list holds
// Arc<Site>, so a site returned by add/get/all is the same object it was, as in Java.
/// One site: its address ("http://host:port"), where its crawl starts, and its progress.
pub struct Site {
    site: String,
    start: String,
    // Note: Java's `volatile` fields are an RwLock or an atomic here, so a Site shared
    // behind an Arc can still change under a reader as it does in Java.
    status: RwLock<Status>,
    locations: AtomicI32,
    note: RwLock<String>,
    skip: AtomicBool,
}

impl Site {
    fn new(site: String, start: String) -> Self {
        Self {
            site,
            start,
            status: RwLock::new(Status::WAITING),
            locations: AtomicI32::new(0),
            note: RwLock::new(String::new()),
            skip: AtomicBool::new(false),
        }
    }

    pub fn site(&self) -> &str {
        &self.site
    }

    pub fn start(&self) -> &str {
        &self.start
    }

    pub fn status(&self) -> Status {
        *self.status.read().unwrap()
    }

    pub fn locations(&self) -> i32 {
        self.locations.load(Ordering::SeqCst)
    }

    /// Why the site failed or was skipped, or what it is doing in more words; empty when
    /// there is nothing to add.
    // Note: Java returns its String; a String copy is returned because the note is
    // replaced under a lock.
    pub fn note(&self) -> String {
        self.note.read().unwrap().clone()
    }

    /// Whether the user asked for this site to be left out of the rest of the scan.
    pub fn skip_asked(&self) -> bool {
        self.skip.load(Ordering::SeqCst)
    }

    /// The site without its scheme, as a table shows it: "host" or "host:port".
    pub fn host(&self) -> String {
        match self.site.find("://") {
            Some(i) => self.site[i + 3..].to_string(),
            None => self.site.clone(),
        }
    }
}

pub struct SiteProgress {
    // Note: Java's CopyOnWriteArrayList<Site> maps to RwLock<Vec<Arc<Site>>>, the allowed
    // mapping; a Java reader iterates a snapshot beside an add, while a Rust read holds the
    // guard and an add waits. Java's `version++` on a volatile int is a read and a write that
    // two threads can interleave, while the fetch_add below cannot lose an increment; the
    // values a scan sees are the same.
    sites: RwLock<Vec<Arc<Site>>>,
    version: AtomicI32,
}

impl SiteProgress {
    pub fn new() -> Self {
        Self {
            sites: RwLock::new(Vec::new()),
            version: AtomicI32::new(0),
        }
    }

    /// Add a site in the order given. A site already there is not added again.
    // Note: Java's synchronized add holds the instance monitor and calls get under it;
    // the sites write guard is that exclusion, and the lookup get makes runs on the same guard.
    pub fn add(&self, site: &str, start: Option<&str>) -> Arc<Site> {
        let mut sites = self.sites.write().unwrap();
        if let Some(have) = sites.iter().find(|s| java_equals_ignore_case(&s.site, site)) {
            return Arc::clone(have);
        }
        let s = Arc::new(Site::new(
            site.to_string(),
            start.unwrap_or(site).to_string(),
        ));
        sites.push(Arc::clone(&s));
        self.version.fetch_add(1, Ordering::SeqCst);
        s
    }

    pub fn get(&self, site: &str) -> Option<Arc<Site>> {
        let sites = self.sites.read().unwrap();
        sites
            .iter()
            .find(|s| java_equals_ignore_case(&s.site, site))
            .cloned()
    }

    pub fn all(&self) -> Vec<Arc<Site>> {
        self.sites.read().unwrap().clone()
    }

    pub fn size(&self) -> i32 {
        self.sites.read().unwrap().len() as i32
    }

    /// Whether this is a scan of more than one site, the case a list of sites is worth showing for.
    pub fn several(&self) -> bool {
        self.size() > 1
    }

    /// Goes up with every change, so a view can tell whether to draw again.
    pub fn version(&self) -> i32 {
        self.version.load(Ordering::SeqCst)
    }

    pub fn set(&self, site: &str, status: Status) {
        self.set_with_note(site, status, None);
    }

    // Note: Java overloads set(site, status) and set(site, status, note); Rust has no
    // overloading by arity, so the three-argument form is set_with_note. Java's null note,
    // the two-argument call, is None.
    pub fn set_with_note(&self, site: &str, status: Status, note: Option<&str>) {
        let Some(s) = self.get(site) else {
            return;
        };
        *s.status.write().unwrap() = status;
        if let Some(note) = note {
            *s.note.write().unwrap() = note.to_string();
        }
        self.version.fetch_add(1, Ordering::SeqCst);
    }

    pub fn locations(&self, site: &str, n: i32) {
        let Some(s) = self.get(site) else {
            return;
        };
        if n < 0 || s.locations() == n {
            return;
        }
        s.locations.store(n, Ordering::SeqCst);
        self.version.fetch_add(1, Ordering::SeqCst);
    }

    /// Ask for a site to be left out of what remains of the scan. False when the site is already over.
    pub fn skip(&self, site: &str) -> bool {
        let Some(s) = self.get(site) else {
            return false;
        };
        let mut status = s.status.write().unwrap();
        if status.over() {
            return false;
        }
        s.skip.store(true, Ordering::SeqCst);
        // One that is only waiting has nothing to stop: it is skipped here and now.
        if *status == Status::WAITING || *status == Status::QUEUED || *status == Status::CRAWLED {
            *status = Status::SKIPPED;
            *s.note.write().unwrap() = String::from("Skipped, as asked");
        }
        self.version.fetch_add(1, Ordering::SeqCst);
        true
    }

    /// Every site still under way is stopped where it is: the scan ended before reaching or finishing it.
    pub fn stop_rest(&self) {
        for s in self.sites.read().unwrap().iter() {
            if !s.status().over() {
                *s.status.write().unwrap() = Status::STOPPED;
                self.version.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    pub fn count(&self, status: Status) -> i32 {
        let mut n = 0;
        for s in self.sites.read().unwrap().iter() {
            if s.status() == status {
                n += 1;
            }
        }
        n
    }

    /// Where the scan as a whole stands, in a few words, for the task's card:
    /// the number of sites, then every state that has sites in it with how
    /// many, so the counts always add up to the total and match the list of
    /// sites row for row. "5 sites: 1 auditing, 1 crawling, 1 queued, 2
    /// failed". A site that failed is said to have failed, never to be done.
    /// Empty for a scan of one site, which the card already describes.
    pub fn summary(&self) -> String {
        let parts = self.summary_parts();
        let first = &parts[0];
        let second = &parts[1];
        if second.is_empty() {
            first.clone()
        } else if first.ends_with(':') {
            format!("{} {}", first, second)
        } else {
            format!("{}, {}", first, second)
        }
    }

    /// The summary in two halves: the sites and every state but failed, then
    /// the sites that failed, which a card may show in another colour. Both
    /// empty for a scan of one site.
    pub fn summary_parts(&self) -> [String; 2] {
        if !self.several() {
            return [String::new(), String::new()];
        }
        let n = self.size();
        // In the order the work goes, so the line reads from what is furthest on to what has not begun.
        let order = [
            Status::FINISHED,
            Status::AUDITING,
            Status::CRAWLED,
            Status::CRAWLING,
            Status::QUEUED,
            Status::WAITING,
            Status::SKIPPED,
            Status::STOPPED,
        ];
        let mut b = format!("{} sites:", n);
        let mut any = false;
        for st in order {
            let c = self.count(st);
            if c == 0 {
                continue;
            }
            b.push_str(if any { ", " } else { " " });
            b.push_str(&c.to_string());
            b.push(' ');
            b.push_str(&st.label().to_lowercase());
            any = true;
        }
        let failed = self.count(Status::FAILED);
        [
            b,
            if failed == 0 {
                String::new()
            } else {
                format!("{} failed", failed)
            },
        ]
    }

    /// The start addresses with repeats taken out, in the order given. Two are
    /// the same when their scheme, host, port and path are: capitals in the
    /// scheme and host make no difference, nor a default port written out, nor
    /// a closing slash.
    // Note: Java's List<String> admits null elements; &[Option<&str>] keeps the null
    // case its `raw == null` branch handles. LinkedHashSet only gates whether a key was seen
    // already, so a HashSet is used and `out` keeps the order given.
    pub fn without_repeats(urls: &[Option<&str>]) -> Vec<String> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out: Vec<String> = Vec::new();
        for raw in urls {
            let Some(raw) = raw else {
                continue;
            };
            if java_is_blank(raw) {
                continue;
            }
            let url = java_trim(raw);
            if seen.insert(Self::key(url)) {
                out.push(url.to_string());
            }
        }
        out
    }

    // Note: java.net.URI.create → url::Url::parse; a parse error is Java's RuntimeException
    // path, the address lowercased. WHATWG normalisation still differs from Java's raw
    // components: dot segments are removed, an authority URL's path is at least "/", hosts are
    // IDNA-normalised and percent escapes normalised, default ports are dropped, and input Java
    // rejects (a space, a backslash in an http URL) is percent-encoded or read as "/" instead of
    // falling to the lowercased whole. A Java URI with a scheme and no "//" (opaque, such as
    // "http:example.org") has no host in Java and falls to the lowercased whole, while WHATWG
    // would give a special scheme an authority, so that case is detected first. A scheme-less
    // reference such as "//host/x" has no absolute url::Url form; Java keys it "://host/x" from
    // its null scheme, and here it falls to the lowercased whole.
    pub(crate) fn key(url: &str) -> String {
        if let Some(colon) = url.find(':') {
            if colon > 0 && !url[colon + 1..].starts_with("//") {
                return url.to_lowercase();
            }
        }
        let u = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return url.to_lowercase(),
        };
        // Note: url::Url accepts only absolute URLs, so getScheme() is never null.
        let scheme = u.scheme().to_lowercase();
        // Note: host_str() is Java's getHost(); None is Java's null host.
        let host = match u.host_str() {
            Some(host) => host.to_lowercase(),
            None => return url.to_lowercase(),
        };
        if host.is_empty() {
            return url.to_lowercase();
        }
        let mut port = match u.port() {
            Some(p) => p as i32,
            None => -1,
        };
        if port < 0 || (port == 80 && scheme == "http") || (port == 443 && scheme == "https") {
            port = 0;
        }
        let mut path = u.path().to_string();
        while path.ends_with('/') {
            path.pop();
        }
        let query = match u.query() {
            Some(query) => format!("?{}", query),
            None => String::new(),
        };
        let port_part = if port == 0 {
            String::new()
        } else {
            format!(":{}", port)
        };
        format!("{}://{}{}{}{}", scheme, host, port_part, path, query)
    }

    /// The sites as text for a project file, one to a line.
    pub fn save(&self) -> String {
        let mut sb = String::new();
        for s in self.sites.read().unwrap().iter() {
            let status = s.status();
            // Note: Java's Enum.name() is the derived Debug name, "WAITING" and so on.
            let name = format!("{:?}", status);
            let note = s.note().replace('\t', " ").replace('\n', " ");
            sb.push_str(&s.site);
            sb.push('\t');
            sb.push_str(&s.start);
            sb.push('\t');
            sb.push_str(&name);
            sb.push('\t');
            sb.push_str(&s.locations().to_string());
            sb.push('\t');
            sb.push_str(&note);
            sb.push('\n');
        }
        sb
    }

    /// Take the sites from a project file. A site still under way when it was saved is not under way now.
    pub fn load(&self, text: Option<&str>) {
        // Note: Java's sites.clear() and sites.add() run on its CopyOnWriteArrayList; one
        // write guard covers both, as those Java calls are sequential.
        let mut sites = self.sites.write().unwrap();
        sites.clear();
        let Some(text) = text else {
            return;
        };
        if text.is_empty() {
            return;
        }
        // Note: Java's split("\n") drops trailing empty strings; an extra "" line has
        // fewer than four fields and is skipped, so the sites are the same.
        for line in text.split('\n') {
            // Note: Java's split("\t", -1) keeps trailing empty fields, as str::split does.
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 4 {
                continue;
            }
            let s = Site::new(f[0].to_string(), f[1].to_string());
            // Java catches valueOf's IllegalArgumentException and keeps the site stopped.
            let mut status = match Status::value_of(f[2]) {
                Some(status) => status,
                None => Status::STOPPED,
            };
            if !status.over() {
                status = Status::STOPPED;
            }
            *s.status.write().unwrap() = status;
            // Java catches Integer.parseInt's NumberFormatException and leaves 0.
            // Note: Integer.parseInt reads digits through Character.digit, so it accepts
            // every Unicode decimal digit ("٤٢" is 42) as well as ASCII; std parses ASCII digits
            // only, which is the closest std allows. Both accept one leading '+' or '-' and
            // reject an empty string, a lone sign, other radixes, blanks and out-of-range values.
            if let Ok(n) = f[3].parse::<i32>() {
                s.locations.store(n, Ordering::SeqCst);
            }
            if f.len() > 4 {
                *s.note.write().unwrap() = f[4].to_string();
            }
            sites.push(Arc::new(s));
        }
        self.version.fetch_add(1, Ordering::SeqCst);
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode White_Space.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP,
// FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

// Note: Java String.equalsIgnoreCase compares UTF-16 code units, as
// String.regionMatches(ignoreCase) does: equal units match, else Character.toUpperCase(char)
// of each, else Character.toLowerCase(char) of those uppercases. Encoding to UTF-16 keeps that
// per-unit comparison, so a supplementary character is compared surrogate by surrogate and its
// case pair (such as the Deseret letters) does not fold, as in Java. Java's same-String fast
// path only skips the scan and gives the same answer.
fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    let a: Vec<u16> = a.encode_utf16().collect();
    let b: Vec<u16> = b.encode_utf16().collect();
    if a.len() != b.len() {
        return false;
    }
    for (x, y) in a.into_iter().zip(b) {
        if x == y {
            continue;
        }
        let (Some(c1), Some(c2)) = (char::from_u32(x as u32), char::from_u32(y as u32)) else {
            // Note: a surrogate has no case mapping in Java either, so two different
            // surrogates cannot match; a Rust string cannot hold a lone surrogate, so this
            // is Java's comparison, not a Rust-only case.
            return false;
        };
        let u1 = java_char_to_upper_case(c1);
        let u2 = java_char_to_upper_case(c2);
        if u1 == u2 {
            continue;
        }
        if java_char_to_lower_case(u1) == java_char_to_lower_case(u2) {
            continue;
        }
        return false;
    }
    true
}

// Note: Character.toUpperCase(char) is UnicodeData's simple mapping, a single code unit.
// std exposes the full mapping; where it expands (ß → "SS") UnicodeData's simple mapping is the
// character itself, so it is kept. A character whose full mapping expanded while UnicodeData
// held a different simple mapping would differ here; std has no simple-mapping table.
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
