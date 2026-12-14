//! A scan task shown on the dashboard: a crawl/audit, live passive audit, or active scan.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use fancy_regex::Regex;

use super::issue::Severity;
use super::rule_progress::RuleProgress;
use super::site_progress::SiteProgress;

// Note: Rust has no nested type declarations; Java's ScanTask.Type is this module-level enum.
// The variants keep Java's constant names, so Debug prints the word Enum.name() prints.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    LIVE_PASSIVE,
    LIVE_ACTIVE,
    AUDIT,
}

// Note: Rust has no nested type declarations; Java's ScanTask.State is this module-level enum.
// The variants keep Java's constant names, so Debug prints the word Enum.name() prints.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    RUNNING,
    PAUSED,
    FINISHED,
}

// Note: java.util.concurrent.atomic.AtomicInteger is AtomicI32; SEQ is Java's static counter.
static SEQ: AtomicI32 = AtomicI32::new(0);

// Note: Java's log and logAt are two CopyOnWriteArrayLists guarded by the same synchronized
// methods; one mutex-guarded pair adds a line with its time and drops the oldest of each together,
// as those synchronized methods do.
struct LogState {
    log: Vec<String>,
    log_at: Vec<i64>,
}

// Note: Java's `volatile` fields map to atomics and RwLocks here, and its synchronized methods
// to mutexes, so a task shared behind an Arc changes under a reader as it does in Java. The title and
// configuration are Strings that Java never null-checks, and a Rust String cannot hold null.
pub struct ScanTask {
    pub number: i32,
    r#type: RwLock<Type>,
    title: RwLock<String>,
    configuration: RwLock<String>,
    scope: RwLock<String>,
    state: RwLock<State>,

    high: AtomicI32,
    medium: AtomicI32,
    low: AtomicI32,
    info: AtomicI32,

    requests: AtomicI32,
    items_total: AtomicI32,
    items_done: AtomicI32,
    discovered_locations: AtomicI32, // URLs the crawl found (real, from ZAP spider)
    audit_items_total: AtomicI32,    // active-scan rules enabled (real, from ZAP)
    started_at: AtomicI64,
    last_shot: RwLock<Option<Vec<u8>>>, // latest rendered-page screenshot (crawl tasks)
    // logAt lives beside log in LogState: when each line was logged, in step with log.
    log: Mutex<LogState>,

    // A cancelled task is one the user deleted or stopped: the scan loop driving
    // it checks this, stops the engine's scan, and exits so nothing keeps running
    // (and consuming memory) in the background after the task is gone.
    cancelled: AtomicBool,
    note: RwLock<String>,

    caution: RwLock<String>,
    caution_detail: RwLock<String>,

    failure: RwLock<String>,

    session: RwLock<String>,

    session_headers: RwLock<HashSet<String>>,

    reach: RwLock<Vec<Regex>>,
    barred: RwLock<Vec<Regex>>,

    waiting: RwLock<String>,
    /// Why a running scan is sending nothing just now, in a few words; empty when it is not held up.
    sites: SiteProgress,
    rules: Mutex<RuleProgress>,
}

impl ScanTask {
    pub fn new(r#type: Type, title: &str, configuration: &str) -> ScanTask {
        ScanTask::new_with_number(
            SEQ.fetch_add(1, Ordering::SeqCst) + 1,
            r#type,
            title,
            configuration,
        )
    }

    // Note: Java overloads two constructors on arity; Rust has no overloading, so the private
    // four-argument one is new_with_number. Its number comes from the caller; SEQ is not touched.
    fn new_with_number(number: i32, r#type: Type, title: &str, configuration: &str) -> ScanTask {
        ScanTask {
            number,
            r#type: RwLock::new(r#type),
            title: RwLock::new(title.to_string()),
            configuration: RwLock::new(configuration.to_string()),
            scope: RwLock::new(String::new()),
            state: RwLock::new(State::RUNNING),

            high: AtomicI32::new(0),
            medium: AtomicI32::new(0),
            low: AtomicI32::new(0),
            info: AtomicI32::new(0),

            requests: AtomicI32::new(0),
            items_total: AtomicI32::new(0),
            items_done: AtomicI32::new(0),
            discovered_locations: AtomicI32::new(0),
            audit_items_total: AtomicI32::new(0),
            // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
            started_at: AtomicI64::new(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64,
            ),
            last_shot: RwLock::new(None),
            log: Mutex::new(LogState {
                log: Vec::new(),
                log_at: Vec::new(),
            }),

            cancelled: AtomicBool::new(false),
            note: RwLock::new(String::new()),

            caution: RwLock::new(String::new()),
            caution_detail: RwLock::new(String::new()),

            failure: RwLock::new(String::new()),

            session: RwLock::new(String::new()),

            session_headers: RwLock::new(HashSet::new()),

            reach: RwLock::new(Vec::new()),
            barred: RwLock::new(Vec::new()),

            waiting: RwLock::new(String::new()),
            sites: SiteProgress::new(),
            rules: Mutex::new(RuleProgress::new()),
        }
    }

    pub fn reset_counter() {
        SEQ.store(0, Ordering::SeqCst);
    }

    /// Continue numbering after `v`, so a restored project's tasks keep their numbers.
    pub fn set_counter(v: i32) {
        // Note: AtomicInteger.accumulateAndGet(v, Math::max) is fetch_max.
        SEQ.fetch_max(v, Ordering::SeqCst);
    }
}

// Note: Rust has no nested record declarations; Java's ScanTask.Snapshot is this module-level
// struct, declared here in the source order the record has. Its component accessors are the public
// fields, the record's equals/hashCode are Clone and PartialEq, and Serializable is not ported.
// Java's nullable components (scope, lastShot, log, logAt, rules, sites) are Options, so the null
// branches in from_snapshot are kept.
/// Everything about a task worth keeping in a project file. A task is live
/// state driven by a scan loop, so the file holds this plain copy instead;
/// a task restored from it is always finished, since nothing is driving it.
#[derive(Clone, PartialEq)]
pub struct Snapshot {
    pub number: i32,
    pub r#type: Type,
    pub title: String,
    pub configuration: String,
    pub scope: Option<String>,
    pub high: i32,
    pub medium: i32,
    pub low: i32,
    pub info: i32,
    pub requests: i32,
    pub items_total: i32,
    pub items_done: i32,
    pub discovered_locations: i32,
    pub audit_items_total: i32,
    pub started_at: i64,
    pub last_shot: Option<Vec<u8>>,
    pub log: Option<Vec<String>>,
    pub log_at: Option<Vec<i64>>,
    pub rules: Option<String>,
    pub sites: Option<String>,
}

impl Snapshot {
    // Note: Java's canonical record constructor; Rust needs it written out because the struct
    // has no implicit constructor.
    pub fn new(
        number: i32,
        r#type: Type,
        title: String,
        configuration: String,
        scope: Option<String>,
        high: i32,
        medium: i32,
        low: i32,
        info: i32,
        requests: i32,
        items_total: i32,
        items_done: i32,
        discovered_locations: i32,
        audit_items_total: i32,
        started_at: i64,
        last_shot: Option<Vec<u8>>,
        log: Option<Vec<String>>,
        log_at: Option<Vec<i64>>,
        rules: Option<String>,
        sites: Option<String>,
    ) -> Snapshot {
        Snapshot {
            number,
            r#type,
            title,
            configuration,
            scope,
            high,
            medium,
            low,
            info,
            requests,
            items_total,
            items_done,
            discovered_locations,
            audit_items_total,
            started_at,
            last_shot,
            log,
            log_at,
            rules,
            sites,
        }
    }
}

impl ScanTask {
    pub fn snapshot(&self) -> Snapshot {
        Snapshot::new(
            self.number,
            self.r#type(),
            self.title(),
            self.configuration(),
            Some(self.scope()),
            self.high(),
            self.medium(),
            self.low(),
            self.info(),
            self.requests(),
            self.items_total(),
            self.items_done(),
            self.discovered_locations(),
            self.audit_items_total(),
            self.started_at(),
            self.last_shot(),
            Some(self.log_lines()),
            Some(self.log_times()),
            Some(self.rules.lock().unwrap().save()),
            Some(self.sites.save()),
        )
    }

    fn log_times(&self) -> Vec<i64> {
        self.log.lock().unwrap().log_at.clone()
    }

    pub fn from_snapshot(s: Snapshot) -> ScanTask {
        let t = ScanTask::new_with_number(s.number, s.r#type, &s.title, &s.configuration);
        *t.scope.write().unwrap() = s.scope.unwrap_or_default();
        *t.state.write().unwrap() = State::FINISHED;
        t.set_counts(s.high, s.medium, s.low, s.info);
        t.requests.store(s.requests, Ordering::SeqCst);
        t.items_total.store(s.items_total, Ordering::SeqCst);
        t.items_done.store(s.items_done, Ordering::SeqCst);
        t.discovered_locations
            .store(s.discovered_locations, Ordering::SeqCst);
        t.audit_items_total
            .store(s.audit_items_total, Ordering::SeqCst);
        let started_at = s.started_at;
        t.started_at.store(started_at, Ordering::SeqCst);
        *t.last_shot.write().unwrap() = s.last_shot;
        if let Some(lines) = s.log {
            // A project saved before lines carried their own times has none: those lines take the task's start.
            let at = s.log_at;
            let timed = at.as_ref().is_some_and(|at| at.len() == lines.len());
            let at = at.unwrap_or_default();
            let mut log = t.log.lock().unwrap();
            for i in 0..lines.len() {
                log.log.push(lines[i].clone());
                log.log_at.push(if timed { at[i] } else { started_at });
            }
        }
        // Note: Java's null for a part missing from an older project file is None here.
        t.sites.load(s.sites.as_deref()); // absent from a project saved before a scan kept its sites
        t.rules
            .lock()
            .unwrap()
            .load(s.rules.as_deref().unwrap_or("")); // absent from a project saved before audits kept this
        ScanTask::set_counter(s.number);
        t
    }

    pub fn r#type(&self) -> Type {
        *self.r#type.read().unwrap()
    }

    /// A crawl that goes on to audit what it found becomes an audit, as the one task.
    pub fn set_type(&self, t: Type) {
        *self.r#type.write().unwrap() = t;
    }

    pub fn title(&self) -> String {
        self.title.read().unwrap().clone()
    }

    pub fn set_title(&self, t: &str) {
        *self.title.write().unwrap() = t.to_string();
    }

    pub fn configuration(&self) -> String {
        self.configuration.read().unwrap().clone()
    }

    pub fn scope(&self) -> String {
        self.scope.read().unwrap().clone()
    }

    // Note: Java's `s == null ? "" : s` is unrepresentable for &str; a null argument is the
    // empty string here, which is the value Java stored for it.
    pub fn set_scope(&self, s: &str) {
        *self.scope.write().unwrap() = s.to_string();
    }

    pub fn state(&self) -> State {
        *self.state.read().unwrap()
    }

    pub fn set_state(&self, s: State) {
        *self.state.write().unwrap() = s;
    }

    /// Why a paused task is paused when it was not the user who paused it, or empty.
    pub fn note(&self) -> String {
        self.note.read().unwrap().clone()
    }

    // Note: Java's `n == null ? "" : n` is unrepresentable for &str; a null is "" here.
    pub fn set_note(&self, n: &str) {
        *self.note.write().unwrap() = n.to_string();
    }

    /// A part of the scan that did not run, in a few words for the task's card, or empty.
    pub fn caution(&self) -> String {
        self.caution.read().unwrap().clone()
    }

    /// The same in full: what did not run and why.
    pub fn caution_detail(&self) -> String {
        self.caution_detail.read().unwrap().clone()
    }

    // Note: Java's two null checks (`shortly == null ? "" : shortly` and the same for inFull)
    // are unrepresentable for &str; a null is "" here.
    pub fn set_caution(&self, shortly: &str, in_full: &str) {
        *self.caution.write().unwrap() = shortly.to_string();
        *self.caution_detail.write().unwrap() = in_full.to_string();
    }

    /// Why the task could not start at all, or empty for one that started.
    pub fn failure(&self) -> String {
        self.failure.read().unwrap().clone()
    }

    // Note: Java's `why == null ? "" : why` is unrepresentable for &str; a null is "" here.
    pub fn set_failure(&self, why: &str) {
        *self.failure.write().unwrap() = why.to_string();
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn high(&self) -> i32 {
        self.high.load(Ordering::SeqCst)
    }

    pub fn medium(&self) -> i32 {
        self.medium.load(Ordering::SeqCst)
    }

    pub fn low(&self) -> i32 {
        self.low.load(Ordering::SeqCst)
    }

    pub fn info(&self) -> i32 {
        self.info.load(Ordering::SeqCst)
    }

    /// Set the issue counts directly, for a task that reflects a shared set.
    pub fn set_counts(&self, h: i32, m: i32, l: i32, i: i32) {
        self.high.store(h, Ordering::SeqCst);
        self.medium.store(m, Ordering::SeqCst);
        self.low.store(l, Ordering::SeqCst);
        self.info.store(i, Ordering::SeqCst);
    }

    // Note: Java's enum constants HIGH/MEDIUM/LOW/INFORMATION are the ported Severity's
    // High/Medium/Low/Information.
    pub fn count_issue(&self, sev: Severity) {
        match sev {
            Severity::High => {
                self.high.fetch_add(1, Ordering::SeqCst);
            }
            Severity::Medium => {
                self.medium.fetch_add(1, Ordering::SeqCst);
            }
            Severity::Low => {
                self.low.fetch_add(1, Ordering::SeqCst);
            }
            Severity::Information => {
                self.info.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    pub fn requests(&self) -> i32 {
        self.requests.load(Ordering::SeqCst)
    }

    pub fn add_requests(&self, n: i32) {
        // Note: Java's `requests += n` is a read and a write that two threads can interleave;
        // fetch_add cannot lose an increment, and the totals a scan sees are the same.
        self.requests.fetch_add(n, Ordering::SeqCst);
    }

    pub fn items_total(&self) -> i32 {
        self.items_total.load(Ordering::SeqCst)
    }

    pub fn set_items_total(&self, n: i32) {
        self.items_total.store(n, Ordering::SeqCst);
    }

    pub fn items_done(&self) -> i32 {
        self.items_done.load(Ordering::SeqCst)
    }

    pub fn set_items_done(&self, n: i32) {
        self.items_done.store(n, Ordering::SeqCst);
    }

    pub fn discovered_locations(&self) -> i32 {
        self.discovered_locations.load(Ordering::SeqCst)
    }

    pub fn set_discovered_locations(&self, n: i32) {
        self.discovered_locations.store(n, Ordering::SeqCst);
    }

    pub fn audit_items_total(&self) -> i32 {
        self.audit_items_total.load(Ordering::SeqCst)
    }

    pub fn set_audit_items_total(&self, n: i32) {
        self.audit_items_total.store(n, Ordering::SeqCst);
    }

    pub fn started_at(&self) -> i64 {
        self.started_at.load(Ordering::SeqCst)
    }

    pub fn last_shot(&self) -> Option<Vec<u8>> {
        self.last_shot.read().unwrap().clone()
    }

    pub fn set_last_shot(&self, b: Option<Vec<u8>>) {
        *self.last_shot.write().unwrap() = b;
    }

    pub fn progress(&self) -> f64 {
        let t = self.r#type();
        if t == Type::LIVE_PASSIVE || t == Type::LIVE_ACTIVE {
            return -1.0; // continuous
        }
        let total = self.items_total();
        if total <= 0 {
            0.0
        } else {
            (self.items_done() as f64 / total as f64).min(1.0)
        }
    }

    pub fn log(&self, line: &str) {
        let mut st = self.log.lock().unwrap();
        st.log.push(line.to_string());
        // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
        st.log_at.push(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
        );
        if st.log.len() > 500 {
            st.log.remove(0);
            st.log_at.remove(0);
        }
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.log.lock().unwrap().log.clone()
    }
}

// Note: Rust has no nested record declarations; Java's ScanTask.Event is this module-level
// struct with the same two components, declared here as the record is in the source.
/// One line of the task's log with the time it was logged.
#[derive(Clone, PartialEq)]
pub struct Event {
    pub at: i64,
    pub line: String,
}

impl ScanTask {
    pub fn events(&self) -> Vec<Event> {
        let st = self.log.lock().unwrap();
        let started_at = self.started_at.load(Ordering::SeqCst);
        let mut out: Vec<Event> = Vec::with_capacity(st.log.len());
        for i in 0..st.log.len() {
            out.push(Event {
                at: if i < st.log_at.len() {
                    st.log_at[i]
                } else {
                    started_at
                },
                line: st.log[i].clone(),
            });
        }
        out
    }

    /// What is known of the scan's login just now, in a few words; empty for a scan that does not log in.
    pub fn session(&self) -> String {
        self.session.read().unwrap().clone()
    }

    // Note: Java's `s == null ? "" : s` is unrepresentable for &str; a null is "" here.
    pub fn set_session(&self, s: &str) {
        *self.session.write().unwrap() = s.to_string();
    }

    /// The names, in small letters, of the headers that carry this scan's session; none for a scan that does not log in.
    pub fn session_headers(&self) -> HashSet<String> {
        self.session_headers.read().unwrap().clone()
    }

    // Note: Java's `names == null ? Set.of() : Set.copyOf(names)` maps to an Option: None is
    // the null case, which is the empty set, and Some is the copy kept here.
    pub fn set_session_headers(&self, names: Option<HashSet<String>>) {
        *self.session_headers.write().unwrap() = match names {
            None => HashSet::new(),
            Some(names) => names,
        };
    }

    /// The limits this scan was given, as the patterns handed to the engine:
    /// the addresses it may request, and those among them it must not.
    // Note: Java's Collection<String> maps to &[&str]; a null element or collection, which
    // would throw in Java, is not representable here.
    pub fn set_reach(&self, include: &[&str], exclude: &[&str]) {
        let mut in_ = Vec::new();
        for re in include {
            // Java catches Pattern.compile's RuntimeException and leaves the pattern out.
            if let Ok(p) = whole_pattern(re) {
                in_.push(p);
            }
        }
        *self.reach.write().unwrap() = in_;
        self.barred.write().unwrap().clear();
        for re in exclude {
            self.bar(re);
        }
    }

    /// One more pattern the scan must not request, added while it runs.
    // Note: Pattern.compile's RuntimeException is the Err path left out, as Java catches it.
    pub fn bar(&self, regex: &str) {
        if let Ok(p) = whole_pattern(regex) {
            self.barred.write().unwrap().push(p);
        }
    }

    /// Whether this scan refuses to request an address: it is outside the
    /// addresses the scan may request, or one it was told to leave alone. The
    /// same patterns the engine holds are asked, the same way: against the
    /// address without its fragment, with and without its query. False for
    /// anything that is not an http address, and while the limits are not yet
    /// known.
    // Note: Java's `url == null` guard is the None case returning false, as Java does.
    pub fn refuses(&self, url: Option<&str>) -> bool {
        let Some(url) = url else {
            return false;
        };
        let reach = self.reach.read().unwrap();
        if reach.is_empty() || !starts_with_http_ignore_case(url) {
            return false;
        }
        let hash = url.find('#');
        let whole = match hash {
            Some(hash) => &url[..hash],
            None => url,
        };
        let q = whole.find('?');
        let bare = match q {
            Some(q) => &whole[..q],
            None => whole,
        };
        let mut allowed = false;
        for p in reach.iter() {
            // Note: fancy_regex::Regex::is_match answers a Result because a backtracking limit
            // can stop a match part way; Java's Matcher.matches() has no such limit and would give a
            // result, so the error path is read as no match here.
            if p.is_match(bare).unwrap_or(false) || p.is_match(whole).unwrap_or(false) {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return true;
        }
        for p in self.barred.read().unwrap().iter() {
            if p.is_match(bare).unwrap_or(false) || p.is_match(whole).unwrap_or(false) {
                return true;
            }
        }
        false
    }

    // Note: Java declares `waiting` just before the sites and rules fields and its accessor at
    // the end; the field and method are kept in that same order here.
    /// The sites this scan covers and how far each has got; empty for a task that is not a scan of sites.
    pub fn sites(&self) -> &SiteProgress {
        &self.sites
    }

    /// Which rules the audit has started on which addresses; empty for a task that is not an audit.
    // Note: Java returns the RuleProgress itself; Rust returns the mutex that guards it, since
    // RuleProgress::load takes &mut self and a task is shared.
    pub fn rules(&self) -> MutexGuard<'_, RuleProgress> {
        self.rules.lock().unwrap()
    }

    pub fn waiting(&self) -> String {
        self.waiting.read().unwrap().clone()
    }

    // Note: Java's `w == null ? "" : w` is unrepresentable for &str; a null is "" here.
    pub fn set_waiting(&self, w: &str) {
        *self.waiting.write().unwrap() = w.to_string();
    }

    pub fn state_label(&self) -> &'static str {
        match self.state() {
            State::RUNNING => "Running",
            State::PAUSED => "Paused",
            State::FINISHED => "Finished",
        }
    }
}

// Note: Java's Pattern.matcher(x).matches() asks for a match of the whole string, while
// fancy_regex::Regex::is_match searches anywhere; the pattern is therefore compiled wrapped in a
// non-capturing group anchored at both ends, which is the whole-string match matches() requires.
// The engine is fancy_regex because Java's Pattern accepts lookahead, lookbehind and backreferences
// that regex::Regex rejects; the engine is allowed by AGENTS.md for exactly those constructs, so a
// pattern Scope's urlRegex emits, such as one containing (?=/), compiles as it does in Java. Those
// patterns carry Java's inline (?i); Scope::url_regex documents how fancy_regex folds it.
fn whole_pattern(re: &str) -> Result<Regex, fancy_regex::Error> {
    Regex::new(&format!("^(?:{})$", re))
}

// Note: String.regionMatches(true, 0, "http", 0, 4): the first four characters are "http",
// ignoring case. Java compares UTF-16 units through Character.toUpperCase/toLowerCase, and the
// compared word is ASCII, so an ASCII case-insensitive comparison gives the same answer.
fn starts_with_http_ignore_case(url: &str) -> bool {
    let mut chars = url.chars();
    for c in "http".chars() {
        match chars.next() {
            Some(u) if u.eq_ignore_ascii_case(&c) => {}
            _ => return false,
        }
    }
    true
}
