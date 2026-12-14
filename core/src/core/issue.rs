//! A single scanner finding.
//!
//! An issue is a self-contained description of one observed or probed
//! weakness: what it is, how serious it is, how certain the scanner is, and the
//! request/response pair that evidences it. All of the prose carried here
//! (detail, background, remediation) is written for Open Suite and is deliberately
//! independent of any other vendor's wording.
//!
//! Instances are immutable. Build one with `builder`; the long
//! constructor is retained for the original checks that predate the builder.

use std::fmt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use super::http_message::HttpMessage;
use super::http_service::HttpService;

// Note: Java's serialVersionUID has no Rust equivalent; Java serialization is not ported.
// Note: java.util.Arrays / java.util.List map to std's Vec; no new crate.
// Note: Rust has no nested enum declarations; Issue.Severity is module-level Severity.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
    Low,
    Information,
}

// Note: Java's enum constructor stores the label string; Rust enums have no per-variant
// constructor, so label() returns the same literals.
impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Information => "Information",
        }
    }
}

/// How sure the scanner is that the finding is real.
// Note: Rust has no nested enum declarations; Issue.Confidence is module-level Confidence.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Certain,
    Firm,
    Tentative,
}

// Note: Java's enum constructor stores the label string; Rust enums have no per-variant
// constructor, so label() returns the same literals.
impl Confidence {
    pub fn label(&self) -> &'static str {
        match self {
            Confidence::Certain => "Certain",
            Confidence::Firm => "Firm",
            Confidence::Tentative => "Tentative",
        }
    }
}

/// How widely a finding should be collapsed when the same weakness is seen
/// again.
///
/// This matters more than it sounds. A cookie set without HttpOnly is one
/// finding about one cookie, not one finding per URL that happens to set it,
/// so a single misconfiguration does not bury the rest of the report under
/// two hundred identical entries.
// Note: Rust has no nested enum declarations; Issue.Dedupe is module-level Dedupe.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dedupe {
    /// One finding per host. Use for site-wide configuration.
    Site,
    /// One finding per host and path. The usual choice.
    Path,
    /// One finding per host, path and parameter. Use for injection points.
    Param,
}

pub struct Issue {
    title: Option<String>,
    severity: Option<Severity>,
    confidence: Option<Confidence>,
    service: Option<HttpService>,
    path: String,
    param: Option<String>, // optional insertion-point name, may be null
    detail: String,
    background: String,
    remediation: String,
    request: Option<HttpMessage>,
    response: Option<HttpMessage>,

    // Module metadata, absent for the original hand-written checks.
    module_id: i32,
    cwe: i32,
    wasc: i32,
    tags: Vec<String>,
    references: String,
    evidence: String,
    dedupe: Dedupe,

    // Dashboard metadata, set after construction.
    // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
    time: i64,
    source: String,  // which task found it (e.g. "Live audit", "Scan 3")
    comment: String, // user-editable note
    // The payload the scanner sent to raise this finding; empty for a passive one. Added later: null in older projects.
    attack: Option<String>,
    // The custom scan check that raised this finding; null for a built-in one, and in projects saved before it was added.
    check: Option<String>,
    // Set by the user: the finding was looked at and is not real.
    false_positive: bool,

    // Every location this finding was seen at, as "path [param]" labels. A
    // site-wide finding (one SITE-deduped issue) accumulates the paths it was
    // observed on here instead of being stored once per URL, so the report is not
    // buried under hundreds of identical entries yet no affected path is lost.
    // Lazily built so a project saved before this field existed still loads.
    // Note: java.util.ArrayList → Vec; Java's per-instance synchronized monitor → std::sync::Mutex.
    locations: Mutex<Option<Vec<String>>>,

    // Every scan that found this issue, as task source labels ("Live audit",
    // "Scan 3"). The global issue set is de-duplicated, so a finding re-raised by
    // a later scan would otherwise be dropped and that scan's view would show
    // nothing of its own; instead each finding records every scan that raised it,
    // and a task's view shows the issues it found. Lazily built so a project
    // saved before this field existed still loads.
    // Note: java.util.LinkedHashSet → Vec<String> keeping insertion order (contains/add inline);
    // Java's per-instance synchronized monitor → std::sync::Mutex.
    found_by: Mutex<Option<Vec<String>>>,
}

impl Issue {
    pub fn new(
        title: Option<String>,
        severity: Option<Severity>,
        confidence: Option<Confidence>,
        service: Option<HttpService>,
        path: Option<String>,
        param: Option<String>,
        detail: Option<String>,
        background: Option<String>,
        remediation: Option<String>,
        request: Option<HttpMessage>,
        response: Option<HttpMessage>,
    ) -> Self {
        Self::new_full(
            title,
            severity,
            confidence,
            service,
            path,
            param,
            detail,
            background,
            remediation,
            request,
            response,
            -1,
            -1,
            -1,
            Some(Vec::new()),
            Some(String::new()),
            Some(String::new()),
            Some(Dedupe::Param),
        )
    }

    // Note: Java's private overloaded Issue constructor; Rust has no constructor overloading,
    // so it is the module-private associated function new_full.
    fn new_full(
        title: Option<String>,
        severity: Option<Severity>,
        confidence: Option<Confidence>,
        service: Option<HttpService>,
        path: Option<String>,
        param: Option<String>,
        detail: Option<String>,
        background: Option<String>,
        remediation: Option<String>,
        request: Option<HttpMessage>,
        response: Option<HttpMessage>,
        module_id: i32,
        cwe: i32,
        wasc: i32,
        tags: Option<Vec<String>>,
        references: Option<String>,
        evidence: Option<String>,
        dedupe: Option<Dedupe>,
    ) -> Self {
        Self {
            title,
            severity,
            confidence,
            service,
            path: path.unwrap_or_else(|| "/".to_string()),
            param,
            detail: detail.unwrap_or_default(),
            background: background.unwrap_or_default(),
            remediation: remediation.unwrap_or_default(),
            request,
            response,
            module_id,
            cwe,
            wasc,
            // Note: List.of() / List.copyOf(tags) → empty Vec / owned Vec; List.copyOf rejects
            // null elements, which Vec<String> cannot hold.
            tags: tags.unwrap_or_default(),
            references: references.unwrap_or_default(),
            evidence: evidence.unwrap_or_default(),
            dedupe: dedupe.unwrap_or(Dedupe::Param),
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
            source: String::new(),
            comment: String::new(),
            attack: None,
            check: None,
            false_positive: false,
            locations: Mutex::new(None),
            found_by: Mutex::new(None),
        }
    }

    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }
    pub fn severity(&self) -> Option<Severity> {
        self.severity
    }
    pub fn confidence(&self) -> Option<Confidence> {
        self.confidence
    }
    pub fn service(&self) -> Option<&HttpService> {
        self.service.as_ref()
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn param(&self) -> Option<&str> {
        self.param.as_deref()
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
    pub fn background(&self) -> &str {
        &self.background
    }
    pub fn remediation(&self) -> &str {
        &self.remediation
    }
    pub fn request(&self) -> Option<&HttpMessage> {
        self.request.as_ref()
    }
    pub fn response(&self) -> Option<&HttpMessage> {
        self.response.as_ref()
    }
    // Note: mutable accessors for Java's mutable HttpMessage references on Issue.
    pub fn request_mut(&mut self) -> Option<&mut HttpMessage> {
        self.request.as_mut()
    }
    pub fn response_mut(&mut self) -> Option<&mut HttpMessage> {
        self.response.as_mut()
    }

    /// The id of the module that raised this, or -1 for the built-in checks.
    pub fn module_id(&self) -> i32 {
        self.module_id
    }
    /// CWE identifier, or -1 when none applies.
    pub fn cwe(&self) -> i32 {
        self.cwe
    }
    /// WASC identifier, or -1 when none applies.
    pub fn wasc(&self) -> i32 {
        self.wasc
    }
    /// Classification tags such as an OWASP Top 10 category.
    pub fn tags(&self) -> &[String] {
        &self.tags
    }
    /// Newline-separated reference URLs.
    pub fn references(&self) -> &str {
        &self.references
    }
    /// The exact text in the message that triggered the finding.
    pub fn evidence(&self) -> &str {
        &self.evidence
    }
    pub fn dedupe_scope(&self) -> Dedupe {
        self.dedupe
    }
    pub fn time(&self) -> i64 {
        self.time
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn set_source(&mut self, s: Option<String>) {
        self.source = s.unwrap_or_default();
        if !self.source.is_empty() {
            // Note: Rust borrow rules require cloning the source before the add_found_by call.
            let s = self.source.clone();
            self.add_found_by(Some(&s));
        }
    }
    /// The name of the custom scan check that raised this finding, or null.
    pub fn check(&self) -> Option<&str> {
        self.check.as_deref()
    }
    /// The payload that was sent to raise the finding, or "" when nothing was.
    pub fn attack(&self) -> &str {
        self.attack.as_deref().unwrap_or("")
    }
    pub fn set_attack(&mut self, a: Option<String>) {
        self.attack = a;
    }
    /// Whether the user has marked the finding as not real.
    pub fn false_positive(&self) -> bool {
        self.false_positive
    }
    pub fn set_false_positive(&mut self, f: bool) {
        self.false_positive = f;
    }
    /// The severity as it is shown: "False positive" once marked so.
    // Note: Java's enum switch dereferences a null severity as an NPE; unwrap() panics on None.
    pub fn severity_label(&self) -> &'static str {
        if self.false_positive {
            "False positive"
        } else {
            self.severity.unwrap().label()
        }
    }
    pub fn comment(&self) -> &str {
        &self.comment
    }
    pub fn set_comment(&mut self, c: Option<String>) {
        self.comment = c.unwrap_or_default();
    }

    pub fn host(&self) -> &str {
        match self.service.as_ref() {
            Some(service) => service.host(),
            None => "",
        }
    }
}

// Note: Java's private static locLabel(String,String) → module-level fn; Rust has no static methods.
fn loc_label(p: Option<&str>, prm: Option<&str>) -> String {
    let path = if p.is_none() || p.unwrap().is_empty() {
        "/"
    } else {
        p.unwrap()
    };
    if prm.is_none() || prm.unwrap().is_empty() {
        path.to_string()
    } else {
        format!("{} [{}]", path, prm.unwrap())
    }
}

impl Issue {
    // Note: Java's synchronized monitor is std::sync::Mutex; unwrap() panics on a poisoned lock.
    // Java holds one reentrant monitor across ensureLocations and the copy; std's Mutex is not
    // reentrant, so each method takes its own lock.
    fn ensure_locations(&self) {
        let mut locations = self.locations.lock().unwrap();
        if locations.is_none() {
            let mut v: Vec<String> = Vec::new();
            v.push(loc_label(Some(&self.path), self.param.as_deref()));
            *locations = Some(v);
        }
    }

    /// Every affected location ("path [param]"), the primary one first.
    // Note: Java returns a defensive copy new ArrayList<>(locations); Rust clones the Vec.
    pub fn locations(&self) -> Vec<String> {
        self.ensure_locations();
        self.locations.lock().unwrap().as_ref().unwrap().clone()
    }

    /// How many distinct locations this finding has been seen at (at least one).
    pub fn location_count(&self) -> i32 {
        self.ensure_locations();
        self.locations.lock().unwrap().as_ref().unwrap().len() as i32
    }

    /// Record another affected location; returns true when it was not already known.
    pub fn add_location(&self, p: Option<&str>, prm: Option<&str>) -> bool {
        self.ensure_locations();
        let label = loc_label(p, prm);
        let mut guard = self.locations.lock().unwrap();
        let locations = guard.as_mut().unwrap();
        if locations.contains(&label) {
            return false;
        }
        locations.push(label);
        true
    }

    fn ensure_found_by(&self) {
        let mut found_by = self.found_by.lock().unwrap();
        if found_by.is_none() {
            let mut v: Vec<String> = Vec::new();
            // Note: Java guards source != null; source is non-nullable in Rust.
            if !self.source.is_empty() {
                v.push(self.source.clone());
            }
            *found_by = Some(v);
        }
    }

    /// The scans that found this issue ("Live audit", "Scan 3"), in the order seen.
    // Note: Java returns a defensive copy new LinkedHashSet<>(foundBy); Rust clones the Vec.
    pub fn found_by(&self) -> Vec<String> {
        self.ensure_found_by();
        self.found_by.lock().unwrap().as_ref().unwrap().clone()
    }

    /// Record another scan as a finder of this issue; returns true when newly recorded.
    // Note: LinkedHashSet.add → contains-check then push, keeping insertion order and the bool.
    pub fn add_found_by(&self, s: Option<&str>) -> bool {
        let Some(s) = s else { return false; };
        if s.is_empty() {
            return false;
        }
        self.ensure_found_by();
        let mut guard = self.found_by.lock().unwrap();
        let found_by = guard.as_mut().unwrap();
        if found_by.iter().any(|e| e == s) {
            return false;
        }
        found_by.push(s.to_string());
        true
    }

    /// True when the named scan found this issue.
    // Note: Java overload foundBy(String); Rust has no overloading, so this is found_by_scan.
    // Note: LinkedHashSet.contains(null) is false, as the set never holds null.
    pub fn found_by_scan(&self, s: Option<&str>) -> bool {
        self.ensure_found_by();
        let found_by = self.found_by.lock().unwrap();
        match s {
            Some(s) => found_by.as_ref().unwrap().iter().any(|e| e == s),
            None => false,
        }
    }

    /// Combined severity + confidence ordering, lower being more serious. This
    /// reproduces the twelve-entry rank table: it is deliberately not the naive
    /// severity-then-confidence sort, because a Medium/Certain finding is more
    /// actionable than a High/Tentative one.
    // Note: Java's switch on a null enum throws NPE; unwrap() panics on None.
    pub fn rank(&self) -> i32 {
        if self.false_positive {
            return 13; // looked at and dismissed: after everything that is real
        }
        match self.severity.unwrap() {
            Severity::High => match self.confidence.unwrap() {
                Confidence::Certain => 1,
                Confidence::Firm => 2,
                Confidence::Tentative => 4,
            },
            Severity::Medium => match self.confidence.unwrap() {
                Confidence::Certain => 3,
                Confidence::Firm => 5,
                Confidence::Tentative => 7,
            },
            Severity::Low => match self.confidence.unwrap() {
                Confidence::Certain => 6,
                Confidence::Firm => 8,
                Confidence::Tentative => 9,
            },
            Severity::Information => match self.confidence.unwrap() {
                Confidence::Certain => 10,
                Confidence::Firm => 11,
                Confidence::Tentative => 12,
            },
        }
    }

    /// De-duplication key, at the granularity the raising module asked for.
    /// Protocol and port are always included, so the same weakness on http and
    /// https, or on two ports of one host, stays two findings.
    pub fn dedupe_key(&self) -> String {
        let origin = match self.service.as_ref() {
            Some(service) => format!("{}://{}:{}", service.protocol(), self.host(), service.port()),
            None => String::new(),
        };
        // A check's findings are its own: they never merge with a built-in alert or another check's of the same title.
        let own = match self.check.as_deref() {
            Some(check) => format!(" #{}", check),
            None => String::new(),
        };
        // Note: Java's String concatenation uses String.valueOf, rendering a null title as "null".
        let title = self.title.as_deref().unwrap_or("null");
        match self.dedupe {
            Dedupe::Site => format!("{} {}{}", title, origin, own),
            Dedupe::Path => format!("{} {} {}{}", title, origin, self.path, own),
            Dedupe::Param => format!(
                "{} {} {} {}{}",
                title,
                origin,
                self.path,
                self.param.as_deref().unwrap_or(""),
                own
            ),
        }
    }
}

/// Short location label used as a tree leaf caption, with a count when it spans many.
// Note: Java's @Override public String toString() maps to Display.
impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loc = format!(
            "{}{}",
            self.service.as_ref().map(|s| s.url()).unwrap_or_default(),
            self.path
        );
        let base = match self.param.as_deref() {
            Some(param) => format!("{}  [{}]", loc, param),
            None => loc,
        };
        let n = self.location_count();
        if n > 1 {
            write!(f, "{}  (+{} more)", base, n - 1)
        } else {
            write!(f, "{}", base)
        }
    }
}

// ---- builder -----------------------------------------------------------

impl Issue {
    pub fn builder(title: Option<String>) -> Builder {
        Builder::new(title)
    }
}

/// Fluent construction, so a module can state only what it cares about.
/// Severity defaults to Information and confidence to Firm.
// Note: Rust has no nested class declarations; Issue.Builder is module-level Builder.
// Note: Java's fluent methods return `this`; Rust returns `self` by value so build() owns the fields.
pub struct Builder {
    title: Option<String>,
    severity: Option<Severity>,
    confidence: Option<Confidence>,
    service: Option<HttpService>,
    path: Option<String>,
    param: Option<String>,
    detail: Option<String>,
    background: Option<String>,
    remediation: Option<String>,
    request: Option<HttpMessage>,
    response: Option<HttpMessage>,
    module_id: i32,
    cwe: i32,
    wasc: i32,
    tags: Option<Vec<String>>,
    references: Option<String>,
    evidence: Option<String>,
    dedupe: Option<Dedupe>,
    check: Option<String>,
}

impl Builder {
    // Note: Java's private Builder(String) constructor; Rust has no private class constructor,
    // so it is the module-private associated function new.
    fn new(title: Option<String>) -> Builder {
        Builder {
            title,
            severity: Some(Severity::Information),
            confidence: Some(Confidence::Firm),
            service: None,
            path: None,
            param: None,
            detail: Some(String::new()),
            background: Some(String::new()),
            remediation: Some(String::new()),
            request: None,
            response: None,
            module_id: -1,
            cwe: -1,
            wasc: -1,
            tags: Some(Vec::new()),
            references: Some(String::new()),
            evidence: Some(String::new()),
            dedupe: Some(Dedupe::Path),
            check: None,
        }
    }

    pub fn severity(mut self, s: Option<Severity>) -> Self {
        self.severity = s;
        self
    }
    pub fn confidence(mut self, c: Option<Confidence>) -> Self {
        self.confidence = c;
        self
    }
    pub fn service(mut self, s: Option<HttpService>) -> Self {
        self.service = s;
        self
    }
    pub fn path(mut self, p: Option<String>) -> Self {
        self.path = p;
        self
    }
    pub fn param(mut self, p: Option<String>) -> Self {
        self.param = p;
        self
    }
    pub fn detail(mut self, s: Option<String>) -> Self {
        self.detail = s;
        self
    }
    pub fn background(mut self, s: Option<String>) -> Self {
        self.background = s;
        self
    }
    pub fn remediation(mut self, s: Option<String>) -> Self {
        self.remediation = s;
        self
    }
    pub fn request(mut self, m: Option<HttpMessage>) -> Self {
        self.request = m;
        self
    }
    pub fn response(mut self, m: Option<HttpMessage>) -> Self {
        self.response = m;
        self
    }
    pub fn module_id(mut self, id: i32) -> Self {
        self.module_id = id;
        self
    }
    pub fn cwe(mut self, id: i32) -> Self {
        self.cwe = id;
        self
    }
    pub fn wasc(mut self, id: i32) -> Self {
        self.wasc = id;
        self
    }
    // Note: Java varargs String... t → Vec<String>; t == null ? List.of() : Arrays.asList(t)
    // becomes unwrap_or_default(). List.copyOf later rejects null elements, which Vec<String> cannot hold.
    pub fn tags(mut self, t: Option<Vec<String>>) -> Self {
        self.tags = Some(t.unwrap_or_default());
        self
    }
    // Note: Java overload tags(List<String>); Rust has no overloading, so this is tags_list.
    pub fn tags_list(mut self, t: Option<Vec<String>>) -> Self {
        self.tags = t;
        self
    }
    pub fn references(mut self, s: Option<String>) -> Self {
        self.references = s;
        self
    }
    pub fn evidence(mut self, s: Option<String>) -> Self {
        self.evidence = s;
        self
    }
    /// The custom scan check that raises the finding. It is part of what makes the finding the same as another, so it is set here and not after the issue is in the set.
    pub fn check(mut self, name: Option<String>) -> Self {
        self.check = name;
        self
    }
    pub fn dedupe(mut self, d: Option<Dedupe>) -> Self {
        self.dedupe = d;
        self
    }

    /// High severity with certain confidence, the usual pair for a proven finding.
    pub fn high(self) -> Self {
        self.severity(Some(Severity::High))
    }
    pub fn medium(self) -> Self {
        self.severity(Some(Severity::Medium))
    }
    pub fn low(self) -> Self {
        self.severity(Some(Severity::Low))
    }
    pub fn info(self) -> Self {
        self.severity(Some(Severity::Information))
    }
    pub fn certain(self) -> Self {
        self.confidence(Some(Confidence::Certain))
    }
    pub fn firm(self) -> Self {
        self.confidence(Some(Confidence::Firm))
    }
    pub fn tentative(self) -> Self {
        self.confidence(Some(Confidence::Tentative))
    }

    pub fn build(self) -> Issue {
        let mut i = Issue::new_full(
            self.title,
            self.severity,
            self.confidence,
            self.service,
            self.path,
            self.param,
            self.detail,
            self.background,
            self.remediation,
            self.request,
            self.response,
            self.module_id,
            self.cwe,
            self.wasc,
            self.tags,
            self.references,
            self.evidence,
            self.dedupe,
        );
        i.check = self.check;
        i
    }
}
