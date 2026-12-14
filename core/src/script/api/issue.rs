//! A finding a scan check returns. Immutable: each `with`-style method
//! gives a changed copy. Only a title and a severity are needed; the rest has
//! a sensible default.

/// How serious the finding is, most serious first.
// Note: Rust has no nested enum declarations; Issue.Severity is module-level Severity.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
    Low,
    Information,
}

/// How sure the check is that the finding is real.
// Note: Rust has no nested enum declarations; Issue.Confidence is module-level Confidence.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Certain,
    Firm,
    Tentative,
}

/// How widely the same finding is collapsed: once per site, per path, or per path and parameter.
// Note: Rust has no nested enum declarations; Issue.Dedupe is module-level Dedupe.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dedupe {
    Site,
    Path,
    Param,
}

// Note: Rhai stores custom values in cloneable Dynamic objects; cloning this immutable value
// has the same result as the copies made by its with-style methods.
#[derive(Clone)]
pub struct Issue {
    title: String,
    detail: String,
    remediation: String,
    evidence: String,
    param: Option<String>, // optional insertion-point name, may be null
    severity: Severity,
    confidence: Confidence,
    dedupe: Dedupe,
}

impl Issue {
    // Note: Java's private Issue(...) constructor; Rust has no constructor access modifiers,
    // so it is the module-private associated function new.
    // Note: Java stores the three non-null prose fields as given; Rust takes owned Strings, and
    // the nullable param is Option<String>.
    fn new(
        title: String,
        severity: Severity,
        confidence: Confidence,
        dedupe: Dedupe,
        detail: String,
        remediation: String,
        evidence: String,
        param: Option<String>,
    ) -> Self {
        Issue {
            title,
            severity,
            confidence,
            dedupe,
            detail,
            remediation,
            evidence,
            param,
        }
    }

    /// A finding with this title and severity, FIRM and deduplicated per path until changed.
    // Note: Java's unchecked IllegalArgumentException("an issue needs a title") is a panic
    // with the same message; the null check survives because the title is Option<String>.
    // Note: Java's unchecked IllegalArgumentException("an issue needs a severity") is a panic
    // with the same message.
    pub fn of(title: Option<String>, severity: Option<Severity>) -> Issue {
        if title.is_none() || java_is_blank(title.as_deref().unwrap()) {
            panic!("an issue needs a title");
        }
        if severity.is_none() {
            panic!("an issue needs a severity");
        }
        Issue::new(
            java_strip(title.as_deref().unwrap()).to_string(),
            severity.unwrap(),
            Confidence::Firm,
            Dedupe::Path,
            String::new(),
            String::new(),
            String::new(),
            None,
        )
    }

    // Note: Rust has no overloading, so Java's with-style confidence(Confidence), which returns
    // a changed copy, is with_confidence to leave the accessor's Java name free.
    pub fn with_confidence(&self, c: Option<Confidence>) -> Issue {
        Issue::new(
            self.title.clone(),
            self.severity,
            c.unwrap_or(self.confidence),
            self.dedupe,
            self.detail.clone(),
            self.remediation.clone(),
            self.evidence.clone(),
            self.param.clone(),
        )
    }
    // Note: Rust has no overloading, so Java's with-style dedupe(Dedupe) is with_dedupe.
    pub fn with_dedupe(&self, d: Option<Dedupe>) -> Issue {
        Issue::new(
            self.title.clone(),
            self.severity,
            self.confidence,
            d.unwrap_or(self.dedupe),
            self.detail.clone(),
            self.remediation.clone(),
            self.evidence.clone(),
            self.param.clone(),
        )
    }
    // Note: Rust has no overloading, so Java's with-style detail(String) is with_detail.
    pub fn with_detail(&self, s: Option<String>) -> Issue {
        Issue::new(
            self.title.clone(),
            self.severity,
            self.confidence,
            self.dedupe,
            s.unwrap_or_default(),
            self.remediation.clone(),
            self.evidence.clone(),
            self.param.clone(),
        )
    }
    // Note: Rust has no overloading, so Java's with-style remediation(String) is with_remediation.
    pub fn with_remediation(&self, s: Option<String>) -> Issue {
        Issue::new(
            self.title.clone(),
            self.severity,
            self.confidence,
            self.dedupe,
            self.detail.clone(),
            s.unwrap_or_default(),
            self.evidence.clone(),
            self.param.clone(),
        )
    }
    // Note: Rust has no overloading, so Java's with-style evidence(String) is with_evidence.
    pub fn with_evidence(&self, s: Option<String>) -> Issue {
        Issue::new(
            self.title.clone(),
            self.severity,
            self.confidence,
            self.dedupe,
            self.detail.clone(),
            self.remediation.clone(),
            s.unwrap_or_default(),
            self.param.clone(),
        )
    }
    // Note: Rust has no overloading, so Java's with-style param(String) is with_param.
    pub fn with_param(&self, s: Option<String>) -> Issue {
        Issue::new(
            self.title.clone(),
            self.severity,
            self.confidence,
            self.dedupe,
            self.detail.clone(),
            self.remediation.clone(),
            self.evidence.clone(),
            s,
        )
    }

    pub fn title(&self) -> &str {
        &self.title
    }
    pub fn severity(&self) -> Severity {
        self.severity
    }
    pub fn confidence(&self) -> Confidence {
        self.confidence
    }
    pub fn dedupe(&self) -> Dedupe {
        self.dedupe
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
    pub fn remediation(&self) -> &str {
        &self.remediation
    }
    pub fn evidence(&self) -> &str {
        &self.evidence
    }
    /// The name of the insertion point the finding is about, or null.
    pub fn param(&self) -> Option<&str> {
        self.param.as_deref()
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode
// White_Space; mirror it for exact isBlank/strip parity.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL,
// NBSP, FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.strip removes leading/trailing Character.isWhitespace code points;
// Rust trim() uses White_Space instead.
fn java_strip(s: &str) -> &str {
    s.trim_matches(java_is_whitespace)
}
