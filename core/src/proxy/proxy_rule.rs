use std::cmp::Ordering;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::scope::Scope;

pub const REQUEST_ITEMS: [&str; 12] = [
    "domain name",
    "ip address",
    "protocol",
    "HTTP method",
    "URL",
    "file extension",
    "request",
    "cookie",
    "any header",
    "body",
    "param name",
    "param value",
];

pub const RESPONSE_ITEMS: [&str; 15] = [
    "domain name",
    "ip address",
    "protocol",
    "HTTP method",
    "URL",
    "file extension",
    "request",
    "cookie",
    "any header",
    "body",
    "param name",
    "param value",
    "response code",
    "content type",
    "page title",
];

/// One row of an interception rule chain.
// Note: Java's serialVersionUID has no Rust counterpart; Java serialization is not ported.
pub struct ProxyRule {
    pub enabled: bool,
    /// and | or
    pub boolean_op: String,
    pub match_item: String,
    pub relationship: String,
    pub condition: String,
}

impl ProxyRule {
    pub fn new() -> Self {
        ProxyRule {
            enabled: true,
            boolean_op: "or".to_string(),
            match_item: "URL".to_string(),
            relationship: "matches".to_string(),
            condition: String::new(),
        }
    }

    // Note: Java overloads the constructor; Rust has no overloading, so
    // ProxyRule(boolean, String, String, String, String) has its own name.
    pub fn of(enabled: bool, op: &str, item: &str, rel: &str, cond: &str) -> Self {
        ProxyRule {
            enabled,
            boolean_op: op.to_string(),
            match_item: item.to_string(),
            relationship: rel.to_string(),
            condition: cond.to_string(),
        }
    }

    pub fn relationships_for(item: &str, response: bool) -> Vec<String> {
        let v: &[&str] = match item {
            "ip address" => &["is in range", "is not in range"],
            "protocol" => &["is http", "is https"],
            "URL" => &["matches", "does not match", "is in target scope"],
            "request" => {
                if response {
                    &[
                        "contains parameters",
                        "does not contain parameters",
                        "was intercepted",
                        "was not intercepted",
                        "was modified",
                        "was not modified",
                    ]
                } else {
                    &["contains parameters", "does not contain parameters"]
                }
            }
            "cookie" | "any header" => {
                if response {
                    &[
                        "in request matches",
                        "in request does not match",
                        "in response matches",
                        "in response does not match",
                    ]
                } else {
                    &["matches", "does not match"]
                }
            }
            "body" => {
                if response {
                    &[
                        "of request matches",
                        "of request does not match",
                        "of response matches",
                        "of response does not match",
                    ]
                } else {
                    &["matches", "does not match"]
                }
            }
            _ => &["matches", "does not match"],
        };
        v.iter().map(|s| s.to_string()).collect()
    }

    pub fn takes_condition(item: &str) -> bool {
        "protocol" != item && "request" != item
    }

    /// Evaluate this single rule.
    // Note: Java's nullable arguments are Options here; a Rust reference cannot be null.
    pub fn test(
        &self,
        svc: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
        remote_ip: Option<&str>,
        was_intercepted: bool,
        was_modified: bool,
        scope: Option<&Scope>,
    ) -> bool {
        let negate = self.relationship.contains("does not")
            || self.relationship.starts_with("is not")
            || self.relationship.starts_with("was not");
        let result = self.evaluate(
            svc,
            request,
            response,
            remote_ip,
            was_intercepted,
            was_modified,
            scope,
        );
        negate != result
    }

    fn evaluate(
        &self,
        svc: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
        remote_ip: Option<&str>,
        was_intercepted: bool,
        was_modified: bool,
        scope: Option<&Scope>,
    ) -> bool {
        match self.match_item.as_str() {
            "domain name" => self.rx(svc.map(|s| s.host()).unwrap_or("")),
            "ip address" => Self::ip_in_range(remote_ip, &self.condition),
            "protocol" => match svc {
                Some(s) => s.secure() == self.relationship.ends_with("https"),
                None => false,
            },
            "HTTP method" => self.rx(&request.map(|r| r.method()).unwrap_or_default()),
            "URL" => {
                if "is in target scope" == self.relationship {
                    let (Some(scope), Some(request)) = (scope, request) else {
                        return false;
                    };
                    let path = request.path();
                    return scope.is_in_scope(svc, Some(path.as_str()));
                }
                self.rx(&request.map(|r| r.request_target()).unwrap_or_default())
            }
            "file extension" => self.rx(&request.map(|r| r.file_extension()).unwrap_or_default()),
            "request" => {
                if self.relationship.starts_with("was intercepted")
                    || self.relationship.starts_with("was not intercepted")
                {
                    return was_intercepted;
                }
                if self.relationship.starts_with("was modified")
                    || self.relationship.starts_with("was not modified")
                {
                    return was_modified;
                }
                request.is_some_and(|r| r.has_parameters())
            }
            "cookie" => {
                let m = if self.relationship.starts_with("in response") {
                    response
                } else {
                    request
                };
                let Some(m) = m else {
                    return false;
                };
                let h = if self.relationship.starts_with("in response") {
                    Self::join_headers(m, "set-cookie")
                } else {
                    // Note: String.valueOf(null) is "null"; HttpMessage::header returns
                    // None for an absent header.
                    m.header("Cookie").unwrap_or_else(|| "null".to_string())
                };
                self.rx(&h)
            }
            "any header" => {
                let m = if self.relationship.starts_with("in response") {
                    response
                } else {
                    request
                };
                let Some(m) = m else {
                    return false;
                };
                self.rx(&m.header_lines().join("\n"))
            }
            "body" => {
                let m = if self.relationship.starts_with("of response") {
                    response
                } else {
                    request
                };
                m.is_some_and(|m| self.rx(&m.body_text()))
            }
            "param name" => {
                let Some(request) = request else {
                    return false;
                };
                request.parameters().iter().any(|p| self.rx(p.name()))
            }
            "param value" => {
                let Some(request) = request else {
                    return false;
                };
                request.parameters().iter().any(|p| self.rx(p.value()))
            }
            "response code" => response.is_some_and(|r| self.rx(&r.status_code().to_string())),
            "content type" => response.is_some_and(|r| self.rx(&r.content_type())),
            "page title" => response.is_some_and(|r| self.rx(&r.html_title())),
            _ => false,
        }
    }

    fn join_headers(m: &HttpMessage, lower: &str) -> String {
        let mut sb = String::new();
        for l in m.header_lines() {
            if l.to_lowercase().starts_with(lower) {
                sb.push_str(&l);
                sb.push('\n');
            }
        }
        sb
    }

    fn rx(&self, value: &str) -> bool {
        // Note: Java's `condition == null` cannot occur for a non-nullable Rust String;
        // is_blank covers Java's null-or-blank check.
        if java_is_blank(&self.condition) {
            return true;
        }
        // Note: Java compiles with Pattern.CASE_INSENSITIVE (US-ASCII folding and ASCII
        // \w \d \s \b) and calls find(); the regex crate gives that with (?i-u). A lookahead,
        // lookbehind or backreference that Pattern accepts but that crate rejects is compiled
        // with fancy_regex, which cannot disable Unicode and so folds Unicode-wide. A condition
        // neither engine takes falls back to a case-insensitive literal contains, exactly as
        // Java's catch (Exception) does.
        if let Ok(re) = Regex::new(&format!("(?i-u){}", self.condition)) {
            return re.is_match(value);
        }
        if let Ok(re) = FancyRegex::new(&format!("(?i){}", self.condition)) {
            // Note: a runtime backtracking error is Java's uncaught StackOverflowError,
            // which has no Rust counterpart; it counts as no match, as MatchReplaceRule does.
            return re.is_match(value).unwrap_or(false);
        }
        value
            .to_lowercase()
            .contains(&self.condition.to_lowercase())
    }

    fn ip_in_range(ip: Option<&str>, range: &str) -> bool {
        let Some(ip) = ip else {
            return false;
        };
        // Note: Java's `range == null` cannot occur for a non-nullable Rust String.
        if java_is_blank(ip) || java_is_blank(range) {
            return false;
        }
        if range.contains('-') {
            let mut parts = range.splitn(2, '-');
            let first = java_trim(parts.next().unwrap_or(""));
            let second = java_trim(parts.next().unwrap_or(""));
            return Self::cmp_ip(ip, first) >= 0 && Self::cmp_ip(ip, second) <= 0;
        }
        ip.starts_with(java_trim(range))
    }

    fn cmp_ip(a: &str, b: &str) -> i32 {
        let x: Vec<&str> = a.split('.').collect();
        let y: Vec<&str> = b.split('.').collect();
        for i in 0..x.len().min(y.len()) {
            // Note: Integer.parseInt's Unicode decimal digits are not accepted by
            // i32::from_str; a part it rejects returns 0, as Java's catch (Exception) does.
            let (Ok(xi), Ok(yi)) = (x[i].parse::<i32>(), y[i].parse::<i32>()) else {
                return 0;
            };
            let c = match xi.cmp(&yi) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            if c != 0 {
                return c;
            }
        }
        0
    }

    /// Apply a whole chain, honouring each row's and/or operator.
    pub fn evaluate_chain(
        rules: &[ProxyRule],
        svc: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
        remote_ip: Option<&str>,
        was_intercepted: bool,
        was_modified: bool,
        scope: Option<&Scope>,
    ) -> bool {
        let mut acc: Option<bool> = None;
        for r in rules {
            if !r.enabled {
                continue;
            }
            let v = r.test(
                svc,
                request,
                response,
                remote_ip,
                was_intercepted,
                was_modified,
                scope,
            );
            match acc {
                None => acc = Some(v),
                // Note: booleanOp is "and" or "or"; ASCII case folding is exact for Java's
                // equalsIgnoreCase on those three letters.
                Some(a) => {
                    if r.boolean_op.eq_ignore_ascii_case("and") {
                        acc = Some(a && v);
                    } else {
                        acc = Some(a || v);
                    }
                }
            }
        }
        acc.unwrap_or(false)
    }
}

// Note: Java's String.isBlank() trims Character.isWhitespace code points; char::is_whitespace
// is the close but different Unicode White_Space set, so the Java set is spelled out.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}
