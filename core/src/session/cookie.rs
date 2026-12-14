//! One cookie in the suite-wide jar, with the scope needed to decide where it applies.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::http_service::HttpService;

// Note: Clone carries Java's shallow List copy from CookieJar.all(); the jar keeps ownership.
// Serialize/Deserialize replace Java Serializable at SessionManager.State's project boundary.
#[derive(Clone, Serialize, Deserialize)]
pub struct Cookie {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    pub name: String,
    pub value: String,
    pub domain: String, // empty = matches any host
    pub host_only: bool, // no Domain attribute: the host that set it alone, not its subdomains
    pub path: String,
    pub secure: bool,
    pub expires: i64, // epoch ms; 0 = session cookie (never expires in-memory)
}

impl Cookie {
    pub fn new() -> Self {
        Self {
            name: String::new(),
            value: String::new(),
            domain: String::new(),
            host_only: false,
            path: "/".to_string(),
            secure: false,
            expires: 0,
        }
    }

    // Note: Java overloads the constructor; Rust has no overloading, so the six-argument
    // form is of(). The Java strings are nullable, so they arrive as Option<&str>; a null name,
    // value or domain maps to "" and a null or empty path maps to "/", exactly as before.
    pub fn of(
        name: Option<&str>,
        value: Option<&str>,
        domain: Option<&str>,
        path: Option<&str>,
        secure: bool,
        expires: i64,
    ) -> Self {
        Self {
            name: name.unwrap_or("").to_string(),
            value: value.unwrap_or("").to_string(),
            domain: domain.unwrap_or("").to_string(),
            host_only: false,
            path: match path {
                None => "/".to_string(),
                Some(p) if p.is_empty() => "/".to_string(),
                Some(p) => p.to_string(),
            },
            secure,
            expires,
        }
    }

    // Note: Java's nullable reqPath is Option<&str>; null is handled in path_matches.
    pub fn matches(&self, svc: &HttpService, req_path: Option<&str>) -> bool {
        if self.secure && !svc.secure() {
            return false;
        }
        // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
        if self.expires > 0
            && self.expires
                < SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64
        {
            return false;
        }
        self.domain_matches(svc.host()) && self.path_matches(req_path)
    }

    // Note: Java's host == null ? "" : ... is unreachable here because the HttpService
    // port keeps the host non-nullable (a null host is stored as "").
    // Note: Locale.ROOT lowercasing → to_lowercase(), the locale-independent Unicode mapping.
    fn domain_matches(&self, host: &str) -> bool {
        if self.domain.is_empty() {
            return true;
        }
        let d = self.domain.strip_prefix('.').unwrap_or(&self.domain);
        let d = d.to_lowercase();
        let host = host.to_lowercase();
        if self.host_only {
            return host == d;
        }
        host == d || host.ends_with(&format!(".{}", d))
    }

    fn path_matches(&self, p: Option<&str>) -> bool {
        if self.path == "/" {
            return true;
        }
        let p = match p {
            Some(p) if !p.is_empty() => p,
            _ => "/",
        };
        if p == self.path {
            return true;
        }
        let with_slash;
        let prefix = if self.path.ends_with('/') {
            self.path.as_str()
        } else {
            with_slash = format!("{}/", self.path);
            &with_slash
        };
        p.starts_with(prefix)
    }

    /// Identity for the jar: a cookie is replaced by a later one of the same name/domain/path.
    pub fn key(&self) -> String {
        // Note: Locale.ROOT lowercasing → to_lowercase(), the locale-independent Unicode mapping.
        format!("{}\0{}\0{}", self.name, self.domain.to_lowercase(), self.path)
    }
}

impl fmt::Display for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.value)
    }
}
