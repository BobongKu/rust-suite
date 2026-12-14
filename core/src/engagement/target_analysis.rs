//! The Analyse target engagement tool's arithmetic: how many distinct URLs a
//! part of the site has, which take parameters (dynamic) and which do not
//! (static), and every parameter with the URLs it appears on. It is a measure
//! of how much attack surface there is to test.

use crate::core::log_entry::LogEntry;
use crate::core::param::Type;

/// One distinct URL (method, host and path) with the parameters seen on it.
pub struct Url {
    pub method: String,
    pub url: String,
    // Note: Java's LinkedHashSet<String>; a Vec keeps insertion order and dedupes on add.
    pub parameters: Vec<String>,
}

impl Url {
    // Note: Java's package-private Url(String, String) constructor.
    pub(crate) fn new(method: String, url: String) -> Url {
        Url {
            method,
            url,
            parameters: Vec::new(),
        }
    }

    pub fn dynamic(&self) -> bool {
        !self.parameters.is_empty()
    }
}

/// One distinct parameter name with every URL it was seen on.
pub struct Parameter {
    pub name: String,
    // Note: Java's LinkedHashSet<String>; a Vec keeps insertion order and dedupes on add.
    pub types: Vec<String>,
    // Note: Java's LinkedHashSet<String>; a Vec keeps insertion order and dedupes on add.
    pub urls: Vec<String>,
}

impl Parameter {
    // Note: Java's package-private Parameter(String) constructor.
    pub(crate) fn new(name: String) -> Parameter {
        Parameter {
            name,
            types: Vec::new(),
            urls: Vec::new(),
        }
    }
}

pub struct TargetAnalysis {
    // Note: Java's LinkedHashMap<String, Url> has no std equivalent; a Vec of key/value
    // pairs keeps the insertion order values() iterates, and find-then-push is computeIfAbsent.
    urls: Vec<(String, Url)>,
    // Note: Java's LinkedHashMap<String, Parameter>; the same key/value Vec applies.
    parameters: Vec<(String, Parameter)>,
}

impl TargetAnalysis {
    // Note: Java's implicit public no-arg constructor.
    pub fn new() -> TargetAnalysis {
        TargetAnalysis {
            urls: Vec::new(),
            parameters: Vec::new(),
        }
    }

    pub fn of(entries: &[LogEntry]) -> TargetAnalysis {
        let mut a = TargetAnalysis::new();
        for e in entries {
            a.add(e);
        }
        a
    }

    fn add(&mut self, e: &LogEntry) {
        let request = match e.request() {
            None => return,
            Some(request) => request,
        };
        let path = request.path();
        // Note: Java's `path == null` cannot occur here; HttpMessage.path() yields "" for a
        // missing target, which isEmpty() already covers.
        let path = if path.is_empty() {
            "/".to_string()
        } else {
            path
        };
        let url = format!("{}{}", e.service().url(), path);
        let method = request.method();
        let key = format!("{} {}", method, url);
        // Note: urls.computeIfAbsent(method + " " + url, k -> new Url(method, url)).
        let ui = match self.urls.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                self.urls.push((key, Url::new(method, url.clone())));
                self.urls.len() - 1
            }
        };
        for p in request.parameters() {
            // Cookies ride on every request to a site, so counting them would
            // make every URL look dynamic.
            if *p.r#type() == Type::Cookie || *p.r#type() == Type::Header {
                continue;
            }
            let name = p.name().to_string();
            if !self.urls[ui].1.parameters.contains(&name) {
                self.urls[ui].1.parameters.push(name.clone());
            }
            // Note: parameters.computeIfAbsent(p.name(), Parameter::new).
            let pi = match self.parameters.iter().position(|(k, _)| *k == name) {
                Some(i) => i,
                None => {
                    self.parameters
                        .push((name.clone(), Parameter::new(name.clone())));
                    self.parameters.len() - 1
                }
            };
            let label = p.type_label().to_string();
            if !self.parameters[pi].1.types.contains(&label) {
                self.parameters[pi].1.types.push(label);
            }
            if !self.parameters[pi].1.urls.contains(&url) {
                self.parameters[pi].1.urls.push(url.clone());
            }
        }
    }

    pub fn dynamic_urls(&self) -> Vec<&Url> {
        let mut out: Vec<&Url> = Vec::new();
        for (_, u) in &self.urls {
            if u.dynamic() {
                out.push(u);
            }
        }
        out
    }

    pub fn static_urls(&self) -> Vec<&Url> {
        let mut out: Vec<&Url> = Vec::new();
        for (_, u) in &self.urls {
            if !u.dynamic() {
                out.push(u);
            }
        }
        out
    }

    pub fn parameters(&self) -> Vec<&Parameter> {
        self.parameters.iter().map(|(_, p)| p).collect()
    }

    pub fn url_count(&self) -> i32 {
        self.urls.len() as i32
    }

    /// The total number of parameters across the dynamic URLs.
    pub fn parameter_instances(&self) -> i32 {
        let mut n = 0;
        for (_, u) in &self.urls {
            n += u.parameters.len() as i32;
        }
        n
    }
}
