//! The extension store catalogue. Open Suite runs on the ZAP engine, so the
//! add-ons it can use are ZAP's: the catalogue lists the engine's marketplace
//! add-ons by their real identifiers. A user or a packager can extend or replace
//! the list with `~/.opensuite/extensions-catalogue.txt`, one entry per
//! block, `key: value` lines, blank line between entries. Recognised keys:
//! id, name, authors, description, version, updated, rating (0-5), popularity
//! (0-100), source, impact, features (| separated), usage (| separated), note.
//!
//! Nothing here is invented: fields a source does not provide are left empty
//! and the store simply does not show them.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;

/// One store entry. Optional fields are empty strings, lists are empty.
pub struct Entry {
    pub id: String,
    pub name: String,
    pub authors: String,
    pub description: String,
    pub version: String,
    pub updated: String,
    pub rating: f64,
    pub popularity: i32,
    pub source: String,
    pub impact: String,
    pub features: Vec<String>,
    pub usage: Vec<String>,
    pub note: String,
}

impl Entry {
    pub fn page(&self) -> String {
        let known = pages().get(self.id.as_str());
        match known {
            Some(known) => (*known).to_string(),
            None => format!(
                "https://www.zaproxy.org/docs/desktop/addons/{}/",
                self.id.replace('_', "-")
            ),
        }
    }
}

const TEAM: &str = "ZAP Dev Team";
const SRC: &str = "https://github.com/zaproxy/zap-extensions";

// Note: Java's static Map.ofEntries initializer becomes a OnceLock-guarded HashMap (std only);
// Java initializes PAGES inline at class load, Rust needs an accessor.
static PAGES: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();

fn pages() -> &'static HashMap<&'static str, &'static str> {
    PAGES.get_or_init(|| {
        HashMap::from([
            (
                "accessControl",
                "https://www.zaproxy.org/docs/desktop/addons/access-control-testing/",
            ),
            (
                "ascanrules",
                "https://www.zaproxy.org/docs/desktop/addons/active-scan-rules/",
            ),
            (
                "ascanrulesAlpha",
                "https://www.zaproxy.org/docs/desktop/addons/active-scan-rules-alpha/",
            ),
            (
                "ascanrulesBeta",
                "https://www.zaproxy.org/docs/desktop/addons/active-scan-rules-beta/",
            ),
            (
                "attacksurfacedetector",
                "https://github.com/secdec/attack-surface-detector-zap/wiki",
            ),
            (
                "authhelper",
                "https://www.zaproxy.org/docs/desktop/addons/authentication-helper/",
            ),
            (
                "automation",
                "https://www.zaproxy.org/docs/desktop/addons/automation-framework/",
            ),
            (
                "bugtracker",
                "https://www.zaproxy.org/docs/desktop/addons/bug-tracker/",
            ),
            (
                "callhome",
                "https://www.zaproxy.org/docs/desktop/addons/call-home/",
            ),
            (
                "custompayloads",
                "https://www.zaproxy.org/docs/desktop/addons/custom-payloads/",
            ),
            (
                "directorylistv2_3",
                "https://www.zaproxy.org/docs/desktop/addons/directory-list-v2.3/",
            ),
            (
                "domxss",
                "https://www.zaproxy.org/docs/desktop/addons/dom-xss-active-scan-rule/",
            ),
            (
                "encoder",
                "https://www.zaproxy.org/docs/desktop/addons/encode-decode-hash/",
            ),
            (
                "evalvillain",
                "https://www.zaproxy.org/docs/desktop/addons/eval-villain/",
            ),
            (
                "exim",
                "https://www.zaproxy.org/docs/desktop/addons/import-export/",
            ),
            (
                "fileupload",
                "https://www.zaproxy.org/blog/2021-08-20-zap-fileupload-addon/",
            ),
            (
                "formhandler",
                "https://www.zaproxy.org/docs/desktop/addons/value-generator/",
            ),
            (
                "fuzz",
                "https://www.zaproxy.org/docs/desktop/addons/fuzzer/",
            ),
            (
                "graphql",
                "https://www.zaproxy.org/docs/desktop/addons/graphql-support/",
            ),
            (
                "imagelocationscanner",
                "https://www.zaproxy.org/docs/desktop/addons/image-location-and-privacy-scanner/",
            ),
            (
                "invoke",
                "https://www.zaproxy.org/docs/desktop/addons/invoke-applications/",
            ),
            (
                "jwt",
                "https://github.com/SasanLabs/owasp-zap-jwt-addon/",
            ),
            (
                "openapi",
                "https://www.zaproxy.org/docs/desktop/addons/openapi-support/",
            ),
            (
                "postman",
                "https://www.zaproxy.org/docs/desktop/addons/postman-support/",
            ),
            (
                "pscanrules",
                "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/",
            ),
            (
                "pscanrulesAlpha",
                "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules-alpha/",
            ),
            (
                "pscanrulesBeta",
                "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules-beta/",
            ),
            (
                "quickstart",
                "https://www.zaproxy.org/docs/desktop/addons/quick-start/",
            ),
            (
                "regextester",
                "https://www.zaproxy.org/docs/desktop/addons/regular-expression-tester/",
            ),
            (
                "reports",
                "https://www.zaproxy.org/docs/desktop/addons/report-generation/",
            ),
            (
                "retire",
                "https://www.zaproxy.org/docs/desktop/addons/retire.js/",
            ),
            (
                "scripts",
                "https://www.zaproxy.org/docs/desktop/addons/script-console/",
            ),
            (
                "sequence",
                "https://www.zaproxy.org/docs/desktop/addons/sequence-scanner/",
            ),
            (
                "soap",
                "https://www.zaproxy.org/docs/desktop/addons/soap-support/",
            ),
            (
                "spiderAjax",
                "https://www.zaproxy.org/docs/desktop/addons/ajax-spider/",
            ),
            (
                "sse",
                "https://www.zaproxy.org/docs/desktop/addons/server-sent-events/",
            ),
            (
                "svndigger",
                "https://www.zaproxy.org/docs/desktop/addons/svn-digger-files/",
            ),
            (
                "tips",
                "https://www.zaproxy.org/docs/desktop/addons/tips-and-tricks/",
            ),
            (
                "tokengen",
                "https://www.zaproxy.org/docs/desktop/addons/token-generator/",
            ),
            (
                "wappalyzer",
                "https://www.zaproxy.org/docs/desktop/addons/technology-detection/",
            ),
            (
                "websocket",
                "https://www.zaproxy.org/docs/desktop/addons/websockets/",
            ),
        ])
    })
}

// Note: Java overloads e(id, name, desc, authors, source) and e(id, name, desc); Rust has no
// overloading, so the five-argument form has its own name.
/// An add-on made outside the zap-extensions repository, by its own authors.
fn e_with_authors_source(
    id: &str,
    name: &str,
    desc: &str,
    authors: &str,
    source: &str,
) -> Entry {
    Entry {
        id: id.to_string(),
        name: name.to_string(),
        authors: authors.to_string(),
        description: desc.to_string(),
        version: String::new(),
        updated: String::new(),
        rating: 0.0,
        popularity: 0,
        source: source.to_string(),
        impact: String::new(),
        features: Vec::new(),
        usage: Vec::new(),
        note: String::new(),
    }
}

fn e(id: &str, name: &str, desc: &str) -> Entry {
    Entry {
        id: id.to_string(),
        name: name.to_string(),
        authors: TEAM.to_string(),
        description: desc.to_string(),
        version: String::new(),
        updated: String::new(),
        rating: 0.0,
        popularity: 0,
        source: SRC.to_string(),
        impact: String::new(),
        features: Vec::new(),
        usage: Vec::new(),
        note: String::new(),
    }
}

/// The built-in list: the engine's marketplace add-ons, by their real names.
pub fn built_in() -> Vec<Entry> {
    vec![
        e("ascanrules", "Active scanner rules", "The release-quality active scan rules: injection, path traversal, remote file inclusion, command injection, server-side include, XSS and more."),
        e("pscanrules", "Passive scanner rules", "The release-quality passive scan rules that inspect requests and responses without sending additional requests."),
        e("ascanrulesBeta", "Active scanner rules (beta)", "Active scan rules that are complete but still being evaluated for release quality."),
        e("pscanrulesBeta", "Passive scanner rules (beta)", "Passive scan rules that are complete but still being evaluated for release quality."),
        e("ascanrulesAlpha", "Active scanner rules (alpha)", "Experimental active scan rules."),
        e("pscanrulesAlpha", "Passive scanner rules (alpha)", "Experimental passive scan rules."),
        e("domxss", "DOM XSS active scan rule", "Finds DOM-based cross-site scripting by driving a real browser against the target."),
        e("openapi", "OpenAPI support", "Imports OpenAPI (Swagger) definitions so the endpoints they describe can be crawled and scanned."),
        e("soap", "SOAP support", "Imports WSDL definitions and enables the scanner to test SOAP endpoints."),
        e("graphql", "GraphQL support", "Imports GraphQL schemas and generates queries, mutations and subscriptions for scanning."),
        e("postman", "Postman support", "Imports Postman collections as scan targets."),
        e("retire", "Retire.js", "Flags client-side JavaScript libraries with known vulnerabilities."),
        e("wappalyzer", "Technology detection", "Identifies the technologies a site is built with, from response fingerprints."),
        e("fuzz", "Fuzzer", "Sends many variations of a request with payloads from built-in or custom lists."),
        e("websocket", "WebSockets", "Intercepts, views and fuzzes WebSocket traffic."),
        e("spiderAjax", "AJAX spider", "Crawls JavaScript applications with a real browser."),
        e("replacer", "Replacer", "Match-and-replace rules applied to requests and responses as they pass through."),
        e("scripts", "Script console", "Runs user scripts at defined points: proxy, active/passive scan, authentication, and more."),
        e("zest", "Zest", "Records and replays scripted sequences of requests, with assertions."),
        e("accessControl", "Access control testing", "Tests which users can access which resources and reports access control weaknesses."),
        e("authhelper", "Authentication helper", "Detects and configures authentication automatically for common login flows."),
        e("sequence", "Sequence", "Scans multi-step sequences of requests as a unit."),
        e("exim", "Import/Export", "Imports and exports messages and sessions in several formats, including HAR."),
        e("reports", "Report generation", "Generates HTML, Markdown, JSON, XML and PDF reports of findings."),
        e("automation", "Automation framework", "Runs end-to-end scans from a YAML plan, for CI pipelines."),
        e("encoder", "Encoder", "Encodes, decodes and hashes text in many formats."),
        e_with_authors_source("jwt", "JWT support", "Finds and tests JSON Web Tokens for weaknesses.", "KSASAN", "https://github.com/SasanLabs/owasp-zap-jwt-addon"),
        e("evalvillain", "Eval Villain", "Hooks sinks in the browser to surface DOM XSS at run time."),
        e_with_authors_source("fileupload", "File upload", "Tests file upload functionality for unsafe handling.", "KSASAN", "https://github.com/SasanLabs/owasp-zap-fileupload-addon"),
        e("custompayloads", "Custom payloads", "Adds custom payloads to the scan rules that support them."),
        e("formhandler", "Form handler", "Supplies values for form fields encountered by the crawler."),
        e("imagelocationscanner", "Image location and privacy scanner", "Finds location and privacy metadata in images."),
        e_with_authors_source("attacksurfacedetector", "Attack surface detector", "Discovers endpoints and parameters from application source code.", "Secure Decisions (Matthew DeLetto)", "https://github.com/secdec/attack-surface-detector-zap"),
        e("directorylistv2_3", "Directory list v2.3", "Word lists for forced browsing and content discovery."),
        e("svndigger", "SVN Digger files", "Word lists harvested from open-source repositories for content discovery."),
        e("tokengen", "Token generator", "Collects and analyses session tokens for randomness."),
        e("diff", "Diff", "Compares two requests or responses."),
        e("highlighter", "Highlighter", "Highlights specified strings in requests and responses."),
        e("regextester", "Regular expression tester", "Tests regular expressions against sample text."),
        e("requester", "Requester", "Edits and resends individual requests."),
        e("reveal", "Reveal", "Shows hidden form fields and enables disabled ones in the browser."),
        e("sse", "Server-sent events", "Views and intercepts server-sent event streams."),
        e("selenium", "Selenium", "Launches and drives browsers for the crawler and DOM scanners."),
        e_with_authors_source("hud", "HUD", "An in-browser heads-up display over the application under test.", "ZAP Dev Team", "https://github.com/zaproxy/zap-hud"),
        e("quickstart", "Quick start", "One-click automated scan of a URL."),
        e("bugtracker", "Bug tracker", "Raises findings as issues in GitHub or Bugzilla."),
        e("callhome", "Call home", "Checks for engine and add-on updates."),
        e("tips", "Tips and tricks", "Short tips about the engine, shown on request."),
        e("invoke", "Invoke applications", "Runs external tools against the selected request."),
        e("database", "Database", "The engine's session database support."),
    ]
}

/// The user's own catalogue file, if any.
pub fn user_file() -> PathBuf {
    // Note: JDK `System.getProperty("user.home", ".")` has no std equivalent; HOME
    // (or USERPROFILE on Windows) is the same directory, with "." when neither is set.
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_else(|| ".".into());
    Path::new(&home)
        .join(".opensuite")
        .join("extensions-catalogue.txt")
}

/// Built-in entries, then any user entries (a user entry with the same id replaces the built-in one).
pub fn load() -> Vec<Entry> {
    // Note: Java's LinkedHashMap keeps insertion order and a repeated key replaces the value in
    // place; a Vec plus an id→index map keeps both properties.
    let mut by_id: Vec<Entry> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for x in built_in() {
        match index.get(&x.id) {
            Some(&i) => by_id[i] = x,
            None => {
                index.insert(x.id.clone(), by_id.len());
                by_id.push(x);
            }
        }
    }
    let f = user_file();
    if f.is_file() {
        // unreadable user file: keep the built-in list
        if let Ok(text) = fs::read_to_string(&f) {
            for x in parse(&text) {
                match index.get(&x.id) {
                    Some(&i) => by_id[i] = x,
                    None => {
                        index.insert(x.id.clone(), by_id.len());
                        by_id.push(x);
                    }
                }
            }
        }
    }
    by_id
}

/// Parse the blank-line separated `key: value` format.
fn parse(text: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    let mut cur: HashMap<String, String> = HashMap::new();
    let joined = format!("{}\n\n", text);
    let mut lines: Vec<&str> = joined.split('\n').collect();
    // Note: Java String.split("\n") discards trailing empty strings; Rust's split keeps them.
    while lines.last() == Some(&"") {
        lines.pop();
    }
    for raw in lines {
        let line = java_strip(raw);
        if line.is_empty() {
            if !cur.is_empty() {
                if let Some(x) = entry(&cur) {
                    out.push(x);
                }
                cur = HashMap::new();
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let i = match line.find(':') {
            Some(i) => i,
            None => continue,
        };
        if i <= 0 {
            continue;
        }
        // Note: Java's toLowerCase() folds with the default locale; Rust's to_lowercase is
        // locale-independent (an ASCII key folds the same in every locale but Turkish).
        cur.insert(
            java_strip(&line[..i]).to_lowercase(),
            java_strip(&line[i + 1..]).to_string(),
        );
    }
    out
}

fn entry(m: &HashMap<String, String>) -> Option<Entry> {
    let id = m.get("id").cloned().unwrap_or_default();
    let name = match m.get("name") {
        Some(name) => name.clone(),
        None => id.clone(),
    };
    if id.is_empty() && name.is_empty() {
        return None;
    }
    let id = if id.is_empty() {
        // Note: Java's toLowerCase() folds with the default locale; Rust's to_lowercase is
        // locale-independent.
        Regex::new("[^a-z0-9]+")
            .unwrap()
            .replace_all(&name.to_lowercase(), "-")
            .into_owned()
    } else {
        id
    };
    Some(Entry {
        id,
        name,
        authors: m.get("authors").cloned().unwrap_or_default(),
        description: m.get("description").cloned().unwrap_or_default(),
        version: m.get("version").cloned().unwrap_or_default(),
        updated: m.get("updated").cloned().unwrap_or_default(),
        rating: num(m.get("rating").map(String::as_str)),
        popularity: num(m.get("popularity").map(String::as_str)) as i32,
        source: m.get("source").cloned().unwrap_or_default(),
        impact: m.get("impact").cloned().unwrap_or_default(),
        features: list(m.get("features").map(String::as_str)),
        usage: list(m.get("usage").map(String::as_str)),
        note: m.get("note").cloned().unwrap_or_default(),
    })
}

// Note: Java's Double.parseDouble also accepts a trailing d/D/f/F type suffix and hexadecimal
// floats; Rust's f64 parser does not, so such values read as 0.
fn num(s: Option<&str>) -> f64 {
    let s = match s {
        None => return 0.0,
        Some(s) => s,
    };
    if is_blank(s) {
        return 0.0;
    }
    match java_trim(s).parse::<f64>() {
        Ok(v) => v,
        Err(_) => 0.0,
    }
}

fn list(s: Option<&str>) -> Vec<String> {
    let s = match s {
        None => return Vec::new(),
        Some(s) => s,
    };
    if is_blank(s) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for p in s.split('|') {
        if !is_blank(p) {
            out.push(java_strip(p).to_string());
        }
    }
    out
}

// Note: Java String.isBlank tests Character.isWhitespace code points; Rust's trim-based check
// uses White_Space instead.
fn is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Java String.strip removes leading and trailing Character.isWhitespace code points; Rust's
// trim() uses White_Space instead. This mirrors organizer::organizer_item's strip for the same call.
fn java_strip(s: &str) -> &str {
    s.trim_matches(java_is_whitespace)
}

// Note: Java String.trim removes code points <= ' '; Rust's trim() uses White_Space instead.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}
