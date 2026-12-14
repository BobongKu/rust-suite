//! The built-in content-discovery wordlist and the logic that turns words plus
//! optional extensions into concrete request paths. Content discovery (forced
//! browse) finds unlinked paths and files; it is distinct from crawling, which
//! remains ZAP's job.

use std::collections::HashSet;

// Note: Java's private Wordlist() {} constructor has no Rust counterpart; the type has no state.
pub struct Wordlist;

impl Wordlist {
    /// A compact default list of commonly interesting directories and files.
    pub const DEFAULT: [&str; 132] = [
        "admin",
        "administrator",
        "login",
        "logout",
        "register",
        "dashboard",
        "config",
        "config.php",
        "configuration",
        "settings",
        "setup",
        "install",
        "installer",
        "backup",
        "backups",
        "bak",
        "old",
        "test",
        "tests",
        "dev",
        "staging",
        "tmp",
        "temp",
        "api",
        "api/v1",
        "api/v2",
        "graphql",
        "rest",
        "soap",
        "rpc",
        "upload",
        "uploads",
        "files",
        "file",
        "download",
        "downloads",
        "media",
        "static",
        "assets",
        "images",
        "img",
        "css",
        "js",
        "scripts",
        "includes",
        "inc",
        "lib",
        "vendor",
        "db",
        "database",
        "sql",
        "dump",
        "dump.sql",
        "data",
        "logs",
        "log",
        "debug",
        "trace",
        "private",
        "secret",
        "secrets",
        "internal",
        "hidden",
        "secure",
        "user",
        "users",
        "account",
        "accounts",
        "profile",
        "profiles",
        "member",
        "members",
        "robots.txt",
        "sitemap.xml",
        "crossdomain.xml",
        "humans.txt",
        ".well-known",
        ".git",
        ".git/config",
        ".svn",
        ".env",
        ".htaccess",
        ".htpasswd",
        ".DS_Store",
        "web.config",
        "phpinfo.php",
        "info.php",
        "server-status",
        "server-info",
        "status",
        "health",
        "wp-admin",
        "wp-login.php",
        "wp-content",
        "wp-config.php",
        "wp-json",
        "console",
        "actuator",
        "actuator/health",
        "metrics",
        "swagger",
        "swagger-ui",
        "swagger.json",
        "openapi.json",
        "docs",
        "documentation",
        "readme",
        "README.md",
        "CHANGELOG",
        "LICENSE",
        "manage",
        "management",
        "portal",
        "cpanel",
        "webmail",
        "phpmyadmin",
        "pma",
        "adminer",
        "shell",
        "cmd",
        "exec",
        "proxy",
        "redirect",
        "search",
        "query",
        "feed",
        "rss",
        "atom",
        "export",
        "import",
        "report",
        "reports",
    ];

    /// Build the candidate paths: each word (with a leading slash), plus the word
    /// with each extension appended when the word has no extension of its own.
    /// Duplicates and blanks are removed, order preserved.
    // Note: Java's List<String> admits null elements; words is &[Option<&str>] so the
    // `raw == null` branch still exists. LinkedHashSet only gates whether a key was seen
    // already, so a HashSet is used and `out` keeps the order given.
    // Note: a null extension would throw NullPointerException at ext.trim(), so extensions
    // is &[&str] and cannot hold one.
    pub fn candidates(words: &[Option<&str>], extensions: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for raw in words {
            let Some(raw) = raw else {
                continue;
            };
            let mut w = java_trim(raw);
            if w.is_empty() || w.starts_with('#') {
                continue;
            }
            while let Some(rest) = w.strip_prefix('/') {
                w = rest;
            }
            if w.is_empty() {
                continue;
            }
            let path = format!("/{}", w);
            if seen.insert(path.clone()) {
                out.push(path);
            }
            let from = w.rfind('/').unwrap_or(0);
            let has_dot = w[from..].contains('.');
            if !has_dot {
                for ext in extensions {
                    let mut e = java_trim(ext);
                    if e.is_empty() {
                        continue;
                    }
                    if let Some(rest) = e.strip_prefix('.') {
                        e = rest;
                    }
                    let path = format!("/{}.{}", w, e);
                    if seen.insert(path.clone()) {
                        out.push(path);
                    }
                }
            }
        }
        out
    }
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}
