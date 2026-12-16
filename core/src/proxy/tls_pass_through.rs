//! The TLS pass-through list: destinations whose TLS connections the proxy
//! relays untouched instead of intercepting.
//!
//! An entry is a host with an optional port, `host` or `host:port`. The host may
//! use `*` as a wildcard, and a leading `*.` also covers the bare domain. With
//! no port the entry covers every port.

use std::sync::Mutex;

use crate::core::settings::Settings;

static AUTO_ADD_LOCK: Mutex<()> = Mutex::new(());

pub struct TlsPassThrough;

impl TlsPassThrough {
    /// The entries, one per line.
    pub const LIST_KEY: &'static str = "proxy.tls.passthrough";
    /// Add a host to the list by itself when its client refuses the proxy's certificate.
    pub const AUTO_ADD_KEY: &'static str = "proxy.tls.passthrough.autoadd";
    /// Major LLM inference & AI coding-agent control-plane hosts bypassed by default when AI proxy
    /// bypass is enabled, preventing self-MITM, API key capture, and prompt-history feedback loops.
    pub const DEFAULT_LLM_API_BYPASS_HOSTS: &'static [&'static str] = &[
        "api.openai.com",
        "chatgpt.com",
        "api.anthropic.com",
        "claude.ai",
        "api.deepseek.com",
        "generativelanguage.googleapis.com",
        "*.generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "*-aiplatform.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "*-cloudcode-pa.googleapis.com",
        "*.cloudcode-pa.googleapis.com",
        "cloudcode-pa.sandbox.googleapis.com",
        "*-cloudcode-pa.sandbox.googleapis.com",
        "*.cloudcode-pa.sandbox.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "*-cloudaicompanion.googleapis.com",
        "antigravity-pa.googleapis.com",
        "*-antigravity-pa.googleapis.com",
        "*.antigravity.google",
        "aicode.googleapis.com",
        "oauth2.googleapis.com",
        "openrouter.ai",
        "opencode.ai",
        "*.opencode.ai",
        "api.groq.com",
        "api.mistral.ai",
        "api.together.xyz",
        "api.fireworks.ai",
        "api.cerebras.ai",
        "api.cohere.com",
        "api.x.ai",
        "api.perplexity.ai",
        "api.moonshot.ai",
        "api.moonshot.cn",
        "api.minimax.io",
        "open.bigmodel.cn",
        "dashscope.aliyuncs.com",
        "api.siliconflow.cn",
        "api.cursor.sh",
        "api2.cursor.sh",
        "api.github.com",
        "api.githubcopilot.com",
        "api.individual.githubcopilot.com",
        "api.business.githubcopilot.com",
        "api.enterprise.githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        "bedrock-runtime.*.amazonaws.com",
        "*.openai.azure.com",
    ];

    pub fn entries(s: &Settings) -> Vec<String> {
        let mut out = Vec::new();
        for line in s.get(Self::LIST_KEY, "").split('\n') {
            let t = line.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
        out
    }

    pub fn set_entries(s: &Settings, entries: &[String]) {
        s.set(Self::LIST_KEY, &entries.join("\n"));
    }

    pub fn auto_add(s: &Settings) -> bool {
        s.get_bool(Self::AUTO_ADD_KEY, false)
    }

    /// Add an entry unless an existing one already covers it. Returns true when added.
    pub fn add(s: &Settings, entry: &str) -> bool {
        let e = Self::normalise(entry);
        if e.is_empty() {
            return false;
        }
        let _guard = AUTO_ADD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut cur = Self::entries(s);
        for c in &cur {
            if c.eq_ignore_ascii_case(&e) {
                return false;
            }
        }
        cur.push(e);
        Self::set_entries(s, &cur);
        true
    }

    /// Tidy what the user typed: a pasted URL is reduced to its host and
    /// explicit port, and surrounding space is dropped.
    pub fn normalise(entry: &str) -> String {
        let mut e = entry.trim().to_string();
        if let Some(scheme) = e.find("://") {
            e = e[scheme + 3..].to_string();
        }
        if let Some(slash) = e.find('/') {
            e = e[..slash].to_string();
        }
        e.trim().to_string()
    }

    /// True when any entry covers the destination.
    pub fn matches(entries: &[String], host: &str, port: i32) -> bool {
        for e in entries {
            if Self::matches_one(e, host, port) {
                return true;
            }
        }
        false
    }

    // Note: Java overloads matches(String,...) beside matches(List,...).
    pub fn matches_one(entry: &str, host: &str, port: i32) -> bool {
        let e = Self::normalise(entry);
        if e.is_empty() {
            return false;
        }
        let mut pattern = e.as_str();
        // A trailing :digits is a port only when the host prefix is bracketed ([...])
        // or contains no other ':' (so bare IPv6 literals like ::1 or 2001:db8::8080 are not split).
        if let Some(colon) = e.rfind(':') {
            let prefix = &e[..colon];
            let port_part = &e[colon + 1..];
            let is_bracketed_prefix = prefix.starts_with('[') && prefix.ends_with(']');
            let has_other_colon = prefix.contains(':');
            if colon > 0
                && !port_part.is_empty()
                && (is_bracketed_prefix || !has_other_colon)
                && port_part.bytes().all(|b| b.is_ascii_digit())
            {
                match port_part.parse::<i32>() {
                    Ok(p) => {
                        if p != port {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
                pattern = prefix;
            }
        }
        let strip_brackets = |s: &str| -> String {
            let t = s.trim();
            if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                if inner.contains(':') {
                    return inner.to_ascii_lowercase();
                }
            }
            t.to_ascii_lowercase()
        };
        let h = strip_brackets(host);
        let p = strip_brackets(pattern);
        if let Some(bare) = p.strip_prefix("*.") {
            if h == bare {
                return true;
            }
        }
        wildcard(&p, &h)
    }
}

/// Glob match where `*` stands for any run of characters.
fn wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut pi = 0;
    let mut ti = 0;
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ipv6_literals_bracketed_and_bare() {
        assert!(TlsPassThrough::matches_one("[::1]:443", "::1", 443));
        assert!(TlsPassThrough::matches_one("[::1]:443", "[::1]", 443));
        assert!(!TlsPassThrough::matches_one("[::1]:443", "::1", 8443));
        assert!(TlsPassThrough::matches_one("[::1]", "::1", 8443));
        assert!(TlsPassThrough::matches_one("::1", "::1", 443));
        assert!(TlsPassThrough::matches_one("::1", "[::1]", 443));
        assert!(TlsPassThrough::matches_one("2001:db8::8080", "2001:db8::8080", 443));
        assert!(TlsPassThrough::matches_one(
            "[2001:DB8::8080]:443",
            "2001:db8::8080",
            443
        ));
        assert!(!TlsPassThrough::matches_one(
            "[2001:db8::8080]:443",
            "2001:db8::8080",
            8080
        ));
        assert!(TlsPassThrough::matches_one(
            "https://[::1]:8443/path",
            "::1",
            8443
        ));
        assert!(TlsPassThrough::matches_one("2001:db8::*", "2001:db8::1", 443));
    }

    #[test]
    fn default_llm_bypass_covers_antigravity_and_cloudcode_sandbox_hosts() {
        let entries: Vec<String> = TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for host in [
            "daily-cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "autopush-cloudcode-pa.sandbox.googleapis.com",
            "antigravity-pa.googleapis.com",
            "api.antigravity.google",
            "antigravity.google",
            "us-central1-aiplatform.googleapis.com",
            "cloudaicompanion.googleapis.com",
        ] {
            assert!(
                TlsPassThrough::matches(&entries, host, 443),
                "expected DEFAULT_LLM_API_BYPASS_HOSTS to match {}",
                host
            );
        }
        assert!(!TlsPassThrough::matches(&entries, "example.com", 443));
        assert!(!TlsPassThrough::matches(&entries, "maps.googleapis.com", 443));
    }
}
