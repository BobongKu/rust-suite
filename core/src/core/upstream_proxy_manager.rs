//! Holds the upstream-proxy rules and resolves which (if any) applies to a given
//! destination. Rules persist in settings, so they travel with the project and
//! across restarts.

use std::sync::{Arc, Mutex};

use base64::Engine as _;

use crate::core::http_service::HttpService;
use crate::core::settings::Settings;
use crate::core::upstream_proxy::{Type, UpstreamProxy};

const KEY: &str = "upstream.proxies";

pub struct UpstreamProxyManager {
    settings: Arc<Settings>,
    rules: Mutex<Vec<UpstreamProxy>>,
}

impl UpstreamProxyManager {
    pub fn new(settings: Arc<Settings>) -> Self {
        let this = Self {
            settings,
            rules: Mutex::new(Vec::new()),
        };
        this.load();
        this
    }

    pub fn rules(&self) -> Vec<UpstreamProxy> {
        self.rules.lock().unwrap().clone()
    }

    pub fn proxy_for(&self, svc: &HttpService) -> Option<UpstreamProxy> {
        self.rules
            .lock()
            .unwrap()
            .iter()
            .find(|p| p.matches(Some(svc)))
            .cloned()
    }

    pub fn load(&self) {
        let mut rules = self.rules.lock().unwrap();
        rules.clear();
        let raw = self.settings.get(KEY, "");
        if raw.is_empty() {
            return;
        }
        for line in raw.split('\n') {
            if line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 7 {
                continue;
            }
            let Ok(port) = f[3].parse::<i32>() else {
                continue;
            };
            let r#type = match f[1] {
                "HTTP" => Type::HTTP,
                "SOCKS" => Type::SOCKS,
                _ => continue,
            };
            let mut p = UpstreamProxy::new();
            p.enabled = f[0].eq_ignore_ascii_case("true");
            p.r#type = Some(r#type);
            p.host = Some(f[2].to_string());
            p.port = port;
            p.user = Some(dec(f[4]));
            p.pass = Some(dec(f[5]));
            p.host_pattern = Some(f[6].to_string());
            rules.push(p);
        }
    }

    pub fn save(&self) {
        let rules = self.rules.lock().unwrap();
        let mut sb = String::new();
        for p in rules.iter() {
            sb.push_str(&p.enabled.to_string());
            sb.push('\t');
            sb.push_str(match p.r#type {
                Some(Type::HTTP) => "HTTP",
                Some(Type::SOCKS) => "SOCKS",
                None => "null",
            });
            sb.push('\t');
            sb.push_str(p.host.as_deref().unwrap_or(""));
            sb.push('\t');
            sb.push_str(&p.port.to_string());
            sb.push('\t');
            sb.push_str(&enc(p.user.as_deref()));
            sb.push('\t');
            sb.push_str(&enc(p.pass.as_deref()));
            sb.push('\t');
            sb.push_str(p.host_pattern.as_deref().unwrap_or(""));
            sb.push('\n');
        }
        self.settings.set(KEY, &sb);
    }
}

// Base64 the credentials so a tab or newline in them cannot corrupt the record.
fn enc(s: Option<&str>) -> String {
    match s {
        None => String::new(),
        Some(s) => base64::engine::general_purpose::STANDARD.encode(s.as_bytes()),
    }
}

fn dec(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    match base64::engine::general_purpose::STANDARD.decode(s) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

impl crate::core::http_client::ProxyProvider for UpstreamProxyManager {
    fn proxy_for(&self, svc: &HttpService) -> Option<UpstreamProxy> {
        UpstreamProxyManager::proxy_for(self, svc)
    }
}
