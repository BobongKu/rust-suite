//! A scope of its own that a setting keeps: the custom scope of "Drop all
//! out-of-scope requests", the URLs of streaming responses. It lives in the
//! settings under one key, so it travels with the project like any other.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::core::debug;
use crate::core::scope::{Rule, Scope};
use crate::core::settings::Settings;

// Note: Java serializes Scope with ObjectOutputStream and reads it back with an
// ObjectInputFilter; Rust has no Java serialization, so the same fields are written as JSON and
// Base64-encoded. Values written by the Java build are not readable here and vice versa.
#[derive(Serialize, Deserialize)]
struct StoredData {
    include: Vec<StoredRule>,
    exclude: Vec<StoredRule>,
}

#[derive(Serialize, Deserialize)]
struct StoredRule {
    enabled: bool,
    protocol: String,
    host: String,
    port: String,
    file: String,
    prefix: Option<String>,
    subdomains: bool,
}

pub struct StoredScope {
    // Note: Java keeps the Settings reference; Rust shares ownership with Arc so the
    // listener can outlive the constructor call.
    settings: Arc<Settings>,
    key: String,
    scope: Arc<Scope>,
    saved: Arc<Mutex<String>>,
}

impl StoredScope {
    pub fn new(settings: Arc<Settings>, key: String) -> Self {
        let scope = Arc::new(Scope::new());
        let saved = Arc::new(Mutex::new(String::new()));
        load_into(&settings, &key, &scope, &saved);
        // Note: Java's listener closure can retain Settings because the GC collects cycles;
        // a Weak avoids an Arc cycle here. The listener still reloads while the Settings lives.
        let listener_settings = Arc::downgrade(&settings);
        let listener_scope = Arc::clone(&scope);
        let listener_saved = Arc::clone(&saved);
        let listener_key = key.clone();
        settings.add_listener(Arc::new(move |k: &str| {
            if k.is_empty() || k == listener_key {
                if let Some(settings) = listener_settings.upgrade() {
                    load_into(&settings, &listener_key, &listener_scope, &listener_saved);
                }
            }
        }));
        Self {
            settings,
            key,
            scope,
            saved,
        }
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    /// Write the rules to the settings; call after editing them.
    pub fn save(&self) {
        let stored = {
            let include = self.scope.include().read().unwrap();
            let exclude = self.scope.exclude().read().unwrap();
            StoredData {
                include: include.iter().map(stored_rule).collect(),
                exclude: exclude.iter().map(stored_rule).collect(),
            }
        };
        let empty = stored.include.is_empty() && stored.exclude.is_empty();
        let text = if empty {
            String::new()
        } else {
            match serde_json::to_vec(&stored) {
                Ok(bytes) => base64::engine::general_purpose::STANDARD.encode(bytes),
                Err(e) => {
                    debug::error(
                        &format!("could not save the scope stored under {}", self.key),
                        Some(&e.to_string()),
                    );
                    return;
                }
            }
        };
        {
            let mut saved = self.saved.lock().unwrap();
            if text == *saved {
                return;
            }
            *saved = text.clone();
        }
        if text.is_empty() {
            self.settings.remove(&self.key);
        } else {
            self.settings.set(&self.key, &text);
        }
    }
}

fn load_into(settings: &Settings, key: &str, scope: &Scope, saved: &Mutex<String>) {
    let text = settings.get(key, "");
    {
        let mut saved_guard = saved.lock().unwrap();
        if text == *saved_guard {
            return;
        }
        *saved_guard = text.clone();
    }
    scope.include().write().unwrap().clear();
    scope.exclude().write().unwrap().clear();
    if text.is_empty() {
        return;
    }
    // Note: Java's ObjectInputFilter rejects oversized arrays, depth, references and
    // stream bytes. serde_json is bounded by the input text and has no object graph to expand,
    // so those limits are not applicable; malformed text is dropped below.
    let decoded = match base64::engine::general_purpose::STANDARD.decode(&text) {
        Ok(bytes) => bytes,
        Err(e) => {
            debug::error(
                &format!(
                    "could not read the scope stored under {}; it is cleared",
                    key
                ),
                Some(&e.to_string()),
            );
            *saved.lock().unwrap() = String::new();
            settings.remove(key);
            return;
        }
    };
    let stored: StoredData = match serde_json::from_slice(&decoded) {
        Ok(stored) => stored,
        Err(e) => {
            debug::error(
                &format!(
                    "could not read the scope stored under {}; it is cleared",
                    key
                ),
                Some(&e.to_string()),
            );
            *saved.lock().unwrap() = String::new();
            settings.remove(key);
            return;
        }
    };
    for r in &stored.include {
        scope.include().write().unwrap().push(to_rule(r));
    }
    for r in &stored.exclude {
        scope.exclude().write().unwrap().push(to_rule(r));
    }
}
// Note: maps a Rule to the serializable shape Java writes through ObjectOutputStream.
fn stored_rule(rule: &Rule) -> StoredRule {
    StoredRule {
        enabled: rule.enabled,
        protocol: rule.protocol.clone(),
        host: rule.host.clone(),
        port: rule.port.clone(),
        file: rule.file.clone(),
        prefix: rule.prefix.clone(),
        subdomains: rule.subdomains,
    }
}

// Note: rebuilds a Rule from the serializable shape Java reads back.
fn to_rule(stored: &StoredRule) -> Rule {
    let mut rule = Rule::new();
    rule.enabled = stored.enabled;
    rule.protocol = stored.protocol.clone();
    rule.host = stored.host.clone();
    rule.port = stored.port.clone();
    rule.file = stored.file.clone();
    rule.prefix = stored.prefix.clone();
    rule.subdomains = stored.subdomains;
    rule
}
