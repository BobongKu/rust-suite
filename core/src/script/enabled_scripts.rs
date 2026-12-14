//! Which scripts of one kind are switched on. A script is on only while it is
//! the one the user switched on: what is kept is its name with a hash of its
//! text, so an import, a file dropped into the folder or an edit made outside
//! the editor under the same name leaves it off. The choice is the user's own
//! and is kept under an `ext.` setting, which no project file carries, so a
//! project from someone else cannot switch on code here.
//!
//! It is not specific to scan checks: any kind that runs a script on its own
//! (a filter applied to every row, a script run on every request) asks the same
//! question and takes the same answer, under a key of its own.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::core::settings::Settings;

use super::script_kind::ScriptKind;

/// The setting that holds the choice for a kind.
pub fn key(kind: &ScriptKind) -> String {
    format!("ext.scripts.{}.enabled", kind.dir())
}

pub struct EnabledScripts {
    settings: Arc<Settings>,
    key: String,
    /// Note: Java's methods are `synchronized` on the instance, which is what keeps one
    /// read-modify-write of the setting from interleaving with another; this is that monitor.
    monitor: Mutex<()>,
}

impl EnabledScripts {
    pub fn new(settings: Arc<Settings>, kind: ScriptKind) -> EnabledScripts {
        let key = key(&kind);
        EnabledScripts {
            settings,
            key,
            monitor: Mutex::new(()),
        }
    }

    /// A number that changes when the choice does, whoever made it (settings can be loaded); cheap to ask.
    // Note: Java's int is widened to long by the caller; the value is the same.
    pub fn stamp(&self) -> i64 {
        java_hash_code(&self.settings.get(&self.key, "")) as i64
    }

    /// True when `name` was switched on with exactly this text.
    pub fn is_enabled(&self, name: &str, source: &str) -> bool {
        let _held = self.monitor.lock().unwrap();
        match self.read().into_iter().find(|(n, _)| n == name) {
            Some((_, pinned)) => pin(source) == pinned,
            None => false,
        }
    }

    /// Switch a script on, as this text.
    pub fn enable(&self, name: &str, source: &str) {
        let _held = self.monitor.lock().unwrap();
        let mut m = self.read();
        put(&mut m, name, &pin(source));
        self.write(&m);
    }

    pub fn disable(&self, name: &str) {
        let _held = self.monitor.lock().unwrap();
        let mut m = self.read();
        let before = m.len();
        m.retain(|(n, _)| n != name);
        if m.len() != before {
            self.write(&m);
        }
    }

    /// The user saved this text from the editor: a script that was on stays on, as this text. Others are left as they are.
    pub fn repin(&self, name: &str, source: &str) {
        let _held = self.monitor.lock().unwrap();
        let mut m = self.read();
        if m.iter().any(|(n, _)| n == name) {
            put(&mut m, name, &pin(source));
            self.write(&m);
        }
    }

    /// Forget the scripts that are no longer in the library.
    pub fn prune(&self, existing: &HashSet<String>) {
        let _held = self.monitor.lock().unwrap();
        let mut m = self.read();
        let before = m.len();
        m.retain(|(n, _)| existing.contains(n));
        if m.len() != before {
            self.write(&m);
        }
    }

    fn read(&self) -> Vec<(String, String)> {
        let mut m: Vec<(String, String)> = Vec::new();
        for line in self.settings.get(&self.key, "").split('\n') {
            if let Some(tab) = line.rfind('\t') {
                if tab > 0 {
                    put(&mut m, &line[..tab], &line[tab + 1..]);
                }
            }
        }
        m
    }

    fn write(&self, m: &[(String, String)]) {
        let mut b = String::new();
        for (name, value) in m {
            b.push_str(name);
            b.push('\t');
            b.push_str(value);
            b.push('\n');
        }
        self.settings.set(&self.key, &b);
    }
}

/// Insert or replace, keeping the place the name first had.
// Note: Java's LinkedHashMap.put keeps the original position on a replaced value.
fn put(m: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(slot) = m.iter_mut().find(|(n, _)| n == name) {
        slot.1 = value.to_string();
    } else {
        m.push((name.to_string(), value.to_string()));
    }
}

/// Half of the text's SHA-256: far more than enough to tell two scripts apart, and short enough for
/// a setting.
// Note: Java calls ScriptCompiler.sha256, whose whole body is the digest of the UTF-8 text;
// that class compiles Java at run time and is not portable, so the same function lives here.
fn pin(source: &str) -> String {
    let digest = Sha256::digest(source.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex[..32].to_string()
}

/// java.lang.String.hashCode: the UTF-16 code units, folded in with 31.
// Note: Java's String.hashCode has no Rust counterpart; this is its definition.
fn java_hash_code(s: &str) -> i32 {
    let mut h: i32 = 0;
    for unit in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(unit as i32);
    }
    h
}
