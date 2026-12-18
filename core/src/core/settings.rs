//! String-keyed settings with typed accessors, persisted to a per-user store.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const NODE: &str = "opensuite.v1";

// Note: Java's `java.util.prefs.Preferences` is not available; the store is a JSON file under
// the user's home. `opensuite.test.inMemorySettings` becomes OPENSUITE_TEST_IN_MEMORY_SETTINGS so
// the test runner can keep settings in-process, as the Java test does.
static TEST_STORE: OnceLock<bool> = OnceLock::new();
static FORCE_TEST_STORE: AtomicBool = AtomicBool::new(false);
static TEST_VALUES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static FILE_LOCK: Mutex<()> = Mutex::new(());

pub struct Settings {
    values: Mutex<HashMap<String, String>>,
    // Note: Java's CopyOnWriteArrayList<Consumer<String>>; the callbacks are kept under a
    // Mutex. ExtensionCaller's stand-in wrapping is JVM-stack based and has no Rust counterpart;
    // a listener registered by extension code is therefore kept directly.
    listeners: Mutex<Vec<Arc<dyn Fn(&str) + Send + Sync>>>,
    /// When true, reads/writes stay strictly local to this `Settings` instance and never touch
    /// disk or the process-global `TEST_VALUES` store (eliminates parallel test cross-talk).
    isolated: bool,
}

impl Settings {
    pub fn new() -> Self {
        Self {
            values: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            isolated: false,
        }
    }

    /// Creates an isolated in-memory `Settings` instance that never shares state across threads
    /// or persists to disk. Intended for parallel unit tests.
    pub fn new_isolated() -> Self {
        Self {
            values: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            isolated: true,
        }
    }

    /// Forces all `Settings` reads and writes in this process to use the isolated in-memory store
    /// instead of `~/.opensuite/opensuite.v1.json`. Intended for unit/integration tests in
    /// downstream crates where `core` is not built with `cfg(test)`.
    pub fn enable_test_store() {
        FORCE_TEST_STORE.store(true, Ordering::SeqCst);
    }

    pub fn using_test_store() -> bool {
        FORCE_TEST_STORE.load(Ordering::SeqCst)
            || *TEST_STORE
                .get_or_init(|| std::env::var("OPENSUITE_TEST_IN_MEMORY_SETTINGS").is_ok())
    }

    pub fn get(&self, key: &str, def: &str) -> String {
        let mut values = self.values.lock().unwrap();
        if let Some(v) = values.get(key) {
            return v.clone();
        }
        if self.isolated {
            return def.to_string();
        }
        if Self::using_test_store() {
            if let Some(v) = test_values().lock().unwrap().get(key) {
                let v = v.clone();
                values.insert(key.to_string(), v.clone());
                return v;
            }
        } else if let Some(v) = file_get(key) {
            values.insert(key.to_string(), v.clone());
            return v;
        }
        def.to_string()
    }

    pub fn set(&self, key: &str, value: &str) {
        if let Err(err) = self.try_set_many(&[(key, value)]) {
            eprintln!("Failed to persist settings: {err}");
        }
    }

    /// Commit related preferences together before publishing them to readers.
    pub fn try_set_many(&self, changes: &[(&str, &str)]) -> io::Result<()> {
        let update = |values: &mut HashMap<String, String>| {
            for &(key, value) in changes {
                values.insert(key.to_owned(), value.to_owned());
            }
        };
        let mut values = self.values.lock().unwrap();
        if !self.isolated {
            if Self::using_test_store() {
                update(&mut test_values().lock().unwrap());
            } else {
                update_store(update)?;
            }
        }
        update(&mut values);
        drop(values);
        for &(key, _) in changes {
            self.notify(key);
        }
        Ok(())
    }

    /// Forget a key so reads fall back to the default again.
    pub fn remove(&self, key: &str) {
        let mut values = self.values.lock().unwrap();
        if !self.isolated {
            if Self::using_test_store() {
                test_values().lock().unwrap().remove(key);
            } else if let Err(err) = update_store(|map| {
                map.remove(key);
            }) {
                eprintln!("Failed to remove setting: {err}");
                return;
            }
        }
        values.remove(key);
        drop(values);
        self.notify(key);
    }

    /// Every key currently set, including those only in the preferences store.
    // Note: Java returns Set<String>; the Vec keeps LinkedHashSet insertion order.
    pub fn keys(&self) -> Vec<String> {
        let values = self.values.lock().unwrap();
        let mut out: Vec<String> = values.keys().cloned().collect();
        if self.isolated {
            return out;
        }
        if Self::using_test_store() {
            for k in test_values().lock().unwrap().keys() {
                if !out.contains(k) {
                    out.push(k.clone());
                }
            }
        } else {
            for k in file_keys() {
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
        out
    }

    pub fn get_bool(&self, k: &str, def: bool) -> bool {
        self.get(k, &def.to_string()).parse().unwrap_or(false)
    }

    pub fn set_bool(&self, k: &str, v: bool) {
        self.set(k, &v.to_string());
    }

    pub fn get_int(&self, k: &str, def: i32) -> i32 {
        self.get(k, &def.to_string()).parse().unwrap_or(def)
    }

    pub fn set_int(&self, k: &str, v: i32) {
        self.set(k, &v.to_string());
    }

    pub fn snapshot(&self) -> HashMap<String, String> {
        self.values.lock().unwrap().clone()
    }

    pub fn restore(&self, m: Option<&HashMap<String, String>>) {
        let Some(m) = m else {
            return;
        };
        for (k, v) in m {
            self.set(k, v);
        }
    }

    /// Be told the key whenever a value is set, on the thread that set it.
    pub fn add_listener(&self, listener: Arc<dyn Fn(&str) + Send + Sync>) {
        self.listeners.lock().unwrap().push(listener);
    }

    /// Stop being told.
    pub fn remove_listener(&self, listener: &Arc<dyn Fn(&str) + Send + Sync>) {
        self.listeners
            .lock()
            .unwrap()
            .retain(|l| !Arc::ptr_eq(l, listener));
    }

    // Note: Java repeats this loop in set and remove; one helper keeps both paths identical.
    fn notify(&self, key: &str) {
        let listeners: Vec<_> = self.listeners.lock().unwrap().clone();
        for listener in listeners {
            listener(key);
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::new()
    }
}

// Note: process-local store replacing Preferences in test mode.
fn test_values() -> &'static Mutex<HashMap<String, String>> {
    TEST_VALUES.get_or_init(|| Mutex::new(HashMap::new()))
}

// Note: Preferences.userRoot().node(NODE) becomes ~/.opensuite/opensuite.v1.json.
fn store_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let home = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))?;
    #[cfg(not(target_os = "windows"))]
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })?;
    Some(
        PathBuf::from(home)
            .join(".opensuite")
            .join(format!("{}.json", NODE)),
    )
}

fn read_store(path: &Path) -> io::Result<HashMap<String, String>> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(e),
    }
}

fn load_store() -> HashMap<String, String> {
    store_path()
        .and_then(|p| read_store(&p).ok())
        .unwrap_or_default()
}

fn update_store(update: impl FnOnce(&mut HashMap<String, String>)) -> io::Result<()> {
    let _guard = FILE_LOCK.lock().unwrap();
    let path = store_path().ok_or_else(|| io::Error::other("No settings directory"))?;
    update_store_at(&path, update)
}

fn update_store_at(
    path: &Path,
    update: impl FnOnce(&mut HashMap<String, String>),
) -> io::Result<()> {
    let mut map = read_store(path)?;
    update(&mut map);
    let bytes = serde_json::to_vec(&map).map_err(io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    let result = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    result
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(tmp);
        })
}

// Note: Preferences.get replacement.
fn file_get(key: &str) -> Option<String> {
    let _guard = FILE_LOCK.lock().unwrap();
    load_store().get(key).cloned()
}

// Note: Preferences.keys replacement.
fn file_keys() -> Vec<String> {
    let _guard = FILE_LOCK.lock().unwrap();
    load_store().keys().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_preserve_existing_data_and_report_write_failures() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let path = dir.join("settings.json");
        update_store_at(&path, |m| {
            m.insert("theme".into(), "light".into());
        })
        .unwrap();
        update_store_at(&path, |m| {
            m.insert("language".into(), "ko".into());
        })
        .unwrap();
        let map = read_store(&path).unwrap();
        assert_eq!(map["theme"], "light");
        assert_eq!(map["language"], "ko");
        assert!(update_store_at(&path.join("blocked"), |_| {}).is_err());
        std::fs::write(&path, b"broken json").unwrap();
        assert!(update_store_at(&path, |_| {}).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"broken json");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
