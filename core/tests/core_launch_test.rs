use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rustsuite_core::core::http_client;
use rustsuite_core::core::launch::Launch;
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::suite_context::SuiteContext;

// Note: Java's Harness runs sequentially; these cases mutate process-global Settings,
// TMPDIR and HttpClient::set_gate, so parallel cargo test runs serialize on this lock.
static TEST_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp(name: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("{}-{}-{}", name, std::process::id(), seq));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn read(file: &Path) -> String {
    fs::read_to_string(file).unwrap()
}

// Note: Drop preserves Java's finally cleanup on both normal exit and panic unwinding.
struct Finally<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Finally<F> {
    fn new(f: F) -> Self {
        Self(Some(f))
    }
}

impl<F: FnOnce()> Drop for Finally<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

fn restore_temp_vars(before: &(Option<OsString>, Option<OsString>, Option<OsString>)) {
    for (key, val) in [
        ("TMPDIR", &before.0),
        ("TMP", &before.1),
        ("TEMP", &before.2),
    ] {
        match val {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }
}

#[test]
fn a_custom_memory_limit_is_left_for_the_launchers_and_removed_again() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let s = Arc::new(Settings::new());
    let home = temp("ot-launch");
    let _finally = Finally::new({
        let s = Arc::clone(&s);
        move || {
            s.remove(Launch::MEMORY_MODE);
            s.remove(Launch::MEMORY_MB);
        }
    });
    assert!(
        Launch::write_memory_file(&s, &home) == 0 && !home.join(Launch::MEMORY_FILE).exists(),
        "half: no file"
    );
    s.set(Launch::MEMORY_MODE, "custom");
    s.set_int(Launch::MEMORY_MB, 4096);
    Launch::write_memory_file(&s, &home);
    assert!(
        read(&home.join(Launch::MEMORY_FILE)).trim() == "4096",
        "the limit in MB"
    );
    s.set_int(Launch::MEMORY_MB, 3);
    assert!(
        Launch::write_memory_file(&s, &home) == 256,
        "never so little that the suite cannot start"
    );
    s.set(Launch::MEMORY_MODE, "half");
    Launch::write_memory_file(&s, &home);
    assert!(
        !home.join(Launch::MEMORY_FILE).exists(),
        "back to half: file removed"
    );
}

#[test]
fn temporary_files_go_to_the_chosen_folder_or_stay_put_if_it_cannot_be_used() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let s = Arc::new(Settings::new());
    let before_vars = (
        std::env::var_os("TMPDIR"),
        std::env::var_os("TMP"),
        std::env::var_os("TEMP"),
    );
    let before = std::env::temp_dir();
    let dir = temp("ot-temp").join("made-on-demand");
    let _finally = Finally::new({
        let s = Arc::clone(&s);
        let before_vars = before_vars.clone();
        move || {
            restore_temp_vars(&before_vars);
            s.remove(Launch::TEMP_DIR);
            s.remove(Launch::TEMP_MODE);
        }
    });
    s.set(Launch::TEMP_DIR, &dir.to_string_lossy());
    assert!(
        before == Path::new(&Launch::apply_temp_dir(&s)),
        "default mode ignores the folder"
    );
    s.set(Launch::TEMP_MODE, "custom");
    assert!(
        dir == Path::new(&Launch::apply_temp_dir(&s)) && dir.is_dir(),
        "custom folder, created"
    );
    restore_temp_vars(&before_vars);
    // A folder cannot be made under a plain file, on any system.
    let blocker = temp("ot-temp").join("a-file");
    fs::write(&blocker, "x").unwrap();
    s.set(Launch::TEMP_DIR, &blocker.join("x").to_string_lossy());
    assert!(
        before == Path::new(&Launch::apply_temp_dir(&s)),
        "an unusable folder leaves the default"
    );
}

#[test]
fn the_performance_log_writes_only_while_it_is_switched_on() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let dir = temp("ot-perf");
    let _finally = Finally::new({
        let s = Arc::clone(&s);
        move || {
            s.remove(Launch::LOG_DIR);
            s.remove(Launch::LOG_LOCAL);
            http_client::set_gate(None);
        }
    });
    s.set(Launch::LOG_DIR, &dir.to_string_lossy());
    assert!(Launch::log_performance(&ctx).is_none(), "off: nothing written");
    s.set_bool(Launch::LOG_LOCAL, true);
    let file = Launch::log_performance(&ctx);
    Launch::log_performance(&ctx);
    assert!(
        file.is_some() && read(file.as_ref().unwrap()).lines().count() == 2,
        "one line each time"
    );
    assert!(
        read(file.as_ref().unwrap()).contains("heap_used_mb="),
        "with the heap in it"
    );
}
