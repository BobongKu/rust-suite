//! The Settings > Suite choices that act on the process itself: where
//! temporary files go, how much memory the next launch may use, and the local
//! performance log.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use chrono::Local;
use sysinfo::{Pid, System};

use super::debug;
use super::settings::Settings;
use super::suite_context::SuiteContext;

pub struct Launch;

impl Launch {
    pub const TEMP_MODE: &'static str = "temp.mode";
    pub const TEMP_DIR: &'static str = "temp.dir";
    pub const MEMORY_MODE: &'static str = "perf.memory.mode";
    pub const MEMORY_MB: &'static str = "perf.memory.mb";
    pub const LOG_LOCAL: &'static str = "perf.logLocal";
    pub const LOG_DIR: &'static str = "perf.logDir";
    /// The launchers read this file under the home directory: one number, the heap limit in MB.
    pub const MEMORY_FILE: &'static str = "memory-mb";

    // Note: Java's private Launch() constructor has no Rust counterpart; the type has no state.

    /// Point the runtime's temporary directory at the chosen folder. Called
    /// first thing at startup, before anything makes a temporary file. Returns
    /// the folder now in use.
    pub fn apply_temp_dir(s: &Settings) -> String {
        if s.get(Self::TEMP_MODE, "default") == "custom" {
            let raw_dir = s.get(Self::TEMP_DIR, "");
            let dir = java_trim(&raw_dir);
            if !dir.is_empty() {
                let p = PathBuf::from(dir);
                // Note: IOException and RuntimeException share this error path. java.io.tmpdir
                // maps to TMPDIR and opensuite.tempMode is exposed as an environment property.
                let applied = (|| -> std::io::Result<()> {
                    fs::create_dir_all(&p)?;
                    let writable = fs::metadata(&p)
                        .map(|m| {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                m.permissions().mode() & 0o222 != 0
                            }
                            #[cfg(not(unix))]
                            {
                                !m.permissions().readonly()
                            }
                        })
                        .unwrap_or(false);
                    if p.is_dir() && writable {
                        let absolute = if p.is_absolute() {
                            p.clone()
                        } else {
                            std::env::current_dir()?.join(&p)
                        };
                        std::env::set_var("TMPDIR", &absolute);
                        #[cfg(windows)]
                        {
                            std::env::set_var("TMP", &absolute);
                            std::env::set_var("TEMP", &absolute);
                        }
                        std::env::set_var("opensuite.tempMode", "custom"); // the engine then works there too
                    } else {
                        debug::log(&format!(
                            "temporary files location is not a writable folder, using the default: {}",
                            dir
                        ));
                    }
                    Ok(())
                })();
                if let Err(e) = applied {
                    debug::log(&format!(
                        "temporary files location cannot be used, using the default: {} ({})",
                        dir, e
                    ));
                }
            }
        }
        std::env::temp_dir().to_string_lossy().into_owned()
    }

    /// Half of the machine's memory in MB: what the launchers allow unless told otherwise.
    pub fn half_of_system_memory_mb() -> i32 {
        // Note: com.sun.management.OperatingSystemMXBean → sysinfo's physical-memory report.
        if let Ok(mut system) = System::new_all() {
            system.refresh_memory();
            return (system.total_memory() / (2 * 1024 * 1024)) as i32;
        }
        // Note: Rust has no Runtime.maxMemory fallback; no OS memory report means no limit.
        0
    }

    /// Write, or remove, the file through which the launchers learn the memory
    /// limit; it applies from the next launch. Returns the limit written in MB,
    /// or 0 when the launchers are left to use half of the system memory.
    pub fn write_memory_file(s: &Settings, home: &Path) -> i32 {
        let file = home.join(Self::MEMORY_FILE);
        let mut mb = if s.get(Self::MEMORY_MODE, "half") == "custom" {
            s.get_int(Self::MEMORY_MB, 0)
        } else {
            0
        };
        // Below this the suite cannot start at all; a typo must not lock the owner out.
        if mb != 0 && mb < 256 {
            mb = 256;
        }
        let written = (|| -> std::io::Result<()> {
            if mb == 0 {
                match fs::remove_file(&file) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    result => result,
                }
            } else {
                fs::create_dir_all(home)?;
                fs::write(&file, format!("{}\n", mb).as_bytes())
            }
        })();
        if let Err(e) = written {
            debug::error(
                "could not record the memory limit for the next launch",
                Some(&e.to_string()),
            );
        }
        mb
    }

    /// The limit in the launchers' memory file in MB, or 0 when there is none.
    pub fn memory_file_mb() -> i32 {
        let read = (|| -> Option<i32> {
            // Note: System.getProperty("user.home") maps to HOME, or USERPROFILE on Windows.
            #[cfg(windows)]
            let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
            #[cfg(not(windows))]
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
            let v = fs::read_to_string(
                PathBuf::from(home)
                    .join(".opensuite")
                    .join(Self::MEMORY_FILE),
            )
            .ok()?;
            let mb = java_trim(&v).parse::<i32>().ok()?;
            Some(if mb >= 256 { mb } else { 0 })
        })();
        read.unwrap_or(0)
    }

    /// Start the performance log; it writes only while the setting is on.
    pub fn start_performance_log(ctx: SuiteContext) {
        let mut logger = LOGGER.lock().unwrap_or_else(|e| e.into_inner());
        if logger.is_some() {
            return;
        }
        let handle = thread::Builder::new()
            .name("performance-log".to_string())
            .spawn(move || loop {
                // Note: std threads have no interrupt(); an uninterrupted sleep is the same
                // normal path, and a detached Rust thread does not keep the process alive.
                thread::sleep(Duration::from_secs(60));
                let logged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    Self::log_performance(&ctx)
                }));
                if let Err(e) = logged {
                    let detail = e
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| e.downcast_ref::<String>().cloned())
                        .unwrap_or_default();
                    debug::error("performance log", Some(&detail));
                }
            })
            .unwrap();
        // Note: the Java daemon Thread field becomes its JoinHandle; holding it records that
        // the logger was started without joining it or keeping the process alive.
        *logger = Some(handle);
    }

    /// One line of the log, if the setting is on. Returns the file written to, or null.
    pub fn log_performance(ctx: &SuiteContext) -> Option<PathBuf> {
        let s = ctx.settings();
        if !s.get_bool(Self::LOG_LOCAL, false) {
            return None;
        }
        // Note: Java concatenates a missing user.home as "null"; HOME/USERPROFILE is the
        // corresponding process setting here.
        #[cfg(windows)]
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| "null".to_string());
        #[cfg(not(windows))]
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| "null".to_string());
        let default_dir = format!("{}/.opensuite/logs", home);
        let raw_dir = s.get(Self::LOG_DIR, &default_dir);
        let dir = java_trim(&raw_dir);
        if dir.is_empty() {
            return None;
        }
        // Note: Runtime heap statistics have no Rust counterpart. The process resident size
        // stands in for heap_used_mb and the machine's memory for heap_max_mb. Linux task count
        // includes the main thread here; other platforms have no std thread enumeration and use 1.
        let mb = 1024 * 1024;
        let (heap_used, heap_max, threads) = match System::new_all() {
            Ok(mut rt) => {
                rt.refresh_memory();
                let heap_max = rt.total_memory() / mb;
                match rt.process(Pid::from_u32(std::process::id())) {
                    Some(process) => (
                        process.memory() / mb,
                        heap_max,
                        process.tasks().map(|t| t.len() + 1).unwrap_or(1),
                    ),
                    None => (0, heap_max, 1),
                }
            }
            Err(_) => (0, 0, 1),
        };
        let now = Local::now().naive_local();
        let line = format!(
            "{}\theap_used_mb={}\theap_max_mb={}\tthreads={}\thistory_items={}\tissues={}\ttasks={}\n",
            now.format("%Y-%m-%dT%H:%M:%S"),
            heap_used,
            heap_max,
            threads,
            ctx.store().all().len(),
            ctx.issues().len(),
            ctx.tasks().len()
        );
        let written = (|| -> std::io::Result<PathBuf> {
            let folder = PathBuf::from(dir);
            fs::create_dir_all(&folder)?;
            let file = folder.join(format!("performance-{}.log", now.format("%Y-%m-%d")));
            let mut out = OpenOptions::new().create(true).append(true).open(&file)?;
            out.write_all(line.as_bytes())?;
            Ok(file)
        })();
        match written {
            Ok(file) => Some(file),
            Err(e) => {
                debug::error(
                    &format!("could not write the performance log to {}", dir),
                    Some(&e.to_string()),
                );
                None
            }
        }
    }
}

// ---- the local performance log ----

// Note: Java's private static Thread logger; a Mutex also supplies synchronized method entry.
static LOGGER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

// Note: Java String.trim() removes code units <= U+0020 rather than all Rust whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}
