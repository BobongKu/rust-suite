//! Verbose diagnostic logging, enabled with the `--debug` command-line flag. When on,
//! every log line is written to the console and appended to a dated file under
//! `~/.opensuite/logs/`, and uncaught exceptions are appended there too, so a crash or a
//! failed launch leaves a full trace to work from instead of vanishing.
//!
//! Uncaught exceptions are captured on the console even without `--debug`:
//! [`install_uncaught_handler`] is called unconditionally at startup.
//!
//! When off, this is nearly free: [`log`] returns immediately.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static ENABLED: AtomicBool = AtomicBool::new(false);
static FILE: Mutex<Option<File>> = Mutex::new(None);
static LOG_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

const LINE_TS: &str = "HH:mm:ss.SSS";
const FILE_TS: &str = "yyyyMMdd-HHmmss";

// Note: Java's `static synchronized` methods take the Debug class monitor; this one
// mutex stands in for it.
static LOCK: Mutex<()> = Mutex::new(());

pub fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// The file the current session is logging to, or `None` if not enabled.
pub fn log_file() -> Option<PathBuf> {
    LOG_PATH.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Capture every uncaught exception on every thread (the Swing event thread routes here
/// too), so a failure is never a bare stack trace with no context. Installed
/// unconditionally at startup; with `--debug` the trace is also appended to the session
/// log file.
pub fn install_uncaught_handler() {
    // Note: std has panics, not uncaught exceptions. The hook logs the same line and
    // then chains to the previous hook, so the payload, location and trace still reach
    // the console.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("");
        let payload = info.payload();
        let detail = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        let msg = format!("uncaught exception in thread '{}'", name);
        error(&msg, if detail.is_empty() { None } else { Some(&detail) });
        previous(info);
    }));
}

/// Turn on debug logging: open the dated log file.
pub fn enable() {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if enabled() {
        return;
    }
    ENABLED.store(true, Ordering::SeqCst);
    // Note: JDK `System.getProperty("user.home")` has no std equivalent; HOME (or
    // USERPROFILE on Windows) is the same directory.
    let opened: std::io::Result<()> = (|| {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .unwrap_or_default();
        let dir = PathBuf::from(home).join(".opensuite").join("logs");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("opensuite-{}.log", render(FILE_TS, &civil_now())));
        *LOG_PATH.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.clone());
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        *FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
        Ok(())
    })();
    if let Err(e) = opened {
        eprintln!("[debug] could not open log file: {}", e);
    }

    log("debug logging enabled");
    if let Some(path) = log_file() {
        log(&format!("log file: {}", path.display()));
    }
    log(&format!(
        "Open Suite {} | java {} | {} {} | scale uiScale={} scaled={}",
        crate::ui::main::VERSION,
        property("java.version", "?"),
        property("os.name", "?"),
        property("os.version", "?"),
        property("sun.java2d.uiScale", "?"),
        property("opensuite.scaled", "?"),
    ));
}

/// Write a timestamped line to the console and the log file (no-op unless enabled).
pub fn log(msg: &str) {
    if !enabled() {
        return;
    }
    let line = format!("[{}] {}", render(LINE_TS, &civil_now()), msg);
    eprintln!("{}", line);
    let mut guard = FILE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(f) = guard.as_mut() {
        let _ = writeln!(f, "{}", line);
        let _ = f.flush();
    }
}

/// Log a message and a full stack trace. Always prints, so crashes are never silent.
// Note: a JDK Throwable has no std counterpart; the caller passes the rendered trace.
pub fn error(msg: &str, ex: Option<&str>) {
    let line = format!("[{}] ERROR: {}", render(LINE_TS, &civil_now()), msg);
    eprintln!("{}", line);
    if let Some(trace) = ex {
        eprintln!("{}", trace);
    }
    let written = {
        let mut guard = FILE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            Some(f) => {
                let _ = writeln!(f, "{}", line);
                if let Some(trace) = ex {
                    let _ = writeln!(f, "{}", trace);
                }
                let _ = f.flush();
                true
            }
            None => false,
        }
    };
    if !written && KEEP_ERRORS.load(Ordering::SeqCst) {
        keep(&line, ex);
    }
}

static KEEP_ERRORS: AtomicBool = AtomicBool::new(false);

/// Have errors kept on disk when no debug log is open. The program asks for this as it
/// starts; its tests do not.
pub fn keep_errors_on_disk() {
    KEEP_ERRORS.store(true, Ordering::SeqCst);
}

const ERRORS_MAX: u64 = 512 * 1024;

/// Without `--debug` there is no session log, and a copy started from a desktop icon has
/// no console either. Errors are then kept in one small file,
/// `~/.opensuite/logs/errors.log`, started afresh when it grows large, so that a failure
/// can still be looked into afterwards.
fn keep(line: &str, ex: Option<&str>) {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = (|| -> std::io::Result<()> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .unwrap_or_default();
        let dir = PathBuf::from(home).join(".opensuite").join("logs");
        std::fs::create_dir_all(&dir)?;
        let f = dir.join("errors.log");
        let fresh = !f.exists() || std::fs::metadata(&f)?.len() > ERRORS_MAX;
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .append(!fresh)
            .truncate(fresh)
            .open(&f)?;
        writeln!(out, "{} {}", render("yyyy-MM-dd", &civil_now()), line)?;
        if let Some(trace) = ex {
            writeln!(out, "{}", trace)?;
        }
        out.flush()?;
        Ok(())
    })();
    // the console still has it
}

// Note: JDK system properties (`-Dname=value`) have no std equivalent; the same
// names are read from the environment and fall back like System.getProperty(name, def).
fn property(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

// Note: the fields a JDK `LocalDateTime.now()` would carry.
struct Civil {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    millis: u32,
}

// Note: JDK `LocalDateTime.now()` reads the machine's local wall clock, while
// std::time has only UTC instants, so these timestamps are UTC. Fractional seconds keep
// the millisecond the two DateTimeFormatter patterns ask for.
fn civil_now() -> Civil {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    Civil {
        year,
        month,
        day,
        hour: (rem / 3_600) as u32,
        minute: (rem % 3_600 / 60) as u32,
        second: (rem % 60) as u32,
        millis: now.subsec_millis(),
    }
}

// Note: days since 1970-01-01 to a proleptic Gregorian date, so the JDK formatter
// patterns below can be rendered without a date crate.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

// Note: DateTimeFormatter.ofPattern has no std equivalent, so the two patterns above
// and LocalDate.toString()'s `yyyy-MM-dd` are rendered here.
fn render(pattern: &str, c: &Civil) -> String {
    let mut out = String::new();
    let mut rest = pattern;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix("yyyy") {
            out.push_str(&format!("{:04}", c.year));
            rest = r;
        } else if let Some(r) = rest.strip_prefix("MM") {
            out.push_str(&format!("{:02}", c.month));
            rest = r;
        } else if let Some(r) = rest.strip_prefix("dd") {
            out.push_str(&format!("{:02}", c.day));
            rest = r;
        } else if let Some(r) = rest.strip_prefix("HH") {
            out.push_str(&format!("{:02}", c.hour));
            rest = r;
        } else if let Some(r) = rest.strip_prefix("mm") {
            out.push_str(&format!("{:02}", c.minute));
            rest = r;
        } else if let Some(r) = rest.strip_prefix("ss") {
            out.push_str(&format!("{:02}", c.second));
            rest = r;
        } else if let Some(r) = rest.strip_prefix("SSS") {
            out.push_str(&format!("{:03}", c.millis));
            rest = r;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}
