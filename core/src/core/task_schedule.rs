//! Settings > Tasks > Schedule tasks. Each row holds a time, whether it repeats
//! and what to do: pause the tasks, resume them, or scan a URL. A time is
//! "HH:mm" (today, or every day) or "yyyy-MM-dd HH:mm" (that day only).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread;
use std::time::Duration;

use chrono::{Days, Local, NaiveDate, NaiveDateTime, NaiveTime};
use regex::Regex;

use super::suite_context::SuiteContext;

// Note: Java's private TaskSchedule() {} constructor has no Rust counterpart; the type has no state.
pub struct TaskSchedule;

/// One row of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub time: String,
    pub repeat: String,
    pub task: String,
}

impl Entry {
    pub fn new(time: String, repeat: String, task: String) -> Self {
        Self { time, repeat, task }
    }

    pub fn time(&self) -> &str {
        &self.time
    }

    pub fn repeat(&self) -> &str {
        &self.repeat
    }

    pub fn task(&self) -> &str {
        &self.task
    }

    pub fn daily(&self) -> bool {
        java_strip(&self.repeat).eq_ignore_ascii_case(TaskSchedule::DAILY)
    }
}

impl TaskSchedule {
    pub const KEY: &'static str = "tasks.schedule";
    pub const ONCE: &'static str = "Once";
    pub const DAILY: &'static str = "Daily";
    pub const PAUSE: &'static str = "Pause tasks";
    pub const RESUME: &'static str = "Resume tasks";

    const DAY_TIME: &'static str = "%Y-%m-%d %H:%M";
    const TIME: &'static str = "%H:%M";

    /// The rows as stored: one per line, cells parted by tabs. Rows without a time or a task are dropped.
    pub fn parse(stored: Option<&str>) -> Vec<Entry> {
        let mut out = Vec::new();
        let Some(stored) = stored else {
            return out;
        };
        for line in stored.split('\n') {
            let c: Vec<&str> = line.split('\t').collect();
            if c.len() < 3 || java_is_blank(c[0]) || java_is_blank(c[2]) {
                continue;
            }
            out.push(Entry::new(
                java_strip(c[0]).to_string(),
                java_strip(c[1]).to_string(),
                java_strip(c[2]).to_string(),
            ));
        }
        out
    }

    pub fn format(entries: &[Entry]) -> String {
        let mut b = String::new();
        for e in entries {
            if !b.is_empty() {
                b.push('\n');
            }
            b.push_str(&e.time);
            b.push('\t');
            b.push_str(&e.repeat);
            b.push('\t');
            b.push_str(&e.task);
        }
        b
    }

    /// When the entry falls on the given day, or None when it does not (a dated
    /// entry on another day) or its time cannot be read.
    pub(crate) fn on(e: &Entry, day: NaiveDate) -> Option<NaiveDateTime> {
        if e.time.contains('-') {
            let at = NaiveDateTime::parse_from_str(&e.time, Self::DAY_TIME).ok()?;
            if e.daily() {
                Some(NaiveDateTime::new(day, at.time()))
            } else if at.date() == day {
                Some(at)
            } else {
                None
            }
        } else {
            let t = NaiveTime::parse_from_str(&e.time, Self::TIME).ok()?;
            Some(NaiveDateTime::new(day, t))
        }
    }

    /// The entries whose time lies after `since` and no later than `now`.
    pub fn due(entries: &[Entry], since: NaiveDateTime, now: NaiveDateTime) -> Vec<Entry> {
        let mut out = Vec::new();
        for e in entries {
            let mut d = since.date();
            while d <= now.date() {
                if let Some(at) = Self::on(e, d) {
                    if at > since && at <= now {
                        out.push(e.clone());
                        break;
                    }
                }
                let Some(next) = d.checked_add_days(Days::new(1)) else {
                    break;
                };
                d = next;
            }
        }
        out
    }

    /// What is left once the due entries have run: an entry that does not repeat is spent.
    pub fn remaining(entries: &[Entry], ran: &[Entry]) -> Vec<Entry> {
        let mut out = entries.to_vec();
        for e in ran {
            if !e.daily() {
                if let Some(i) = out.iter().position(|x| x == e) {
                    out.remove(i);
                }
            }
        }
        out
    }

    /// Check the schedule every half minute and carry out what has fallen due.
    pub fn start(ctx: SuiteContext) {
        let mut last = Local::now().naive_local();
        let _ = thread::Builder::new()
            .name("task-schedule".to_string())
            .spawn(move || loop {
                // Note: std threads have no interrupt(); a detached Rust thread matches daemon exit.
                thread::sleep(Duration::from_secs(30));
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    let now = Local::now().naive_local();
                    let all = Self::parse(Some(&ctx.settings().get(Self::KEY, "")));
                    let ran = Self::due(&all, last, now);
                    last = now;
                    for e in &ran {
                        Self::run(&ctx, e);
                    }
                    let left = Self::remaining(&all, &ran);
                    if left.len() != all.len() {
                        ctx.settings().set(Self::KEY, &Self::format(&left));
                    }
                }));
                if let Err(ex) = outcome {
                    let msg = ex
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| ex.downcast_ref::<String>().cloned())
                        .unwrap_or_default();
                    ctx.alert(
                        Some("Tasks"),
                        Some(&format!("Scheduled task failed: {}", msg)),
                    );
                }
            });
    }

    fn run(ctx: &SuiteContext, e: &Entry) {
        let task = e.task();
        ctx.alert(Some("Tasks"), Some(&format!("Scheduled task: {}", task)));
        if task.eq_ignore_ascii_case(Self::PAUSE) {
            ctx.pause_all_tasks();
        } else if task.eq_ignore_ascii_case(Self::RESUME) {
            ctx.resume_all_tasks();
        } else {
            let re = Regex::new(r"(?i-u)\Ahttps?://[^\r\n]*\z").unwrap();
            let url = if re.is_match(task) {
                task.to_string()
            } else {
                format!("https://{}", task)
            };
            ctx.launch_scan(Some(&url), true);
        }
    }
}

// Note: Java String.strip / isBlank use Character.isWhitespace.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

fn java_strip(s: &str) -> &str {
    s.trim_matches(java_is_whitespace)
}

fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}
