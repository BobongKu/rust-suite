//! Settings > Project > Logging: requests and responses written to log
//! files as the tools make them. Each tick box on that page has a file of its
//! own; "All tools" logs every tool's traffic to its file as well.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::SystemTime;

use chrono::{DateTime, Local};

use crate::core::debug;
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;
use crate::core::project_options::ProjectOptions;
use crate::core::settings::Settings;

/// The tools the page lists, by the name their settings use.
pub const TOOLS: [&str; 7] = [
    "all-tools",
    "proxy",
    "scanner",
    "intruder",
    "repeater",
    "sequencer",
    "extensions",
];

const RULE: &str = "======================================================\r\n";

enum Job {
    Append(PathBuf, Vec<u8>, Arc<Mutex<String>>),
    Flush(Sender<()>),
}

pub struct TrafficLog {
    settings: Arc<Settings>,
    writer: Sender<Job>,
    // Note: Java uses a synchronized WeakHashMap keyed by LogEntry identity. Rust has no
    // weak set; the address stands in while the entry is alive. A reused address could suppress
    // one later entry, but the store keeps entries alive for the process in normal use.
    request_done: Mutex<HashSet<usize>>,
    response_done: Mutex<HashSet<usize>>,
    last_error: Arc<Mutex<String>>,
}

impl TrafficLog {
    pub fn key(tool: &str, response: bool) -> String {
        format!(
            "logging.{}.{}",
            tool,
            if response { "responses" } else { "requests" }
        )
    }

    pub fn file_key(tool: &str, response: bool) -> String {
        format!("{}.file", Self::key(tool, response))
    }

    pub fn new(settings: Arc<Settings>) -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        thread::Builder::new()
            .name("traffic-log".to_string())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    match job {
                        Job::Append(path, block, last) => append(&path, &block, &last),
                        Job::Flush(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            })
            .expect("traffic-log writer");
        Self {
            settings,
            writer: tx,
            request_done: Mutex::new(HashSet::new()),
            response_done: Mutex::new(HashSet::new()),
            last_error: Arc::new(Mutex::new(String::new())),
        }
    }

    // Note: Java implements MessageStore.Listener.entryAdded; Rust keeps the method name.
    pub fn entry_added(&self, e: &LogEntry) {
        self.log(e);
    }

    // Note: Java implements MessageStore.Listener.entryUpdated; Rust keeps the method name.
    pub fn entry_updated(&self, e: &LogEntry) {
        self.log(e);
    }

    fn log(&self, e: &LogEntry) {
        if !self.any_on() {
            return;
        }
        let tool = Self::tool_of(e.tool());
        let id = e as *const LogEntry as usize;
        if self.request_done.lock().unwrap().insert(id) {
            if let Some(request) = e.request() {
                self.write(&tool, false, e.service(), e.time(), &e.remote_ip(), &request);
            }
        }
        if let Some(response) = e.response() {
            if response.length() > 0 && self.response_done.lock().unwrap().insert(id) {
                self.write(
                    &tool,
                    true,
                    e.service(),
                    SystemTime::now(),
                    &e.remote_ip(),
                    &response,
                );
            }
        }
    }

    /// Log an exchange a tool made without keeping it in the history.
    // Note: Java public record(String, HttpService, HttpMessage, HttpMessage); nullable
    // messages map to Option.
    pub fn record(
        &self,
        tool: &str,
        svc: &HttpService,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
    ) {
        if !self.any_on() {
            return;
        }
        let now = SystemTime::now();
        if let Some(request) = request {
            self.write(tool, false, svc, now, "", request);
        }
        if let Some(response) = response {
            self.write(tool, true, svc, now, "", response);
        }
    }

    /// A quick answer for the common case that nothing is being logged.
    fn any_on(&self) -> bool {
        for t in TOOLS {
            if self.settings.get(&Self::key(t, false), "false") == "true"
                || self.settings.get(&Self::key(t, true), "false") == "true"
            {
                return true;
            }
        }
        false
    }

    fn write(
        &self,
        tool: &str,
        response: bool,
        svc: &HttpService,
        when: SystemTime,
        ip: &str,
        message: &HttpMessage,
    ) {
        for t in ["all-tools", tool] {
            if self.settings.get(&Self::key(t, response), "false") != "true" {
                continue;
            }
            let path = self.settings.get(&Self::file_key(t, response), "");
            if path.trim().is_empty() {
                continue;
            }
            let block = Self::block(Some(svc), when, ip, message);
            let _ = self.writer.send(Job::Append(
                PathBuf::from(path),
                block,
                Arc::clone(&self.last_error),
            ));
        }
    }

    pub fn block(
        svc: Option<&HttpService>,
        when: SystemTime,
        ip: &str,
        message: &HttpMessage,
    ) -> Vec<u8> {
        let mut head = String::from(RULE);
        let local: DateTime<Local> = when.into();
        head.push_str(&local.format("%-I:%M:%S %p").to_string());
        head.push_str("  ");
        if let Some(svc) = svc {
            head.push_str(&svc.url());
        }
        if !ip.is_empty() {
            head.push_str("  [");
            head.push_str(ip);
            head.push(']');
        }
        head.push_str("\r\n");
        head.push_str(RULE);
        let mut out = head.into_bytes();
        out.extend_from_slice(message.raw());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(RULE.as_bytes());
        out.extend_from_slice(b"\r\n\r\n");
        out
    }

    /// Wait for the writes queued so far; for tests and for shutdown.
    pub fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        if self.writer.send(Job::Flush(tx)).is_ok() {
            let _ = rx.recv();
        }
    }

    /// The settings name of the tool an entry came from.
    pub fn tool_of(entry_tool: &str) -> String {
        if entry_tool == ProjectOptions::AUDIT_TOOL {
            return "scanner".to_string();
        }
        if entry_tool.starts_with("extension") {
            return "extensions".to_string();
        }
        entry_tool.to_string()
    }
}

fn append(path: &PathBuf, block: &[u8], last_error: &Mutex<String>) {
    let result = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(block));
    if let Err(ex) = result {
        // Reported once per file and cause, not once per request.
        let what = format!("{}: {}", path.display(), ex);
        let mut last = last_error.lock().unwrap();
        if *last != what {
            *last = what;
            debug::error(
                &format!("could not write the traffic log {}", path.display()),
                Some(&ex.to_string()),
            );
        }
    }
}

impl crate::core::message_store::Listener for TrafficLog {
    fn entry_added(&self, e: &LogEntry) {
        TrafficLog::entry_added(self, e);
    }

    fn entry_updated(&self, e: &LogEntry) {
        TrafficLog::entry_updated(self, e);
    }
}

