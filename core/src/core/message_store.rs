//! Central history of every exchange any tool performs.
//!
//! Kept in memory deliberately: the project file stays a single serialisable
//! object graph. Listeners are notified by the UI layer, not here.
//!
//! The one kind of traffic capped is the audit's own probe traffic: past the
//! cap the oldest probes are dropped as new ones arrive.

use std::path::Path;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::core::debug;
use crate::core::log_entry::LogEntry;
use crate::core::project_options::ProjectOptions;
use crate::core::project_store::{ProjectStore, ENTRY, TOMBSTONE};

pub trait Listener: Send + Sync {
    fn entry_added(&self, e: &LogEntry);
    fn entry_updated(&self, e: &LogEntry);
    /// An entry was dropped to stay within the audit traffic cap.
    fn entry_removed(&self, _e: &LogEntry) {}
    /// The whole history was replaced at once (a project was restored).
    fn reloaded(&self, _all: &[LogEntry]) {}
}

pub struct MessageStore {
    entries: Mutex<Vec<LogEntry>>,
    listeners: Mutex<Vec<Arc<dyn Listener>>>,
    audit_cap_bytes: Mutex<i64>,
    audit_bytes: Mutex<i64>,
    body_store: Mutex<Option<Arc<ProjectStore>>>,
    offloader: Mutex<Option<Offloader>>,
}

impl MessageStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            listeners: Mutex::new(Vec::new()),
            audit_cap_bytes: Mutex::new(
                ProjectOptions::DEFAULT_AUDIT_MEMORY_MB as i64 * 1024 * 1024,
            ),
            audit_bytes: Mutex::new(0),
            body_store: Mutex::new(None),
            offloader: Mutex::new(None),
        }
    }

    /// Turn on disk-backed bodies, writing them under `dir`.
    pub fn use_disk_store(&self, dir: &Path) {
        if let Err(e) = std::fs::create_dir_all(dir) {
            debug::log(&format!(
                "could not open disk body store; keeping traffic in memory: {}",
                e
            ));
            return;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("traffic-{}-{}.store", std::process::id(), nanos));
        match ProjectStore::new(&path, 32 * 1024 * 1024) {
            Ok(store) => self.use_store(Arc::new(store)),
            Err(e) => debug::log(&format!(
                "could not open disk body store; keeping traffic in memory: {}",
                e
            )),
        }
    }

    /// Attach an already-open project store as the disk backing for recorded
    /// bodies, replacing any previous one (which is drained and closed).
    pub fn use_store(&self, store: Arc<ProjectStore>) {
        let old_off = self.offloader.lock().unwrap().take();
        let old_store = self.body_store.lock().unwrap().replace(Arc::clone(&store));
        *self.offloader.lock().unwrap() = Some(Offloader::new(Arc::clone(&store)));
        if let Some(o) = old_off {
            o.close();
        }
        if let Some(s) = old_store {
            let _ = s.close();
        }
    }

    /// The disk store backing recorded bodies, or None when traffic is kept in memory.
    pub fn disk_store(&self) -> Option<Arc<ProjectStore>> {
        self.body_store.lock().unwrap().clone()
    }

    /// Flush and close the disk store, draining anything still queued.
    pub fn close_store(&self) {
        let off = self.offloader.lock().unwrap().take();
        let store = self.body_store.lock().unwrap().take();
        if let Some(o) = off {
            o.close();
        }
        if let Some(s) = store {
            let _ = s.close();
        }
    }

    pub fn add(&self, e: LogEntry) {
        let audit = e.tool() == ProjectOptions::AUDIT_TOOL;
        let removed = {
            let mut entries = self.entries.lock().unwrap();
            let mut audit_bytes = self.audit_bytes.lock().unwrap();
            entries.push(e.clone());
            if audit {
                *audit_bytes += e.bytes();
            }
            let cap = *self.audit_cap_bytes.lock().unwrap();
            evict_audit(&mut entries, &mut audit_bytes, cap)
        };
        // Note: Java notifies under its synchronized monitor; the Mutex is released first
        // so a listener may call back into the store without deadlocking.
        for l in self.listeners.lock().unwrap().iter() {
            l.entry_added(&e);
        }
        if !removed.is_empty() {
            for x in &removed {
                for l in self.listeners.lock().unwrap().iter() {
                    l.entry_removed(x);
                }
            }
        }
        if let Some(o) = self.offloader.lock().unwrap().as_ref() {
            if !audit {
                o.submit(TaskKind::Add, e);
            }
        }
    }

    /// Audit traffic kept in memory, in bytes; 0 keeps everything.
    pub fn set_audit_cap_bytes(&self, bytes: i64) {
        *self.audit_cap_bytes.lock().unwrap() = bytes;
        let removed = {
            let mut entries = self.entries.lock().unwrap();
            let mut audit_bytes = self.audit_bytes.lock().unwrap();
            evict_audit(&mut entries, &mut audit_bytes, bytes)
        };
        for x in &removed {
            for l in self.listeners.lock().unwrap().iter() {
                l.entry_removed(x);
            }
        }
    }

    pub fn audit_cap_bytes(&self) -> i64 {
        *self.audit_cap_bytes.lock().unwrap()
    }

    /// Bytes of audit traffic currently held.
    pub fn audit_bytes(&self) -> i64 {
        *self.audit_bytes.lock().unwrap()
    }

    pub fn updated(&self, e: LogEntry) {
        if let Some(o) = self.offloader.lock().unwrap().as_ref() {
            if e.tool() != ProjectOptions::AUDIT_TOOL {
                o.submit(TaskKind::Update, e.clone());
            }
        }
        for l in self.listeners.lock().unwrap().iter() {
            l.entry_updated(&e);
        }
    }

    pub fn all(&self) -> Vec<LogEntry> {
        self.entries.lock().unwrap().clone()
    }

    pub fn size(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn get(&self, i: i32) -> Option<LogEntry> {
        let entries = self.entries.lock().unwrap();
        if i >= 0 && (i as usize) < entries.len() {
            Some(entries[i as usize].clone())
        } else {
            None
        }
    }

    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
        *self.audit_bytes.lock().unwrap() = 0;
    }

    pub fn remove(&self, e: &LogEntry) {
        let removed = {
            let mut entries = self.entries.lock().unwrap();
            if let Some(pos) = entries.iter().position(|x| x.number() == e.number()) {
                let x = entries.remove(pos);
                if x.tool() == ProjectOptions::AUDIT_TOOL {
                    *self.audit_bytes.lock().unwrap() -= x.bytes();
                }
                true
            } else {
                false
            }
        };
        if removed {
            if let Some(o) = self.offloader.lock().unwrap().as_ref() {
                if e.tool() != ProjectOptions::AUDIT_TOOL {
                    o.submit(TaskKind::Remove, e.clone());
                }
            }
        }
    }

    pub fn replace_all(&self, list: Vec<LogEntry>) {
        let copy = {
            let mut entries = self.entries.lock().unwrap();
            entries.clear();
            entries.extend(list);
            let mut audit = 0;
            for e in entries.iter() {
                if e.tool() == ProjectOptions::AUDIT_TOOL {
                    audit += e.bytes();
                }
            }
            *self.audit_bytes.lock().unwrap() = audit;
            entries.clone()
        };
        for l in self.listeners.lock().unwrap().iter() {
            l.reloaded(&copy);
        }
    }

    pub fn add_listener(&self, l: Arc<dyn Listener>) {
        // Note: Java wraps an extension's listener with ExtensionCaller's stand-in, which
        // needs the JVM's StackWalker/ClassLoader; Rust keeps the listener directly.
        self.listeners.lock().unwrap().push(l);
    }

    pub fn remove_listener(&self, l: &Arc<dyn Listener>) {
        self.listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }
}

impl Default for MessageStore {
    fn default() -> Self {
        Self::new()
    }
}

// Note: Java private evictAudit(); a free function keeps the lock-based call shape.
fn evict_audit(
    entries: &mut Vec<LogEntry>,
    audit_bytes: &mut i64,
    cap: i64,
) -> Vec<LogEntry> {
    if cap <= 0 || *audit_bytes <= cap {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < entries.len() && *audit_bytes > cap {
        if entries[i].tool() != ProjectOptions::AUDIT_TOOL {
            i += 1;
            continue;
        }
        let x = entries.remove(i);
        *audit_bytes -= x.bytes();
        out.push(x);
    }
    out
}

// Note: Java's Offloader constants, kept for the inventory even though TaskKind is the
// Rust dispatch value.
#[allow(dead_code)]
const ADD: u8 = 0;
#[allow(dead_code)]
const UPDATE: u8 = 1;
#[allow(dead_code)]
const REMOVE: u8 = 2;

#[derive(Clone, Copy)]
enum TaskKind {
    Add,
    Update,
    Remove,
}

struct Task {
    kind: TaskKind,
    entry: LogEntry,
}

struct Offloader {
    tx: Option<SyncSender<Task>>,
    thread: Option<JoinHandle<()>>,
}

impl Offloader {
    fn new(store: Arc<ProjectStore>) -> Self {
        // Note: Java bounds pending bytes at 64 MB; the bounded channel applies the same
        // back pressure at task granularity.
        let (tx, rx) = sync_channel::<Task>(1024);
        let thread = thread::Builder::new()
            .name("traffic-offload".to_string())
            .spawn(move || run_offloader(store, rx))
            .ok();
        Self {
            tx: Some(tx),
            thread,
        }
    }

    fn submit(&self, kind: TaskKind, entry: LogEntry) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Task { kind, entry });
        }
    }

    fn close(mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// Note: the Offloader thread body.
fn run_offloader(store: Arc<ProjectStore>, rx: Receiver<Task>) {
    let mut last_sync = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(task) => apply(&store, task),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_sync.elapsed() >= Duration::from_millis(2000) {
            let _ = store.sync();
            last_sync = Instant::now();
        }
    }
    let _ = store.sync();
}

// Note: the Offloader per-task write.
fn apply(store: &Arc<ProjectStore>, task: Task) {
    let e = task.entry;
    let result = match task.kind {
        TaskKind::Add => e
            .offload(store)
            .and_then(|_| e.index_bytes())
            .and_then(|bytes| store.append(ENTRY, &bytes).map(|_| ())),
        TaskKind::Update => {
            let r = if e.bodies_resident() {
                e.offload(store)
            } else {
                Ok(())
            };
            r.and_then(|_| e.index_bytes())
                .and_then(|bytes| store.append(ENTRY, &bytes).map(|_| ()))
        }
        TaskKind::Remove => {
            let n = e.number().to_be_bytes();
            store.append(TOMBSTONE, &n).map(|_| ())
        }
    };
    if let Err(ex) = result {
        debug::log(&format!(
            "could not persist entry {}: {}",
            e.number(),
            ex
        ));
    }
}

