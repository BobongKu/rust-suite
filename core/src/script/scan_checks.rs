//! Runs the switched-on scan checks on the messages a scan, the live audit or
//! the history gives them, and turns what they return into findings.
//!
//! Nothing here waits for a check: the proxy and the scanner only hand a
//! message to a queue, and one worker thread of its own does the rest. A check
//! that fails five messages in a row, or that cannot be interrupted when its
//! time is up, is switched off; the others carry on.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::core::debug;
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::issue::{
    Confidence as CoreConfidence, Dedupe as CoreDedupe, Issue as CoreIssue,
    Severity as CoreSeverity,
};
use crate::core::log_entry::LogEntry;
use crate::core::message_store::{Listener as MessageStoreListener, MessageStore};
use crate::script::api::http_request::HttpRequest;
use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::http_response::HttpResponse;
use crate::script::api::issue::{
    Confidence as ScriptConfidence, Dedupe as ScriptDedupe, Issue as ScriptIssue,
    Severity as ScriptSeverity,
};
use crate::script::api::utilities::Utilities;
use crate::script::body_decoder::BodyDecoder;
use crate::script::check_fn::CheckFn;
use crate::script::compiled::Compiled;
use crate::script::enabled_scripts::EnabledScripts;
use crate::script::script_compiler::ScriptCompiler;
use crate::script::script_library::ScriptLibrary;
use crate::script::script_runner::{self, ScriptRunner};

/// Where findings go, are counted and are taken back from: the suite's issue set, or a list in a test.
/// The two counting functions take a test of an issue and give how many issues passed it.
// Note: Java's Consumer/Predicate/ToIntFunction become callable trait objects. An issue is
// handed over by value because Rust has no Java object references and core::Issue is not Clone.
pub struct Findings {
    pub add: Arc<dyn Fn(CoreIssue) + Send + Sync>,
    pub count_where: Arc<dyn Fn(&dyn Fn(&CoreIssue) -> bool) -> i32 + Send + Sync>,
    pub remove_where: Arc<dyn Fn(&dyn Fn(&CoreIssue) -> bool) -> i32 + Send + Sync>,
}

/// What is known of one check, for the library to show.
// Note: Java's record components are public fields; PartialEq/Eq are the record's value equality.
#[derive(PartialEq, Eq)]
pub struct Status {
    pub switched_off: bool,
    pub off_reason: String,
    pub off_at: i64,
    pub last_run_at: i64,
    pub last_scope: String,
    pub checked: i32,
    pub findings: i32,
    pub failed: i32,
    pub last_error: String,
}

/// The result of a run over the history.
// Note: Java's record components are public fields; PartialEq/Eq are the record's value equality.
#[derive(PartialEq, Eq)]
pub struct Run {
    pub checked: i32,
    pub findings: i32,
    pub failed: i32,
    pub stopped: bool,
}

pub(crate) const QUEUE_SIZE: i32 = 1000;
pub(crate) const MAX_BODY: i32 = 2 * 1024 * 1024;
pub(crate) const MAX_ISSUES: i32 = 10;
pub(crate) const MAX_TITLE: i32 = 200;
pub(crate) const MAX_TEXT: i32 = 4096;
pub(crate) const MAX_EVIDENCE: i32 = 2048;
pub(crate) const FAILURES_IN_A_ROW: i32 = 5;

/// A message to check. `check_scope`: the live audit's messages are tested against the scope on the
/// worker, a scan's already were.
// Note: the null entry of close's wake-up job is Option::None.
struct Job {
    entry: Option<LogEntry>,
    source: String,
    check_scope: bool,
    generation: i32,
}

// Note: Active and its Compiled<CheckFn> are shared by the worker and the runner's 'static
// threads, so the Java object reference is an Arc.
struct Active {
    name: String,
    // Note: retained because it is a Java record component, although ScanChecks never reads it.
    #[allow(dead_code)]
    source: String,
    compiled: Compiled<Box<dyn CheckFn>>,
}

/// What one message gave: how many checks ran, findings and failures, and whether the run should end here.
// Note: the record's four-argument canonical constructor is Rust's struct literal.
#[derive(Clone, Copy)]
struct Counts {
    checked: i32,
    findings: i32,
    failed: i32,
    cut: bool,
}

impl Counts {
    const NONE: Counts = Counts {
        checked: 0,
        findings: 0,
        failed: 0,
        cut: false,
    };
}

/// What the worker, the history run and the library all read and write, so every field is atomic.
struct State {
    in_a_row: AtomicI32,
    checked: AtomicI32,
    findings: AtomicI32,
    failed: AtomicI32,
    last_run_at: AtomicI64,
    off_at: AtomicI64,
    switched_off: AtomicBool,
    // Note: Java's volatile String references are lock-protected Strings; reads and writes clone
    // the whole reference/value, never a partially updated String. monitor is State's Java monitor.
    off_reason: RwLock<String>,
    last_scope: RwLock<String>,
    last_error: RwLock<String>,
    monitor: Mutex<()>,
}

impl State {
    fn new() -> State {
        State {
            in_a_row: AtomicI32::new(0),
            checked: AtomicI32::new(0),
            findings: AtomicI32::new(0),
            failed: AtomicI32::new(0),
            last_run_at: AtomicI64::new(0),
            off_at: AtomicI64::new(0),
            switched_off: AtomicBool::new(false),
            off_reason: RwLock::new(String::new()),
            last_scope: RwLock::new(String::new()),
            last_error: RwLock::new(String::new()),
            monitor: Mutex::new(()),
        }
    }

    /// The user fixed it and ticked it: it gets a fresh start.
    fn reenable(&self) {
        self.switched_off.store(false, Ordering::SeqCst);
        self.in_a_row.store(0, Ordering::SeqCst);
    }

    /// A message is about to be checked as part of `scope`; the counts shown are those of the latest scope.
    fn begin(&self, scope: &str) {
        {
            let mut last_scope = self.last_scope.write().unwrap_or_else(|e| e.into_inner());
            if scope != *last_scope {
                *last_scope = scope.to_string();
                self.checked.store(0, Ordering::SeqCst);
                self.findings.store(0, Ordering::SeqCst);
                self.failed.store(0, Ordering::SeqCst);
            }
        }
        self.last_run_at
            .store(current_time_millis(), Ordering::SeqCst);
        self.checked.fetch_add(1, Ordering::SeqCst);
    }
}

// Note: Java's ArrayBlockingQueue(QUEUE_SIZE), with offer/take/clear. std's channel cannot clear
// a queue shared with its receiving worker, so a bounded VecDeque and Condvar preserve those operations.
struct JobQueue {
    jobs: Mutex<VecDeque<Job>>,
    wake: Condvar,
}

impl JobQueue {
    fn new() -> JobQueue {
        JobQueue {
            jobs: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
        }
    }

    fn offer(&self, job: Job) -> bool {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if jobs.len() >= QUEUE_SIZE as usize {
            return false;
        }
        jobs.push_back(job);
        self.wake.notify_one();
        true
    }

    // Note: BlockingQueue.take waits while the bounded queue is empty.
    fn take(&self) -> Job {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(job) = jobs.pop_front() {
                return job;
            }
            jobs = self.wake.wait(jobs).unwrap_or_else(|e| e.into_inner());
        }
    }

    // Note: BlockingQueue.clear drops every job still waiting, not the job under way.
    fn clear(&self) {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

pub struct ScanChecks {
    compiler: Arc<ScriptCompiler>,
    library: Arc<ScriptLibrary>,
    enabled: Arc<EnabledScripts>,
    findings: Findings,
    alert: Arc<dyn Fn(&str) + Send + Sync>,
    in_scope: Arc<dyn Fn(&HttpService, &str) -> bool + Send + Sync>,
    store: Arc<MessageStore>,
    runner: ScriptRunner,
    watch_millis: i64,

    queue: JobQueue,
    states: Mutex<HashMap<String, Arc<State>>>,
    generation: AtomicI32,
    dropped: AtomicI32,
    skipped: AtomicI32,
    snapshot: RwLock<Vec<Arc<Active>>>,
    changes: AtomicI64,     // counts what the library and the UI said had changed
    built_for: AtomicI64,   // the count the snapshot was made for
    built_stamp: AtomicI64, // what the library and the choice looked like then
    looked_at: AtomicI64,   // when they were last looked at
    none: AtomicBool, // the snapshot had no check in it: messages are queued only now and then, to look again
    closed: AtomicBool,
    worker: Mutex<Option<JoinHandle<()>>>,
    live: Mutex<Option<Arc<dyn MessageStoreListener>>>,
    // Note: the synchronized methods in Java all use this object's monitor.
    monitor: Mutex<()>,
}

impl ScanChecks {
    /// `in_scope` is applied to the live audit's messages; `timeout_millis` is what a check is given
    /// on one message, `grace_millis` how long it has to end after being told, and `watch_millis` how
    /// seldom the library's files are looked at for an outside edit.
    // Note: Java's worker and anonymous listener capture this object. The constructor returns the
    // Arc that gives those threads the same shared ownership; the other Arc arguments are the same
    // shared Java references to the compiler, library, choice and store.
    pub fn new(
        compiler: Arc<ScriptCompiler>,
        library: Arc<ScriptLibrary>,
        enabled: Arc<EnabledScripts>,
        findings: Findings,
        alert: Arc<dyn Fn(&str) + Send + Sync>,
        in_scope: Arc<dyn Fn(&HttpService, &str) -> bool + Send + Sync>,
        store: Arc<MessageStore>,
        timeout_millis: i64,
        grace_millis: i64,
        watch_millis: i64,
    ) -> Arc<ScanChecks> {
        Arc::new(ScanChecks {
            compiler,
            library,
            enabled,
            findings,
            alert,
            in_scope,
            store,
            runner: ScriptRunner::new_with_grace(timeout_millis, grace_millis),
            watch_millis,
            queue: JobQueue::new(),
            states: Mutex::new(HashMap::new()),
            generation: AtomicI32::new(0),
            dropped: AtomicI32::new(0),
            skipped: AtomicI32::new(0),
            snapshot: RwLock::new(Vec::new()),
            changes: AtomicI64::new(0),
            built_for: AtomicI64::new(-1),
            built_stamp: AtomicI64::new(0),
            looked_at: AtomicI64::new(nano_time()),
            none: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            worker: Mutex::new(None),
            live: Mutex::new(None),
            monitor: Mutex::new(()),
        })
    }

    // ---- handing messages over

    /// Hand over a message of a scan, as `source` ("Scan 3"). Never waits; false when it was not queued.
    pub fn submit(self: &Arc<Self>, entry: LogEntry, source: &str) -> bool {
        self.offer(Job {
            entry: Some(entry),
            source: source.to_string(),
            check_scope: false,
            generation: self.generation.load(Ordering::SeqCst),
        })
    }

    fn offer(self: &Arc<Self>, job: Job) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        // Nothing is switched on: nothing to queue, except one message in a while, which makes the worker look again.
        if self.none.load(Ordering::SeqCst)
            && nano_time().wrapping_sub(self.looked_at.load(Ordering::SeqCst)) / 1_000_000
                < self.watch_millis
        {
            return false;
        }
        self.start_worker();
        if self.queue.offer(job) {
            return true;
        }
        self.dropped.fetch_add(1, Ordering::SeqCst);
        false
    }

    /// Messages that were not checked because the queue was full, or the lane was held up.
    pub fn dropped(&self) -> i32 {
        self.dropped.load(Ordering::SeqCst)
    }

    /// Messages that were not checked because their body, decoded, was over the limit.
    pub fn skipped(&self) -> i32 {
        self.skipped.load(Ordering::SeqCst)
    }

    /// True while scripts that could not be stopped are still running and no more are started.
    pub fn paused(&self) -> bool {
        self.runner.abandoned() >= script_runner::MAX_ABANDONED
    }

    /// Which checks are switched on, shared with the library's ticks.
    pub fn enabled(&self) -> &EnabledScripts {
        &self.enabled
    }

    /// True while proxied traffic is being checked.
    // Note: Java's synchronized isLive takes the same monitor as live below.
    pub fn is_live(&self) -> bool {
        let _held = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// The library or the choice of checks changed: the next message sees the new set at once. A check
    /// that switched itself off is given another chance when its name is given (the user fixed and ticked it).
    pub fn library_changed(&self, name: Option<&str>) {
        if let Some(name) = name {
            let st = self
                .states
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(name)
                .cloned();
            if let Some(st) = st {
                st.reenable();
            }
        }
        self.none.store(false, Ordering::SeqCst);
        self.changes.fetch_add(1, Ordering::SeqCst);
    }

    /// The history was replaced (a project was opened): queued work and the work under way belong to the old one.
    pub fn generation_changed(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.queue.clear();
    }

    /// Check the proxy's traffic as it passes, in scope, or stop doing so.
    pub fn live(self: &Arc<Self>, on: bool) {
        let _held = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if on && live.is_none() {
            // Note: Java's anonymous MessageStore.Listener is this local listener type.
            struct LiveListener {
                checks: Arc<ScanChecks>,
            }
            impl MessageStoreListener for LiveListener {
                fn entry_added(&self, e: &LogEntry) {
                    if e.tool() == "proxy" {
                        self.checks.offer(Job {
                            entry: Some(e.clone()),
                            source: "Live audit".to_string(),
                            check_scope: true,
                            generation: self.checks.generation.load(Ordering::SeqCst),
                        });
                    }
                }
                // Note: Java's intentionally empty entryUpdated override.
                fn entry_updated(&self, _e: &LogEntry) {}
            }
            let listener: Arc<dyn MessageStoreListener> = Arc::new(LiveListener {
                checks: Arc::clone(self),
            });
            *live = Some(Arc::clone(&listener));
            self.store.add_listener(listener);
        } else if !on && live.is_some() {
            let listener = live.as_ref().unwrap().clone();
            self.store.remove_listener(&listener);
            *live = None;
        }
    }

    // ---- what the library shows

    pub fn status(&self, name: &str) -> Status {
        let s = self
            .states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned();
        let Some(s) = s else {
            return Status {
                switched_off: false,
                off_reason: String::new(),
                off_at: 0,
                last_run_at: 0,
                last_scope: String::new(),
                checked: 0,
                findings: 0,
                failed: 0,
                last_error: String::new(),
            };
        };
        let status = Status {
            switched_off: s.switched_off.load(Ordering::SeqCst),
            off_reason: s
                .off_reason
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            off_at: s.off_at.load(Ordering::SeqCst),
            last_run_at: s.last_run_at.load(Ordering::SeqCst),
            last_scope: s
                .last_scope
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            checked: s.checked.load(Ordering::SeqCst),
            findings: s.findings.load(Ordering::SeqCst),
            failed: s.failed.load(Ordering::SeqCst),
            last_error: s
                .last_error
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        };
        status
    }

    /// How many findings the check has raised that are still in the issue set.
    pub fn finding_count(&self, check: &str) -> i32 {
        (self.findings.count_where)(&|i: &CoreIssue| i.check() == Some(check))
    }

    /// Take the findings of one check out of the issue set; how many were taken out.
    pub fn remove_findings(&self, check: &str) -> i32 {
        (self.findings.remove_where)(&|i: &CoreIssue| i.check() == Some(check))
    }

    // ---- running over the history

    /// Run one check, as saved, on the in-scope proxy and crawl history, on the caller's thread. The
    /// check need not be switched on. The counts of this run do not mix with the worker's messages.
    pub fn run_on_history(&self, name: &str, stopped: impl Fn() -> bool) -> Run {
        let gen = self.generation.load(Ordering::SeqCst);
        let source = self.library.scripts().get(name).cloned();
        let state = self.state(name);
        let Some(source) = source else {
            *state.last_error.write().unwrap_or_else(|e| e.into_inner()) =
                "the script was not found".to_string();
            return Run {
                checked: 0,
                findings: 0,
                failed: 1,
                stopped: false,
            };
        };
        let check = Arc::new(Active {
            name: name.to_string(),
            source: source.clone(),
            compiled: self.compiler.compile_check(&source),
        });
        if !check.compiled.ok() {
            // Said once: it would only fail on every message.
            *state.last_error.write().unwrap_or_else(|e| e.into_inner()) =
                check.compiled.errors.join("; ");
            return Run {
                checked: 0,
                findings: 0,
                failed: 1,
                stopped: false,
            };
        }
        let was_on = self.enabled.is_enabled(name, &source);
        if was_on {
            state.reenable();
        }
        let mut checked = 0;
        let mut found = 0;
        let mut failed = 0;
        let mut cut = false;
        for e in self.store.all() {
            if stopped() || gen != self.generation.load(Ordering::SeqCst) {
                cut = true;
                break;
            }
            if e.tool() != "proxy" && e.tool() != "crawl" {
                continue;
            }
            if self.paused() {
                *state.last_error.write().unwrap_or_else(|e| e.into_inner()) =
                    "scripts that could not be stopped are still running: the run was ended"
                        .to_string();
                failed += 1;
                cut = true;
                break;
            }
            let c = self.process(
                &e,
                &format!("Custom check: {}", name),
                "history",
                true,
                gen,
                &[Arc::clone(&check)],
                was_on,
                false,
                &stopped,
            );
            checked += c.checked;
            found += c.findings;
            failed += c.failed;
            if c.cut {
                cut = true;
                break;
            } // a script that will not stop: no more are started for it
            if was_on && state.switched_off.load(Ordering::SeqCst) {
                cut = true;
                break;
            } // it switched itself off: nothing more to run
        }
        *state.last_scope.write().unwrap_or_else(|e| e.into_inner()) = "history".to_string();
        state
            .last_run_at
            .store(current_time_millis(), Ordering::SeqCst);
        state.checked.store(checked, Ordering::SeqCst);
        state.findings.store(found, Ordering::SeqCst);
        state.failed.store(failed, Ordering::SeqCst);
        Run {
            checked,
            findings: found,
            failed,
            stopped: cut,
        }
    }

    // ---- the worker

    fn start_worker(self: &Arc<Self>) {
        if self
            .worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return;
        }
        let _held = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if worker.is_some() || self.closed.load(Ordering::SeqCst) {
            return;
        }
        let checks = Arc::clone(self);
        let t = thread::Builder::new()
            .name("opensuite-scan-checks".to_string())
            .spawn(move || checks.work())
            .expect("opensuite-scan-checks");
        // Note: Java's daemon thread is detached in Rust by dropping its JoinHandle at close.
        *worker = Some(t);
    }

    fn work(&self) {
        while !self.closed.load(Ordering::SeqCst) {
            let job = self.queue.take();
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            if job.generation != self.generation.load(Ordering::SeqCst) {
                continue;
            }
            if self.paused() {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                self.process(
                    job.entry.as_ref().unwrap(),
                    &job.source,
                    &job.source,
                    job.check_scope,
                    job.generation,
                    &self.checks(),
                    true,
                    true,
                    &|| false,
                );
            }));
            if let Err(e) = outcome {
                // Whatever went wrong with this message, the worker goes on to the next.
                let detail = e
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| e.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                debug::error("a scan check could not be run on a message", Some(&detail));
            }
        }
    }

    /// Stop the worker. Returns within a second, whatever a check is doing.
    pub fn close(self: &Arc<Self>) {
        self.closed.store(true, Ordering::SeqCst);
        self.live(false);
        self.queue.clear();
        let w = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(w) = w {
            // Woken, not interrupted: an interrupt that lands while the compiler is working can break the one it shares.
            self.queue.offer(Job {
                entry: None,
                source: String::new(),
                check_scope: false,
                generation: -1,
            });
            // Note: JoinHandle has no join(500). is_finished plus this bounded wait preserves the
            // same 500 ms wait; dropping a still-running handle detaches it instead of blocking close.
            let deadline = Instant::now() + Duration::from_millis(500);
            while !w.is_finished() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(2).min(deadline - now));
            }
            if w.is_finished() {
                let _ = w.join();
            }
        }
    }

    /// The scripts that are switched on, as they are now, rebuilt after a library/UI change or an
    /// outside change to the folder or the stored choice.
    fn checks(&self) -> Vec<Arc<Active>> {
        let c = self.changes.load(Ordering::SeqCst);
        let t = nano_time();
        if self.built_for.load(Ordering::SeqCst) == c
            && t.wrapping_sub(self.looked_at.load(Ordering::SeqCst)) / 1_000_000 < self.watch_millis
        {
            return self
                .snapshot
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
        }
        self.looked_at.store(t, Ordering::SeqCst);
        let stamp = self
            .library
            .stamp()
            .wrapping_mul(31)
            .wrapping_add(self.enabled.stamp());
        if self.built_for.load(Ordering::SeqCst) == c
            && stamp == self.built_stamp.load(Ordering::SeqCst)
        {
            return self
                .snapshot
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
        }
        let mut next = Vec::new();
        for (name, source) in self.library.scripts() {
            if !self.enabled.is_enabled(&name, &source) {
                continue;
            }
            let st = self.state(&name);
            // Ticked again after it switched itself off. Under the lock the switch-off takes: it unticks before it marks.
            let _held = st.monitor.lock().unwrap_or_else(|e| e.into_inner());
            if st.switched_off.load(Ordering::SeqCst) && self.enabled.is_enabled(&name, &source) {
                st.reenable();
            }
            drop(_held);
            next.push(Arc::new(Active {
                name: name.clone(),
                source: source.clone(),
                compiled: self.compiler.compile_check(&source),
            }));
        }
        let empty = next.is_empty();
        *self.snapshot.write().unwrap_or_else(|e| e.into_inner()) = next;
        self.built_for.store(c, Ordering::SeqCst);
        self.built_stamp.store(stamp, Ordering::SeqCst);
        self.none.store(empty, Ordering::SeqCst);
        if self.changes.load(Ordering::SeqCst) != c {
            self.none.store(false, Ordering::SeqCst);
        } // something changed while this was made: look again at once
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn state(&self, name: &str) -> Arc<State> {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(State::new()))
            .clone()
    }

    /// Run each of `checks` on one message and add what they return. `tally` keeps the counts the
    /// library shows as messages go; a history run keeps its own. `stop` ends the running check.
    fn process(
        &self,
        entry: &LogEntry,
        source: &str,
        scope: &str,
        check_scope: bool,
        gen: i32,
        checks: &[Arc<Active>],
        switch_off_on_failure: bool,
        tally: bool,
        stop: &dyn Fn() -> bool,
    ) -> Counts {
        if checks.is_empty() {
            return Counts::NONE;
        }
        let request = entry.request();
        let response = entry.response_for_scanning();
        let (Some(request), Some(response)) = (request, response) else {
            return Counts::NONE;
        };
        if response.status_code() == 101 {
            return Counts::NONE;
        }
        if check_scope && !(self.in_scope)(entry.service(), &request.path()) {
            return Counts::NONE;
        }
        let decoded = BodyDecoder::decode(&response, MAX_BODY);
        if decoded.too_large {
            self.skipped.fetch_add(1, Ordering::SeqCst);
            return Counts::NONE;
        }
        let make_rr = || {
            let service = HttpService::new(
                entry.service().host().to_string(),
                entry.service().port(),
                entry.service().secure(),
            );
            HttpRequestResponse::new(
                Some(HttpRequest::of(Some(service), Some(request.copy()))),
                Some(HttpResponse::of(Some(&decoded.message))),
            )
        };
        let mut rr = Some(make_rr());

        let mut checked = 0;
        let mut found = 0;
        let mut failed = 0;
        let mut cut = false;
        for check in checks {
            let st = self.state(&check.name);
            if st.switched_off.load(Ordering::SeqCst) && switch_off_on_failure {
                continue;
            }
            if tally {
                st.begin(scope);
            }
            checked += 1;

            let mut problem = None;
            let mut abandoned = false;
            let mut result = Vec::new();
            if !check.compiled.ok() {
                problem = Some(check.compiled.errors.join("; "));
            } else {
                let utilities = Utilities::new(Box::new(|_s: &str| {}));
                // Note: the runner owns rr for its 'static call and returns it beside the result,
                // preserving the one Java request/response object across ordinary checks. A panic or
                // abandoned thread cannot return it; only then is a fresh pair made for the next check,
                // so no remaining check waits on a script that has already timed out.
                let mut running_rr = rr.take().unwrap_or_else(make_rr);
                let running = Arc::clone(check);
                // The returned list is the script's own object: it is read inside the run, under the time limit and the catch.
                let ran = self.runner.call(
                    move || {
                        let returned = running
                            .compiled
                            .r#fn
                            .check(&mut running_rr, &utilities)
                            .map(|issues| Self::copy_of(Some(issues)));
                        (running_rr, returned)
                    },
                    || self.closed.load(Ordering::SeqCst) || stop(),
                );
                let script_runner::Result {
                    outcome,
                    value,
                    thrown,
                    abandoned: left,
                    ..
                } = ran;
                abandoned = left;
                cut |= abandoned;
                match outcome {
                    script_runner::Outcome::Stopped => {
                        return Counts {
                            checked,
                            findings: found,
                            failed,
                            cut: true,
                        };
                    } // closing, or the user's stop
                    script_runner::Outcome::Timeout => {
                        if let Some((returned, _)) = value {
                            rr = Some(returned);
                        }
                        problem = Some(format!(
                            "timed out after {} s on {}{}",
                            self.runner.timeout_seconds(),
                            request.path(),
                            if abandoned {
                                "; it could not be stopped"
                            } else {
                                ""
                            }
                        ));
                    }
                    script_runner::Outcome::Done => {
                        if let Some(thrown) = thrown {
                            if let Some((returned, _)) = value {
                                rr = Some(returned);
                            }
                            let error = std::io::Error::other(thrown);
                            problem = Some(Self::describe(&error, &check.compiled.class_name));
                        } else if let Some((returned, returned_result)) = value {
                            rr = Some(returned);
                            match returned_result {
                                Ok(returned) => result = returned,
                                Err(error) => {
                                    problem = Some(Self::describe(
                                        error.as_ref(),
                                        &check.compiled.class_name,
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            if let Some(problem) = problem {
                failed += 1;
                if tally {
                    st.failed.fetch_add(1, Ordering::SeqCst);
                }
                *st.last_error.write().unwrap_or_else(|e| e.into_inner()) = problem.clone();
                let row = st.in_a_row.fetch_add(1, Ordering::SeqCst) + 1;
                if switch_off_on_failure && (abandoned || row >= FAILURES_IN_A_ROW) {
                    self.switch_off(
                        &check.name,
                        &st,
                        &if abandoned {
                            problem
                        } else {
                            format!(
                                "failed {} messages in a row: {}",
                                FAILURES_IN_A_ROW, problem
                            )
                        },
                    );
                }
                continue;
            }
            st.in_a_row.store(0, Ordering::SeqCst);
            st.last_error
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            if gen != self.generation.load(Ordering::SeqCst) {
                continue;
            } // the project changed under the run: nothing is added to the new one
            for f in &result {
                (self.findings.add)(Self::map(
                    f,
                    &check.name,
                    source,
                    entry,
                    &request,
                    &decoded.message,
                ));
            }
            if tally {
                st.findings.fetch_add(result.len() as i32, Ordering::SeqCst);
            }
            found += result.len() as i32;
        }
        Counts {
            checked,
            findings: found,
            failed,
            cut,
        }
    }

    fn switch_off(&self, name: &str, st: &State, reason: &str) {
        {
            let _held = st.monitor.lock().unwrap_or_else(|e| e.into_inner());
            if st.switched_off.load(Ordering::SeqCst) {
                return;
            }
            // Unticked first: a rebuild that sees it switched off must not also see it still ticked.
            self.enabled.disable(name);
            st.switched_off.store(true, Ordering::SeqCst);
            *st.off_reason.write().unwrap_or_else(|e| e.into_inner()) = reason.to_string();
            st.off_at.store(current_time_millis(), Ordering::SeqCst);
        }
        self.changes.fetch_add(1, Ordering::SeqCst);
        (self.alert)(&format!(
            "custom check \"{}\" switched off: {}",
            name, reason
        ));
    }

    /// At most `MAX_ISSUES` findings of what a check returned, read off now: a list that misbehaves fails here.
    // Note: Java's nullable List is an Option<Vec>; its object list is statically typed here.
    fn copy_of(returned: Option<Vec<ScriptIssue>>) -> Vec<ScriptIssue> {
        let mut out = Vec::new();
        let Some(returned) = returned else {
            return out;
        };
        let mut looked = 0;
        for issue in returned {
            // Note: Vec<ScriptIssue> already enforces the Java loop's instanceof Issue test;
            // null and other object types cannot be elements of this typed Rust list.
            out.push(issue);
            if out.len() == MAX_ISSUES as usize {
                break;
            }
            looked += 1;
            if looked >= MAX_ISSUES * 10 {
                break;
            }
        }
        out
    }

    // Note: Java's enum valueOf(name) mappings are exhaustive matches between identical variants.
    fn map(
        f: &ScriptIssue,
        check: &str,
        source: &str,
        entry: &LogEntry,
        request: &HttpMessage,
        response: &HttpMessage,
    ) -> CoreIssue {
        let severity = match f.severity() {
            ScriptSeverity::High => CoreSeverity::High,
            ScriptSeverity::Medium => CoreSeverity::Medium,
            ScriptSeverity::Low => CoreSeverity::Low,
            ScriptSeverity::Information => CoreSeverity::Information,
        };
        let confidence = match f.confidence() {
            ScriptConfidence::Certain => CoreConfidence::Certain,
            ScriptConfidence::Firm => CoreConfidence::Firm,
            ScriptConfidence::Tentative => CoreConfidence::Tentative,
        };
        let dedupe = match f.dedupe() {
            ScriptDedupe::Site => CoreDedupe::Site,
            ScriptDedupe::Path => CoreDedupe::Path,
            ScriptDedupe::Param => CoreDedupe::Param,
        };
        let service = HttpService::new(
            entry.service().host().to_string(),
            entry.service().port(),
            entry.service().secure(),
        );
        let mut i = CoreIssue::builder(Some(Self::clamp(f.title(), MAX_TITLE)))
            .severity(Some(severity))
            .confidence(Some(confidence))
            .dedupe(Some(dedupe))
            .service(Some(service))
            .path(Some(request.path()))
            .param(f.param().map(str::to_string))
            .detail(Some(Self::clamp(f.detail(), MAX_TEXT)))
            .remediation(Some(Self::clamp(f.remediation(), MAX_TEXT)))
            .evidence(Some(Self::clamp(f.evidence(), MAX_EVIDENCE)))
            .check(Some(check.to_string()))
            .request(Some(request.copy()))
            .response(Some(response.copy()))
            .build();
        i.set_source(Some(source.to_string()));
        i
    }

    fn clamp(s: &str, max: i32) -> String {
        // Note: Java length/substring count UTF-16 code units. A limit through a surrogate pair
        // leaves a lone surrogate in Java; a Rust String carries U+FFFD in that one position instead.
        if s.encode_utf16().count() > max as usize {
            let units: Vec<u16> = s.encode_utf16().take(max as usize).collect();
            String::from_utf16_lossy(&units)
        } else {
            s.to_string()
        }
    }

    // Note: ScriptEngine is not present on this branch. This is its package-private describe
    // over ScriptRunner's rendered Throwable and CheckFn's boxed error; those Rust error forms carry
    // the message but not Java's exception class simple name. The script-line suffix is unchanged.
    fn describe(t: &dyn std::error::Error, class_name: &str) -> String {
        let line = ScriptCompiler::script_line(class_name, t);
        let message = t.to_string();
        format!(
            "{}{}",
            message,
            if line > 0 {
                format!(" at line {}", line)
            } else {
                String::new()
            }
        )
    }
}

// Note: System.currentTimeMillis(), as epoch milliseconds in an i64 (Java long).
fn current_time_millis() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    }
}

// Note: System.nanoTime(), with one monotonic base for the same elapsed-time comparisons.
fn nano_time() -> i64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as i64
}
