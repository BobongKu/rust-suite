//! Runs a script on a thread of its own within a time limit. At the limit, or on a stop, the thread
//! is interrupted; one that ignores that cannot be ended, so it is left running and counted, and no
//! longer counted when it ends.
//!
//! This is the one place that knows how to run a script and say what became of it; custom actions
//! and scan checks (and kinds to come) each hold a runner of their own, so that a runaway script of
//! one kind uses up only that kind's allowance of [`MAX_ABANDONED`] threads.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock};
use std::thread::{self, Thread, ThreadId};
use std::time::{Duration, Instant};

pub const MAX_ABANDONED: i32 = 3;
const DEFAULT_GRACE_MILLIS: i64 = 1000;
const RUNNING: i32 = 0;
const FINISHED: i32 = 1;
const ABANDONED: i32 = 2;

// Note: std has no Thread.interrupt flag. Each worker has an atomic flag here so Rhai can
// observe Thread.currentThread().isInterrupted(); interrupt sets the worker's flag and unparks it.
static INTERRUPTS: LazyLock<Mutex<HashMap<ThreadId, Arc<AtomicBool>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Whether the current script worker has been interrupted.
// Note: exposes the registry to the embedded engine's is_interrupted() binding.
pub fn is_interrupted() -> bool {
    let id = thread::current().id();
    INTERRUPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
}

/// How a run ended.
// Note: Java's nested `ScriptRunner.Outcome` is module-level here, since Rust has no nested
// types; the constants keep Java's order, and DONE/TIMEOUT/STOPPED become Rust's CamelCase variants.
// Note: Java enum values are immutable singletons; Copy/PartialEq give the same value use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Timeout,
    Stopped,
}

// Note: Java's enum name is what a message prints (DONE, TIMEOUT, STOPPED); Display keeps it.
impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Outcome::Done => "DONE",
            Outcome::Timeout => "TIMEOUT",
            Outcome::Stopped => "STOPPED",
        })
    }
}

/// How a run ended, and whether this run left a thread behind that would not stop.
///
/// Java record `Ran(Outcome outcome, boolean abandoned)`.
pub struct Ran {
    pub outcome: Outcome,
    pub abandoned: bool,
}

/// What a script returned or threw, and how its run ended.
///
/// Java record `Result<R>(Outcome outcome, R value, Throwable thrown, boolean abandoned, long millis)`.
// Note: the record keeps its Java name; inside this module it shadows std::result::Result,
// which no signature here names. Java's nullable R and Throwable are Options, where None is null;
// a Throwable is carried as its rendered message, as testkit::SmallStack does, because a Rust panic
// payload has no class.
pub struct Result<R> {
    pub outcome: Outcome,
    pub value: Option<R>,
    pub thrown: Option<String>,
    pub abandoned: bool,
    pub millis: i64,
}

/// Runs a script on a thread of its own within a time limit.
pub struct ScriptRunner {
    timeout_millis: i64,
    grace_millis: i64,
    // Note: Java's thread body captures `this`; a Rust thread must be 'static, so the counter
    // both sides touch is shared through an Arc instead.
    abandoned: Arc<AtomicI32>,
}

impl ScriptRunner {
    pub fn new(timeout_millis: i64) -> ScriptRunner {
        ScriptRunner::new_with_grace(timeout_millis, DEFAULT_GRACE_MILLIS)
    }

    /// `grace_millis` is how long a script is given to end after it is interrupted.
    // Note: Java overloads the constructor; Rust has no overloading, so the two-argument form
    // has its own name.
    pub fn new_with_grace(timeout_millis: i64, grace_millis: i64) -> ScriptRunner {
        ScriptRunner {
            timeout_millis,
            grace_millis,
            abandoned: Arc::new(AtomicI32::new(0)),
        }
    }

    /// The time limit in whole seconds, at least one, for a message.
    pub fn timeout_seconds(&self) -> i64 {
        std::cmp::max(1, (self.timeout_millis + 999) / 1000)
    }

    /// Scripts that were stopped, would not end, and are still running.
    pub fn abandoned(&self) -> i32 {
        self.abandoned.load(Ordering::SeqCst)
    }

    /// Run `body` and wait for it, until the limit or until `stopped` is true.
    pub fn run<B, S>(&self, body: B, stopped: S) -> Outcome
    where
        B: FnOnce() + Send + 'static,
        S: Fn() -> bool,
    {
        self.execute(body, stopped).outcome
    }

    /// Run `body`, which may throw, and give what it returned or threw with the outcome. Never throws.
    // Note: Java's Callable throws a Throwable, which is caught into the box; a Rust body
    // reports the same by panicking, so the panic payload is caught here instead.
    pub fn call<R, F, S>(&self, body: F, stopped: S) -> Result<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
        S: Fn() -> bool,
    {
        let value: Arc<Mutex<Option<R>>> = Arc::new(Mutex::new(None));
        let thrown: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let boxed_value = Arc::clone(&value);
        let boxed_thrown = Arc::clone(&thrown);
        let start = nano_time();
        let ran = self.execute(
            move || match catch_unwind(AssertUnwindSafe(body)) {
                Ok(v) => *boxed_value.lock().unwrap_or_else(|e| e.into_inner()) = Some(v),
                Err(t) => *boxed_thrown.lock().unwrap_or_else(|e| e.into_inner()) = Some(render(t)),
            },
            stopped,
        );
        let value = value.lock().unwrap_or_else(|e| e.into_inner()).take();
        let thrown = thrown.lock().unwrap_or_else(|e| e.into_inner()).take();
        Result {
            outcome: ran.outcome,
            value,
            thrown,
            abandoned: ran.abandoned,
            millis: (nano_time() - start) / 1_000_000,
        }
    }

    fn execute<B, S>(&self, body: B, stopped: S) -> Ran
    where
        B: FnOnce() + Send + 'static,
        S: Fn() -> bool,
    {
        let done = Arc::new(Latch::new());
        let state = Arc::new(AtomicI32::new(RUNNING));
        let body_done = Arc::clone(&done);
        let body_state = Arc::clone(&state);
        let body_abandoned = Arc::clone(&self.abandoned);
        let t = thread::Builder::new()
            .name("opensuite-script".to_string())
            .spawn(move || {
                let id = thread::current().id();
                INTERRUPTS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, Arc::new(AtomicBool::new(false)));
                // Note: Java's finally runs on any Throwable; catching the panic here does the
                // same. A panic caught at this point still runs Rust's panic hook, where Java prints
                // nothing for a Throwable that is caught.
                let escaped = catch_unwind(AssertUnwindSafe(body));
                body_done.count_down();
                // Given up on earlier: it is not running on without anyone's knowledge any more.
                if body_state
                    .compare_exchange(RUNNING, FINISHED, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    body_abandoned.fetch_sub(1, Ordering::SeqCst);
                }
                INTERRUPTS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                if let Err(payload) = escaped {
                    // Note: an uncaught Throwable escapes Java's thread to its handler; the
                    // payload is re-raised on this thread so the run dies the same way.
                    resume_unwind(payload);
                }
            })
            .expect("opensuite-script");
        // Note: Java makes the thread a daemon so a runaway script cannot keep the JVM alive;
        // the handle is never joined here, and a Rust process ends its detached threads when it exits.

        // Note: Java catches InterruptedException around the wait loop (it interrupts the
        // script, re-interrupts itself, and returns Ran(STOPPED, false)); a Rust thread cannot be
        // interrupted, so that branch has no counterpart and the loop just waits.
        let deadline = nano_time().wrapping_add(self.timeout_millis.wrapping_mul(1_000_000));
        while !done.await_millis(25) {
            let stop = stopped();
            if stop || nano_time() >= deadline {
                interrupt(t.thread());
                let mut left = false;
                if !done.await_millis(self.grace_millis) {
                    // Counted first, so that a script ending at this moment cannot leave the count below zero for good.
                    self.abandoned.fetch_add(1, Ordering::SeqCst);
                    left = state
                        .compare_exchange(RUNNING, ABANDONED, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok();
                    if !left {
                        self.abandoned.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                return Ran {
                    outcome: if stop {
                        Outcome::Stopped
                    } else {
                        Outcome::Timeout
                    },
                    abandoned: left,
                };
            }
        }
        Ran {
            outcome: Outcome::Done,
            abandoned: false,
        }
    }
}

// Note: Java's CountDownLatch(1), with await(timeout) and countDown, which std does not have:
// a flag and a condvar, as proxy::intercept_queue's latch does.
struct Latch {
    done: Mutex<bool>,
    wake: Condvar,
}

impl Latch {
    fn new() -> Latch {
        Latch {
            done: Mutex::new(false),
            wake: Condvar::new(),
        }
    }

    // Note: CountDownLatch.countDown(); std has no latch.
    fn count_down(&self) {
        *self.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.wake.notify_all();
    }

    /// Whether the count reached zero, waiting at most `millis`.
    // Note: CountDownLatch.await(timeout); std has no latch.
    fn await_millis(&self, millis: i64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(millis.max(0) as u64);
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *done {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return *done;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(done, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
        }
    }
}

// Note: Thread.interrupt() has no std counterpart. Set the current worker's flag, then unpark
// releases a body parked in park/park_timeout (Java's sleeping or waiting thread). A body that
// ignores it keeps running, as a script that swallows interrupts does in Java.
fn interrupt(t: &Thread) {
    if let Some(flag) = INTERRUPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&t.id())
        .cloned()
    {
        flag.store(true, Ordering::SeqCst);
    }
    t.unpark();
}

// Note: System.nanoTime(); a monotonic base keeps the Java comparisons.
fn nano_time() -> i64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as i64
}

// Note: a Throwable is carried as its rendered message, as testkit::SmallStack does.
fn render(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}
