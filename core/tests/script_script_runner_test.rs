//! Scripts run one at a time, off the caller's thread, within a time limit:
//! a change is kept only when the run ends well, a loop is stopped or given
//! up on, and a run that cannot start says why.
//!
//! Note: script bodies use Rhai syntax while retaining the assertion suite.
//! the original outcomes and values; JVM/Rhai diagnostic text and exception
//! types differ only where noted below.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::script::run_result::{RunResult, Status};
use rustsuite_core::script::script_compiler::ScriptCompiler;
use rustsuite_core::script::script_engine::ScriptEngine;
use rustsuite_core::script::script_runner::{self, Outcome, ScriptRunner};

const RAW: &str = "GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n";
const COOPERATIVE_LOOP: &str = "while !is_interrupted() { }";

// Note: Java's static final HttpService contains a non-const String, so each call constructs it.
fn svc() -> HttpService {
    HttpService::new("example.test".to_string(), 80, false)
}

fn engine() -> ScriptEngine {
    ScriptEngine::with_compiler(ScriptCompiler::new(), 1000)
}

fn run(e: &ScriptEngine, source: &str) -> RunResult {
    run_with_stop(e, source, &AtomicBool::new(false))
}

fn run_with_stop(e: &ScriptEngine, source: &str, stop: &AtomicBool) -> RunResult {
    e.run_custom_action(
        source,
        svc(),
        HttpMessage::new(bytes::bytes(Some(RAW))),
        None,
        Box::new(|_s| {}),
        stop,
    )
}

/// Ignore interrupts for this long, like a script that does not look for them.
fn deaf_for(millis: u64) {
    let end = Instant::now() + Duration::from_millis(millis);
    while Instant::now() < end {
        thread::sleep(Duration::from_millis(10));
    }
}

// Note: the tests' CountDownLatch(1), with await(timeout) and countDown.
struct CountDownLatch {
    released: Mutex<bool>,
    wake: Condvar,
}

impl CountDownLatch {
    fn new() -> CountDownLatch {
        CountDownLatch {
            released: Mutex::new(false),
            wake: Condvar::new(),
        }
    }

    fn await_millis(&self, millis: u64) -> bool {
        let released = self.released.lock().unwrap_or_else(|e| e.into_inner());
        if *released {
            return true;
        }
        let (released, _) = self
            .wake
            .wait_timeout(released, Duration::from_millis(millis))
            .unwrap_or_else(|e| e.into_inner());
        *released
    }

    fn count_down(&self) {
        *self.released.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.wake.notify_all();
    }
}

/// Ignore interrupts until the test lets go: no clock to race, however slow the machine is.
fn deaf_until(release: &CountDownLatch) {
    loop {
        if release.await_millis(10) {
            return;
        }
    }
}

fn wait_for(mut condition: impl FnMut() -> bool, millis: u64) -> bool {
    let end = Instant::now() + Duration::from_millis(millis);
    while Instant::now() < end {
        if condition() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    condition()
}

#[test]
fn a_run_returns_its_output_and_how_long_it_took() {
    let r = run(&engine(), "utilities.log(\"one\");\nutilities.log(2);");
    assert_eq!(r.status, Status::OK, "status: {:?}", r.error);
    assert_eq!(r.log, vec!["one".to_string(), "2".to_string()], "log");
    assert!(r.millis >= 0, "millis");
    assert!(r.new_request.is_none(), "no change");
}

#[test]
fn set_request_gives_the_new_request_and_leaves_the_given_one() {
    let given = HttpMessage::new(bytes::bytes(Some(RAW)));
    let r = engine().run_custom_action(
        "requestResponse.set_request(requestResponse.request().with_header(\"X-A\", \"1\"));",
        svc(),
        HttpMessage::new(given.raw().to_vec()),
        None,
        Box::new(|_s| {}),
        &AtomicBool::new(false),
    );
    assert_eq!(r.status, Status::OK, "status: {:?}", r.error);
    assert_eq!(
        r.new_request
            .as_ref()
            .and_then(|request| request.header("X-A"))
            .as_deref(),
        Some("1"),
        "new header"
    );
    // Keep the original's identity distinction: the run receives a copy, not `given` itself.
    assert!(given.raw() == bytes::bytes(Some(RAW)), "given untouched");
}

#[test]
fn a_failed_run_drops_the_change_and_gives_the_line() {
    let r = run(
        &engine(),
        "requestResponse.set_request(requestResponse.request().with_header(\"X-A\", \"1\"));\nthrow \"RuntimeException: no\";",
    );
    assert_eq!(r.status, Status::FAILED, "status");
    assert!(r.new_request.is_none(), "change dropped");
    // Note: Rhai renders its own runtime error and position; ScriptEngine adds Java's line suffix.
    assert_eq!(
        r.error.as_deref(),
        Some("line 2: Runtime error: RuntimeException: no (line 2, position 1) at line 2"),
        "error"
    );
}

#[test]
fn a_compile_error_is_reported() {
    let r = run(&engine(), "utilities.lg(1);");
    assert_eq!(r.status, Status::FAILED, "status");
    assert!(
        r.error
            .as_deref()
            .is_some_and(|error| error.starts_with("line 1:")),
        "error: {:?}",
        r.error
    );
}

#[test]
fn a_loop_that_listens_is_stopped_at_the_limit_and_the_next_run_works() {
    let e = engine();
    let r = run(&e, COOPERATIVE_LOOP);
    assert_eq!(r.status, Status::TIMEOUT, "status");
    assert_eq!(
        r.error.as_deref(),
        Some("stopped after 1 s (time limit)"),
        "error"
    );
    assert_eq!(e.abandoned_threads(), 0, "abandoned");
    assert_eq!(run(&e, "utilities.log(1);").status, Status::OK, "next run");
}

#[test]
fn a_loop_that_ignores_interruption_is_given_up_on_at_three_runs_are_refused() {
    let e = engine();
    let stubborn = "while true { sleep(5); }";
    for i in 1..=3 {
        let r = run(&e, stubborn);
        assert_eq!(r.status, Status::TIMEOUT, "status {i}");
        assert!(
            r.error.as_deref().is_some_and(
                |error| error.ends_with("; it is still running, restart Open Suite to stop it")
            ),
            "error {i}: {:?}",
            r.error
        );
        assert_eq!(e.abandoned_threads(), i, "abandoned {i}");
    }
    let refused = run(&e, "utilities.log(1);");
    assert_eq!(refused.status, Status::FAILED, "refused");
    assert_eq!(
        refused.error.as_deref(),
        Some(
            "3 scripts are still running and could not be stopped; restart Open Suite to stop them"
        ),
        "error"
    );
}

#[test]
fn runaway_recursion_is_an_exception_and_the_runner_carries_on() {
    let e = engine();
    // Note: review_script rejects fn declarations, so a closure passed to itself recurses.
    let r = run(&e, "let f = |f, n| f.call(f, n + 1); f.call(f, 0);");
    assert_eq!(r.status, Status::FAILED, "status");
    // Note: JVM StackOverflowError is Rhai's bounded "Stack overflow" error.
    assert!(
        r.error
            .as_deref()
            .is_some_and(|error| error.contains("Stack overflow")),
        "error: {:?}",
        r.error
    );
    assert_eq!(run(&e, "utilities.log(1);").status, Status::OK, "next run");
}

#[test]
fn stop_ends_a_run() {
    let e = Arc::new(ScriptEngine::with_compiler(ScriptCompiler::new(), 10_000));
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let t = {
        let e = Arc::clone(&e);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let result = run_with_stop(&e, COOPERATIVE_LOOP, &stop);
            let _ = tx.send(result);
        })
    };
    thread::sleep(Duration::from_millis(1500));
    stop.store(true, Ordering::SeqCst);
    // Note: recv_timeout is Java's t.join(5000) followed by reading the AtomicReference.
    let out = rx.recv_timeout(Duration::from_millis(5000));
    if out.is_ok() {
        t.join().expect("script run thread");
    }
    let out = out.expect("a result");
    assert_eq!(out.status, Status::STOPPED, "status");
    assert_eq!(out.error.as_deref(), Some("stopped"), "error");
}

#[test]
fn a_stop_that_comes_before_the_run_starts_is_kept() {
    let stop = AtomicBool::new(true);
    let r = run_with_stop(&engine(), COOPERATIVE_LOOP, &stop);
    assert_eq!(r.status, Status::STOPPED, "status");
    assert!(
        r.millis < 500,
        "stopped at once, not at the limit: {}",
        r.millis
    );
}

#[test]
fn stopping_one_run_leaves_another_running() {
    let e = Arc::new(ScriptEngine::with_compiler(ScriptCompiler::new(), 2000));
    run(&e, "let warm = 0;");
    let stop_b = Arc::new(AtomicBool::new(false));
    let (tx_a, rx_a) = mpsc::channel();
    let (tx_b, rx_b) = mpsc::channel();
    let ta = {
        let e = Arc::clone(&e);
        thread::spawn(move || {
            let result = run_with_stop(&e, COOPERATIVE_LOOP, &AtomicBool::new(false));
            let _ = tx_a.send(result);
        })
    };
    thread::sleep(Duration::from_millis(500));
    let tb = {
        let e = Arc::clone(&e);
        let stop_b = Arc::clone(&stop_b);
        thread::spawn(move || {
            let result = run_with_stop(&e, "utilities.log(1);", &stop_b);
            let _ = tx_b.send(result);
        })
    };
    thread::sleep(Duration::from_millis(200));
    stop_b.store(true, Ordering::SeqCst);
    // Note: receive timeouts are the two bounded Thread.join(6000) calls.
    let a = rx_a.recv_timeout(Duration::from_millis(6000));
    let b = rx_b.recv_timeout(Duration::from_millis(6000));
    if a.is_ok() {
        ta.join().expect("first script run thread");
    }
    if b.is_ok() {
        tb.join().expect("second script run thread");
    }
    assert_eq!(
        a.expect("the other run completed").status,
        Status::TIMEOUT,
        "the other run ran to its limit"
    );
    assert_eq!(
        b.expect("the stopped run completed").status,
        Status::STOPPED,
        "the stopped run"
    );
}

#[test]
fn runs_are_one_at_a_time() {
    let e = Arc::new(engine());
    run(&e, "sleep(1);");
    let start = Instant::now();
    let a = {
        let e = Arc::clone(&e);
        thread::spawn(move || run(&e, "sleep(200);"))
    };
    let b = {
        let e = Arc::clone(&e);
        thread::spawn(move || run(&e, "sleep(200);"))
    };
    a.join().expect("first run");
    b.join().expect("second run");
    assert!(start.elapsed() >= Duration::from_millis(400), "serialised");
}

#[test]
fn log_output_past_the_cap_is_reported_as_cut() {
    let r = run(&engine(), "for i in 0..1005 { utilities.log(i); }");
    assert_eq!(r.log.len(), 1000, "lines");
    assert!(r.log_cut, "cut");
}

#[test]
fn a_failure_inside_the_engine_is_a_result_not_a_throw() {
    let r = run(
        &ScriptEngine::with_compiler(ScriptCompiler::failing_compiler("compiler broke"), 1000),
        "utilities.log(1);",
    );
    assert_eq!(r.status, Status::FAILED, "status");
    // Note: a Rust panic payload carries the proxy exception's message, not its Java class.
    assert_eq!(
        r.error.as_deref(),
        Some("internal error: compiler broke"),
        "error"
    );
}

#[test]
fn no_compiler_is_reported() {
    let r = run(
        &ScriptEngine::with_compiler(ScriptCompiler::without_compiler(), 1000),
        "let a;",
    );
    assert_eq!(r.status, Status::FAILED, "status");
}

#[test]
fn a_script_that_ignores_interrupts_is_no_longer_counted_once_it_ends() {
    let r = ScriptRunner::new_with_grace(100, 100);
    let release = Arc::new(CountDownLatch::new());
    let o = {
        let release = Arc::clone(&release);
        r.run(move || deaf_until(&release), || false)
    };
    assert!(o == Outcome::Timeout, "outcome");
    assert_eq!(r.abandoned(), 1, "counted while it runs");
    release.count_down();
    assert!(
        wait_for(|| r.abandoned() == 0, 3000),
        "no longer counted after it ends: {}",
        r.abandoned()
    );
}

#[test]
fn overlapping_abandoned_scripts_keep_the_count_right() {
    let r = ScriptRunner::new_with_grace(50, 50);
    let first = Arc::new(CountDownLatch::new());
    let second = Arc::new(CountDownLatch::new());
    {
        let first = Arc::clone(&first);
        r.run(move || deaf_until(&first), || false);
    }
    {
        let second = Arc::clone(&second);
        r.run(move || deaf_until(&second), || false);
    }
    assert_eq!(r.abandoned(), 2, "both counted");
    first.count_down();
    second.count_down();
    let mut negative = false;
    assert!(
        wait_for(
            || {
                if r.abandoned() < 0 {
                    negative = true;
                }
                r.abandoned() == 0
            },
            3000
        ),
        "both ended"
    );
    assert!(!negative, "never below zero");
}

#[test]
fn a_script_that_ends_within_the_grace_is_not_counted() {
    let r = ScriptRunner::new_with_grace(100, 5000);
    let o = r.run(|| deaf_for(250), || false);
    assert!(o == Outcome::Timeout, "outcome");
    assert_eq!(r.abandoned(), 0, "ended in time");
}

#[test]
fn call_gives_what_the_body_returned_or_threw_and_says_whether_it_left_a_thread_behind() {
    let r = ScriptRunner::new_with_grace(100, 100);
    let ok = r.call(|| "value", || false);
    assert!(ok.outcome == Outcome::Done, "outcome");
    assert_eq!(ok.value, Some("value"), "value");
    assert!(ok.thrown.is_none(), "nothing thrown");
    assert!(!ok.abandoned, "nothing left behind");
    let bad = r.call(
        || -> &str { panic!("IllegalStateException: boom") },
        || false,
    );
    assert!(
        bad.outcome == Outcome::Done,
        "a throw is still a finished run"
    );
    // Note: the panic payload's class prefix stands in for instanceof IllegalStateException.
    assert!(
        bad.thrown.as_deref() == Some("IllegalStateException: boom"),
        "thrown: {:?}",
        bad.thrown
    );
    let release = Arc::new(CountDownLatch::new());
    let deaf = {
        let release = Arc::clone(&release);
        r.call(
            move || {
                deaf_until(&release);
                "late"
            },
            || false,
        )
    };
    release.count_down();
    assert!(deaf.outcome == Outcome::Timeout, "timed out");
    assert!(deaf.abandoned, "this run left a thread behind");
    let slow = r.call(
        || {
            // Note: park/unpark plus the worker flag is Thread.sleep catching InterruptedException.
            let end = Instant::now() + Duration::from_millis(5000);
            while !script_runner::is_interrupted() {
                let now = Instant::now();
                if now >= end {
                    return "no";
                }
                thread::park_timeout(end - now);
            }
            "stopped"
        },
        || false,
    );
    assert!(
        slow.outcome == Outcome::Timeout,
        "an interruptible script times out"
    );
    assert!(
        !slow.abandoned,
        "and ends within the grace, so nothing is left behind"
    );
}

#[test]
fn the_time_limit_is_told_in_whole_seconds_at_least_one() {
    assert_eq!(
        ScriptRunner::new(200).timeout_seconds(),
        1,
        "under a second"
    );
    assert_eq!(
        ScriptRunner::new(10_000).timeout_seconds(),
        10,
        "ten seconds"
    );
    assert_eq!(ScriptRunner::new(2_500).timeout_seconds(), 3, "rounded up");
}
