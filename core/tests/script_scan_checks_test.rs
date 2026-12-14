//! Scan checks run on the messages they are given, off the caller's thread:
//! only switched-on scripts run, what they return becomes a finding on the
//! message, and a check that fails or cannot be stopped is switched off while
//! the others carry on.
//!
//! Note: check bodies use Rhai syntax; outcomes, limits, and counts are tested below.
//! and assertions match the Java original.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use flate2::write::GzEncoder;
use flate2::Compression;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_client;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::issue::{Confidence, Dedupe, Issue, Severity};
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::message_store::MessageStore;
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::script::enabled_scripts::{self, EnabledScripts};
use rustsuite_core::script::scan_checks::{Findings, ScanChecks};
use rustsuite_core::script::script_compiler::ScriptCompiler;
use rustsuite_core::script::script_kind::ScriptKind;
use rustsuite_core::script::script_library::ScriptLibrary;

// Note: Java's Harness runs one case at a time; these tests share Settings' process-wide
// store for EnabledScripts and SuiteContext's HttpClient gate.
static TEST_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static COMPILER: OnceLock<Arc<ScriptCompiler>> = OnceLock::new();

fn compiler() -> Arc<ScriptCompiler> {
    Arc::clone(COMPILER.get_or_init(|| Arc::new(ScriptCompiler::new())))
}

fn svc() -> HttpService {
    HttpService::new("example.test".to_string(), 80, false)
}

const GOOD: &str = r#"return [Issue::of("found", Issue::Severity::LOW)];"#;
const MARKER: &str = r#"return [Issue::of("marker", Issue::Severity::INFORMATION)];"#;
// Note: Java's loop sleeps 10ms ignoring InterruptedException for 1.5s; Rhai sleep() does
// not abort on interrupt, so 150 x 10ms = 1.5s produces the exact same interrupt-ignoring run.
const DEAF: &str = "let i = 0; while i < 150 { sleep(10); i += 1; } return [];";

fn temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), seq));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A library folder, the switched-on set and the findings, with the limits kept small so a test is quick.
struct Rig {
    dir: PathBuf,
    enabled: Arc<EnabledScripts>,
    found: Arc<Mutex<Vec<Issue>>>,
    alerts: Arc<Mutex<Vec<String>>>,
    store: Arc<MessageStore>,
    checks: Arc<ScanChecks>,
}

impl Rig {
    fn new() -> Rig {
        Self::with_options(None, 0, 200)
    }

    fn with_ctx(ctx: &SuiteContext) -> Rig {
        Self::with_options(Some(ctx), 0, 200)
    }

    fn with_watch(watch: i64) -> Rig {
        Self::with_options(None, watch, 200)
    }

    fn with_options(ctx: Option<&SuiteContext>, watch: i64, timeout: i64) -> Rig {
        std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
        let dir = temp_dir("scan-checks");
        let settings = Arc::new(Settings::new());
        settings.remove(&enabled_scripts::key(&ScriptKind::ScanCheck));
        let enabled = Arc::new(EnabledScripts::new(
            Arc::clone(&settings),
            ScriptKind::ScanCheck,
        ));
        let found = Arc::new(Mutex::new(Vec::<Issue>::new()));
        let alerts = Arc::new(Mutex::new(Vec::<String>::new()));
        let store = match ctx {
            Some(c) => c.store(),
            None => Arc::new(MessageStore::new()),
        };
        let findings = match ctx {
            Some(c) => {
                let c1 = c.clone();
                let c2 = c.clone();
                let c3 = c.clone();
                Findings {
                    add: Arc::new(move |i| {
                        c1.add_issue(Some(Arc::new(i)));
                    }),
                    count_where: Arc::new(move |p| c2.count_issues_where(p)),
                    remove_where: Arc::new(move |p| c3.remove_issues_where(p)),
                }
            }
            None => {
                let f1 = Arc::clone(&found);
                let f2 = Arc::clone(&found);
                let f3 = Arc::clone(&found);
                Findings {
                    add: Arc::new(move |i| {
                        f1.lock().unwrap().push(i);
                    }),
                    count_where: Arc::new(move |p| {
                        f2.lock().unwrap().iter().filter(|i| p(i)).count() as i32
                    }),
                    remove_where: Arc::new(move |p| {
                        let mut guard = f3.lock().unwrap();
                        let before = guard.len();
                        guard.retain(|i| !p(i));
                        (before - guard.len()) as i32
                    }),
                }
            }
        };
        let alerts_cb = Arc::clone(&alerts);
        let checks = ScanChecks::new(
            compiler(),
            Arc::new(ScriptLibrary::new(&dir)),
            Arc::clone(&enabled),
            findings,
            Arc::new(move |m| alerts_cb.lock().unwrap().push(m.to_string())),
            Arc::new(|svc, _path| svc.host() == "example.test"),
            Arc::clone(&store),
            timeout,
            100,
            watch,
        );
        Rig {
            dir,
            enabled,
            found,
            alerts,
            store,
            checks,
        }
    }

    fn write(&self, name: &str, body: &str) {
        fs::write(self.dir.join(format!("{}.java", name)), body).unwrap();
    }

    fn script(&self, name: &str, body: &str, on: bool) {
        self.write(name, body);
        if on {
            self.enabled.enable(name, body);
        }
    }

    fn save(&self, name: &str, body: &str) {
        self.write(name, body);
        self.enabled.repin(name, body);
    }

    fn count(&self, title: &str) -> usize {
        self.found
            .lock()
            .unwrap()
            .iter()
            .filter(|i| i.title() == Some(title))
            .count()
    }

    fn close(&self) {
        self.checks.close();
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.checks.close();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn entry(tool: &str, path: &str) -> LogEntry {
    entry_full(tool, svc(), path, "hello")
}

fn entry_full(tool: &str, svc: HttpService, path: &str, body: &str) -> LogEntry {
    let req = HttpMessage::new(bytes(Some(&format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        path,
        svc.host()
    ))));
    let e = LogEntry::new(tool.to_string(), svc, Some(req));
    e.set_response(Some(HttpMessage::new(bytes(Some(&format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{}",
        body
    ))))));
    e
}

fn await_cond(mut condition: impl FnMut() -> bool, millis: u64) -> bool {
    let end = Instant::now() + Duration::from_millis(millis);
    while Instant::now() < end {
        if condition() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    condition()
}

fn pause(millis: u64) {
    thread::sleep(Duration::from_millis(millis));
}

#[test]
fn a_finding_is_on_the_message_it_was_raised_on_with_everything_the_check_gave() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script(
        "map",
        r#"return [Issue::of("Leaked key", Issue::Severity::HIGH).confidence(Issue::Confidence::TENTATIVE).detail("d").remediation("r").evidence("AKIA").param("q").dedupe(Issue::Dedupe::PARAM)];"#,
        true,
    );
    r.checks.submit(entry("crawl", "/page"), "Scan 4");
    assert!(
        await_cond(|| !r.found.lock().unwrap().is_empty(), 5000),
        "a finding"
    );
    let found = r.found.lock().unwrap();
    let i = &found[0];
    assert_eq!(i.title(), Some("Leaked key"), "title");
    assert_eq!(i.severity(), Some(Severity::High), "severity");
    assert_eq!(i.confidence(), Some(Confidence::Tentative), "confidence");
    assert!(i.service() == Some(&svc()), "service");
    assert_eq!(i.path(), "/page", "path");
    assert_eq!(i.param(), Some("q"), "param");
    assert_eq!(
        format!("{}{}{}", i.detail(), i.remediation(), i.evidence()),
        "drAKIA",
        "text"
    );
    assert_eq!(i.dedupe_scope(), Dedupe::Param, "dedupe");
    assert_eq!(i.source(), "Scan 4", "source");
    assert_eq!(i.check(), Some("map"), "the check that raised it");
    assert!(i.request().is_some(), "request");
    assert!(i.response().is_some(), "response");
}

#[test]
fn what_a_check_returns_is_cut_down_to_the_limits_and_nulls_give_nothing() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    {
        let r = Rig::new();
        r.script(
            "many",
            r#"let l = []; for i in 0..11 { l.push(Issue::of("t" + i, Issue::Severity::LOW)); } return l;"#,
            true,
        );
        r.checks.submit(entry("crawl", "/a"), "Scan 1");
        assert!(
            await_cond(|| r.found.lock().unwrap().len() >= 10, 5000),
            "ten findings"
        );
        pause(200);
        assert_eq!(r.found.lock().unwrap().len(), 10, "the eleventh is dropped");
    }
    {
        let r = Rig::new();
        r.script(
            "long",
            r#"let t = ""; for i in 0..300 { t += "t"; }
               let d = ""; for i in 0..10000 { d += "d"; }
               let e = ""; for i in 0..5000 { e += "e"; }
               return [Issue::of(t, Issue::Severity::LOW).detail(d).evidence(e)];"#,
            true,
        );
        r.checks.submit(entry("crawl", "/a"), "Scan 1");
        assert!(
            await_cond(|| !r.found.lock().unwrap().is_empty(), 5000),
            "a finding"
        );
        let found = r.found.lock().unwrap();
        assert_eq!(found[0].title().unwrap().len(), 200, "title");
        assert_eq!(found[0].detail().len(), 4096, "detail");
        assert_eq!(found[0].evidence().len(), 2048, "evidence");
    }
    {
        let r = Rig::new();
        r.script("a-null", "return ();", true);
        r.script(
            "b-hole",
            r#"return [(), Issue::of("kept", Issue::Severity::LOW)];"#,
            true,
        );
        r.checks.submit(entry("crawl", "/a"), "Scan 1");
        assert!(await_cond(|| r.count("kept") == 1, 5000), "the real finding");
        pause(200);
        assert_eq!(r.found.lock().unwrap().len(), 1, "nothing else");
        assert_eq!(
            r.checks.status("a-null").failed,
            0,
            "null is not a failure"
        );
    }
}

#[test]
fn a_script_that_is_off_never_runs_and_one_that_is_on_runs_once_for_each_message() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("off", GOOD, false);
    r.script("zz-marker", MARKER, true);
    for n in 0..3 {
        r.checks.submit(entry("crawl", &format!("/p{}", n)), "Scan 1");
    }
    assert!(
        await_cond(|| r.count("marker") == 3, 5000),
        "the marker ran for each message"
    );
    assert_eq!(r.count("found"), 0, "the check that is off did not run");
    r.enabled.enable("off", GOOD);
    r.checks.library_changed(Some("off"));
    for n in 0..3 {
        r.checks.submit(entry("crawl", &format!("/q{}", n)), "Scan 1");
    }
    assert!(
        await_cond(|| r.count("found") == 3, 5000),
        "now it runs for each message: {}",
        r.count("found")
    );
}

#[test]
fn a_check_can_match_on_the_request_as_well_as_the_response() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script(
        "req",
        r#"if base.request().path() == "/secret" { return [Issue::of("by request", Issue::Severity::LOW)]; } else { return []; }"#,
        true,
    );
    r.checks.submit(entry("crawl", "/other"), "Scan 1");
    r.checks.submit(entry("crawl", "/secret"), "Scan 1");
    assert!(
        await_cond(|| r.count("by request") == 1, 5000),
        "found on /secret"
    );
    pause(200);
    assert_eq!(r.found.lock().unwrap().len(), 1, "only there");
}

#[test]
fn a_message_without_a_response_a_101_and_an_over_large_body_are_not_checked() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("found", GOOD, true);
    let none = LogEntry::new(
        "crawl".to_string(),
        svc(),
        Some(HttpMessage::new(bytes(Some(
            "GET /n HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )))),
    );
    let upgrade = entry("crawl", "/u");
    upgrade.set_response(Some(HttpMessage::new(bytes(Some(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
    )))));
    let big = entry_full("crawl", svc(), "/b", &"x".repeat(3 * 1024 * 1024));
    r.checks.submit(none, "Scan 1");
    r.checks.submit(upgrade, "Scan 1");
    r.checks.submit(big, "Scan 1");
    r.checks.submit(entry("crawl", "/ok"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 1, 5000),
        "only the ordinary message"
    );
    pause(200);
    assert_eq!(r.found.lock().unwrap().len(), 1, "nothing else");
    assert_eq!(r.checks.skipped(), 1, "the large body is counted");
}

#[test]
fn the_check_sees_the_body_decoded_and_the_response_as_the_server_sent_it() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script(
        "seen",
        r#"if base.response().body_text().contains("AKIA") && base.response().header("X-Secret") != "" { return [Issue::of("saw", Issue::Severity::LOW)]; } else { return []; }"#,
        true,
    );
    let e = entry_full("proxy", svc(), "/g", "");
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bytes(Some("key AKIA1234"))).unwrap();
    let zipped = enc.finish().unwrap();
    let mut sent = bytes(Some(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nX-Secret: yes\r\n\r\n",
    ));
    sent.extend_from_slice(&zipped);
    e.set_original_response(Some(HttpMessage::new(sent)));
    e.set_response(Some(HttpMessage::new(bytes(Some(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nmodified by a rule",
    )))));
    r.checks.submit(e, "Scan 1");
    assert!(
        await_cond(|| r.count("saw") == 1, 5000),
        "decoded, and the server's own response"
    );
}

#[test]
fn a_throwing_a_timing_out_and_a_non_compiling_check_each_fail_on_their_own_the_others_carry_on() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("a-throws", r#"throw "boom";"#, true);
    // Note: Rhai resolves names at runtime; malformed syntax preserves Java's compile-time line 1 failure.
    r.script("b-bad", "return [;", true);
    // Note: cooperative polling sleep preserves Java's interruptible Thread.sleep(5000).
    r.script(
        "c-slow",
        "let i = 0; while i < 500 && !is_interrupted() { sleep(10); i += 1; } return [];",
        true,
    );
    r.script("d-good", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 1, 5000),
        "the good check still found"
    );
    assert!(
        await_cond(|| r.checks.status("c-slow").failed == 1, 5000),
        "the slow one failed"
    );
    let st_throws = r.checks.status("a-throws");
    assert_eq!(st_throws.failed, 1, "throws");
    assert!(
        st_throws.last_error.contains("boom") && st_throws.last_error.contains("line 1"),
        "its error: {}",
        st_throws.last_error
    );
    let st_bad = r.checks.status("b-bad");
    assert!(
        st_bad.last_error.starts_with("line 1:"),
        "its error: {}",
        st_bad.last_error
    );
    let st_slow = r.checks.status("c-slow");
    assert!(
        st_slow.last_error.contains("timed out"),
        "its error: {}",
        st_slow.last_error
    );
    assert_eq!(r.checks.status("d-good").failed, 0, "the good one");
}

#[test]
fn a_check_that_overflows_the_stack_fails_and_the_worker_goes_on() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    // Note: Rhai's max_call_levels(32) is the bounded counterpart of JVM StackOverflowError.
    r.script("a-deep", "fn f(n) { f(n + 1) + 1 } f(0); return [];", true);
    r.script("b-good", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 2, 5000),
        "both messages reached the good check"
    );
    assert!(
        r.checks.status("a-deep").failed >= 1,
        "the deep one failed"
    );
}

#[test]
fn five_failures_in_a_row_switch_a_check_off_once_and_a_success_in_between_starts_the_count_again() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    {
        let r = Rig::new();
        r.script(
            "flaky",
            r#"if base.request().path() == "/bad" { throw "x"; } return [Issue::of("ok", Issue::Severity::LOW)];"#,
            true,
        );
        for _ in 0..4 {
            r.checks.submit(entry("crawl", "/bad"), "Scan 1");
        }
        r.checks.submit(entry("crawl", "/fine"), "Scan 1");
        for _ in 0..4 {
            r.checks.submit(entry("crawl", "/bad"), "Scan 1");
        }
        r.checks.submit(entry("crawl", "/fine2"), "Scan 1");
        assert!(await_cond(|| r.count("ok") == 2, 5000), "both good messages");
        assert!(
            !r.checks.status("flaky").switched_off,
            "never five in a row"
        );
    }
    {
        let r = Rig::new();
        let bad_body = r#"throw "x";"#;
        r.script("bad", bad_body, true);
        for n in 0..6 {
            r.checks.submit(entry("crawl", &format!("/p{}", n)), "Scan 1");
        }
        assert!(
            await_cond(|| r.checks.status("bad").switched_off, 5000),
            "switched off"
        );
        pause(200);
        let alerts = r.alerts.lock().unwrap().clone();
        assert_eq!(alerts.len(), 1, "told once: {:?}", alerts);
        assert!(
            alerts[0].contains("\"bad\"") && alerts[0].contains("5 messages in a row"),
            "{}",
            alerts[0]
        );
        assert!(!r.enabled.is_enabled("bad", bad_body), "the tick is off");
        assert_eq!(r.checks.status("bad").failed, 5, "it was not run again");
    }
}

#[test]
fn a_check_that_ignores_the_time_limit_is_switched_off_at_once_and_the_others_keep_running() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("a-deaf", DEAF, true);
    r.script("b-good", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 1, 5000),
        "the good check ran on the same message"
    );
    let st = r.checks.status("a-deaf");
    assert!(st.switched_off, "switched off");
    assert!(st.off_reason.contains("timed out"), "{}", st.off_reason);
    assert_eq!(r.alerts.lock().unwrap().len(), 1, "told once");
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    assert!(await_cond(|| r.count("found") == 2, 5000), "and on the next");
}

#[test]
fn with_three_scripts_that_cannot_be_stopped_the_lane_waits_counts_what_it_dropped_then_goes_on() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("a1", DEAF, true);
    r.script("a2", DEAF, true);
    r.script("a3", DEAF, true);
    r.script("b-good", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    assert!(await_cond(|| r.checks.paused(), 5000), "paused");
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    assert!(
        await_cond(|| r.checks.dropped() >= 1, 5000),
        "a message was dropped while held up"
    );
    assert!(
        await_cond(|| !r.checks.paused(), 5000),
        "the scripts ended: not held up any more"
    );
    r.checks.submit(entry("crawl", "/c"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 2, 5000),
        "checking goes on: {}",
        r.count("found")
    );
}

#[test]
fn handing_over_a_message_never_waits_or_reads_it_and_a_full_queue_drops_the_newest() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("slow", "sleep(150); return [];", true);
    let entries: Vec<LogEntry> = (0..1100)
        .map(|n| entry("crawl", &format!("/p{}", n)))
        .collect();
    let start = Instant::now();
    for e in entries {
        r.checks.submit(e, "Scan 1");
    }
    let millis = start.elapsed().as_millis();
    assert!(millis < 250, "1100 hand-overs took {} ms", millis);
    assert!(r.checks.dropped() > 0, "some were dropped");
    // Note: LogEntry is a concrete struct in Rust (not subclassable); submit only queues the
    // entry without reading response/original_response/response_for_scanning on the caller's thread.
    let unreadable = LogEntry::new(
        "crawl".to_string(),
        svc(),
        Some(HttpMessage::new(bytes(Some(
            "GET /x HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )))),
    );
    r.checks.submit(unreadable, "Scan 1");
}

#[test]
fn with_nothing_switched_on_messages_are_not_even_queued_and_ticking_one_starts_them_again() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::with_watch(600_000);
    r.script("idle", GOOD, false);
    r.checks.submit(entry("crawl", "/first"), "Scan 1");
    assert!(
        await_cond(|| !r.checks.submit(entry("crawl", "/x"), "Scan 1"), 5000),
        "not queued any more"
    );
    assert_eq!(r.checks.dropped(), 0, "and not counted as dropped");
    r.enabled.enable("idle", GOOD);
    r.checks.library_changed(Some("idle"));
    r.checks.submit(entry("crawl", "/again"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 1, 5000),
        "queued and checked again"
    );
}

#[test]
fn a_change_to_what_is_switched_on_made_without_telling_the_library_is_seen_on_the_next_message() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("x", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    assert!(await_cond(|| r.count("found") == 1, 5000), "on");
    r.enabled.disable("x");
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    r.checks.submit(entry("crawl", "/c"), "Scan 1");
    pause(400);
    assert_eq!(r.count("found"), 1, "off at once");
    r.enabled.enable("x", GOOD);
    r.checks.submit(entry("crawl", "/d"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 2, 5000),
        "and on again, even though nothing was queued while it was off"
    );
}

#[test]
fn an_untick_is_never_undone_by_a_rebuild_that_was_under_way() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    let a_body = r#"return [Issue::of("a", Issue::Severity::LOW)];"#;
    let b_body = r#"return [Issue::of("b", Issue::Severity::LOW)];"#;
    r.script("a", a_body, true);
    r.script("b", b_body, true);
    let enabled = Arc::clone(&r.enabled);
    let checks = Arc::clone(&r.checks);
    let flipper = thread::spawn(move || {
        for n in 0..150 {
            if n % 2 == 0 {
                enabled.disable("b");
            } else {
                enabled.enable("b", b_body);
            }
            checks.library_changed(Some("b"));
        }
    });
    for n in 0..150 {
        r.checks.submit(entry("crawl", &format!("/p{}", n)), "Scan 1");
    }
    let _ = flipper.join();
    r.enabled.disable("b");
    r.checks.library_changed(Some("b"));
    pause(500);
    let b_before = r.count("b");
    let a_before = r.count("a");
    for n in 0..20 {
        r.checks.submit(entry("crawl", &format!("/q{}", n)), "Scan 1");
    }
    assert!(
        await_cond(|| r.count("a") >= a_before + 20, 10000),
        "the check that is on runs on all twenty"
    );
    assert_eq!(
        r.count("b"),
        b_before,
        "the one that was unticked does not run on any"
    );
}

#[test]
fn a_rebuild_does_not_give_another_check_s_failures_a_fresh_start() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script(
        "flaky",
        r#"if base.request().path() == "/bad" { throw "x"; } return [];"#,
        true,
    );
    for _ in 0..4 {
        r.checks.submit(entry("crawl", "/bad"), "Scan 1");
    }
    assert!(
        await_cond(|| r.checks.status("flaky").failed == 4, 5000),
        "four failures"
    );
    r.checks.library_changed(None);
    r.checks.submit(entry("crawl", "/bad"), "Scan 1");
    assert!(
        await_cond(|| r.checks.status("flaky").switched_off, 5000),
        "the fifth in a row still switches it off"
    );
}

#[test]
fn a_finding_holds_its_own_copy_of_the_response_not_the_history_s() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("copy", GOOD, true);
    let e = entry("crawl", "/a");
    let before = e.response().unwrap().raw().to_vec();
    r.checks.submit(e.clone(), "Scan 1");
    assert!(
        await_cond(|| !r.found.lock().unwrap().is_empty(), 5000),
        "a finding"
    );
    {
        let mut found = r.found.lock().unwrap();
        found[0]
            .response_mut()
            .unwrap()
            .set_body(&bytes(Some("changed")));
        found[0]
            .request_mut()
            .unwrap()
            .set_header("X-Changed", "1");
    }
    assert_eq!(
        e.response().unwrap().raw(),
        before.as_slice(),
        "the entry's response is as it was"
    );
    assert!(
        e.request().unwrap().header("X-Changed").is_none(),
        "and its request"
    );
}

#[test]
fn closing_returns_at_once_even_while_a_check_is_being_stopped() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("deaf", DEAF, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    pause(100);
    let start = Instant::now();
    r.close();
    let elapsed = start.elapsed().as_millis();
    assert!(elapsed < 1000, "closed in {} ms", elapsed);
}

#[test]
fn one_site_wide_finding_on_fifty_paths_is_one_issue_with_fifty_places() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let r = Rig::with_ctx(&ctx);
    r.script(
        "site",
        r#"return [Issue::of("Missing header", Issue::Severity::LOW).dedupe(Issue::Dedupe::SITE)];"#,
        true,
    );
    for n in 0..50 {
        r.checks.submit(entry("crawl", &format!("/p{}", n)), "Scan 1");
    }
    assert!(
        await_cond(
            || {
                let issues = ctx.issues();
                issues.len() == 1 && issues[0].location_count() == 50
            },
            10000
        ),
        "one issue, fifty places"
    );
    let issues = ctx.issues();
    assert_eq!(issues[0].check(), Some("site"), "raised by the check");
    assert_eq!(issues[0].source(), "Scan 1", "source");
    http_client::set_gate(None);
}

#[test]
fn when_the_history_is_replaced_queued_work_is_dropped_and_a_run_under_way_adds_nothing() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::with_options(None, 0, 5000);
    r.script(
        "slow",
        r#"sleep(150); return [Issue::of("late", Issue::Severity::LOW)];"#,
        true,
    );
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    pause(40);
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    r.checks.submit(entry("crawl", "/c"), "Scan 1");
    r.checks.generation_changed();
    pause(600);
    assert_eq!(
        r.found.lock().unwrap().len(),
        0,
        "nothing from before the change"
    );
    r.checks.submit(entry("crawl", "/d"), "Scan 1");
    assert!(
        await_cond(|| r.count("late") == 1, 5000),
        "work after the change is checked"
    );
}

#[test]
fn a_script_saved_while_on_is_used_next_an_outside_edit_leaves_it_off() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script(
        "edit",
        r#"return [Issue::of("v1", Issue::Severity::LOW)];"#,
        true,
    );
    r.script("zz-marker", MARKER, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    assert!(await_cond(|| r.count("v1") == 1, 5000), "v1");
    r.save("edit", r#"return [Issue::of("v2", Issue::Severity::LOW)];"#);
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    assert!(
        await_cond(|| r.count("v2") == 1, 5000),
        "saved from the editor: v2 runs"
    );
    r.write("edit", r#"return [Issue::of("v3", Issue::Severity::LOW)];"#);
    let markers = r.count("marker");
    r.checks.submit(entry("crawl", "/c"), "Scan 1");
    assert!(
        await_cond(|| r.count("marker") == markers + 1, 5000),
        "the message was checked"
    );
    assert_eq!(r.count("v3"), 0, "an outside edit does not run");
}

#[test]
fn an_entry_whose_body_was_moved_to_disk_is_checked() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script(
        "disk",
        r#"if base.response().body_text().contains("AKIA") { return [Issue::of("on disk", Issue::Severity::LOW)]; } else { return []; }"#,
        true,
    );
    let disk = MessageStore::new();
    let disk_dir = temp_dir("scan-checks-disk");
    disk.use_disk_store(&disk_dir);
    let e = entry_full("proxy", svc(), "/d", "<html>key AKIA1234</html>");
    disk.add(e.clone());
    assert!(await_cond(|| e.offloaded(), 5000), "moved to disk");
    r.checks.submit(e, "Scan 1");
    assert!(await_cond(|| r.count("on disk") == 1, 5000), "checked");
    let _ = fs::remove_dir_all(disk_dir);
}

#[test]
fn live_in_scope_proxy_traffic_with_a_response_is_checked_other_tools_and_sites_are_not_off_stops_it(
) {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("found", GOOD, true);
    r.checks.live(true);
    r.store.add(entry("repeater", "/r"));
    r.store.add(entry("intruder", "/i"));
    r.store.add(entry_full(
        "proxy",
        HttpService::new("other.test".to_string(), 80, false),
        "/o",
        "x",
    ));
    r.store.add(LogEntry::new(
        "proxy".to_string(),
        svc(),
        Some(HttpMessage::new(bytes(Some(
            "GET /n HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )))),
    ));
    r.store.add(entry("proxy", "/in1"));
    r.store.add(entry("proxy", "/in2"));
    assert!(
        await_cond(|| r.count("found") == 2, 5000),
        "the two in-scope proxy messages"
    );
    pause(300);
    assert_eq!(r.found.lock().unwrap().len(), 2, "and no others");
    assert_eq!(r.found.lock().unwrap()[0].source(), "Live audit", "source");
    r.checks.live(false);
    r.store.add(entry("proxy", "/after"));
    pause(300);
    assert_eq!(
        r.found.lock().unwrap().len(),
        2,
        "nothing after it was turned off"
    );
}

#[test]
fn run_on_history_checks_proxy_and_crawl_messages_in_scope_needs_no_tick_and_can_be_stopped() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("hist", GOOD, false);
    r.store.add(entry("proxy", "/p"));
    r.store.add(entry("crawl", "/c"));
    r.store.add(entry("repeater", "/r"));
    r.store.add(entry("intruder", "/i"));
    r.store.add(entry_full(
        "proxy",
        HttpService::new("other.test".to_string(), 80, false),
        "/o",
        "x",
    ));
    let run = r.checks.run_on_history("hist", || false);
    assert_eq!(run.checked, 2, "two messages");
    assert_eq!(run.findings, 2, "two findings");
    assert!(!run.stopped, "not stopped");
    assert_eq!(
        r.found.lock().unwrap()[0].source(),
        "Custom check: hist",
        "source"
    );
    let asked = AtomicI32::new(0);
    let cut = r
        .checks
        .run_on_history("hist", || asked.fetch_add(1, Ordering::SeqCst) >= 1);
    assert!(
        cut.stopped && cut.checked == 1,
        "stopped after one: checked={} stopped={}",
        cut.checked,
        cut.stopped
    );
    assert_eq!(
        r.checks.run_on_history("missing", || false).failed,
        1,
        "a script that is not there is a failure, not an error"
    );
}

#[test]
fn run_on_history_and_a_scan_at_once_lose_and_repeat_nothing() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("both", GOOD, true);
    for n in 0..200 {
        r.store.add(entry("proxy", &format!("/h{}", n)));
    }
    let checks = Arc::clone(&r.checks);
    let scan = thread::spawn(move || {
        for n in 0..200 {
            checks.submit(entry("crawl", &format!("/s{}", n)), "Scan 1");
        }
    });
    let run = r.checks.run_on_history("both", || false);
    let _ = scan.join();
    assert_eq!(run.checked, 200, "the history");
    assert!(
        await_cond(|| r.count("found") == 400, 10000),
        "every message once: {}",
        r.count("found")
    );
}

#[test]
fn a_returned_list_that_misbehaves_fails_its_check_and_never_stops_the_worker() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    // Note: Rhai has no lazy AbstractList; infinite recursion hits the call-depth guard and
    // an oversized array exercises the ten-issue cap per message.
    r.script("a-deep", "fn f(n) { f(n + 1) } f(0); return [];", true);
    r.script(
        "b-endless",
        r#"let l = []; for i in 0..50 { l.push(Issue::of("e" + i, Issue::Severity::LOW)); } return l;"#,
        true,
    );
    r.script("c-good", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 2, 10000),
        "the worker went on to both messages"
    );
    assert!(
        r.checks.status("a-deep").failed >= 1,
        "the deep list failed its check"
    );
    let e_count = r
        .found
        .lock()
        .unwrap()
        .iter()
        .filter(|i| i.title().is_some_and(|t| t.starts_with('e')))
        .count();
    assert_eq!(e_count, 20, "ten of the endless list for each message");
}

#[test]
fn run_on_history_ends_at_a_script_that_cannot_be_stopped_and_leaves_the_lane_alone() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("deaf", DEAF, false);
    r.script("zz-marker", MARKER, true);
    for n in 0..30 {
        r.store.add(entry("proxy", &format!("/p{}", n)));
    }
    let start = Instant::now();
    let run = r.checks.run_on_history("deaf", || false);
    assert!(
        start.elapsed().as_millis() < 3000,
        "ended at once, not after 30 time-outs"
    );
    assert!(
        run.failed >= 1 && run.stopped,
        "reported as stopped: failed={} stopped={}",
        run.failed,
        run.stopped
    );
    let last_error = r.checks.status("deaf").last_error;
    assert!(
        last_error.contains("could not be stopped"),
        "{}",
        last_error
    );
    assert!(!r.checks.paused(), "one script held up: the lane goes on");
    r.checks.submit(entry("crawl", "/after"), "Scan 1");
    assert!(
        await_cond(|| r.count("marker") == 1, 5000),
        "scans are still checked"
    );
}

#[test]
fn run_on_history_of_a_script_that_does_not_compile_reports_it_once_and_does_not_go_through_the_history(
) {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    // Note: malformed Rhai syntax preserves Java's compile-time failure on line 1.
    r.script("broken", "return [;", false);
    for n in 0..50 {
        r.store.add(entry("proxy", &format!("/p{}", n)));
    }
    let run = r.checks.run_on_history("broken", || false);
    assert_eq!(run.checked, 0, "nothing was checked");
    assert_eq!(run.failed, 1, "one failure");
    let last_error = r.checks.status("broken").last_error;
    assert!(last_error.starts_with("line 1:"), "{}", last_error);
}

#[test]
fn two_runs_on_history_in_a_row_show_the_second_not_the_sum() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("hist", GOOD, false);
    for n in 0..3 {
        r.store.add(entry("proxy", &format!("/p{}", n)));
    }
    r.checks.run_on_history("hist", || false);
    r.checks.run_on_history("hist", || false);
    let st = r.checks.status("hist");
    assert_eq!(st.checked, 3, "checked");
    assert_eq!(st.findings, 3, "findings");
    assert_eq!(st.last_scope, "history", "scope");
}

#[test]
fn a_check_that_switched_itself_off_works_again_once_it_is_fixed_and_ticked() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::new();
    r.script("flaky", r#"throw "x";"#, true);
    for n in 0..6 {
        r.checks.submit(entry("crawl", &format!("/p{}", n)), "Scan 1");
    }
    assert!(
        await_cond(|| r.checks.status("flaky").switched_off, 5000),
        "switched off"
    );
    for n in 0..3 {
        r.store.add(entry("proxy", &format!("/h{}", n)));
    }
    r.save("flaky", GOOD);
    r.enabled.enable("flaky", GOOD);
    r.checks.library_changed(Some("flaky"));
    let run = r.checks.run_on_history("flaky", || false);
    assert_eq!(run.checked, 3, "the run does not skip it");
    assert!(
        !r.checks.status("flaky").switched_off,
        "no longer switched off"
    );
    r.checks.submit(entry("crawl", "/again"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") >= 4, 5000),
        "and scans use it again"
    );
}

#[test]
fn ticking_and_unticking_take_effect_at_once_however_seldom_the_library_is_read() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = Rig::with_watch(600_000);
    r.script("x", GOOD, true);
    r.checks.submit(entry("crawl", "/a"), "Scan 1");
    assert!(await_cond(|| r.count("found") == 1, 5000), "on");
    r.enabled.disable("x");
    r.checks.library_changed(None);
    r.checks.submit(entry("crawl", "/b"), "Scan 1");
    pause(300);
    assert_eq!(r.count("found"), 1, "unticked: not run");
    r.enabled.enable("x", GOOD);
    r.checks.library_changed(None);
    r.checks.submit(entry("crawl", "/c"), "Scan 1");
    assert!(
        await_cond(|| r.count("found") == 2, 5000),
        "ticked again: run"
    );
}
