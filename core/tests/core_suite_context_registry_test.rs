use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustsuite_core::core::alert::Alert;
use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::issue::{Confidence, Issue, Severity};
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::scan_task::ScanTask;
use rustsuite_core::core::suite_context::{
    AlertListener, IssueListener, MessageSink, ScopeListener, SiteMapListener, SuiteContext,
    TaskListener,
};
use rustsuite_core::core::tool_module::{Tab, ToolModule};
use serde_json::{json, Value};

// Note: test.sh supplies opensuite.test.inMemorySettings; the standalone Rust binary sets
// the equivalent environment variable before the first Settings is created.
fn context() -> SuiteContext {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    SuiteContext::new()
}

/** A tool with nothing to it, named as given. */
struct NamedTool {
    name: String,
}

impl ToolModule for NamedTool {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn tabs(&self) -> Vec<Tab> {
        Vec::new()
    }
}

fn tool(name: &str) -> Arc<dyn ToolModule> {
    Arc::new(NamedTool {
        name: name.to_string(),
    })
}

fn issue() -> Issue {
    Issue::new(
        Some("A finding".to_string()),
        Some(Severity::High),
        Some(Confidence::Firm),
        Some(HttpService::new("example.com".to_string(), 443, true)),
        Some("/".to_string()),
        Some("".to_string()),
        Some("d".to_string()),
        Some("".to_string()),
        Some("".to_string()),
        None,
        None,
    )
}

fn entry() -> LogEntry {
    LogEntry::new(
        "proxy".to_string(),
        HttpService::new("example.com".to_string(), 443, true),
        Some(HttpMessage::new(bytes(Some(
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )))),
    )
}

struct CountSink {
    received: Arc<AtomicI32>,
}

impl MessageSink for CountSink {
    fn receive(
        &self,
        _service: Option<&HttpService>,
        _request: Option<&HttpMessage>,
        _response: Option<&HttpMessage>,
        _caption: Option<&str>,
    ) {
        self.received.fetch_add(1, Ordering::SeqCst);
    }
}

struct NoopSink;

impl MessageSink for NoopSink {
    fn receive(
        &self,
        _service: Option<&HttpService>,
        _request: Option<&HttpMessage>,
        _response: Option<&HttpMessage>,
        _caption: Option<&str>,
    ) {
    }
}

struct CountListener {
    calls: Arc<AtomicI32>,
}

impl AlertListener for CountListener {
    fn alert_raised(&self, _a: &Alert) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl IssueListener for CountListener {
    fn issue_added(&self, _i: &Arc<Issue>) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl SiteMapListener for CountListener {
    fn site_map_changed(&self, _e: &LogEntry) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl ScopeListener for CountListener {
    fn scope_changed(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl TaskListener for CountListener {
    fn task_changed(&self, _t: Option<&Arc<ScanTask>>) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

fn listener(calls: &Arc<AtomicI32>) -> CountListener {
    CountListener {
        calls: Arc::clone(calls),
    }
}

fn state_text(state: &Option<Value>) -> String {
    match state {
        None => "null".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(value) => value.to_string(),
    }
}

fn panic_text(error: Box<dyn Any + Send>) -> String {
    error
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| error.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".to_string())
}

#[test]
fn a_tool_entered_twice_is_entered_once_and_taking_it_away_takes_every_copy() {
    let ctx = context();
    let a = tool("a");
    ctx.register_tool(Arc::clone(&a));
    ctx.register_tool(Arc::clone(&a));
    let size = ctx.tools().len();
    assert!(size == 1, "entered once: expected <1> but was <{}>", size);
    ctx.unregister_tool(&a);
    assert!(
        ctx.tools().is_empty(),
        "expected nothing left to ask for a saved state, so nothing of it is held"
    );
}

#[test]
fn a_tool_can_be_taken_away() {
    let ctx = context();
    let a = tool("a");
    let b = tool("b");
    ctx.register_tool(Arc::clone(&a));
    ctx.register_tool(Arc::clone(&b));
    let size = ctx.tools().len();
    assert!(
        size == 2,
        "tools registered: expected <2> but was <{}>",
        size
    );
    ctx.unregister_tool(&a);
    let size = ctx.tools().len();
    assert!(
        size == 1,
        "tools after taking one away: expected <1> but was <{}>",
        size
    );
    let tools = ctx.tools();
    let name = tools.get(0).map(|tool| tool.name());
    assert!(
        name.as_deref() == Some("b"),
        "the other tool stays: expected <b> but was <{}>",
        name.as_deref().unwrap_or("null")
    );
    ctx.unregister_tool(&a); // twice is harmless
    let size = ctx.tools().len();
    assert!(
        size == 1,
        "taking it away again changes nothing: expected <1> but was <{}>",
        size
    );
}

#[test]
fn the_list_of_tools_is_safe_to_walk_while_another_thread_changes_it() {
    let ctx = context();
    ctx.register_tool(tool("a"));
    let failure = Arc::new(Mutex::new(None::<String>));
    let walker_failure = Arc::clone(&failure);
    let walker_ctx = ctx.clone();
    let alive = Arc::new(AtomicBool::new(true));
    let walker_alive = Arc::clone(&alive);
    // Note: a channel provides Java's timed join; the atomic is the thread's isAlive state.
    let (finished, timed_join) = mpsc::channel();
    let walker = thread::Builder::new()
        .name("registry-walker".to_string())
        .spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                for _ in 0..2000 {
                    for t in walker_ctx.tools() {
                        // Note: ToolModule::name returns a non-null String; Some retains the
                        // shape and failure message of Expect.notNull at this call site.
                        let name = Some(t.name());
                        assert!(name.is_some(), "a name: expected a value but was null");
                    }
                }
            }));
            if let Err(error) = outcome {
                *walker_failure.lock().unwrap() = Some(panic_text(error));
            }
            walker_alive.store(false, Ordering::SeqCst);
            let _ = finished.send(());
        })
        .unwrap();
    for i in 0..2000 {
        let t = tool(&format!("t{}", i));
        ctx.register_tool(Arc::clone(&t));
        ctx.unregister_tool(&t);
    }
    let completed = timed_join.recv_timeout(Duration::from_secs(10)).is_ok();
    if completed {
        let _ = walker.join();
    }
    let failure = failure.lock().unwrap().clone();
    let shown = failure.as_deref().unwrap_or("null");
    assert!(
        failure.is_none(),
        "no failure while walking the list: {}: expected null but was <{}>",
        shown,
        shown
    );
    assert!(
        !alive.load(Ordering::SeqCst),
        "expected not the walk finished"
    );
}

#[test]
fn a_sink_can_be_taken_away() {
    let ctx = context();
    let received = Arc::new(AtomicI32::new(0));
    ctx.register_sink(
        "example",
        Arc::new(CountSink {
            received: Arc::clone(&received),
        }),
    );
    assert!(
        ctx.has_sink("example") && ctx.sink_names().contains(&"example".to_string()),
        "expected registered"
    );
    ctx.unregister_sink("example");
    assert!(
        !ctx.has_sink("example"),
        "expected not no longer a destination"
    );
    assert!(
        !ctx.sink_names().contains(&"example".to_string()),
        "expected not no longer in the Send to menus"
    );
    let svc = HttpService::new("example.com".to_string(), 443, true);
    ctx.send_to("example", Some(&svc), None, None, None);
    let count = received.load(Ordering::SeqCst);
    assert!(
        count == 0,
        "a send to it reaches nothing: expected <0> but was <{}>",
        count
    );
}

#[test]
fn every_kind_of_listener_can_be_taken_away() {
    let ctx = context();
    let calls = Arc::new(AtomicI32::new(0));
    let alert: Arc<dyn AlertListener> = Arc::new(listener(&calls));
    let issue_listener: Arc<dyn IssueListener> = Arc::new(listener(&calls));
    let site_map: Arc<dyn SiteMapListener> = Arc::new(listener(&calls));
    let scope: Arc<dyn ScopeListener> = Arc::new(listener(&calls));
    let task: Arc<dyn TaskListener> = Arc::new(listener(&calls));
    let send: Arc<dyn Fn(&str) + Send + Sync> = Arc::new({
        let calls = Arc::clone(&calls);
        move |_t| {
            calls.fetch_add(1, Ordering::SeqCst);
        }
    });
    ctx.add_alert_listener(Arc::clone(&alert));
    ctx.add_issue_listener(Arc::clone(&issue_listener));
    ctx.add_site_map_listener(Arc::clone(&site_map));
    ctx.add_scope_listener(Arc::clone(&scope));
    ctx.add_task_listener(Arc::clone(&task));
    ctx.add_send_listener(Arc::clone(&send));
    ctx.remove_alert_listener(&alert);
    ctx.remove_issue_listener(&issue_listener);
    ctx.remove_site_map_listener(&site_map);
    ctx.remove_scope_listener(&scope);
    ctx.remove_task_listener(&task);
    ctx.remove_send_listener(&send);
    ctx.alert(Some("suite"), Some("an event"));
    ctx.add_issue(Some(Arc::new(issue())));
    ctx.site_map_changed(&entry());
    ctx.scope_changed();
    ctx.task_changed(None);
    ctx.send_to("nowhere", None, None, None, None);
    let count = calls.load(Ordering::SeqCst);
    assert!(
        count == 0,
        "a listener taken away is not called: expected <0> but was <{}>",
        count
    );
}

#[test]
fn state_held_for_a_tool_is_kept_until_it_is_taken_once() {
    let ctx = context();
    let held = ctx.take_held_tool_state(Some("late"));
    assert!(
        held.is_none(),
        "nothing held to begin with: expected null but was <{}>",
        state_text(&held)
    );
    ctx.hold_tool_state(Some("late"), Some(json!("saved")));
    ctx.hold_tool_state(None, Some(json!("ignored")));
    ctx.hold_tool_state(Some("ignored"), None);
    let held = ctx.take_held_tool_state(Some("late"));
    assert!(
        held == Some(json!("saved")),
        "the held state: expected <saved> but was <{}>",
        state_text(&held)
    );
    let held = ctx.take_held_tool_state(Some("late"));
    assert!(
        held.is_none(),
        "taken once: expected null but was <{}>",
        state_text(&held)
    );
    let held = ctx.take_held_tool_state(None);
    assert!(
        held.is_none(),
        "a null name holds nothing: expected null but was <{}>",
        state_text(&held)
    );
    let held = ctx.take_held_tool_state(Some("ignored"));
    assert!(
        held.is_none(),
        "a null state is not held: expected null but was <{}>",
        state_text(&held)
    );
}

#[test]
fn sinks_keep_their_order_and_a_name_registers_once() {
    let ctx = context();
    ctx.register_sink("first", Arc::new(NoopSink));
    ctx.register_sink("second", Arc::new(NoopSink));
    ctx.register_sink("first", Arc::new(NoopSink));
    let order = ctx.sink_names().join(",");
    assert!(
        order == "first,second",
        "registration order, a name once: expected <first,second> but was <{}>",
        order
    );
}
