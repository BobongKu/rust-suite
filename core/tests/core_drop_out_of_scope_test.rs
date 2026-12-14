use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use rustsuite_core::core::http_client::{self, HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::scope::Rule;
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::stored_scope::StoredScope;
use rustsuite_core::core::suite_context::SuiteContext;

// Note: Java's Harness runs one case at a time. These cases share process-global Settings
// and HttpClient::set_gate, so default parallel cargo test runs them under this static lock.
static LOCK: Mutex<()> = Mutex::new(());

fn guard() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// Note: test.sh supplies opensuite.test.inMemorySettings; this is its Rust equivalent.
fn enable_test_store() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
}

// Note: Drop performs Java's finally cleanup on both ordinary returns and unwinding.
struct Finally<F: FnOnce()> {
    action: Option<F>,
}

impl<F: FnOnce()> Finally<F> {
    fn new(action: F) -> Self {
        Self {
            action: Some(action),
        }
    }
}

impl<F: FnOnce()> Drop for Finally<F> {
    fn drop(&mut self) {
        if let Some(action) = self.action.take() {
            action();
        }
    }
}

fn get(path: &str) -> HttpMessage {
    HttpMessage::new(format!("GET {} HTTP/1.1\r\nHost: x\r\n\r\n", path).into_bytes())
}

fn panic_text(error: Box<dyn Any + Send>) -> String {
    error
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| error.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".to_string())
}

#[test]
fn a_stored_scope_that_declares_a_vast_array_is_refused_and_cleared_so_it_cannot_stop_the_next_start(
) {
    let _guard = guard();
    enable_test_store();
    let s = Arc::new(Settings::new());
    let key = "scope.outOfScope.custom";
    let before = s.get(key, "");
    let _finally = Finally::new({
        let s = Arc::clone(&s);
        move || {
            if before.is_empty() {
                s.remove(key);
            } else {
                s.set(key, &before);
            }
        }
    });
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // An Object[] of 2^31-1 elements: a few dozen bytes that ask for gigabytes.
        let mut b = Vec::new();
        b.extend_from_slice(&0xACEDu16.to_be_bytes());
        b.extend_from_slice(&5u16.to_be_bytes());
        b.push(0x75);
        b.push(0x72);
        // Note: this class name is ASCII, so DataOutputStream.writeUTF is its two-byte
        // big-endian length followed by the same bytes.
        let class_name = "[Ljava.lang.Object;";
        b.extend_from_slice(&(class_name.len() as u16).to_be_bytes());
        b.extend_from_slice(class_name.as_bytes());
        b.extend_from_slice(&0x90CE589F1073296Cu64.to_be_bytes());
        b.push(2);
        b.extend_from_slice(&0u16.to_be_bytes());
        b.push(0x78);
        b.push(0x70);
        b.extend_from_slice(&i32::MAX.to_be_bytes());
        s.set(key, &base64::engine::general_purpose::STANDARD.encode(&b));
        let stored = StoredScope::new(Arc::clone(&s), key.to_string());
        assert!(
            stored.scope().include().read().unwrap().is_empty(),
            "expected nothing read"
        );
        let actual = s.get(key, "");
        assert!(
            actual.is_empty(),
            "the bad value is cleared: expected <> but was <{}>",
            actual
        );
    }));
    if let Err(error) = outcome {
        panic!("expected escaped: {}", panic_text(error));
    }
}

#[test]
fn nothing_is_sent_outside_the_scope_once_the_option_is_on() {
    let _guard = guard();
    enable_test_store();
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    // A port nothing listens on: a request that is let through fails to connect instead.
    let in_scope = HttpService::new("127.0.0.1".to_string(), 9, false);
    let out = HttpService::new("127.0.0.2".to_string(), 9, false);
    let _finally = Finally::new({
        let s = Arc::clone(&s);
        move || {
            s.remove(SuiteContext::DROP_OUT_OF_SCOPE);
            http_client::set_gate(None);
        }
    });
    ctx.scope()
        .include()
        .write()
        .unwrap()
        .push(Rule::prefix("http://127.0.0.1:9/app", false).unwrap());
    assert!(
        ctx.drop_reason(Some(&out), Some(&get("/"))).is_none(),
        "expected off: everything may be sent"
    );
    s.set_bool(SuiteContext::DROP_OUT_OF_SCOPE, true);
    assert!(
        ctx.drop_reason(Some(&in_scope), Some(&get("/app/x")))
            .is_none(),
        "expected in scope"
    );
    assert!(
        ctx.drop_reason(Some(&in_scope), Some(&get("/other")))
            .is_some(),
        "expected same host, outside the prefix"
    );
    assert!(
        ctx.drop_reason(Some(&out), Some(&get("/app/x"))).is_some(),
        "expected another host"
    );
    let mut opt = Options::default();
    opt.connect_timeout_ms = 300;
    let mut r = HttpClient::default().send(&out, &get("/"), &opt);
    assert!(
        r.error.starts_with("dropped: out of scope"),
        "expected the client refuses it: {}",
        r.error
    );
    r = HttpClient::default().send(&in_scope, &get("/app/x"), &opt);
    assert!(
        !r.error.starts_with("dropped"),
        "expected and tries the in-scope one: {}",
        r.error
    );
}

#[test]
fn a_custom_scope_decides_instead_of_the_suite_s_and_is_kept_in_the_settings() {
    let _guard = guard();
    enable_test_store();
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let a = HttpService::new("a.test".to_string(), 80, false);
    let b = HttpService::new("b.test".to_string(), 80, false);
    let _finally = Finally::new({
        let s = Arc::clone(&s);
        move || {
            s.remove(SuiteContext::DROP_OUT_OF_SCOPE);
            s.remove(SuiteContext::DROP_MODE);
            s.remove(SuiteContext::DROP_CUSTOM);
            http_client::set_gate(None);
        }
    });
    ctx.scope()
        .include()
        .write()
        .unwrap()
        .push(Rule::prefix("http://a.test/", false).unwrap());
    ctx.drop_scope()
        .include()
        .write()
        .unwrap()
        .push(Rule::prefix("http://b.test/", false).unwrap());
    ctx.save_drop_scope();
    s.set_bool(SuiteContext::DROP_OUT_OF_SCOPE, true);
    s.set(SuiteContext::DROP_MODE, "custom");
    assert!(
        ctx.drop_reason(Some(&a), Some(&get("/"))).is_some()
            && ctx.drop_reason(Some(&b), Some(&get("/"))).is_none(),
        "expected the custom scope is the one used"
    );
    let kept = s.get(SuiteContext::DROP_CUSTOM, "");
    assert!(!kept.is_empty(), "expected saved");
    // Another context over the same settings, as after reopening the project.
    let again = SuiteContext::new();
    again.settings().set(SuiteContext::DROP_CUSTOM, &kept);
    let size = again.drop_scope().include().read().unwrap().len();
    assert!(size == 1, "expected read back: {}", size);
    again
        .settings()
        .set(SuiteContext::DROP_CUSTOM, "bm90IGEgc2NvcGU=");
    assert!(
        again.drop_scope().include().read().unwrap().is_empty(),
        "expected a value that is not a scope leaves it empty"
    );
}
