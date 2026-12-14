//! Holds the cookie jar, the macros and the session-handling rules, and drives
//! them as the `SessionHook` the HttpClient consults around every send.
//!
//! Any tool that passes this on its send options gets: cookies from the jar
//! applied to matching requests, Set-Cookie responses learned back into the jar,
//! and automatic re-authentication when a rule's trigger fires.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;
use crate::core::session_hook::SessionHook;
use crate::core::suite_context::{SuiteContext, SuiteContextInner};
use crate::session::cookie::Cookie;
use crate::session::cookie_jar::CookieJar;
use crate::session::r#macro::{Item, Macro, Recorder};
use crate::session::session_rule::{SessionRule, Trigger};

// Note: CopyOnWriteArrayList and the synchronized cookie jar become Mutexes because the
// SessionHook methods take &self. The accessors return guards to the same live lists Java returns.
pub struct SessionManager {
    ctx: Option<Weak<SuiteContextInner>>,
    jar: Mutex<CookieJar>,
    rules: Mutex<Vec<SessionRule>>,
    macros: Mutex<Vec<Macro>>,
    trace: Mutex<VecDeque<Trace>>,
    trace_listeners: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    // Note: Java's volatile boolean has the same cross-thread visibility as AtomicBool.
    tracing: AtomicBool,
    change_listeners: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
}

impl SessionManager {
    pub fn new(ctx: Option<&SuiteContext>) -> Arc<SessionManager> {
        Self::new_with_weak(ctx.map(SuiteContext::downgrade))
    }

    // Note: SuiteContext constructs this inside Arc::new_cyclic, so it supplies the Weak
    // directly; new() is the public Java-constructor equivalent.
    pub(crate) fn new_with_weak(ctx: Option<Weak<SuiteContextInner>>) -> Arc<SessionManager> {
        let mut rules = Vec::new();
        rules.push(Self::default_rule());
        Arc::new(Self {
            ctx,
            jar: Mutex::new(CookieJar::new()),
            rules: Mutex::new(rules),
            macros: Mutex::new(Vec::new()),
            trace: Mutex::new(VecDeque::new()),
            trace_listeners: Mutex::new(Vec::new()),
            tracing: AtomicBool::new(false),
            change_listeners: Mutex::new(Vec::new()),
        })
    }

    /// The rule a new project starts with: the scanner's requests carry the jar's cookies.
    pub fn default_rule() -> SessionRule {
        let mut r = SessionRule::new();
        r.name = Some("Use cookies from the cookie jar".to_string());
        r.tools.push("scanner".to_string());
        r.trigger = Some(Trigger::NONE);
        r
    }

    /// The tools whose traffic can update the cookie jar, and whether each does unless set otherwise.
    pub const JAR_TOOLS: [&'static str; 6] = [
        "proxy",
        "scanner",
        "repeater",
        "intruder",
        "sequencer",
        "extensions",
    ];

    pub fn jar_key(tool: &str) -> String {
        format!("sessions.jar.{}", tool)
    }

    /// Whether responses this tool receives update the cookie jar.
    pub fn learns_from(&self, tool: Option<&str>) -> bool {
        let Some(tool) = tool else { return true };
        let Some(ctx) = self.ctx.as_ref().and_then(SuiteContext::from_weak) else {
            return true;
        };
        let mut known = false;
        for t in Self::JAR_TOOLS {
            known |= t == tool;
        }
        if !known {
            return true; // discovery and the like have no tick box of their own
        }
        ctx.settings().get(
            &Self::jar_key(tool),
            if tool == "proxy" { "true" } else { "false" },
        ) == "true"
    }

    // ---- tracer ----

    const TRACE_CAP: usize = 1000;

    /// Tracing costs a little on every request, so it only runs while a tracer window is open.
    pub fn set_tracing(&self, on: bool) {
        self.tracing.store(on, Ordering::SeqCst);
    }

    pub fn tracing(&self) -> bool {
        self.tracing.load(Ordering::SeqCst)
    }

    // Note: Runnable is a shareable closure; Arc identity implements remove(Object).
    pub fn add_trace_listener(&self, r: Arc<dyn Fn() + Send + Sync>) {
        self.trace_listeners.lock().unwrap().push(r);
    }

    pub fn remove_trace_listener(&self, r: &Arc<dyn Fn() + Send + Sync>) {
        let mut listeners = self.trace_listeners.lock().unwrap();
        // CopyOnWriteArrayList.remove(Object) removes the first equal element, not every match.
        if let Some(i) = listeners.iter().position(|x| Arc::ptr_eq(x, r)) {
            listeners.remove(i);
        }
    }

    pub fn trace(&self) -> Vec<Trace> {
        self.trace.lock().unwrap().iter().cloned().collect()
    }

    pub fn clear_trace(&self) {
        self.trace.lock().unwrap().clear();
        // Note: cloning the Arc list is CopyOnWriteArrayList's iteration snapshot and keeps
        // the mutex released while listeners run, as Java's synchronized(trace) block does.
        let listeners = self.trace_listeners.lock().unwrap().clone();
        for r in listeners {
            r();
        }
    }

    fn traced(
        &self,
        tool: Option<&str>,
        svc: Option<&HttpService>,
        req: Option<&HttpMessage>,
        rule: Option<&SessionRule>,
        action: &str,
    ) {
        if !self.tracing() {
            return;
        }
        let url = match svc {
            None => String::new(),
            Some(svc) => format!(
                "{}{}",
                svc.url(),
                req.map(|req| req.path()).unwrap_or_default()
            ),
        };
        {
            let mut trace = self.trace.lock().unwrap();
            trace.push_back(Trace {
                // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
                time: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64,
                tool: tool.unwrap_or("").to_string(),
                url,
                rule: match rule {
                    None => Some(String::new()),
                    Some(rule) => rule.name.clone(),
                },
                action: action.to_string(),
            });
            while trace.len() > Self::TRACE_CAP {
                trace.pop_front();
            }
        }
        let listeners = self.trace_listeners.lock().unwrap().clone();
        for r in listeners {
            r();
        }
    }

    pub fn jar(&self) -> MutexGuard<'_, CookieJar> {
        self.jar.lock().unwrap()
    }

    pub fn rules(&self) -> MutexGuard<'_, Vec<SessionRule>> {
        self.rules.lock().unwrap()
    }

    pub fn macros(&self) -> MutexGuard<'_, Vec<Macro>> {
        self.macros.lock().unwrap()
    }

    pub fn add_change_listener(&self, r: Arc<dyn Fn() + Send + Sync>) {
        self.change_listeners.lock().unwrap().push(r);
    }

    fn fire_changed(&self) {
        let listeners = self.change_listeners.lock().unwrap().clone();
        for r in listeners {
            r();
        }
    }

    /**
     * Append a request to a macro, used by the "send to session macro" action.
     * Adds to the last macro, creating a "login" macro if there are none, so the
     * action works whether or not the session-handling window is open.
     */
    pub fn record_to_macro(&self, svc: Option<&HttpService>, req: Option<&HttpMessage>) {
        let (Some(svc), Some(req)) = (svc, req) else {
            return;
        };
        let name = {
            let mut macros = self.macros.lock().unwrap();
            if macros.is_empty() {
                macros.push(Macro::named("login"));
            }
            let m = macros.last_mut().unwrap();
            m.items.push(Item::of(svc, &req.copy()));
            m.name.clone()
        };
        if let Some(ctx) = self.ctx.as_ref().and_then(SuiteContext::from_weak) {
            ctx.alert(
                Some("session"),
                Some(&format!("added a request to macro '{}'", name)),
            );
        }
        self.fire_changed();
    }

    // Note: macro is a Rust keyword, so the Java method name uses a raw identifier. Rust
    // returns a clone of the list element because the live Vec remains behind its mutex.
    pub fn r#macro(&self, name: Option<&str>) -> Option<Macro> {
        let name = name?;
        self.macros
            .lock()
            .unwrap()
            .iter()
            .find(|m| name == m.name)
            .cloned()
    }

    // ---- SessionHook ----
}

impl SessionHook for SessionManager {
    fn before_send(
        &self,
        tool: Option<&str>,
        svc: Option<&HttpService>,
        req: Option<&mut HttpMessage>,
    ) {
        let (Some(svc), Some(req)) = (svc, req) else {
            return;
        };
        if !req.is_request() {
            return;
        }
        let apply = {
            let rules = self.rules.lock().unwrap();
            let mut apply = None;
            for r in rules.iter() {
                if r.use_cookie_jar && r.applies_to(tool, Some(svc)) {
                    apply = Some(r.clone());
                    break;
                }
            }
            apply
        };
        let Some(apply) = apply else { return };
        let before = req.header("Cookie");
        let merged = self
            .jar
            .lock()
            .unwrap()
            .header_for(svc, Some(req), before.as_deref());
        if let Some(merged) = merged.as_ref() {
            if !merged.is_empty() {
                req.set_header("Cookie", merged);
            }
        }
        let no_cookies = merged.as_deref().map_or(true, |merged| {
            merged.is_empty() || Some(merged) == before.as_deref()
        });
        let action = if no_cookies {
            "No cookies in the jar for this request".to_string()
        } else {
            format!(
                "Set the Cookie header from the jar: {}",
                merged.as_ref().unwrap()
            )
        };
        self.traced(tool, Some(svc), Some(req), Some(&apply), &action);
    }

    fn after_response(
        &self,
        tool: Option<&str>,
        svc: Option<&HttpService>,
        req: Option<&HttpMessage>,
        resp: Option<&HttpMessage>,
    ) -> bool {
        let (Some(svc), Some(resp)) = (svc, resp) else {
            return false;
        };
        if self.learns_from(tool) {
            self.jar
                .lock()
                .unwrap()
                .update_from(Some(svc), Some(resp));
            if self.tracing() && resp.has_header("Set-Cookie") {
                self.traced(
                    tool,
                    Some(svc),
                    req,
                    None,
                    "Updated the cookie jar from the response",
                );
            }
        }
        // Note: cloning is the CopyOnWriteArrayList iteration snapshot; no list lock is held
        // while a macro runs and potentially calls back into the manager.
        let rules = self.rules.lock().unwrap().clone();
        for r in &rules {
            if r.applies_to(tool, Some(svc)) && r.triggered(Some(resp)) {
                let m = self.r#macro(r.macro_name.as_deref());
                if let Some(m) = m {
                    self.traced(
                        tool,
                        Some(svc),
                        req,
                        Some(r),
                        &format!(
                            "Session invalid (status {}); ran macro '{}' and resent the request",
                            resp.status_code(),
                            m.name
                        ),
                    );
                    self.run_macro(Some(&m));
                    return true; // re-auth, then retry once
                }
                self.traced(
                    tool,
                    Some(svc),
                    req,
                    Some(r),
                    &format!(
                        "Session invalid, but macro '{}' does not exist",
                        r.macro_name.as_deref().unwrap_or("null")
                    ),
                );
            }
        }
        false
    }
}

// Note: the inherent impl resumes after SessionHook so runMacro, snapshot and restore keep
// their Java source order.
impl SessionManager {
    /// Run a macro now, logging its traffic so it is visible in the Logger.
    // Note: Java's nullable Macro and Map's null-free empty result map to Option and Vec;
    // Vec is Macro.run's insertion-ordered LinkedHashMap representation.
    pub fn run_macro(&self, m: Option<&Macro>) -> Vec<(String, String)> {
        let Some(m) = m else { return Vec::new() };
        let ctx = self.ctx.as_ref().and_then(SuiteContext::from_weak);
        let rec = ctx.clone().map(|ctx| MacroRecorder { ctx });
        let vals = {
            let mut jar = self.jar.lock().unwrap();
            m.run(&mut jar, rec.as_ref().map(|rec| rec as &dyn Recorder))
        };
        if let Some(ctx) = ctx {
            let keys = vals
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            ctx.alert(
                Some("session"),
                Some(&format!(
                    "ran macro '{}'{}",
                    m.name,
                    if vals.is_empty() {
                        String::new()
                    } else {
                        format!(", extracted [{}]", keys)
                    }
                )),
            );
        }
        vals
    }

    // ---- persistence ----

    pub fn snapshot(&self) -> State {
        let mut s = State::new();
        s.jar = Some(self.jar.lock().unwrap().all());
        // Note: Java's new ArrayList<>(CopyOnWriteArrayList) is a shallow value copy here;
        // Clone preserves every serializable field of each element.
        s.rules = Some(self.rules.lock().unwrap().clone());
        s.macros = Some(self.macros.lock().unwrap().clone());
        s
    }

    pub fn restore(&self, s: Option<&State>) {
        let Some(s) = s else { return };
        {
            let mut jar = self.jar.lock().unwrap();
            jar.clear();
            if let Some(cookies) = s.jar.as_ref() {
                for c in cookies {
                    jar.set(Some(c.clone()));
                }
            }
        }
        {
            let mut rules = self.rules.lock().unwrap();
            rules.clear();
            if let Some(saved) = s.rules.as_ref() {
                rules.extend(saved.iter().cloned());
            }
        }
        {
            let mut macros = self.macros.lock().unwrap();
            macros.clear();
            if let Some(saved) = s.macros.as_ref() {
                macros.extend(saved.iter().cloned());
            }
        }
    }
}

/// One thing the session handling did, for the sessions tracer.
// Note: Rust has no nested record declarations; the record's accessors are public fields and
// PartialEq/Eq are its value equality. A null rule name remains None, while a null rule is "".
#[derive(Clone, PartialEq, Eq)]
pub struct Trace {
    pub time: i64,
    pub tool: String,
    pub url: String,
    pub rule: Option<String>,
    pub action: String,
}

// Note: Java's anonymous Macro.Recorder lambda is this context-holding adapter.
struct MacroRecorder {
    ctx: SuiteContext,
}

impl Recorder for MacroRecorder {
    fn record(&self, svc: &HttpService, req: &HttpMessage, resp: &HttpMessage) {
        let e = LogEntry::new("session".to_string(), svc.clone(), Some(req.copy()));
        e.set_response(Some(resp.copy()));
        self.ctx.store().add(e.clone());
        self.ctx.site_map_changed(&e);
    }
}

// Note: Rust has no nested class declarations; SessionManager.State is module-level State.
// serde replaces Java Serializable/ObjectOutputStream at the project snapshot boundary only.
#[derive(Serialize, Deserialize)]
pub struct State {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    pub jar: Option<Vec<Cookie>>,
    pub rules: Option<Vec<SessionRule>>,
    pub macros: Option<Vec<Macro>>,
}

impl State {
    // Note: Java's implicit public no-argument constructor leaves all three fields null.
    pub fn new() -> State {
        State {
            jar: None,
            rules: None,
            macros: None,
        }
    }
}
