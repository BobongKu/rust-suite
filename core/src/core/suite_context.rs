use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::oast::collaborator::Collaborator;
use crate::organizer::organizer_store::OrganizerStore;
use crate::proxy::web_socket_connection::WebSocketConnection;
use crate::script::enabled_scripts::EnabledScripts;
use crate::script::scan_checks::{Findings, ScanChecks};
use crate::script::script_engine::ScriptEngine;
use crate::script::script_kind::ScriptKind;
use crate::script::script_library::ScriptLibrary;
use crate::session::session_manager::SessionManager;

use super::alert::Alert;
use super::debug;
use super::extension_hooks::{
    EditorTabFactory, MenuContext, MenuGroup, MenuItemsProvider, TrafficHandler,
};
use super::http_client;
use super::http_message::HttpMessage;
use super::http_service::HttpService;
use super::issue::Issue;
use super::log_entry::LogEntry;
use super::message_store::MessageStore;
use super::network_config;
use super::platform_auth::PlatformAuth;
use super::rest_api::RestApi;
use super::scan_task::{ScanTask, Snapshot};
use super::scope::Scope;
use super::settings::Settings;
use super::stored_scope::StoredScope;
use super::tool_module::ToolModule;
use super::traffic_log::TrafficLog;
use super::upstream_proxy::UpstreamProxy;
use super::upstream_proxy_manager::UpstreamProxyManager;
use super::web_socket_message::WebSocketMessage;
use super::web_socket_store::WebSocketStore;

/// Shared services every tool reaches for: history, scope, alerts, settings,
/// and the routes that move a message from one tool to another.
#[derive(Clone)]
pub struct SuiteContext {
    inner: Arc<SuiteContextInner>,
}

pub trait MessageSink: Send + Sync {
    /// Receive a message sent from another tool.
    fn receive(
        &self,
        service: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
        caption: Option<&str>,
    );

    /// Receive a WebSocket frame sent from another tool's view.
    fn receive_frame(&self, _frame: &WebSocketMessage, conn: Option<&WebSocketConnection>) {
        let request = conn.and_then(WebSocketConnection::handshake_request);
        self.receive(
            conn.and_then(|c| c.service.as_ref()),
            request.as_ref(),
            None,
            None,
        );
    }

    /// True when the tool stores one blob per send rather than a pair.
    fn single_item(&self) -> bool {
        false
    }
}

pub trait AlertListener: Send + Sync {
    fn alert_raised(&self, a: &Alert);
}

pub trait ScopeListener: Send + Sync {
    fn scope_changed(&self);
}

pub trait SiteMapListener: Send + Sync {
    fn site_map_changed(&self, e: &LogEntry);
    fn site_map_seen(&self, _e: &LogEntry) {}
    fn site_map_reloaded(&self, _all: &[LogEntry]) {}
}

pub trait IssueListener: Send + Sync {
    fn issue_added(&self, i: &Arc<Issue>);
    fn issue_updated(&self, _i: &Arc<Issue>) {}
    fn issues_reloaded(&self) {}
}

pub trait TaskListener: Send + Sync {
    fn task_changed(&self, t: Option<&Arc<ScanTask>>);
}

/// Starts a crawl (and, when `audit`, an audit) of a URL.
pub trait ScanLauncher: Send + Sync {
    fn launch(&self, url: &str, audit: bool);
    fn launch_with(
        &self,
        url: &str,
        audit: bool,
        _configuration: Option<&str>,
        _username: Option<&str>,
        _password: Option<&str>,
    ) {
        self.launch(url, audit);
    }
    fn knows(&self, _configuration: &str) -> bool {
        true
    }
}

// Note: Swing is frozen; java.awt.Frame is opaque until the UI is ported.
#[derive(Clone, Copy, Debug, Default)]
pub struct Frame;

pub(crate) struct SuiteContextInner {
    store: Arc<MessageStore>,
    changes: Arc<AtomicI64>,
    ws_store: Arc<WebSocketStore>,
    scope: Arc<Scope>,
    settings: Arc<Settings>,
    collaborator: Arc<Collaborator>,
    scripts: Arc<ScriptEngine>,
    scan_checks: Arc<ScanChecks>,
    sessions: Arc<SessionManager>,
    upstream_proxies: Arc<UpstreamProxyManager>,
    drop_scope: StoredScope,
    streaming: StoredScope,
    organizer: Arc<OrganizerStore>,
    alerts: Mutex<Vec<Alert>>,
    issues: Mutex<Vec<Arc<Issue>>>,
    issue_by_key: Mutex<HashMap<String, Arc<Issue>>>,
    tasks: Mutex<Vec<Arc<ScanTask>>>,
    sinks: Mutex<Vec<(String, Arc<dyn MessageSink>)>>,
    alert_listeners: Mutex<Vec<Arc<dyn AlertListener>>>,
    scope_listeners: Mutex<Vec<Arc<dyn ScopeListener>>>,
    site_map_listeners: Mutex<Vec<Arc<dyn SiteMapListener>>>,
    issue_listeners: Mutex<Vec<Arc<dyn IssueListener>>>,
    task_listeners: Mutex<Vec<Arc<dyn TaskListener>>>,
    tools: Mutex<Vec<Arc<dyn ToolModule>>>,
    held_tool_states: Mutex<HashMap<String, serde_json::Value>>,
    editor_tab_factories: Mutex<Vec<Arc<dyn EditorTabFactory>>>,
    menu_providers: Mutex<Vec<OwnedMenu>>,
    live_scan_router: RwLock<
        Option<Arc<dyn Fn(&HttpService) -> Option<UpstreamProxy> + Send + Sync>>,
    >,
    frame: RwLock<Option<Frame>>,
    project_file: RwLock<Option<PathBuf>>,
    proxy_port: AtomicI32,
    ca_spki: RwLock<String>,
    browser_binary: RwLock<String>,
    traffic_log: Arc<TrafficLog>,
    rest_api: Arc<RestApi>,
    on_project_file: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    restoring: AtomicBool,
    send_listeners: Mutex<Vec<Arc<dyn Fn(&str) + Send + Sync>>>,
    count_listeners: Mutex<Vec<Arc<dyn Fn(&str, i32) + Send + Sync>>>,
    scan_launcher: RwLock<Option<Arc<dyn ScanLauncher>>>,
    pause_all: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    resume_all: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    scan_window: RwLock<Option<Arc<dyn Fn(&str) + Send + Sync>>>,
}

#[derive(Clone)]
struct OwnedMenu {
    owner: String,
    provider: Arc<dyn MenuItemsProvider>,
}

// Note: Java's anonymous MessageStore.Listener for the change stamp.
struct ChangesListener {
    changes: Arc<AtomicI64>,
}

impl super::message_store::Listener for ChangesListener {
    fn entry_added(&self, _e: &LogEntry) {
        self.changes.fetch_add(1, Ordering::SeqCst);
    }
    fn entry_updated(&self, _e: &LogEntry) {
        self.changes.fetch_add(1, Ordering::SeqCst);
    }
}

// Note: Java's anonymous listener drops queued checks after a history reload.
struct ScanGenerationListener {
    checks: Weak<ScanChecks>,
}

impl super::message_store::Listener for ScanGenerationListener {
    fn entry_added(&self, _e: &LogEntry) {}
    fn entry_updated(&self, _e: &LogEntry) {}
    fn reloaded(&self, _all: &[LogEntry]) {
        if let Some(checks) = self.checks.upgrade() {
            checks.generation_changed();
        }
    }
}

// Note: Java's this::dropReason installed as HttpClient's gate.
struct DropGate {
    ctx: Weak<SuiteContextInner>,
}

impl http_client::Gate for DropGate {
    fn refuse(&self, svc: &HttpService, request: &HttpMessage) -> Option<String> {
        SuiteContext::from_weak(&self.ctx)
            .and_then(|ctx| ctx.drop_reason(Some(svc), Some(request)))
    }
}

impl SuiteContext {
    pub fn new() -> SuiteContext {
        Self::with_settings(Arc::new(Settings::new()))
    }

    /// Creates a `SuiteContext` backed by an instance-isolated in-memory `Settings` store
    /// so parallel unit tests never race on shared global preferences.
    pub fn new_isolated() -> SuiteContext {
        Self::with_settings(Arc::new(Settings::new_isolated()))
    }

    fn with_settings(settings: Arc<Settings>) -> SuiteContext {
        SuiteContext {
            inner: Arc::new_cyclic(|weak| {
                let store = Arc::new(MessageStore::new());
                let changes = Arc::new(AtomicI64::new(0));
                store.add_listener(Arc::new(ChangesListener {
                    changes: Arc::clone(&changes),
                }));

                let ws_store = Arc::new(WebSocketStore::new());
                let scope = Arc::new(Scope::new());
                let collaborator = Arc::new(Collaborator::new(Some(Arc::clone(&settings))));
                let scripts = Arc::new(ScriptEngine::new());
                let scan_checks = {
                    let findings = Findings {
                        add: Arc::new({
                            let ctx = weak.clone();
                            move |issue| {
                                if let Some(ctx) = SuiteContext::from_weak(&ctx) {
                                    ctx.add_issue(Some(Arc::new(issue)));
                                }
                            }
                        }),
                        count_where: Arc::new({
                            let ctx = weak.clone();
                            move |p| {
                                SuiteContext::from_weak(&ctx)
                                    .map(|ctx| ctx.count_issues_where(p))
                                    .unwrap_or(0)
                            }
                        }),
                        remove_where: Arc::new({
                            let ctx = weak.clone();
                            move |p| {
                                SuiteContext::from_weak(&ctx)
                                    .map(|ctx| ctx.remove_issues_where(p))
                                    .unwrap_or(0)
                            }
                        }),
                    };
                    let alert = Arc::new({
                        let ctx = weak.clone();
                        move |message: &str| {
                            if let Some(ctx) = SuiteContext::from_weak(&ctx) {
                                ctx.alert(Some("scanner"), Some(message));
                            }
                        }
                    });
                    let in_scope = Arc::new({
                        let ctx = weak.clone();
                        move |svc: &HttpService, path: &str| {
                            SuiteContext::from_weak(&ctx)
                                .map(|ctx| {
                                    ctx.inner.scope.is_empty()
                                        || ctx.inner.scope.is_in_scope(Some(svc), Some(path))
                                })
                                .unwrap_or(true)
                        }
                    });
                    ScanChecks::new(
                        scripts.shared_compiler(),
                        Arc::new(ScriptLibrary::new(
                            &ScriptKind::ScanCheck.dir_at(&ScriptKind::root()),
                        )),
                        Arc::new(EnabledScripts::new(
                            Arc::clone(&settings),
                            ScriptKind::ScanCheck,
                        )),
                        findings,
                        alert,
                        in_scope,
                        Arc::clone(&store),
                        2000,
                        1000,
                        1000,
                    )
                };
                store.add_listener(Arc::new(ScanGenerationListener {
                    checks: Arc::downgrade(&scan_checks),
                }));

                let sessions = SessionManager::new_with_weak(Some(weak.clone()));
                let upstream_proxies = Arc::new(UpstreamProxyManager::new(Arc::clone(&settings)));
                http_client::set_proxy_provider(Some(upstream_proxies.clone()));
                network_config::bind(Some(Arc::clone(&settings)));
                PlatformAuth::bind(Some(Arc::clone(&settings)));

                let drop_scope = StoredScope::new(
                    Arc::clone(&settings),
                    SuiteContext::DROP_CUSTOM.to_string(),
                );
                let streaming = StoredScope::new(
                    Arc::clone(&settings),
                    "http.streaming.scope".to_string(),
                );

                http_client::set_gate(Some(Arc::new(DropGate { ctx: weak.clone() })));
                network_config::set_stream_test(Some(Arc::new({
                    let ctx = weak.clone();
                    move |svc: &HttpService, path: &str| {
                        SuiteContext::from_weak(&ctx)
                            .map(|ctx| {
                                !ctx.inner.streaming.scope().is_empty()
                                    && ctx.inner.streaming.scope().is_in_scope(Some(svc), Some(path))
                            })
                            .unwrap_or(false)
                    }
                })));

                let organizer = Arc::new(OrganizerStore::new());
                let traffic_log = Arc::new(TrafficLog::new(Arc::clone(&settings)));
                store.add_listener(traffic_log.clone());
                let rest_api = RestApi::new_with_weak(weak.clone(), Arc::clone(&settings));

                SuiteContextInner {
                    store,
                    changes,
                    ws_store,
                    scope,
                    settings,
                    collaborator,
                    scripts,
                    scan_checks,
                    sessions,
                    upstream_proxies,
                    drop_scope,
                    streaming,
                    organizer,
                    alerts: Mutex::new(Vec::new()),
                    issues: Mutex::new(Vec::new()),
                    issue_by_key: Mutex::new(HashMap::new()),
                    tasks: Mutex::new(Vec::new()),
                    sinks: Mutex::new(Vec::new()),
                    alert_listeners: Mutex::new(Vec::new()),
                    scope_listeners: Mutex::new(Vec::new()),
                    site_map_listeners: Mutex::new(Vec::new()),
                    issue_listeners: Mutex::new(Vec::new()),
                    task_listeners: Mutex::new(Vec::new()),
                    tools: Mutex::new(Vec::new()),
                    held_tool_states: Mutex::new(HashMap::new()),
                    editor_tab_factories: Mutex::new(Vec::new()),
                    menu_providers: Mutex::new(Vec::new()),
                    live_scan_router: RwLock::new(None),
                    frame: RwLock::new(None),
                    project_file: RwLock::new(None),
                    proxy_port: AtomicI32::new(-1),
                    ca_spki: RwLock::new(String::new()),
                    browser_binary: RwLock::new(String::new()),
                    traffic_log,
                    rest_api,
                    on_project_file: RwLock::new(None),
                    restoring: AtomicBool::new(false),
                    send_listeners: Mutex::new(Vec::new()),
                    count_listeners: Mutex::new(Vec::new()),
                    scan_launcher: RwLock::new(None),
                    pause_all: RwLock::new(None),
                    resume_all: RwLock::new(None),
                    scan_window: RwLock::new(None),
                }
            }),
        }
    }

    pub(crate) fn from_weak(w: &Weak<SuiteContextInner>) -> Option<SuiteContext> {
        w.upgrade().map(|inner| SuiteContext { inner })
    }

    pub(crate) fn downgrade(&self) -> Weak<SuiteContextInner> {
        Arc::downgrade(&self.inner)
    }

    /// A counter that moves whenever the session changes in a way a project file records.
    pub fn change_stamp(&self) -> i64 {
        self.inner.changes.load(Ordering::SeqCst)
    }

    pub fn touch(&self) {
        self.inner.changes.fetch_add(1, Ordering::SeqCst);
    }

    /// The custom scope of "Drop all out-of-scope requests".
    pub fn drop_scope(&self) -> &Scope {
        self.inner.drop_scope.scope()
    }

    pub fn streaming_scope(&self) -> &Scope {
        self.inner.streaming.scope()
    }

    /// Keep the scopes held in the settings as they now are.
    pub fn save_drop_scope(&self) {
        self.inner.drop_scope.save();
        self.inner.streaming.save();
    }

    /// Why a request to this place is dropped, or None when it may be sent.
    pub fn drop_reason(
        &self,
        svc: Option<&HttpService>,
        request: Option<&HttpMessage>,
    ) -> Option<String> {
        if !self
            .inner
            .settings
            .get_bool(SuiteContext::DROP_OUT_OF_SCOPE, false)
        {
            return None;
        }
        let sc = if self.inner.settings.get(SuiteContext::DROP_MODE, "suite") == "custom" {
            self.inner.drop_scope.scope()
        } else {
            self.inner.scope.as_ref()
        };
        let mut path = "/".to_string();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Some(request) = request {
                path = request.path();
            }
        }));
        let in_scope = catch_unwind(AssertUnwindSafe(|| {
            sc.is_in_scope(svc, Some(path.as_str()))
        }))
        .unwrap_or(true);
        if in_scope {
            None
        } else {
            Some("dropped: out of scope (Settings > Project > Scope)".to_string())
        }
    }

    pub fn store(&self) -> Arc<MessageStore> {
        Arc::clone(&self.inner.store)
    }

    pub fn ws_store(&self) -> Arc<WebSocketStore> {
        Arc::clone(&self.inner.ws_store)
    }

    pub fn scope(&self) -> Arc<Scope> {
        Arc::clone(&self.inner.scope)
    }

    pub fn settings(&self) -> Arc<Settings> {
        Arc::clone(&self.inner.settings)
    }

    /// The service of Settings > Suite > REST API.
    pub fn rest_api(&self) -> Arc<RestApi> {
        Arc::clone(&self.inner.rest_api)
    }

    /// The log files of Settings > Project > Logging.
    pub fn traffic_log(&self) -> Arc<TrafficLog> {
        Arc::clone(&self.inner.traffic_log)
    }

    pub fn collaborator(&self) -> Arc<Collaborator> {
        Arc::clone(&self.inner.collaborator)
    }

    /// Compiles and runs the script library's scripts, one run at a time.
    pub fn scripts(&self) -> Arc<ScriptEngine> {
        Arc::clone(&self.inner.scripts)
    }

    pub fn scan_checks(&self) -> Arc<ScanChecks> {
        Arc::clone(&self.inner.scan_checks)
    }

    pub fn sessions(&self) -> Arc<SessionManager> {
        Arc::clone(&self.inner.sessions)
    }

    pub fn upstream_proxies(&self) -> Arc<UpstreamProxyManager> {
        Arc::clone(&self.inner.upstream_proxies)
    }

    pub fn organizer(&self) -> Arc<OrganizerStore> {
        Arc::clone(&self.inner.organizer)
    }

    pub fn tools(&self) -> Vec<Arc<dyn ToolModule>> {
        self.inner.tools.lock().unwrap().clone()
    }

    pub fn frame(&self) -> Option<Frame> {
        *self.inner.frame.read().unwrap()
    }

    pub fn set_frame(&self, f: Option<Frame>) {
        *self.inner.frame.write().unwrap() = f;
    }

    pub fn project_file(&self) -> Option<PathBuf> {
        self.inner.project_file.read().unwrap().clone()
    }

    pub fn set_project_file(&self, f: Option<PathBuf>) {
        *self.inner.project_file.write().unwrap() = f;
        let r = self.inner.on_project_file.read().unwrap().clone();
        if let Some(r) = r {
            r();
        }
    }

    /// Told whenever the session is bound to another project file, or to none.
    pub fn on_project_file(&self, r: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.inner.on_project_file.write().unwrap() = r;
    }

    pub fn restoring(&self) -> bool {
        self.inner.restoring.load(Ordering::SeqCst)
    }

    pub fn set_restoring(&self, b: bool) {
        self.inner.restoring.store(b, Ordering::SeqCst);
    }

    /// Proxy routing info, set by the proxy tool, used by the browser crawler.
    pub fn live_scan_router(
        &self,
    ) -> Option<Arc<dyn Fn(&HttpService) -> Option<UpstreamProxy> + Send + Sync>> {
        self.inner.live_scan_router.read().unwrap().clone()
    }

    pub fn set_live_scan_router(
        &self,
        r: Option<Arc<dyn Fn(&HttpService) -> Option<UpstreamProxy> + Send + Sync>>,
    ) {
        *self.inner.live_scan_router.write().unwrap() = r;
    }

    pub fn proxy_port(&self) -> i32 {
        self.inner.proxy_port.load(Ordering::SeqCst)
    }

    pub fn set_proxy_port(&self, p: i32) {
        self.inner.proxy_port.store(p, Ordering::SeqCst);
    }

    pub fn ca_spki(&self) -> String {
        self.inner.ca_spki.read().unwrap().clone()
    }

    pub fn set_ca_spki(&self, s: Option<&str>) {
        *self.inner.ca_spki.write().unwrap() = s.unwrap_or("").to_string();
    }

    pub fn browser_binary(&self) -> String {
        self.inner.browser_binary.read().unwrap().clone()
    }

    pub fn set_browser_binary(&self, b: Option<&str>) {
        *self.inner.browser_binary.write().unwrap() = b.unwrap_or("").to_string();
    }

    /// Enter a tool in the suite. A tool entered twice is entered once.
    pub fn register_tool(&self, t: Arc<dyn ToolModule>) {
        let mut tools = self.inner.tools.lock().unwrap();
        if !tools.iter().any(|x| Arc::ptr_eq(x, &t)) {
            tools.push(t);
        }
    }

    /// Take a tool away; it gets no more saved-state questions and no restore.
    pub fn unregister_tool(&self, t: &Arc<dyn ToolModule>) {
        self.inner
            .tools
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, t));
    }

    /// Keep a tool's saved state until the tool registers.
    pub fn hold_tool_state(&self, tool_name: Option<&str>, state: Option<serde_json::Value>) {
        if let (Some(tool_name), Some(state)) = (tool_name, state) {
            self.inner
                .held_tool_states
                .lock()
                .unwrap()
                .insert(tool_name.to_string(), state);
        }
    }

    /// The state held for `tool_name`, and forget it; None when none is held.
    pub fn take_held_tool_state(&self, tool_name: Option<&str>) -> Option<serde_json::Value> {
        tool_name.and_then(|name| self.inner.held_tool_states.lock().unwrap().remove(name))
    }

    // ---- routing between tools ----

    /// Register a destination for "send to <name>".
    pub fn register_sink(&self, tool_name: &str, sink: Arc<dyn MessageSink>) {
        // Note: JVM ExtensionCaller stand-ins are skipped; built-in sinks register directly.
        let mut sinks = self.inner.sinks.lock().unwrap();
        if let Some(entry) = sinks.iter_mut().find(|(name, _)| name == tool_name) {
            entry.1 = sink;
        } else {
            sinks.push((tool_name.to_string(), sink));
        }
    }

    /// Take the destination for "send to <name>" away.
    pub fn unregister_sink(&self, tool_name: &str) {
        self.inner
            .sinks
            .lock()
            .unwrap()
            .retain(|(name, _)| name != tool_name);
    }

    // ---- what extensions add to the suite's own screens and traffic ----

    /// Add a tab to every message editor made from now on.
    pub fn register_editor_tab(&self, factory: Arc<dyn EditorTabFactory>) {
        // Note: JVM ExtensionCaller wrapping and unload hooks are not available.
        self.inner.editor_tab_factories.lock().unwrap().push(factory);
    }

    pub fn unregister_editor_tab(&self, factory: &Arc<dyn EditorTabFactory>) {
        self.inner
            .editor_tab_factories
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, factory));
    }

    /// The factories of the tabs extensions add to message editors.
    pub fn editor_tab_factories(&self) -> Vec<Arc<dyn EditorTabFactory>> {
        self.inner.editor_tab_factories.lock().unwrap().clone()
    }

    /// Add items to right-click menus, in registration order.
    pub fn register_menu_items(&self, provider: Arc<dyn MenuItemsProvider>) {
        // Note: JVM extension ownership and dispatch wrappers are skipped.
        self.inner.menu_providers.lock().unwrap().push(OwnedMenu {
            owner: String::new(),
            provider,
        });
    }

    pub fn unregister_menu_items(&self, provider: &Arc<dyn MenuItemsProvider>) {
        self.inner
            .menu_providers
            .lock()
            .unwrap()
            .retain(|m| !Arc::ptr_eq(&m.provider, provider));
    }

    /// Each extension's items for a menu opened on `context`; none that are empty.
    pub fn menu_items_for(&self, context: &MenuContext) -> Vec<MenuGroup> {
        let mut out = Vec::new();
        let providers = self.inner.menu_providers.lock().unwrap().clone();
        for m in providers {
            let items = match catch_unwind(AssertUnwindSafe(|| m.provider.menu_items(context))) {
                Ok(items) => items,
                Err(e) => {
                    let detail = e
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| e.downcast_ref::<String>().cloned())
                        .unwrap_or_default();
                    debug::error(
                        &format!("menu items of {} failed", m.owner),
                        Some(&detail),
                    );
                    continue;
                }
            };
            if !items.is_empty() {
                out.push(MenuGroup {
                    owner: m.owner,
                    items,
                });
            }
        }
        out
    }

    /// See and change every request the suite sends and every response it gets.
    pub fn register_traffic_handler(&self, handler: Arc<dyn TrafficHandler>) {
        // Note: JVM ExtensionCaller stand-ins are skipped.
        http_client::add_traffic_handler(handler);
    }

    pub fn unregister_traffic_handler(&self, handler: &Arc<dyn TrafficHandler>) {
        http_client::remove_traffic_handler(handler);
    }

    pub fn has_sink(&self, tool_name: &str) -> bool {
        self.inner
            .sinks
            .lock()
            .unwrap()
            .iter()
            .any(|(name, _)| name == tool_name)
    }

    /// See `MessageSink::single_item`. False for an unknown tool.
    pub fn sink_takes_single_item(&self, tool_name: &str) -> bool {
        self.inner
            .sinks
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == tool_name)
            .map(|(_, sink)| sink.single_item())
            .unwrap_or(false)
    }

    /// The tools a message can be sent to from a "Send to" menu.
    pub fn sink_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .inner
            .sinks
            .lock()
            .unwrap()
            .iter()
            .map(|(name, _)| name.clone())
            .collect();
        out.retain(|name| name != "scanner");
        out
    }

    pub fn send_to(
        &self,
        tool_name: &str,
        svc: Option<&HttpService>,
        req: Option<&HttpMessage>,
        resp: Option<&HttpMessage>,
        caption: Option<&str>,
    ) {
        let sink = self
            .inner
            .sinks
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == tool_name)
            .map(|(_, sink)| Arc::clone(sink));
        if let Some(sink) = sink {
            sink.receive(svc, req, resp, caption);
        }
        let listeners = self.inner.send_listeners.lock().unwrap().clone();
        for l in listeners {
            l(tool_name);
        }
    }

    /// Send a WebSocket frame to a tool that owns frames.
    pub fn send_frame(
        &self,
        tool_name: &str,
        frame: &WebSocketMessage,
        conn: Option<&WebSocketConnection>,
    ) {
        let sink = self
            .inner
            .sinks
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == tool_name)
            .map(|(_, sink)| Arc::clone(sink));
        if let Some(sink) = sink {
            sink.receive_frame(frame, conn);
        }
        let listeners = self.inner.send_listeners.lock().unwrap().clone();
        for l in listeners {
            l(tool_name);
        }
    }

    /// Be told the tool name whenever something is sent to a tool.
    pub fn add_send_listener(&self, l: Arc<dyn Fn(&str) + Send + Sync>) {
        self.inner.send_listeners.lock().unwrap().push(l);
    }

    /// Stop being told what is sent.
    pub fn remove_send_listener(&self, l: &Arc<dyn Fn(&str) + Send + Sync>) {
        self.inner
            .send_listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }

    /// Be told a tool's count of things not yet looked at.
    pub fn add_count_listener(&self, l: Arc<dyn Fn(&str, i32) + Send + Sync>) {
        self.inner.count_listeners.lock().unwrap().push(l);
    }

    /// Say how many things in a tool have not been looked at yet.
    pub fn set_tool_count(&self, tool_name: &str, count: i32) {
        let listeners = self.inner.count_listeners.lock().unwrap().clone();
        for l in listeners {
            l(tool_name, count.max(0));
        }
    }

    // ---- scan launcher ----

    pub fn set_scan_launcher(&self, l: Option<Arc<dyn ScanLauncher>>) {
        *self.inner.scan_launcher.write().unwrap() = l;
    }

    /// The task owner says how every running task is paused.
    pub fn set_pause_all(&self, r: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.inner.pause_all.write().unwrap() = r;
    }

    /// Pause every running task; returns false when nothing owns the tasks yet.
    pub fn pause_all_tasks(&self) -> bool {
        let r = self.inner.pause_all.read().unwrap().clone();
        let Some(r) = r else { return false };
        r();
        true
    }

    /// The task owner says how every paused task is set running again.
    pub fn set_resume_all(&self, r: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.inner.resume_all.write().unwrap() = r;
    }

    /// Resume every paused task; returns false when nothing owns the tasks yet.
    pub fn resume_all_tasks(&self) -> bool {
        let r = self.inner.resume_all.read().unwrap().clone();
        let Some(r) = r else { return false };
        r();
        true
    }

    /// The scan owner says how the new scan window is opened on an address.
    pub fn set_scan_window(&self, w: Option<Arc<dyn Fn(&str) + Send + Sync>>) {
        *self.inner.scan_window.write().unwrap() = w;
    }

    /// Open the new scan window with `url` filled in.
    pub fn open_scan(&self, url: &str) {
        let w = self.inner.scan_window.read().unwrap().clone();
        if let Some(w) = w {
            w(url);
        }
    }

    /// True once a scan engine owner has registered a launcher.
    pub fn can_scan(&self) -> bool {
        self.inner.scan_launcher.read().unwrap().is_some()
    }

    /// Start a scan of `url`; crawl and audit when `audit`, crawl only otherwise.
    pub fn launch_scan(&self, url: Option<&str>, audit: bool) {
        let l = self.inner.scan_launcher.read().unwrap().clone();
        if let (Some(l), Some(url)) = (l, url) {
            if !url.trim().is_empty() {
                l.launch(url, audit);
            }
        }
    }

    /// Start a scan with a named configuration and a login.
    pub fn launch_scan_with(
        &self,
        url: Option<&str>,
        audit: bool,
        configuration: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
    ) {
        let l = self.inner.scan_launcher.read().unwrap().clone();
        if let (Some(l), Some(url)) = (l, url) {
            if !url.trim().is_empty() {
                l.launch_with(url, audit, configuration, username, password);
            }
        }
    }

    /// Whether a scan can be started with the configuration of this name.
    pub fn knows_scan_configuration(&self, configuration: Option<&str>) -> bool {
        let l = self.inner.scan_launcher.read().unwrap().clone();
        match (l, configuration) {
            (Some(l), Some(configuration)) => l.knows(configuration),
            _ => false,
        }
    }

    // ---- history ----

    pub fn record(&self, tool: &str, svc: HttpService, req: Option<HttpMessage>) -> LogEntry {
        let e = LogEntry::new(tool.to_string(), svc, req);
        self.inner.store.add(e.clone());
        e
    }

    pub fn site_map_changed(&self, e: &LogEntry) {
        let listeners = self.inner.site_map_listeners.lock().unwrap().clone();
        for l in listeners {
            l.site_map_changed(e);
        }
    }

    /// List a request that was seen to be wanted and was not made.
    pub fn site_map_seen(&self, e: &LogEntry) {
        let listeners = self.inner.site_map_listeners.lock().unwrap().clone();
        for l in listeners {
            l.site_map_seen(e);
        }
    }

    /// Tell the site map listeners the history was replaced wholesale.
    pub fn site_map_reloaded(&self, all: &[LogEntry]) {
        let listeners = self.inner.site_map_listeners.lock().unwrap().clone();
        for l in listeners {
            l.site_map_reloaded(all);
        }
    }

    pub fn add_site_map_listener(&self, l: Arc<dyn SiteMapListener>) {
        self.inner.site_map_listeners.lock().unwrap().push(l);
    }

    /// Stop being told of site map changes.
    pub fn remove_site_map_listener(&self, l: &Arc<dyn SiteMapListener>) {
        self.inner
            .site_map_listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }

    // ---- issues ----

    /// Add a scanner issue, de-duplicated. Returns true if newly added.
    pub fn add_issue(&self, i: Option<Arc<Issue>>) -> bool {
        let Some(i) = i else { return false };
        let key = i.dedupe_key();
        let existing = {
            let mut by_key = self.inner.issue_by_key.lock().unwrap();
            if let Some(existing) = by_key.get(&key) {
                Some(Arc::clone(existing))
            } else {
                by_key.insert(key, Arc::clone(&i));
                None
            }
        };
        if let Some(existing) = existing {
            let mut changed = existing.add_location(Some(i.path()), i.param());
            changed |= existing.add_found_by(Some(i.source()));
            if changed {
                self.touch();
                let listeners = self.inner.issue_listeners.lock().unwrap().clone();
                for l in listeners {
                    l.issue_updated(&existing);
                }
            }
            return false;
        }
        self.inner.issues.lock().unwrap().push(Arc::clone(&i));
        self.touch();
        let listeners = self.inner.issue_listeners.lock().unwrap().clone();
        for l in listeners {
            l.issue_added(&i);
        }
        true
    }

    /// The issue already held for the same finding as `i`, or None.
    pub fn existing_issue(&self, i: Option<&Issue>) -> Option<Arc<Issue>> {
        i.and_then(|i| self.inner.issue_by_key.lock().unwrap().get(&i.dedupe_key()).cloned())
    }

    /// How many issues match `p`; the set is not copied.
    pub fn count_issues_where(&self, p: &dyn Fn(&Issue) -> bool) -> i32 {
        let mut n = 0;
        for i in self.inner.issues.lock().unwrap().iter() {
            if p(i) {
                n += 1;
            }
        }
        n
    }

    /// Remove the issues matching `p`; returns how many were removed.
    pub fn remove_issues_where(&self, p: &dyn Fn(&Issue) -> bool) -> i32 {
        let mut removed = Vec::new();
        {
            let mut issues = self.inner.issues.lock().unwrap();
            let mut by_key = self.inner.issue_by_key.lock().unwrap();
            issues.retain(|i| {
                if p(i) {
                    by_key.remove(&i.dedupe_key());
                    removed.push(Arc::clone(i));
                    false
                } else {
                    true
                }
            });
        }
        if !removed.is_empty() {
            self.touch();
            let listeners = self.inner.issue_listeners.lock().unwrap().clone();
            for l in listeners {
                l.issues_reloaded();
            }
        }
        removed.len() as i32
    }

    /// Issues were edited in place (not added): refresh the views once.
    pub fn issues_changed(&self) {
        let listeners = self.inner.issue_listeners.lock().unwrap().clone();
        for l in listeners {
            l.issues_reloaded();
        }
    }

    pub fn issues(&self) -> Vec<Arc<Issue>> {
        self.inner.issues.lock().unwrap().clone()
    }

    /// Replace all issues, notifying listeners once.
    pub fn restore_issues(&self, saved: Option<Vec<Arc<Issue>>>) {
        {
            let mut issues = self.inner.issues.lock().unwrap();
            let mut by_key = self.inner.issue_by_key.lock().unwrap();
            issues.clear();
            by_key.clear();
            if let Some(saved) = saved {
                for i in saved {
                    let key = i.dedupe_key();
                    if !by_key.contains_key(&key) {
                        by_key.insert(key, Arc::clone(&i));
                        issues.push(i);
                    }
                }
            }
        }
        let listeners = self.inner.issue_listeners.lock().unwrap().clone();
        for l in listeners {
            l.issues_reloaded();
        }
    }

    pub fn add_issue_listener(&self, l: Arc<dyn IssueListener>) {
        self.inner.issue_listeners.lock().unwrap().push(l);
    }

    /// Stop being told of issues.
    pub fn remove_issue_listener(&self, l: &Arc<dyn IssueListener>) {
        self.inner
            .issue_listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }

    // ---- scan tasks ----

    pub fn add_task(&self, t: Arc<ScanTask>) {
        self.inner.tasks.lock().unwrap().push(Arc::clone(&t));
        self.task_changed(Some(&t));
    }

    pub fn remove_task(&self, t: &Arc<ScanTask>) {
        self.inner
            .tasks
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, t));
        self.task_changed(Some(t));
    }

    pub fn tasks(&self) -> Vec<Arc<ScanTask>> {
        self.inner.tasks.lock().unwrap().clone()
    }

    /// The scans worth saving: everything but the always-present live passive audit.
    pub fn task_snapshots(&self) -> Vec<Snapshot> {
        let mut out = Vec::new();
        for t in self.tasks() {
            if t.r#type() != super::scan_task::Type::LIVE_PASSIVE {
                out.push(t.snapshot());
            }
        }
        out
    }

    /// Restore saved scans; the live passive audit stays. Each comes back finished.
    pub fn restore_tasks(&self, saved: Option<Vec<Snapshot>>) {
        let mut restored = Vec::new();
        if let Some(saved) = saved {
            for s in saved {
                restored.push(Arc::new(ScanTask::from_snapshot(s)));
            }
        }
        {
            let mut tasks = self.inner.tasks.lock().unwrap();
            tasks.retain(|t| t.r#type() == super::scan_task::Type::LIVE_PASSIVE);
            tasks.extend(restored.iter().cloned());
        }
        for t in &restored {
            self.task_changed(Some(t));
        }
    }

    pub fn task_changed(&self, t: Option<&Arc<ScanTask>>) {
        self.touch();
        let listeners = self.inner.task_listeners.lock().unwrap().clone();
        for l in listeners {
            l.task_changed(t);
        }
    }

    pub fn add_task_listener(&self, l: Arc<dyn TaskListener>) {
        self.inner.task_listeners.lock().unwrap().push(l);
    }

    /// Stop being told of scan tasks.
    pub fn remove_task_listener(&self, l: &Arc<dyn TaskListener>) {
        self.inner
            .task_listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }

    // ---- alerts ----

    pub fn alert(&self, tool: Option<&str>, message: Option<&str>) {
        let a = {
            let mut alerts = self.inner.alerts.lock().unwrap();
            if let Some(last) = alerts.last_mut() {
                if last.tool == tool.unwrap_or("suite") && message.is_some_and(|m| last.message == m) {
                    last.repeats += 1;
                    last.clone()
                } else {
                    let a = Alert::new(tool.map(str::to_string), message.map(str::to_string));
                    alerts.push(a.clone());
                    a
                }
            } else {
                let a = Alert::new(tool.map(str::to_string), message.map(str::to_string));
                alerts.push(a.clone());
                a
            }
        };
        let listeners = self.inner.alert_listeners.lock().unwrap().clone();
        for l in listeners {
            l.alert_raised(&a);
        }
    }

    pub fn alerts(&self) -> Vec<Alert> {
        self.inner.alerts.lock().unwrap().clone()
    }

    pub fn clear_alerts(&self) {
        self.inner.alerts.lock().unwrap().clear();
    }

    pub fn add_alert_listener(&self, l: Arc<dyn AlertListener>) {
        self.inner.alert_listeners.lock().unwrap().push(l);
    }

    /// Stop being told of events.
    pub fn remove_alert_listener(&self, l: &Arc<dyn AlertListener>) {
        self.inner
            .alert_listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }

    // ---- scope ----

    pub fn scope_changed(&self) {
        self.touch();
        let listeners = self.inner.scope_listeners.lock().unwrap().clone();
        for l in listeners {
            l.scope_changed();
        }
    }

    pub fn add_scope_listener(&self, l: Arc<dyn ScopeListener>) {
        self.inner.scope_listeners.lock().unwrap().push(l);
    }

    /// Stop being told of scope changes.
    pub fn remove_scope_listener(&self, l: &Arc<dyn ScopeListener>) {
        self.inner
            .scope_listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }
}

impl SuiteContext {
    pub const DROP_OUT_OF_SCOPE: &'static str = "scope.dropOutOfScope";
    pub const DROP_MODE: &'static str = "scope.outOfScope.mode";
    pub const DROP_CUSTOM: &'static str = "scope.outOfScope.custom";
}
