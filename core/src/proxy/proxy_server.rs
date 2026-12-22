//! The interception proxy.
//!
//! One accept loop per listener, one thread per connection. That is what the
//! original did and it stays comprehensible. A permit per connection bounds
//! them, so a flood of connections cannot exhaust memory; past the bound, new
//! connections wait in the listen backlog until one ends.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fancy_regex::Regex as FancyRegex;
use flate2::read::{GzDecoder, ZlibDecoder};
use regex::Regex;
use rustls::ServerConnection;
use url::Url;
use uuid::Uuid;

use crate::core::bytes::{self, bytes as latin1_bytes};
use crate::core::debug;
use crate::core::http_client::{self, BodyFull, CappedBody, HttpClient, Options};
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;
use crate::core::outbound_bind;
use crate::core::process_lookup::{self, ClientProcess};
use crate::core::session_hook::SessionHook;
use crate::core::settings::Settings;
use crate::core::suite_context::SuiteContext;
use crate::proxy::certificate_authority::CertificateAuthority;
use crate::proxy::intercept_queue::{Action, InterceptQueue, Pending};
use crate::proxy::match_replace_rule::MatchReplaceRule;
use crate::proxy::proxy_listener::{self, Bind, ProxyListener};
use crate::proxy::proxy_rule::ProxyRule;
use crate::proxy::start_page::StartPage;
use crate::proxy::tls_pass_through::TlsPassThrough;
use crate::proxy::web_socket_connection::{ClientSide, WebSocketConnection};

/// Typed TLS handshake rejection telemetry emitted independently of `TlsPassThrough::auto_add`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientTlsRejection {
    pub host: String,
    pub target_port: u16,
    pub sni: Option<String>,
    pub client_pid: Option<u32>,
    pub client_process: Option<String>,
    pub is_browser: bool,
    pub alert: Option<String>,
    pub detail: String,
    pub leaf_sha256: Option<String>,
    pub ca_trusted_in_os: bool,
}

pub trait Observer: Send + Sync {
    fn exchange_logged(&self, entry: &LogEntry);
    fn status_changed(&self, text: &str);
    fn client_tls_rejected(&self, _event: &ClientTlsRejection) {}
}

/// Client-side transport handed off to a non-HTTP TCP/TLS inspector when content-driven
/// routing on the unified proxy port determines a tunnel is NOT HTTP/1.x or WebSocket.
pub enum TunnelClient {
    Plain(TcpStream),
    Tls(TcpStream, ServerConnection),
}

/// A live established non-HTTP tunnel handed off from the unified `:8080` listener
/// (whether it arrived via SOCKS5, SOCKS4, HTTP CONNECT, or direct TLS).
pub struct NonHttpTunnel {
    pub listener_port: i32,
    pub target_host: String,
    pub target_port: u16,
    pub sni: Option<String>,
    pub is_tls: bool,
    pub tls_passthrough: bool,
    pub client: TunnelClient,
    pub upstream: Option<TcpStream>,
    pub initial_client_bytes: Vec<u8>,
    pub negotiated_alpn: Option<String>,
    pub ingress: &'static str,
    pub client_pid: Option<u32>,
    pub client_process: Option<String>,
}

/// Handler registered by the desktop/TCP engine to inspect, intercept, and relay non-HTTP
/// traffic captured through the unified proxy port.
pub trait NonHttpTunnelHandler: Send + Sync {
    fn handle_tunnel(&self, tunnel: NonHttpTunnel);
}

/// Optional callback invoked during `RS-TUN/1` handoff so the host runtime can rewrite
/// an emulator's host process identity (e.g., `qemu-system-aarch64`) to the guest's
/// internal process `(pid, "Android · <package>")`.
pub type TunProcessRewriter = Arc<
    dyn Fn(&str, u16, Option<u32>, Option<&str>) -> Option<ClientProcess> + Send + Sync,
>;

// Note: Java's Semaphore(MAX_CONNECTIONS) has no std equivalent; a bounded permit counter
// with a Condvar provides blocking acquire() and release().
struct Semaphore {
    permits: Mutex<usize>,
    cond: Condvar,
}

impl Semaphore {
    fn new(permits: usize) -> Self {
        Self {
            permits: Mutex::new(permits),
            cond: Condvar::new(),
        }
    }

    fn acquire(&self) {
        let mut p = self.permits.lock().unwrap();
        while *p == 0 {
            p = self.cond.wait(p).unwrap();
        }
        *p -= 1;
    }

    fn release(&self) {
        let mut p = self.permits.lock().unwrap();
        *p += 1;
        self.cond.notify_one();
    }
}

struct Staged {
    url: Option<String>,
    bytes: Vec<u8>,
}

// Note: bounded LinkedHashMap(removeEldestEntry > MAX_STAGED) using insertion-ordered queue.
struct StagedMap {
    map: HashMap<String, Staged>,
    order: VecDeque<String>,
}

impl StagedMap {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn put(&mut self, token: String, value: Staged) {
        if self.map.contains_key(&token) {
            self.map.insert(token, value);
            return;
        }
        self.order.push_back(token.clone());
        self.map.insert(token, value);
        while self.map.len() > ProxyServer::MAX_STAGED {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
    }

    fn get(&self, token: &str) -> Option<&Staged> {
        self.map.get(token)
    }
}

/// A head longer than `ProxyServer::MAX_HEAD`.
#[derive(Debug)]
pub struct HeadTooLarge;

impl fmt::Display for HeadTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the head is longer than {} bytes",
            ProxyServer::MAX_HEAD
        )
    }
}

impl std::error::Error for HeadTooLarge {}

/// Error returned by `ProxyServer::read_body` when a body exceeds the configured limit.
#[derive(Debug)]
pub enum ReadBodyError {
    Full(BodyFull),
    Io(io::Error),
}

impl fmt::Display for ReadBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadBodyError::Full(e) => write!(f, "{:?}", e),
            ReadBodyError::Io(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for ReadBodyError {}

impl From<io::Error> for ReadBodyError {
    fn from(e: io::Error) -> Self {
        ReadBodyError::Io(e)
    }
}

impl From<BodyFull> for ReadBodyError {
    fn from(e: BodyFull) -> Self {
        ReadBodyError::Full(e)
    }
}

pub struct ProxyServer {
    ctx: SuiteContext,
    ca: CertificateAuthority,
    intercept: InterceptQueue,
    connections: Semaphore,
    listeners: Mutex<Vec<Arc<Mutex<ProxyListener>>>>,
    sockets: Mutex<HashMap<i32, Arc<TcpListener>>>,
    // Note: synchronized(this) monitor for start/stop.
    lifecycle_lock: Mutex<()>,

    // Settings surfaced in the options tab.
    pub intercept_requests: AtomicBool,
    pub intercept_responses: AtomicBool,
    pub intercepting_enabled: AtomicBool,
    /// Tidy a request's trailing new lines when it is forwarded after editing.
    pub fix_request_newlines: AtomicBool,
    pub update_content_length_requests: AtomicBool,
    pub update_content_length_responses: AtomicBool,
    pub unpack_gzip: AtomicBool,
    pub http10: AtomicBool,
    pub log_out_of_scope: AtomicBool,
    pub strip_proxy_headers: AtomicBool,
    // Settings > Tools > Proxy > Miscellaneous, each as the reference names it.
    pub http10_responses: AtomicBool,
    pub close_responses: AtomicBool,
    pub close_requests: AtomicBool,
    pub remove_unsupported_encodings: AtomicBool,
    pub strip_ws_extensions: AtomicBool,
    pub unpack_requests: AtomicBool,
    pub disable_web_interface: AtomicBool,
    pub suppress_errors: AtomicBool,
    pub dont_log: AtomicBool,
    // Response modification rules beyond the first six.
    pub highlight_unhidden: AtomicBool,
    pub https_links_to_http: AtomicBool,
    pub remove_secure_flag: AtomicBool,

    pub request_rules: RwLock<Vec<ProxyRule>>,
    pub response_rules: RwLock<Vec<ProxyRule>>,
    pub match_replace: RwLock<Vec<MatchReplaceRule>>,
    pub ws_match_replace: Arc<RwLock<Vec<MatchReplaceRule>>>,
    /// Apply the HTTP / WebSocket rules only to traffic that is in the target scope.
    pub match_replace_in_scope_only: AtomicBool,
    pub ws_match_replace_in_scope_only: AtomicBool,

    // Response modification toggles.
    pub unhide_hidden_fields: AtomicBool,
    pub enable_disabled_fields: AtomicBool,
    pub remove_length_limits: AtomicBool,
    pub remove_js_validation: AtomicBool,
    pub remove_all_java_script: AtomicBool,
    pub remove_object_tags: AtomicBool,
    pub strip_security_headers: AtomicBool,

    observer: RwLock<Option<Arc<dyn Observer>>>,
    non_http_handler: RwLock<Option<Arc<dyn NonHttpTunnelHandler>>>,
    tun_handoff_token: RwLock<Option<String>>,
    tun_process_rewriter: RwLock<Option<TunProcessRewriter>>,
    os_ca_trusted: AtomicBool,
    auto_tls_passthrough_by_process: RwLock<HashSet<(String, String)>>,
    show_by_token: Mutex<StagedMap>,
    pending_show_by_url: Mutex<HashMap<String, Vec<u8>>>,
    has_pending_show_by_url: AtomicBool,
    listener_hooks: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
}

impl ProxyServer {
    /// The most connections handled at once; each holds one or two threads.
    pub const MAX_CONNECTIONS: usize = 4096;
    const MAX_STAGED: usize = 16;
    /// The most a packed request body may unpack to; a bigger one is passed on as it came.
    pub const MAX_UNPACKED: usize = 64 * 1024 * 1024;
    /// The most a request or response head may hold; one longer is refused, not cut.
    pub const MAX_HEAD: usize = 1024 * 1024;

    const SECURITY_RESPONSE_HEADERS: [&'static str; 8] = [
        "Content-Security-Policy",
        "Content-Security-Policy-Report-Only",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Resource-Policy",
        "X-WebKit-CSP",
    ];

    /// The encodings the suite can unpack; anything else is taken out of Accept-Encoding so bodies stay readable.
    pub fn supported_encodings(accept_encoding: Option<&str>) -> Option<String> {
        let accept_encoding = accept_encoding?;
        let mut sb = String::new();
        for part in accept_encoding.split(',') {
            let name = part
                .trim()
                .split_once(';')
                .map(|(n, _)| n)
                .unwrap_or(part.trim())
                .trim()
                .to_ascii_lowercase();
            if name == "gzip" || name == "deflate" || name == "identity" || name == "x-gzip" {
                if !sb.is_empty() {
                    sb.push_str(", ");
                }
                sb.push_str(part.trim());
            }
        }
        Some(sb)
    }

    fn rules_apply(&self, in_scope_only: bool, svc: &HttpService, request: &HttpMessage) -> bool {
        if !in_scope_only {
            return true;
        }
        catch_unwind(AssertUnwindSafe(|| {
            self.ctx
                .scope()
                .is_in_scope(Some(svc), Some(&request.path()))
        }))
        .unwrap_or(true)
    }

    /// Park a captured response for viewing in a proxied browser and return the sentinel URL to open.
    pub fn stage_show(&self, real_url: Option<String>, response_bytes: Vec<u8>) -> String {
        let token = Uuid::new_v4().to_string().replace('-', "");
        self.show_by_token.lock().unwrap().put(
            token.clone(),
            Staged {
                url: real_url,
                bytes: response_bytes,
            },
        );
        format!("http://opensuite/show/{}", token)
    }

    /// The suite's settings, for what is launched on the proxy's behalf.
    pub fn settings(&self) -> Arc<Settings> {
        self.ctx.settings()
    }

    pub fn new(ctx: SuiteContext, ca_dir: &Path) -> io::Result<Arc<ProxyServer>> {
        let ca = CertificateAuthority::new(ca_dir)?;
        if let Some(aside) = ca.set_aside() {
            ctx.alert(
                Some("proxy"),
                Some(&format!(
                    "The CA store could not be read, so a new CA certificate was generated. Install the new certificate in any browser or tool that trusted the old one. The unreadable store was kept as {}",
                    aside.display()
                )),
            );
        }
        let request_rules = vec![
            ProxyRule::of(
                true,
                "or",
                "file extension",
                "does not match",
                "(^gif$|^jpg$|^png$|^css$|^js$|^ico$|^svg$|^eot$|^woff$|^woff2$|^ttf$)",
            ),
            ProxyRule::of(false, "or", "request", "contains parameters", ""),
            ProxyRule::of(false, "or", "HTTP method", "does not match", "(get|post)"),
            ProxyRule::of(false, "and", "URL", "is in target scope", ""),
        ];
        let response_rules = vec![
            ProxyRule::of(true, "or", "content type", "matches", "text"),
            ProxyRule::of(false, "or", "request", "was modified", ""),
            ProxyRule::of(false, "or", "request", "was intercepted", ""),
            ProxyRule::of(false, "and", "response code", "does not match", "^304$"),
            ProxyRule::of(false, "and", "URL", "is in target scope", ""),
        ];
        let listeners = vec![Arc::new(Mutex::new(ProxyListener::new_with_port(
            Self::default_port(),
        )))];
        Ok(Arc::new(ProxyServer {
            ctx,
            ca,
            intercept: InterceptQueue::new(),
            connections: Semaphore::new(Self::MAX_CONNECTIONS),
            listeners: Mutex::new(listeners),
            sockets: Mutex::new(HashMap::new()),
            lifecycle_lock: Mutex::new(()),
            intercept_requests: AtomicBool::new(true),
            intercept_responses: AtomicBool::new(false),
            intercepting_enabled: AtomicBool::new(false),
            fix_request_newlines: AtomicBool::new(false),
            update_content_length_requests: AtomicBool::new(true),
            update_content_length_responses: AtomicBool::new(true),
            unpack_gzip: AtomicBool::new(true),
            http10: AtomicBool::new(false),
            log_out_of_scope: AtomicBool::new(true),
            strip_proxy_headers: AtomicBool::new(true),
            http10_responses: AtomicBool::new(false),
            close_responses: AtomicBool::new(false),
            close_requests: AtomicBool::new(false),
            remove_unsupported_encodings: AtomicBool::new(true),
            strip_ws_extensions: AtomicBool::new(true),
            unpack_requests: AtomicBool::new(false),
            disable_web_interface: AtomicBool::new(false),
            suppress_errors: AtomicBool::new(false),
            dont_log: AtomicBool::new(false),
            highlight_unhidden: AtomicBool::new(false),
            https_links_to_http: AtomicBool::new(false),
            remove_secure_flag: AtomicBool::new(false),
            request_rules: RwLock::new(request_rules),
            response_rules: RwLock::new(response_rules),
            match_replace: RwLock::new(MatchReplaceRule::defaults()),
            ws_match_replace: Arc::new(RwLock::new(Vec::new())),
            match_replace_in_scope_only: AtomicBool::new(false),
            ws_match_replace_in_scope_only: AtomicBool::new(false),
            unhide_hidden_fields: AtomicBool::new(false),
            enable_disabled_fields: AtomicBool::new(false),
            remove_length_limits: AtomicBool::new(false),
            remove_js_validation: AtomicBool::new(false),
            remove_all_java_script: AtomicBool::new(false),
            remove_object_tags: AtomicBool::new(false),
            strip_security_headers: AtomicBool::new(false),
            observer: RwLock::new(None),
            non_http_handler: RwLock::new(None),
            tun_handoff_token: RwLock::new(None),
            tun_process_rewriter: RwLock::new(None),
            os_ca_trusted: AtomicBool::new(true),
            auto_tls_passthrough_by_process: RwLock::new(HashSet::new()),
            show_by_token: Mutex::new(StagedMap::new()),
            pending_show_by_url: Mutex::new(HashMap::new()),
            has_pending_show_by_url: AtomicBool::new(false),
            listener_hooks: Mutex::new(Vec::new()),
        }))
    }

    /// The port of the listener created at startup: `ProxyListener::DEFAULT_PORT`
    /// unless the `opensuite.port` system property names a valid port.
    pub fn default_port() -> i32 {
        // Note: Java's System.getProperty("opensuite.port") maps to the same-named env var.
        if let Ok(raw) = std::env::var("opensuite.port") {
            if let Ok(p) = raw.trim().parse::<i32>() {
                if (1..=65535).contains(&p) {
                    return p;
                }
            }
        }
        proxy_listener::DEFAULT_PORT
    }

    pub fn ca(&self) -> &CertificateAuthority {
        &self.ca
    }

    pub fn intercept_queue(&self) -> &InterceptQueue {
        &self.intercept
    }

    // Note: listeners are shared mutable ProxyListener handles so callers can inspect port/running
    // mutations made by start_all/start/stop just as Java references allow.
    pub fn listeners(&self) -> &Mutex<Vec<Arc<Mutex<ProxyListener>>>> {
        &self.listeners
    }

    pub fn set_observer(&self, o: Option<Arc<dyn Observer>>) {
        *self.observer.write().unwrap() = o;
    }

    /// Register a handler that receives non-HTTP tunnels (gRPC/H2, MQTT, Redis, DB, SSH,
    /// raw binary, etc.) arriving over the unified proxy port via SOCKS5, SOCKS4, HTTP CONNECT,
    /// or direct TLS.
    pub fn set_non_http_handler(&self, h: Option<Arc<dyn NonHttpTunnelHandler>>) {
        *self.non_http_handler.write().unwrap() = h;
    }

    /// Sets the per-session loopback authentication token required for internal `RS-TUN/1`
    /// transparent TUN handoff connections.
    pub fn set_tun_handoff_token(&self, token: Option<String>) {
        *self.tun_handoff_token.write().unwrap() = token;
    }

    pub fn set_os_ca_trusted(&self, trusted: bool) {
        self.os_ca_trusted.store(trusted, Ordering::SeqCst);
    }

    pub fn os_ca_trusted(&self) -> bool {
        self.os_ca_trusted.load(Ordering::SeqCst)
    }

    pub fn clear_auto_tls_passthrough(&self) {
        self.auto_tls_passthrough_by_process.write().unwrap().clear();
    }

    pub fn auto_tls_passthrough_entries(&self) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = self
            .auto_tls_passthrough_by_process
            .read()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        entries.sort();
        entries
    }

    fn is_process_auto_passthrough(&self, proc_name: Option<&str>, host: &str) -> bool {
        let Some(proc_name) = proc_name.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let proc_key = proc_name.to_ascii_lowercase();
        let host_key = host.trim().to_ascii_lowercase();
        if host_key.is_empty() {
            return false;
        }
        self.auto_tls_passthrough_by_process
            .read()
            .unwrap()
            .contains(&(proc_key, host_key))
    }

    fn add_process_auto_passthrough(&self, proc_name: &str, host: &str) -> bool {
        let proc_key = proc_name.trim().to_ascii_lowercase();
        let host_key = host.trim().to_ascii_lowercase();
        if proc_key.is_empty() || host_key.is_empty() {
            return false;
        }
        self.auto_tls_passthrough_by_process
            .write()
            .unwrap()
            .insert((proc_key, host_key))
    }

    pub fn set_tun_process_rewriter(&self, rewriter: Option<TunProcessRewriter>) {
        *self.tun_process_rewriter.write().unwrap() = rewriter;
    }

    #[allow(dead_code)]
    fn status(&self, s: &str) {
        if let Some(o) = self.observer.read().unwrap().clone() {
            o.status_changed(s);
        }
    }

    // ---------------- lifecycle ----------------

    /// Starts every listener that is switched on, as the suite opens. A
    /// listener whose port something else already holds moves to the next
    /// free port by itself and says so.
    pub fn start_all(self: &Arc<Self>) {
        let snapshot = self.listeners.lock().unwrap().clone();
        for l in snapshot {
            let (running, port, bind, bind_host) = {
                let g = l.lock().unwrap();
                (g.running, g.port, g.bind, g.bind_host())
            };
            if !running {
                continue;
            }
            let already_bound = self.sockets.lock().unwrap().contains_key(&port);
            if !already_bound && !Self::free(bind, &bind_host, port) {
                let wanted = port;
                let next = self.next_free(&l, port, bind, &bind_host);
                if next > 0 {
                    l.lock().unwrap().port = next;
                    self.ctx.alert(
                        Some("proxy"),
                        Some(&format!(
                            "port {} is in use by another service, so the proxy listener moved to port {}",
                            wanted, next
                        )),
                    );
                }
            }
            self.start(&l);
        }
    }

    fn next_free(
        &self,
        l: &Arc<Mutex<ProxyListener>>,
        current_port: i32,
        bind: Bind,
        bind_host: &str,
    ) -> i32 {
        let max_port = 65535.min(current_port + 50);
        for p in (current_port + 1)..=max_port {
            let ours = {
                let list = self.listeners.lock().unwrap();
                list.iter()
                    .any(|o| !Arc::ptr_eq(o, l) && o.lock().unwrap().port == p)
            };
            let in_sockets = self.sockets.lock().unwrap().contains_key(&p);
            if !ours && !in_sockets && Self::free(bind, bind_host, p) {
                return p;
            }
        }
        -1
    }

    fn format_bind_addr(bind: Bind, bind_host: &str, port: i32) -> String {
        match bind {
            Bind::All => format!("0.0.0.0:{}", port),
            _ => {
                let h = bind_host.trim();
                if h.contains(':') && !h.starts_with('[') {
                    format!("[{}]:{}", h, port)
                } else {
                    format!("{}:{}", h, port)
                }
            }
        }
    }

    fn free(bind: Bind, bind_host: &str, port: i32) -> bool {
        let addr = Self::format_bind_addr(bind, bind_host, port);
        TcpListener::bind(&addr).is_ok()
    }

    /// Starts the listener; false when its port or address could not be taken.
    pub fn start(self: &Arc<Self>, cfg: &Arc<Mutex<ProxyListener>>) -> bool {
        let _guard = self.lifecycle_lock.lock().unwrap();
        let (port, bind, bind_host) = {
            let g = cfg.lock().unwrap();
            (g.port, g.bind, g.bind_host())
        };
        if self.sockets.lock().unwrap().contains_key(&port) {
            return true;
        }
        let addr = Self::format_bind_addr(bind, &bind_host, port);
        let ok = match TcpListener::bind(&addr) {
            Ok(ss) => {
                // Note: keep blocking accept() like Java's ServerSocket; stop() removes the
                // listener from `sockets` and connects once to wake accept() immediately.
                let ss = Arc::new(ss);
                self.sockets
                    .lock()
                    .unwrap()
                    .insert(port, Arc::clone(&ss));
                cfg.lock().unwrap().running = true;
                let server = Arc::clone(self);
                let cfg_clone = Arc::clone(cfg);
                let _ = thread::Builder::new()
                    .name(format!("proxy-accept-{}", port))
                    .spawn(move || server.accept_loop(cfg_clone, port, ss));
                self.ctx.alert(
                    Some("proxy"),
                    Some(&format!("proxy service started on port {}", port)),
                );
                true
            }
            Err(_) => {
                cfg.lock().unwrap().running = false;
                self.ctx.alert(
                    Some("proxy"),
                    Some(&format!(
                        "failed to start proxy service on port {}. Check whether another service is already using this port.",
                        port
                    )),
                );
                false
            }
        };
        self.listeners_changed();
        ok
    }

    pub fn stop(&self, cfg: &Arc<Mutex<ProxyListener>>) {
        let _guard = self.lifecycle_lock.lock().unwrap();
        let port = {
            let mut g = cfg.lock().unwrap();
            g.running = false;
            g.port
        };
        let removed = self.sockets.lock().unwrap().remove(&port);
        if let Some(ss) = removed {
            // Note: std has no ServerSocket.close(); wake blocking accept() with a self-connect.
            if let Ok(local) = ss.local_addr() {
                let wake_ip = if local.ip().is_unspecified() {
                    if local.is_ipv6() {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                    } else {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    }
                } else {
                    local.ip()
                };
                let _ = TcpStream::connect_timeout(
                    &std::net::SocketAddr::new(wake_ip, local.port()),
                    Duration::from_millis(50),
                );
            }
            self.ctx.alert(
                Some("proxy"),
                Some(&format!("proxy service stopped on port {}", port)),
            );
        }
        self.listeners_changed();
    }

    pub fn stop_all(&self) {
        let snapshot = self.listeners.lock().unwrap().clone();
        for l in snapshot {
            self.stop(&l);
        }
        self.intercept.release_all();
    }

    pub fn any_running(&self) -> bool {
        !self.sockets.lock().unwrap().is_empty()
    }

    /// Eligible endpoints for the authenticated handoff must accept IPv4 localhost.
    pub fn tun_listener_endpoint(&self) -> Option<SocketAddr> {
        self.sockets.lock().unwrap().values()
            .filter_map(|socket| socket.local_addr().ok())
            .filter_map(|address| match address {
                SocketAddr::V4(v4) if v4.ip().is_unspecified() || v4.ip() == &std::net::Ipv4Addr::LOCALHOST => {
                    Some(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, v4.port())))
                }
                _ => None,
            })
            .min_by_key(SocketAddr::port)
    }

    /// Run `r` whenever a listener starts or stops.
    pub fn on_listeners_changed(&self, r: Arc<dyn Fn() + Send + Sync>) {
        self.listener_hooks.lock().unwrap().push(r);
    }

    fn listeners_changed(&self) {
        // Note: Swing is frozen; invoke listener hooks directly instead of SwingUtilities.invokeLater.
        let hooks = self.listener_hooks.lock().unwrap().clone();
        for r in hooks {
            r();
        }
    }

    /// What the proxy is listening on right now, e.g. "listening on 127.0.0.1:8080".
    pub fn listening_summary(&self) -> String {
        let list: Vec<ProxyListener> = self
            .listeners
            .lock()
            .unwrap()
            .iter()
            .map(|l| l.lock().unwrap().copy())
            .collect();
        Self::summary(&list)
    }

    /// Restrict the handshake to the protocols a listener names.
    // Note: Java mutates SSLSocket.setEnabledProtocols; rustls binds protocol versions into
    // ServerConfig instead of a mutable socket, so this exposes the exact protocol filter logic.
    pub fn apply_protocols(
        enabled: &mut Vec<String>,
        supported: &[&str],
        cfg: Option<&ProxyListener>,
    ) {
        let Some(cfg) = cfg else { return };
        if cfg.tls_protocols.trim().is_empty() {
            return;
        }
        let supported_set: HashSet<&str> = supported.iter().copied().collect();
        let mut wanted = Vec::new();
        for p in cfg
            .tls_protocols
            .split(|c: char| c == ',' || c.is_whitespace())
        {
            let name = p.trim();
            if !name.is_empty()
                && supported_set.contains(name)
                && !wanted.iter().any(|w| w == name)
            {
                wanted.push(name.to_string());
            }
        }
        if !wanted.is_empty() {
            *enabled = wanted;
        }
    }

    /// Give an edited request exactly one blank line between its headers and its
    /// body, and no stray new lines after it.
    pub fn tidy_trailing_newlines(raw: &[u8]) -> Vec<u8> {
        let s = bytes::str(Some(raw));
        let Some(sep) = s.find("\r\n\r\n") else {
            return raw.to_vec();
        };
        let head = &s[..sep];
        let mut body = &s[sep + 4..];
        while let Some(rest) = body.strip_suffix("\r\n") {
            body = rest;
        }
        while body.ends_with('\n') || body.ends_with('\r') {
            body = &body[..body.len() - 1];
        }
        latin1_bytes(Some(&format!("{}\r\n\r\n{}", head, body)))
    }

    /// Describe the running listeners in `list`.
    pub fn summary(list: &[ProxyListener]) -> String {
        let mut sb = String::new();
        for l in list {
            if !l.running {
                continue;
            }
            if !sb.is_empty() {
                sb.push_str(", ");
            }
            sb.push_str(&l.interface_label());
        }
        if sb.is_empty() {
            "no proxy listeners are running - add one on the options tab".to_string()
        } else {
            format!("listening on {}", sb)
        }
    }

    fn pause(ms: u64) -> bool {
        thread::sleep(Duration::from_millis(ms));
        true
    }

    fn is_active(&self, port: i32, ss: &Arc<TcpListener>) -> bool {
        self.sockets
            .lock()
            .unwrap()
            .get(&port)
            .is_some_and(|cur| Arc::ptr_eq(cur, ss))
    }

    fn accept_loop(
        self: Arc<Self>,
        cfg: Arc<Mutex<ProxyListener>>,
        port: i32,
        ss: Arc<TcpListener>,
    ) {
        // Note: Java's virtual thread start returns in microseconds so acceptLoop never falls
        // behind a burst of connections against macOS's 128-slot listen backlog. Decoupling
        // blocking accept() from OS thread creation preserves that backlog drain rate.
        let (tx, rx) = std::sync::mpsc::channel::<(TcpStream, std::net::SocketAddr)>();
        let spawner_server = Arc::clone(&self);
        let spawner_cfg = Arc::clone(&cfg);
        let _ = thread::Builder::new()
            .name(format!("proxy-spawn-{}", port))
            .spawn(move || {
                let mut conn_id: u64 = 0;
                while let Ok((client, peer)) = rx.recv() {
                    let server = Arc::clone(&spawner_server);
                    let cfg_snap = spawner_cfg.lock().unwrap().copy();
                    conn_id = conn_id.wrapping_add(1);
                    let spawned = thread::Builder::new()
                        .name(format!("proxy-conn-{}", conn_id))
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            let outcome = catch_unwind(AssertUnwindSafe(|| {
                                Connection::new(Arc::clone(&server), cfg_snap, client).run();
                            }));
                            if let Err(t) = outcome {
                                let detail = t
                                    .downcast_ref::<&str>()
                                    .map(|s| (*s).to_string())
                                    .or_else(|| t.downcast_ref::<String>().cloned())
                                    .unwrap_or_default();
                                debug::error(
                                    &format!("proxy connection handling failed for {}", peer),
                                    Some(&detail),
                                );
                            }
                            server.connections.release();
                        });
                    if spawned.is_err() {
                        spawner_server.connections.release();
                    }
                }
            });

        while self.is_active(port, &ss) {
            self.connections.acquire();
            match ss.accept() {
                Ok((client, peer)) => {
                    if !self.is_active(port, &ss) {
                        self.connections.release();
                        return;
                    }
                    if tx.send((client, peer)).is_err() {
                        self.connections.release();
                        return;
                    }
                }
                Err(e) => {
                    self.connections.release();
                    if !self.is_active(port, &ss) {
                        return;
                    }
                    debug::log(&format!("proxy accept failed: {}", e));
                    if !Self::pause(200) {
                        return;
                    }
                }
            }
        }
    }

    pub fn apply_response_modification(&self, response: &mut HttpMessage) {
        if self.remove_secure_flag.load(Ordering::SeqCst) {
            let cookies = response.headers("Set-Cookie");
            let mut changed = false;
            let mut rewritten = Vec::new();
            // Note: Java Pattern.CASE_INSENSITIVE with lookahead maps to fancy_regex (?i).
            let re = FancyRegex::new(r"(?i);\s*secure(?=\s*(;|$))").unwrap();
            for c in &cookies {
                let r = re.replace_all(c, "").into_owned();
                changed |= r != *c;
                rewritten.push(r);
            }
            if changed {
                response.remove_header("Set-Cookie");
                let trailing_nl = Regex::new(r"(\r?\n)+$").unwrap();
                let mut head = trailing_nl
                    .replace(&response.header_text(), "")
                    .into_owned();
                for c in &rewritten {
                    head.push_str("\r\nSet-Cookie: ");
                    head.push_str(c);
                }
                head.push_str("\r\n\r\n");
                let head_bytes = latin1_bytes(Some(&head));
                let body_bytes = response.body();
                let raw = bytes::concat(&[Some(&head_bytes), Some(&body_bytes)]);
                response.set_raw(raw);
            }
        }
        if !self.unhide_hidden_fields.load(Ordering::SeqCst)
            && !self.enable_disabled_fields.load(Ordering::SeqCst)
            && !self.remove_length_limits.load(Ordering::SeqCst)
            && !self.remove_js_validation.load(Ordering::SeqCst)
            && !self.remove_all_java_script.load(Ordering::SeqCst)
            && !self.remove_object_tags.load(Ordering::SeqCst)
            && !self.https_links_to_http.load(Ordering::SeqCst)
        {
            return;
        }
        if response.mime_type() != "HTML" {
            return;
        }
        let mut b = response.body_text();
        if self.https_links_to_http.load(Ordering::SeqCst) {
            let re = Regex::new(r#"(?i-u)((?:href|src|action)\s*=\s*["']?)https://"#).unwrap();
            b = re.replace_all(&b, "${1}http://").into_owned();
        }
        if self.unhide_hidden_fields.load(Ordering::SeqCst)
            && self.highlight_unhidden.load(Ordering::SeqCst)
        {
            // Note: backreference \1 uses fancy_regex (?i).
            let re = FancyRegex::new(r#"(?i)type\s*=\s*(["']?)hidden\1"#).unwrap();
            b = re
                .replace_all(
                    &b,
                    "type=${1}text${1} style=${1}border:2px solid #e8590c;background:#fff4e6${1} title=${1}hidden field${1}",
                )
                .into_owned();
        } else if self.unhide_hidden_fields.load(Ordering::SeqCst) {
            let re = FancyRegex::new(r#"(?i)type\s*=\s*(["']?)hidden\1"#).unwrap();
            b = re.replace_all(&b, "type=${1}text${1}").into_owned();
        }
        if self.enable_disabled_fields.load(Ordering::SeqCst) {
            let re = Regex::new(r#"(?i-u)\s+disabled(\s*=\s*["']?[^"'>\s]*["']?)?"#).unwrap();
            b = re.replace_all(&b, "").into_owned();
        }
        if self.remove_length_limits.load(Ordering::SeqCst) {
            let re = Regex::new(r#"(?i-u)\s+maxlength\s*=\s*["']?\d+["']?"#).unwrap();
            b = re.replace_all(&b, "").into_owned();
        }
        if self.remove_js_validation.load(Ordering::SeqCst) {
            let re = Regex::new(r#"(?i-u)\s+onsubmit\s*=\s*"[^"]*""#).unwrap();
            b = re.replace_all(&b, "").into_owned();
        }
        if self.remove_object_tags.load(Ordering::SeqCst) {
            let obj = Regex::new(r"(?is-u)<object.*?</object>").unwrap();
            let emb = Regex::new(r"(?i-u)<embed[^>]*>").unwrap();
            b = obj.replace_all(&b, "").into_owned();
            b = emb.replace_all(&b, "").into_owned();
        }
        if self.remove_all_java_script.load(Ordering::SeqCst) {
            let sc = Regex::new(r"(?is-u)<script.*?</script>").unwrap();
            let ev = Regex::new(r#"(?i-u)\s+on[a-z]+\s*=\s*"[^"]*""#).unwrap();
            b = sc.replace_all(&b, "").into_owned();
            b = ev.replace_all(&b, "").into_owned();
        }
        response.set_body(&latin1_bytes(Some(&b)));
        let len = response.body().len().to_string();
        response.set_header("Content-Length", &len);
    }

    fn strip_security_response_headers(&self, response: &mut HttpMessage) {
        if !self.strip_security_headers.load(Ordering::SeqCst) {
            return;
        }
        for h in Self::SECURITY_RESPONSE_HEADERS {
            response.remove_header(h);
        }
    }

    fn parse_host_header(host_header: &str, secure: bool) -> Option<HttpService> {
        let mut h = host_header.trim();
        if h.is_empty() {
            return None;
        }
        let mut port = if secure { 443 } else { 80 };
        if let Some(rest) = h.strip_prefix('[') {
            let end_b = rest.find(']')?;
            let after = rest[end_b + 1..].trim();
            if let Some(port_str) = after.strip_prefix(':') {
                let p = port_str.trim().parse::<i32>().ok()?;
                if !(1..=65535).contains(&p) {
                    return None;
                }
                port = p;
            } else if !after.is_empty() {
                return None;
            }
            h = &h[..end_b + 2];
        } else if let Some(c) = h.rfind(':') {
            // Bare IPv6 literals contain multiple colons and no port suffix.
            if !h[..c].contains(':') {
                let p = h[c + 1..].trim().parse::<i32>().ok()?;
                if !(1..=65535).contains(&p) {
                    return None;
                }
                port = p;
                h = &h[..c];
            }
        }
        if h.trim().is_empty() {
            return None;
        }
        Some(HttpService::new(h.to_string(), port, secure))
    }

    fn log_entry(&self, entry: LogEntry, svc: &HttpService, request: &HttpMessage) {
        if self.dont_log.load(Ordering::SeqCst) {
            return;
        }
        let in_scope = self.ctx.scope().is_empty()
            || self
                .ctx
                .scope()
                .is_in_scope(Some(svc), Some(&request.path()));
        if !in_scope && !self.log_out_of_scope.load(Ordering::SeqCst) {
            return;
        }
        self.ctx.store().add(entry.clone());
        self.ctx.site_map_changed(&entry);
        if let Some(o) = self.observer.read().unwrap().clone() {
            o.exchange_logged(&entry);
        }
    }

    /// A request body sent gzip or deflate encoded, unpacked so it can be read and edited.
    pub fn unpack_request_body(request: &mut HttpMessage) {
        Self::unpack_request_body_max(request, Self::MAX_UNPACKED);
    }

    pub fn unpack_request_body_max(request: &mut HttpMessage, max: usize) {
        let Some(enc) = request.header("Content-Encoding") else {
            return;
        };
        let body = request.body();
        if body.is_empty() {
            return;
        }
        let e = enc.trim().to_ascii_lowercase();
        let mut plain = Vec::new();
        let read_res = if e == "gzip" || e == "x-gzip" {
            let dec = GzDecoder::new(body.as_slice());
            dec.take((max + 1) as u64).read_to_end(&mut plain)
        } else if e == "deflate" {
            let dec = ZlibDecoder::new(body.as_slice());
            dec.take((max + 1) as u64).read_to_end(&mut plain)
        } else {
            return;
        };
        if read_res.is_err() || plain.len() > max {
            return;
        }
        let len = plain.len().to_string();
        request.set_body(&plain);
        request.remove_header("Content-Encoding");
        request.set_header("Content-Length", &len);
    }

    /// Take out the headers meant for the proxy itself.
    pub fn strip_proxy_headers(request: &mut HttpMessage) {
        let kept = request.header("Proxy-Connection");
        request.remove_header("Proxy-Connection");
        request.remove_header("Proxy-Authorization");
        if kept
            .as_deref()
            .is_some_and(|k| k.to_ascii_lowercase().contains("keep-alive"))
            && request.header("Connection").is_none()
        {
            request.set_header("Connection", "keep-alive");
        }
    }

    fn is_web_socket_upgrade(request: &HttpMessage) -> bool {
        let up = request.header("Upgrade");
        let con = request.header("Connection");
        up.as_deref()
            .is_some_and(|u| u.to_ascii_lowercase().contains("websocket"))
            && con
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains("upgrade"))
    }

    fn handle_web_socket(
        &self,
        request: &HttpMessage,
        client_in: &mut dyn Read,
        client_out: SharedWriter,
        svc: &HttpService,
        listener_port: i32,
        client_raw: Arc<TcpStream>,
        client_pid: Option<u32>,
        client_process: Option<String>,
    ) {
        let t0 = now_millis();
        let up_res = HttpClient::open_socket(svc, 15000, 0);
        let up = match up_res {
            Ok(s) => s,
            Err(e) => {
                self.ctx.alert(
                    Some("proxy"),
                    Some(&format!("WebSocket relay error: {}", e)),
                );
                return;
            }
        };
        let (up_in_raw, mut up_out, up_close) = match up.into_split() {
            Ok(parts) => parts,
            Err(e) => {
                self.ctx.alert(
                    Some("proxy"),
                    Some(&format!("WebSocket relay error: {}", e)),
                );
                return;
            }
        };
        let result: io::Result<()> = (|| {
            up_out.write_all(request.raw())?;
            up_out.flush()?;

            let mut up_in = BufReader::with_capacity(32768, up_in_raw);
            let resp_head = Self::read_head(&mut up_in)?;
            if resp_head.is_empty() {
                return Ok(());
            }
            let resp = HttpMessage::new(resp_head);
            {
                let mut co = client_out.clone();
                co.write_all(resp.raw())?;
                co.flush()?;
            }

            let entry = LogEntry::new("proxy".to_string(), svc.clone(), Some(request.copy()));
            entry.set_listener_port(listener_port);
            entry.set_client_pid(client_pid);
            entry.set_client_process(client_process);
            entry.set_duration_millis((now_millis() - t0).max(0));
            entry.set_response(Some(resp.copy()));
            self.log_entry(entry, svc, request);

            if resp.status_code() != 101 {
                return Ok(());
            }
            let _ = client_raw.set_read_timeout(None); // no read timeout for push-only WebSockets
            self.ctx.alert(
                Some("proxy"),
                Some(&format!("WebSocket connected to {}", svc.host())),
            );
            let rules = if self.rules_apply(
                self.ws_match_replace_in_scope_only.load(Ordering::SeqCst),
                svc,
                request,
            ) {
                Some(Arc::clone(&self.ws_match_replace))
            } else {
                Some(Arc::new(RwLock::new(Vec::new())))
            };
            let relay = Arc::new(WebSocketConnection::new(
                self.ctx.clone(),
                Some(svc.clone()),
                Some(Box::new(client_out)),
                Some(up_out),
                rules,
            ));
            relay.set_handshake_request(Some(request.copy()));
            relay.set_listener_port(listener_port);
            let client_side: Arc<dyn ClientSide> = client_raw;
            relay.set_client_side(client_side);
            relay.run(client_in, Box::new(up_in));
            Ok(())
        })();
        up_close.shutdown();
        if let Err(e) = result {
            self.ctx.alert(
                Some("proxy"),
                Some(&format!("WebSocket relay error: {}", e)),
            );
        }
    }

    fn refuse_head(out: &mut dyn Write) {
        let _ = out.write_all(&latin1_bytes(Some(
            "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )));
        let _ = out.flush();
    }

    pub fn read_head(input: &mut dyn Read) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut consecutive = 0;
        let mut one = [0u8; 1];
        loop {
            match input.read(&mut one) {
                Ok(0) => break,
                Ok(_) => {
                    let b = one[0];
                    buf.push(b);
                    if b == 10 {
                        consecutive += 1;
                        if consecutive == 2 {
                            break;
                        }
                    } else if b != 13 {
                        consecutive = 0;
                    }
                    if buf.len() > Self::MAX_HEAD {
                        return Err(io::Error::other(HeadTooLarge));
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::WouldBlock =>
                {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(buf)
    }

    /// Read a request body framed by Content-Length or chunked encoding.
    // Note: package-private in Java (invoked via reflection by ChunkedTrailerTest); pub here.
    pub fn read_body(input: &mut dyn Read, head: &HttpMessage) -> Result<Vec<u8>, ReadBodyError> {
        let te = head.header("Transfer-Encoding");
        if te
            .as_deref()
            .is_some_and(|t| t.to_ascii_lowercase().contains("chunked"))
        {
            let mut out = CappedBody::new(http_client::body_limit() as u64);
            let mut buf = [0u8; 8192];
            loop {
                let Some(mut sz) = http_client::read_chunk_line(input)? else {
                    break;
                };
                sz = sz.trim().to_string();
                if let Some(semi) = sz.find(';') {
                    sz.truncate(semi);
                }
                let Ok(n) = i32::from_str_radix(sz.trim(), 16) else {
                    break;
                };
                if n < 0 {
                    break;
                }
                out.write(&latin1_bytes(Some(&format!("{:x}\r\n", n))))?;
                if n == 0 {
                    // Read the whole trailer section: any field line after the
                    // last chunk and the blank line that ends it.
                    while let Some(trailer) = http_client::read_chunk_line(input)? {
                        if trailer.trim().is_empty() {
                            break;
                        }
                        let stripped = trailer.strip_suffix('\r').unwrap_or(&trailer);
                        out.write(&latin1_bytes(Some(&format!("{}\r\n", stripped))))?;
                    }
                    out.write(&latin1_bytes(Some("\r\n")))?;
                    break;
                }
                let mut remaining = n as usize;
                while remaining > 0 {
                    let want = buf.len().min(remaining);
                    let k = input.read(&mut buf[..want])?;
                    if k == 0 {
                        break;
                    }
                    out.write(&buf[..k])?;
                    remaining -= k;
                }
                out.write(&latin1_bytes(Some("\r\n")))?;
                let mut crlf = [0u8; 2];
                let _ = input.read(&mut crlf[..1]);
                let _ = input.read(&mut crlf[1..]);
            }
            return Ok(out.to_vec());
        }
        let Some(cl) = head.header("Content-Length") else {
            return Ok(Vec::new());
        };
        let Ok(n) = cl.trim().parse::<i32>() else {
            return Ok(Vec::new());
        };
        if n <= 0 {
            return Ok(Vec::new());
        }
        let mut out = CappedBody::new(http_client::body_limit() as u64);
        let mut buf = [0u8; 8192];
        let mut remaining = n as usize;
        while remaining > 0 {
            let want = buf.len().min(remaining);
            let k = input.read(&mut buf[..want])?;
            if k == 0 {
                break;
            }
            out.write(&buf[..k])?;
            remaining -= k;
        }
        Ok(out.to_vec())
    }
}

// ---------------- shared writer & server-side full-duplex TLS ----------------

// Note: shares one TcpStream fd for Read and Write without duplicating kernel fds.
#[derive(Clone)]
struct TcpHandle(Arc<TcpStream>);

impl Read for TcpHandle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for TcpHandle {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

// Note: lets Connection write HTTP replies and hand the same stream to WebSocketConnection.
#[derive(Clone)]
struct SharedWriter(Arc<Mutex<Box<dyn Write + Send>>>);

impl SharedWriter {
    fn new(w: Box<dyn Write + Send>) -> Self {
        Self(Arc::new(Mutex::new(w)))
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.lock().unwrap().flush()
    }
}

// Note: full-duplex blocking Reader over rustls::ServerConnection without holding the
// connection lock across network reads. Shares `TcpHandle(Arc<TcpStream>)` with `Connection.client`
// so `set_read_timeout(None)` during WebSocket upgrades clears `SO_RCVTIMEO` on the exact Windows
// Winsock2 `SOCKET` handle instead of leaving a duplicated handle stuck at 120s.
struct SplitServerTlsReader {
    conn: Arc<Mutex<ServerConnection>>,
    read_sock: TcpHandle,
    write_sock: Arc<Mutex<TcpHandle>>,
}

impl Read for SplitServerTlsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut raw = [0u8; 16384];
        loop {
            let need_more = {
                let mut conn = self.conn.lock().unwrap();
                match conn.reader().read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
                    Err(e) => return Err(e),
                }
            };
            if need_more {
                // Keep both locks released across the blocking network read.
                let n = self.read_sock.read(&mut raw)?;
                if n == 0 {
                    return Ok(0);
                }
                let wants_write = {
                    let mut conn = self.conn.lock().unwrap();
                    let mut slice = &raw[..n];
                    while !slice.is_empty() {
                        let taken = conn.read_tls(&mut slice)?;
                        if taken == 0 {
                            break;
                        }
                        if let Err(e) = conn.process_new_packets() {
                            drop(conn);
                            // Strict lock order: write_sock -> conn when draining TLS alerts.
                            let mut ws = self.write_sock.lock().unwrap();
                            let mut out = Vec::new();
                            {
                                let mut conn = self.conn.lock().unwrap();
                                while conn.wants_write() {
                                    let _ = conn.write_tls(&mut out);
                                }
                            }
                            if !out.is_empty() {
                                let _ = ws.write_all(&out);
                                let _ = ws.flush();
                            }
                            return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                        }
                    }
                    conn.wants_write()
                };
                if wants_write {
                    // Strict lock order: write_sock -> conn guarantees ciphertext records
                    // are written to the TCP socket in exact TLS sequence-number order.
                    let mut ws = self.write_sock.lock().unwrap();
                    let mut pending_out = Vec::new();
                    {
                        let mut conn = self.conn.lock().unwrap();
                        while conn.wants_write() {
                            conn.write_tls(&mut pending_out)?;
                        }
                    }
                    if !pending_out.is_empty() {
                        ws.write_all(&pending_out)?;
                        ws.flush()?;
                    }
                }
            }
        }
    }
}

struct SplitServerTlsWriter {
    conn: Arc<Mutex<ServerConnection>>,
    write_sock: Arc<Mutex<TcpHandle>>,
}

impl Write for SplitServerTlsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Strict lock order: write_sock -> conn keeps write_tls and TCP write atomic
        // with respect to TLS record ordering while releasing conn before socket I/O.
        let mut ws = self.write_sock.lock().unwrap();
        let mut out = Vec::new();
        let written = {
            let mut conn = self.conn.lock().unwrap();
            let n = conn.writer().write(buf)?;
            while conn.wants_write() {
                conn.write_tls(&mut out)?;
            }
            n
        };
        if !out.is_empty() {
            ws.write_all(&out)?;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut ws = self.write_sock.lock().unwrap();
        let mut out = Vec::new();
        {
            let mut conn = self.conn.lock().unwrap();
            conn.writer().flush()?;
            while conn.wants_write() {
                conn.write_tls(&mut out)?;
            }
        }
        if !out.is_empty() {
            ws.write_all(&out)?;
        }
        ws.flush()
    }
}

// ---------------- unified ingress & protocol-classification helpers ----------------

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpPrefix {
    ConfirmedHttp,
    NeedMoreBytes,
    DefinitelyNotHttp,
}

/// HTTP/1.x request method tokens (explicitly excluding `PRI` so HTTP/2 / gRPC connection
/// prefaces `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` route cleanly to the TCP/gRPC engine).
const HTTP1_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
    b"CONNECT ",
    b"PROPFIND ",
    b"PROPPATCH ",
    b"MKCOL ",
    b"COPY ",
    b"MOVE ",
    b"LOCK ",
    b"UNLOCK ",
    b"REPORT ",
    b"SEARCH ",
    b"PURGE ",
    b"MKCALENDAR ",
];

/// Classifies whether an initial decrypted or plaintext payload starts with an HTTP/1.x request
/// (including WebSocket upgrades `GET /... HTTP/1.1`), vs a non-HTTP protocol.
pub fn classify_http1_prefix(buf: &[u8]) -> HttpPrefix {
    if buf.is_empty() {
        return HttpPrefix::NeedMoreBytes;
    }
    // Quick reject for non-ASCII / control / binary bytes (MQTT, TLS, Postgres, MySQL, Protobuf, etc.)
    if !buf[0].is_ascii_uppercase() {
        return HttpPrefix::DefinitelyNotHttp;
    }
    for method in HTTP1_METHODS {
        if buf.len() >= method.len() {
            if buf.starts_with(method) {
                // Verify the request-target byte immediately after the space is valid HTTP token/URI ASCII
                if buf.len() == method.len() {
                    return HttpPrefix::NeedMoreBytes;
                }
                let next = buf[method.len()];
                if (0x21..=0x7e).contains(&next) {
                    return HttpPrefix::ConfirmedHttp;
                }
                return HttpPrefix::DefinitelyNotHttp;
            }
        } else if method.starts_with(buf) {
            return HttpPrefix::NeedMoreBytes;
        }
    }
    HttpPrefix::DefinitelyNotHttp
}

/// Extracts SNI hostname and offered ALPN protocol names from a raw TLS ClientHello record
/// (supports post-quantum ClientHellos like X25519MLKEM768 up to 4096+ bytes).
pub fn extract_tls_client_hello_info(data: &[u8]) -> (Option<String>, Vec<String>) {
    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    // TLS record header (5 bytes): 0x16, version(2), len(2)
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return (sni, alpn);
    }
    // Handshake header (4 bytes): type=0x01 (ClientHello), len(3)
    if data[5] != 0x01 {
        return (sni, alpn);
    }
    let mut pos = 5 + 4 + 2 + 32; // record + handshake + client_version + random
    if pos >= data.len() {
        return (sni, alpn);
    }
    // Session ID
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > data.len() {
        return (sni, alpn);
    }
    // Cipher suites
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > data.len() {
        return (sni, alpn);
    }
    // Compression methods
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return (sni, alpn);
    }
    // Extensions length
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let body = &data[pos..pos + ext_len];
        if ext_type == 0x0000 && body.len() >= 5 {
            // server_name extension
            let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            let mut p = 2;
            let list_end = (2 + list_len).min(body.len());
            while p + 3 <= list_end {
                let name_type = body[p];
                let name_len = u16::from_be_bytes([body[p + 1], body[p + 2]]) as usize;
                p += 3;
                if name_type == 0x00 && p + name_len <= list_end {
                    if let Ok(name) = std::str::from_utf8(&body[p..p + name_len]) {
                        let trimmed = name.trim();
                        if !trimmed.is_empty() {
                            sni = Some(trimmed.to_string());
                        }
                    }
                    break;
                }
                p += name_len;
            }
        } else if ext_type == 0x0010 && body.len() >= 3 {
            // application_layer_protocol_negotiation (ALPN)
            let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            let mut p = 2;
            let list_end = (2 + list_len).min(body.len());
            while p < list_end {
                let proto_len = body[p] as usize;
                p += 1;
                if proto_len > 0 && p + proto_len <= list_end {
                    if let Ok(proto) = std::str::from_utf8(&body[p..p + proto_len]) {
                        alpn.push(proto.to_string());
                    }
                }
                p += proto_len;
            }
        }
        pos += ext_len;
    }
    (sni, alpn)
}

pub fn is_desktop_browser_process(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const EXACT_OR_PREFIX: &[&str] = &[
        "google chrome",
        "chromium",
        "brave browser",
        "microsoft edge",
        "arc",
        "safari",
        "com.apple.webkit.networking",
        "firefox",
        "opera",
        "vivaldi",
        "zen",
        "headlesschrome",
        "chrome",
    ];
    EXACT_OR_PREFIX.iter().any(|browser| {
        lower == *browser
            || lower
                .strip_prefix(browser)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('(') || rest.starts_with('.'))
    })
}

fn extract_rustls_alert(err: &io::Error) -> Option<rustls::AlertDescription> {
    err.get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
        .and_then(|e| match e {
            rustls::Error::AlertReceived(alert) => Some(*alert),
            _ => None,
        })
}

fn is_cert_rejection_alert(alert: rustls::AlertDescription) -> bool {
    matches!(
        alert,
        rustls::AlertDescription::CertificateUnknown
            | rustls::AlertDescription::UnknownCA
            | rustls::AlertDescription::BadCertificate
            | rustls::AlertDescription::CertificateExpired
            | rustls::AlertDescription::CertificateRevoked
            | rustls::AlertDescription::UnsupportedCertificate
            | rustls::AlertDescription::AccessDenied
    )
}

/// True only when a TLS handshake failure reflects an actual client TLS alert or protocol/cert
/// rejection (NOT speculative browser preconnect cancellations like EOF / ConnectionReset / Timeout).
pub fn is_client_tls_protocol_error(err: &io::Error) -> bool {
    match err.kind() {
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::TimedOut
        | ErrorKind::WouldBlock => false,
        ErrorKind::InvalidData => true,
        _ => {
            let msg = err.to_string().to_ascii_lowercase();
            msg.contains("alert")
                || msg.contains("certificate")
                || msg.contains("handshake")
                || msg.contains("tls")
                || msg.contains("corrupt")
                || msg.contains("inappropriate")
        }
    }
}

fn parse_connect_target(target: &str) -> (&str, i32) {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some(end_b) = rest.find(']') {
            let host = &rest[..end_b];
            let port = rest[end_b + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<i32>().ok())
                .unwrap_or(443);
            return (host, port);
        }
    }
    if let Some(c) = t.rfind(':') {
        if c > 0 {
            if let Ok(p) = t[c + 1..].parse::<i32>() {
                return (&t[..c], p);
            }
        }
    }
    (t, 443)
}

fn is_self_loop_target(host: &str, port: u16, listener_port: i32) -> bool {
    if listener_port <= 0 || i32::from(port) != listener_port {
        return false;
    }
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost")
        || h == "127.0.0.1"
        || h == "::1"
        || h == "0.0.0.0"
        || h == "::"
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
        if let std::net::IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_unspecified();
            }
        }
    }
    false
}

fn is_valid_tun_target_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|inner| inner.contains(':'))
        .unwrap_or(host);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !bare.starts_with('.')
        && !bare.ends_with('.')
        && !bare.contains("..")
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn is_server_speaks_first_tls_port(port: u16) -> bool {
    matches!(port, 465 | 990 | 993 | 995 | 6697)
}

fn is_standard_web_port(port: u16) -> bool {
    matches!(
        port,
        80 | 443 | 3000 | 3001 | 4000 | 5000 | 5173 | 8000 | 8080 | 8443 | 8888 | 9000
    )
}

fn dial_tcp_multi_addr(host: &str, port: u16, timeout_ms: u64) -> io::Result<TcpStream> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let addr_str = if clean.contains(':') {
        format!("[{}]:{}", clean, port)
    } else {
        format!("{}:{}", clean, port)
    };
    let mut addrs: Vec<SocketAddr> = addr_str.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            ErrorKind::AddrNotAvailable,
            format!("Cannot resolve {}", addr_str),
        ));
    }
    if clean.eq_ignore_ascii_case("localhost") || outbound_bind::outbound_interface().is_some() {
        addrs.sort_by_key(|a| !a.is_ipv4());
    }
    let per_addr_ms = if addrs.len() > 1 {
        (timeout_ms / addrs.len() as u64).clamp(400, 3000)
    } else {
        timeout_ms
    };
    let mut last_err = None;
    for addr in addrs {
        match outbound_bind::connect_tcp_timeout(&addr, Duration::from_millis(per_addr_ms)) {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                return Ok(sock);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other(format!("Failed to connect {}", addr_str))))
}

fn extract_http_host_header(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let val = v.trim();
                if val.is_empty() {
                    return None;
                }
                if let Some(bracket_end) = val.strip_prefix('[').and_then(|s| s.find(']')) {
                    return Some(val[..bracket_end + 2].to_string());
                }
                let host = val.split(':').next().unwrap_or("").trim();
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

fn send_socks5_reply(stream: &mut TcpStream, rep: u8, bind_addr: Option<SocketAddr>) -> io::Result<()> {
    let mut pkt = Vec::with_capacity(22);
    pkt.push(0x05);
    pkt.push(rep);
    pkt.push(0x00);
    match bind_addr {
        Some(SocketAddr::V4(v4)) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&v6.ip().octets());
            pkt.extend_from_slice(&v6.port().to_be_bytes());
        }
        None => {
            pkt.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0]);
        }
    }
    stream.write_all(&pkt)?;
    stream.flush()
}

fn socks5_error_code(err: &io::Error) -> u8 {
    match err.kind() {
        ErrorKind::ConnectionRefused => 0x05,
        ErrorKind::TimedOut | ErrorKind::AddrNotAvailable => 0x04,
        ErrorKind::PermissionDenied => 0x02,
        _ => 0x01,
    }
}

fn read_socks5_connect(stream: &mut TcpStream) -> io::Result<(String, u16)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 {
        return Err(io::Error::other(format!("Unsupported SOCKS version {}", hdr[0])));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut methods)?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xff]);
        let _ = stream.flush();
        return Err(io::Error::other("SOCKS5 client did not offer No-Auth (0x00)"));
    }
    stream.write_all(&[0x05, 0x00])?;
    stream.flush()?;

    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr)?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        let _ = send_socks5_reply(stream, 0x07, None);
        return Err(io::Error::other("Only SOCKS5 CONNECT command is supported"));
    }
    let target_host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip)?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b)?;
            let mut domain = vec![0u8; len_b[0] as usize];
            stream.read_exact(&mut domain)?;
            String::from_utf8(domain).map_err(|_| io::Error::other("Invalid SOCKS5 domain UTF-8"))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip)?;
            Ipv6Addr::from(ip).to_string()
        }
        other => {
            let _ = send_socks5_reply(stream, 0x08, None);
            return Err(io::Error::other(format!("Unsupported SOCKS5 ATYP {}", other)));
        }
    };
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b)?;
    Ok((target_host, u16::from_be_bytes(port_b)))
}

fn read_cstring_bounded(stream: &mut TcpStream, max_len: usize) -> io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < max_len {
        stream.read_exact(&mut b)?;
        if b[0] == 0 {
            return String::from_utf8(out).map_err(|_| io::Error::other("Invalid SOCKS4 string"));
        }
        out.push(b[0]);
    }
    Err(io::Error::other("SOCKS4 field too long"))
}

fn read_socks4_connect(stream: &mut TcpStream) -> io::Result<(String, u16)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x04 || hdr[1] != 0x01 {
        let _ = stream.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]);
        return Err(io::Error::other("Only SOCKS4 CONNECT command is supported"));
    }
    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let ip = [hdr[4], hdr[5], hdr[6], hdr[7]];
    let _userid = read_cstring_bounded(stream, 256)?;
    let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        // SOCKS4a domain extension
        read_cstring_bounded(stream, 256)?
    } else {
        Ipv4Addr::from(ip).to_string()
    };
    Ok((host, port))
}

enum TunnelPeek {
    ClientTls(Vec<u8>),
    ClientPlain,
    ServerFirst,
    SilentTimeout,
    Eof,
}

fn peek_tls_client_hello_full(client: &TcpStream, initial_len: usize, buf: &mut [u8; 4096]) -> Vec<u8> {
    let mut total = initial_len;
    // Wait briefly (up to 150ms; exits immediately once the full record arrives) so multi-segment
    // post-quantum ClientHellos (e.g. X25519MLKEM768) or <5-byte split first segments keep SNI +
    // ALPN intact even under Windows' 15.6ms timer granularity.
    let compute_want = |len: usize, b: &[u8; 4096]| -> usize {
        if len >= 5 {
            (5 + u16::from_be_bytes([b[3], b[4]]) as usize).min(b.len())
        } else {
            64.min(b.len())
        }
    };
    let mut want = compute_want(total, buf);
    if total < want {
        let _ = client.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_millis(150);
        while Instant::now() < deadline && total < want {
            match client.peek(buf) {
                Ok(0) => break,
                Ok(m) if m > total => {
                    total = m;
                    want = compute_want(total, buf);
                }
                Ok(_) => thread::sleep(Duration::from_millis(1)),
                Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(1)),
                Err(_) => break,
            }
        }
        let _ = client.set_nonblocking(false);
    }
    buf[..total].to_vec()
}

fn race_peek_tunnel(
    client: &TcpStream,
    upstream: Option<&TcpStream>,
    short_timeout: bool,
) -> TunnelPeek {
    let mut cbuf = [0u8; 4096];
    let mut sbuf = [0u8; 64];

    // If there is no pre-dialed upstream:
    // - On web ports / HTTP CONNECT, block cleanly on client.peek (preserving full Chrome
    //   speculative preconnect patience with zero busy-wait).
    // - On non-web ports (e.g., TUN/SOCKS when an upstream router skipped pre-dial), bound the
    //   peek timeout so server-speaks-first TCP protocols transition to SilentTimeout instead of
    //   stalling for 120s and dropping as Eof.
    let Some(up) = upstream else {
        let _ = client.set_nonblocking(false);
        let prev_timeout = if short_timeout {
            let prev = client.read_timeout().ok().flatten();
            let _ = client.set_read_timeout(Some(Duration::from_millis(150)));
            Some(prev)
        } else {
            None
        };
        let peek_res = client.peek(&mut cbuf);
        if let Some(prev) = prev_timeout {
            let _ = client.set_read_timeout(prev);
        }
        return match peek_res {
            Ok(0) => TunnelPeek::Eof,
            Ok(n) => {
                if cbuf[0] == 0x16 && (n < 2 || cbuf[1] == 0x03) {
                    let hello = peek_tls_client_hello_full(client, n, &mut cbuf);
                    if hello.len() >= 3 && hello[0] == 0x16 && hello[1] == 0x03 && hello[2] <= 0x04 {
                        TunnelPeek::ClientTls(hello)
                    } else {
                        TunnelPeek::ClientPlain
                    }
                } else {
                    TunnelPeek::ClientPlain
                }
            }
            Err(e)
                if short_timeout
                    && matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
            {
                TunnelPeek::SilentTimeout
            }
            Err(_) => TunnelPeek::Eof,
        };
    };

    // Pre-dialed upstream (SOCKS5 / SOCKS4): 0ms race between client first-bytes and server banner!
    let _ = client.set_nonblocking(true);
    let _ = up.set_nonblocking(true);
    let deadline = Instant::now() + Duration::from_millis(150);
    let mut outcome = TunnelPeek::SilentTimeout;

    while Instant::now() < deadline {
        match client.peek(&mut cbuf) {
            Ok(0) => {
                outcome = TunnelPeek::Eof;
                break;
            }
            Ok(n) if n >= 3 => {
                if cbuf[0] == 0x16 && cbuf[1] == 0x03 && cbuf[2] <= 0x04 {
                    let hello = peek_tls_client_hello_full(client, n, &mut cbuf);
                    outcome = TunnelPeek::ClientTls(hello);
                } else {
                    outcome = TunnelPeek::ClientPlain;
                }
                break;
            }
            Ok(n) if n > 0 && cbuf[0] != 0x16 => {
                outcome = TunnelPeek::ClientPlain;
                break;
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                outcome = TunnelPeek::Eof;
                break;
            }
        }

        match up.peek(&mut sbuf) {
            Ok(0) => {
                outcome = TunnelPeek::ServerFirst;
                break;
            }
            Ok(_) => {
                // Server spoke first (SSH, MySQL, SMTP, FTP, IMAP, POP3) -> plaintext TCP in 0ms!
                outcome = TunnelPeek::ServerFirst;
                break;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                outcome = TunnelPeek::ServerFirst;
                break;
            }
        }
        thread::sleep(Duration::from_millis(1));
    }

    let _ = client.set_nonblocking(false);
    let _ = up.set_nonblocking(false);
    outcome
}

fn read_tls_chunk(
    conn: &mut ServerConnection,
    mut sock: &TcpStream,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut raw = [0u8; 16384];
    loop {
        while conn.wants_write() {
            let mut out = Vec::new();
            conn.write_tls(&mut out)?;
            if !out.is_empty() {
                sock.write_all(&out)?;
                sock.flush()?;
            }
        }
        match conn.reader().read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                let n = sock.read(&mut raw)?;
                if n == 0 {
                    return Ok(0);
                }
                let mut slice = &raw[..n];
                while !slice.is_empty() {
                    let taken = conn.read_tls(&mut slice)?;
                    if taken == 0 {
                        break;
                    }
                    conn.process_new_packets()
                        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Reads enough initial decrypted bytes from a TLS server connection to classify HTTP/1.x vs non-HTTP
/// without ever stalling binary/server-first protocols or dropping speculative Chrome preconnects.
fn read_initial_tls_for_classification(
    conn: &mut ServerConnection,
    sock: &TcpStream,
    initial_timeout: Option<Duration>,
) -> io::Result<(Vec<u8>, HttpPrefix)> {
    let mut acc = Vec::new();
    let mut tmp = [0u8; 4096];

    let _ = sock.set_read_timeout(initial_timeout);
    match read_tls_chunk(conn, sock, &mut tmp) {
        Ok(0) => return Ok((acc, HttpPrefix::DefinitelyNotHttp)),
        Ok(n) => acc.extend_from_slice(&tmp[..n]),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ) =>
        {
            let _ = sock.set_read_timeout(Some(Duration::from_millis(120_000)));
            return Ok((acc, HttpPrefix::DefinitelyNotHttp));
        }
        Err(e) => return Err(e),
    }

    let mut cls = classify_http1_prefix(&acc);
    if cls == HttpPrefix::NeedMoreBytes {
        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
        while cls == HttpPrefix::NeedMoreBytes && acc.len() < 24 {
            match read_tls_chunk(conn, sock, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    acc.extend_from_slice(&tmp[..n]);
                    cls = classify_http1_prefix(&acc);
                }
                Err(_) => break,
            }
        }
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120_000)));
    Ok((acc, cls))
}

fn read_initial_plain_for_classification(
    mut sock: &TcpStream,
    initial_timeout: Option<Duration>,
) -> io::Result<(Vec<u8>, HttpPrefix)> {
    let mut acc = Vec::new();
    let mut tmp = [0u8; 4096];

    let _ = sock.set_read_timeout(initial_timeout);
    match sock.read(&mut tmp) {
        Ok(0) => return Ok((acc, HttpPrefix::DefinitelyNotHttp)),
        Ok(n) => acc.extend_from_slice(&tmp[..n]),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ) =>
        {
            let _ = sock.set_read_timeout(Some(Duration::from_millis(120_000)));
            return Ok((acc, HttpPrefix::DefinitelyNotHttp));
        }
        Err(e) => return Err(e),
    }

    let mut cls = classify_http1_prefix(&acc);
    if cls == HttpPrefix::NeedMoreBytes {
        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
        while cls == HttpPrefix::NeedMoreBytes && acc.len() < 24 {
            match sock.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    acc.extend_from_slice(&tmp[..n]);
                    cls = classify_http1_prefix(&acc);
                }
                Err(_) => break,
            }
        }
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120_000)));
    Ok((acc, cls))
}

// ---------------- per-connection handling ----------------

struct Connection {
    server: Arc<ProxyServer>,
    cfg: ProxyListener,
    client: Arc<TcpStream>,
    client_proc: RwLock<Option<ClientProcess>>,
}

impl Connection {
    fn new(server: Arc<ProxyServer>, cfg: ProxyListener, client: TcpStream) -> Self {
        Self {
            server,
            cfg,
            client: Arc::new(client),
            client_proc: RwLock::new(None),
        }
    }

    fn client_pid_and_name(&self) -> (Option<u32>, Option<String>) {
        let g = self.client_proc.read().unwrap();
        match g.as_ref() {
            Some(p) => (Some(p.pid), Some(p.name.clone())),
            None => (None, None),
        }
    }

    fn resolve_direct_client_process(&self) {
        if let (Ok(peer), Ok(local)) = (self.client.peer_addr(), self.client.local_addr()) {
            if peer.ip().is_loopback() {
                if let Some(proc_info) = process_lookup::lookup_tcp_client(peer, local.port()) {
                    *self.client_proc.write().unwrap() = Some(proc_info);
                }
            }
        }
    }

    fn listener_port(&self) -> i32 {
        self.client
            .local_addr()
            .map(|a| i32::from(a.port()))
            .unwrap_or(self.cfg.port)
    }

    fn run(self) {
        let res: io::Result<()> = (|| {
            let _ = self.client.set_nodelay(true);
            self.client
                .set_read_timeout(Some(Duration::from_millis(120_000)))?;

            // Zero-latency first-byte ingress multiplexing on ONE unified port:
            //   "RS-TUN/1 " (loopback + token) -> Transparent TUN handoff with original PID/process
            //   0x05 -> SOCKS5 (RFC 1928)
            //   0x04 -> SOCKS4 / 4a
            //   0x16 -> Direct transparent TLS (SNI)
            //   ASCII -> HTTP Proxy / HTTP CONNECT
            let mut first_buf = [0u8; 9];
            match self.client.peek(&mut first_buf) {
                Ok(0) => return Ok(()),
                Ok(mut n) => {
                    let is_loopback = self
                        .client
                        .peer_addr()
                        .map(|p| p.ip().is_loopback())
                        .unwrap_or(false);
                    if is_loopback && n > 0 && n < 9 && b"RS-TUN/1 ".starts_with(&first_buf[..n]) {
                        let _ = self.client.set_nonblocking(true);
                        let deadline = Instant::now() + Duration::from_millis(50);
                        while Instant::now() < deadline
                            && n < 9
                            && b"RS-TUN/1 ".starts_with(&first_buf[..n])
                        {
                            match self.client.peek(&mut first_buf) {
                                Ok(0) => break,
                                Ok(m) if m > n => n = m,
                                Ok(_) => thread::sleep(Duration::from_millis(1)),
                                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                    thread::sleep(Duration::from_millis(1));
                                }
                                Err(_) => break,
                            }
                        }
                        let _ = self.client.set_nonblocking(false);
                    }
                    if n >= 9 && &first_buf[..9] == b"RS-TUN/1 " && is_loopback {
                        return self.handle_tun_handoff();
                    }
                    // Resolve owning local PID/process ONCE per direct connection
                    self.resolve_direct_client_process();
                    match first_buf[0] {
                        0x05 => return self.handle_socks5(),
                        0x04 => return self.handle_socks4(),
                        0x16 => return self.handle_direct_tls(),
                        _ => {}
                    }
                }
                Err(e) => return Err(e),
            }

            let mut client_in = TcpHandle(Arc::clone(&self.client));
            let mut client_out = SharedWriter::new(Box::new(TcpHandle(Arc::clone(&self.client))));

            let head = match ProxyServer::read_head(&mut client_in) {
                Ok(h) => h,
                Err(e)
                    if e.get_ref()
                        .and_then(|r| r.downcast_ref::<HeadTooLarge>())
                        .is_some() =>
                {
                    ProxyServer::refuse_head(&mut client_out);
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if head.is_empty() {
                return Ok(());
            }
            let first = HttpMessage::new(head);

            if first.method().eq_ignore_ascii_case("CONNECT") {
                self.handle_connect(&first, &mut client_in, &mut client_out)?;
                return Ok(());
            }
            self.handle_plain(&first, &mut client_in, client_out, false, None)?;
            Ok(())
        })();
        if let Err(e) = res {
            debug::log(&format!("proxy exchange failed: {}", e));
        }
        let _ = self.client.shutdown(Shutdown::Both);
    }

    /// Handles an authenticated internal transparent-TUN handoff line:
    /// `RS-TUN/1 <token> <target_host> <target_port> <pid_or_0> <proc_name_b64_or_->\r\n`
    fn handle_tun_handoff(&self) -> io::Result<()> {
        let mut sock = self.client.try_clone()?;
        let mut line = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        let mut saw_newline = false;
        while line.len() < 1024 {
            let n = sock.read(&mut b)?;
            if n == 0 {
                return Ok(());
            }
            if b[0] == b'\n' {
                saw_newline = true;
                break;
            }
            line.push(b[0]);
        }
        if !saw_newline {
            return Ok(());
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        // Defensively reject control bytes (including embedded CR/NUL/TAB/ESC) or invalid UTF-8.
        if line.iter().any(|&c| c < 0x20 || c == 0x7f) {
            return Ok(());
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            return Ok(());
        };
        let parts: Vec<&str> = text.split(' ').collect();
        if parts.len() != 6 || parts[0] != "RS-TUN/1" || parts.iter().any(|p| p.is_empty()) {
            return Ok(());
        }
        let expected = self.server.tun_handoff_token.read().unwrap().clone();
        if expected.as_deref() != Some(parts[1]) || parts[1].is_empty() {
            return Ok(());
        }
        let target_host = parts[2].to_string();
        if !is_valid_tun_target_host(&target_host) {
            return Ok(());
        }
        let Ok(target_port) = parts[3].parse::<u16>() else {
            return Ok(());
        };
        if target_port == 0 {
            return Ok(());
        }
        let Ok(pid_raw) = parts[4].parse::<u32>() else {
            return Ok(());
        };
        let pid = (pid_raw > 0).then_some(pid_raw);
        let proc_field = parts[5];
        if proc_field != "-"
            && !proc_field
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Ok(());
        }
        let proc_name = if proc_field != "-" {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(proc_field.as_bytes())
                .ok()
                .and_then(|v| String::from_utf8(v).ok())
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };
        let rewriter = self.server.tun_process_rewriter.read().unwrap().clone();
        let rewritten = rewriter
            .as_ref()
            .and_then(|f| f(&target_host, target_port, pid, proc_name.as_deref()));
        if let Some(cp) = rewritten {
            *self.client_proc.write().unwrap() = Some(cp);
        } else if let Some(pid_val) = pid {
            *self.client_proc.write().unwrap() = Some(ClientProcess {
                pid: pid_val,
                name: proc_name.unwrap_or_else(|| format!("pid-{}", pid_val)),
            });
        }
        if is_self_loop_target(&target_host, target_port, self.listener_port())
            || self.is_own_bound_target(&target_host, target_port)
        {
            return Ok(());
        }
        // On non-web ports, check briefly whether the client already sent bytes (e.g., HTTP/TLS/Redis
        // on a custom/ephemeral port); if the client stays silent, pre-dial upstream so server-speaks-
        // first protocols (MySQL, SMTP, FTP, IMAP, POP3, SSH, banner services) stream without stalling.
        let target_svc = HttpService::new(target_host.clone(), i32::from(target_port), false);
        let has_upstream_proxy =
            self.server.ctx.live_scan_router().is_some() || HttpClient::rerouted(&target_svc);
        let pre_dialed = if !has_upstream_proxy && !is_standard_web_port(target_port) {
            let mut probe = [0u8; 1];
            let mut client_ready = false;
            let mut client_eof = false;
            let _ = self.client.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_millis(15);
            loop {
                match self.client.peek(&mut probe) {
                    Ok(0) => {
                        client_eof = true;
                        break;
                    }
                    Ok(_) => {
                        client_ready = true;
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => {
                        client_eof = true;
                        break;
                    }
                }
            }
            let _ = self.client.set_nonblocking(false);
            if client_eof {
                return Ok(());
            }
            if client_ready {
                None
            } else {
                Some(dial_tcp_multi_addr(&target_host, target_port, 6000)?)
            }
        } else {
            None
        };
        self.handle_established_tunnel(&target_host, target_port, pre_dialed, "tun")
    }

    fn handle_socks5(&self) -> io::Result<()> {
        let mut sock = self.client.try_clone()?;
        let (target_host, target_port) = read_socks5_connect(&mut sock)?;
        let lp = self.listener_port();
        if is_self_loop_target(&target_host, target_port, lp)
            || self.is_own_bound_target(&target_host, target_port)
        {
            let _ = send_socks5_reply(&mut sock, 0x02, None);
            return Ok(());
        }
        let target_svc = HttpService::new(target_host.clone(), i32::from(target_port), false);
        let virtual_local = self.is_local_request(&target_svc);
        let has_upstream_proxy =
            self.server.ctx.live_scan_router().is_some() || HttpClient::rerouted(&target_svc);
        // On standard web ports (80/443/8080/8443/3000/etc.), clients always speak first
        // (HTTP / WS / TLS). Skipping throwaway pre-dial avoids a wasted phantom TCP connect
        // and double WAN RTT when content-driven routing hands HTTP/WS to ProxyServer!
        // On non-web ports (SSH/MySQL/SMTP/Redis/DB/custom), dial-before-reply preserves
        // exact RFC 1928 REP=0x05 errors and 0ms server-speaks-first banner detection.
        let skip_predial =
            virtual_local || has_upstream_proxy || is_standard_web_port(target_port);
        let pre_dialed = if skip_predial {
            send_socks5_reply(&mut sock, 0x00, None)?;
            None
        } else {
            match dial_tcp_multi_addr(&target_host, target_port, 6000) {
                Ok(up) => {
                    send_socks5_reply(&mut sock, 0x00, up.local_addr().ok())?;
                    Some(up)
                }
                Err(e) => {
                    let _ = send_socks5_reply(&mut sock, socks5_error_code(&e), None);
                    return Err(e);
                }
            }
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(120_000)));
        self.handle_established_tunnel(&target_host, target_port, pre_dialed, "socks5")
    }

    fn handle_socks4(&self) -> io::Result<()> {
        let mut sock = self.client.try_clone()?;
        let (target_host, target_port) = read_socks4_connect(&mut sock)?;
        let lp = self.listener_port();
        if is_self_loop_target(&target_host, target_port, lp)
            || self.is_own_bound_target(&target_host, target_port)
        {
            let _ = sock.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]);
            return Ok(());
        }
        let target_svc = HttpService::new(target_host.clone(), i32::from(target_port), false);
        let has_upstream_proxy =
            self.server.ctx.live_scan_router().is_some() || HttpClient::rerouted(&target_svc);
        let pre_dialed = if has_upstream_proxy || is_standard_web_port(target_port) {
            sock.write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0])?;
            sock.flush()?;
            None
        } else {
            match dial_tcp_multi_addr(&target_host, target_port, 6000) {
                Ok(up) => {
                    sock.write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0])?;
                    sock.flush()?;
                    Some(up)
                }
                Err(e) => {
                    let _ = sock.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]);
                    return Err(e);
                }
            }
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(120_000)));
        self.handle_established_tunnel(&target_host, target_port, pre_dialed, "socks4")
    }

    fn handle_direct_tls(&self) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        let n = self.client.peek(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let hello = peek_tls_client_hello_full(&self.client, n, &mut buf);
        if hello.len() < 5 {
            return Ok(());
        }
        let (sni, _) = extract_tls_client_hello_info(&hello);
        let Some(host) = sni else {
            return Ok(());
        };
        let lp = self.listener_port();
        if is_self_loop_target(&host, 443, lp) || self.is_own_bound_target(&host, 443) {
            return Ok(());
        }
        self.handle_established_tunnel(&host, 443, None, "direct-tls")
    }

    fn handle_connect(
        &self,
        req: &HttpMessage,
        client_in: &mut TcpHandle,
        client_out: &mut SharedWriter,
    ) -> io::Result<()> {
        let target = req.request_target();
        let (host, port) = parse_connect_target(&target);
        let Some(port_u16) = u16::try_from(port).ok().filter(|&p| p > 0) else {
            client_out.write_all(&latin1_bytes(Some(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )))?;
            client_out.flush()?;
            return Ok(());
        };
        let lp = self.listener_port();
        if is_self_loop_target(host, port_u16, lp) || self.is_own_bound_target(host, port_u16) {
            client_out.write_all(&latin1_bytes(Some(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )))?;
            client_out.flush()?;
            return Ok(());
        }
        let (client_pid, client_process) = self.client_pid_and_name();
        if TlsPassThrough::matches(
            &TlsPassThrough::entries(&self.server.ctx.settings()),
            host,
            port,
        ) || self
            .server
            .is_process_auto_passthrough(client_process.as_deref(), host)
        {
            let connect_svc = HttpService::new(host.to_string(), port, false);
            let rerouted =
                self.server.ctx.live_scan_router().is_some() || HttpClient::rerouted(&connect_svc);
            if self.server.non_http_handler.read().unwrap().is_some() {
                let dial_res = if rerouted {
                    HttpClient::open_socket(&connect_svc, 15_000, 0)
                        .and_then(|s| s.into_plain_tcp())
                } else {
                    dial_tcp_multi_addr(host, port_u16, 15_000)
                };
                match dial_res {
                    Ok(up) => {
                        client_out.write_all(&latin1_bytes(Some(
                            "HTTP/1.1 200 Connection established\r\n\r\n",
                        )))?;
                        client_out.flush()?;
                        let client_sock = self.client.try_clone()?;
                        return self.dispatch_non_http(NonHttpTunnel {
                            listener_port: self.listener_port(),
                            target_host: host.to_string(),
                            target_port: port_u16,
                            sni: Some(host.to_string()),
                            is_tls: true,
                            tls_passthrough: true,
                            client: TunnelClient::Plain(client_sock),
                            upstream: Some(up),
                            initial_client_bytes: Vec::new(),
                            negotiated_alpn: None,
                            ingress: "http-connect",
                            client_pid,
                            client_process,
                        });
                    }
                    Err(_) => {
                        client_out.write_all(&latin1_bytes(Some(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                        )))?;
                        client_out.flush()?;
                        return Ok(());
                    }
                }
            }
            self.pass_through(host, port, client_in, client_out)?;
            return Ok(());
        }
        client_out.write_all(&latin1_bytes(Some(
            "HTTP/1.1 200 Connection established\r\n\r\n",
        )))?;
        client_out.flush()?;

        self.handle_established_tunnel(host, port_u16, None, "http-connect")
    }

    /// Unified content-driven router for every tunneled connection (HTTP CONNECT, SOCKS5, SOCKS4,
    /// or direct TLS):
    /// 1. Honors TLS pass-through on target host AND sniffed SNI (zero MITM splice)
    /// 2. Detects TLS vs plaintext vs server-speaks-first in 0ms
    /// 3. Unwraps TLS with SNI + smart ALPN (HTTP/1.1 for browsers, h2 for gRPC-only clients)
    /// 4. Routes HTTP/1.x & WebSocket into `ProxyServer` (HTTP/WS history) and EVERYTHING else
    ///    into `NonHttpTunnelHandler` (TCP tab with 22-protocol DPI).
    fn handle_established_tunnel(
        &self,
        target_host: &str,
        target_port: u16,
        mut pre_dialed: Option<TcpStream>,
        ingress: &'static str,
    ) -> io::Result<()> {
        let pt_entries = TlsPassThrough::entries(&self.server.ctx.settings());
        let original_ip = if ingress == "tun" { target_host.parse().ok() } else { None };

        let short_peek = ingress != "http-connect" && !is_standard_web_port(target_port);
        let peek = race_peek_tunnel(&self.client, pre_dialed.as_ref(), short_peek);
        match peek {
            TunnelPeek::Eof => return Ok(()),
            TunnelPeek::ServerFirst | TunnelPeek::SilentTimeout => {
                // Server spoke first (SSH/MySQL/SMTP/FTP/IMAP/POP3) or silent interactive TCP -> TCP engine!
                let client_sock = self.client.try_clone()?;
                let (client_pid, client_process) = self.client_pid_and_name();
                return self.dispatch_non_http(NonHttpTunnel {
                    listener_port: self.listener_port(),
                    target_host: target_host.to_string(),
                    target_port,
                    sni: None,
                    is_tls: false,
                    tls_passthrough: false,
                    client: TunnelClient::Plain(client_sock),
                    upstream: pre_dialed,
                    initial_client_bytes: Vec::new(),
                    negotiated_alpn: None,
                    ingress,
                    client_pid,
                    client_process,
                });
            }
            TunnelPeek::ClientPlain => {
                let wait = if ingress == "http-connect" || is_standard_web_port(target_port) {
                    Some(Duration::from_millis(120_000))
                } else {
                    Some(Duration::from_millis(300))
                };
                let (initial, cls) = read_initial_plain_for_classification(&self.client, wait)?;
                if initial.is_empty() && cls != HttpPrefix::ConfirmedHttp {
                    return Ok(());
                }
                if cls == HttpPrefix::ConfirmedHttp {
                    if let Some(up) = pre_dialed.take() {
                        let _ = up.shutdown(Shutdown::Both);
                    }
                    // On transparent TUN (port 80), target_host may be a raw IP if DNS bypassed TUN
                    // over a LAN resolver. Prefer the HTTP Host header so Proxy History records the domain.
                    let resolved_host = if target_host.parse::<std::net::IpAddr>().is_ok() {
                        extract_http_host_header(&initial)
                            .unwrap_or_else(|| target_host.to_string())
                    } else {
                        target_host.to_string()
                    };
                    let mut plain_service =
                        HttpService::new(resolved_host, i32::from(target_port), false);
                    plain_service.original_ip = original_ip;
                    let mut pin = BufReader::with_capacity(
                        32768,
                        PrefixedReader::new(initial, TcpHandle(Arc::clone(&self.client))),
                    );
                    let client_out =
                        SharedWriter::new(Box::new(TcpHandle(Arc::clone(&self.client))));
                    return self.serve_http_stream(&mut pin, client_out, false, &plain_service);
                }
                let client_sock = self.client.try_clone()?;
                let (client_pid, client_process) = self.client_pid_and_name();
                return self.dispatch_non_http(NonHttpTunnel {
                    listener_port: self.listener_port(),
                    target_host: target_host.to_string(),
                    target_port,
                    sni: None,
                    is_tls: false,
                    tls_passthrough: false,
                    client: TunnelClient::Plain(client_sock),
                    upstream: pre_dialed,
                    initial_client_bytes: initial,
                    negotiated_alpn: None,
                    ingress,
                    client_pid,
                    client_process,
                });
            }
            TunnelPeek::ClientTls(hello_bytes) => {
                let (sni, alpn_offers) = extract_tls_client_hello_info(&hello_bytes);
                let effective_host = sni
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(target_host)
                    .to_string();

                // Check TLS pass-through against BOTH target_host and sniffed SNI (never bypass plain HTTP:80!)
                let (client_pid, client_process) = self.client_pid_and_name();
                if TlsPassThrough::matches(&pt_entries, target_host, i32::from(target_port))
                    || (effective_host != target_host
                        && TlsPassThrough::matches(&pt_entries, &effective_host, i32::from(target_port)))
                    || self
                        .server
                        .is_process_auto_passthrough(client_process.as_deref(), target_host)
                    || (effective_host != target_host
                        && self
                            .server
                            .is_process_auto_passthrough(client_process.as_deref(), &effective_host))
                {
                    if self.server.non_http_handler.read().unwrap().is_some() {
                        let client_sock = self.client.try_clone()?;
                        return self.dispatch_non_http(NonHttpTunnel {
                            listener_port: self.listener_port(),
                            target_host: target_host.to_string(),
                            target_port,
                            sni: Some(effective_host),
                            is_tls: true,
                            tls_passthrough: true,
                            client: TunnelClient::Plain(client_sock),
                            upstream: pre_dialed,
                            initial_client_bytes: Vec::new(),
                            negotiated_alpn: None,
                            ingress,
                            client_pid,
                            client_process,
                        });
                    }
                    return self.splice_raw_passthrough(target_host, target_port, pre_dialed);
                }

                // Smart ALPN: pure h2/gRPC clients (offering `h2` without `http/1.1`) negotiate `h2`;
                // browsers and HTTP/WS clients offering `http/1.1` stay on HTTP/1.1 for full Proxy MITM.
                let pure_h2 = alpn_offers.iter().any(|p| p == "h2")
                    && !alpn_offers.iter().any(|p| p == "http/1.1");
                let alpn_slice: &[&[u8]] = if pure_h2 { &[b"h2"] } else { &[] };

                let ssl_cfg = match self.server.ca.context_for_with_alpn(
                    &effective_host,
                    Some(&self.cfg),
                    alpn_slice,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        self.server.ctx.alert(
                            Some("proxy"),
                            Some(&format!(
                                "listener on port {} could not load its certificate: {}",
                                self.cfg.port, e
                            )),
                        );
                        return Ok(());
                    }
                };

                let leaf_sha256 = self.server.ca.cached_leaf_sha256(
                    &effective_host,
                    Some(&self.cfg),
                    alpn_slice,
                );
                let mut tunnel_service =
                    HttpService::new(effective_host.clone(), i32::from(target_port), true);
                tunnel_service.original_ip = original_ip;

                let handle_tls_client_failure = |host: &str, err: &io::Error| {
                    let alert = extract_rustls_alert(err);
                    let (client_pid, client_process) = self.client_pid_and_name();
                    let is_browser = client_process
                        .as_deref()
                        .is_some_and(is_desktop_browser_process);
                    let os_ca_trusted = self.server.os_ca_trusted();

                    // Emit typed TLS rejection telemetry INDEPENDENTLY of auto_add / scope / passthrough.
                    if alert.is_some_and(is_cert_rejection_alert)
                        || (is_browser && is_client_tls_protocol_error(err))
                    {
                        let rejection = ClientTlsRejection {
                            host: host.to_string(),
                            target_port,
                            sni: sni.clone(),
                            client_pid,
                            client_process: client_process.clone(),
                            is_browser,
                            alert: alert.map(|a| format!("{a:?}")),
                            detail: err.to_string(),
                            leaf_sha256: leaf_sha256.clone(),
                            ca_trusted_in_os: os_ca_trusted,
                        };
                        if let Some(obs) = self.server.observer.read().unwrap().clone() {
                            obs.client_tls_rejected(&rejection);
                        }
                        if is_browser {
                            let proc_label = client_process.as_deref().unwrap_or("Browser");
                            let pid_label = client_pid
                                .map(|p| format!(" (PID {p})"))
                                .unwrap_or_default();
                            let alert_label = rejection
                                .alert
                                .as_deref()
                                .unwrap_or("TLS certificate rejected");
                            let hint = if os_ca_trusted {
                                "macOS trusts Rust Suite CA, but this running browser may hold a stale trust cache — re-apply CA trust or fully quit and reopen the browser."
                            } else {
                                "Trust the Rust Suite CA in macOS Keychain for HTTPS capture."
                            };
                            self.server.ctx.alert(
                                Some("proxy"),
                                Some(&format!(
                                    "{proc_label}{pid_label} rejected Rust Suite certificate for {host} ({alert_label}). {hint}"
                                )),
                            );
                        }
                    }

                    // Never blacklist a domain because a browser cancelled a speculative preconnect
                    // (EOF / ConnectionReset / BrokenPipe / Timeout). Only genuine TLS alert or
                    // protocol errors may trigger auto-add.
                    if !is_client_tls_protocol_error(err) {
                        return;
                    }
                    if !os_ca_trusted {
                        if !is_browser {
                            self.server.ctx.alert(
                                Some("proxy"),
                                Some(&format!(
                                    "TLS negotiation failed for {}; OS CA is not trusted for browsers — trust the Rust Suite CA in macOS Keychain (skipped TLS pass-through auto-add)",
                                    host
                                )),
                            );
                        }
                        return;
                    }
                    if !TlsPassThrough::auto_add(&self.server.ctx.settings()) {
                        return;
                    }
                    let scope = self.server.ctx.scope();
                    let in_explicit_scope =
                        !scope.is_empty() && scope.is_in_scope(Some(&tunnel_service), None);
                    if in_explicit_scope {
                        self.server.ctx.alert(
                            Some("proxy"),
                            Some(&format!(
                                "TLS negotiation with the client failed for in-scope host {}; skipped TLS pass-through auto-add so capture stays active (trust the Rust Suite CA in your client or OS)",
                                host
                            )),
                        );
                        return;
                    }
                    if let Some(proc_name) = client_process.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        if is_browser {
                            return;
                        }
                        if self.server.add_process_auto_passthrough(proc_name, host) {
                            self.server.ctx.alert(
                                Some("proxy"),
                                Some(&format!(
                                    "TLS negotiation with {} failed for {}; added per-process TLS pass-through bypass (other apps stay captured)",
                                    proc_name, host
                                )),
                            );
                        }
                        return;
                    }
                    // Never globally poison TUN traffic from unattributed sockets.
                    if ingress != "tun" && TlsPassThrough::add(&self.server.ctx.settings(), host) {
                        self.server.ctx.alert(
                            Some("proxy"),
                            Some(&format!(
                                "TLS negotiation with the client failed for {}; added it to the TLS pass-through list",
                                host
                            )),
                        );
                    }
                };

                let mut server_conn = match ServerConnection::new(ssl_cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        // Local ServerConnection construction error — do NOT attribute as a client TLS rejection.
                        self.server.ctx.alert(
                            Some("proxy"),
                            Some(&format!(
                                "Could not initialize TLS server state for {}: {}",
                                effective_host, e
                            )),
                        );
                        return Ok(());
                    }
                };

                let mut tls_io = TcpHandle(Arc::clone(&self.client));
                let _ = self.client.set_read_timeout(Some(Duration::from_millis(120_000)));
                let handshake_res: io::Result<()> = (|| {
                    while server_conn.is_handshaking() {
                        server_conn.complete_io(&mut tls_io)?;
                    }
                    Ok(())
                })();
                if let Err(err) = handshake_res {
                    handle_tls_client_failure(&effective_host, &err);
                    return Ok(());
                }

                let negotiated_alpn = server_conn
                    .alpn_protocol()
                    .and_then(|p| std::str::from_utf8(p).ok())
                    .map(|s| s.to_string());

                // Pure h2/gRPC or server-speaks-first TLS ports (SMTPS/IMAPS/POP3S/IRCS) go straight to TCP engine!
                if pure_h2 || is_server_speaks_first_tls_port(target_port) {
                    let tls_sock = self.client.try_clone()?;
                    let (client_pid, client_process) = self.client_pid_and_name();
                    return self.dispatch_non_http(NonHttpTunnel {
                        listener_port: self.listener_port(),
                        target_host: target_host.to_string(),
                        target_port,
                        sni: Some(effective_host),
                        is_tls: true,
                        tls_passthrough: false,
                        client: TunnelClient::Tls(tls_sock, server_conn),
                        upstream: pre_dialed,
                        initial_client_bytes: Vec::new(),
                        negotiated_alpn,
                        ingress,
                        client_pid,
                        client_process,
                    });
                }

                // Read first decrypted payload to route by actual wire protocol (not port!)
                let wait = if ingress == "http-connect" || is_standard_web_port(target_port) {
                    Some(Duration::from_millis(120_000))
                } else {
                    Some(Duration::from_millis(300))
                };
                let (initial, cls) =
                    read_initial_tls_for_classification(&mut server_conn, &self.client, wait)?;

                if cls == HttpPrefix::ConfirmedHttp {
                    if let Some(up) = pre_dialed.take() {
                        let _ = up.shutdown(Shutdown::Both);
                    }
                    let conn_arc = Arc::new(Mutex::new(server_conn));
                    let write_sock = Arc::new(Mutex::new(TcpHandle(Arc::clone(&self.client))));
                    let mut tin = BufReader::with_capacity(
                        32768,
                        PrefixedReader::new(
                            initial,
                            SplitServerTlsReader {
                                conn: Arc::clone(&conn_arc),
                                read_sock: TcpHandle(Arc::clone(&self.client)),
                                write_sock: Arc::clone(&write_sock),
                            },
                        ),
                    );
                    let tout = SharedWriter::new(Box::new(SplitServerTlsWriter {
                        conn: conn_arc,
                        write_sock,
                    }));
                    return self.serve_http_stream(&mut tin, tout, true, &tunnel_service);
                }

                // Empty EOF right after TLS handshake (e.g., idle probe/preconnect closed) -> drop quietly
                if initial.is_empty() && (ingress == "http-connect" || is_standard_web_port(target_port)) {
                    return Ok(());
                }

                let tls_sock = self.client.try_clone()?;
                let (client_pid, client_process) = self.client_pid_and_name();
                return self.dispatch_non_http(NonHttpTunnel {
                    listener_port: self.listener_port(),
                    target_host: target_host.to_string(),
                    target_port,
                    sni: Some(effective_host),
                    is_tls: true,
                    tls_passthrough: false,
                    client: TunnelClient::Tls(tls_sock, server_conn),
                    upstream: pre_dialed,
                    initial_client_bytes: initial,
                    negotiated_alpn,
                    ingress,
                    client_pid,
                    client_process,
                });
            }
        }
    }

    fn serve_http_stream(
        &self,
        input: &mut dyn Read,
        mut out: SharedWriter,
        secure: bool,
        service: &HttpService,
    ) -> io::Result<()> {
        loop {
            let head = match ProxyServer::read_head(input) {
                Ok(h) => h,
                Err(e)
                    if e.get_ref()
                        .and_then(|r| r.downcast_ref::<HeadTooLarge>())
                        .is_some() =>
                {
                    ProxyServer::refuse_head(&mut out);
                    break;
                }
                Err(_) => break,
            };
            if head.is_empty() {
                break;
            }
            let m = HttpMessage::new(head);
            if !self.handle_plain(&m, input, out.clone(), secure, Some(service))? {
                break;
            }
        }
        Ok(())
    }

    fn splice_raw_passthrough(
        &self,
        host: &str,
        port: u16,
        pre_dialed: Option<TcpStream>,
    ) -> io::Result<()> {
        let up = match pre_dialed {
            Some(s) => s,
            None => {
                let svc = HttpService::new(host.to_string(), i32::from(port), false);
                if self.server.ctx.live_scan_router().is_some() || HttpClient::rerouted(&svc) {
                    HttpClient::open_socket(&svc, 15_000, 0)?.into_plain_tcp()?
                } else {
                    dial_tcp_multi_addr(host, port, 15_000)?
                }
            }
        };
        let _ = self.client.set_read_timeout(None);
        let _ = up.set_read_timeout(None);
        let mut up_in = up.try_clone()?;
        let mut up_out = up;
        let mut client_in = TcpHandle(Arc::clone(&self.client));
        let mut client_out = TcpHandle(Arc::clone(&self.client));
        let client_close = Arc::clone(&self.client);
        let up_close = up_in.try_clone()?;
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let back = thread::Builder::new()
            .name("proxy-passthrough".to_string())
            .stack_size(512 * 1024)
            .spawn(move || {
                Self::pump(&mut up_in, &mut client_out);
                let _ = client_close.shutdown(Shutdown::Both);
                let _ = done_tx.send(());
            });
        Self::pump(&mut client_in, &mut up_out);
        let _ = up_close.shutdown(Shutdown::Write);
        if let Ok(handle) = back {
            if done_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                let _ = up_close.shutdown(Shutdown::Both);
                let _ = self.client.shutdown(Shutdown::Both);
            }
            let _ = handle.join();
        }
        Ok(())
    }

    fn dispatch_non_http(&self, tunnel: NonHttpTunnel) -> io::Result<()> {
        if let Some(handler) = self.server.non_http_handler.read().unwrap().clone() {
            handler.handle_tunnel(tunnel);
            return Ok(());
        }
        // Fallback transparent relay when running core without a registered TCP inspector
        if !tunnel.is_tls || tunnel.tls_passthrough {
            let mut up = match tunnel.upstream {
                Some(s) => s,
                None => dial_tcp_multi_addr(&tunnel.target_host, tunnel.target_port, 6000)?,
            };
            if !tunnel.initial_client_bytes.is_empty() {
                up.write_all(&tunnel.initial_client_bytes)?;
                up.flush()?;
            }
            return self.splice_raw_passthrough(&tunnel.target_host, tunnel.target_port, Some(up));
        }
        Ok(())
    }

    fn pass_through(
        &self,
        host: &str,
        port: i32,
        client_in: &mut TcpHandle,
        client_out: &mut SharedWriter,
    ) -> io::Result<()> {
        let up = match HttpClient::open_socket(
            &HttpService::new(host.to_string(), port, false),
            15000,
            0,
        ) {
            Ok(s) => s,
            Err(_) => {
                client_out.write_all(&latin1_bytes(Some(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                )))?;
                client_out.flush()?;
                return Ok(());
            }
        };
        let (mut uin, mut uout, up_close) = up.into_split()?;
        client_out.write_all(&latin1_bytes(Some(
            "HTTP/1.1 200 Connection established\r\n\r\n",
        )))?;
        client_out.flush()?;
        let _ = self.client.set_read_timeout(None);

        let mut back_out = client_out.clone();
        let client_close = Arc::clone(&self.client);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let back = thread::Builder::new()
            .name("proxy-passthrough".to_string())
            .stack_size(512 * 1024)
            .spawn(move || {
                Self::pump(uin.as_mut(), &mut back_out);
                let _ = client_close.shutdown(std::net::Shutdown::Both);
                let _ = done_tx.send(());
            });
        Self::pump(client_in, uout.as_mut());
        up_close.shutdown();
        if let Ok(handle) = back {
            if done_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                let _ = handle.join();
            }
        }
        Ok(())
    }

    fn pump(from: &mut dyn Read, to: &mut dyn Write) {
        let mut buf = [0u8; 16384];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if to.write_all(&buf[..n]).is_err() || to.flush().is_err() {
                        break;
                    }
                }
            }
        }
    }

    /// Returns true when the connection may be reused for another request.
    fn handle_plain(
        &self,
        head_msg: &HttpMessage,
        input: &mut dyn Read,
        mut out: SharedWriter,
        secure: bool,
        known: Option<&HttpService>,
    ) -> io::Result<bool> {
        let request_body = match ProxyServer::read_body(input, head_msg) {
            Ok(b) => b,
            Err(ReadBodyError::Full(_)) => {
                out.write_all(&latin1_bytes(Some(
                    "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )))?;
                out.flush()?;
                self.server.ctx.alert(
                    Some("proxy"),
                    Some(&format!(
                        "Refused a request body larger than {} MB",
                        http_client::body_limit() >> 20
                    )),
                );
                return Ok(false);
            }
            Err(ReadBodyError::Io(e)) => return Err(e),
        };
        let mut request =
            HttpMessage::new(bytes::concat(&[Some(head_msg.raw()), Some(&request_body)]));

        let mut svc = known.cloned();
        if svc.is_none() {
            let t = request.request_target();
            if t.starts_with("http://") || t.starts_with("https://") {
                svc = HttpService::parse(&t);
                // An absolute-form target becomes origin-form upstream.
                if let Ok(u) = Url::parse(&t) {
                    let mut p = if u.path().is_empty() {
                        "/".to_string()
                    } else {
                        u.path().to_string()
                    };
                    if let Some(q) = u.query() {
                        p.push('?');
                        p.push_str(q);
                    }
                    request.set_request_target(&p);
                }
            } else {
                let Some(host_header) = request.header("Host") else {
                    self.write_error(&mut out, "no Host header in request");
                    return Ok(false);
                };
                svc = ProxyServer::parse_host_header(&host_header, secure);
            }
        }
        let Some(mut svc) = svc else {
            self.write_error(&mut out, "could not determine target host");
            return Ok(false);
        };

        if !self.cfg.redirect_host.trim().is_empty() {
            svc = HttpService::new(
                self.cfg.redirect_host.clone(),
                if self.cfg.redirect_port > 0 {
                    self.cfg.redirect_port
                } else {
                    svc.port()
                },
                svc.secure() || self.cfg.force_tls,
            );
        } else if self.cfg.force_tls && !svc.secure() {
            let original_ip = svc.original_ip;
            svc = HttpService::new(svc.host().to_string(), svc.port(), true);
            svc.original_ip = original_ip;
        }

        if self.is_local_request(&svc) {
            if self.server.disable_web_interface.load(Ordering::SeqCst) {
                out.write_all(&latin1_bytes(Some(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )))?;
                out.flush()?;
                return Ok(false);
            }
            let p = request.path();
            if p.starts_with("/show/") {
                self.serve_show(&mut out, &p)?;
            } else {
                self.serve_certificate(&mut out, &p)?;
            }
            return Ok(false);
        }

        let Some(port_u16) = u16::try_from(svc.port()).ok().filter(|&p| p > 0) else {
            out.write_all(&latin1_bytes(Some(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )))?;
            out.flush()?;
            return Ok(false);
        };
        if is_self_loop_target(svc.host(), port_u16, self.listener_port())
            || self.is_own_bound_target(svc.host(), port_u16)
        {
            out.write_all(&latin1_bytes(Some(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )))?;
            out.flush()?;
            return Ok(false);
        }

        if self.server.has_pending_show_by_url.load(Ordering::Relaxed) {
            let staged_key = format!("{}{}", svc.url(), request.request_target());
            let mut map = self.server.pending_show_by_url.lock().unwrap();
            let staged = map.remove(&staged_key);
            if map.is_empty() {
                self.server
                    .has_pending_show_by_url
                    .store(false, Ordering::Release);
            }
            drop(map);
            if let Some(staged) = staged {
                out.write_all(&staged)?;
                out.flush()?;
                return Ok(false);
            }
        }

        if self.server.strip_proxy_headers.load(Ordering::SeqCst) {
            ProxyServer::strip_proxy_headers(&mut request);
        }
        if self.server.close_requests.load(Ordering::SeqCst) {
            request.set_header("Connection", "close");
        }
        if self
            .server
            .remove_unsupported_encodings
            .load(Ordering::SeqCst)
        {
            if let Some(ae) = request.header("Accept-Encoding") {
                let kept = ProxyServer::supported_encodings(Some(&ae)).unwrap_or_default();
                if kept.is_empty() {
                    request.remove_header("Accept-Encoding");
                } else {
                    request.set_header("Accept-Encoding", &kept);
                }
            }
        }
        if self.server.strip_ws_extensions.load(Ordering::SeqCst)
            && ProxyServer::is_web_socket_upgrade(&request)
        {
            request.remove_header("Sec-WebSocket-Extensions");
        }
        if self.server.unpack_requests.load(Ordering::SeqCst) {
            ProxyServer::unpack_request_body(&mut request);
        }
        if self.server.http10.load(Ordering::SeqCst) {
            let sl = request.start_line().replace("HTTP/1.1", "HTTP/1.0");
            let raw = request.raw().to_vec();
            let nl_pat = latin1_bytes(Some("\n"));
            let nl = bytes::index_of(Some(&raw), Some(&nl_pat), 0);
            let from = if nl < 0 { 0 } else { nl + 1 };
            let rest = bytes::slice(Some(&raw), from, raw.len() as i32);
            let sl_bytes = latin1_bytes(Some(&format!("{}\r\n", sl)));
            request.set_raw(bytes::concat(&[Some(&sl_bytes), Some(&rest)]));
        }

        let original = request.copy();
        let rules_on = self.server.rules_apply(
            self.server
                .match_replace_in_scope_only
                .load(Ordering::SeqCst),
            &svc,
            &request,
        );
        if rules_on {
            let mr = self.server.match_replace.read().unwrap();
            MatchReplaceRule::apply_all(&mr, Some(&mut request), true);
        }

        let mut was_intercepted = false;
        let mut was_modified = original.raw() != request.raw();

        if self.server.intercepting_enabled.load(Ordering::SeqCst)
            && self.server.intercept_requests.load(Ordering::SeqCst)
            && ProxyRule::evaluate_chain(
                &self.server.request_rules.read().unwrap(),
                Some(&svc),
                Some(&request),
                None,
                Some(""),
                false,
                was_modified,
                Some(&self.server.ctx.scope()),
            )
        {
            was_intercepted = true;
            let p = Arc::new(Pending::new(
                Some(svc.clone()),
                request.copy(),
                true,
                None,
            ));
            let a = self.server.intercept.submit(Arc::clone(&p));
            if a == Action::Drop {
                self.server.intercept.completed(p);
                return Ok(false);
            }
            if let Some(edited) = p.edited_bytes() {
                request.set_raw(edited);
                was_modified = true;
                if self.server.fix_request_newlines.load(Ordering::SeqCst) {
                    let tidied = ProxyServer::tidy_trailing_newlines(request.raw());
                    request.set_raw(tidied);
                }
                if self
                    .server
                    .update_content_length_requests
                    .load(Ordering::SeqCst)
                {
                    request.update_content_length();
                }
            }
            self.server.intercept.completed(p);
        }

        let listener_port = self
            .client
            .local_addr()
            .map(|a| i32::from(a.port()))
            .unwrap_or(self.cfg.port);

        let (client_pid, client_process) = self.client_pid_and_name();
        if ProxyServer::is_web_socket_upgrade(&request) {
            self.server.handle_web_socket(
                &request,
                input,
                out,
                &svc,
                listener_port,
                Arc::clone(&self.client),
                client_pid,
                client_process,
            );
            return Ok(false);
        }

        let entry = LogEntry::new("proxy".to_string(), svc.clone(), Some(request.copy()));
        entry.set_listener_port(listener_port);
        entry.set_client_pid(client_pid);
        entry.set_client_process(client_process);
        if was_modified {
            entry.set_original_request(Some(original));
        }
        entry.set_edited(was_modified);

        let mut opt = Options::default();
        opt.update_content_length = false;
        opt.unpack_gzip = self.server.unpack_gzip.load(Ordering::SeqCst);
        opt.follow_redirects = false;
        let sessions: Arc<dyn SessionHook + Send + Sync> = self.server.ctx.sessions();
        opt.session = Some(sessions);
        opt.session_tool = "proxy".to_string();
        if let Some(router) = self.server.ctx.live_scan_router() {
            opt.upstream = router(&svc);
        }
        let t0 = now_millis();
        let res = HttpClient::default().send(&svc, &request, &opt);
        entry.set_duration_millis(now_millis() - t0);
        entry.set_remote_ip(Some(res.remote_ip.clone()));

        if !res.ok() {
            entry.set_error(Some(res.error.clone()));
            self.server.log_entry(entry, &svc, &request);
            self.write_error(&mut out, &res.error);
            return Ok(false);
        }

        let mut response = res.response.unwrap();
        let server_response = response.copy();
        if rules_on {
            let mr = self.server.match_replace.read().unwrap();
            MatchReplaceRule::apply_all(&mr, Some(&mut response), false);
        }
        self.server.apply_response_modification(&mut response);
        self.server.strip_security_response_headers(&mut response);
        if server_response.raw() != response.raw() {
            entry.set_original_response(Some(server_response));
        }

        if self.server.intercepting_enabled.load(Ordering::SeqCst)
            && self.server.intercept_responses.load(Ordering::SeqCst)
            && ProxyRule::evaluate_chain(
                &self.server.response_rules.read().unwrap(),
                Some(&svc),
                Some(&request),
                Some(&response),
                Some(&res.remote_ip),
                was_intercepted,
                was_modified,
                Some(&self.server.ctx.scope()),
            )
        {
            let p = Arc::new(Pending::new(
                Some(svc.clone()),
                response.copy(),
                false,
                Some(request.copy()),
            ));
            let a = self.server.intercept.submit(Arc::clone(&p));
            if a == Action::Drop {
                self.server.intercept.completed(p);
                return Ok(false);
            }
            if let Some(edited) = p.edited_bytes() {
                response.set_raw(edited);
                if self
                    .server
                    .update_content_length_responses
                    .load(Ordering::SeqCst)
                {
                    response.update_content_length();
                }
            }
            self.server.intercept.completed(p);
        }

        entry.set_response(Some(response.copy()));
        self.server.log_entry(entry, &svc, &request);

        let http10_resp = self.server.http10_responses.load(Ordering::SeqCst);
        let close_resp = self.server.close_responses.load(Ordering::SeqCst);
        if http10_resp || close_resp {
            response = response.copy();
            if close_resp {
                response.set_header("Connection", "close");
            }
            if http10_resp && response.start_line().starts_with("HTTP/1.1") {
                let raw_response = response.raw().to_vec();
                let nl_pat = latin1_bytes(Some("\n"));
                let eol = bytes::index_of(Some(&raw_response), Some(&nl_pat), 0);
                if eol > 0 {
                    let first_line = response.start_line().replacen("HTTP/1.1", "HTTP/1.0", 1);
                    let rest = bytes::slice(Some(&raw_response), eol + 1, raw_response.len() as i32);
                    let first_bytes = latin1_bytes(Some(&format!("{}\r\n", first_line)));
                    response.set_raw(bytes::concat(&[Some(&first_bytes), Some(&rest)]));
                }
            }
        }
        out.write_all(response.raw())?;
        out.flush()?;

        let conn = response.header("Connection");
        Ok(conn
            .as_deref()
            .map_or(true, |c| !c.to_ascii_lowercase().contains("close")))
    }

    fn is_own_bound_target(&self, host: &str, port: u16) -> bool {
        let Ok(local) = self.client.local_addr() else {
            return false;
        };
        if port != local.port() {
            return false;
        }
        let h = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        h.parse::<std::net::IpAddr>()
            .map(|ip| ip == local.ip())
            .unwrap_or(false)
    }

    fn is_local_request(&self, svc: &HttpService) -> bool {
        let h = svc
            .host()
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if h.eq_ignore_ascii_case("opensuite") || h.eq_ignore_ascii_case("opensuite.proxy") {
            return true;
        }
        let lp = self.listener_port();
        lp > 0
            && svc.port() == lp
            && (h.eq_ignore_ascii_case("localhost")
                || h == "127.0.0.1"
                || h == "0.0.0.0"
                || h == "::1")
    }

    fn serve_show(&self, out: &mut dyn Write, path: &str) -> io::Result<()> {
        let mut token = &path["/show/".len()..];
        if let Some(slash) = token.find('/') {
            token = &token[..slash];
        }
        let staged = {
            let map = self.server.show_by_token.lock().unwrap();
            map.get(token).map(|s| (s.url.clone(), s.bytes.clone()))
        };
        let Some((url, staged_bytes)) = staged else {
            let b = latin1_bytes(Some(
                "<html><body><h2>Open Suite</h2><p>This response is no longer staged for viewing.</p></body></html>",
            ));
            out.write_all(&latin1_bytes(Some(&format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            ))))?;
            out.write_all(&b)?;
            out.flush()?;
            return Ok(());
        };
        let Some(url) = url else {
            out.write_all(&staged_bytes)?;
            out.flush()?;
            return Ok(());
        };
        self.server
            .pending_show_by_url
            .lock()
            .unwrap()
            .insert(url.clone(), staged_bytes);
        self.server
            .has_pending_show_by_url
            .store(true, Ordering::Release);
        let head = format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            url
        );
        out.write_all(&latin1_bytes(Some(&head)))?;
        out.flush()?;
        Ok(())
    }

    fn serve_certificate(&self, out: &mut dyn Write, path: &str) -> io::Result<()> {
        if path.starts_with("/cert/der") || path.starts_with("/cert/download") {
            let der = self.server.ca.ca_certificate_der()?;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=\"opensuite-ca.der\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                der.len()
            );
            out.write_all(&latin1_bytes(Some(&head)))?;
            out.write_all(&der)?;
        } else if path.starts_with("/cert/bundle.pem") {
            let bundle = self.server.ca.ca_bundle_pem()?;
            let b = bundle.as_bytes();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nContent-Disposition: attachment; filename=\"rust-suite-ca-bundle.pem\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            );
            out.write_all(&latin1_bytes(Some(&head)))?;
            out.write_all(b)?;
        } else if path.starts_with("/cert/pem") {
            let pem = self.server.ca.ca_certificate_pem()?;
            let b = pem.as_bytes();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nContent-Disposition: attachment; filename=\"rust-suite-ca.pem\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            );
            out.write_all(&latin1_bytes(Some(&head)))?;
            out.write_all(b)?;
        } else if path.starts_with("/cert/spki") {
            let spki = self.server.ca.spki_fingerprint()?;
            let b = spki.as_bytes();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            );
            out.write_all(&latin1_bytes(Some(&head)))?;
            out.write_all(b)?;
        } else {
            let pem = self.server.ca.ca_certificate_pem()?;
            let body = StartPage::html(self.cfg.port, &pem);
            let b = latin1_bytes(Some(&body));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            );
            out.write_all(&latin1_bytes(Some(&head)))?;
            out.write_all(&b)?;
        }
        out.flush()?;
        Ok(())
    }

    fn write_error(&self, out: &mut dyn Write, message: &str) {
        if self.server.suppress_errors.load(Ordering::SeqCst) {
            return;
        }
        let body = format!(
            "<html><body><h2>Open Suite proxy error</h2><p>{}</p></body></html>",
            message.replace('<', "&lt;")
        );
        let b = latin1_bytes(Some(&body));
        let _ = out.write_all(&latin1_bytes(Some(&format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b.len()
        ))));
        let _ = out.write_all(&b);
        let _ = out.flush();
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicU64;

    static PS_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn start_test_proxy() -> (Arc<ProxyServer>, u16, std::path::PathBuf) {
        std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
        let seq = PS_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let ca_dir = std::env::temp_dir().join(format!(
            "opensuite-ps-unit-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&ca_dir);
        fs::create_dir_all(&ca_dir).unwrap();
        let port = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let ctx = SuiteContext::new();
        let server = ProxyServer::new(ctx, &ca_dir).unwrap();
        server.listeners().lock().unwrap()[0].lock().unwrap().port = i32::from(port);
        server.start_all();
        (server, port, ca_dir)
    }

    #[test]
    fn tun_endpoint_requires_a_live_local_listener() {
        let (server, port, ca_dir) = start_test_proxy();
        assert_eq!(server.tun_listener_endpoint(), Some(SocketAddr::from(([127, 0, 0, 1], port))));
        server.stop_all();
        assert_eq!(server.tun_listener_endpoint(), None);
        // A configured listener with a running flag alone is insufficient.
        server.listeners().lock().unwrap()[0].lock().unwrap().running = true;
        assert_eq!(server.tun_listener_endpoint(), None);
        let _ = fs::remove_dir_all(&ca_dir);
    }

    #[test]
    fn parse_host_header_rejects_out_of_range_and_handles_ipv6() {
        assert!(ProxyServer::parse_host_header("localhost:73616", false).is_none());
        assert!(ProxyServer::parse_host_header("localhost:0", false).is_none());
        assert!(ProxyServer::parse_host_header("localhost:-1", false).is_none());
        assert!(ProxyServer::parse_host_header("[::1]:73616", false).is_none());
        assert!(ProxyServer::parse_host_header("", false).is_none());

        let v6_with_port = ProxyServer::parse_host_header("[::1]:8443", true).unwrap();
        assert_eq!(v6_with_port.host(), "[::1]");
        assert_eq!(v6_with_port.port(), 8443);

        let v6_bare = ProxyServer::parse_host_header("::1", false).unwrap();
        assert_eq!(v6_bare.host(), "::1");
        assert_eq!(v6_bare.port(), 80);
    }

    #[test]
    fn plain_http_rejects_port_wrap_and_self_loop_dos() {
        let (server, port, ca_dir) = start_test_proxy();
        let wrapped_port = i32::from(port) + 65536;

        // 1. Port wrap attack: Host: 127.0.0.1:(port + 65536) must be rejected immediately.
        {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{wrapped_port}\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = c.read_to_string(&mut resp);
            assert!(
                resp.contains("502") || resp.contains("400"),
                "wrapped port must fail cleanly without recursing: {resp:?}"
            );
        }

        // 2. Uppercase LOCALHOST at listener port must be caught locally (no recursion).
        {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET http://LOCALHOST:{port}/cert/pem HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = c.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 200") && resp.contains("BEGIN CERTIFICATE"),
                "LOCALHOST must serve local cert without self-looping: {resp:?}"
            );
        }

        // 3. 127.0.0.2 / ::ffff:127.0.0.1 at listener port must be rejected with 400 Bad Request.
        {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET http://[::ffff:127.0.0.1]:{port}/ HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:{port}\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = c.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "ipv4-mapped loopback self-loop must return 400: {resp:?}"
            );
        }

        server.stop_all();
        let _ = fs::remove_dir_all(&ca_dir);
    }

    #[test]
    fn tun_handoff_delivers_server_speaks_first_banner_without_deadlock_and_rejects_malformed_lines() {
        let (server, port, ca_dir) = start_test_proxy();
        let token = "unit-tun-tok-42";
        server.set_tun_handoff_token(Some(token.to_string()));

        // Server-speaks-first mock (e.g., SMTP/MySQL/SSH banner).
        let banner_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let banner_port = banner_srv.local_addr().unwrap().port();
        let srv_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = banner_srv.accept() {
                let _ = s.write_all(b"220 banner.test ESMTP\r\n");
                let _ = s.flush();
                let mut buf = [0u8; 64];
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = s.read(&mut buf);
            }
        });

        // 1. Valid RS-TUN/1 to server-speaks-first server must deliver banner quickly (no 120s stall).
        {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let header = format!("RS-TUN/1 {token} 127.0.0.1 {banner_port} 100 -\r\n");
            c.write_all(header.as_bytes()).unwrap();
            c.flush().unwrap();
            let started = Instant::now();
            let mut got = [0u8; 64];
            let n = c.read(&mut got).unwrap();
            let elapsed = started.elapsed();
            assert_eq!(&got[..n], b"220 banner.test ESMTP\r\n");
            assert!(
                elapsed < Duration::from_secs(1),
                "server-speaks-first over RS-TUN/1 stalled for {:?}",
                elapsed
            );
        }

        // 2. Injected extra space-separated tokens / control chars in RS-TUN/1 must be dropped.
        for bad_header in [
            format!("RS-TUN/1 {token} evil.com 80 0 - extra\r\n"),
            format!("RS-TUN/1 {token} 127.0.0.1\t{banner_port} 0 -\r\n"),
            format!("RS-TUN/1 {token} bad/host {banner_port} 0 -\r\n"),
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            c.write_all(bad_header.as_bytes()).unwrap();
            let mut buf = [0u8; 32];
            let n = c.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "malformed RS-TUN/1 header must be rejected: {bad_header:?}");
        }

        let _ = srv_thread.join();
        server.stop_all();
        let _ = fs::remove_dir_all(&ca_dir);
    }

    #[test]
    fn format_bind_addr_brackets_bare_ipv6_hosts() {
        assert_eq!(
            ProxyServer::format_bind_addr(Bind::Specific, "::1", 8080),
            "[::1]:8080"
        );
        assert_eq!(
            ProxyServer::format_bind_addr(Bind::Specific, "[::1]", 8080),
            "[::1]:8080"
        );
        assert_eq!(
            ProxyServer::format_bind_addr(Bind::Specific, "::", 8080),
            "[::]:8080"
        );
        assert_eq!(
            ProxyServer::format_bind_addr(Bind::Loopback, "127.0.0.1", 8080),
            "127.0.0.1:8080"
        );
        assert_eq!(
            ProxyServer::format_bind_addr(Bind::All, "0.0.0.0", 8080),
            "0.0.0.0:8080"
        );
    }

    #[test]
    fn force_tls_upgrades_plain_http_request_to_https_upstream() {
        std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
        let seq = PS_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let ca_dir = std::env::temp_dir().join(format!(
            "opensuite-ps-forcetls-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&ca_dir);
        fs::create_dir_all(&ca_dir).unwrap();

        let port = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let ctx = SuiteContext::new();
        let server = ProxyServer::new(ctx, &ca_dir).unwrap();
        let tls_cfg = server.ca().context_for_host("127.0.0.1").unwrap();

        // Upstream HTTPS server on ephemeral port
        let up = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up.local_addr().unwrap().port();
        let up_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = up.accept() {
                let mut conn = ServerConnection::new(tls_cfg).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut s);
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf);
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nTLS-OK",
                );
                let _ = tls.flush();
            }
        });

        {
            let ls = server.listeners().lock().unwrap();
            let mut g = ls[0].lock().unwrap();
            g.port = i32::from(port);
            g.force_tls = true;
        }
        server.start_all();

        // Client sends plain HTTP; listener with force_tls=true must speak TLS upstream.
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{up_port}/check HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);

        let _ = up_thread.join();
        server.stop_all();
        let _ = fs::remove_dir_all(&ca_dir);

        assert!(
            resp.contains("TLS-OK"),
            "force_tls listener must connect upstream via TLS: {resp:?}"
        );
    }

    #[test]
    fn is_desktop_browser_process_matches_browsers_only() {
        for browser in [
            "Google Chrome",
            "Google Chrome Helper",
            "Google Chrome Helper (Networking)",
            "Chromium",
            "Brave Browser",
            "Microsoft Edge",
            "Arc",
            "Safari",
            "com.apple.WebKit.Networking",
            "firefox",
            "Opera",
            "Vivaldi",
            "Zen",
            "HeadlessChrome",
            "chrome",
        ] {
            assert!(
                is_desktop_browser_process(browser),
                "expected browser process match for {browser:?}"
            );
        }
        for non_browser in [
            "",
            "GitHub",
            "GitHub Desktop",
            "curl",
            "Slack",
            "Android · com.example.app",
            "arcgis",
            "chromedriver",
        ] {
            assert!(
                !is_desktop_browser_process(non_browser),
                "did not expect browser process match for {non_browser:?}"
            );
        }
    }

    #[test]
    fn process_auto_passthrough_is_isolated_per_process() {
        std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
        let seq = PS_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let ca_dir = std::env::temp_dir().join(format!(
            "opensuite-ps-procpt-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&ca_dir);
        fs::create_dir_all(&ca_dir).unwrap();
        let ctx = SuiteContext::new_isolated();
        let server = ProxyServer::new(ctx, &ca_dir).unwrap();

        assert!(server.add_process_auto_passthrough("GitHub", "github.com"));
        assert!(!server.add_process_auto_passthrough("github", "GITHUB.COM"));
        assert!(server.is_process_auto_passthrough(Some("GitHub"), "github.com"));
        assert!(!server.is_process_auto_passthrough(Some("Google Chrome"), "github.com"));
        assert!(!server.is_process_auto_passthrough(Some("curl"), "github.com"));
        assert!(!server.is_process_auto_passthrough(None, "github.com"));

        assert_eq!(
            server.auto_tls_passthrough_entries(),
            vec![("github".to_string(), "github.com".to_string())]
        );
        server.clear_auto_tls_passthrough();
        assert!(!server.is_process_auto_passthrough(Some("GitHub"), "github.com"));
        assert!(server.auto_tls_passthrough_entries().is_empty());

        let _ = fs::remove_dir_all(&ca_dir);
    }

    #[test]
    fn os_ca_untrusted_prevents_global_auto_add_even_when_enabled() {
        std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
        let seq = PS_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let ca_dir = std::env::temp_dir().join(format!(
            "opensuite-ps-untrusted-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&ca_dir);
        fs::create_dir_all(&ca_dir).unwrap();

        let port = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let ctx = SuiteContext::new_isolated();
        ctx.settings().set(TlsPassThrough::AUTO_ADD_KEY, "true");
        let server = ProxyServer::new(ctx.clone(), &ca_dir).unwrap();
        server.set_os_ca_trusted(false);
        assert!(!server.os_ca_trusted());

        {
            let ls = server.listeners().lock().unwrap();
            let mut g = ls[0].lock().unwrap();
            g.port = i32::from(port);
        }
        server.start_all();

        // Send a CONNECT + ClientHello followed by a TLS fatal alert (bad_certificate / unknown_ca)
        {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(
                b"CONNECT untrusted-check.example:443 HTTP/1.1\r\nHost: untrusted-check.example:443\r\n\r\n",
            )
            .unwrap();
            let mut hdr = [0u8; 128];
            let _ = c.read(&mut hdr);
            let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
            cfg.enable_sni = true;
            let server_name =
                rustls::pki_types::ServerName::try_from("untrusted-check.example").unwrap();
            let mut client_conn = rustls::ClientConnection::new(Arc::new(cfg), server_name).unwrap();
            let _ = (|| -> io::Result<()> {
                while client_conn.is_handshaking() {
                    client_conn.complete_io(&mut c)?;
                }
                Ok(())
            })();
        }

        thread::sleep(Duration::from_millis(120));
        let pt = TlsPassThrough::entries(&ctx.settings());
        assert!(
            !pt.iter().any(|h| h == "untrusted-check.example"),
            "global auto-add must not poison host when os_ca_trusted is false: {pt:?}"
        );
        assert!(
            server.auto_tls_passthrough_entries().is_empty(),
            "per-process auto-add must not trigger when os_ca_trusted is false"
        );
        assert!(
            ctx.alerts().iter().any(|a| {
                let m = a.message.to_ascii_lowercase();
                m.contains("trust the rust suite ca") || m.contains("rejected rust suite certificate")
            }),
            "expected alert explaining OS CA trust rejection, got {:?}",
            ctx.alerts().iter().map(|a| &a.message).collect::<Vec<_>>()
        );

        server.stop_all();
        let _ = fs::remove_dir_all(&ca_dir);
    }

    #[test]
    fn typed_certificate_unknown_alert_notifies_observer_even_when_autoadd_disabled() {
        std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
        let seq = PS_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let ca_dir = std::env::temp_dir().join(format!(
            "opensuite-ps-alert46-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&ca_dir);
        fs::create_dir_all(&ca_dir).unwrap();

        struct CaptureObserver(Mutex<Vec<ClientTlsRejection>>);
        impl Observer for CaptureObserver {
            fn exchange_logged(&self, _entry: &LogEntry) {}
            fn status_changed(&self, _text: &str) {}
            fn client_tls_rejected(&self, event: &ClientTlsRejection) {
                self.0.lock().unwrap().push(event.clone());
            }
        }

        let port = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let ctx = SuiteContext::new_isolated();
        ctx.settings().set(TlsPassThrough::AUTO_ADD_KEY, "false");
        let server = ProxyServer::new(ctx.clone(), &ca_dir).unwrap();
        server.set_os_ca_trusted(true);
        let obs = Arc::new(CaptureObserver(Mutex::new(Vec::new())));
        server.set_observer(Some(obs.clone()));

        {
            let ls = server.listeners().lock().unwrap();
            let mut g = ls[0].lock().unwrap();
            g.port = i32::from(port);
        }
        server.start_all();

        {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(
                b"CONNECT alert46-check.example:443 HTTP/1.1\r\nHost: alert46-check.example:443\r\n\r\n",
            )
            .unwrap();
            let mut hdr = [0u8; 128];
            let _ = c.read(&mut hdr);
            let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
            cfg.enable_sni = true;
            let server_name =
                rustls::pki_types::ServerName::try_from("alert46-check.example").unwrap();
            let mut client_conn = rustls::ClientConnection::new(Arc::new(cfg), server_name).unwrap();
            let _ = (|| -> io::Result<()> {
                while client_conn.is_handshaking() {
                    client_conn.complete_io(&mut c)?;
                }
                Ok(())
            })();
        }

        thread::sleep(Duration::from_millis(120));
        let events = obs.0.lock().unwrap();
        assert!(
            events.iter().any(|e| {
                e.host == "alert46-check.example"
                    && e.ca_trusted_in_os
                    && e.leaf_sha256.is_some()
                    && e.alert.is_some()
            }),
            "expected typed ClientTlsRejection telemetry even with auto_add=false, got {:?}",
            *events
        );
        assert!(TlsPassThrough::entries(&ctx.settings()).is_empty());

        server.stop_all();
        let _ = fs::remove_dir_all(&ca_dir);
    }
}
