//! Sends a request exactly as given and reads the response.
//!
//! Deliberately byte-exact: no header reordering, no silent Content-Length
//! correction, no normalisation. Callers that want those must ask.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use url::Url;

use super::bytes;
use super::debug;
use super::extension_hooks::TrafficHandler;
use super::http_message::HttpMessage;
use super::http_mode::HttpMode;
use super::http_service::HttpService;
use super::network_config as net;
use super::request_writer::RequestWriter;
use super::session_hook::SessionHook;
use super::start_gate::StartGate;
use super::upstream_proxy::{Type as ProxyType, UpstreamProxy};

/// What new options start with; the suite sets these from Settings > Network > Connections > Timeouts.
static DEFAULT_CONNECT_TIMEOUT_MS: AtomicI32 = AtomicI32::new(15000);
static DEFAULT_READ_TIMEOUT_MS: AtomicI32 = AtomicI32::new(30000);

// Note: Java's public static volatile fields are reached through accessors here, so the
// suite can read and set them the way it read and set the field.
pub fn default_connect_timeout_ms() -> i32 {
    DEFAULT_CONNECT_TIMEOUT_MS.load(Ordering::SeqCst)
}

pub fn default_read_timeout_ms() -> i32 {
    DEFAULT_READ_TIMEOUT_MS.load(Ordering::SeqCst)
}

/// Apply the timeouts setting, given in seconds; zero or less means wait without limit.
pub fn set_default_timeouts(connect_seconds: i32, read_seconds: i32) {
    DEFAULT_CONNECT_TIMEOUT_MS.store(
        if connect_seconds <= 0 {
            i32::MAX
        } else {
            connect_seconds.saturating_mul(1000)
        },
        Ordering::SeqCst,
    );
    DEFAULT_READ_TIMEOUT_MS.store(
        if read_seconds <= 0 {
            i32::MAX
        } else {
            read_seconds.saturating_mul(1000)
        },
        Ordering::SeqCst,
    );
}

/// Settings > Network > HTTP > HTTP/1: whether connections are kept and reused unless a tool says otherwise.
static DEFAULT_KEEP_ALIVE: AtomicBool = AtomicBool::new(false);

// Note: helper of this port; Java had it inline or in a nested member.
pub fn default_keep_alive() -> bool {
    DEFAULT_KEEP_ALIVE.load(Ordering::SeqCst)
}

// Note: helper of this port; Java had it inline or in a nested member.
pub fn set_default_keep_alive(v: bool) {
    DEFAULT_KEEP_ALIVE.store(v, Ordering::SeqCst);
}

/// One send's options.
// Note: Java's `BiPredicate<HttpService,HttpService> redirectFilter`, the `SessionHook`,
// `RequestWriter`, `StartGate` and `Cancel` references are held behind Arc so one template can be
// copied into many sends, as Java's references were shared rather than cloned.
#[derive(Clone)]
pub struct Options {
    pub connect_timeout_ms: i32,
    pub read_timeout_ms: i32,
    pub update_content_length: bool,
    pub unpack_gzip: bool,
    pub follow_redirects: bool,
    pub max_redirects: i32,
    /// Reuse an idle HTTP/1 connection to the same server when one is open.
    pub keep_alive: bool,
    /// Whether a redirect from the first service to the second is followed; None follows all.
    pub redirect_filter: Option<Arc<dyn Fn(&HttpService, &HttpService) -> bool + Send + Sync>>,
    /// Carry cookies a redirect sets into the request that follows it.
    pub cookies_in_redirects: bool,
    /// Keep the chosen protocol when a redirect leads to another host; otherwise HTTP/1 is used there.
    pub mode_across_hosts: bool,
    /// One HTTP/2 client shared between sends, so its connections are reused.
    pub h2_reuse: bool,
    /// Leave the Connection header out of an HTTP/2 request.
    pub h2_strip_connection: bool,
    /// How long a streaming response is read for, in milliseconds; 0 reads until it ends, -1 uses the read timeout.
    pub stream_timeout_ms: i32,
    /// Optional session-handling hook; None disables session handling for this send.
    // Note: Options crosses RaceRunner worker threads, so session hooks must be thread-safe.
    pub session: Option<Arc<dyn SessionHook + Send + Sync>>,
    /// Which tool is sending, so session rules scoped to a tool can match.
    pub session_tool: String,
    /// Protocol to use. HTTP/1.x is the raw byte-exact default.
    pub mode: HttpMode,
    /// Optional upstream override (e.g. the ZAP engine for live passive scanning);
    /// falls back to a direct connection if it cannot be reached.
    pub upstream: Option<UpstreamProxy>,
    /// How an HTTP/1 request is written to the connection; None writes it all at once.
    pub writer: Option<Arc<dyn RequestWriter + Send + Sync>>,
    /// Awaited once before the send begins, in any protocol; None does not wait.
    pub gate: Option<Arc<dyn StartGate + Send + Sync>>,
    /// Lets the caller end this send from another thread; None for a send that cannot be cancelled.
    pub cancel: Option<Arc<Cancel>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            connect_timeout_ms: default_connect_timeout_ms(),
            read_timeout_ms: default_read_timeout_ms(),
            update_content_length: false,
            unpack_gzip: true,
            follow_redirects: false,
            max_redirects: 5,
            keep_alive: default_keep_alive(),
            redirect_filter: None,
            cookies_in_redirects: false,
            mode_across_hosts: true,
            h2_reuse: true,
            h2_strip_connection: true,
            stream_timeout_ms: -1,
            session: None,
            session_tool: String::new(),
            mode: HttpMode::Http1,
            upstream: None,
            writer: None,
            gate: None,
            cancel: None,
        }
    }
}

impl Options {
    /// An independent copy, so one template can serve many sends.
    pub fn copy(&self) -> Options {
        self.clone()
    }
}

/// Ends one send: closing the socket it is using is what unblocks a read that is waiting.
// Note: Java's Socket field carries a close(); the same connection is held as a second handle
// and shut down, which unblocks a read waiting on it in the same way.
#[derive(Default)]
pub struct Cancel {
    cancelled: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
}

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let socket = self.socket.lock().unwrap();
        if let Some(s) = socket.as_ref() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    fn use_socket(&self, s: &TcpStream) {
        if let Ok(handle) = s.try_clone() {
            *self.socket.lock().unwrap() = Some(handle);
        }
        if self.cancelled() {
            if let Some(s) = self.socket.lock().unwrap().as_ref() {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

/// What one send produced.
#[derive(Default)]
pub struct Result {
    pub response: Option<HttpMessage>,
    pub remote_ip: String,
    pub millis: i64,
    /// When the request was written, in epoch milliseconds; 0 when it never was.
    pub sent_at: i64,
    /// Milliseconds from the request being written to the first byte of the response; -1 when not measured.
    pub first_byte_millis: i64,
    pub error: String,
    /// Something the user should be told about how the request was sent; empty when there is nothing.
    pub note: String,
    pub redirects_followed: i32,
    /// A 100 Continue the server sent before the response, when it is kept rather than removed.
    pub interim: Option<Vec<u8>>,
    pub final_service: Option<HttpService>,
    pub final_request: Option<HttpMessage>,
}

impl Result {
    pub fn new() -> Self {
        Result {
            first_byte_millis: -1,
            ..Default::default()
        }
    }

    pub fn ok(&self) -> bool {
        self.error.is_empty() && self.response.is_some()
    }
}

/// Resolves an optional upstream proxy per destination; None routes direct.
pub trait ProxyProvider {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn proxy_for(&self, svc: &HttpService) -> Option<UpstreamProxy>;
}

static PROXY_PROVIDER: OnceLock<Mutex<Option<Arc<dyn ProxyProvider + Send + Sync>>>> =
    OnceLock::new();

// Note: helper of this port; Java had it inline or in a nested member.
fn proxy_provider() -> Option<Arc<dyn ProxyProvider + Send + Sync>> {
    PROXY_PROVIDER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap()
        .clone()
}

pub fn set_proxy_provider(p: Option<Arc<dyn ProxyProvider + Send + Sync>>) {
    *PROXY_PROVIDER.get_or_init(|| Mutex::new(None)).lock().unwrap() = p;
}

/// Decides whether a request may be sent at all; a reason refuses it, None lets it go.
pub trait Gate {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn refuse(&self, svc: &HttpService, request: &HttpMessage) -> Option<String>;
}

static GATE: OnceLock<Mutex<Option<Arc<dyn Gate + Send + Sync>>>> = OnceLock::new();

// Note: helper of this port; Java had it inline or in a nested member.
fn gate() -> Option<Arc<dyn Gate + Send + Sync>> {
    GATE.get_or_init(|| Mutex::new(None)).lock().unwrap().clone()
}

pub fn set_gate(g: Option<Arc<dyn Gate + Send + Sync>>) {
    *GATE.get_or_init(|| Mutex::new(None)).lock().unwrap() = g;
}

/// The reason the installed gate refuses this request, or None when it may go.
pub fn refused_reason(svc: &HttpService, request: &HttpMessage) -> Option<String> {
    match gate() {
        None => None,
        Some(g) => g.refuse(svc, request),
    }
}

// Note: helper of this port; Java had it inline or in a nested member.
fn traffic() -> &'static Mutex<Vec<Arc<dyn TrafficHandler>>> {
    static TRAFFIC: OnceLock<Mutex<Vec<Arc<dyn TrafficHandler>>>> = OnceLock::new();
    TRAFFIC.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn add_traffic_handler(h: Arc<dyn TrafficHandler>) {
    traffic().lock().unwrap().push(h);
}

pub fn remove_traffic_handler(h: &Arc<dyn TrafficHandler>) {
    traffic().lock().unwrap().retain(|t| !Arc::ptr_eq(t, h));
}

/// The request after every handler has had it; each is given a copy, and None from one keeps what it was given.
pub fn handled_request(tool: &str, svc: &HttpService, request: &HttpMessage) -> HttpMessage {
    let handlers = traffic().lock().unwrap().clone();
    let mut request = request.copy();
    for h in handlers {
        let m = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.request(tool, svc, &request.copy())
        }));
        match m {
            Ok(Some(next)) => request = next,
            Ok(None) => {}
            // Note: Java catches RuntimeException and StackOverflowError here; a panic is the
            // same failure of an extension's own code, and the request goes as it was.
            Err(_) => debug::error(
                "a traffic handler failed on a request; sent as it was",
                None,
            ),
        }
    }
    request
}

/// The response after every handler has had it, as [`handled_request`].
pub fn handled_response(
    tool: &str,
    svc: &HttpService,
    request: Option<&HttpMessage>,
    response: &HttpMessage,
) -> HttpMessage {
    let handlers = traffic().lock().unwrap().clone();
    let mut response = response.copy();
    // Note: Java gives a handler a null request when there was none; the trait's parameter is
    // not nullable, so an empty message stands in for that null.
    let request_for_handler = request
        .map(|r| r.copy())
        .unwrap_or_else(|| HttpMessage::new(Vec::new()));
    for h in handlers {
        let m = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.response(tool, svc, &request_for_handler.copy(), &response.copy())
        }));
        match m {
            Ok(Some(next)) => response = next,
            Ok(None) => {}
            Err(_) => debug::error(
                "a traffic handler failed on a response; kept as it was",
                None,
            ),
        }
    }
    response
}

/// The client. Java keeps this state in statics; the methods are the send path.
#[derive(Default)]
pub struct HttpClient;

impl HttpClient {
    /// Send, following redirects per the options, and additionally consult the
    /// session hook: cookies are applied before the send and learned from the
    /// response, and a rule may re-authenticate and ask for one resend.
    pub fn send(&self, svc: &HttpService, request: &HttpMessage, opt: &Options) -> Result {
        if let Some(refused) = refused_reason(svc, request) {
            let mut dropped = Result::new();
            dropped.error = refused;
            return dropped;
        }
        if let Some(g) = &opt.gate {
            if g.r#await().is_err() {
                let mut cancelled = Result::new();
                cancelled.error = "cancelled before it was sent".to_string();
                return cancelled;
            }
        }
        let mut r = None;
        for attempt in 0..=1 {
            let mut start = request.copy();
            if opt.session.is_some() {
                let session = opt.session.as_ref().unwrap();
                // Note: a broken session rule must not be silent; Java catches Exception and
                // StackOverflowError and lets the request go out unchanged.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    session.before_send(
                        Some(opt.session_tool.as_str()),
                        Some(svc),
                        Some(&mut start),
                    )
                }));
                if outcome.is_err() {
                    debug::error(
                        &format!(
                            "session rule {} beforeSend failed; sending the request without session handling",
                            opt.session_tool
                        ),
                        None,
                    );
                }
            }
            if !traffic().lock().unwrap().is_empty() {
                start = handled_request(&opt.session_tool, svc, &start);
            }
            let mut one = self.send_following_redirects(svc, &start, opt);
            if !traffic().lock().unwrap().is_empty() && one.ok() {
                if let Some(response) = one.response.as_ref() {
                    let used_svc = one
                        .final_service
                        .as_ref()
                        .map(|s| HttpService::new(s.host().to_string(), s.port(), s.secure()))
                        .unwrap_or_else(|| {
                            HttpService::new(svc.host().to_string(), svc.port(), svc.secure())
                        });
                    let used_req = one.final_request.as_ref().unwrap_or(&start);
                    let replaced = handled_response(
                        &opt.session_tool,
                        &used_svc,
                        Some(used_req),
                        response,
                    );
                    one.response = Some(replaced);
                }
            }
            r = Some(one);
            let session = match (&opt.session, r.as_ref()) {
                (Some(session), Some(one)) if one.ok() => session,
                _ => break,
            };
            let current = r.as_ref().unwrap();
            let retry = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                session.after_response(
                    Some(opt.session_tool.as_str()),
                    current.final_service.as_ref(),
                    current.final_request.as_ref(),
                    current.response.as_ref(),
                )
            }));
            let retry = match retry {
                Ok(v) => v,
                Err(_) => {
                    debug::error(
                        &format!(
                            "session rule {} afterResponse failed; not retrying",
                            opt.session_tool
                        ),
                        None,
                    );
                    false
                }
            };
            if !retry || attempt >= 1 {
                break;
            }
        }
        r.unwrap_or_default()
    }

    fn send_following_redirects(
        &self,
        svc: &HttpService,
        request: &HttpMessage,
        opt: &Options,
    ) -> Result {
        let mut r = Result::new();
        let mut cur = svc.clone();
        let mut req = request.copy();
        let start = Instant::now();

        let mut mode = opt.mode;
        let mut hop = 0;
        loop {
            if opt.update_content_length && req.is_request() && !req.body().is_empty() {
                req.update_content_length();
            }
            let mut one = self.send_once(&cur, &req, opt, Some(mode));
            // Settings > Network > Connections > Platform authentication: a 401 is answered with the host's credentials.
            if one.ok() && one.response.as_ref().map(|r| r.status_code()) == Some(401) {
                let mut kept = Options::default();
                copy_options(opt, &mut kept);
                kept.keep_alive = true; // an NTLM handshake lives on one connection
                kept.mode = HttpMode::Http1;
                let target = cur.clone();
                let target_ref = &target;
                let kept_ref = &kept;
                let mut sender = |m: &HttpMessage| -> Result {
                    self.send_once(target_ref, m, kept_ref, Some(HttpMode::Http1))
                };
                one = super::platform_auth::PlatformAuth::answer(
                    &cur,
                    &req,
                    one,
                    &mut sender,
                );
            }
            r.remote_ip = one.remote_ip.clone();
            r.sent_at = one.sent_at;
            r.first_byte_millis = one.first_byte_millis;
            r.error = one.error.clone();
            if !one.note.is_empty() {
                r.note = one.note.clone();
            }
            r.response = one.response.as_ref().map(|x| x.copy());
            if one.interim.is_some() {
                r.interim = one.interim.clone();
            }
            r.final_service = Some(HttpService::new(cur.host().to_string(), cur.port(), cur.secure()));
            r.final_request = Some(req.copy());
            if !one.ok() {
                break;
            }

            if !opt.follow_redirects || hop >= opt.max_redirects {
                break;
            }
            let response = one.response.as_ref().unwrap().copy();
            let sc = response.status_code();
            // Settings > Network > HTTP > Allowed redirect types.
            let loc = net::redirect_target(Some(&response));
            let Some(loc) = loc else { break };
            if loc.trim().is_empty() {
                break;
            }
            let status3xx = (300..=399).contains(&sc);

            let next = {
                let base = match Url::parse(&format!("{}{}", cur.url(), req.path())) {
                    Ok(b) => b,
                    Err(_) => break,
                };
                match super::urls::Urls::resolve(&base, loc.trim()) {
                    Ok(n) => n,
                    Err(_) => break,
                }
            };
            let sec = next.scheme().eq_ignore_ascii_case("https");
            let port = next
                .port()
                .map(|p| p as i32)
                .unwrap_or(if sec { 443 } else { 80 });
            let Some(host) = next.host_str() else { break };
            let mut to = HttpService::new(host.to_string(), port, sec);
            if let Some(filter) = &opt.redirect_filter {
                if !filter(&cur, &to) {
                    break;
                }
            }
            if !opt.mode_across_hosts && !to.host().eq_ignore_ascii_case(cur.host()) {
                mode = HttpMode::Http1;
            }
            // A redirect that leaves the host, the port or the scheme leads somewhere the request's
            // credentials were never meant for: they are not sent there, and neither are cookies,
            // the request's own or ones the redirecting host has just set.
            let elsewhere = !Self::same_origin(&cur, &to);
            let carried = if opt.cookies_in_redirects && !elsewhere {
                let cookies = merge_cookies(req.header("Cookie").as_deref(), &response);
                if cookies.is_empty() {
                    None
                } else {
                    Some(cookies)
                }
            } else {
                None
            };
            if !elsewhere {
                to.original_ip = cur.original_ip;
            }
            cur = to;
            let mut target = match next.path() {
                "" => "/".to_string(),
                p => p.to_string(),
            };
            if let Some(q) = next.query() {
                target.push('?');
                target.push_str(q);
            }
            let mut nr = req.copy();
            if sc == 303
                || ((sc == 301 || sc == 302 || !status3xx)
                    && !nr.method().eq_ignore_ascii_case("GET"))
            {
                nr.set_method("GET");
                nr.set_body(&[]);
                nr.remove_header("Content-Length");
                nr.remove_header("Content-Type");
            }
            nr.set_request_target(&target);
            nr.set_header(
                "Host",
                &if cur.default_port() {
                    cur.host().to_string()
                } else {
                    format!("{}:{}", cur.host(), cur.port())
                },
            );
            if elsewhere {
                for h in CREDENTIAL_HEADERS {
                    nr.remove_header(h);
                }
            }
            if let Some(carried) = carried {
                nr.set_header("Cookie", &carried);
            }
            req = nr;
            r.redirects_followed += 1;
            hop += 1;
        }
        r.millis = start.elapsed().as_millis() as i64;
        r
    }

    /// A request whose header lines end in a bare line feed, rewritten to end
    /// in carriage return and line feed. The body is left as it is.
    pub fn normalise_line_endings(raw: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(raw.len() + 16);
        let mut i = 0;
        let mut line_start = 0;
        while i < raw.len() {
            let b = raw[i];
            if b != 10 {
                out.push(b);
                i += 1;
                continue;
            }
            let had_cr = i > 0 && raw[i - 1] == 13;
            if !had_cr {
                out.push(13);
            }
            out.push(10);
            let len = i as i64 - line_start as i64 - if had_cr { 1 } else { 0 };
            line_start = i + 1;
            i += 1;
            if len == 0 {
                break; // the blank line: the body follows untouched
            }
        }
        if i < raw.len() {
            out.extend_from_slice(&raw[i..]);
        }
        out
    }

    /// Whether two services are the same host, port and scheme.
    // Note: package-private in Java; pub so the integration tests outside the crate can use it.
    pub fn same_origin(a: &HttpService, b: &HttpService) -> bool {
        a.host().eq_ignore_ascii_case(b.host()) && a.port() == b.port() && a.secure() == b.secure()
    }

    /// Whether the user's network settings send this host's traffic somewhere other than straight to
    /// its own address: an upstream proxy, the SOCKS proxy, or a DNS override. Only the HTTP/1 path
    /// applies those, so such a host is not spoken to over HTTP/2.
    pub fn rerouted(svc: &HttpService) -> bool {
        if let Some(p) = proxy_provider() {
            if p.proxy_for(svc).is_some() {
                return true;
            }
        }
        net::socks_for(svc.host()).is_some() || net::overridden(svc.host())
    }

    fn idle_key(svc: &HttpService, opt: &Options) -> String {
        format!(
            "{}:{}:{}:{:?}{}",
            svc.host().to_ascii_lowercase(),
            svc.port(),
            svc.secure(),
            svc.original_ip,
            match &opt.upstream {
                None => String::new(),
                Some(u) => format!(
                    "@{}:{}",
                    u.host.clone().unwrap_or_default(),
                    u.port
                ),
            }
        )
    }

    /// The header named when the HTTP/2 client refuses a response that carries a connection header, or None.
    pub fn refused_header(error: Option<&str>) -> Option<String> {
        static RE: OnceLock<regex::Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            regex::Regex::new("Prohibited header name '([^']*)'").unwrap()
        });
        let error = error?;
        re.captures(error)
            .and_then(|c| c.get(1).map(|g| g.as_str().to_string()))
    }

    fn safe_to_repeat(request: &HttpMessage) -> bool {
        let m = request.method().to_uppercase();
        m.is_empty() || m == "GET" || m == "HEAD" || m == "OPTIONS" || m == "TRACE"
    }

    /// The Java HTTP/2 client refuses, as malformed, any answer that carries a
    /// header HTTP/2 does not allow (keep-alive, connection, transfer-encoding,
    /// upgrade, proxy-connection), and there is no way to switch that off. Some
    /// servers send one anyway. A request that can safely be repeated is sent
    /// again over HTTP/1.1 and that answer is shown, with a note; any other is
    /// not sent twice, and the error says what happened.
    pub fn over_http1_if_refused(
        &self,
        svc: &HttpService,
        request: &HttpMessage,
        opt: &Options,
        r: Result,
    ) -> Result {
        let Some(header) = Self::refused_header(Some(r.error.as_str())) else {
            return r;
        };
        if Self::safe_to_repeat(request) {
            let mut again = self.send_once(svc, request, opt, Some(HttpMode::Http1));
            if again.ok() {
                again.note = format!(
                    "The server answered over HTTP/2 with a '{header}' header, which HTTP/2 does not allow and the HTTP/2 client refuses. The request was sent again over HTTP/1.1, and that answer is shown."
                );
                return again;
            }
            return r;
        }
        let mut r = r;
        r.error = format!(
            "The server answered over HTTP/2 with a '{header}' header, which HTTP/2 does not allow, and the HTTP/2 client refused the answer. The request did reach the server; it was not sent again because a {} request may change something. To see the answer, send it over HTTP/1.1.",
            request.method()
        );
        r
    }

    fn send_once(
        &self,
        svc: &HttpService,
        request: &HttpMessage,
        opt: &Options,
        mode: Option<HttpMode>,
    ) -> Result {
        // Captured HTTP/1.x needs the socket path which binds the physical interface.
        if svc.original_ip.is_some() && mode != Some(HttpMode::Http1) {
            return self.send_once(svc, request, opt, Some(HttpMode::Http1));
        }
        // The HTTP/2 client connects straight to the host. Where the settings route the host through a proxy
        // or to another address, HTTP/1 is used, so the request goes the way the user set, and the result says so.
        let routed =
            mode.is_some() && mode != Some(HttpMode::Http1) && Self::rerouted(svc);
        if routed {
            let mut via_settings = self.send_once(svc, request, opt, Some(HttpMode::Http1));
            via_settings.note = "Sent as HTTP/1: HTTP/2 is not used through an upstream proxy, the SOCKS proxy or a DNS override.".to_string();
            return via_settings;
        }
        if mode.is_some() && mode != Some(HttpMode::Http1) {
            let r = if mode == Some(opt.mode) {
                super::http2_client::Http2Client::send(svc, request, opt)
            } else {
                let mut other = Options::default();
                copy_options(opt, &mut other);
                other.mode = mode.unwrap();
                super::http2_client::Http2Client::send(svc, request, &other)
            };
            return self.over_http1_if_refused(svc, request, opt, r);
        }
        // A kept connection is tried first; if it has gone stale the request is sent again on a new one.
        let key = Self::idle_key(svc, opt);
        let idle = if opt.keep_alive {
            take_idle_socket(&key)
        } else {
            None
        };
        if let Some(socket) = idle {
            let reused = self.exchange(svc, request, opt, Some(socket), &key);
            if reused.ok() {
                return reused;
            }
        }
        self.exchange(svc, request, opt, None, &key)
    }

    /// One request and its response on `kept` (an idle connection) or, when None, a new connection.
    fn exchange(
        &self,
        svc: &HttpService,
        request: &HttpMessage,
        opt: &Options,
        kept: Option<Socket>,
        key: &str,
    ) -> Result {
        let mut r = Result::new();
        let mut sock = kept;
        let mut keep = false;
        let outcome = (|| -> std::result::Result<(), ConnectError> {
            if sock.is_none() {
                sock = Some(connect(
                    svc,
                    opt.connect_timeout_ms,
                    opt.read_timeout_ms,
                    opt.upstream.clone(),
                    &[],
                )?);
            } else {
                sock.as_ref().unwrap().set_read_timeout(read_timeout(opt.read_timeout_ms));
            }
            let socket = sock.as_mut().unwrap();
            if let Some(cancel) = &opt.cancel {
                cancel.use_socket(socket.tcp());
            }
            if let Ok(peer) = socket.peer_addr() {
                r.remote_ip = peer.ip().to_string();
            }

            let bytes = request.raw().to_vec();
            match &opt.writer {
                None => socket
                    .write_all(&bytes)
                    .map_err(|e| ConnectError::from_io(e))?,
                Some(writer) => {
                    // a held-back last byte must leave as a segment of its own
                    socket.set_nodelay(true).map_err(ConnectError::from_io)?;
                    writer
                        .write(socket, &bytes)
                        .map_err(|e| ConnectError::from_io(e))?;
                }
            }
            socket.flush().map_err(|e| ConnectError::from_io(e))?;
            let sent = now_millis();
            r.sent_at = sent;
            let started = Instant::now();
            let first = Arc::new(AtomicI64::new(-1));

            let mut framed = [false; 2];
            let stream_url = net::streams(svc, &request.path());
            BODY_CUT.with(|c| c.set(false));
            let timeouts = socket.close_handle().map_err(|e| ConnectError::from_io(e))?;
            let mut timed = TimedReader {
                inner: socket,
                started,
                first: Arc::clone(&first),
            };
            let mut raw = read_response(
                &mut timed,
                &request.method(),
                Some(&timeouts),
                opt.stream_timeout_ms,
                Some(&mut framed),
                stream_url,
            )
            .map_err(|e| ConnectError::from_io(e))?;
            // Settings > Network > HTTP > Status 100 response handling: the real response follows the interim one.
            let mut n = 0;
            while n < 5
                && !raw.is_empty()
                && net::understands100()
                && HttpMessage::new(raw.clone()).status_code() == 100
            {
                if !net::removes100() {
                    r.interim = Some(raw.clone());
                }
                raw = read_response(
                    &mut timed,
                    &request.method(),
                    Some(&timeouts),
                    opt.stream_timeout_ms,
                    Some(&mut framed),
                    stream_url,
                )
                .map_err(|e| ConnectError::from_io(e))?;
                n += 1;
            }
            r.first_byte_millis = first.load(Ordering::SeqCst);
            if raw.is_empty() {
                r.error = "empty response".to_string();
                return Ok(());
            }
            let mut resp = HttpMessage::new(raw);
            // A streaming response that is not to be stored keeps its headers only.
            if framed[1] && !net::stores_streams() && !resp.body().is_empty() {
                resp.set_body(&[]);
            }
            // Only a response with its own framing leaves the connection fit for another request.
            keep = opt.keep_alive
                && framed[0]
                && (opt.cancel.is_none() || !opt.cancel.as_ref().unwrap().cancelled())
                && !closes(request)
                && !closes(&resp);
            if opt.unpack_gzip {
                unpack(&mut resp);
            }
            if BODY_CUT.with(|c| c.get()) {
                BODY_CUT.with(|c| c.set(false));
                r.note = format!(
                    "The response body was larger than {} MB; only the first {} MB were kept.",
                    body_limit() >> 20,
                    body_limit() >> 20
                );
            }
            r.response = Some(resp);
            Ok(())
        })();
        match outcome {
            Ok(()) => {}
            Err(e) => r.error = e.message(svc),
        }
        if let Some(socket) = sock {
            if keep {
                store_idle_socket(key.to_string(), socket);
            } else {
                socket.shutdown();
            }
        }
        r
    }

    /// Open a connected socket to a service, with the suite's trust-all TLS and
    /// SNI when secure. Used by the WebSocket relay, which needs a raw persistent
    /// socket rather than the request/response send cycle.
    pub fn open_socket(svc: &HttpService, connect_timeout_ms: i32, read_timeout_ms: i32) -> io::Result<Socket> {
        connect(svc, connect_timeout_ms, read_timeout_ms, None, &[])
            .map_err(|e| io::Error::other(e.message(svc)))
    }

    /// The same, offering ALPN protocols during the TLS handshake (for example `h2`). The
    /// negotiated one is read back from the socket's `alpn_protocol`. An empty list offers none,
    /// which is what "HTTP/2 without ALPN" asks for.
    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn open_socket_with_alpn(
        svc: &HttpService,
        connect_timeout_ms: i32,
        read_timeout_ms: i32,
        alpn: &[&str],
    ) -> io::Result<Socket> {
        connect(svc, connect_timeout_ms, read_timeout_ms, None, alpn)
            .map_err(|e| io::Error::other(e.message(svc)))
    }
}

// Note: helper of this port; Java had it inline or in a nested member.
fn idle_map() -> &'static Mutex<std::collections::HashMap<String, Idle>> {
    static IDLE: OnceLock<Mutex<std::collections::HashMap<String, Idle>>> = OnceLock::new();
    IDLE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// An idle HTTP/1 connection kept for reuse, and when it was put by.
struct Idle {
    socket: Socket,
    since: Instant,
}

const IDLE_MILLIS: u64 = 30_000;
const MAX_IDLE_SOCKETS: usize = 128;

fn prune_idle_map(map: &mut std::collections::HashMap<String, Idle>) -> Vec<Socket> {
    let mut to_close = Vec::new();
    let expired_keys: Vec<String> = map
        .iter()
        .filter_map(|(k, v)| {
            if v.since.elapsed().as_millis() as u64 > IDLE_MILLIS {
                Some(k.clone())
            } else {
                None
            }
        })
        .collect();
    for k in expired_keys {
        if let Some(idle) = map.remove(&k) {
            to_close.push(idle.socket);
        }
    }
    to_close
}

fn take_idle_socket(key: &str) -> Option<Socket> {
    let (found, to_close) = {
        let mut map = idle_map().lock().unwrap();
        let mut to_close = prune_idle_map(&mut map);
        let found = match map.remove(key) {
            Some(idle) if idle.since.elapsed().as_millis() as u64 <= IDLE_MILLIS => {
                Some(idle.socket)
            }
            Some(idle) => {
                to_close.push(idle.socket);
                None
            }
            None => None,
        };
        (found, to_close)
    };
    for sock in to_close {
        sock.shutdown();
    }
    found
}

fn store_idle_socket(key: String, socket: Socket) {
    let to_close = {
        let mut map = idle_map().lock().unwrap();
        let mut to_close = prune_idle_map(&mut map);
        if let Some(old) = map.insert(key, Idle { socket, since: Instant::now() }) {
            to_close.push(old.socket);
        }
        while map.len() > MAX_IDLE_SOCKETS {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, v)| v.since)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    if let Some(evicted) = map.remove(&k) {
                        to_close.push(evicted.socket);
                    }
                }
                None => break,
            }
        }
        to_close
    };
    for sock in to_close {
        sock.shutdown();
    }
}

/// The headers that carry a request's credentials: none of them follows a redirect to another origin.
pub const CREDENTIAL_HEADERS: [&str; 3] =
    ["Authorization", "Proxy-Authorization", "Cookie"];

/// The request's cookies with the ones the response sets laid over them, as a Cookie header value.
pub fn merge_cookies(existing: Option<&str>, response: &HttpMessage) -> String {
    // Note: LinkedHashMap keeps the order the cookies were first seen; this preserves it the
    // same way while allowing a later Set-Cookie to replace an earlier value.
    let mut jar: Vec<(String, String)> = Vec::new();
    let put = |jar: &mut Vec<(String, String)>, k: String, v: String| {
        if let Some(slot) = jar.iter_mut().find(|(n, _)| *n == k) {
            slot.1 = v;
        } else {
            jar.push((k, v));
        }
    };
    if let Some(existing) = existing {
        for pair in existing.split(';') {
            if let Some(eq) = pair.find('=') {
                if eq > 0 {
                    put(
                        &mut jar,
                        pair[..eq].trim().to_string(),
                        pair[eq + 1..].trim().to_string(),
                    );
                }
            }
        }
    }
    for line in response.header_lines() {
        // Note: Java's regionMatches(true, 0, "Set-Cookie:", 0, 11) is the same prefix test.
        let Some(prefix) = line.get(..11) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case("Set-Cookie:") {
            continue;
        }
        let first = line[11..].split(';').next().unwrap_or("");
        if let Some(eq) = first.find('=') {
            if eq > 0 {
                put(
                    &mut jar,
                    first[..eq].trim().to_string(),
                    first[eq + 1..].trim().to_string(),
                );
            }
        }
    }
    let mut sb = String::new();
    for (k, v) in jar {
        if !sb.is_empty() {
            sb.push_str("; ");
        }
        sb.push_str(&k);
        sb.push('=');
        sb.push_str(&v);
    }
    sb
}

fn copy_options(from: &Options, to: &mut Options) {
    to.connect_timeout_ms = from.connect_timeout_ms;
    to.read_timeout_ms = from.read_timeout_ms;
    to.update_content_length = from.update_content_length;
    to.unpack_gzip = from.unpack_gzip;
    to.follow_redirects = from.follow_redirects;
    to.max_redirects = from.max_redirects;
    to.keep_alive = from.keep_alive;
    to.session = from.session.clone();
    to.session_tool = from.session_tool.clone();
    to.mode = from.mode;
    to.upstream = from.upstream.clone();
    to.redirect_filter = from.redirect_filter.clone();
    to.cookies_in_redirects = from.cookies_in_redirects;
    to.mode_across_hosts = from.mode_across_hosts;
    to.h2_reuse = from.h2_reuse;
    to.h2_strip_connection = from.h2_strip_connection;
    to.stream_timeout_ms = from.stream_timeout_ms;
    to.writer = from.writer.clone();
    to.gate = from.gate.clone();
    to.cancel = from.cancel.clone();
}

fn closes(m: &HttpMessage) -> bool {
    let c = m.header("Connection");
    if let Some(c) = &c {
        if c.to_ascii_lowercase().contains("close") {
            return true;
        }
    }
    m.start_line().contains("HTTP/1.0")
        && c.map(|c| !c.to_ascii_lowercase().contains("keep-alive"))
            .unwrap_or(true)
}

// Note: helper of this port; Java had it inline or in a nested member.
fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// Note: helper of this port; Java had it inline or in a nested member.
fn read_timeout(ms: i32) -> Option<Duration> {
    // Note: Java's setSoTimeout(0) waits without a limit, and Integer.MAX_VALUE is the
    // "no limit" value it is given for a zero setting; both map to None here.
    if ms <= 0 || ms == i32::MAX {
        None
    } else {
        Some(Duration::from_millis(ms as u64))
    }
}

// ---- the connection ----

/// Shared ownership of a single OS TCP socket handle (`Arc<TcpStream>`).
///
/// Crucially, on Windows Winsock2, `TcpStream::try_clone()` (`WSADuplicateSocket`) allocates a
/// second `SOCKET` handle whose `SO_RCVTIMEO` state is NOT shared with the original handle — so
/// `TimeoutHandle::set_read_timeout()` on a cloned socket fails to shorten blocking reads on
/// streaming/SSE responses. Sharing one `Arc<TcpStream>` guarantees `set_read_timeout()` and
/// `shutdown()` always act on the exact live OS socket across Windows, macOS, and Linux.
#[derive(Clone)]
struct SharedTcp(Arc<TcpStream>);

impl Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

/// A connected socket: plain, or with TLS layered on it.
// Note: Java has Socket and SSLSocket; this is the one type the suite passes around for both,
// with the stream mechanics of read_response and the WebSocket relay on top of it.
pub struct Socket {
    inner: Inner,
    alpn: Option<Vec<u8>>,
}

enum Inner {
    Plain(SharedTcp),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, SharedTcp>>),
}

impl Socket {
    fn shared_tcp(&self) -> &SharedTcp {
        match &self.inner {
            Inner::Plain(s) => s,
            Inner::Tls(s) => &s.sock,
        }
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn tcp(&self) -> &TcpStream {
        &self.shared_tcp().0
    }

    /// Consumes a plain (non-TLS) `Socket` and returns its underlying `TcpStream`,
    /// preserving any upstream HTTP CONNECT, SOCKS5, or DNS-override routing performed
    /// by `HttpClient::open_socket`.
    pub fn into_plain_tcp(self) -> io::Result<TcpStream> {
        match self.inner {
            Inner::Plain(SharedTcp(arc)) => match Arc::try_unwrap(arc) {
                Ok(stream) => Ok(stream),
                Err(arc) => arc.try_clone(),
            },
            Inner::Tls(_) => Err(io::Error::other(
                "cannot extract raw plain TcpStream from a TLS-wrapped Socket",
            )),
        }
    }

    // Note: Java hands the Socket itself to close(); sharing the underlying `Arc<TcpStream>` lets
    // timeouts and shutdown act on the exact OS socket while the original is borrowed for I/O.
    pub fn close_handle(&self) -> io::Result<TimeoutHandle> {
        Ok(TimeoutHandle(Arc::clone(&self.shared_tcp().0)))
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn set_read_timeout(&self, d: Option<Duration>) {
        let _ = self.tcp().set_read_timeout(d);
    }

    // Note: Java's java.net.Socket.setTcpNoDelay throws SocketException; the Result preserves it.
    pub fn set_nodelay(&self, v: bool) -> io::Result<()> {
        self.tcp().set_nodelay(v)
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.tcp().peer_addr()
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn shutdown(&self) {
        let _ = self.tcp().shutdown(std::net::Shutdown::Both);
    }

    /// The protocol agreed during the TLS handshake, when one was offered.
    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    // Note: Java's Socket/SSLSocket exposes independent InputStream and OutputStream for
    // full-duplex relays (CONNECT pass-through and WebSocket). Splitting Plain uses try_clone;
    // splitting Tls drives rustls::ClientConnection without holding its lock across blocking reads.
    pub fn into_split(self) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>, TimeoutHandle)> {
        let handle = self.close_handle()?;
        match self.inner {
            Inner::Plain(sock) => {
                let reader = sock.clone();
                Ok((Box::new(reader), Box::new(sock), handle))
            }
            Inner::Tls(stream) => {
                let rustls::StreamOwned { conn, sock } = *stream;
                let read_sock = sock.clone();
                let conn = Arc::new(Mutex::new(conn));
                let write_sock = Arc::new(Mutex::new(sock));
                let reader = SplitClientTlsReader {
                    conn: Arc::clone(&conn),
                    read_sock,
                    write_sock: Arc::clone(&write_sock),
                };
                let writer = SplitClientTlsWriter { conn, write_sock };
                Ok((Box::new(reader), Box::new(writer), handle))
            }
        }
    }
}

// Note: full-duplex blocking Reader over rustls::ClientConnection without holding the
// connection lock while waiting on network reads.
struct SplitClientTlsReader {
    conn: Arc<Mutex<rustls::ClientConnection>>,
    read_sock: SharedTcp,
    write_sock: Arc<Mutex<SharedTcp>>,
}

impl Read for SplitClientTlsReader {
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

// Note: full-duplex blocking Writer over rustls::ClientConnection paired with SplitClientTlsReader.
struct SplitClientTlsWriter {
    conn: Arc<Mutex<rustls::ClientConnection>>,
    write_sock: Arc<Mutex<SharedTcp>>,
}

impl Write for SplitClientTlsWriter {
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

impl Read for Socket {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            Inner::Plain(s) => s.read(buf),
            Inner::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Socket {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            Inner::Plain(s) => s.write(buf),
            Inner::Tls(s) => s.write(buf),
        }
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            Inner::Plain(s) => s.flush(),
            Inner::Tls(s) => s.flush(),
        }
    }
}

/// The connection, for changing its read timeout while its bytes are read elsewhere.
// Note: Java hands the Socket itself to readResponse; a second handle to the same connection is
// what changes its read timeout without a second owner.
#[derive(Clone)]
pub struct TimeoutHandle(Arc<TcpStream>);

impl TimeoutHandle {
    fn set_read_timeout(&self, d: Option<Duration>) {
        let _ = self.0.set_read_timeout(d);
    }

    // Note: Java's Socket.close() closes the connection for a thread blocked in socket I/O;
    // shutdown on this cloned handle is the same operation and its error is ignored as Java does.
    pub fn shutdown(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// A failure while connecting, named the way the suite reports it.
#[derive(Debug)]
enum ConnectError {
    UnknownHost(String),
    Timeout,
    Refused(String, i32),
    Tls(String),
    Other(String),
}

impl ConnectError {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn from_io(e: io::Error) -> ConnectError {
        match e.kind() {
            io::ErrorKind::NotFound => ConnectError::UnknownHost(String::new()),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ConnectError::Timeout,
            _ => ConnectError::Other(e.to_string()),
        }
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn message(&self, svc: &HttpService) -> String {
        match self {
            ConnectError::UnknownHost(h) => {
                if h.is_empty() {
                    format!("unknown host: {}", svc.host())
                } else {
                    format!("unknown host: {h}")
                }
            }
            ConnectError::Timeout => "timeout".to_string(),
            ConnectError::Refused(host, port) => {
                format!("failed to connect to {host}:{port}")
            }
            ConnectError::Tls(m) => format!("TLS error: {m}"),
            ConnectError::Other(m) => m.clone(),
        }
    }
}

/// Connect to a service, routing through an upstream HTTP (CONNECT) or SOCKS
/// proxy when one is configured for the destination, and layering TLS (with
/// SNI) on top when the service is secure.
fn connect(
    svc: &HttpService,
    connect_timeout_ms: i32,
    read_timeout_ms: i32,
    override_up: Option<UpstreamProxy>,
    alpn: &[&str],
) -> std::result::Result<Socket, ConnectError> {
    let mut override_up = override_up;
    // An upstream proxy the user set for this host comes first: sent on by the engine, the
    // request would leave from there and never pass through it.
    if override_up.is_some() {
        if let Some(p) = proxy_provider() {
            if p.proxy_for(svc).is_some() {
                override_up = None;
            }
        }
    }
    if let Some(up) = override_up {
        match connect_via(svc, connect_timeout_ms, read_timeout_ms, Some(&up), alpn) {
            Ok(socket) => return Ok(socket),
            Err(e) => {
                debug::log(&format!(
                    "upstream proxy {}:{} failed ({}); falling back to a direct connection",
                    up.host.clone().unwrap_or_default(),
                    up.port,
                    e.message(svc)
                ));
                // fail-safe: go direct
                return connect_via(svc, connect_timeout_ms, read_timeout_ms, None, alpn);
            }
        }
    }
    let per_host = proxy_provider().and_then(|p| p.proxy_for(svc));
    connect_via(svc, connect_timeout_ms, read_timeout_ms, per_host.as_ref(), alpn)
}

fn strip_ipv6_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.contains(':') {
            return inner;
        }
    }
    trimmed
}

fn validate_port(port: i32, label: &str) -> std::result::Result<u16, ConnectError> {
    u16::try_from(port)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| ConnectError::Other(format!("invalid {label}: {port}")))
}

fn connect_via(
    svc: &HttpService,
    connect_timeout_ms: i32,
    read_timeout_ms: i32,
    up: Option<&UpstreamProxy>,
    alpn: &[&str],
) -> std::result::Result<Socket, ConnectError> {
    let target_port = validate_port(svc.port(), "port")?;
    // Settings > Network > Connections: with no upstream proxy for the host, the SOCKS proxy if one is on.
    let mut via_settings = false;
    let mut up = up.cloned();
    if up.is_none() {
        up = net::socks_for(svc.host());
        via_settings = up.is_some();
    }
    let timeout = Duration::from_millis(connect_timeout_ms.max(1) as u64);
    let tcp = match &up {
        None => {
            // Settings > Network > DNS: overrides, and the preferred address family.
            let ip = match svc.original_ip {
                Some(ip) if !net::overridden(svc.host()) => ip,
                _ => net::resolve(svc.host())
                    .map_err(|_| ConnectError::UnknownHost(svc.host().to_string()))?.addr,
            };
            connect_tcp(
                SocketAddr::new(ip, target_port),
                timeout,
                svc,
            )?
        }
        Some(up) if up.r#type == Some(ProxyType::SOCKS) => {
            let proxy_port = validate_port(up.port, "proxy port")?;
            let proxy_host = up.host.clone().unwrap_or_default();
            let mut tcp = connect_tcp(
                SocketAddr::new(
                    net::resolve(&proxy_host)
                        .map_err(|_| ConnectError::UnknownHost(proxy_host.clone()))?
                        .addr,
                    proxy_port,
                ),
                timeout,
                svc,
            )?;
            let remote_dns = !via_settings || net::socks_resolves();
            // A name left to the proxy is sent as it was asked for; otherwise it is resolved here first.
            let target = if remote_dns {
                strip_ipv6_brackets(svc.host()).to_string()
            } else {
                net::resolve(svc.host())
                    .map_err(|_| ConnectError::UnknownHost(svc.host().to_string()))?
                    .addr
                    .to_string()
            };
            socks_connect(
                &mut tcp,
                &target,
                i32::from(target_port),
                remote_dns,
                net::socks_login(up.host.as_deref()),
            )?;
            tcp
        }
        Some(up) => {
            let proxy_port = validate_port(up.port, "proxy port")?;
            let proxy_host = up.host.clone().unwrap_or_default();
            let mut tcp = connect_tcp(
                SocketAddr::new(
                    net::resolve(&proxy_host)
                        .map_err(|_| ConnectError::UnknownHost(proxy_host.clone()))?
                        .addr,
                    proxy_port,
                ),
                timeout,
                svc,
            )?;
            http_connect_tunnel(&mut tcp, svc, up)?;
            tcp
        }
    };
    if !svc.secure() {
        tcp.set_read_timeout(read_timeout(read_timeout_ms))
            .map_err(ConnectError::from_io)?;
        tcp.set_write_timeout(None)
            .map_err(ConnectError::from_io)?;
        return Ok(Socket {
            inner: Inner::Plain(SharedTcp(Arc::new(tcp))),
            alpn: None,
        });
    }
    // Settings > Network > TLS: trust, client certificate, protocols and ciphers.
    let bare_host = strip_ipv6_brackets(svc.host());
    let cfg = net::context(bare_host, alpn).map_err(|e| ConnectError::Tls(e.to_string()))?;
    let name = rustls::pki_types::ServerName::try_from(bare_host.to_string())
        .map_err(|_| ConnectError::Tls("the host cannot be named in TLS".to_string()))?;
    let conn = rustls::ClientConnection::new(cfg, name)
        .map_err(|e| ConnectError::Tls(e.to_string()))?;
    let mut stream = rustls::StreamOwned::new(conn, SharedTcp(Arc::new(tcp)));
    while stream.conn.is_handshaking() {
        if let Err(e) = stream.conn.complete_io(&mut stream.sock) {
            stream.sock.0.shutdown(std::net::Shutdown::Both).ok();
            return Err(ConnectError::Tls(e.to_string()));
        }
    }
    stream
        .sock
        .0
        .set_read_timeout(read_timeout(read_timeout_ms))
        .map_err(ConnectError::from_io)?;
    stream
        .sock
        .0
        .set_write_timeout(None)
        .map_err(ConnectError::from_io)?;
    let alpn = stream.conn.alpn_protocol().map(|p| p.to_vec());
    let peer: Vec<rustls::pki_types::CertificateDer<'static>> = stream
        .conn
        .peer_certificates()
        .map(|c| c.iter().cloned().collect())
        .unwrap_or_default();
    net::handshaken(&peer, bare_host);
    Ok(Socket {
        inner: Inner::Tls(Box::new(stream)),
        alpn,
    })
}

fn connect_tcp(
    addr: SocketAddr,
    timeout: Duration,
    svc: &HttpService,
) -> std::result::Result<TcpStream, ConnectError> {
    let tcp = crate::core::outbound_bind::connect_tcp_timeout(&addr, timeout).map_err(|e| {
        match e.kind() {
            io::ErrorKind::ConnectionRefused => {
                ConnectError::Refused(svc.host().to_string(), svc.port())
            }
            io::ErrorKind::TimedOut => ConnectError::Timeout,
            _ => ConnectError::Other(e.to_string()),
        }
    })?;
    // Apply handshake read/write timeouts immediately so SOCKS5, HTTP CONNECT, and TLS
    // handshakes cannot hang indefinitely (including when read_timeout_ms == 0 for WebSockets).
    tcp.set_read_timeout(Some(timeout))
        .map_err(ConnectError::from_io)?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(ConnectError::from_io)?;
    Ok(tcp)
}

/// Establish an HTTP CONNECT tunnel through the upstream proxy to the target.
fn http_connect_tunnel(
    s: &mut TcpStream,
    target: &HttpService,
    up: &UpstreamProxy,
) -> std::result::Result<(), ConnectError> {
    let target_port = validate_port(target.port(), "port")?;
    let bare = strip_ipv6_brackets(target.host());
    let hp = if bare.contains(':') {
        format!("[{bare}]:{target_port}")
    } else {
        format!("{bare}:{target_port}")
    };
    let mut sb = format!("CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\n");
    let user = up.user.clone().unwrap_or_default();
    if !user.is_empty() {
        let cred = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            user,
            up.pass.clone().unwrap_or_default()
        ));
        sb.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    sb.push_str("\r\n");
    s.write_all(&bytes::bytes(Some(&sb)))
        .map_err(ConnectError::from_io)?;
    s.flush().map_err(ConnectError::from_io)?;
    let mut head: Vec<u8> = Vec::new();
    let mut state = 0;
    let mut one = [0u8; 1];
    while state < 4 {
        match s.read(&mut one) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(ConnectError::from_io(e)),
        }
        let b = one[0];
        head.push(b);
        if (state == 0 || state == 2) && b == 13 {
            state += 1;
        } else if (state == 1 || state == 3) && b == 10 {
            state += 1;
        } else {
            state = 0;
        }
        if head.len() > 64 * 1024 {
            break;
        }
    }
    let resp = HttpMessage::new(head);
    if resp.status_code() / 100 != 2 {
        return Err(ConnectError::Other(format!(
            "upstream proxy refused CONNECT: {}",
            resp.start_line()
        )));
    }
    Ok(())
}

/// A SOCKS5 CONNECT through the proxy: greeting, optional name and password, then the target.
// Note: Java's java.net.Proxy(PROXY_TYPE_SOCKS) and the JVM's authenticator do this; the
// handshake is written out here so the same proxy is used from the same settings.
fn socks_connect(
    s: &mut TcpStream,
    host: &str,
    port: i32,
    remote_dns: bool,
    login: Option<(String, String)>,
) -> std::result::Result<(), ConnectError> {
    let target_port = validate_port(port, "port")?;
    let auth = login.filter(|(u, _)| !u.is_empty());
    if let Some((ref user, ref pass)) = auth {
        if user.len() > 255 || pass.len() > 255 {
            return Err(ConnectError::Other(
                "SOCKS5 username or password exceeds 255 bytes".to_string(),
            ));
        }
    }
    let bare = strip_ipv6_brackets(host);
    let parsed_ip = bare.parse::<IpAddr>().ok();
    if parsed_ip.is_none() {
        if !remote_dns {
            return Err(ConnectError::Other(format!(
                "the SOCKS proxy was given a name it cannot resolve: {host}"
            )));
        }
        if bare.is_empty() || bare.len() > 255 {
            return Err(ConnectError::Other(
                "SOCKS5 target hostname must be 1..=255 bytes".to_string(),
            ));
        }
    }
    let mut greeting = vec![0x05u8];
    if auth.is_some() {
        greeting.push(2);
        greeting.push(0x00);
        greeting.push(0x02);
    } else {
        greeting.push(1);
        greeting.push(0x00);
    }
    s.write_all(&greeting).map_err(ConnectError::from_io)?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).map_err(ConnectError::from_io)?;
    if reply[0] != 5 {
        return Err(ConnectError::Other(
            "the SOCKS proxy did not answer SOCKS5".to_string(),
        ));
    }
    match reply[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = auth else {
                return Err(ConnectError::Other(
                    "the SOCKS proxy asked for a name and password".to_string(),
                ));
            };
            if user.len() > 255 || pass.len() > 255 {
                return Err(ConnectError::Other(
                    "SOCKS5 username or password exceeds 255 bytes".to_string(),
                ));
            }
            let mut msg = vec![0x01u8, user.len() as u8];
            msg.extend_from_slice(user.as_bytes());
            msg.push(pass.len() as u8);
            msg.extend_from_slice(pass.as_bytes());
            s.write_all(&msg).map_err(ConnectError::from_io)?;
            let mut ok = [0u8; 2];
            s.read_exact(&mut ok).map_err(ConnectError::from_io)?;
            if ok[1] != 0 {
                return Err(ConnectError::Other(
                    "the SOCKS proxy refused the name and password".to_string(),
                ));
            }
        }
        _ => {
            return Err(ConnectError::Other(
                "the SOCKS proxy offered no method this client can use".to_string(),
            ))
        }
    }
    let mut request = vec![0x05u8, 0x01, 0x00];
    if let Some(ip) = parsed_ip {
        match ip {
            IpAddr::V4(v4) => {
                request.push(0x01);
                request.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                request.push(0x04);
                request.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let name = bare.as_bytes();
        if name.len() > 255 {
            return Err(ConnectError::Other(
                "SOCKS5 target hostname exceeds 255 bytes".to_string(),
            ));
        }
        request.push(0x03);
        request.push(name.len() as u8);
        request.extend_from_slice(name);
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&request).map_err(ConnectError::from_io)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(ConnectError::from_io)?;
    if head[0] != 5 {
        return Err(ConnectError::Other(
            "the SOCKS proxy did not answer SOCKS5".to_string(),
        ));
    }
    if head[1] != 0 {
        return Err(ConnectError::Other(format!(
            "the SOCKS proxy refused the connection: {}",
            socks_reply_text(head[1])
        )));
    }
    let skip = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).map_err(ConnectError::from_io)?;
            len[0] as usize
        }
        _ => {
            return Err(ConnectError::Other(
                "the SOCKS proxy answered with an address this client cannot read".to_string(),
            ))
        }
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).map_err(ConnectError::from_io)?;
    Ok(())
}

// Note: helper of this port; Java had it inline or in a nested member.
fn socks_reply_text(code: u8) -> &'static str {
    match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unknown failure",
    }
}

// ---- reading ----

/// A stream that notes when the first byte of the response arrived.
struct TimedReader<'a> {
    inner: &'a mut Socket,
    started: Instant,
    first: Arc<AtomicI64>,
}

impl Read for TimedReader<'_> {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 && self.first.load(Ordering::SeqCst) < 0 {
            self.first
                .store(self.started.elapsed().as_millis() as i64, Ordering::SeqCst);
        }
        Ok(n)
    }
}

/// A stream that gives up at a deadline: the socket is polled a quarter of a
/// second at a time and, once the deadline has passed, the stream reports
/// its end, so a response that never finishes is returned as far as it got.
struct UntilDeadline<'a> {
    inner: &'a mut dyn Read,
    deadline: Instant,
}

impl Read for UntilDeadline<'_> {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= self.deadline {
                        return Ok(0);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Read headers, then body framed by Content-Length, chunked, or close.
///
/// `sock` is the connection, for the streaming timeout; may be None.
/// `stream_timeout_ms` says how long a streaming response (an event stream, or one that only ends when the
/// server closes) is read for: 0 for as long as it runs, -1 for the socket's own timeout.
/// `framed` says, in element 0, that the response carried its own framing and, in element 1, that it
/// was read as a stream. `stream_url` says the URL is one of those listed as returning a streaming response.
// Note: Java's three readResponse overloads collapse into this one; the shorter forms passed
// None/-1/false for the parameters they did not take.
pub fn read_response(
    input: &mut dyn Read,
    request_method: &str,
    sock: Option<&TimeoutHandle>,
    stream_timeout_ms: i32,
    mut framed: Option<&mut [bool]>,
    stream_url: bool,
) -> io::Result<Vec<u8>> {
    let mut head: Vec<u8> = Vec::new();
    let mut state = 0;
    let mut one = [0u8; 1];
    while state < 4 {
        let b = match input.read(&mut one) {
            Ok(0) => break,
            Ok(_) => one[0],
            Err(e) => return Err(e),
        };
        head.push(b);
        if (state == 0 || state == 2) && b == 13 {
            state += 1;
        } else if (state == 1 || state == 3) && b == 10 {
            state += 1;
        } else if b == 10 {
            state = if state == 2 { 4 } else { 2 };
        } else {
            state = 0;
        }
        if head.len() > 512 * 1024 {
            break;
        }
    }
    if head.is_empty() {
        return Ok(Vec::new());
    }

    let probe = HttpMessage::new(head.clone());
    let status = probe.status_code();
    let no_body = request_method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status);
    if no_body {
        if let Some(f) = framed.as_deref_mut() {
            f[0] = true;
        }
        return Ok(head);
    }

    let mut body = CappedBody::new(body_limit() as u64);
    let te = probe.header("Transfer-Encoding");
    let cl = probe.header("Content-Length");
    let chunked = te
        .as_ref()
        .is_some_and(|t| t.to_ascii_lowercase().contains("chunked"));
    let type_ = probe.header("Content-Type");
    let endless = stream_url
        || (net::event_streams_stream()
            && type_
                .as_ref()
                .is_some_and(|t| t.to_ascii_lowercase().contains("text/event-stream")));
    let streaming = endless || (!chunked && cl.is_none());
    let mut deadline: Option<Instant> = None;
    if streaming {
        if let Some(sock) = sock {
            if stream_timeout_ms >= 0 {
                if stream_timeout_ms == 0 {
                    sock.set_read_timeout(None);
                } else {
                    sock.set_read_timeout(Some(Duration::from_millis(250)));
                    deadline =
                        Some(Instant::now() + Duration::from_millis(stream_timeout_ms as u64));
                }
            } else if endless {
                // A tool that does not follow streams: one that never ends is given a moment and then left.
                sock.set_read_timeout(Some(Duration::from_millis(250)));
                deadline = Some(Instant::now() + Duration::from_millis(2000));
            } else {
                // An open-ended response is read until the server has been quiet for the open-ended timeout.
                let quiet = net::open_ended_ms();
                if quiet > 0 {
                    sock.set_read_timeout(Some(Duration::from_millis(quiet as u64)));
                }
            }
        }
    }
    if let Some(f) = framed.as_deref_mut() {
        f[0] = !streaming && (chunked || cl.is_some());
        if f.len() > 1 {
            f[1] = endless;
        }
    }

    let plan = BodyPlan {
        chunked,
        content_length: cl.clone(),
        endless,
    };
    let filled = match deadline {
        Some(deadline) => {
            let mut until = UntilDeadline {
                inner: input,
                deadline,
            };
            fill_body(&mut until, &mut body, &plan)
        }
        None => fill_body(input, &mut body, &plan),
    };
    match filled {
        Ok(BodyOutcome::Plain) | Ok(BodyOutcome::KeepFraming) => {
            Ok(bytes::concat(&[Some(&head), Some(body.bytes())]))
        }
        Ok(BodyOutcome::Chunked) => {
            let merged = bytes::concat(&[Some(&head), Some(body.bytes())]);
            let mut m = HttpMessage::new(merged);
            m.remove_header("Transfer-Encoding");
            m.set_header("Content-Length", &body.size().to_string());
            Ok(m.raw().to_vec())
        }
        Err(FillError::Io(e)) => Err(e),
        Err(FillError::Full) => {
            // Past the limit the rest is left unread: the body is cut, the
            // connection is not used again, and the caller is told.
            if let Some(f) = framed.as_deref_mut() {
                f[0] = false;
            }
            BODY_CUT.with(|c| c.set(true));
            Ok(bytes::concat(&[Some(&head), Some(body.bytes())]))
        }
    }
}

struct BodyPlan {
    chunked: bool,
    content_length: Option<String>,
    endless: bool,
}

enum BodyOutcome {
    /// The body is in the buffer; the head and the body follow one another as they were.
    Plain,
    /// A stream that keeps its chunk framing, so head and body are concatenated unchanged.
    KeepFraming,
    /// The chunked body was merged and the message rebuilt without its framing headers.
    Chunked,
}

enum FillError {
    Io(io::Error),
    Full,
}

impl From<io::Error> for FillError {
    fn from(e: io::Error) -> Self {
        FillError::Io(e)
    }
}

impl From<BodyFull> for FillError {
    fn from(_: BodyFull) -> Self {
        FillError::Full
    }
}

/// Read the body per the plan.
// Note: helper of this port; Java had it inline or in a nested member.
fn fill_body(
    input: &mut dyn Read,
    body: &mut CappedBody,
    plan: &BodyPlan,
) -> std::result::Result<BodyOutcome, FillError> {
    let mut buf = vec![0u8; 8192];
    if plan.chunked {
        // A streaming response may keep its chunk framing, so each piece is seen as the server sent it.
        let keep_framing = plan.endless && !net::strips_chunked();
        loop {
            let Some(line) = read_line(input)? else {
                break;
            };
            if keep_framing {
                let field = line.strip_suffix('\r').unwrap_or(&line);
                body.write(format!("{field}\r\n").as_bytes())?;
            }
            let mut sz = line.trim().to_string();
            if let Some(semi) = sz.find(';') {
                sz = sz[..semi].to_string();
            }
            let n = match i64::from_str_radix(sz.trim(), 16) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n < 0 {
                break;
            }
            if n == 0 {
                // The last chunk is followed by a trailer section, zero or
                // more field lines and then a blank line. Read all of it:
                // one line is only the whole section when there are no
                // trailers, and any line left behind is read as the next
                // message on a kept connection.
                loop {
                    let Some(trailer) = read_line(input)? else {
                        break;
                    };
                    if trailer.trim().is_empty() {
                        break;
                    }
                    if keep_framing {
                        let field = trailer.strip_suffix('\r').unwrap_or(&trailer);
                        body.write(format!("{field}\r\n").as_bytes())?;
                    }
                }
                if keep_framing {
                    body.write(b"\r\n")?;
                }
                break;
            }
            // Never allocate from the server's chunk-size claim; stream the
            // bytes that actually arrive through a small buffer.
            let mut remaining = n;
            let mut complete = true;
            while remaining > 0 {
                let want = std::cmp::min(buf.len() as i64, remaining) as usize;
                let k = match input.read(&mut buf[..want]) {
                    Ok(0) => {
                        complete = false;
                        break;
                    }
                    Ok(k) => k,
                    Err(_) => {
                        complete = false;
                        break;
                    }
                };
                body.write(&buf[..k])?;
                remaining -= k as i64;
            }
            read_line(input)?;
            if !complete {
                break;
            }
            if keep_framing {
                body.write(b"\r\n")?;
            }
        }
        if keep_framing {
            return Ok(BodyOutcome::KeepFraming);
        }
        return Ok(BodyOutcome::Chunked);
    }

    if let Some(cl) = &plan.content_length {
        if let Ok(n) = cl.trim().parse::<i64>() {
            if n >= 0 {
                let mut remaining = n;
                while remaining > 0 {
                    let want = std::cmp::min(buf.len() as i64, remaining) as usize;
                    let k = match input.read(&mut buf[..want]) {
                        Ok(0) => break,
                        Ok(k) => k,
                        Err(_) => break,
                    };
                    body.write(&buf[..k])?;
                    remaining -= k as i64;
                }
                return Ok(BodyOutcome::Plain);
            }
        }
    }

    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => body.write(&buf[..k])?,
            // Note: Java catches SocketTimeoutException and keeps what it read.
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                break
            }
            Err(e) => return Err(FillError::Io(e)),
        }
    }
    Ok(BodyOutcome::Plain)
}

/// The longest chunk-size line read: the size with any extensions. A longer one is an attack, not a message.
pub const CHUNK_LINE_LIMIT: usize = 8192;

/// Read one chunk-size or trailer line, refusing one longer than [`CHUNK_LINE_LIMIT`].
pub fn read_chunk_line(input: &mut dyn Read) -> io::Result<Option<String>> {
    read_line(input)
}

fn read_line(input: &mut dyn Read) -> io::Result<Option<String>> {
    let mut b: Vec<u8> = Vec::new();
    let mut one = [0u8; 1];
    let mut c: i32 = -1;
    loop {
        match input.read(&mut one) {
            Ok(0) => break,
            Ok(_) => c = one[0] as i32,
            Err(e) => return Err(e),
        }
        if c == 10 {
            break;
        }
        if b.len() >= CHUNK_LINE_LIMIT {
            return Err(io::Error::other(format!(
                "chunk-size line longer than {CHUNK_LINE_LIMIT} bytes"
            )));
        }
        b.push(c as u8);
    }
    if c < 0 && b.is_empty() {
        return Ok(None);
    }
    Ok(Some(bytes::str(Some(&b))))
}

/// The most of one message body that is kept; 0 for the default, which leaves room for several at once.
static BODY_LIMIT_BYTES: AtomicI64 = AtomicI64::new(0);

// Note: helper of this port; Java had it inline or in a nested member.
pub fn body_limit_bytes() -> i64 {
    BODY_LIMIT_BYTES.load(Ordering::SeqCst)
}

// Note: helper of this port; Java had it inline or in a nested member.
pub fn set_body_limit_bytes(v: i64) {
    BODY_LIMIT_BYTES.store(v, Ordering::SeqCst);
}

pub fn body_limit() -> i64 {
    let set = body_limit_bytes();
    if set > 0 {
        return set;
    }
    // A sixteenth of the memory there is: a body is copied a few times on its way in.
    // Note: Java divides the maximum heap ("a sixteenth of the memory there is"); the same
    // fraction of the machine's memory is used here, with the same bounds.
    let total = machine_memory_bytes();
    (total / 16).clamp(4 << 20, 256 << 20)
}

fn machine_memory_bytes() -> i64 {
    static TOTAL: OnceLock<i64> = OnceLock::new();
    *TOTAL.get_or_init(|| {
        let Ok(mut sys) = sysinfo::System::new_all() else {
            // Note: without a memory report the bound is Java's own ceiling.
            return 256 << 20;
        };
        sys.refresh_memory();
        sys.total_memory() as i64
    })
}

thread_local! {
    /// Set on the reading thread when the last body read was cut at the limit.
    static BODY_CUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Thrown once the limit is reached.
pub struct BodyFull;

impl std::fmt::Debug for BodyFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("body larger than the limit")
    }
}

/// A body buffer that stops at a limit; past it what fits is kept and [`BodyFull`] is thrown.
pub struct CappedBody {
    limit: u64,
    buf: Vec<u8>,
}

impl CappedBody {
    pub fn new(limit: u64) -> CappedBody {
        CappedBody {
            limit,
            buf: Vec::new(),
        }
    }

    // Note: Java overrides ByteArrayOutputStream.write; a Result carries the throw instead.
    pub fn write(&mut self, b: &[u8]) -> std::result::Result<(), BodyFull> {
        let count = self.buf.len() as u64;
        if count + b.len() as u64 > self.limit {
            let take = self.limit.saturating_sub(count) as usize;
            self.buf.extend_from_slice(&b[..take]);
            return Err(BodyFull);
        }
        self.buf.extend_from_slice(b);
        Ok(())
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn write_byte(&mut self, b: u8) -> std::result::Result<(), BodyFull> {
        if self.buf.len() as u64 + 1 > self.limit {
            return Err(BodyFull);
        }
        self.buf.push(b);
        Ok(())
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn size(&self) -> u64 {
        self.buf.len() as u64
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn to_vec(&self) -> Vec<u8> {
        self.buf.clone()
    }
}

/// Thrown by [`decode_body`] when the decoded body would be longer than the limit it was given.
#[derive(Debug)]
pub struct BodyTooLarge;

impl std::fmt::Display for BodyTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the decoded body is over the limit")
    }
}

impl std::error::Error for BodyTooLarge {}

/// The body with its Content-Encoding undone: gzip, deflate (with or without the zlib wrapper), brotli,
/// and several of them stacked, last applied first undone. Reading stops at `max` decoded bytes, so
/// a small body that expands enormously cannot use up memory.
///
/// Returns the plain body, or None when there is nothing to undo or an encoding is not one known here.
pub fn decode_body(
    content_encoding: Option<&str>,
    body: &[u8],
    max: i32,
) -> io::Result<Option<Vec<u8>>> {
    let Some(content_encoding) = content_encoding else {
        return Ok(None);
    };
    let mut encodings: Vec<String> = Vec::new();
    for part in content_encoding.split(',') {
        let e = part.trim().to_ascii_lowercase();
        if !e.is_empty() && e != "identity" {
            encodings.push(e);
        }
    }
    if encodings.is_empty() {
        return Ok(None);
    }
    let mut now = body.to_vec();
    for i in (0..encodings.len()).rev() {
        match encodings[i].as_str() {
            "gzip" | "x-gzip" => {
                now = read_all(
                    Box::new(flate2::read::GzDecoder::new(std::io::Cursor::new(
                        now.clone(),
                    ))),
                    max,
                )?;
            }
            "deflate" => match read_all(
                Box::new(flate2::read::ZlibDecoder::new(std::io::Cursor::new(
                    now.clone(),
                ))),
                max,
            ) {
                Ok(plain) => now = plain,
                Err(e) if too_large(&e) => return Err(e),
                // Some servers send the raw stream, without the zlib wrapper that the standard asks for.
                Err(_) => {
                    now = read_all(
                        Box::new(flate2::read::DeflateDecoder::new(std::io::Cursor::new(
                            now.clone(),
                        ))),
                        max,
                    )?;
                }
            },
            "br" => {
                now = read_all(
                    Box::new(brotli::Decompressor::new(
                        std::io::Cursor::new(now.clone()),
                        8192,
                    )),
                    max,
                )?;
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(now))
}

// Note: helper of this port; Java had it inline or in a nested member.
fn too_large(e: &io::Error) -> bool {
    e.get_ref()
        .map(|inner| inner.downcast_ref::<BodyTooLarge>().is_some())
        .unwrap_or(false)
}

/// All of a stream, or a BodyTooLarge when it holds more than `max` bytes.
fn read_all(mut input: Box<dyn Read>, max: i32) -> io::Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        let k = input.read(&mut buf)?;
        if k == 0 {
            break;
        }
        if out.len() as i64 + k as i64 > max as i64 {
            return Err(io::Error::other(BodyTooLarge));
        }
        out.extend_from_slice(&buf[..k]);
    }
    Ok(out)
}

/// The most a compressed body is unpacked to; the default leaves room for several at once.
static UNPACK_LIMIT_BYTES: AtomicI64 = AtomicI64::new(0);

// Note: helper of this port; Java had it inline or in a nested member.
pub fn unpack_limit_bytes() -> i64 {
    UNPACK_LIMIT_BYTES.load(Ordering::SeqCst)
}

// Note: helper of this port; Java had it inline or in a nested member.
pub fn set_unpack_limit_bytes(v: i64) {
    UNPACK_LIMIT_BYTES.store(v, Ordering::SeqCst);
}

pub fn unpack_limit() -> i64 {
    let set = unpack_limit_bytes();
    if set > 0 {
        return set;
    }
    (machine_memory_bytes() / 8).clamp(16 << 20, 512 << 20)
}

/// Replace a compressed body with its plaintext, dropping the header. Past the limit it is left as it was received.
pub fn unpack(m: &mut HttpMessage) {
    let Some(ce) = m.header("Content-Encoding") else {
        return;
    };
    if m.body().is_empty() {
        return;
    }
    // A small body can unpack to any size its sender likes.
    match decode_body(
        Some(&ce),
        &m.body(),
        std::cmp::min(unpack_limit(), i32::MAX as i64) as i32,
    ) {
        Ok(Some(plain)) => {
            m.remove_header("Content-Encoding");
            m.set_body(&plain);
            m.set_header("Content-Length", &plain.len().to_string());
        }
        Ok(None) => {}
        // A body that will not decode stays as received; trace it rather
        // than dropping the failure silently.
        Err(e) => debug::log(&format!(
            "could not decode {} body: {}",
            ce.trim().to_ascii_lowercase(),
            e
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn connect_via_rejects_out_of_range_ports() {
        for bad_port in [0, -1, 65536, 73616] {
            let svc = HttpService::new("127.0.0.1".to_string(), bad_port, false);
            let res = connect_via(&svc, 500, 500, None, &[]);
            assert!(
                res.is_err(),
                "port {bad_port} must be rejected instead of wrapping"
            );
        }
    }

    #[test]
    fn http_connect_tunnel_brackets_bare_and_bracketed_ipv6() {
        for host in ["::1", "[::1]"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .unwrap();
                req
            });

            let mut client = TcpStream::connect(addr).unwrap();
            let target = HttpService::new(host.to_string(), 443, true);
            let up = UpstreamProxy::new();
            http_connect_tunnel(&mut client, &target, &up).unwrap();
            let received = server.join().unwrap();
            assert!(
                received.starts_with("CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n"),
                "unexpected CONNECT request for {host}: {received:?}"
            );
        }
    }

    #[test]
    fn socks_connect_rejects_lengths_over_255_and_uses_ip_atyp_for_ipv6() {
        // 1. Overlong hostname, username, and password must fail before writing framing bytes.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (_accepted, _) = listener.accept().unwrap();

        let long_host = format!("{}.example.com", "a".repeat(250));
        assert!(socks_connect(&mut client, &long_host, 443, true, None).is_err());

        let long_user = "u".repeat(256);
        assert!(
            socks_connect(&mut client, "example.com", 443, true, Some((long_user, "ok".into())))
                .is_err()
        );

        let long_pass = "p".repeat(256);
        assert!(
            socks_connect(&mut client, "example.com", 443, true, Some(("ok".into(), long_pass)))
                .is_err()
        );

        // 2. Bracketed IPv6 with remote_dns=true must emit ATYP=0x04 (not ATYP=0x03).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut req = [0u8; 22];
            s.read_exact(&mut req).unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            req
        });

        let mut client = TcpStream::connect(addr).unwrap();
        socks_connect(&mut client, "[::1]", 443, true, None).unwrap();
        let req = server.join().unwrap();
        assert_eq!(req[0..4], [0x05, 0x01, 0x00, 0x04], "expected ATYP=0x04 for IPv6");
        assert_eq!(&req[4..20], &std::net::Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&req[20..22], &443u16.to_be_bytes());
    }

    #[test]
    fn connect_via_enforces_handshake_timeout_when_read_timeout_is_zero() {
        // Stalled upstream TLS server accepts TCP and never responds; connect_timeout_ms=150
        // must terminate handshake even with read_timeout_ms=0 (WebSocket caller path).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hold = std::thread::spawn(move || {
            if let Ok((sock, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(2));
                drop(sock);
            }
        });

        let svc = HttpService::new("127.0.0.1".to_string(), i32::from(port), true);
        let started = Instant::now();
        let res = HttpClient::open_socket(&svc, 150, 0);
        let elapsed = started.elapsed();
        assert!(res.is_err(), "stalled TLS handshake must time out");
        assert!(
            elapsed < Duration::from_secs(1),
            "handshake timeout took too long: {:?}",
            elapsed
        );
        let _ = hold.join();
    }

    #[test]
    fn idle_map_bounds_capacity_and_prunes_expired_entries() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = MAX_IDLE_SOCKETS + 8;
        let acceptor = std::thread::spawn(move || {
            let mut held = Vec::with_capacity(accept_count);
            for _ in 0..accept_count {
                if let Ok((s, _)) = listener.accept() {
                    held.push(s);
                }
            }
            held
        });

        let prefix = format!("test-idle-bound-{}-", std::process::id());
        for i in 0..accept_count {
            let tcp = TcpStream::connect(addr).unwrap();
            let sock = Socket {
                inner: Inner::Plain(SharedTcp(Arc::new(tcp))),
                alpn: None,
            };
            store_idle_socket(format!("{prefix}{i}"), sock);
        }
        let map_len = idle_map().lock().unwrap().len();
        assert!(
            map_len <= MAX_IDLE_SOCKETS,
            "idle_map grew to {map_len}, exceeding cap {MAX_IDLE_SOCKETS}"
        );

        // Clean up our test keys
        let to_close: Vec<Socket> = {
            let mut map = idle_map().lock().unwrap();
            let keys: Vec<String> = map
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k).map(|i| i.socket))
                .collect()
        };
        for s in to_close {
            s.shutdown();
        }
        let _ = acceptor.join();
    }
}
