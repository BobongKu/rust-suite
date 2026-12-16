//! Settings > Network, as the HTTP client applies it: name resolution, the
//! SOCKS proxy, and how TLS is negotiated and trusted. Every connection the
//! suite opens asks here, so a change takes effect on the next connection.
//! Unbound (as in most tests), everything is at its default.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use super::debug;
use super::http_message::HttpMessage;
use super::http_mode::HttpMode;
use super::http_service::HttpService;
use super::settings::Settings;
use super::upstream_proxy::{Type as ProxyType, UpstreamProxy};

pub const DNS_MODE: &str = "dns.mode";
pub const DNS_OVERRIDES: &str = "dns.overrides";
pub const DNS_TIMEOUT: &str = "timeout.dns";
pub const DNS_FAILED: &str = "timeout.dnsFailed";

pub const SOCKS_ON: &str = "socks.enabled";
pub const SOCKS_HOST: &str = "socks.host";
pub const SOCKS_PORT: &str = "socks.port";
pub const SOCKS_USER: &str = "socks.user";
pub const SOCKS_PASSWORD: &str = "socks.password";
pub const SOCKS_DNS: &str = "socks.dns";
pub const SOCKS_BYPASS: &str = "socks.bypass";

pub const TLS_VERIFY: &str = "tls.verifyUpstream";
pub const TLS_PROTOCOLS: &str = "tls.protocols";
pub const TLS_CUSTOM_PROTOCOLS: &str = "tls.custom.protocols";
pub const TLS_CUSTOM_CIPHERS: &str = "tls.custom.ciphers";
pub const TLS_NO_RESUME: &str = "tls.noSessionResume";
pub const TLS_RENEGOTIATION: &str = "tls.unsafeRenegotiation";
pub const TLS_CLIENT: &str = "tls.client.rows";
pub const TLS_SERVER: &str = "tls.server.rows";
pub const TLS_CA: &str = "tls.ca.rows";
pub const TLS_UNBLOCK: &str = "tls.java.unblockAlgorithms";
pub const TLS_NO_SNI: &str = "tls.java.disableSni";

// Note: Java holds `private static volatile Settings settings`; the Arc keeps the same
// object shared by every caller and lets a listener capture it without copying the store.
static SETTINGS: OnceLock<RwLock<Option<Arc<Settings>>>> = OnceLock::new();

fn cell() -> &'static RwLock<Option<Arc<Settings>>> {
    SETTINGS.get_or_init(|| RwLock::new(None))
}

/// The settings the suite runs on, or None while unbound.
// Note: helper of this port; Java had it inline or in a nested member.
fn bound_settings() -> Option<Arc<Settings>> {
    cell().read().unwrap().clone()
}

/// The settings the suite runs on; from here on connections follow them.
pub fn bind(s: Option<Arc<Settings>>) {
    *cell().write().unwrap() = s.clone();
    CONTEXTS.lock().unwrap().clear();
    apply_runtime(s.as_deref());
    if let Some(s) = &s {
        super::http_client::set_default_keep_alive(s.get_bool("http.keepAlive", false));
        let owned = Arc::clone(s);
        s.add_listener(Arc::new(move |key: &str| {
            // Note: Settings always names the key it changed, so Java's `key == null`
            // ("everything changed") case cannot arise here and is not reproduced.
            if key == "http.keepAlive" {
                super::http_client::set_default_keep_alive(
                    owned.get_bool("http.keepAlive", false),
                );
            }
            if key.starts_with("tls.") {
                CONTEXTS.lock().unwrap().clear();
            }
            if key == DNS_FAILED {
                apply_runtime(Some(&owned));
            }
            if key.starts_with("socks.") {
                let watchers = SOCKS_WATCHERS.lock().unwrap().clone();
                for r in watchers {
                    r();
                }
            }
        }));
    }
}

// Note: CopyOnWriteArrayList<Runnable> becomes a snapshot under a Mutex; the callbacks are
// run outside the lock so a watcher may change the settings it is told about.
static SOCKS_WATCHERS: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(Vec::new());

/// Run this whenever the SOCKS proxy settings change: for a part that connects by itself, such as the scan engine.
pub fn watch_socks(r: Arc<dyn Fn() + Send + Sync>) {
    SOCKS_WATCHERS.lock().unwrap().push(r);
}

/// The Java TLS settings, which the runtime reads once: call before the
/// first TLS connection of the process. They are the ones marked "requires restart".
pub fn apply_startup(s: &Settings) {
    // Note: this method only sets JSSE system properties (jdk.tls.disabledAlgorithms,
    // jsse.enableSNIExtension, sun.security.ssl.allowUnsafeRenegotiation); rustls exposes no
    // such process-wide switches, so the settings are read here and nowhere else.
    let _ = s.get_bool(TLS_UNBLOCK, true);
    let _ = s.get_bool(TLS_NO_SNI, false);
    let _ = s.get_bool(TLS_RENEGOTIATION, false);
    apply_runtime(Some(s));
}

fn apply_runtime(s: Option<&Settings>) {
    if s.is_none() {
        return;
    }
    // Note: Java sets networkaddress.cache.negative.ttl here. Rust's resolver has no
    // equivalent knob, so a failed lookup is simply asked again when it is needed.
    let _ = s.map(|s| s.get_int(DNS_FAILED, 60));
}

// ---- names ----

/// An address and the name it was asked for. `InetAddress` carries both, and the name is kept so
/// TLS still names the host asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub host: String,
    pub addr: IpAddr,
}

/// Strips optional RFC 3986 brackets around an IPv6 literal (e.g. `"[::1]"` -> `"::1"`).
fn strip_ipv6_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        if inner.contains(':') {
            return inner;
        }
    }
    trimmed
}

/// The address a hostname is connected at: an override if there is one, else DNS with the preferred family first.
pub fn resolve(host: &str) -> io::Result<Resolved> {
    let clean_host = strip_ipv6_brackets(host);
    let s = bound_settings();
    let Some(s) = s else {
        return lookup(clean_host, 0).and_then(|all| {
            all.into_iter()
                .next()
                .map(|addr| Resolved {
                    host: clean_host.to_string(),
                    addr,
                })
                // Note: Java's InetAddress.getByName throws UnknownHostException when a name
                // has no address; this is the same outcome as an io error.
                .ok_or_else(|| unknown_host(host))
        });
    };
    let fixed = override_rows(&s.get(DNS_OVERRIDES, ""), clean_host)
        .or_else(|| override_rows(&s.get(DNS_OVERRIDES, ""), host));
    if let Some(fixed) = fixed {
        // The name is kept with the address, so TLS still names the host asked for.
        let addr = strip_ipv6_brackets(&fixed)
            .parse::<IpAddr>()
            .map_err(|_| unknown_host(host))?;
        return Ok(Resolved {
            host: clean_host.to_string(),
            addr,
        });
    }
    let all = lookup(clean_host, s.get_int(DNS_TIMEOUT, 300))?;
    let mut mode = s.get(DNS_MODE, "system");
    if mode == "system" && crate::core::outbound_bind::outbound_interface().is_some() {
        // When IPv4 TUN mode is active, prefer IPv4 on the bound physical NIC so IPv4-only
        // Wi-Fi/Ethernet links never fail with EHOSTUNREACH on AAAA records.
        mode = "ipv4".to_string();
    }
    prefer(&all, &mode)
        .map(|addr| Resolved {
            host: clean_host.to_string(),
            addr,
        })
        .ok_or_else(|| unknown_host(host))
}

// Note: Java's UnknownHostException has no std counterpart; NotFound is the same outcome.
fn unknown_host(host: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("unknown host: {host}"))
}

/// Whether Settings > Network > DNS gives this hostname an address of the user's choosing.
pub fn overridden(host: &str) -> bool {
    let s = bound_settings();
    s.is_some_and(|s| override_rows(&s.get(DNS_OVERRIDES, ""), host).is_some())
}

/// The IP an override row gives a hostname, or null. Rows are: enabled, hostname, IP address.
pub fn override_rows(rows: &str, host: &str) -> Option<String> {
    for line in rows.split('\n') {
        let c: Vec<&str> = line.split('\t').collect();
        if c.len() < 3 || c[0] == "false" || c[2].trim().is_empty() {
            continue;
        }
        if c[1].trim().eq_ignore_ascii_case(host) {
            // Only a literal address is accepted, so an override never causes a lookup of its own.
            let ip = c[2].trim();
            if is_dotted_quad(ip) || (ip.contains(':') && is_ipv6_literal(ip)) {
                return Some(ip.to_string());
            }
        }
    }
    None
}

// Note: Java `ip.matches("[0-9.]+")`; the same ASCII class without a regex engine.
fn is_dotted_quad(ip: &str) -> bool {
    !ip.is_empty() && ip.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

// Note: Java `ip.matches("[0-9a-fA-F:.%\\[\\]]+")`.
fn is_ipv6_literal(ip: &str) -> bool {
    !ip.is_empty()
        && ip.bytes().all(|b| {
            b.is_ascii_hexdigit() || b == b':' || b == b'.' || b == b'%' || b == b'[' || b == b']'
        })
}

/// The first address of the preferred family, or the first of all when there is none of it.
pub fn prefer(all: &[IpAddr], mode: &str) -> Option<IpAddr> {
    if all.is_empty() {
        return None;
    }
    for a in all {
        if mode == "ipv4" && a.is_ipv4() {
            return Some(*a);
        }
        if mode == "ipv6" && a.is_ipv6() {
            return Some(*a);
        }
    }
    Some(all[0])
}

fn lookup(host: &str, timeout_seconds: i32) -> io::Result<Vec<IpAddr>> {
    if timeout_seconds <= 0 {
        return lookup_now(host);
    }
    // Note: Java runs InetAddress.getAllByName on a daemon thread with a CompletableFuture
    // and a timed get; the channel and recv_timeout are the same shape.
    let (tx, rx) = std::sync::mpsc::channel();
    let name = host.to_string();
    std::thread::Builder::new()
        .name("dns-lookup".to_string())
        .spawn(move || {
            let _ = tx.send(lookup_now(&name));
        })
        .map_err(|e| io::Error::other(e.to_string()))?;
    match rx.recv_timeout(Duration::from_secs(timeout_seconds as u64)) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host}: name resolution timed out after {timeout_seconds} s"),
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(unknown_host(host)),
    }
}

fn lookup_now(host: &str) -> io::Result<Vec<IpAddr>> {
    let bare = strip_ipv6_brackets(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let addrs = (bare, 0u16)
        .to_socket_addrs()
        .map_err(|_| unknown_host(host))?;
    let mut out: Vec<IpAddr> = Vec::new();
    for a in addrs {
        if !out.contains(&a.ip()) {
            out.push(a.ip());
        }
    }
    if out.is_empty() {
        return Err(unknown_host(host));
    }
    // Note: InetAddress defaults to preferIPv6Addresses=false, so IPv4 addresses precede
    // IPv6 ones; getaddrinfo has no such guarantee. The stable sort keeps each family's order.
    out.sort_by_key(|a| !a.is_ipv4());
    Ok(out)
}

// ---- SOCKS ----

/// The SOCKS proxy a connection to this host goes through, or null.
pub fn socks_for(host: &str) -> Option<UpstreamProxy> {
    let p = socks_proxy()?;
    let s = bound_settings();
    if let Some(s) = s {
        for line in s.get(SOCKS_BYPASS, "").split('\n') {
            let pattern = line.split('\t').next().unwrap_or("").trim();
            if !pattern.is_empty() && host_matches_str(pattern, host) {
                return None;
            }
        }
    }
    Some(p)
}

/// The SOCKS proxy that is switched on, whatever the host, or null.
pub fn socks_proxy() -> Option<UpstreamProxy> {
    let s = bound_settings()?;
    if !s.get_bool(SOCKS_ON, false) {
        return None;
    }
    let proxy_host = s.get(SOCKS_HOST, "");
    let proxy_host = proxy_host.trim();
    if proxy_host.is_empty() {
        return None;
    }
    let mut p = UpstreamProxy::new();
    p.r#type = Some(ProxyType::SOCKS);
    p.host = Some(proxy_host.to_string());
    p.port = s.get_int(SOCKS_PORT, 1080);
    p.user = Some(s.get(SOCKS_USER, ""));
    p.pass = Some(s.get(SOCKS_PASSWORD, ""));
    Some(p)
}

/// Whether names are left to the SOCKS proxy to resolve.
pub fn socks_resolves() -> bool {
    match bound_settings() {
        None => true,
        Some(s) => s.get_bool(SOCKS_DNS, true),
    }
}

/// The name and password the SOCKS proxy at this address is given, or null.
// Note: helper of this port; Java had it inline or in a nested member.
pub fn socks_login(proxy_host: Option<&str>) -> Option<(String, String)> {
    let s = bound_settings()?;
    if !s.get_bool(SOCKS_ON, false) || s.get(SOCKS_USER, "").is_empty() {
        return None;
    }
    if let Some(proxy_host) = proxy_host {
        if !proxy_host.eq_ignore_ascii_case(s.get(SOCKS_HOST, "").trim()) {
            return None;
        }
    }
    Some((s.get(SOCKS_USER, ""), s.get(SOCKS_PASSWORD, "")))
}

/// A host against a pattern: the name itself, or with * for any run of characters.
pub fn host_matches(pattern: &Option<String>, host: &str) -> bool {
    let Some(pattern) = pattern else {
        return false;
    };
    host_matches_str(pattern, host)
}

// Note: helper of this port; Java had it inline or in a nested member.
fn host_matches_str(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    if p.is_empty() || p == "*" {
        return true;
    }
    if !p.contains('*') {
        return p == h;
    }
    // Note: Java's Pattern.quote never returns an empty string ("\Q\E"), so a leading or
    // trailing empty piece still separates the pieces that follow; joining with ".*" is that shape.
    let mut rx = String::new();
    let mut first = true;
    for piece in p.split('*') {
        if !first {
            rx.push_str(".*");
        }
        rx.push_str(&regex::escape(piece));
        first = false;
    }
    // Note: Java's String.matches anchors the whole subject, as this does.
    regex::Regex::new(&format!("(?s)^{rx}$"))
        .map(|re| re.is_match(&h))
        .unwrap_or(false)
}

// ---- HTTP ----

// Note: BiPredicate<HttpService,String> becomes a boxed Fn; Java's lambda identity is kept
// by storing an Arc so the same test object serves every call.
static STREAM_TEST: OnceLock<Mutex<Option<Arc<dyn Fn(&HttpService, &str) -> bool + Send + Sync>>>> =
    OnceLock::new();

fn stream_test_cell(
) -> &'static Mutex<Option<Arc<dyn Fn(&HttpService, &str) -> bool + Send + Sync>>> {
    STREAM_TEST.get_or_init(|| Mutex::new(None))
}

/// Settings > Network > HTTP > HTTP/2: "Default to HTTP/2 if the server supports it".
pub const HTTP2_DEFAULT: &str = "http.http2";

/// The protocol a tool starts a new request on: HTTP/2 only when the setting is on, the target is HTTPS and it offers HTTP/2.
// Note: helper of this port; Java had it inline or in a nested member.
pub fn default_mode_for(setting: bool, secure: bool, server_speaks_http2: bool) -> HttpMode {
    if setting && secure && server_speaks_http2 {
        HttpMode::Http2
    } else {
        HttpMode::Http1
    }
}

/// The same for a target, asking the server once (the answer is kept for the session).
pub fn default_mode(svc: Option<&HttpService>) -> HttpMode {
    let s = bound_settings();
    let on = s.as_ref().map(|s| s.get_bool(HTTP2_DEFAULT, true)).unwrap_or(true);
    let Some(svc) = svc else {
        return HttpMode::Http1;
    };
    if !on || !svc.secure() {
        return HttpMode::Http1;
    }
    default_mode_for(true, true, speaks_http2(Some(svc)))
}

type Http2Probe = Arc<dyn Fn(&HttpService) -> bool + Send + Sync>;

// Note: helper of this port; Java had it inline or in a nested member.
fn http2_known() -> &'static Mutex<std::collections::HashMap<String, bool>> {
    static KNOWN: OnceLock<Mutex<std::collections::HashMap<String, bool>>> = OnceLock::new();
    KNOWN.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

// Note: helper of this port; Java had it inline or in a nested member.
fn http2_probe_cell() -> &'static Mutex<Option<Http2Probe>> {
    static PROBE: OnceLock<Mutex<Option<Http2Probe>>> = OnceLock::new();
    PROBE.get_or_init(|| Mutex::new(None))
}

/// For tests: stand in for the handshake that asks a server whether it speaks HTTP/2.
pub fn set_http2_probe(probe: Option<Http2Probe>) {
    *http2_probe_cell().lock().unwrap() = probe;
    http2_known().lock().unwrap().clear();
}

/// Whether the server at that address chooses HTTP/2 when offered it.
pub fn speaks_http2(svc: Option<&HttpService>) -> bool {
    let Some(svc) = svc else {
        return false;
    };
    if !svc.secure() {
        return false;
    }
    let key = format!("{}:{}", svc.host().to_ascii_lowercase(), svc.port());
    if let Some(v) = http2_known().lock().unwrap().get(&key) {
        return *v;
    }
    let probe = http2_probe_cell().lock().unwrap().clone();
    let answer = match probe {
        Some(probe) => probe(svc),
        None => probe_http2(svc),
    };
    http2_known().lock().unwrap().insert(key, answer);
    answer
}

/// One TLS handshake offering h2 and http/1.1. A server that cannot be reached this way counts as HTTP/1.
fn probe_http2(svc: &HttpService) -> bool {
    match probe_http2_handshake(svc) {
        Ok(answer) => answer,
        Err(_) => false,
    }
}

fn probe_http2_handshake(svc: &HttpService) -> io::Result<bool> {
    let port = u16::try_from(svc.port())
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid port: {}", svc.port())))?;
    let cfg = context(svc.host(), &["h2", "http/1.1"])?;
    let server_name = server_name(svc.host())?;
    let mut conn = rustls::ClientConnection::new(cfg, server_name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let resolved = resolve(svc.host())?;
    let mut sock = crate::core::outbound_bind::connect_tcp_timeout(
        &SocketAddr::new(resolved.addr, port),
        Duration::from_millis(5000),
    )?;
    sock.set_read_timeout(Some(Duration::from_millis(5000)))?;
    sock.set_write_timeout(Some(Duration::from_millis(5000)))?;
    while conn.is_handshaking() {
        let (rd, wr) = conn.complete_io(&mut sock)?;
        if rd == 0 && wr == 0 && conn.is_handshaking() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
    }
    Ok(conn.alpn_protocol() == Some(b"h2".as_slice()))
}

pub fn set_stream_test(test: Option<Arc<dyn Fn(&HttpService, &str) -> bool + Send + Sync>>) {
    *stream_test_cell().lock().unwrap() = test;
}

/// Whether the URL is one of those listed as returning a response that does not end.
pub fn streams(svc: &HttpService, path: &str) -> bool {
    let t = stream_test_cell().lock().unwrap().clone();
    match t {
        Some(t) if bound_settings().is_some() => t(svc, path),
        _ => false,
    }
}

pub fn event_streams_stream() -> bool {
    match bound_settings() {
        None => true,
        Some(s) => s.get_bool("http.streaming.eventStream", true),
    }
}

/// "Strip chunked encoding metadata in streaming responses": off keeps a stream's chunk sizes as the server sent them.
pub fn strips_chunked() -> bool {
    match bound_settings() {
        None => true,
        Some(s) => s.get_bool("http.streaming.stripChunked", true),
    }
}

pub fn stores_streams() -> bool {
    match bound_settings() {
        None => true,
        Some(s) => s.get_bool("http.streaming.store", true),
    }
}

pub fn understands100() -> bool {
    match bound_settings() {
        None => true,
        Some(s) => s.get_bool("http.100.understand", true),
    }
}

pub fn removes100() -> bool {
    match bound_settings() {
        None => false,
        Some(s) => s.get_bool("http.100.remove", false),
    }
}

/// How long an open-ended response may go quiet before it is taken as finished, in milliseconds; 0 for the socket's own timeout.
pub fn open_ended_ms() -> i32 {
    let Some(s) = bound_settings() else {
        return 0;
    };
    let seconds = s.get_int("timeout.openEnded", 10);
    if seconds <= 0 {
        0
    } else {
        seconds.saturating_mul(1000)
    }
}

// Note: Java's CASE_INSENSITIVE folds ASCII only, which (?i-u) would say; the str regex
// engine refuses a negated class that could match invalid UTF-8, so (?i) is used and only
// case folding beyond ASCII differs.
fn refresh_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)^\s*\d+\s*[;,]\s*(?:url\s*=\s*)?["']?([^"'>\s][^"'>]*)"#,
        )
        .unwrap()
    })
}

const QUOTED: &str = r#"(?:"([^"]+)"|'([^']+)')"#;

// Note: helper of this port; Java had it inline or in a nested member.
fn meta_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(
            r#"(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*{QUOTED}"#
        ))
        .unwrap()
    })
}

// Note: helper of this port; Java had it inline or in a nested member.
fn meta_reversed_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(
            r#"(?i)<meta[^>]+content\s*=\s*{QUOTED}[^>]*http-equiv\s*=\s*["']?refresh"#
        ))
        .unwrap()
    })
}

// Note: helper of this port; Java had it inline or in a nested member.
fn script_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)"#,
        )
        .unwrap()
    })
}

/// Where a response redirects to, by the kinds of redirection allowed
/// (Settings > Network > HTTP > Allowed redirect types), or null.
pub fn redirect_target(response: Option<&HttpMessage>) -> Option<String> {
    let s = bound_settings();
    let status = s.as_ref().map(|s| s.get_bool("http.redirect.3xx", true)).unwrap_or(true);
    let any = s.as_ref().is_some_and(|s| s.get_bool("http.redirect.anyLocation", false));
    let refresh = s.as_ref().is_some_and(|s| s.get_bool("http.redirect.refreshHeader", true));
    let meta = s.as_ref().is_some_and(|s| s.get_bool("http.redirect.metaRefresh", true));
    let script = s.as_ref().is_some_and(|s| s.get_bool("http.redirect.javascript", false));
    let response = response?;
    let sc = response.status_code();
    let location = response.header("Location");
    if let Some(location) = &location {
        if !location.trim().is_empty() && (any || (status && (300..=399).contains(&sc))) {
            return Some(location.trim().to_string());
        }
    }
    if refresh {
        if let Some(h) = response.header("Refresh") {
            if let Some(m) = refresh_re().captures(&h) {
                return Some(m.get(1).unwrap().as_str().trim().to_string());
            }
        }
    }
    if !meta && !script {
        return None;
    }
    let type_ = response.header("Content-Type");
    if let Some(t) = &type_ {
        if !t.to_ascii_lowercase().contains("html") {
            return None;
        }
    }
    let body = response.body();
    if body.is_empty() {
        return None;
    }
    // Only the start of the page is searched: a redirecting page says so at once.
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).to_string();
    if meta {
        for re in [meta_re(), meta_reversed_re()] {
            if let Some(m) = re.captures(&text) {
                let content = m.get(1).or_else(|| m.get(2)).map(|g| g.as_str()).unwrap_or("");
                let content = content.replace("&amp;", "&");
                if let Some(r) = refresh_re().captures(&content) {
                    return Some(r.get(1).unwrap().as_str().trim().to_string());
                }
            }
        }
    }
    if script {
        if let Some(m) = script_re().captures(&text) {
            return Some(m.get(1).or_else(|| m.get(2)).unwrap().as_str().trim().to_string());
        }
    }
    None
}

// ---- TLS ----

// Note: Java caches SSLContext per trust/client-certificate key. rustls fixes ALPN on the
// ClientConfig too, so the offered protocols are part of the key here.
static CONTEXTS: Mutex<Vec<(String, Arc<ClientConfig>)>> = Mutex::new(Vec::new());

/// Every certificate is accepted, as Java's X509ExtendedTrustManager does when verification is off.
#[derive(Debug)]
struct TrustAll;

impl ServerCertVerifier for TrustAll {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Whether server certificates are checked (Verify upstream TLS).
pub fn verifies() -> bool {
    match bound_settings() {
        None => false,
        Some(s) => s.get_bool(TLS_VERIFY, false),
    }
}

/// Whether connections to this host need a TLS context of their own: verified, or with a client certificate.
pub fn special(host: &str) -> bool {
    let Some(s) = bound_settings() else {
        return false;
    };
    verifies() || client_row(&s.get(TLS_CLIENT, ""), host).is_some()
}

/// The TLS context for connections to a host: trusting every certificate
/// unless verification is on, and offering the client certificate set for
/// the host, if any.
pub fn context(host: &str, alpn: &[&str]) -> io::Result<Arc<ClientConfig>> {
    let s = bound_settings();
    let client = s
        .as_ref()
        .and_then(|s| client_row(&s.get(TLS_CLIENT, ""), host));
    let key = format!(
        "{}|{}|{}",
        if verifies() { "v" } else { "t" },
        client.as_ref().map(|c| c.join("\t")).unwrap_or_default(),
        alpn.join(",")
    );
    if let Some((_, cached)) = CONTEXTS
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| *k == key)
    {
        return Ok(Arc::clone(cached));
    }
    let mut keys = None;
    if let Some(client) = &client {
        match client_identity(&client[8], &client[9]) {
            Ok(k) => keys = Some(k),
            // A certificate that cannot be read must not stop the connection being tried without it.
            Err(e) => debug::error(
                &format!(
                    "client TLS certificate for {host} could not be loaded from {}",
                    client[8]
                ),
                Some(&e.to_string()),
            ),
        }
    }
    let prepared = prepare(s.as_deref())?;
    let provider = Arc::new(with_cipher_suites(
        rustls::crypto::aws_lc_rs::default_provider(),
        &prepared.ciphers,
    ));
    let builder = ClientConfig::builder_with_provider(provider).with_protocol_versions(
        &prepared
            .versions
            .iter()
            .map(|v| *v)
            .collect::<Vec<_>>(),
    );
    let builder = match builder {
        Ok(b) => b,
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    // Note: Java reads the runtime's own authorities (TrustManagerFactory.init(null)); rustls
    // has no such handle here, so the same public roots are taken from the Mozilla bundle, and the
    // custom CA rows are added to it.
    let builder = if verifies() {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        add_custom_authorities(&mut roots, &s.as_ref().map(|s| s.get(TLS_CA, "")).unwrap_or_default());
        builder.with_root_certificates(roots)
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustAll))
    };
    let mut cfg = match keys {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| io::Error::other(e.to_string()))?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    if s.as_ref().is_some_and(|s| s.get_bool(TLS_NO_RESUME, false)) {
        // Note: Java invalidates the session after the handshake (handshaken); rustls decides
        // it when the config is built, and disabling resumption has the same effect.
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    let cfg = Arc::new(cfg);
    CONTEXTS
        .lock()
        .unwrap()
        .push((key, Arc::clone(&cfg)));
    Ok(cfg)
}

// Note: helper of this port; Java had it inline or in a nested member.
fn server_name(host: &str) -> io::Result<ServerName<'static>> {
    let bare = strip_ipv6_brackets(host);
    ServerName::try_from(bare.to_string()).map_err(|_| unknown_host(host))
}

/// The protocols and cipher suites the settings leave enabled.
pub struct Prepared {
    /// The protocol versions to offer, in the runtime's own representation.
    pub versions: Vec<&'static rustls::SupportedProtocolVersion>,
    /// The cipher-suite names to leave enabled, empty for the provider's own list.
    pub ciphers: Vec<String>,
}

/// What Java's prepare(SSLSocket) applies before the handshake: the protocols and ciphers chosen, and
/// the name check when verifying.
pub fn prepare(s: Option<&Settings>) -> io::Result<Prepared> {
    let mut prepared = Prepared {
        versions: all_versions(),
        ciphers: Vec::new(),
    };
    let Some(s) = s else {
        return Ok(prepared);
    };
    let mode = s.get(TLS_PROTOCOLS, "all");
    if mode == "all" {
        prepared.versions = all_versions();
        prepared.ciphers = usable(&supported_ciphers(), None)
            .into_iter()
            .collect();
    } else if mode == "custom" {
        let protocols = usable(&supported_protocols(), Some(&s.get(TLS_CUSTOM_PROTOCOLS, "")));
        let chosen = usable(&supported_ciphers(), Some(&s.get(TLS_CUSTOM_CIPHERS, "")));
        if !protocols.is_empty() {
            prepared.versions = versions_named(&protocols);
        }
        if !chosen.is_empty() {
            prepared.ciphers = chosen;
        }
    }
    Ok(prepared)
}

// Note: helper of this port; Java had it inline or in a nested member.
fn all_versions() -> Vec<&'static rustls::SupportedProtocolVersion> {
    vec![&rustls::version::TLS13, &rustls::version::TLS12]
}

// Note: helper of this port; Java had it inline or in a nested member.
fn versions_named(names: &[String]) -> Vec<&'static rustls::SupportedProtocolVersion> {
    // Note: Java enables the named protocols on the socket; rustls offers the versions the
    // provider has, so the named ones are those of all_versions() that appear in the list.
    all_versions()
        .into_iter()
        .filter(|v| names.iter().any(|n| n == protocol_name(v.version)))
        .collect()
}

// Note: helper of this port; Java had it inline or in a nested member.
fn protocol_name(v: rustls::ProtocolVersion) -> &'static str {
    match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        _ => "",
    }
}

// Note: helper of this port; Java had it inline or in a nested member.
fn supported_protocols() -> Vec<String> {
    // Note: Java asks SSLContext.getDefault().getSupportedSSLParameters(); these are the
    // protocol versions the rustls provider can speak.
    vec!["TLSv1.2".to_string(), "TLSv1.3".to_string()]
}

fn supported_ciphers() -> Vec<String> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut out = Vec::new();
    for suite in provider.cipher_suites {
        let name = cipher_name(&suite);
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}

/// The Java name of a rustls cipher suite.
// Note: helper of this port; Java had it inline or in a nested member.
fn cipher_name(suite: &rustls::SupportedCipherSuite) -> String {
    let debug = format!("{:?}", suite.suite());
    // rustls names its TLS 1.3 suites TLS13_AES_256_GCM_SHA384; Java's name is TLS_AES_256_GCM_SHA384.
    match debug.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => debug,
    }
}

// Note: helper of this port; Java had it inline or in a nested member.
fn with_cipher_suites(
    mut provider: rustls::crypto::CryptoProvider,
    chosen: &[String],
) -> rustls::crypto::CryptoProvider {
    if chosen.is_empty() {
        return provider;
    }
    let kept: Vec<rustls::SupportedCipherSuite> = provider
        .cipher_suites
        .iter()
        .filter(|s| chosen.iter().any(|c| *c == cipher_name(s)))
        .cloned()
        .collect();
    if !kept.is_empty() {
        provider.cipher_suites = kept;
    }
    provider
}

/// Those of the supported names that were chosen (all of them when nothing is said), never the SSLv2 hello or signalling suites.
pub fn usable(supported: &[String], chosen: Option<&str>) -> Vec<String> {
    let want: Option<Vec<String>> = match chosen {
        Some(c) if !c.trim().is_empty() => Some(
            c.split(',')
                .filter(|p| !p.trim().is_empty())
                .map(|p| p.trim().to_string())
                .collect(),
        ),
        _ => None,
    };
    let mut out = Vec::new();
    for name in supported {
        if name == "SSLv2Hello" || name.contains("_SCSV") {
            continue;
        }
        if let Some(want) = &want {
            if !want.contains(name) {
                continue;
            }
        }
        out.push(name.clone());
    }
    out
}

/// Whether the array holds the name; for the tests.
pub fn has(names: &[String], name: &str) -> bool {
    names.iter().any(|n| n == name)
}

// Note: helper of this port; Java had it inline or in a nested member.
fn add_custom_authorities(roots: &mut RootCertStore, rows: &str) {
    for line in rows.split('\n') {
        let c: Vec<&str> = line.split('\t').collect();
        if c.len() < 2 || c[1].trim().is_empty() {
            continue;
        }
        match read_certificates(c[1]) {
            Ok(certs) => {
                for cert in certs {
                    let _ = roots.add(cert);
                }
            }
            Err(e) => debug::error(
                &format!("custom CA certificate could not be read from {}", c[1]),
                Some(&e.to_string()),
            ),
        }
    }
}

// Note: helper of this port; Java had it inline or in a nested member.
fn read_certificates(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let data = std::fs::read(path)?;
    let mut out = Vec::new();
    // Note: CertificateFactory.generateCertificates reads a PKCS#7 bundle or a single DER
    // certificate; rustls-pemfile covers the PEM form and a bare DER is taken as one certificate.
    let mut reader = std::io::Cursor::new(&data);
    for cert in rustls_pemfile::certs(&mut reader) {
        out.push(cert.map_err(|e| io::Error::other(e.to_string()))?);
    }
    if out.is_empty() {
        out.push(CertificateDer::from(data));
    }
    Ok(out)
}

/// The first enabled client certificate row whose host matches, or null. Rows
/// are: enabled, host, type, alias, subject, issuer, intermediate CA, key,
/// then the file and its password.
pub fn client_row(rows: &str, host: &str) -> Option<Vec<String>> {
    for line in rows.split('\n') {
        let c: Vec<String> = line.split('\t').map(|s| s.to_string()).collect();
        if c.len() < 10 || c[0] == "false" || c[8].trim().is_empty() {
            continue;
        }
        if host_matches_str(&c[1], host) {
            return Some(c);
        }
    }
    None
}

/// The certificate chain and key of a PKCS#12 file, as Java's keyManagers returns them.
// Note: helper of this port; Java had it inline or in a nested member.
fn client_identity(
    file: &str,
    password: &str,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    use p12_keystore::{KeyStore as P12KeyStore, Pkcs12ImportPolicy};
    let data = std::fs::read(file)?;
    let ks = P12KeyStore::from_pkcs12(&data, password, Pkcs12ImportPolicy::Strict)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let (_, chain) = ks
        .private_key_chain()
        .ok_or_else(|| io::Error::other("The keystore holds no certificate with a private key."))?;
    let certs = chain
        .certs()
        .iter()
        .map(|cert| CertificateDer::from(cert.as_der().to_vec()))
        .collect::<Vec<_>>();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(chain.key().as_der().to_vec()));
    Ok((certs, key))
}

/// After the handshake: note the certificate the server showed, and drop the session if it is not to be resumed.
pub fn handshaken(peer: &[CertificateDer<'static>], host: &str) {
    let Some(s) = bound_settings() else {
        return;
    };
    if let Some(leaf) = peer.first() {
        if let Err(e) = remember(&s, host, leaf) {
            debug::error(
                &format!("the certificate shown by {host} could not be recorded"),
                Some(&e.to_string()),
            );
        }
    }
}

// Note: helper of this port; Java had it inline or in a nested member.
fn seen() -> &'static Mutex<std::collections::HashSet<String>> {
    static SEEN: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    SEEN.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

/// Add a server certificate to the list of those seen, once. Rows are: host, name, issuer, then the certificate itself.
fn remember(s: &Settings, host: &str, cert: &CertificateDer<'_>) -> io::Result<()> {
    let der = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
    let key = format!("{host}|{}", {
        // Note: Java keys the set on String.hashCode of the base64 text; the text is used
        // here, which separates the same certificates and no more.
        let mut h: i32 = 0;
        for unit in der.encode_utf16() {
            h = h.wrapping_mul(31).wrapping_add(unit as i32);
        }
        h
    });
    if !seen().lock().unwrap().insert(key) {
        return Ok(());
    }
    {
        let rows = s.get(TLS_SERVER, "");
        if rows.contains(&format!("\t{der}")) {
            return Ok(());
        }
        let lines: Vec<&str> = if rows.is_empty() {
            Vec::new()
        } else {
            rows.split('\n').collect()
        };
        let mut sb = String::new();
        // Kept to a size that stays quick to store: the newest 500.
        let start = lines.len().saturating_sub(499);
        for line in &lines[start..] {
            sb.push_str(line);
            sb.push('\n');
        }
        let (subject, issuer) = certificate_names(cert).unwrap_or_default();
        sb.push_str(&clean(host));
        sb.push('\t');
        sb.push_str(&clean(&common_name(&subject)));
        sb.push('\t');
        sb.push_str(&clean(&common_name(&issuer)));
        sb.push('\t');
        sb.push_str(&der);
        sb.push('\n');
        s.set(TLS_SERVER, &sb);
    }
    Ok(())
}

/// The subject and issuer distinguished names of a certificate.
// Note: helper of this port; Java had it inline or in a nested member.
fn certificate_names(cert: &CertificateDer<'_>) -> Option<(String, String)> {
    use x509_parser::prelude::*;
    let (_, parsed) = X509Certificate::from_der(cert.as_ref()).ok()?;
    Some((
        parsed.subject().to_string(),
        parsed.issuer().to_string(),
    ))
}

fn clean(s: &str) -> String {
    s.replace('\t', " ").replace('\n', " ")
}

/// The CN of a distinguished name, or the whole name when it has none.
pub fn common_name(dn: &str) -> String {
    // Note: Java walks an LdapName's RDNs. Only the CN is asked for here, so the first
    // CN attribute of the name is read, which is what that walk returns.
    for part in split_rdns(dn) {
        let mut it = part.splitn(2, '=');
        let (Some(kind), Some(value)) = (it.next(), it.next()) else {
            continue;
        };
        if kind.trim().eq_ignore_ascii_case("CN") {
            return value.trim().trim_matches('"').to_string();
        }
    }
    dn.to_string()
}

// Note: LdapName splits RDNs on commas and plus signs that are not escaped by a backslash.
fn split_rdns(dn: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in dn.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
            cur.push(ch);
        } else if ch == ',' || ch == '+' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

/// The protocols and cipher suites this runtime can speak, for the custom lists.
pub fn supported() -> (Vec<String>, Vec<String>) {
    (supported_protocols(), supported_ciphers())
}

/// Read a PKCS#12 file: its first key entry's alias, subject, issuer and whether a chain came with it.
pub fn describe_client_certificate(file: &str, password: &str) -> io::Result<Vec<String>> {
    use p12_keystore::{KeyStore as P12KeyStore, Pkcs12ImportPolicy};
    let data = std::fs::read(file)?;
    let ks = P12KeyStore::from_pkcs12(&data, password, Pkcs12ImportPolicy::Strict)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let (alias, chain) = ks
        .private_key_chain()
        .ok_or_else(|| io::Error::other("The file contains no private key with a certificate."))?;
    let certs = chain.certs();
    if certs.is_empty() {
        return Err(io::Error::other(
            "The file contains no private key with a certificate.",
        ));
    }
    let leaf = CertificateDer::from(certs[0].as_der().to_vec());
    let (subject, issuer) = certificate_names(&leaf).unwrap_or_default();
    let intermediate = if certs.len() > 1 {
        let second = CertificateDer::from(certs[1].as_der().to_vec());
        certificate_names(&second)
            .map(|(subject, _)| common_name(&subject))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let algorithm = public_key_algorithm(&leaf);
    Ok(vec![
        alias.to_string(),
        common_name(&subject),
        common_name(&issuer),
        intermediate,
        algorithm,
    ])
}

// Note: helper of this port; Java had it inline or in a nested member.
fn public_key_algorithm(cert: &CertificateDer<'_>) -> String {
    use x509_parser::prelude::*;
    let Ok((_, parsed)) = X509Certificate::from_der(cert.as_ref()) else {
        return String::new();
    };
    let oid = parsed.public_key().algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => "RSA".to_string(),
        "1.2.840.10045.2.1" => "EC".to_string(),
        "1.3.101.112" => "EdDSA".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        _ => oid,
    }
}

#[cfg(test)]
mod ipv6_resolve_tests {
    use super::*;

    #[test]
    fn resolve_accepts_bracketed_and_bare_ipv6_literals() {
        let r1 = resolve("[::1]").expect("bracketed ::1");
        assert_eq!(r1.addr, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        let r2 = resolve("[2001:67c:4e8:f004::a]").expect("bracketed public IPv6");
        assert_eq!(r2.addr, "2001:67c:4e8:f004::a".parse::<IpAddr>().unwrap());
        let r3 = resolve("127.0.0.1").expect("IPv4 literal");
        assert_eq!(r3.addr, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn server_name_strips_ipv6_brackets() {
        let sn_bracketed = server_name("[::1]").expect("bracketed IPv6 ServerName");
        let sn_bare = server_name("::1").expect("bare IPv6 ServerName");
        assert_eq!(sn_bracketed, sn_bare);
        assert!(matches!(sn_bracketed, ServerName::IpAddress(_)));
    }

    #[test]
    fn probe_http2_handshake_terminates_on_peer_eof_without_spinning() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_thread = std::thread::spawn(move || {
            if let Ok((sock, _)) = listener.accept() {
                drop(sock);
            }
        });

        let svc = HttpService::new("127.0.0.1".to_string(), i32::from(port), true);
        let started = std::time::Instant::now();
        let res = probe_http2_handshake(&svc);
        let elapsed = started.elapsed();
        let _ = accept_thread.join();

        assert!(res.is_err(), "peer EOF during TLS handshake must return Err");
        assert!(
            elapsed < Duration::from_secs(2),
            "probe_http2_handshake must fail immediately on EOF, took {:?}",
            elapsed
        );
    }
}
