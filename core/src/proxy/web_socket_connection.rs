use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::core::debug;
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::suite_context::SuiteContext;
use crate::core::web_socket_message::{Direction, Op, WebSocketMessage};
use crate::proxy::match_replace_rule::MatchReplaceRule;
use crate::proxy::web_socket_frame::WebSocketFrame;
use crate::proxy::ws_interceptor::WsInterceptor;

static IDS: AtomicI32 = AtomicI32::new(0);
static LIVE: Mutex<Vec<Arc<WebSocketConnection>>> = Mutex::new(Vec::new());
static LIVE_LISTENERS: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(Vec::new());

/// Global toggle, driven by the WebSocket tool's intercept checkbox.
// Note: Java's public volatile boolean is an atomic static; load/store give the same access.
pub static INTERCEPTING: AtomicBool = AtomicBool::new(false);
/// Settings > Tools > Proxy > WebSocket interception rules.
pub static INTERCEPT_CLIENT_TO_SERVER: AtomicBool = AtomicBool::new(true);
pub static INTERCEPT_SERVER_TO_CLIENT: AtomicBool = AtomicBool::new(true);
pub static INTERCEPT_IN_SCOPE_ONLY: AtomicBool = AtomicBool::new(false);
/// Says whether a host is in the target scope, for "Only intercept in-scope messages".
// Note: java.util.function.Predicate<String> is a shareable callback behind a lock.
pub static IN_SCOPE: RwLock<Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>> = RwLock::new(None);
static INTERCEPTOR: RwLock<Option<Arc<dyn WsInterceptor + Send + Sync>>> = RwLock::new(None);
static SEEN: Mutex<Vec<Arc<WebSocketConnection>>> = Mutex::new(Vec::new());
const SEEN_LIMIT: usize = 200;

// Note: java.io.Closeable has no read-timeout query. ProxyServer passes the raw browser
// socket through this trait, and the idle-browser test reads its timeout without JVM reflection.
pub trait ClientSide: Send + Sync {
    fn close(&self) -> io::Result<()>;
    fn read_timeout(&self) -> io::Result<Option<Duration>>;
}

// Note: Socket.close() maps to shutting down both directions; Socket.getSoTimeout() maps to
// TcpStream::read_timeout(), where Java's zero timeout is Rust's None.
impl ClientSide for TcpStream {
    fn close(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Both)
    }

    fn read_timeout(&self) -> io::Result<Option<Duration>> {
        TcpStream::read_timeout(self)
    }
}

/// One upgraded WebSocket connection. It pumps frames both ways between the
/// browser and the upstream server, recording each into the suite's WebSocket
/// store, optionally pausing text/binary frames for interception, and letting the
/// tester inject new frames (the WebSocket equivalent of Repeater).
pub struct WebSocketConnection {
    pub id: i32,
    /// When the connection was made.
    pub created: i64,
    pub service: Option<HttpService>,
    ctx: SuiteContext,
    // to the browser (frames unmasked)
    client_out: Option<Mutex<Box<dyn Write + Send>>>,
    // to the upstream server (frames masked)
    server_out: Option<Mutex<Box<dyn Write + Send>>>,
    // WebSocket match and replace, shared with the proxy
    // Note: the Java List reference is shared; Arc<RwLock<Vec<_>>> preserves that sharing.
    rules: Option<Arc<RwLock<Vec<MatchReplaceRule>>>>,
    open: AtomicBool,
    /// The proxy listener port the browser connected through, for the history's Listener port column.
    listener_port: AtomicI32,
    /// The browser's end of the connection, closed once the server's end is gone.
    client_side: RwLock<Option<Arc<dyn ClientSide>>>,
    // Note: CountDownLatch(1) is a flag and condition variable; std has no latch.
    client_done: (Mutex<bool>, Condvar),
    handshake: RwLock<Option<HttpMessage>>,
}

impl WebSocketConnection {
    fn held(&self, dir: Direction) -> bool {
        Self::holds(dir == Direction::C2s, &self.host())
    }

    /// Whether a message in that direction, to or from that host, is one the interception rules stall.
    pub fn holds(client_to_server: bool, host: &str) -> bool {
        if if client_to_server {
            !INTERCEPT_CLIENT_TO_SERVER.load(Ordering::SeqCst)
        } else {
            !INTERCEPT_SERVER_TO_CLIENT.load(Ordering::SeqCst)
        } {
            return false;
        }
        if !INTERCEPT_IN_SCOPE_ONLY.load(Ordering::SeqCst) {
            return true;
        }
        let test = IN_SCOPE.read().unwrap().clone();
        // Note: Java catches RuntimeException from the predicate; a Rust panic is its counterpart.
        catch_unwind(AssertUnwindSafe(|| test.as_ref().map_or(true, |test| test(host))))
            .unwrap_or(true)
    }

    pub fn live() -> Vec<Arc<WebSocketConnection>> {
        // Note: CopyOnWriteArrayList's live List is returned as a snapshot of its Arc entries.
        LIVE.lock().unwrap().clone()
    }

    /// Connections seen since the suite started, newest last, open or closed, for Repeater's "Select WebSocket".
    pub fn seen() -> Vec<Arc<WebSocketConnection>> {
        SEEN.lock().unwrap().clone()
    }

    /// The next connection ID, so a connection Repeater opens itself is numbered with the proxy's.
    pub fn next_id() -> i32 {
        IDS.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    pub fn set_interceptor(i: Option<Arc<dyn WsInterceptor + Send + Sync>>) {
        *INTERCEPTOR.write().unwrap() = i;
    }

    pub fn add_live_listener(r: Arc<dyn Fn() + Send + Sync>) {
        LIVE_LISTENERS.lock().unwrap().push(r);
    }

    fn live_changed() {
        let listeners = LIVE_LISTENERS.lock().unwrap().clone();
        for r in listeners {
            r();
        }
    }

    pub fn new(
        ctx: SuiteContext,
        service: Option<HttpService>,
        client_out: Option<Box<dyn Write + Send>>,
        server_out: Option<Box<dyn Write + Send>>,
        rules: Option<Arc<RwLock<Vec<MatchReplaceRule>>>>,
    ) -> WebSocketConnection {
        WebSocketConnection {
            id: IDS.fetch_add(1, Ordering::SeqCst).wrapping_add(1),
            // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
            created: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
            service,
            ctx,
            client_out: client_out.map(Mutex::new),
            server_out: server_out.map(Mutex::new),
            rules,
            open: AtomicBool::new(true),
            listener_port: AtomicI32::new(0),
            client_side: RwLock::new(None),
            client_done: (Mutex::new(false), Condvar::new()),
            handshake: RwLock::new(None),
        }
    }

    pub fn set_listener_port(&self, port: i32) {
        self.listener_port.store(port, Ordering::SeqCst);
    }

    pub fn listener_port(&self) -> i32 {
        self.listener_port.load(Ordering::SeqCst)
    }

    /// The address as the history shows it: http or https, the host, and the path without its query.
    pub fn history_url(&self) -> String {
        let scheme = if self.service.as_ref().is_some_and(|s| s.secure()) {
            "https"
        } else {
            "http"
        };
        let host = self.host();
        let port = self.service.as_ref().map_or(80, |s| s.port());
        let default_port = if self.service.as_ref().is_some_and(|s| s.secure()) {
            443
        } else {
            80
        };
        let handshake = self.handshake_request();
        let mut target = handshake
            .as_ref()
            .map(|h| h.request_target())
            .unwrap_or_default();
        if java_is_blank(&target) {
            target = "/".to_string();
        }
        if let Some(q) = target.find('?') {
            target.truncate(q);
        }
        format!(
            "{}://{}{}{}",
            scheme,
            host,
            if port == default_port {
                String::new()
            } else {
                format!(":{}", port)
            },
            target
        )
    }

    /// The full address with its query, as the Intercept queue shows it.
    pub fn full_url(&self) -> String {
        let scheme = if self.service.as_ref().is_some_and(|s| s.secure()) {
            "https"
        } else {
            "http"
        };
        let host = self.host();
        let port = self.service.as_ref().map_or(80, |s| s.port());
        let default_port = if self.service.as_ref().is_some_and(|s| s.secure()) {
            443
        } else {
            80
        };
        let handshake = self.handshake_request();
        let mut target = handshake
            .as_ref()
            .map(|h| h.request_target())
            .unwrap_or_default();
        if java_is_blank(&target) {
            target = "/".to_string();
        }
        format!(
            "{}://{}{}{}",
            scheme,
            host,
            if port == default_port {
                String::new()
            } else {
                format!(":{}", port)
            },
            target
        )
    }

    /// A message on this connection, marked with where it travelled.
    fn message(
        &self,
        dir: Direction,
        op: Op,
        payload: Vec<u8>,
        edited: bool,
    ) -> WebSocketMessage {
        WebSocketMessage::new(
            self.id,
            Some(self.host()),
            dir,
            op,
            Some(payload),
            edited,
        )
        .from(
            Some(self.history_url()),
            self.service.as_ref().is_some_and(|s| s.secure()),
            self.listener_port(),
        )
    }

    /// Relay until either side closes. Blocks the calling thread on the C2S pump.
    pub fn run(
        self: &Arc<Self>,
        client_in: &mut dyn Read,
        server_in: Box<dyn Read + Send>,
    ) {
        LIVE.lock().unwrap().push(Arc::clone(self));
        {
            let mut seen = SEEN.lock().unwrap();
            seen.push(Arc::clone(self));
            while seen.len() > SEEN_LIMIT {
                seen.remove(0);
            }
        }
        Self::live_changed();
        let (done_tx, done_rx) = mpsc::channel();
        let s2c = {
            let this = Arc::clone(self);
            let mut server_in = server_in;
            thread::Builder::new()
                .name(format!("ws-s2c-{}", self.id))
                .spawn(move || {
                    let result = catch_unwind(AssertUnwindSafe(|| {
                        this.pump(server_in.as_mut(), Direction::S2c);
                    }));
                    if let Err(e) = result {
                        // Normally the IOException path in pump() ends a relay; a
                        // runtime failure would otherwise vanish and look like a
                        // silently dead direction.
                        let detail = e
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_string())
                            .or_else(|| e.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        let service = this
                            .service
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_else(|| "null".to_string());
                        debug::error(
                            &format!("websocket s2c relay failed for {}", service),
                            Some(&detail),
                        );
                    }
                    this.server_gone();
                    // Note: JoinHandle has no timed join; this completion signal supplies
                    // the same one-second wait without detaching a thread that already ended.
                    let _ = done_tx.send(());
                })
                .unwrap()
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.pump(client_in, Direction::C2s); // this thread handles client-to-server
        }));
        // Every exit path lands here: a runtime failure in the pump must
        // not leave a stale "live" entry in the WebSockets panel.
        self.open.store(false, Ordering::SeqCst);
        {
            let mut done = self.client_done.0.lock().unwrap();
            *done = true;
            self.client_done.1.notify_all();
        }
        // Note: std threads have no interruption or join(millis); a timeout on the
        // completion signal is Thread.join(1000), and dropping the handle detaches on timeout.
        if done_rx.recv_timeout(Duration::from_secs(1)).is_ok() {
            let _ = s2c.join();
        }
        LIVE.lock()
            .unwrap()
            .retain(|c| !Arc::ptr_eq(c, self));
        Self::live_changed();
        if let Err(e) = result {
            resume_unwind(e);
        }
    }

    pub fn set_client_side(&self, c: Arc<dyn ClientSide>) {
        *self.client_side.write().unwrap() = Some(c);
    }

    // Note: exposes Socket.getSoTimeout() for WebSocketIdleBrowserTest without reflection;
    // an absent socket, no timeout, or a query error all read as None at this Rust boundary.
    pub fn client_side_read_timeout(&self) -> Option<Duration> {
        let client = self.client_side.read().unwrap().clone();
        client.and_then(|c| c.read_timeout().ok()).flatten()
    }

    /**
     * The server's end has closed. The browser learns of that only when its own
     * connection ends: left alone, the client-to-server pump waits on a browser
     * that has no reason to speak, the relay thread never returns, and the
     * connection stays listed as live. A Close frame the server sent is
     * answered by the browser at once, so it is given a moment to do so first.
     */
    fn server_gone(&self) {
        let done = self.client_done.0.lock().unwrap();
        let (done, _) = self
            .client_done
            .1
            .wait_timeout_while(done, Duration::from_secs(2), |done| !*done)
            .unwrap();
        if *done {
            return;
        }
        drop(done);
        let c = self.client_side.read().unwrap().clone();
        if let Some(c) = c {
            let _ = c.close();
        }
    }

    fn pump(&self, mut input: &mut dyn Read, dir: Direction) {
        // Note: the closure's io::Result is Java's catch (IOException ignored); catching a
        // panic only to run the finally assignment and rethrow preserves Java's finally semantics.
        let result = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
            while self.open.load(Ordering::SeqCst) {
                // Note: a reborrow makes the sized &mut dyn Read the codec's generic input.
                let Some(f) = WebSocketFrame::read(&mut input)? else {
                    break;
                };
                let op = WebSocketMessage::op_from(f.opcode);
                let mut payload = f.payload;
                let mut edited = false;

                // Match and replace runs on whole text messages only (a single
                // unfragmented frame), before interception sees them.
                if f.fin
                    && op == Op::Text
                    && self.rules.as_ref().is_some_and(|rules| {
                        rules.read().unwrap().len() > 0
                    })
                {
                    // Note: Java's UTF-8 decoder replaces malformed input; from_utf8_lossy does too.
                    let text = String::from_utf8_lossy(&payload).into_owned();
                    let rules = self.rules.as_ref().unwrap().read().unwrap();
                    let replaced = MatchReplaceRule::apply_all_ws(
                        &rules,
                        &text,
                        dir == Direction::C2s,
                    );
                    drop(rules);
                    if replaced != text {
                        payload = replaced.into_bytes();
                        edited = true;
                    }
                }

                if INTERCEPTING.load(Ordering::SeqCst)
                    && INTERCEPTOR.read().unwrap().is_some()
                    && (op == Op::Text || op == Op::Binary)
                    && self.held(dir)
                {
                    let probe = self.message(dir, op, payload.clone(), false);
                    // Note: Java reads the volatile interceptor again for the call. The trait
                    // returns Decision rather than null, so its d != null guards are unrepresentable.
                    // Clone the Arc before calling so the registry lock is not held while interception waits.
                    let interceptor = INTERCEPTOR.read().unwrap().clone();
                    let d = interceptor.as_ref().unwrap().intercept(&probe);
                    if d.drop {
                        continue; // drop: do not forward or log
                    }
                    if let Some(edited_payload) = d.payload {
                        if edited_payload != payload {
                            payload = edited_payload;
                            edited = true;
                        }
                    }
                }

                self.ctx
                    .ws_store()
                    .add(self.message(dir, op, payload.clone(), edited));
                let target = if dir == Direction::C2s {
                    &self.server_out
                } else {
                    &self.client_out
                };
                let out = WebSocketFrame::encode(
                    f.fin,
                    f.opcode,
                    Some(&payload),
                    dir == Direction::C2s,
                );
                {
                    let mut target = target.as_ref().unwrap().lock().unwrap();
                    target.write_all(&out)?;
                    target.flush()?;
                }
                if op == Op::Close {
                    break;
                }
            }
            Ok(())
        }));
        self.open.store(false, Ordering::SeqCst);
        match result {
            Ok(_) => {}
            Err(e) => resume_unwind(e),
        }
    }

    /// Inject a new text frame towards the server, as if the client sent it.
    pub fn send_text_to_server(&self, text: &str) -> io::Result<()> {
        self.send_to_server(1, Some(text.as_bytes()))
    }

    /// Whether the relay is still open.
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }

    /// The upgrade request that created this connection, for Send to Repeater; empty if unknown.
    pub fn handshake_request(&self) -> Option<HttpMessage> {
        self.handshake.read().unwrap().as_ref().map(HttpMessage::copy)
    }

    /// The ws:// or wss:// URL of this connection.
    pub fn web_socket_url(&self) -> String {
        let scheme = if self.service.as_ref().is_some_and(|s| s.secure()) {
            "wss"
        } else {
            "ws"
        };
        let host = self.host();
        let port = self.service.as_ref().map_or(80, |s| s.port());
        let default_port = if self.service.as_ref().is_some_and(|s| s.secure()) {
            443
        } else {
            80
        };
        let handshake = self.handshake_request();
        let mut target = handshake
            .as_ref()
            .map(|h| h.request_target())
            .unwrap_or_default();
        if java_is_blank(&target) {
            target = "/".to_string();
        }
        format!(
            "{}://{}{}{}",
            scheme,
            host,
            if port == default_port {
                String::new()
            } else {
                format!(":{}", port)
            },
            target
        )
    }

    /// Record the handshake request this connection was created with.
    pub fn set_handshake_request(&self, request: Option<HttpMessage>) {
        *self.handshake.write().unwrap() = request;
    }

    /// Inject a frame towards the upstream server (masked, as a client sends it).
    // Note: Rust has no overloading; the three-argument Java overload is send_to_server_with_fin.
    pub fn send_to_server(&self, opcode: i32, payload: Option<&[u8]>) -> io::Result<()> {
        self.send_to_server_with_fin(opcode, payload, true)
    }

    /// Inject a frame towards the upstream server.
    pub fn send_to_server_with_fin(
        &self,
        opcode: i32,
        payload: Option<&[u8]>,
        fin: bool,
    ) -> io::Result<()> {
        let target = &self.server_out;
        if target.is_none() || !self.open.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "the connection is not open",
            ));
        }
        let p = payload.unwrap_or(&[]);
        {
            let mut target = target.as_ref().unwrap().lock().unwrap();
            let out = WebSocketFrame::encode(fin, opcode, Some(p), true);
            target.write_all(&out)?;
            target.flush()?;
        }
        let op = WebSocketMessage::op_from(opcode);
        if op == Op::Text || op == Op::Binary {
            self.ctx.ws_store().add(self.message(
                Direction::C2s,
                op,
                p.to_vec(),
                true,
            ));
        }
        Ok(())
    }

    /// Inject a frame towards the client (unmasked, as a server sends it).
    // Note: Rust has no overloading; the three-argument Java overload is send_to_client_with_fin.
    pub fn send_to_client(&self, opcode: i32, payload: Option<&[u8]>) -> io::Result<()> {
        self.send_to_client_with_fin(opcode, payload, true)
    }

    /// Inject a frame towards the client.
    pub fn send_to_client_with_fin(
        &self,
        opcode: i32,
        payload: Option<&[u8]>,
        fin: bool,
    ) -> io::Result<()> {
        let target = &self.client_out;
        if target.is_none() || !self.open.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "the connection is not open",
            ));
        }
        let p = payload.unwrap_or(&[]);
        {
            let mut target = target.as_ref().unwrap().lock().unwrap();
            let out = WebSocketFrame::encode(fin, opcode, Some(p), false);
            target.write_all(&out)?;
            target.flush()?;
        }
        let op = WebSocketMessage::op_from(opcode);
        if op == Op::Text || op == Op::Binary {
            self.ctx.ws_store().add(self.message(
                Direction::S2c,
                op,
                p.to_vec(),
                true,
            ));
        }
        Ok(())
    }

    fn host(&self) -> String {
        self.service
            .as_ref()
            .map(|s| s.host().to_string())
            .unwrap_or_default()
    }
}

// Note: Java's @Override toString() maps to Display.
impl fmt::Display for WebSocketConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{} {}", self.id, self.host())
    }
}

// Note: String.isBlank() uses Character.isWhitespace; std::str::trim uses the close but
// different Unicode White_Space set, so the Java set is spelled out.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(|c| {
        (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
            || matches!(c, '\u{001C}'..='\u{001F}')
    })
}
