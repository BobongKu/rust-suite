//! Minimal Chrome DevTools Protocol (CDP) client over a WebSocket.
//!
//! Uses a blocking WebSocket (`tungstenite`) and the tiny hand-rolled `JsonValue`
//! parser below; no external JSON library is used.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tungstenite::client::connect;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::frame::CloseFrame;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

/// A page target's CDP client.
pub struct Cdp {
    inner: Arc<Inner>,
}

struct Inner {
    // Note: Java's WebSocket field and HttpClient are replaced by a reader thread that owns
    // the tungstenite socket; `outgoing` queues frames to that thread. The JDK's WebSocket is
    // internally threaded too, so sendText + listener callbacks keep the same shape.
    outgoing: Sender<Message>,
    pending: Mutex<HashMap<i32, Sender<Result<JsonValue, String>>>>,
    next_id: AtomicI32,
    text_buf: Mutex<String>,
    event_listener: Mutex<Option<Arc<dyn Fn(&str, &str) + Send + Sync>>>,
    closed: AtomicBool,
}

impl Cdp {
    /// Opens a WebSocket to a CDP page target and returns a connected client.
    // Note: java.net.http.HttpClient's 10 s connect timeout and WebSocket builder are the
    // blocking tungstenite handshake; wss:// needs a TLS feature that is not enabled, and CDP
    // targets are reached over ws://127.0.0.1.
    pub fn connect(ws_url: &str) -> Result<Cdp, String> {
        let (socket, _) = connect(ws_url).map_err(|e| e.to_string())?;
        // A short read timeout lets the reader poll the outgoing queue while waiting for frames.
        if let MaybeTlsStream::Plain(stream) = socket.get_ref() {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        }
        let (tx, rx) = mpsc::channel();
        let cdp = Cdp {
            inner: Arc::new(Inner {
                outgoing: tx,
                pending: Mutex::new(HashMap::new()),
                next_id: AtomicI32::new(1),
                text_buf: Mutex::new(String::new()),
                event_listener: Mutex::new(None),
                closed: AtomicBool::new(false),
            }),
        };
        cdp.on_open();
        let reader = cdp.clone();
        thread::spawn(move || reader.read_loop(socket, rx));
        Ok(cdp)
    }

    /// Registers an optional listener for CDP events (method name + raw params JSON).
    pub fn on_event(&self, listener: Arc<dyn Fn(&str, &str) + Send + Sync>) {
        *self.inner.event_listener.lock().unwrap() = Some(listener);
    }

    // Note: Java's WebSocket.Listener.onOpen calls request(1); tungstenite reads
    // continuously, so the flow-control request has no counterpart.
    pub fn on_open(&self) {}

    // Note: Java's onText may receive a fragment; tungstenite yields a complete text message,
    // so `last` is always true here and the buffering path remains for parity.
    pub fn on_text(&self, data: &str, last: bool) {
        let mut buf = self.inner.text_buf.lock().unwrap();
        buf.push_str(data);
        if !last {
            return;
        }
        let msg = std::mem::take(&mut *buf);
        drop(buf);
        self.dispatch(&msg);
    }

    pub fn on_error(&self, error: &str) {
        self.fail_all(error);
    }

    pub fn on_close(&self, status_code: i32, reason: &str) {
        self.fail_all(&format!("websocket closed: {} {}", status_code, reason));
    }

    // Note: Java's WebSocket.Listener callbacks run on the JDK WebSocket thread; this
    // reader thread owns the tungstenite socket and calls the same on_* callbacks.
    fn read_loop(
        &self,
        mut socket: WebSocket<MaybeTlsStream<TcpStream>>,
        outgoing: Receiver<Message>,
    ) {
        loop {
            if self.inner.closed.load(Ordering::SeqCst) {
                break;
            }
            while let Ok(msg) = outgoing.try_recv() {
                if socket.send(msg).is_err() {
                    self.on_error("failed to send websocket frame");
                    return;
                }
            }
            match socket.read() {
                Ok(Message::Text(text)) => self.on_text(text.as_str(), true),
                Ok(Message::Close(frame)) => {
                    let (code, reason) = match frame {
                        Some(frame) => (u16::from(frame.code) as i32, frame.reason.to_string()),
                        None => (1005, String::new()),
                    };
                    self.on_close(code, &reason);
                    break;
                }
                Ok(Message::Ping(payload)) => {
                    let _ = socket.send(Message::Pong(payload));
                }
                Ok(_) => {}
                Err(tungstenite::Error::Io(e))
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
                Err(e) => {
                    self.on_error(&e.to_string());
                    break;
                }
            }
        }
    }

    fn dispatch(&self, msg: &str) {
        let root = match JsonValue::parse(msg) {
            Ok(root) => root,
            Err(_) => return, // ignore unparsable frames
        };
        if let Some(idv) = root.get("id") {
            if idv.is_number() {
                let id = idv.as_int();
                let tx = self
                    .inner
                    .pending
                    .lock()
                    .unwrap()
                    .remove(&id);
                if let Some(tx) = tx {
                    if let Some(err) = root.get("error") {
                        let _ = tx.send(Err(format!("CDP error: {}", err.raw())));
                    } else {
                        let result = root
                            .get("result")
                            .cloned()
                            .unwrap_or_else(|| JsonValue::parse("{}").unwrap());
                        let _ = tx.send(Ok(result));
                    }
                }
                return;
            }
        }
        // Event message (no id).
        let listener = self
            .inner
            .event_listener
            .lock()
            .unwrap()
            .clone();
        if let Some(listener) = listener {
            if let Some(m) = root.get("method") {
                if m.is_string() {
                    let params = root
                        .get("params")
                        .map(|p| p.raw().to_string())
                        .unwrap_or_else(|| "{}".to_string());
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        listener(&m.as_string().unwrap_or_default(), &params);
                    }));
                }
            }
        }
    }

    fn fail_all(&self, error: &str) {
        let ids: Vec<i32> = self
            .inner
            .pending
            .lock()
            .unwrap()
            .keys()
            .copied()
            .collect();
        for id in ids {
            if let Some(tx) = self.inner.pending.lock().unwrap().remove(&id) {
                let _ = tx.send(Err(error.to_string()));
            }
        }
    }

    /// Sends a CDP command and blocks until the matching result arrives.
    ///
    /// `params_json` is a raw JSON object string (may be `None` or `"{}"`).
    pub fn send(&self, method: &str, params_json: Option<&str>) -> Result<JsonValue, String> {
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        let params = match params_json {
            Some(p) if !p.trim().is_empty() => p.trim(),
            _ => "{}",
        };
        let frame = format!(
            "{{\"id\":{},\"method\":\"{}\",\"params\":{}}}",
            id,
            json_escape(method),
            params
        );
        let (tx, rx) = mpsc::channel();
        self.inner.pending.lock().unwrap().insert(id, tx);
        if self
            .inner
            .outgoing
            .send(Message::Text(frame.into()))
            .is_err()
        {
            self.inner.pending.lock().unwrap().remove(&id);
            return Err(format!("failed to send CDP command {}", method));
        }
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                self.inner.pending.lock().unwrap().remove(&id);
                Err(format!("CDP command {} failed/timed out", method))
            }
        }
    }

    /// Closes the WebSocket and releases resources.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        let _ = self.inner.outgoing.send(Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "bye".into(),
        })));
        self.fail_all("cdp closed");
    }
}

impl Clone for Cdp {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Escapes a string for inclusion in a JSON string literal (without surrounding quotes).
pub fn json_escape(s: &str) -> String {
    let mut sb = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => sb.push_str("\\\""),
            '\\' => sb.push_str("\\\\"),
            '\u{0008}' => sb.push_str("\\b"),
            '\u{000c}' => sb.push_str("\\f"),
            '\n' => sb.push_str("\\n"),
            '\r' => sb.push_str("\\r"),
            '\t' => sb.push_str("\\t"),
            c if (c as u32) < 0x20 => sb.push_str(&format!("\\u{:04x}", c as u32)),
            c => sb.push(c),
        }
    }
    sb
}

// ------------------------------------------------------------------
// Minimal JSON value: parser + accessors. Correct for CDP responses.
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Object,
    Array,
    String,
    Number,
    Boolean,
    Null,
}

/// A tiny immutable JSON value. Supports objects, arrays, strings (with
/// escapes), numbers, booleans and null. Enough to navigate CDP responses.
#[derive(Clone, Debug)]
pub struct JsonValue {
    kind: Kind,
    value: Value,
    raw: String,
}

#[derive(Clone, Debug)]
enum Value {
    Object(Vec<(String, JsonValue)>),
    Array(Vec<JsonValue>),
    String(String),
    Number(f64),
    Boolean(bool),
    Null,
}

impl JsonValue {
    /// Parses a complete JSON document from `text`.
    pub fn parse(text: &str) -> Result<JsonValue, String> {
        let mut p = Parser::new(text);
        p.skip_ws();
        let v = p.parse_value()?;
        p.skip_ws();
        Ok(v)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    // Note: Java JsonValue.isObject().
    pub fn is_object(&self) -> bool {
        self.kind == Kind::Object
    }

    pub fn is_array(&self) -> bool {
        self.kind == Kind::Array
    }

    pub fn is_string(&self) -> bool {
        self.kind == Kind::String
    }

    pub fn is_number(&self) -> bool {
        self.kind == Kind::Number
    }

    pub fn is_boolean(&self) -> bool {
        self.kind == Kind::Boolean
    }

    pub fn is_null(&self) -> bool {
        self.kind == Kind::Null
    }

    /// Returns the child value for `key`, or None if absent / not an object.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match &self.value {
            Value::Object(map) => map.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The keys of this object, or an empty list when it is not an object.
    // Note: Java JsonValue.keys() returns the object's key set.
    pub fn keys(&self) -> Vec<String> {
        match &self.value {
            Value::Object(map) => map.iter().map(|(k, _)| k.clone()).collect(),
            _ => Vec::new(),
        }
    }

    /// Returns the element at `index`, or None if out of range / not an array.
    pub fn at(&self, index: i32) -> Option<&JsonValue> {
        match &self.value {
            Value::Array(list) if index >= 0 => list.get(index as usize),
            _ => None,
        }
    }

    /// Returns the array elements (empty slice if this is not an array).
    pub fn as_array(&self) -> &[JsonValue] {
        match &self.value {
            Value::Array(list) => list,
            _ => &[],
        }
    }

    /// Returns the string value (for String), or the raw text for other kinds.
    pub fn as_string(&self) -> Option<String> {
        match &self.value {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            _ => Some(self.raw.clone()),
        }
    }

    /// Returns an int value (truncated for numbers; 0 otherwise).
    pub fn as_int(&self) -> i32 {
        match &self.value {
            Value::Number(n) => *n as i32,
            Value::String(s) => s.parse::<f64>().map(|n| n as i32).unwrap_or(0),
            _ => 0,
        }
    }

    /// Returns a long value (truncated for numbers; 0 otherwise).
    pub fn as_long(&self) -> i64 {
        match &self.value {
            Value::Number(n) => *n as i64,
            _ => 0,
        }
    }

    /// Returns a double value (0.0 if not a number).
    pub fn as_double(&self) -> f64 {
        match &self.value {
            Value::Number(n) => *n,
            _ => 0.0,
        }
    }

    /// Returns the boolean value (false unless this is a true boolean).
    pub fn as_boolean(&self) -> bool {
        matches!(&self.value, Value::Boolean(true))
    }

    /// Java's toString returns the exact source substring.
    pub fn to_string(&self) -> String {
        self.raw.clone()
    }

    /// The exact source substring this value was parsed from.
    pub fn raw(&self) -> &str {
        &self.raw
    }
}

impl std::fmt::Display for JsonValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raw)
    }
}

// --- recursive-descent parser ---

struct Parser {
    s: Vec<char>,
    i: usize,
    depth: i32,
}

/// Each object or array is one more level of recursion. The text is not always the
/// browser's: a request body being converted in the message editor, an API definition
/// fetched from a server and an OAST server's answer are parsed here too, and a few
/// hundred kilobytes of brackets would otherwise overflow the stack, which no caller
/// catches. Deeper than this is refused as malformed, the way its callers expect.
const MAX_DEPTH: i32 = 512;

impl Parser {
    fn new(s: &str) -> Self {
        Self {
            s: s.chars().collect(),
            i: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.i < self.s.len() {
            let c = self.s[self.i];
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        if self.i >= self.s.len() {
            return Err("unexpected end of JSON".to_string());
        }
        let c = self.s[self.i];
        if c == '{' || c == '[' {
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err(format!("JSON nested deeper than {} at {}", MAX_DEPTH, self.i));
            }
            let v = if c == '{' {
                self.parse_object()?
            } else {
                self.parse_array()?
            };
            self.depth -= 1;
            return Ok(v);
        }
        match c {
            '"' => self.parse_string(),
            't' | 'f' => self.parse_boolean(),
            'n' => self.parse_null(),
            _ => self.parse_number(),
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        self.expect('{')?;
        let mut map: Vec<(String, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.peek()? == '}' {
            self.i += 1;
            return Ok(self.object(map, start));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(':')?;
            let val = self.parse_value()?;
            let key = key.as_string().unwrap_or_default();
            if let Some(slot) = map.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = val;
            } else {
                map.push((key, val));
            }
            self.skip_ws();
            let n = self.next()?;
            if n == ',' {
                continue;
            }
            if n == '}' {
                break;
            }
            return Err(format!("expected ',' or '}}' at {}", self.i - 1));
        }
        Ok(self.object(map, start))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        self.expect('[')?;
        let mut list: Vec<JsonValue> = Vec::new();
        self.skip_ws();
        if self.peek()? == ']' {
            self.i += 1;
            return Ok(self.array(list, start));
        }
        loop {
            let val = self.parse_value()?;
            list.push(val);
            self.skip_ws();
            let n = self.next()?;
            if n == ',' {
                continue;
            }
            if n == ']' {
                break;
            }
            return Err(format!("expected ',' or ']' at {}", self.i - 1));
        }
        Ok(self.array(list, start))
    }

    fn parse_string(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        self.expect('"')?;
        let mut sb = String::new();
        loop {
            if self.i >= self.s.len() {
                return Err("unterminated string".to_string());
            }
            let c = self.s[self.i];
            self.i += 1;
            if c == '"' {
                break;
            }
            if c == '\\' {
                if self.i >= self.s.len() {
                    return Err("bad escape".to_string());
                }
                let e = self.s[self.i];
                self.i += 1;
                match e {
                    '"' => sb.push('"'),
                    '\\' => sb.push('\\'),
                    '/' => sb.push('/'),
                    'b' => sb.push('\u{0008}'),
                    'f' => sb.push('\u{000c}'),
                    'n' => sb.push('\n'),
                    'r' => sb.push('\r'),
                    't' => sb.push('\t'),
                    'u' => {
                        if self.i + 4 > self.s.len() {
                            return Err("bad unicode escape".to_string());
                        }
                        let hex: String = self.s[self.i..self.i + 4].iter().collect();
                        self.i += 4;
                        let value = u32::from_str_radix(&hex, 16)
                            .map_err(|_| format!("bad unicode escape: {}", hex))?;
                        // Note: Java appends the 16-bit code unit, allowing an unpaired
                        // surrogate; Rust strings cannot, so an unpaired unit becomes U+FFFD.
                        sb.push(char::from_u32(value).unwrap_or('\u{FFFD}'));
                    }
                    other => return Err(format!("bad escape char: {}", other)),
                }
            } else {
                sb.push(c);
            }
        }
        let raw: String = self.s[start..self.i].iter().collect();
        Ok(JsonValue {
            kind: Kind::String,
            value: Value::String(sb),
            raw,
        })
    }

    fn parse_boolean(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        if self.matches("true") {
            self.i += 4;
            return Ok(JsonValue {
                kind: Kind::Boolean,
                value: Value::Boolean(true),
                raw: self.s[start..self.i].iter().collect(),
            });
        }
        if self.matches("false") {
            self.i += 5;
            return Ok(JsonValue {
                kind: Kind::Boolean,
                value: Value::Boolean(false),
                raw: self.s[start..self.i].iter().collect(),
            });
        }
        Err(format!("invalid boolean at {}", self.i))
    }

    fn parse_null(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        if self.matches("null") {
            self.i += 4;
            return Ok(JsonValue {
                kind: Kind::Null,
                value: Value::Null,
                raw: self.s[start..self.i].iter().collect(),
            });
        }
        Err(format!("invalid null at {}", self.i))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        if self.peek()? == '-' {
            self.i += 1;
        }
        while self.i < self.s.len() {
            let c = self.s[self.i];
            if c.is_ascii_digit() || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-' {
                self.i += 1;
            } else {
                break;
            }
        }
        let num: String = self.s[start..self.i].iter().collect();
        if num.is_empty() {
            return Err(format!("invalid number at {}", start));
        }
        match num.parse::<f64>() {
            Ok(n) => Ok(JsonValue {
                kind: Kind::Number,
                value: Value::Number(n),
                raw: num,
            }),
            Err(_) => Err(format!("invalid number at {}: {}", start, num)),
        }
    }

    fn peek(&mut self) -> Result<char, String> {
        self.skip_ws();
        if self.i >= self.s.len() {
            return Err("unexpected end of JSON".to_string());
        }
        Ok(self.s[self.i])
    }

    fn next(&mut self) -> Result<char, String> {
        if self.i >= self.s.len() {
            return Err("unexpected end of JSON".to_string());
        }
        let c = self.s[self.i];
        self.i += 1;
        Ok(c)
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        self.skip_ws();
        if self.i >= self.s.len() || self.s[self.i] != c {
            return Err(format!("expected '{}' at {}", c, self.i));
        }
        self.i += 1;
        Ok(())
    }

    // Note: Java String.startsWith at the parser position.
    fn matches(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        self.s.len() >= self.i + chars.len() && self.s[self.i..self.i + chars.len()] == chars[..]
    }

    fn object(&self, map: Vec<(String, JsonValue)>, start: usize) -> JsonValue {
        JsonValue {
            kind: Kind::Object,
            value: Value::Object(map),
            raw: self.s[start..self.i].iter().collect(),
        }
    }

    // Note: builds the array node with the source slice Java's substring captures.
    fn array(&self, list: Vec<JsonValue>, start: usize) -> JsonValue {
        JsonValue {
            kind: Kind::Array,
            value: Value::Array(list),
            raw: self.s[start..self.i].iter().collect(),
        }
    }
}
