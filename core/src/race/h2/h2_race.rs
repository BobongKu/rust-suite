//! The race-only HTTP/2 client: one connection, one stream per request, and every request's
//! final DATA frame written in one buffer and one flush.
//!
//! It is deliberately small. It speaks the part of HTTP/2 a group send needs — the
//! connection preface, SETTINGS, HEADERS with CONTINUATION, DATA with flow control, PING and
//! the response frames — and nothing else. Normal sends stay with `HttpClient`; this exists
//! because only a raw frame writer can hold the last frame of every stream and release them
//! together.
//!
//! The connection is used once. The frame plan is built after the server's SETTINGS are in,
//! and a group that will not fit (too many streams, a body larger than the flow-control window)
//! is refused before any request frame is written, so the caller can send it another way.

use std::io;
use std::time::Instant;

use crate::core::http_client::{body_limit, unpack, Result as HttpClientResult, Socket};
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;

use super::hpack::{Decoder, Encoder, HpackException};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

const CONNECTION_WINDOW: i64 = 65535;
const MAX_HEADER_BYTES: usize = 1 << 20;
const DEFAULT_MAX_FRAME: i32 = 16384;
const DEFAULT_WINDOW: i32 = 65535;
const DEFAULT_TABLE: i32 = 4096;

/// The connection a race can use; production wraps a socket, a test a recorder.
// Note: Java's Wire hands out an InputStream and an OutputStream, two objects over one
// socket. Rust can lend only one mutable borrow of a value at a time, so the wire reads and
// writes through its own methods; the framing above is unchanged.
pub trait Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all(&mut self, data: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
    /// How long a read waits, in milliseconds; 0 waits without a limit.
    fn set_so_timeout(&mut self, millis: i32) -> io::Result<()>;
    /// The address the other end is at, or "" when it cannot be told.
    fn remote_ip(&self) -> String;
    // Note: Java's Wire extends Closeable, so close() is required there too.
    fn close(&mut self) -> io::Result<()>;
}

/// The production wire: the socket's own streams and address.
pub fn wire(socket: Socket) -> Box<dyn Wire> {
    Box::new(socket)
}

impl Wire for Socket {
    // Note: Java's Wire.in() hands out an InputStream; this is that stream's read.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        std::io::Read::read(self, buf)
    }

    // Note: Java's Wire.out() hands out an OutputStream; this is that stream's write.
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        std::io::Write::write_all(self, data)
    }

    // Note: the OutputStream Java's Wire.out() returns flushes; so does this.
    fn flush(&mut self) -> io::Result<()> {
        std::io::Write::flush(self)
    }

    fn set_so_timeout(&mut self, millis: i32) -> io::Result<()> {
        // Note: Java's setSoTimeout(0) waits without a limit, which is no timeout here.
        self.set_read_timeout(if millis <= 0 {
            None
        } else {
            Some(std::time::Duration::from_millis(millis as u64))
        });
        Ok(())
    }

    fn remote_ip(&self) -> String {
        match self.peer_addr() {
            Ok(addr) => addr.ip().to_string(),
            Err(_) => String::new(),
        }
    }

    // Note: Java's socket-based Wire.close() closes the socket.
    fn close(&mut self) -> io::Result<()> {
        self.shutdown();
        Ok(())
    }
}

/// What became of one request in the batch.
pub struct Sent {
    /// The send, when it produced a response.
    pub result: Option<HttpClientResult>,
    /// Why it produced none.
    pub error: Option<String>,
    pub millis: i64,
    pub ended_nanos: i64,
}

impl Sent {
    // Note: Java's Sent constructor takes the fields; this names the failing shape of it.
    fn failed(error: String, millis: i64, ended_nanos: i64) -> Sent {
        Sent {
            result: None,
            error: Some(error),
            millis,
            ended_nanos,
        }
    }
}

/// The whole batch: one entry per request, in request order.
pub struct Batch {
    pub sent: Vec<Sent>,
    pub spread_nanos: i64,
}

/// Builds the requests that actually go on the wire. It is called once the connection has
/// room for the whole group, so a rule that changes a request runs only when the batch will
/// really take it.
pub trait Preparer {
    fn prepare(&mut self, requests: &[HttpMessage]) -> Result<Vec<HttpMessage>, Refused>;
}

/// The group cannot go on one connection; no request frame has been written.
#[derive(Debug, Clone)]
pub struct Refused {
    pub reason: String,
}

impl Refused {
    pub fn new(reason: impl Into<String>) -> Refused {
        Refused {
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// Why a batch did not come back whole.
// Note: Java has two checked outcomes, `NothingSent extends IOException` and `Refused`, plus
// a plain IOException once the requests are out. Rust has one error type carrying all three.
#[derive(Debug)]
pub enum Failure {
    /// The connection failed before any request frame; nothing of the group was sent.
    NothingSent { message: String, cause: String },
    /// The group cannot go on one connection; no request frame has been written.
    Refused(Refused),
    /// The connection failed after the requests were sent.
    Io(io::Error),
}

impl Failure {
    // Note: shorthand for the IOException arm Java declares on sendAll.
    fn io(e: io::Error) -> Failure {
        Failure::Io(e)
    }

    /// The text this failure reports.
    // Note: what Java's three exception types report, in one place.
    pub fn message(&self) -> String {
        match self {
            Failure::NothingSent { message, cause } => {
                if cause.is_empty() {
                    message.clone()
                } else {
                    format!("{message} ({cause})")
                }
            }
            Failure::Refused(r) => r.reason.clone(),
            Failure::Io(e) => e.to_string(),
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl From<Refused> for Failure {
    fn from(r: Refused) -> Self {
        Failure::Refused(r)
    }
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Io(e)
    }
}

/// What became of the connection's settings.
struct Settings {
    header_table_size: i32,
    max_concurrent_streams: i32,
    initial_window_size: i32,
    max_frame_size: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            header_table_size: DEFAULT_TABLE,
            max_concurrent_streams: i32::MAX,
            initial_window_size: DEFAULT_WINDOW,
            max_frame_size: DEFAULT_MAX_FRAME,
        }
    }
}

/// One request's frames, its stream, and the message they were made from.
struct Prepared {
    frames: Vec<Vec<u8>>,
    stream_id: i32,
    request: HttpMessage,
}

/// One frame read from the server.
struct Frame {
    r#type: u8,
    flags: u8,
    stream: i32,
    payload: Vec<u8>,
}

// Note: Java's H2Race is a final class of static methods with a private constructor; the port
// is a module of functions, since nothing here is an object.
/// Send every request on one HTTP/2 connection. All frames but each request's last DATA frame
/// go first; after `settle_millis` the PING and every last frame go in one write.
///
/// Pass `preparer` to have the session and traffic rules applied only once the batch is certain;
/// Java's shorter overload passed no preparer, which is `None` here.
pub fn send_all(
    wire: &mut dyn Wire,
    service: &HttpService,
    requests: &[HttpMessage],
    preparer: Option<&mut dyn Preparer>,
    unpack_gzip: bool,
    settle_millis: i32,
    answer_millis: i64,
) -> Result<Batch, Failure> {
    // Note: Java throws IllegalArgumentException("no requests"); Rust panics with the same text.
    assert!(!requests.is_empty(), "no requests");
    let start = Instant::now();

    let settings = match preface(wire, answer_millis) {
        Ok(settings) => settings,
        Err(Failure::Refused(r)) => return Err(Failure::Refused(r)),
        Err(e) => {
            return Err(Failure::NothingSent {
                message: "the HTTP/2 connection failed before the requests were sent".to_string(),
                cause: e.message(),
            })
        }
    };

    let n = requests.len();
    if (settings.max_concurrent_streams as i64) < n as i64 {
        return Err(Failure::Refused(Refused::new(format!(
            "the server allows only {} concurrent streams",
            settings.max_concurrent_streams
        ))));
    }
    if settings.max_frame_size < 16384 || settings.max_frame_size > 16777215 {
        return Err(Failure::Refused(Refused::new(format!(
            "the server asked for an invalid maximum frame size ({})",
            settings.max_frame_size
        ))));
    }

    check_windows(&settings, requests)?;
    // Note: Java's List<HttpMessage> is shared, not copied; the Rust slice is copied here
    // so a preparer can return an unrelated list.
    let mut on_wire: Vec<HttpMessage> = requests.iter().map(|r| r.copy()).collect();
    if let Some(preparer) = preparer {
        on_wire = preparer.prepare(requests)?;
        if on_wire.len() != n {
            return Err(Failure::Refused(Refused::new(
                "the prepared group is not the same size as the one offered",
            )));
        }
        check_windows(&settings, &on_wire)?;
    }

    let encoder = Encoder::new(settings.header_table_size);
    let mut prepared: Vec<Prepared> = Vec::with_capacity(n);
    for i in 0..n {
        prepared.push(prepare(
            &on_wire[i],
            service,
            (i as i32) * 2 + 1,
            settings.max_frame_size,
            &encoder,
        )?);
    }

    let mut before: Vec<u8> = Vec::new();
    let mut release: Vec<u8> = Vec::new();
    release.extend_from_slice(&frame(PING, 0, 0, &[0u8; 8]));
    for p in &prepared {
        for f in &p.frames[..p.frames.len() - 1] {
            before.extend_from_slice(f);
        }
        release.extend_from_slice(&p.frames[p.frames.len() - 1]);
    }
    wire.write_all(&before)?;
    wire.flush()?;
    sleep(settle_millis);

    let sent_at = now_millis();
    let released_nanos = nanos_since(start);
    wire.write_all(&release)?;
    wire.flush()?;

    read_answers(
        wire,
        service,
        &on_wire,
        &prepared,
        unpack_gzip,
        answer_millis,
        start,
        sent_at,
        released_nanos,
    )
}

// ---- requests ----

fn check_windows(settings: &Settings, requests: &[HttpMessage]) -> Result<(), Failure> {
    let mut body_bytes: i64 = 0;
    for request in requests {
        let len = request.body().len() as i64;
        if len > settings.initial_window_size as i64 {
            return Err(Failure::Refused(Refused::new(format!(
                "a request body is larger than the server's stream window ({} bytes)",
                settings.initial_window_size
            ))));
        }
        body_bytes += len;
        if body_bytes > CONNECTION_WINDOW {
            return Err(Failure::Refused(Refused::new(format!(
                "the group's bodies are larger than the connection window ({CONNECTION_WINDOW} bytes)"
            ))));
        }
    }
    Ok(())
}

fn prepare(
    request: &HttpMessage,
    service: &HttpService,
    stream_id: i32,
    max_frame: i32,
    encoder: &Encoder,
) -> Result<Prepared, Failure> {
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let block = encoder.encode(&headers(request, service)).map_err(|e: HpackException| {
        Failure::Refused(Refused::new(format!(
            "a request header cannot be sent over HTTP/2: {e}"
        )))
    })?;
    let mut at = 0usize;
    let mut first = true;
    loop {
        let take = std::cmp::min(max_frame as usize, block.len() - at);
        let chunk = block[at..at + take].to_vec();
        at += take;
        let last = at >= block.len();
        frames.push(frame(
            if first { HEADERS } else { CONTINUATION },
            if last { END_HEADERS } else { 0 },
            stream_id,
            &chunk,
        ));
        first = false;
        if last {
            break;
        }
    }
    let body = request.body();
    if body.is_empty() {
        frames.push(frame(DATA, END_STREAM, stream_id, &[]));
    } else {
        let early = body.len() - 1;
        let mut off = 0usize;
        while off < early {
            let take = std::cmp::min(max_frame as usize, early - off);
            frames.push(frame(DATA, 0, stream_id, &body[off..off + take]));
            off += take;
        }
        frames.push(frame(
            DATA,
            END_STREAM,
            stream_id,
            &[body[body.len() - 1]],
        ));
    }
    Ok(Prepared {
        frames,
        stream_id,
        request: request.copy(),
    })
}

fn headers(request: &HttpMessage, service: &HttpService) -> Vec<[String; 2]> {
    let mut out: Vec<[String; 2]> = Vec::new();
    out.push([":method".to_string(), request.method()]);
    out.push([
        ":scheme".to_string(),
        if service.secure() { "https" } else { "http" }.to_string(),
    ]);
    out.push([":authority".to_string(), authority(service)]);
    let mut path = request.path();
    if path.is_empty() {
        path = "/".to_string();
    }
    let query = request.query();
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query);
    }
    out.push([":path".to_string(), path]);
    for line in request.header_lines() {
        let Some(colon) = line.find(':') else {
            continue;
        };
        let name = line[..colon].trim().to_ascii_lowercase();
        let value = line[colon + 1..].trim().to_string();
        if name.is_empty() {
            continue;
        }
        match name.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            | "host" | "expect" | "content-length" => continue,
            "te" => {
                if !value.eq_ignore_ascii_case("trailers") {
                    continue;
                }
            }
            _ => {}
        }
        out.push([name, value]);
    }
    if !request.body().is_empty() {
        out.push([
            "content-length".to_string(),
            request.body().len().to_string(),
        ]);
    }
    out
}

fn authority(service: &HttpService) -> String {
    let mut host = service.host().to_string();
    if host.contains(':') && !host.starts_with('[') {
        host = format!("[{host}]");
    }
    if service.default_port() {
        host
    } else {
        format!("{host}:{}", service.port())
    }
}

// ---- settings ----

fn settings_payload() -> Vec<u8> {
    // SETTINGS_ENABLE_PUSH = 0: server push has no place in a race.
    vec![0, 2, 0, 0, 0, 0]
}

// Note: Java writes this inline at the top of sendAll; it is the same eleven lines.
fn preface(wire: &mut dyn Wire, answer_millis: i64) -> Result<Settings, Failure> {
    wire.write_all(PREFACE)?;
    wire.write_all(&frame(SETTINGS, 0, 0, &settings_payload()))?;
    wire.flush()?;
    wire.set_so_timeout(std::cmp::min(std::cmp::max(1000, answer_millis), 10_000) as i32)?;
    let settings = read_settings(wire)?;
    wire.write_all(&frame(SETTINGS, ACK, 0, &[]))?;
    wire.flush()?;
    Ok(settings)
}

fn read_settings(wire: &mut dyn Wire) -> Result<Settings, Failure> {
    let mut settings = Settings::default();
    loop {
        let Some(f) = read_frame(wire)? else {
            return Err(Failure::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection before its SETTINGS",
            )));
        };
        match f.r#type {
            SETTINGS => {
                if f.flags & ACK == 0 {
                    apply(&mut settings, &f.payload)?;
                    return Ok(settings);
                }
            }
            PING => {
                if f.flags & ACK == 0 {
                    write(wire, &frame(PING, ACK, 0, &f.payload))?;
                }
            }
            WINDOW_UPDATE => {}
            GOAWAY => {
                return Err(Failure::Io(io::Error::new(
                    io::ErrorKind::Other,
                    "the server closed the connection before the requests were sent",
                )))
            }
            _ => {}
        }
    }
}

fn apply(settings: &mut Settings, payload: &[u8]) -> Result<(), Failure> {
    let mut i = 0usize;
    while i + 6 <= payload.len() {
        let id = ((payload[i] as i32) << 8) | (payload[i + 1] as i32);
        let value = ((payload[i + 2] as i64) << 24)
            | ((payload[i + 3] as i64) << 16)
            | ((payload[i + 4] as i64) << 8)
            | (payload[i + 5] as i64);
        match id {
            1 => settings.header_table_size = std::cmp::min(i32::MAX as i64, value) as i32,
            3 => settings.max_concurrent_streams = std::cmp::min(i32::MAX as i64, value) as i32,
            4 => {
                if value > i32::MAX as i64 {
                    return Err(Failure::Refused(Refused::new(
                        "the server asked for an invalid initial window",
                    )));
                }
                settings.initial_window_size = value as i32;
            }
            5 => settings.max_frame_size = std::cmp::min(i32::MAX as i64, value) as i32,
            _ => {}
        }
        i += 6;
    }
    Ok(())
}

// ---- answers ----

/// What one stream has so far.
struct State {
    stream_id: i32,
    header_block: Vec<u8>,
    body: Vec<u8>,
    headers: Vec<[String; 2]>,
    trailers: Vec<[String; 2]>,
    continuing: bool,
    end_stream_after_headers: bool,
    complete: bool,
    cut: bool,
    error: Option<String>,
    first_byte_nanos: i64,
    ended_nanos: i64,
}

impl State {
    fn new(stream_id: i32) -> State {
        State {
            stream_id,
            header_block: Vec::new(),
            body: Vec::new(),
            headers: Vec::new(),
            trailers: Vec::new(),
            continuing: false,
            end_stream_after_headers: false,
            complete: false,
            cut: false,
            error: None,
            first_byte_nanos: 0,
            ended_nanos: 0,
        }
    }

    fn status(&self) -> Option<String> {
        for f in &self.headers {
            if f[0] == ":status" {
                return Some(f[1].clone());
            }
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn read_answers(
    wire: &mut dyn Wire,
    service: &HttpService,
    requests: &[HttpMessage],
    prepared: &[Prepared],
    unpack_gzip: bool,
    answer_millis: i64,
    start: Instant,
    sent_at: i64,
    released_nanos: i64,
) -> Result<Batch, Failure> {
    let n = requests.len();
    let mut by_stream: std::collections::HashMap<i32, State> = std::collections::HashMap::new();
    for p in prepared.iter().take(n) {
        by_stream.insert(p.stream_id, State::new(p.stream_id));
    }
    let mut decoder = Decoder::new(DEFAULT_TABLE);
    let mut left = n;
    let deadline = released_nanos + std::cmp::max(1, answer_millis) * 1_000_000;
    let mut closed = false;

    while left > 0 {
        let remaining = deadline - nanos_since(start);
        if remaining <= 0 {
            break;
        }
        // Wait for the whole remaining time; a short timeout could cut a frame in half.
        wire.set_so_timeout(std::cmp::max(1, std::cmp::min(i32::MAX as i64, remaining / 1_000_000)) as i32)?;
        let f = match read_frame(wire) {
            Ok(Some(f)) => f,
            // Note: Java catches SocketTimeoutException to leave the loop and IOException to
            // mark the connection closed; a timed-out read is that first case here.
            Ok(None) => {
                closed = true;
                break;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                break
            }
            Err(_) => {
                closed = true;
                break;
            }
        };
        // Note: Java binds one `state` for the frame and then shares it between the arms; the
        // arms look the stream up themselves so a GOAWAY can walk them all.
        match f.r#type {
            SETTINGS => {
                if f.flags & ACK == 0 {
                    if f.payload.len() % 6 != 0 {
                        return Err(Failure::io(io::Error::new(
                            io::ErrorKind::Other,
                            "a SETTINGS frame is not a multiple of 6 bytes",
                        )));
                    }
                    write(wire, &frame(SETTINGS, ACK, 0, &[]))?;
                }
            }
            PING => {
                if f.payload.len() != 8 {
                    return Err(Failure::io(io::Error::new(
                        io::ErrorKind::Other,
                        "a PING frame did not carry 8 bytes",
                    )));
                }
                if f.flags & ACK == 0 {
                    write(wire, &frame(PING, ACK, 0, &f.payload))?;
                }
            }
            WINDOW_UPDATE => {}
            GOAWAY => {
                let last = last_stream_id(&f.payload);
                let now = nanos_since(start);
                for s in by_stream.values_mut() {
                    if s.complete || s.stream_id <= last {
                        continue;
                    }
                    s.error = Some("the server did not process the request (GOAWAY)".to_string());
                    s.complete = true;
                    s.ended_nanos = now;
                    left -= 1;
                }
            }
            RST_STREAM => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete {
                        state.error = Some(format!(
                            "the server reset the stream (error {})",
                            error_code(&f.payload)
                        ));
                        state.complete = true;
                        state.ended_nanos = nanos_since(start);
                        left -= 1;
                    }
                }
            }
            DATA => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete {
                        if state.first_byte_nanos == 0 {
                            state.first_byte_nanos = nanos_since(start);
                        }
                        let mut off = 0usize;
                        let mut len = f.payload.len() as i64;
                        if f.flags & PADDED != 0 && len > 0 {
                            let pad = f.payload[0] as i64;
                            off = 1;
                            len = len - 1 - pad;
                        }
                        if len < 0 {
                            state.error = Some(
                                "a padded DATA frame was shorter than its padding".to_string(),
                            );
                            state.complete = true;
                            state.ended_nanos = nanos_since(start);
                            left -= 1;
                            // PROTOCOL_ERROR
                            write(wire, &frame(RST_STREAM, 0, f.stream, &ints(1)))?;
                        } else if len > 0 {
                            state.body.extend_from_slice(
                                &f.payload[off..off + len as usize],
                            );
                            update_window(wire, f.stream, f.payload.len() as i32);
                        } else if !f.payload.is_empty() {
                            update_window(wire, f.stream, f.payload.len() as i32);
                        }
                        if state.complete {
                            // nothing more for this stream
                        } else if state.body.len() as i64 > body_limit() {
                            state.cut = true;
                            state.complete = true;
                            state.ended_nanos = nanos_since(start);
                            left -= 1;
                            // CANCEL
                            write(wire, &frame(RST_STREAM, 0, f.stream, &ints(8)))?;
                        } else if f.flags & END_STREAM != 0 {
                            state.complete = true;
                            state.ended_nanos = nanos_since(start);
                            left -= 1;
                        }
                    }
                }
            }
            HEADERS => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete {
                        if state.first_byte_nanos == 0 {
                            state.first_byte_nanos = nanos_since(start);
                        }
                        let mut off = 0usize;
                        let mut len = f.payload.len() as i64;
                        if f.flags & PADDED != 0 && len > 0 {
                            let pad = f.payload[0] as i64;
                            off = 1;
                            len = len - 1 - pad;
                        }
                        if f.flags & PRIORITY != 0 && len >= 5 {
                            off += 5;
                            len -= 5;
                        }
                        if len < 0 {
                            state.error = Some(
                                "a padded HEADERS frame was shorter than its padding".to_string(),
                            );
                            state.complete = true;
                            state.ended_nanos = nanos_since(start);
                            left -= 1;
                            write(wire, &frame(RST_STREAM, 0, f.stream, &ints(1)))?;
                        } else if state.header_block.len() + len as usize > MAX_HEADER_BYTES {
                            state.error = Some(format!(
                                "the answer's headers are larger than {MAX_HEADER_BYTES} bytes"
                            ));
                            state.complete = true;
                            state.ended_nanos = nanos_since(start);
                            left -= 1;
                            // ENHANCE_YOUR_CALM
                            write(wire, &frame(RST_STREAM, 0, f.stream, &ints(11)))?;
                        } else {
                            state
                                .header_block
                                .extend_from_slice(&f.payload[off..off + len as usize]);
                            state.continuing = f.flags & END_HEADERS == 0;
                            state.end_stream_after_headers =
                                state.continuing && f.flags & END_STREAM != 0;
                            let mut failed = false;
                            if !state.continuing {
                                failed = decode(&mut decoder, state, start);
                            }
                            if failed {
                                left -= 1;
                            } else if !state.continuing && f.flags & END_STREAM != 0 {
                                state.complete = true;
                                state.ended_nanos = nanos_since(start);
                                left -= 1;
                            }
                        }
                    }
                }
            }
            CONTINUATION => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete && state.continuing {
                        if state.header_block.len() + f.payload.len() > MAX_HEADER_BYTES {
                            state.error = Some(format!(
                                "the answer's headers are larger than {MAX_HEADER_BYTES} bytes"
                            ));
                            state.complete = true;
                            state.ended_nanos = nanos_since(start);
                            left -= 1;
                            write(wire, &frame(RST_STREAM, 0, f.stream, &ints(11)))?;
                        } else {
                            state.header_block.extend_from_slice(&f.payload);
                            if f.flags & END_HEADERS != 0 {
                                state.continuing = false;
                                let failed = decode(&mut decoder, state, start);
                                if failed {
                                    left -= 1;
                                } else if state.end_stream_after_headers {
                                    state.end_stream_after_headers = false;
                                    state.complete = true;
                                    state.ended_nanos = nanos_since(start);
                                    left -= 1;
                                }
                            }
                        }
                    }
                }
            }
            PUSH_PROMISE => {
                // Push was disabled in our SETTINGS; a push also carries a header block that
                // would have to be decoded to keep the shared HPACK table in step. Closing is
                // the only safe answer.
                return Err(Failure::io(io::Error::new(
                    io::ErrorKind::Other,
                    "the server pushed a stream after push was disabled",
                )));
            }
            _ => {}
        }
    }

    // Note: Java's endedNanos and startedNanos are both System.nanoTime() readings; here
    // every nanoseconds value is already measured from the batch's start, so startedNanos is 0
    // and the subtraction Java writes is the value itself.
    let now = nanos_since(start);
    let mut sent: Vec<Sent> = Vec::with_capacity(n);
    for i in 0..n {
        let s = by_stream.get(&prepared[i].stream_id).unwrap();
        if !s.complete {
            let why = if closed {
                "the server closed the connection before the answer"
            } else {
                "no answer in time"
            };
            sent.push(Sent::failed(why.to_string(), now / 1_000_000, 0));
            continue;
        }
        if let Some(error) = &s.error {
            sent.push(Sent::failed(
                error.clone(),
                s.ended_nanos / 1_000_000,
                s.ended_nanos,
            ));
            continue;
        }
        let Some(status) = s.status() else {
            sent.push(Sent::failed(
                "the answer had no :status".to_string(),
                s.ended_nanos / 1_000_000,
                s.ended_nanos,
            ));
            continue;
        };
        let mut response = HttpMessage::new(response_bytes(s, &status));
        if unpack_gzip {
            unpack(&mut response);
        }
        let mut result = HttpClientResult::new();
        result.response = Some(response);
        result.remote_ip = wire.remote_ip();
        result.sent_at = sent_at;
        result.first_byte_millis = if s.first_byte_nanos == 0 {
            -1
        } else {
            (s.first_byte_nanos - released_nanos) / 1_000_000
        };
        result.millis = s.ended_nanos / 1_000_000;
        result.final_service = Some(HttpService::new(
            service.host().to_string(),
            service.port(),
            service.secure(),
        ));
        result.final_request = Some(prepared[i].request.copy());
        if s.cut {
            result.note = format!(
                "The response body was larger than {} MB; only the first {} MB were kept.",
                body_limit() >> 20,
                body_limit() >> 20
            );
        }
        sent.push(Sent {
            result: Some(result),
            error: None,
            millis: s.ended_nanos / 1_000_000,
            ended_nanos: s.ended_nanos,
        });
    }
    Ok(Batch {
        sent,
        spread_nanos: 0,
    })
}

/// True when the block was bad and the stream has been ended with that error.
fn decode(decoder: &mut Decoder, state: &mut State, start: Instant) -> bool {
    match decoder.decode(&state.header_block) {
        Ok(fields) => {
            state.header_block.clear();
            if state.headers.is_empty() {
                state.headers = fields;
            } else if is_interim(&state.headers) && has_status(&fields) {
                state.headers = fields;
            } else {
                state.trailers.extend(fields);
            }
            false
        }
        Err(e) => {
            state.error = Some(format!("the answer's headers could not be decoded: {e}"));
            state.complete = true;
            state.ended_nanos = nanos_since(start);
            true
        }
    }
}

fn has_status(fields: &[[String; 2]]) -> bool {
    fields.iter().any(|f| f[0] == ":status")
}

fn is_interim(fields: &[[String; 2]]) -> bool {
    for f in fields {
        if f[0] == ":status" {
            return f[1].starts_with('1');
        }
    }
    false
}

fn last_stream_id(payload: &[u8]) -> i32 {
    if payload.len() < 4 {
        return 0;
    }
    ((payload[0] as i32 & 0x7f) << 24)
        | ((payload[1] as i32) << 16)
        | ((payload[2] as i32) << 8)
        | (payload[3] as i32)
}

fn response_bytes(state: &State, status: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    write_ascii(&mut out, &format!("HTTP/2 {status}\r\n"));
    for f in &state.headers {
        if f[0].starts_with(':') {
            continue;
        }
        write_ascii(&mut out, &format!("{}: {}\r\n", f[0], f[1]));
    }
    for f in &state.trailers {
        if f[0].starts_with(':') {
            continue;
        }
        write_ascii(&mut out, &format!("{}: {}\r\n", f[0], f[1]));
    }
    write_ascii(&mut out, "\r\n");
    let body = &state.body;
    let body_length = if state.cut {
        std::cmp::min(body.len() as i64, body_limit()) as usize
    } else {
        body.len()
    };
    out.extend_from_slice(&body[..body_length]);
    out
}

// ---- frames ----

fn read_frame(wire: &mut dyn Wire) -> io::Result<Option<Frame>> {
    let Some(head) = read_n(wire, 9)? else {
        return Ok(None);
    };
    let length = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | (head[2] as usize);
    let r#type = head[3];
    let flags = head[4];
    let stream = ((head[5] as i32 & 0x7f) << 24)
        | ((head[6] as i32) << 16)
        | ((head[7] as i32) << 8)
        | (head[8] as i32);
    let payload = if length == 0 {
        Vec::new()
    } else {
        match read_n(wire, length)? {
            Some(p) => p,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection ended inside a frame",
                ))
            }
        }
    };
    Ok(Some(Frame {
        r#type,
        flags,
        stream,
        payload,
    }))
}

fn read_n(wire: &mut dyn Wire, n: usize) -> io::Result<Option<Vec<u8>>> {
    let mut out = vec![0u8; n];
    let mut at = 0usize;
    while at < n {
        let k = wire.read(&mut out[at..])?;
        if k == 0 {
            if at == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the connection ended inside a frame",
            ));
        }
        at += k;
    }
    Ok(Some(out))
}

fn frame(r#type: u8, flags: u8, stream: i32, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 9 + payload.len()];
    out[0] = ((payload.len() >> 16) & 0xff) as u8;
    out[1] = ((payload.len() >> 8) & 0xff) as u8;
    out[2] = (payload.len() & 0xff) as u8;
    out[3] = r#type;
    out[4] = flags;
    out[5] = ((stream >> 24) & 0x7f) as u8;
    out[6] = ((stream >> 16) & 0xff) as u8;
    out[7] = ((stream >> 8) & 0xff) as u8;
    out[8] = (stream & 0xff) as u8;
    out[9..].copy_from_slice(payload);
    out
}

fn write(wire: &mut dyn Wire, bytes: &[u8]) -> io::Result<()> {
    wire.write_all(bytes)?;
    wire.flush()
}

fn error_code(payload: &[u8]) -> i32 {
    if payload.len() < 4 {
        return -1;
    }
    ((payload[0] as i32) << 24)
        | ((payload[1] as i32) << 16)
        | ((payload[2] as i32) << 8)
        | (payload[3] as i32)
}

fn ints(value: i32) -> Vec<u8> {
    vec![
        (value >> 24) as u8,
        (value >> 16) as u8,
        (value >> 8) as u8,
        value as u8,
    ]
}

fn update_window(wire: &mut dyn Wire, stream: i32, bytes: i32) {
    // The read loop will see the broken connection on its next frame.
    let _ = write(wire, &frame(WINDOW_UPDATE, 0, 0, &ints(bytes)));
    let _ = write(wire, &frame(WINDOW_UPDATE, 0, stream, &ints(bytes)));
}

// Note: Java encodes with ISO-8859-1, whose unmappable characters become '?'; the same
// replacement is done here, one character at a time.
fn write_ascii(out: &mut Vec<u8>, text: &str) {
    for ch in text.chars() {
        let v = ch as u32;
        out.push(if v < 0x100 { v as u8 } else { b'?' });
    }
}

fn sleep(millis: i32) {
    if millis <= 0 {
        return;
    }
    std::thread::sleep(std::time::Duration::from_millis(millis as u64));
}

// Note: Java measures with System.nanoTime(), an arbitrary origin; the instant a batch
// started is that origin here, so every reading is the same count of nanoseconds from it.
fn nanos_since(start: Instant) -> i64 {
    start.elapsed().as_nanos() as i64
}

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
