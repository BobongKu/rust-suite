use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::core::debug;
use crate::core::http_client::{self, HttpClient, Socket, TimeoutHandle};
use crate::core::http_message::HttpMessage;
use crate::core::http_mode::HttpMode;
use crate::core::http_service::HttpService;

use super::batch_sender::BatchSender;
use super::h2::h2_race::{self, Batch, Failure, Preparer, Refused};
use super::outcome::Outcome;
use super::race_request::RaceRequest;
use super::round::Round;

/// Sends a group of HTTP/2 requests on one connection, holding back the last DATA frame of each
/// until all are ready, then writing every last frame in one write and flush. A group that cannot
/// be sent this way before anything goes out is left to the runner's per-request strategy, and
/// [`BatchSender::refusal`] says why so the tabs do not claim a single packet they did not get.
pub struct SinglePacketH2 {
    // Note: Java's volatile Socket is shared with cancel(); a cloned handle provides the same
    // cross-thread close while the socket itself remains owned by the blocking send operation.
    socket: Mutex<Option<TimeoutHandle>>,
    cancelled: AtomicBool,
    // Note: Java's volatile String is returned through &self, so a Mutex protects its
    // replacement and cloned read.
    refusal: Mutex<String>,
}

impl Default for SinglePacketH2 {
    fn default() -> Self {
        Self {
            socket: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            refusal: Mutex::new(String::new()),
        }
    }
}

impl SinglePacketH2 {
    /** How long the server has to open every stream before the final frames are released, as the reference waits. */
    pub const SETTLE_MILLIS: i32 = 100;

    // Note: Java's implicit public no-argument constructor maps to new(), with Default
    // retaining the same zero/empty initial state.
    pub fn new() -> Self {
        Self::default()
    }
}

impl BatchSender for SinglePacketH2 {
    fn refusal(&self) -> String {
        self.refusal.lock().unwrap().clone()
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(s) = self.socket.lock().unwrap().as_ref() {
            s.shutdown();
        }
    }

    fn send(&self, number: i32, requests: &[RaceRequest], answer_millis: i64) -> Option<Round> {
        *self.refusal.lock().unwrap() = String::new();
        if requests.is_empty() {
            return None;
        }
        if self.cancelled.load(Ordering::SeqCst) {
            return Some(Self::failed(number, requests, "cancelled"));
        }
        let service = &requests[0].service;
        for rq in requests {
            if let Some(why) = Self::cannot_send(rq, service) {
                *self.refusal.lock().unwrap() = why;
                return None;
            }
        }

        let mut starts: Vec<Option<HttpMessage>> =
            std::iter::repeat_with(|| None).take(requests.len()).collect();
        for rq in requests {
            if let Some(gate) = &rq.options.gate {
                if gate.r#await().is_err() {
                    // Note: Java re-interrupts the current thread; Rust's gate returns the
                    // interruption as an error and has no thread interrupt flag to restore.
                    *self.refusal.lock().unwrap() = "cancelled before the group was sent".to_string();
                    return None;
                }
            }
            if let Some(refused) = http_client::refused_reason(service, &rq.request) {
                *self.refusal.lock().unwrap() = refused;
                return None;
            }
        }

        // Note: Java's raw List holds the request references; the Rust H2Race API takes a
        // contiguous slice, so these are byte-for-byte HttpMessage copies.
        let raw: Vec<HttpMessage> = requests.iter().map(|rq| rq.request.copy()).collect();

        let alpn = if requests
            .iter()
            .any(|rq| rq.options.mode == HttpMode::Http2)
        {
            Some(["h2"])
        } else {
            None
        };
        let first = &requests[0].options;
        let opened = match &alpn {
            Some(protocols) => HttpClient::open_socket_with_alpn(
                service,
                first.connect_timeout_ms,
                first.read_timeout_ms,
                protocols,
            ),
            None => HttpClient::open_socket(
                service,
                first.connect_timeout_ms,
                first.read_timeout_ms,
            ),
        };
        let mut s = match opened {
            Ok(s) => s,
            Err(e) => {
                self.socket.lock().unwrap().take();
                *self.refusal.lock().unwrap() = Self::short_reason(&e);
                return None;
            }
        };
        if let Err(e) = s.set_nodelay(true) {
            self.socket.lock().unwrap().take();
            *self.refusal.lock().unwrap() = Self::short_reason(&e);
            return None;
        }
        let close_handle = match s.close_handle() {
            Ok(handle) => handle,
            Err(e) => {
                self.socket.lock().unwrap().take();
                *self.refusal.lock().unwrap() = Self::short_reason(&e);
                return None;
            }
        };
        *self.socket.lock().unwrap() = Some(close_handle);
        if service.secure() && alpn.is_some() {
            let got = s.alpn_protocol().map(|p| p.to_vec());
            if got.as_deref() != Some(b"h2") {
                *self.refusal.lock().unwrap() = "the server did not negotiate HTTP/2".to_string();
                Self::close(&s);
                self.socket.lock().unwrap().take();
                return None;
            }
        }
        if self.cancelled.load(Ordering::SeqCst) {
            Self::close(&s);
            self.socket.lock().unwrap().take();
            return Some(Self::failed(number, requests, "cancelled"));
        }

        let mut preparer = SessionPreparer {
            requests,
            service,
            starts: &mut starts,
        };
        // Note: Socket already implements H2Race::Wire, so &mut s is the direct equivalent
        // of H2Race.wire(s); retaining s also lets the original close(s) calls run after sendAll.
        // Java catches RuntimeException around sendAll; catch_unwind is the Rust equivalent for
        // a panic from the synchronous frame writer.
        let attempted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h2_race::send_all(
                &mut s,
                service,
                &raw,
                Some(&mut preparer),
                requests[0].options.unpack_gzip,
                Self::SETTLE_MILLIS,
                answer_millis,
            )
        }));
        drop(preparer);
        let mut batch = match attempted {
            Ok(Ok(batch)) => batch,
            Ok(Err(Failure::NothingSent { message, .. })) => {
                *self.refusal.lock().unwrap() = Self::short_reason(&message);
                Self::close(&s);
                self.socket.lock().unwrap().take();
                return None;
            }
            Ok(Err(Failure::Refused(e))) => {
                *self.refusal.lock().unwrap() = e.reason;
                Self::close(&s);
                self.socket.lock().unwrap().take();
                return None;
            }
            Ok(Err(Failure::Io(e))) => {
                Self::close(&s);
                self.socket.lock().unwrap().take();
                let reason = if self.cancelled.load(Ordering::SeqCst) {
                    "cancelled".to_string()
                } else {
                    format!("the HTTP/2 batch failed: {}", Self::short_reason(&e))
                };
                return Some(Self::failed(number, requests, &reason));
            }
            Err(panic) => {
                Self::close(&s);
                self.socket.lock().unwrap().take();
                let reason = if self.cancelled.load(Ordering::SeqCst) {
                    "cancelled".to_string()
                } else {
                    let detail = panic
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "RuntimeException".to_string());
                    format!("the HTTP/2 batch failed: {detail}")
                };
                return Some(Self::failed(number, requests, &reason));
            }
        };
        self.socket.lock().unwrap().take();
        Self::close(&s);

        for i in 0..batch.sent.len().min(requests.len()) {
            if batch.sent[i].result.as_ref().is_none_or(|r| !r.ok()) {
                continue;
            }
            let opt = &requests[i].options;
            let start = starts[i].as_ref();
            let sent = &mut batch.sent[i];
            let result = sent.result.as_mut().unwrap();
            if let Some(response) = result.response.as_ref() {
                result.response = Some(http_client::handled_response(
                    &opt.session_tool,
                    service,
                    start,
                    response,
                ));
            }
            if let Some(session) = &opt.session {
                let again = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    session.after_response(
                        Some(opt.session_tool.as_str()),
                        Some(service),
                        start,
                        result.response.as_ref(),
                    )
                }));
                match again {
                    Ok(true) => {
                        let note = "A session rule asked to resend; a parallel send does not retry.";
                        result.note = if result.note.is_empty() {
                            note.to_string()
                        } else {
                            format!("{} {}", result.note, note)
                        };
                    }
                    Ok(false) => {}
                    Err(_) => {
                        debug::error(
                            &format!(
                                "session rule {} afterResponse failed; not retrying",
                                opt.session_tool
                            ),
                            None,
                        );
                    }
                }
            }
        }
        Some(Self::round(number, requests, batch))
    }
}

impl SinglePacketH2 {
    /// Null when this request can go on the group's one connection, else a sentence saying why not.
    fn cannot_send(rq: &RaceRequest, service: &HttpService) -> Option<String> {
        if service != &rq.service {
            return Some("the tabs do not all target one server".to_string());
        }
        let mode = rq.options.mode;
        if mode != HttpMode::Http2 && mode != HttpMode::Http2IgnoreAlpn {
            return Some("not every tab is set to HTTP/2".to_string());
        }
        if rq.options.upstream.is_some() {
            return Some("a tab is sent through an override upstream".to_string());
        }
        if HttpClient::rerouted(service) {
            return Some("the connection is routed through a proxy or a DNS override".to_string());
        }
        let method = rq.request.method();
        if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
            return Some("a tab has no method a stream can carry".to_string());
        }
        if rq.request.request_target().is_empty() {
            return Some("a tab has no path".to_string());
        }
        None
    }

    fn round(number: i32, requests: &[RaceRequest], mut batch: Batch) -> Round {
        let n = requests.len();
        let mut by_end: Vec<usize> = (0..n).collect();
        by_end.sort_by(|a, b| {
            let left = if batch.sent[*a].ended_nanos == 0 {
                i64::MAX
            } else {
                batch.sent[*a].ended_nanos
            };
            let right = if batch.sent[*b].ended_nanos == 0 {
                i64::MAX
            } else {
                batch.sent[*b].ended_nanos
            };
            left.cmp(&right)
        });
        let mut order = vec![0i32; n];
        let mut rank = 0;
        for i in by_end {
            let sent = &batch.sent[i];
            if sent.ended_nanos != 0 && sent.result.as_ref().is_some_and(|r| r.ok()) {
                rank += 1;
                order[i] = rank;
            }
        }
        let mut outcomes = Vec::with_capacity(n);
        for i in 0..n {
            let sent = &mut batch.sent[i];
            let error = sent.error.clone().or_else(|| {
                sent.result.as_ref().and_then(|result| {
                    if !result.ok() {
                        Some(result.error.clone())
                    } else {
                        None
                    }
                })
            });
            outcomes.push(Outcome {
                round: number,
                index: i as i32,
                label: requests[i].label.clone(),
                result: sent.result.take(),
                error,
                order: order[i],
                millis: sent.millis,
            });
        }
        Round {
            number,
            outcomes,
            timed_out: false,
            spread_nanos: batch.spread_nanos,
        }
    }

    fn failed(number: i32, requests: &[RaceRequest], error: &str) -> Round {
        let mut outcomes = Vec::with_capacity(requests.len());
        for (i, request) in requests.iter().enumerate() {
            outcomes.push(Outcome {
                round: number,
                index: i as i32,
                label: request.label.clone(),
                result: None,
                error: Some(error.to_string()),
                order: 0,
                millis: 0,
            });
        }
        Round {
            number,
            outcomes,
            timed_out: false,
            spread_nanos: 0,
        }
    }

    fn close(s: &Socket) {
        // Note: Socket::shutdown is the ported close operation and has no IOException to
        // propagate; Java ignores that exception here.
        s.shutdown();
    }

    fn short_reason<E: Display>(e: &E) -> String {
        let message = e.to_string();
        if message.trim().is_empty() {
            std::any::type_name::<E>()
                .rsplit("::")
                .next()
                .unwrap_or("Exception")
                .to_string()
        } else {
            message
        }
    }
}

// Note: Java's sendAll preparer lambda becomes this borrowed Preparer implementation; the
// loop, session calls, and returned request order are the same as the lambda in send().
struct SessionPreparer<'a> {
    requests: &'a [RaceRequest],
    service: &'a HttpService,
    starts: &'a mut [Option<HttpMessage>],
}

impl Preparer for SessionPreparer<'_> {
    // Note: This is the Java offered -> { ... } preparer lambda, with the returned list
    // owned by Rust and the starts entries copied because HttpMessage is not Clone.
    fn prepare(&mut self, offered: &[HttpMessage]) -> Result<Vec<HttpMessage>, Refused> {
        let mut starts = Vec::with_capacity(offered.len());
        for i in 0..offered.len() {
            let opt = &self.requests[i].options;
            let mut start = offered[i].copy();
            if let Some(session) = &opt.session {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    session.before_send(
                        Some(opt.session_tool.as_str()),
                        Some(self.service),
                        Some(&mut start),
                    );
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
            start = http_client::handled_request(&opt.session_tool, self.service, &start);
            self.starts[i] = Some(start.copy());
            starts.push(start);
        }
        Ok(starts)
    }
}
