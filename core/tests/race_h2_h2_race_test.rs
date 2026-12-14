//! The raw HTTP/2 race writer, against a scripted wire: frame shape, one release write,
//! refusals, answers.

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rustsuite_core::core::http_client;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::race::h2::h2_race::{self, Batch, Failure, Preparer, Refused, Wire};
use rustsuite_core::race::h2::hpack::{Decoder, Encoder};

const SVC_PORT: i32 = 443;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;

// Note: Java's Harness runs one test at a time, and one case changes the process-wide body
// limit; the cases take this lock rather than run beside each other.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn svc() -> HttpService {
    HttpService::new("example.test".to_string(), SVC_PORT, true)
}

/// Records every write separately, so the release can be shown to be one of them.
#[derive(Default)]
struct Recorder {
    writes: Vec<Vec<u8>>,
}

struct FakeWire {
    input: Vec<u8>,
    at: usize,
    out: Recorder,
}

impl FakeWire {
    fn new(input: Vec<u8>) -> FakeWire {
        FakeWire {
            input,
            at: 0,
            out: Recorder::default(),
        }
    }
}

impl Wire for FakeWire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.input.len() - self.at;
        let n = std::cmp::min(buf.len(), left);
        buf[..n].copy_from_slice(&self.input[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.out.writes.push(data.to_vec());
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn set_so_timeout(&mut self, _millis: i32) -> io::Result<()> {
        Ok(())
    }

    fn remote_ip(&self) -> String {
        "192.0.2.1".to_string()
    }

    fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct F {
    r#type: u8,
    flags: u8,
    stream: i32,
    payload: Vec<u8>,
}

fn requests(n: usize, body: &str) -> Vec<HttpMessage> {
    let mut out: Vec<HttpMessage> = Vec::new();
    for i in 0..n {
        let head = format!(
            "{} /r{} HTTP/1.1\r\nHost: example.test\r\nX-Test: {}\r\n{}\r\n",
            if body.is_empty() { "GET" } else { "POST" },
            i + 1,
            i,
            if body.is_empty() {
                String::new()
            } else {
                format!("Content-Length: {}\r\n", body.len())
            }
        );
        out.push(HttpMessage::new(format!("{head}{body}").into_bytes()));
    }
    out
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

// Note: Java's cat(byte[]...) is a varargs of arrays; the parts are taken by reference here.
fn cat<P: AsRef<[u8]>>(parts: &[P]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for p in parts {
        out.extend_from_slice(p.as_ref());
    }
    out
}

fn status_block() -> Vec<u8> {
    block(&[[":status", "200"]])
}

fn block(fields: &[[&str; 2]]) -> Vec<u8> {
    let owned: Vec<[String; 2]> = fields
        .iter()
        .map(|f| [f[0].to_string(), f[1].to_string()])
        .collect();
    Encoder::new(4096).encode(&owned).unwrap()
}

fn goaway(last: i32) -> Vec<u8> {
    vec![
        ((last >> 24) & 0x7f) as u8,
        (last >> 16) as u8,
        (last >> 8) as u8,
        last as u8,
        0,
        0,
        0,
        0,
    ]
}

fn window_increments(wire: &FakeWire) -> Vec<i32> {
    let mut out: Vec<i32> = Vec::new();
    for write in &wire.out.writes {
        for f in frames(write) {
            if f.r#type != 8 || f.payload.len() < 4 {
                continue;
            }
            out.push(
                (((f.payload[0] as i32) & 0x7f) << 24)
                    | ((f.payload[1] as i32) << 16)
                    | ((f.payload[2] as i32) << 8)
                    | (f.payload[3] as i32),
            );
        }
    }
    out
}

fn answer(stream: i32, body: &str) -> Vec<u8> {
    let block = {
        let owned = [
            [":status".to_string(), "200".to_string()],
            ["content-type".to_string(), "text/plain".to_string()],
            [
                "content-length".to_string(),
                body.len().to_string(),
            ],
        ];
        Encoder::new(4096).encode(&owned).unwrap()
    };
    cat(&[&frame(1, 4, stream, &block), &frame(0, 1, stream, body.as_bytes())])
}

fn send(
    wire: &mut FakeWire,
    requests: &[HttpMessage],
    settle: i32,
    answer_millis: i64,
) -> Batch {
    h2_race::send_all(wire, &svc(), requests, None, false, settle, answer_millis)
        .unwrap_or_else(|e| panic!("{}", e.message()))
}

/// The refusal reason, or None when it was not refused.
fn refusal(wire: &mut FakeWire, requests: &[HttpMessage], answer_millis: i64) -> Option<String> {
    match h2_race::send_all(wire, &svc(), requests, None, false, 0, answer_millis) {
        Ok(_) => None,
        Err(Failure::Refused(r)) => Some(r.reason),
        Err(e) => panic!("{}", e.message()),
    }
}

// Note: Java's server() takes the SETTINGS payload as an ISO-8859-1 string; the bytes are
// written as bytes here, which is the same frame.
fn server(n: usize, prefix: &str, settings_payload: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&frame(4, 0, 0, settings_payload));
    for i in 0..n {
        out.extend_from_slice(&answer((i as i32) * 2 + 1, &format!("{prefix}{}", i + 1)));
    }
    out
}

fn frames(bytes: &[u8]) -> Vec<F> {
    let mut at = if bytes.len() >= 24 && bytes[0] == b'P' && bytes[1] == b'R' && bytes[2] == b'I' {
        24
    } else {
        0
    };
    let mut out: Vec<F> = Vec::new();
    while at + 9 <= bytes.len() {
        let len = ((bytes[at] as usize) << 16)
            | ((bytes[at + 1] as usize) << 8)
            | (bytes[at + 2] as usize);
        if at + 9 + len > bytes.len() {
            break;
        }
        out.push(F {
            r#type: bytes[at + 3],
            flags: bytes[at + 4],
            stream: ((bytes[at + 5] as i32 & 0x7f) << 24)
                | ((bytes[at + 6] as i32) << 16)
                | ((bytes[at + 7] as i32) << 8)
                | (bytes[at + 8] as i32),
            payload: bytes[at + 9..at + 9 + len].to_vec(),
        });
        at += 9 + len;
    }
    out
}

fn release(wire: &FakeWire) -> Option<Vec<u8>> {
    for write in &wire.out.writes {
        let fs = frames(write);
        if !fs.is_empty() && fs[0].r#type == 6 {
            return Some(write.clone());
        }
    }
    None
}

fn before(wire: &FakeWire) -> Option<Vec<u8>> {
    for write in &wire.out.writes {
        let fs = frames(write);
        if !fs.is_empty() && fs[0].r#type == 1 {
            return Some(write.clone());
        }
    }
    None
}

#[test]
fn a_get_group_headers_before_the_release_every_empty_final_data_in_one_write() {
    let _guard = guard();
    let mut wire = FakeWire::new(server(3, "ok:", b""));
    let batch = send(&mut wire, &requests(3, ""), 0, 1000);
    assert_eq!(batch.spread_nanos, 0, "the release is one write");
    let before = before(&wire);
    let release = release(&wire);
    let before = before.expect("the headers went before the release");
    let release = release.expect("the release was written");
    let mut releases = 0;
    for write in &wire.out.writes {
        let fs = frames(write);
        if !fs.is_empty() && fs[0].r#type == 6 {
            releases += 1;
        }
    }
    assert_eq!(releases, 1, "exactly one release write");

    let mut headers_before: BTreeSet<i32> = BTreeSet::new();
    for f in frames(&before) {
        if f.r#type == 1 {
            headers_before.insert(f.stream);
        }
        assert!(
            !(f.r#type == 0 && f.flags & 1 != 0),
            "no final DATA was written before the release"
        );
    }
    assert_eq!(
        headers_before,
        BTreeSet::from([1, 3, 5]),
        "all three streams opened before the release"
    );

    let mut ended_in_release: BTreeSet<i32> = BTreeSet::new();
    let mut ping = false;
    for f in frames(&release) {
        if f.r#type == 6 && f.stream == 0 {
            ping = true;
        }
        if f.r#type == 0 && f.flags & 1 != 0 {
            ended_in_release.insert(f.stream);
        }
        assert!(!(f.r#type == 1), "no HEADERS was held back");
    }
    assert!(ping, "the release carries the PING");
    assert_eq!(
        ended_in_release,
        BTreeSet::from([1, 3, 5]),
        "all three final DATA frames left together"
    );

    for i in 0..3 {
        let r = batch.sent[i]
            .result
            .as_ref()
            .unwrap_or_else(|| panic!("answer {}", i + 1));
        assert!(r.ok(), "answer {}", i + 1);
        assert_eq!(
            r.response.as_ref().unwrap().body_text(),
            format!("ok:{}", i + 1),
            "body {}",
            i + 1
        );
        assert_eq!(
            r.response.as_ref().unwrap().start_line(),
            "HTTP/2 200",
            "status {}",
            i + 1
        );
    }
}

#[test]
fn a_post_body_all_but_the_last_byte_before_the_last_byte_and_end_stream_in_the_release() {
    let _guard = guard();
    let mut wire = FakeWire::new(server(3, "ok:", b""));
    let batch = send(&mut wire, &requests(3, "hello"), 0, 1000);
    let before = before(&wire).expect("headers went before");

    let early = frames(&before);
    let mut lengths: Vec<usize> = Vec::new();
    for f in &early {
        if f.r#type == 0 && f.stream == 1 {
            lengths.push(f.payload.len());
        }
        assert!(
            !(f.r#type == 0 && f.flags & 1 != 0),
            "no body ended before the release"
        );
    }
    assert_eq!(lengths, vec![4], "all but the last byte of the body was sent early");

    let last = frames(&release(&wire).unwrap());
    let mut last_length: i64 = -1;
    for f in &last {
        if f.r#type == 0 && f.stream == 1 && f.flags & 1 != 0 {
            last_length = f.payload.len() as i64;
        }
    }
    assert_eq!(last_length, 1, "the release carries the last byte");

    let mut headers: Option<Vec<[String; 2]>> = None;
    for f in &early {
        if f.r#type == 1 && f.stream == 1 {
            headers = Some(Decoder::new(4096).decode(&f.payload).unwrap());
        }
    }
    let headers = headers.expect("the request headers decode");
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut length = None;
    let mut host = None;
    let mut connection = None;
    for h in &headers {
        match h[0].as_str() {
            ":method" => method = Some(h[1].clone()),
            ":path" => path = Some(h[1].clone()),
            ":authority" => authority = Some(h[1].clone()),
            "content-length" => length = Some(h[1].clone()),
            "host" => host = Some(h[1].clone()),
            "connection" => connection = Some(h[1].clone()),
            _ => {}
        }
    }
    assert_eq!(method.as_deref(), Some("POST"), ":method");
    assert_eq!(path.as_deref(), Some("/r1"), ":path");
    assert_eq!(authority.as_deref(), Some("example.test"), ":authority");
    assert_eq!(length.as_deref(), Some("5"), "content-length");
    assert!(host.is_none(), "host is not sent twice");
    assert!(connection.is_none(), "connection is not sent");
    let r = batch.sent[0].result.as_ref().expect("the POST answered");
    assert!(r.ok(), "the POST answered");
}

struct RecordPreparer {
    called: Arc<AtomicBool>,
}

impl Preparer for RecordPreparer {
    fn prepare(&mut self, requests: &[HttpMessage]) -> Result<Vec<HttpMessage>, Refused> {
        self.called.store(true, Ordering::SeqCst);
        Ok(requests.iter().map(|r| r.copy()).collect())
    }
}

#[test]
fn the_preparer_runs_only_after_the_server_has_room_for_the_group() {
    let _guard = guard();
    let called = Arc::new(AtomicBool::new(false));
    let mut preparer = RecordPreparer {
        called: Arc::clone(&called),
    };
    let mut wire = FakeWire::new(server(3, "ok:", b"\x00\x03\x00\x00\x00\x02"));
    let refused = matches!(
        h2_race::send_all(
            &mut wire,
            &svc(),
            &requests(3, ""),
            Some(&mut preparer),
            false,
            0,
            1000
        ),
        Err(Failure::Refused(_))
    );
    assert!(refused, "refused");
    assert!(!called.load(Ordering::SeqCst), "the preparer did not run");
}

#[test]
fn a_server_that_allows_two_streams_refuses_three_before_any_headers() {
    let _guard = guard();
    let mut wire = FakeWire::new(server(3, "ok:", b"\x00\x03\x00\x00\x00\x02"));
    let why = refusal(&mut wire, &requests(3, ""), 1000);
    let why = why.expect("refused");
    assert!(why.contains('2'), "refused with the limit: {why}");
    for write in &wire.out.writes {
        for f in frames(write) {
            assert!(!(f.r#type == 1), "no HEADERS was written");
        }
    }
}

#[test]
fn a_body_larger_than_the_stream_window_is_refused_before_any_headers() {
    let _guard = guard();
    // INITIAL_WINDOW_SIZE = 1000
    let mut wire = FakeWire::new(server(1, "ok:", b"\x00\x04\x00\x00\x03\xe8"));
    let why = refusal(&mut wire, &requests(1, "x".repeat(2000).as_str()), 1000);
    let why = why.expect("refused");
    assert!(why.contains("window"), "refused with the window: {why}");
    for write in &wire.out.writes {
        for f in frames(write) {
            assert!(!(f.r#type == 1), "no HEADERS was written");
        }
    }
}

#[test]
fn one_stream_reset_by_the_server_is_that_request_s_error_the_others_answer() {
    let _guard = guard();
    let rst = frame(3, 0, 3, &[0, 0, 0, 8]);
    let input = cat(&[
        &server(1, "ok:", b""),
        &rst,
        &answer(5, "ok:3"),
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(3, ""), 0, 1000);
    assert!(
        batch.sent[0].result.as_ref().is_some_and(|r| r.ok()),
        "stream 1 answered"
    );
    let second = &batch.sent[1];
    assert!(
        second.result.is_none()
            && second
                .error
                .as_deref()
                .is_some_and(|e| e.contains("reset")),
        "stream 3 reports the reset"
    );
    assert!(
        batch.sent[2].result.as_ref().is_some_and(|r| r.ok()),
        "stream 5 answered"
    );
}

#[test]
fn a_header_block_over_the_frame_size_is_headers_and_continuation_not_withheld() {
    let _guard = guard();
    let mut rs = requests(1, "");
    let big = format!(
        "GET /r1 HTTP/1.1\r\nHost: example.test\r\nX-Big: {}\r\n\r\n",
        "a".repeat(20000)
    );
    rs[0] = HttpMessage::new(big.into_bytes());
    let mut wire = FakeWire::new(server(1, "ok:", b""));
    send(&mut wire, &rs, 0, 1000);
    let early = frames(&before(&wire).unwrap());
    let mut headers = 0;
    let mut continuations = 0;
    for f in &early {
        if f.stream != 1 {
            continue;
        }
        if f.r#type == 1 {
            headers += 1;
        }
        if f.r#type == 9 {
            continuations += 1;
        }
    }
    assert_eq!(headers, 1, "one HEADERS");
    assert!(continuations >= 1, "at least one CONTINUATION");
    for f in frames(&release(&wire).unwrap()) {
        assert!(
            !(f.r#type == 1 || f.r#type == 9),
            "the header block was not withheld"
        );
    }
}

#[test]
fn a_body_over_the_frame_size_is_split_and_only_the_last_byte_is_withheld() {
    let _guard = guard();
    let mut wire = FakeWire::new(server(1, "ok:", b""));
    send(&mut wire, &requests(1, "x".repeat(20000).as_str()), 0, 1000);
    let mut early: Vec<usize> = Vec::new();
    for f in frames(&before(&wire).unwrap()) {
        if f.r#type == 0 && f.stream == 1 {
            early.push(f.payload.len());
        }
    }
    assert_eq!(early, vec![16384, 3615], "the early DATA frames");
    let mut last: i64 = -1;
    for f in frames(&release(&wire).unwrap()) {
        if f.r#type == 0 && f.stream == 1 {
            last = f.payload.len() as i64;
        }
    }
    assert_eq!(last, 1, "the withheld byte");
}

#[test]
fn a_header_block_over_the_cap_is_stopped_and_the_stream_is_reset() {
    let _guard = guard();
    let big = vec![0u8; (1 << 20) + 1];
    let mut wire = FakeWire::new(cat(&[&frame(4, 0, 0, &[]), &frame(1, 4, 1, &big)]));
    let batch = send(&mut wire, &requests(1, ""), 0, 200);
    assert!(batch.sent[0].result.is_none(), "no response");
    let error = batch.sent[0].error.as_deref().unwrap_or("");
    assert!(error.contains("larger"), "the error: {error}");
}

#[test]
fn a_response_body_over_the_cap_is_cut_with_the_usual_note() {
    let _guard = guard();
    let old = http_client::body_limit_bytes();
    http_client::set_body_limit_bytes(1024);
    let input = cat(&[
        &frame(4, 0, 0, &[]),
        &frame(1, 4, 1, &status_block()),
        &frame(0, 1, 1, &vec![0u8; 2048]),
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(1, ""), 0, 200);
    let r = batch.sent[0].result.as_ref().expect("a response");
    assert!(r.ok(), "a response");
    assert!(r.note.contains("larger"), "the note: {}", r.note);
    assert_eq!(
        r.response.as_ref().unwrap().body().len(),
        1024,
        "cut at the cap"
    );
    http_client::set_body_limit_bytes(old);
}

#[test]
fn a_goaway_keeps_the_streams_it_says_it_processed() {
    let _guard = guard();
    let input = cat(&[
        &server(1, "ok:", b""),
        &frame(7, 0, 0, &goaway(3)),
        &answer(3, "ok:2"),
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(3, ""), 0, 500);
    assert!(
        batch.sent[0].result.as_ref().is_some_and(|r| r.ok()),
        "stream 1 answered"
    );
    assert!(
        batch.sent[1].result.as_ref().is_some_and(|r| r.ok()),
        "stream 3 answered after the GOAWAY"
    );
    let third = &batch.sent[2];
    assert!(
        third.result.is_none()
            && third
                .error
                .as_deref()
                .is_some_and(|e| e.contains("GOAWAY")),
        "stream 5 is the one it did not process"
    );
}

#[test]
fn a_split_header_block_with_end_stream_completes_after_its_continuation() {
    let _guard = guard();
    let whole = {
        let owned = [
            [":status".to_string(), "200".to_string()],
            ["x-big".to_string(), "a".repeat(20000)],
        ];
        Encoder::new(4096).encode(&owned).unwrap()
    };
    let cut = whole.len() / 2;
    let first = &whole[..cut];
    let rest = &whole[cut..];
    let input = cat(&[
        &frame(4, 0, 0, &[]),
        &frame(1, END_STREAM, 1, first),
        &frame(9, END_HEADERS, 1, rest),
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(1, ""), 0, 500);
    let r = batch.sent[0]
        .result
        .as_ref()
        .unwrap_or_else(|| panic!("the answer: {}", batch.sent[0].error.as_deref().unwrap_or("")));
    assert!(r.ok(), "the answer");
    assert_eq!(
        r.response.as_ref().unwrap().start_line(),
        "HTTP/2 200",
        "the final status"
    );
}

#[test]
fn padded_data_returns_the_whole_payload_length_to_the_windows() {
    let _guard = guard();
    let pad = 5usize;
    let data = 20usize;
    let mut payload = vec![0u8; 1 + data + pad];
    payload[0] = pad as u8;
    for b in payload.iter_mut().skip(1).take(data) {
        *b = b'x';
    }
    let input = cat(&[
        &frame(4, 0, 0, &[]),
        &frame(1, END_HEADERS, 1, &status_block()),
        &frame(0, PADDED | END_STREAM, 1, &payload),
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(1, ""), 0, 500);
    assert_eq!(
        batch.sent[0]
            .result
            .as_ref()
            .unwrap()
            .response
            .as_ref()
            .unwrap()
            .body()
            .len(),
        data,
        "the data bytes"
    );
    let increments = window_increments(&wire);
    assert_eq!(increments, vec![26, 26], "both windows got the padding too");
}

#[test]
fn an_interim_103_is_replaced_by_the_final_200() {
    let _guard = guard();
    let input = cat(&[
        &frame(4, 0, 0, &[]),
        &frame(
            1,
            END_HEADERS,
            1,
            &block(&[[":status", "103"], ["link", "</x>"]]),
        ),
        &frame(
            1,
            END_HEADERS,
            1,
            &block(&[[":status", "200"], ["content-type", "text/plain"]]),
        ),
        &frame(0, END_STREAM, 1, b"ok"),
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(1, ""), 0, 500);
    let r = batch.sent[0].result.as_ref().expect("the answer");
    assert!(r.ok(), "the answer");
    assert_eq!(
        r.response.as_ref().unwrap().start_line(),
        "HTTP/2 200",
        "the final status"
    );
}

#[test]
fn a_frame_cut_in_half_ends_the_unfinished_streams_not_the_batch() {
    let _guard = guard();
    let input = cat(&[
        &server(1, "ok:", b""),
        &vec![0u8, 0, 10, 0, 0, 0, 0, 0, 3],
    ]);
    let mut wire = FakeWire::new(input);
    let batch = send(&mut wire, &requests(2, ""), 0, 500);
    assert!(
        batch.sent[0].result.as_ref().is_some_and(|r| r.ok()),
        "stream 1 answered"
    );
    let second = &batch.sent[1];
    assert!(
        second.result.is_none() && second.error.is_some(),
        "stream 3 failed"
    );
}

#[test]
fn the_server_s_max_frame_size_splits_the_early_body() {
    let _guard = guard();
    // MAX_FRAME_SIZE = 32768
    let input = cat(&[
        &frame(4, 0, 0, &[0, 5, 0, 0, 0x80, 0]),
        &answer(1, "ok:1"),
    ]);
    let mut wire = FakeWire::new(input);
    send(&mut wire, &requests(1, "x".repeat(40000).as_str()), 0, 500);
    let mut early: Vec<usize> = Vec::new();
    for f in frames(&before(&wire).unwrap()) {
        if f.r#type == 0 && f.stream == 1 {
            early.push(f.payload.len());
        }
    }
    assert_eq!(early, vec![32768, 7231], "the early frames at the server's size");
}

#[test]
fn a_connection_that_ends_after_settings_gives_every_request_an_error_not_a_hang() {
    let _guard = guard();
    let mut wire = FakeWire::new(frame(4, 0, 0, &[]));
    let batch = send(&mut wire, &requests(2, ""), 0, 200);
    for i in 0..2 {
        assert!(batch.sent[i].result.is_none(), "no answer {i}");
        assert!(batch.sent[i].error.is_some(), "an error {i}");
    }
}
