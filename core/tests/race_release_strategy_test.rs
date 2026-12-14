use std::any::Any;
use std::io::{self, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::race::last_byte_release::LastByteRelease;
use rustsuite_core::race::release_strategy::{self, ReleaseStrategy};
use rustsuite_core::race::rendezvous::Rendezvous;
use rustsuite_core::race::start_together::StartTogether;

/// Records what is written and flushed, in order.
// Note: OutputStream's synchronized methods become a Mutex around both recorded fields;
// Clone shares the same wire with the party thread. Rust's Write::write covers the slice writes
// used by this test, and write_all preserves OutputStream.write's all-or-error behavior.
#[derive(Clone, Default)]
struct Wire {
    state: Arc<Mutex<WireState>>,
}

#[derive(Default)]
struct WireState {
    bytes: Vec<u8>,
    events: Vec<String>,
}

impl Wire {
    fn new() -> Wire {
        Wire::default()
    }

    fn sent(&self) -> Vec<u8> {
        self.state.lock().unwrap().bytes.clone()
    }

    fn events(&self) -> Vec<String> {
        self.state.lock().unwrap().events.clone()
    }
}

impl Write for Wire {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut state = self.state.lock().unwrap();
        state.bytes.extend_from_slice(b);
        state.events.push(format!("w{}", b.len()));
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.state.lock().unwrap().events.push("flush".to_string());
        Ok(())
    }
}

type Failure = Arc<Mutex<Option<Box<dyn Any + Send>>>>;

fn failure() -> Failure {
    Arc::new(Mutex::new(None))
}

// Note: Java's unstarted Thread is a spawned thread waiting on a start channel. Rust threads
// do not keep the process alive after main returns, which corresponds to setDaemon(true) here.
struct Party {
    name: String,
    start: mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Party {
    fn start(&self) {
        self.start.send(()).unwrap();
    }

    fn join(mut self) {
        let deadline = Instant::now() + Duration::from_millis(5000);
        while !self.thread.as_ref().unwrap().is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        // Note: !JoinHandle::is_finished() is Thread.isAlive(), and polling gives join(5000).
        assert!(
            self.thread.as_ref().unwrap().is_finished(),
            "expected not {} finished",
            self.name
        );
        let _ = self.thread.take().unwrap().join();
    }
}

/// One request's thread: what the client does with a hold (gate first, then the writer).
fn party(
    s: Arc<dyn ReleaseStrategy>,
    r: Arc<Rendezvous>,
    index: usize,
    request: Vec<u8>,
    wire: Wire,
    failure: Failure,
) -> Party {
    let name = format!("party-{index}");
    let (start_tx, start_rx) = mpsc::channel();
    let mut wire = wire;
    let thread = thread::Builder::new()
        .name(name.clone())
        .spawn(move || {
            if start_rx.recv().is_err() {
                return;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
                // Note: Hold's existing Arc trait objects erase Send + Sync, so it is created
                // on the party thread rather than before spawning. Neither strategy's hold has a
                // rendezvous side effect, so this does not change the test's observable ordering.
                let h = s.hold(r, index);
                if let Some(gate) = &h.gate {
                    gate.r#await()?;
                }
                if let Some(writer) = &h.writer {
                    writer.write(&mut wire, &request)?;
                } else {
                    wire.write_all(&request)?;
                }
                Ok(())
            }));
            // Note: Throwable[] receives either an io::Error or a caught panic payload;
            // catch_unwind supplies Rust's counterpart to Java's catch (Throwable).
            match outcome {
                Ok(Ok(())) => {}
                Ok(Err(e)) => *failure.lock().unwrap() = Some(Box::new(e)),
                Err(e) => *failure.lock().unwrap() = Some(e),
            }
        })
        .unwrap();
    Party {
        name,
        start: start_tx,
        thread: Some(thread),
    }
}

fn request(n: usize) -> Vec<u8> {
    // Note: every character is ASCII, whose ISO-8859-1 and UTF-8 bytes are identical.
    format!("GET /{n} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes()
}

fn sleep(ms: u64) {
    // Note: Rust thread sleep has no InterruptedException or interrupt status to restore.
    thread::sleep(Duration::from_millis(ms));
}

fn join(ts: Vec<Party>) {
    for t in ts {
        t.join();
    }
}

#[test]
fn last_byte_every_request_is_written_whole_once_and_in_order_and_all_return() {
    every_request_is_written_whole_once_and_in_order_and_all_return(
        release_strategy::all().remove(0),
    );
}

#[test]
fn last_byte_a_party_that_withdraws_does_not_strand_the_others() {
    a_party_that_withdraws_does_not_strand_the_others(release_strategy::all().remove(0));
}

#[test]
fn last_byte_a_request_is_not_held_past_the_limit_when_the_others_never_come() {
    a_request_is_not_held_past_the_limit_when_the_others_never_come(
        release_strategy::all().remove(0),
    );
}

#[test]
fn last_byte_support_is_stated_honestly() {
    support_is_stated_honestly(release_strategy::all().remove(0));
}

#[test]
fn start_together_every_request_is_written_whole_once_and_in_order_and_all_return() {
    every_request_is_written_whole_once_and_in_order_and_all_return(
        release_strategy::all().remove(1),
    );
}

#[test]
fn start_together_a_party_that_withdraws_does_not_strand_the_others() {
    a_party_that_withdraws_does_not_strand_the_others(release_strategy::all().remove(1));
}

#[test]
fn start_together_a_request_is_not_held_past_the_limit_when_the_others_never_come() {
    a_request_is_not_held_past_the_limit_when_the_others_never_come(
        release_strategy::all().remove(1),
    );
}

#[test]
fn start_together_support_is_stated_honestly() {
    support_is_stated_honestly(release_strategy::all().remove(1));
}

#[test]
fn last_byte_all_but_the_last_byte_is_written_and_flushed_before_waiting_the_last_after_the_release(
) {
    let s: Arc<dyn ReleaseStrategy> = Arc::new(LastByteRelease);
    let r = Arc::new(Rendezvous::new(2, 5000));
    let req = request(0);
    let a = Wire::new();
    let b = Wire::new();
    let ta = party(
        Arc::clone(&s),
        Arc::clone(&r),
        0,
        req.clone(),
        a.clone(),
        failure(),
    );
    ta.start();
    sleep(200);
    assert!(
        a.sent() == req[..req.len() - 1].to_vec(),
        "expected only the head was sent while waiting"
    );
    let events = a.events();
    let last = &events[events.len() - 1];
    assert!(
        last == "flush",
        "and it was flushed: expected <flush> but was <{}>",
        last
    );
    let tb = party(s, r, 1, request(1), b.clone(), failure());
    tb.start();
    join(vec![ta, tb]);
    assert!(
        a.sent() == req,
        "expected the last byte followed after the release"
    );
    assert!(
        b.sent() == request(1),
        "expected and the other request was whole"
    );
}

#[test]
fn last_byte_a_one_byte_or_empty_request_is_written_at_once_and_does_not_hold_the_others() {
    let s: Arc<dyn ReleaseStrategy> = Arc::new(LastByteRelease);
    let r = Arc::new(Rendezvous::new(3, 5000));
    let a = Wire::new();
    let b = Wire::new();
    let c = Wire::new();
    let ta = party(
        Arc::clone(&s),
        Arc::clone(&r),
        0,
        b"x".to_vec(),
        a.clone(),
        failure(),
    );
    let tb = party(
        Arc::clone(&s),
        Arc::clone(&r),
        1,
        Vec::new(),
        b.clone(),
        failure(),
    );
    let tc = party(s, Arc::clone(&r), 2, request(2), c.clone(), failure());
    ta.start();
    tb.start();
    tc.start();
    join(vec![ta, tb, tc]);
    let a_len = a.sent().len();
    assert!(
        a_len == 1,
        "the one-byte request went: expected <1> but was <{}>",
        a_len
    );
    let b_len = b.sent().len();
    assert!(
        b_len == 0,
        "the empty one wrote nothing: expected <0> but was <{}>",
        b_len
    );
    assert!(c.sent() == request(2), "expected the normal one went whole");
    assert!(!r.timed_out(), "expected not nobody waited for the limit");
}

#[test]
fn last_byte_a_hold_serves_one_exchange_a_second_write_goes_straight_out() {
    let s = LastByteRelease;
    let r = Arc::new(Rendezvous::new(1, 5000));
    let h = s.hold(r, 0);
    let mut w = Wire::new();
    let req = request(0);
    let writer = h.writer.as_ref().unwrap();
    // Note: unwrap is the unchecked failure path of Java's RuntimeException(IOException).
    writer.write(&mut w, &req).unwrap();
    writer.write(&mut w, &req).unwrap();
    let len = w.sent().len();
    assert!(
        len == req.len() * 2,
        "both writes completed, the second without waiting: expected <{}> but was <{}>",
        req.len() * 2,
        len
    );
}

#[test]
fn last_byte_a_write_failing_at_the_release_is_reported_to_its_own_request() {
    let s = LastByteRelease;
    let r = Arc::new(Rendezvous::new(1, 5000));
    let req = request(0);
    // Note: OutputStream's two overridden write forms both correspond to Write::write here;
    // RequestWriter always supplies a slice, and the second call fails with the same message.
    struct Broken {
        calls: usize,
    }
    impl Write for Broken {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls > 1 {
                Err(io::Error::other("reset"))
            } else {
                Ok(b.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut broken = Broken { calls: 0 };
    let h = s.hold(r, 0);
    let mut got = None;
    if let Err(e) = h.writer.as_ref().unwrap().write(&mut broken, &req) {
        got = Some(e);
    }
    let reached = got.as_ref().is_some_and(|e| e.to_string() == "reset");
    let shown = got
        .as_ref()
        .map_or_else(|| "null".to_string(), ToString::to_string);
    assert!(
        reached,
        "expected the failure reaches the caller: {}",
        shown
    );
}

#[test]
fn start_together_the_gate_waits_for_the_others_and_the_writer_is_left_alone() {
    let s = StartTogether;
    let r = Arc::new(Rendezvous::new(2, 5000));
    let h = s.hold(r, 0);
    assert!(
        h.writer.is_none(),
        "no writer: expected null but was <RequestWriter>"
    );
    assert!(h.gate.is_some(), "a gate: expected a value but was null");
    assert!(
        s.supports(HttpMode::Http2) && s.supports(HttpMode::Auto),
        "expected every protocol is supported"
    );
    assert!(
        !LastByteRelease.supports(HttpMode::Http2),
        "expected not last byte is HTTP/1 only"
    );
}

fn every_request_is_written_whole_once_and_in_order_and_all_return(s: Arc<dyn ReleaseStrategy>) {
    let r = Arc::new(Rendezvous::new(3, 5000));
    let wires = [Wire::new(), Wire::new(), Wire::new()];
    let mut ts = Vec::new();
    for i in 0..3 {
        ts.push(party(
            Arc::clone(&s),
            Arc::clone(&r),
            i,
            request(i),
            wires[i].clone(),
            failure(),
        ));
    }
    for t in &ts {
        t.start();
    }
    join(ts);
    for i in 0..3 {
        assert!(
            wires[i].sent() == request(i),
            "expected request {} arrived whole and once",
            i
        );
    }
    assert!(!r.timed_out(), "expected not nobody waited for the limit");
}

fn a_party_that_withdraws_does_not_strand_the_others(s: Arc<dyn ReleaseStrategy>) {
    let r = Arc::new(Rendezvous::new(3, 5000));
    let a = Wire::new();
    let b = Wire::new();
    let ta = party(
        Arc::clone(&s),
        Arc::clone(&r),
        0,
        request(0),
        a.clone(),
        failure(),
    );
    let tb = party(s, Arc::clone(&r), 1, request(1), b.clone(), failure());
    ta.start();
    tb.start();
    sleep(100);
    r.withdraw(2);
    join(vec![ta, tb]);
    assert!(
        a.sent() == request(0) && b.sent() == request(1),
        "expected both were sent whole"
    );
    assert!(!r.timed_out(), "expected not no timeout");
}

fn a_request_is_not_held_past_the_limit_when_the_others_never_come(s: Arc<dyn ReleaseStrategy>) {
    let r = Arc::new(Rendezvous::new(2, 300));
    let a = Wire::new();
    let ta = party(s, Arc::clone(&r), 0, request(0), a.clone(), failure());
    ta.start();
    join(vec![ta]);
    assert!(r.timed_out(), "expected the limit ended the wait");
    assert!(
        a.sent() == request(0),
        "expected the waiting request was still sent whole"
    );
}

fn support_is_stated_honestly(s: Arc<dyn ReleaseStrategy>) {
    assert!(s.supports(HttpMode::Http1), "expected HTTP/1 is supported");
    assert!(
        !(s.title().trim().is_empty() || s.help().trim().is_empty() || s.id().trim().is_empty()),
        "expected not it has a name and a help text"
    );
}
