use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::intruder::chain_run::{run, End};
use rustsuite_core::intruder::payload_chain::PayloadChain;

/// Tests the loop that sends a chain of payloads, each taken from the answer to the one before.

// Note: Java's `String.length()` counts UTF-16 units; the bodies in this test are ASCII.
fn answer(body: &str) -> HttpMessage {
    HttpMessage::new(bytes(Some(&format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    ))))
}

/// A chain over a fixed list of payloads: the next one is the next in the list, whatever the answer says.
// Note: Java's anonymous class captures `int[] at = {0}`; Cell is the same interior
// mutability, which is what PayloadChain's &self methods need.
struct FixedChain {
    at: Cell<i32>,
    limit: i32,
    payloads: Vec<String>,
}

impl PayloadChain for FixedChain {
    fn first(&self) -> Option<String> {
        if self.payloads.is_empty() {
            None
        } else {
            Some(self.payloads[self.at.get() as usize].clone())
        }
    }

    fn next(&self, _a: &HttpMessage) -> Option<String> {
        self.at.set(self.at.get() + 1);
        if self.at.get() < self.payloads.len() as i32 {
            Some(self.payloads[self.at.get() as usize].clone())
        } else {
            None
        }
    }

    fn limit(&self) -> i32 {
        self.limit
    }
}

// Note: Java's `String... payloads` varargs has no Rust counterpart; the list is a slice.
fn over(limit: i32, payloads: &[&str]) -> FixedChain {
    FixedChain {
        at: Cell::new(0),
        limit,
        payloads: payloads.iter().map(|p| p.to_string()).collect(),
    }
}

#[test]
fn the_chain_ends_when_no_next_payload_is_found_having_sent_each_one() {
    let mut sent: Vec<String> = Vec::new();
    let r = run(
        &over(10, &["a", "b", "c"]),
        &mut |p: &str| {
            sent.push(p.to_string());
            Some(answer("x"))
        },
        &|| false,
    );
    let expected = ["a", "b", "c"];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // a Java List prints as [a, b], the same join used here.
    assert!(
        sent == expected,
        "sent in order: expected <[{}]> but was <{}>",
        expected.join(", "),
        sent.join(", ")
    );
    assert!(
        r.end == End::NothingFound,
        "end: expected <{}> but was <{}>",
        End::NothingFound,
        r.end
    );
    assert!(r.sent == 3, "count: expected <3> but was <{}>", r.sent);
}

#[test]
fn the_chain_ends_at_the_limit() {
    let mut sent: Vec<String> = Vec::new();
    let r = run(
        &over(2, &["a", "b", "c"]),
        &mut |p: &str| {
            sent.push(p.to_string());
            Some(answer("x"))
        },
        &|| false,
    );
    let expected = ["a", "b"];
    assert!(
        sent == expected,
        "two sent: expected <[{}]> but was <{}>",
        expected.join(", "),
        sent.join(", ")
    );
    assert!(
        r.end == End::Limit,
        "end: expected <{}> but was <{}>",
        End::Limit,
        r.end
    );
}

#[test]
fn a_stop_is_honoured_before_the_next_request() {
    let stop = AtomicBool::new(false);
    let mut sent: Vec<String> = Vec::new();
    let r = run(
        &over(10, &["a", "b", "c"]),
        &mut |p: &str| {
            sent.push(p.to_string());
            stop.store(true, Ordering::SeqCst);
            Some(answer("x"))
        },
        &|| stop.load(Ordering::SeqCst),
    );
    let expected = ["a"];
    assert!(
        sent == expected,
        "no request after the stop: expected <[{}]> but was <{}>",
        expected.join(", "),
        sent.join(", ")
    );
    assert!(
        r.end == End::Stopped,
        "end: expected <{}> but was <{}>",
        End::Stopped,
        r.end
    );
}

#[test]
fn a_stop_pressed_during_the_last_request_is_a_stop_not_a_chain_that_found_nothing() {
    let stop = AtomicBool::new(false);
    let r = run(
        &over(10, &["a"]),
        &mut |_p: &str| {
            stop.store(true, Ordering::SeqCst);
            Some(answer("x"))
        },
        &|| stop.load(Ordering::SeqCst),
    );
    assert!(
        r.end == End::Stopped,
        "end: expected <{}> but was <{}>",
        End::Stopped,
        r.end
    );
}

#[test]
fn a_request_that_brings_no_answer_ends_the_chain_as_failed() {
    let r = run(
        &over(10, &["a", "b"]),
        &mut |_p: &str| -> Option<HttpMessage> { None },
        &|| false,
    );
    assert!(
        r.end == End::Failed,
        "end: expected <{}> but was <{}>",
        End::Failed,
        r.end
    );
    assert!(
        r.sent == 1,
        "one tried: expected <1> but was <{}>",
        r.sent
    );
}

#[test]
fn a_chain_with_no_first_payload_sends_nothing() {
    let r = run(
        &over(10, &[]),
        &mut |_p: &str| -> Option<HttpMessage> { panic!("sent") },
        &|| false,
    );
    assert!(
        r.end == End::NothingFound,
        "end: expected <{}> but was <{}>",
        End::NothingFound,
        r.end
    );
    assert!(
        r.sent == 0,
        "none sent: expected <0> but was <{}>",
        r.sent
    );
}
