use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_client::{self, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::race::batch_sender::BatchSender;
use rustsuite_core::race::last_byte_release::LastByteRelease;
use rustsuite_core::race::outcome::Outcome;
use rustsuite_core::race::race_report::RaceReport;
use rustsuite_core::race::race_request::RaceRequest;
use rustsuite_core::race::race_runner::RaceRunner;
use rustsuite_core::race::round::Round;
use rustsuite_core::race::start_together::StartTogether;

// Note: RaceRequest owns its HttpService in Rust, so the immutable Java SVC constant supplies
// the same three values to each request instead of sharing one object reference.
const SVC: (&str, i32, bool) = ("example.test", 80, false);

fn answer(body: &str) -> http_client::Result {
    let mut r = http_client::Result::new();
    r.response = Some(HttpMessage::new(bytes(Some(&format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        body.encode_utf16().count(),
        body
    )))));
    r
}

/// What the client does with the hooks it is given, minus the network.
fn act(req: &HttpMessage, opt: &Options, body: &str) -> io::Result<http_client::Result> {
    if let Some(gate) = &opt.gate {
        gate.r#await()?;
    }
    if let Some(writer) = &opt.writer {
        writer.write(&mut Vec::new(), req.raw())?;
    }
    Ok(answer(body))
}

fn requests(n: i32) -> Vec<RaceRequest> {
    let mut list = Vec::new();
    for i in 0..n {
        let m = HttpMessage::new(bytes(Some(&format!(
            "GET /{} HTTP/1.1\r\nHost: x\r\n\r\n",
            i
        ))));
        list.push(RaceRequest {
            label: format!("tab {}", i + 1),
            service: HttpService::new(SVC.0.to_string(), SVC.1, SVC.2),
            request: m,
            options: Options::default(),
        });
    }
    list
}

#[test]
fn rounds_run_in_order_and_each_request_is_sent_once_per_round() {
    // Note: CopyOnWriteArrayList is a mutex-protected Vec; all reads happen after the run.
    let sent = Arc::new(Mutex::new(Vec::new()));
    let sent_by_sender = Arc::clone(&sent);
    let s = move |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        sent_by_sender.lock().unwrap().push(req.path());
        act(req, opt, "ok").unwrap()
    };
    let seen = Mutex::new(Vec::new());
    let on_round = |r: &Round| seen.lock().unwrap().push(r.number);
    let rep = RaceRunner::new(Arc::new(s), Arc::new(LastByteRelease), 5000, 5000).run(
        &requests(3),
        2,
        Some(&on_round),
    );
    let seen = seen.into_inner().unwrap();
    assert!(
        seen == vec![1, 2],
        "onRound saw the rounds in order: expected <[1, 2]> but was <{:?}>",
        seen
    );
    let sent_count = sent.lock().unwrap().len();
    assert!(
        sent_count == 6,
        "three requests in each of two rounds: expected <6> but was <{}>",
        sent_count
    );
    assert!(
        rep.rounds.len() == 2,
        "two rounds reported: expected <2> but was <{}>",
        rep.rounds.len()
    );
    assert!(!rep.cancelled, "expected not not cancelled");
    assert!(
        rep.rounds[0].outcomes.iter().all(Outcome::answered),
        "expected all answered"
    );
    assert!(
        rep.rounds[0].spread_nanos >= 0,
        "expected the release spread was measured"
    );
}

#[test]
fn a_sender_that_throws_is_one_failed_outcome_and_does_not_hold_the_others() {
    let s = |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        if req.path() == "/1" {
            panic!("boom");
        }
        act(req, opt, "ok").unwrap()
    };
    let rep = RaceRunner::new(Arc::new(s), Arc::new(LastByteRelease), 5000, 5000).run(
        &requests(3),
        1,
        None,
    );
    let r = &rep.rounds[0];
    assert!(
        !r.timed_out,
        "expected not the others were not left waiting for the limit"
    );
    let error = r.outcomes[1].error.as_deref().unwrap_or("null");
    assert!(
        error == "boom",
        "the failure is that request's outcome: expected <boom> but was <{}>",
        error
    );
    assert!(!r.outcomes[1].answered(), "expected not it has no answer");
    assert!(
        r.outcomes[0].answered() && r.outcomes[2].answered(),
        "expected the others answered"
    );
}

#[test]
fn answers_are_ranked_in_the_order_they_finished() {
    let s = |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        let r = act(req, opt, "ok").unwrap();
        if req.path() == "/0" {
            thread::sleep(Duration::from_millis(150)); // slow to answer, after the release
        }
        r
    };
    let rep = RaceRunner::new(Arc::new(s), Arc::new(StartTogether), 5000, 5000).run(
        &requests(3),
        1,
        None,
    );
    let r = &rep.rounds[0];
    assert!(
        r.outcomes[0].order == 3,
        "the slow one arrived last: expected <3> but was <{}>",
        r.outcomes[0].order
    );
}

#[test]
fn the_release_spread_is_reported_for_last_byte_and_left_unmeasured_for_start_together() {
    let s = |_svc: &HttpService, req: &HttpMessage, opt: &Options| act(req, opt, "ok").unwrap();
    let last_byte = RaceRunner::new(Arc::new(s), Arc::new(LastByteRelease), 5000, 5000).run(
        &requests(2),
        1,
        None,
    );
    assert!(
        last_byte.rounds[0].spread_nanos >= 0,
        "expected last byte is measured"
    );
    let s = |_svc: &HttpService, req: &HttpMessage, opt: &Options| act(req, opt, "ok").unwrap();
    let start_together = RaceRunner::new(Arc::new(s), Arc::new(StartTogether), 5000, 5000).run(
        &requests(2),
        1,
        None,
    );
    assert!(
        start_together.rounds[0].spread_nanos == -1,
        "start together is not: expected <-1> but was <{}>",
        start_together.rounds[0].spread_nanos
    );
}

#[test]
fn a_request_the_strategy_cannot_serve_starts_together_with_the_rest_instead() {
    let with_writer = Arc::new(AtomicI32::new(0));
    let with_gate = Arc::new(AtomicI32::new(0));
    let sender_writer = Arc::clone(&with_writer);
    let sender_gate = Arc::clone(&with_gate);
    let s = move |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        if opt.writer.is_some() {
            sender_writer.fetch_add(1, Ordering::SeqCst);
        }
        if opt.gate.is_some() {
            sender_gate.fetch_add(1, Ordering::SeqCst);
        }
        act(req, opt, "ok").unwrap()
    };
    let mut rs = requests(3);
    rs[1].options.mode = HttpMode::Http2;
    let rep: RaceReport =
        RaceRunner::new(Arc::new(s), Arc::new(LastByteRelease), 5000, 5000).run(&rs, 1, None);
    assert!(
        with_writer.load(Ordering::SeqCst) == 2,
        "two got a last-byte writer: expected <2> but was <{}>",
        with_writer.load(Ordering::SeqCst)
    );
    assert!(
        with_gate.load(Ordering::SeqCst) == 1,
        "the HTTP/2 one got a start gate: expected <1> but was <{}>",
        with_gate.load(Ordering::SeqCst)
    );
    assert!(
        rep.rounds[0].outcomes.iter().all(Outcome::answered),
        "expected all answered"
    );
}

#[test]
fn cancel_ends_a_run_whose_requests_are_held_and_reports_it() {
    let s = |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        if req.path() == "/1" {
            thread::sleep(Duration::from_millis(10_000)); // never gets to the meeting
        }
        act(req, opt, "ok").unwrap()
    };
    let runner = Arc::new(RaceRunner::new(
        Arc::new(s),
        Arc::new(LastByteRelease),
        30_000,
        30_000,
    ));
    let stopper_runner = Arc::clone(&runner);
    let _stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        stopper_runner.cancel();
    });
    let t0 = Instant::now();
    let rep = runner.run(&requests(2), 5, None);
    let ms = t0.elapsed().as_millis() as i64;
    assert!(rep.cancelled, "expected reported as cancelled");
    assert!(rep.rounds.len() <= 1, "expected no later round began");
    assert!(
        ms < 8000,
        "expected it ended long before the limits ({} ms)",
        ms
    );
}

#[test]
fn a_sender_that_never_returns_is_given_up_on_at_the_limit() {
    let s = |_svc: &HttpService, _req: &HttpMessage, _opt: &Options| {
        let until = Instant::now() + Duration::from_nanos(20_000_000_000);
        while Instant::now() < until {
            thread::sleep(Duration::from_millis(50)); // ignores interrupts
        }
        answer("late")
    };
    let t0 = Instant::now();
    let rep =
        RaceRunner::new(Arc::new(s), Arc::new(StartTogether), 200, 300).run(&requests(2), 1, None);
    let r = &rep.rounds[0];
    let ms = t0.elapsed().as_millis() as i64;
    let error = r.outcomes[0].error.as_deref().unwrap_or("null");
    assert!(
        error == "no answer in time",
        "reported: expected <no answer in time> but was <{}>",
        error
    );
    assert!(
        ms < 5000,
        "expected after about the limit, not the sender's time ({} ms)",
        ms
    );
}

#[test]
fn a_batch_sender_that_takes_the_group_is_used_and_the_per_request_one_is_not() {
    let single = Arc::new(AtomicI32::new(0));
    let sender_single = Arc::clone(&single);
    let s = move |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        sender_single.fetch_add(1, Ordering::SeqCst);
        act(req, opt, "ok").unwrap()
    };
    let took = Arc::new(AtomicI32::new(0));
    struct TakesBatch {
        took: Arc<AtomicI32>,
    }
    impl BatchSender for TakesBatch {
        fn send(&self, number: i32, rs: &[RaceRequest], _answer_millis: i64) -> Option<Round> {
            self.took.store(rs.len() as i32, Ordering::SeqCst);
            let mut out = Vec::new();
            for i in 0..rs.len() {
                out.push(Outcome {
                    round: number,
                    index: i as i32,
                    label: rs[i].label.clone(),
                    result: Some(answer("ok")),
                    error: None,
                    order: i as i32 + 1,
                    millis: 1,
                });
            }
            Some(Round {
                number,
                outcomes: out,
                timed_out: false,
                spread_nanos: 0,
            })
        }
    }
    let b = TakesBatch {
        took: Arc::clone(&took),
    };
    let rep = RaceRunner::new_with_batch(
        Arc::new(s),
        Some(Arc::new(b)),
        Arc::new(LastByteRelease),
        5000,
        5000,
    )
    .run(&requests(3), 1, None);
    let r = &rep.rounds[0];
    assert!(
        took.load(Ordering::SeqCst) == 3,
        "the batch took all three: expected <3> but was <{}>",
        took.load(Ordering::SeqCst)
    );
    assert!(
        single.load(Ordering::SeqCst) == 0,
        "no request went on its own: expected <0> but was <{}>",
        single.load(Ordering::SeqCst)
    );
    assert!(
        r.outcomes.len() == 3,
        "three outcomes: expected <3> but was <{}>",
        r.outcomes.len()
    );
    assert!(
        r.spread_nanos == 0,
        "the batch measured no spread: expected <0> but was <{}>",
        r.spread_nanos
    );
}

#[test]
fn a_batch_that_declines_leaves_the_group_to_its_own_strategy_and_the_fallback_says_why() {
    let single = Arc::new(AtomicI32::new(0));
    let sender_single = Arc::clone(&single);
    let s = move |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        sender_single.fetch_add(1, Ordering::SeqCst);
        act(req, opt, "ok").unwrap()
    };
    struct Declines;
    impl BatchSender for Declines {
        fn send(&self, _number: i32, _rs: &[RaceRequest], _answer_millis: i64) -> Option<Round> {
            None
        }

        fn refusal(&self) -> String {
            "the server allows only 2 streams".to_string()
        }
    }
    let b = Declines;
    let mut rs = requests(2);
    for rq in &mut rs {
        rq.options.mode = HttpMode::Http2;
    }
    let rep = RaceRunner::new_with_batch(
        Arc::new(s),
        Some(Arc::new(b)),
        Arc::new(LastByteRelease),
        5000,
        5000,
    )
    .run(&rs, 1, None);
    let r = &rep.rounds[0];
    assert!(
        single.load(Ordering::SeqCst) == 2,
        "both went the ordinary way: expected <2> but was <{}>",
        single.load(Ordering::SeqCst)
    );
    for o in &r.outcomes {
        let matches = o.result.as_ref().is_some_and(|result| {
            result.note.contains("not a single packet") && result.note.contains("only 2 streams")
        });
        let note = o
            .result
            .as_ref()
            .map_or("none", |result| result.note.as_str());
        assert!(matches, "expected the note: {}", note);
    }
}

#[test]
fn a_mixed_group_uses_each_request_s_strategy_and_the_http_2_tabs_say_they_did_not_get_one_packet()
{
    let writers = Arc::new(AtomicI32::new(0));
    let gates = Arc::new(AtomicI32::new(0));
    let sender_writers = Arc::clone(&writers);
    let sender_gates = Arc::clone(&gates);
    let s = move |_svc: &HttpService, req: &HttpMessage, opt: &Options| {
        if opt.writer.is_some() {
            sender_writers.fetch_add(1, Ordering::SeqCst);
        }
        if opt.gate.is_some() {
            sender_gates.fetch_add(1, Ordering::SeqCst);
        }
        act(req, opt, "ok").unwrap()
    };
    struct Declines;
    impl BatchSender for Declines {
        fn send(&self, _number: i32, _rs: &[RaceRequest], _answer_millis: i64) -> Option<Round> {
            None
        }

        fn refusal(&self) -> String {
            "not every tab is set to HTTP/2".to_string()
        }
    }
    let b = Declines;
    let mut rs = requests(3);
    rs[2].options.mode = HttpMode::Http2;
    let rep = RaceRunner::new_with_batch(
        Arc::new(s),
        Some(Arc::new(b)),
        Arc::new(LastByteRelease),
        5000,
        5000,
    )
    .run(&rs, 1, None);
    let r = &rep.rounds[0];
    assert!(
        writers.load(Ordering::SeqCst) == 2,
        "the HTTP/1 tabs kept last-byte sync: expected <2> but was <{}>",
        writers.load(Ordering::SeqCst)
    );
    assert!(
        gates.load(Ordering::SeqCst) == 1,
        "the HTTP/2 tab started together: expected <1> but was <{}>",
        gates.load(Ordering::SeqCst)
    );
    let h2_result = r.outcomes[2].result.as_ref().unwrap();
    assert!(
        h2_result.note.contains("not a single packet") && h2_result.note.contains("not every tab"),
        "expected the HTTP/2 tab says why: {}",
        h2_result.note
    );
    assert!(
        r.outcomes[0].result.as_ref().unwrap().note.is_empty(),
        "expected the HTTP/1 tab makes no such claim"
    );
}

#[test]
fn cancel_reaches_a_batch_sender() {
    let cancelled = Arc::new(AtomicI32::new(0));
    struct CancelBatch {
        cancelled: Arc<AtomicI32>,
    }
    impl BatchSender for CancelBatch {
        fn send(&self, _number: i32, _rs: &[RaceRequest], _answer_millis: i64) -> Option<Round> {
            None
        }

        fn cancel(&self) {
            self.cancelled.fetch_add(1, Ordering::SeqCst);
        }
    }
    let b = CancelBatch {
        cancelled: Arc::clone(&cancelled),
    };
    let s = |_a: &HttpService, _c: &HttpMessage, _d: &Options| answer("");
    let runner = RaceRunner::new_with_batch(
        Arc::new(s),
        Some(Arc::new(b)),
        Arc::new(StartTogether),
        100,
        100,
    );
    runner.cancel();
    assert!(
        cancelled.load(Ordering::SeqCst) == 1,
        "told once: expected <1> but was <{}>",
        cancelled.load(Ordering::SeqCst)
    );
}

#[test]
fn too_many_requests_or_rounds_are_refused_before_anything_is_sent() {
    let calls = Arc::new(AtomicI32::new(0));
    let sender_calls = Arc::clone(&calls);
    let s = move |_a: &HttpService, _b: &HttpMessage, _c: &Options| {
        sender_calls.fetch_add(1, Ordering::SeqCst);
        answer("")
    };
    let runner = RaceRunner::new(Arc::new(s), Arc::new(StartTogether), 100, 100);
    let too_many = catch_unwind(AssertUnwindSafe(|| {
        runner.run(&requests(RaceRunner::MAX_REQUESTS + 1), 1, None);
    }))
    .is_err();
    let too_many_rounds = catch_unwind(AssertUnwindSafe(|| {
        runner.run(&requests(2), RaceRunner::MAX_ROUNDS + 1, None);
    }))
    .is_err();
    let none = catch_unwind(AssertUnwindSafe(|| {
        runner.run(&[], 1, None);
    }))
    .is_err();
    assert!(
        too_many && too_many_rounds && none,
        "expected all three refused"
    );
    assert!(
        calls.load(Ordering::SeqCst) == 0,
        "nothing was sent: expected <0> but was <{}>",
        calls.load(Ordering::SeqCst)
    );
}
