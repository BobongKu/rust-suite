use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_client::Result as HttpClientResult;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::race::outcome::Outcome;
use rustsuite_core::race::race_analysis::groups;
use rustsuite_core::race::round::Round;
use rustsuite_core::race::signature::{status_length_body, Signature};

fn outcome(i: i32, status: i32, body: &str) -> Outcome {
    let mut r = HttpClientResult::new();
    r.response = Some(HttpMessage::new(bytes(Some(&format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\n\r\n{}",
        status,
        body.encode_utf16().count(),
        body
    )))));
    Outcome {
        round: 1,
        index: i,
        label: format!("tab {}", i + 1),
        result: Some(r),
        error: None,
        order: i + 1,
        millis: 5,
    }
}

fn failure(i: i32, why: &str) -> Outcome {
    Outcome {
        round: 1,
        index: i,
        label: format!("tab {}", i + 1),
        result: None,
        error: Some(why.to_string()),
        order: 0,
        millis: 0,
    }
}

#[test]
fn identical_answers_form_one_group_the_largest_first() {
    let os = vec![
        outcome(0, 409, "no"),
        outcome(1, 200, "yes"),
        outcome(2, 200, "yes"),
        outcome(3, 200, "yes"),
    ];
    let round = Round {
        number: 1,
        outcomes: os,
        timed_out: false,
        spread_nanos: 1000,
    };
    let g = groups(&round, status_length_body().as_ref());
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        g.len() == 2,
        "two kinds of answer: expected <2> but was <{}>",
        g.len()
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        g[0].count() == 3,
        "three the same: expected <3> but was <{}>",
        g[0].count()
    );
    let expected = format!(
        "200, {} bytes",
        round.outcomes[1]
            .result
            .as_ref()
            .unwrap()
            .response
            .as_ref()
            .unwrap()
            .length()
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        g[0].label == expected,
        "named by status and length: expected <{}> but was <{}>",
        expected,
        g[0].label
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        g[1].count() == 1,
        "one different: expected <1> but was <{}>",
        g[1].count()
    );
}

#[test]
fn the_same_status_and_length_with_a_different_body_is_a_different_answer() {
    let os = vec![outcome(0, 200, "aaa"), outcome(1, 200, "bbb")];
    let actual = groups(
        &Round {
            number: 1,
            outcomes: os,
            timed_out: false,
            spread_nanos: 0,
        },
        status_length_body().as_ref(),
    )
    .len();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == 2,
        "told apart by body: expected <2> but was <{}>",
        actual
    );
}

#[test]
fn failures_group_by_their_message_and_a_custom_signature_is_used() {
    let os = vec![
        failure(0, "timeout"),
        failure(1, "timeout"),
        failure(2, "failed to connect"),
        outcome(3, 200, "x"),
    ];
    let round = Round {
        number: 1,
        outcomes: os,
        timed_out: false,
        spread_nanos: -1,
    };
    let g = groups(&round, status_length_body().as_ref());
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        g.len() == 3,
        "timeouts together, the refusal and the answer apart: expected <3> but was <{}>",
        g.len()
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        g[0].label == "timeout",
        "named by the error: expected <timeout> but was <{}>",
        g[0].label
    );
    struct ByStatus;

    impl Signature for ByStatus {
        fn key(&self, r: Option<&HttpClientResult>) -> String {
            match r {
                Some(r) if r.ok() => r.response.as_ref().unwrap().status_code().to_string(),
                _ => "none".to_string(),
            }
        }

        fn label(&self, r: Option<&HttpClientResult>) -> String {
            self.key(r)
        }
    }

    let by_status = ByStatus;
    let actual = groups(&round, &by_status).len();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == 2,
        "the custom rule groups differently: expected <2> but was <{}>",
        actual
    );
}
