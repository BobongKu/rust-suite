use rustsuite_core::core::http_client;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_mode::HttpMode;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::race::batch_sender::BatchSender;
use rustsuite_core::race::race_request::RaceRequest;
use rustsuite_core::race::single_packet_h2::SinglePacketH2;

fn svc() -> HttpService {
    HttpService::new("example.test".to_string(), 443, true)
}

fn requests(n: usize, mode: HttpMode) -> Vec<RaceRequest> {
    let mut out = Vec::new();
    for i in 0..n {
        let req = HttpMessage::new(
            format!("GET /r{} HTTP/1.1\r\nHost: example.test\r\n\r\n", i + 1).into_bytes(),
        );
        let mut opt = http_client::Options::default();
        opt.mode = mode;
        out.push(RaceRequest {
            label: format!("tab {}", i + 1),
            service: svc(),
            request: req,
            options: opt,
        });
    }
    out
}

#[test]
fn a_group_with_an_http_1_tab_is_declined_with_the_reason() {
    let sender = SinglePacketH2::new();
    let mut rs = requests(2, HttpMode::Http2);
    rs[1].options.mode = HttpMode::Http1;
    assert!(sender.send(1, &rs, 1000).is_none(), "declined: expected null");
    assert!(
        sender.refusal().contains("HTTP/2"),
        "expected the reason: {}",
        sender.refusal()
    );
}

#[test]
fn a_group_whose_tabs_target_different_servers_is_declined() {
    let sender = SinglePacketH2::new();
    let mut rs = requests(2, HttpMode::Http2);
    let request = rs[1].request.copy();
    let options = rs[1].options.clone();
    rs[1] = RaceRequest {
        label: "tab 2".to_string(),
        service: HttpService::new("other.test".to_string(), 443, true),
        request,
        options,
    };
    assert!(sender.send(1, &rs, 1000).is_none(), "declined: expected null");
    assert!(
        sender.refusal().contains("one server"),
        "expected the reason: {}",
        sender.refusal()
    );
}

#[test]
fn auto_is_declined_the_protocol_is_not_known_before_the_connection() {
    let sender = SinglePacketH2::new();
    assert!(
        sender.send(1, &requests(2, HttpMode::Auto), 1000).is_none(),
        "declined: expected null"
    );
    assert!(
        sender.refusal().contains("HTTP/2"),
        "expected the reason: {}",
        sender.refusal()
    );
}

#[test]
fn a_connect_or_a_request_with_no_target_is_declined() {
    let sender = SinglePacketH2::new();
    let mut connect = requests(1, HttpMode::Http2);
    let options = connect[0].options.clone();
    connect[0] = RaceRequest {
        label: "tab 1".to_string(),
        service: svc(),
        request: HttpMessage::new(
            b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
        ),
        options,
    };
    assert!(
        sender.send(1, &connect, 1000).is_none(),
        "CONNECT declined: expected null"
    );
    assert!(sender.refusal().contains("method"), "expected {}", sender.refusal());

    let mut no_target = requests(1, HttpMode::Http2);
    let options = no_target[0].options.clone();
    no_target[0] = RaceRequest {
        label: "tab 1".to_string(),
        service: svc(),
        request: HttpMessage::new(b"GET  HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec()),
        options,
    };
    assert!(
        sender.send(1, &no_target, 1000).is_none(),
        "no target declined: expected null"
    );
    assert!(sender.refusal().contains("path"), "expected {}", sender.refusal());
}

#[test]
fn a_cancel_before_the_send_starts_sends_nothing_and_is_reported() {
    let sender = SinglePacketH2::new();
    sender.cancel();
    let round = sender.send(1, &requests(2, HttpMode::Http2), 1000);
    assert!(round.is_some(), "a round: expected a value but was null");
    for outcome in round.unwrap().outcomes {
        assert!(
            outcome.error.as_deref() == Some("cancelled"),
            "each tab says it was cancelled: expected <cancelled> but was <{}>",
            outcome.error.as_deref().unwrap_or("null")
        );
    }
}

#[test]
fn the_settle_is_the_reference_s_100_ms() {
    assert_eq!(
        SinglePacketH2::SETTLE_MILLIS,
        100,
        "as the reference waits: expected <100> but was <{}>",
        SinglePacketH2::SETTLE_MILLIS
    );
}
