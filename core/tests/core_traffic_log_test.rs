use std::fs;
use std::sync::Arc;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::traffic_log::TrafficLog;

fn read(path: &std::path::Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn each_box_logs_its_own_tool_and_kind_and_all_tools_logs_everything() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let dir = std::env::temp_dir().join(format!("ot-log-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let proxy_req = dir.join("proxy-req.log");
    let all_resp = dir.join("all-resp.log");
    let off = dir.join("off.log");
    let _ = fs::remove_file(&proxy_req);
    let _ = fs::remove_file(&all_resp);
    let _ = fs::remove_file(&off);

    let s = Arc::new(Settings::new());
    s.set(&TrafficLog::key("proxy", false), "true");
    s.set(
        &TrafficLog::file_key("proxy", false),
        proxy_req.to_str().unwrap(),
    );
    s.set(&TrafficLog::key("all-tools", true), "true");
    s.set(
        &TrafficLog::file_key("all-tools", true),
        all_resp.to_str().unwrap(),
    );
    s.set(
        &TrafficLog::file_key("repeater", false),
        off.to_str().unwrap(),
    );
    let log = TrafficLog::new(Arc::clone(&s));

    let svc = HttpService::new("example.test".to_string(), 443, true);
    let via_proxy = LogEntry::new(
        "proxy".to_string(),
        HttpService::new("example.test".to_string(), 443, true),
        Some(HttpMessage::new(bytes(Some(
            "GET /p HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )))),
    );
    log.entry_added(&via_proxy);
    via_proxy.set_response(Some(HttpMessage::new(bytes(Some(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\npp",
    )))));
    log.entry_updated(&via_proxy);
    log.entry_updated(&via_proxy);
    let via_repeater = LogEntry::new(
        "repeater".to_string(),
        svc,
        Some(HttpMessage::new(bytes(Some(
            "GET /r HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )))),
    );
    via_repeater.set_response(Some(HttpMessage::new(bytes(Some(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    )))));
    log.entry_added(&via_repeater);
    log.flush();

    let pr = read(&proxy_req);
    let ar = read(&all_resp);
    assert!(
        pr.contains("GET /p HTTP/1.1") && pr.contains("https://example.test"),
        "the proxy request and its target are logged"
    );
    assert!(
        !pr.contains("GET /r") && !pr.contains("200 OK"),
        "and nothing else is in that file"
    );
    assert!(
        ar.contains("200 OK") && ar.contains("404 Not Found"),
        "All tools has both responses"
    );
    assert_eq!(
        ar.matches("200 OK").count(),
        1,
        "each once"
    );
    assert!(!off.exists(), "a box that is not ticked writes no file");
}
