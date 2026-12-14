//! Tests the Organizer store and that its items survive the object-stream round
//! trip the project save/restore relies on.

use std::sync::Arc;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::organizer::organizer_item::OrganizerItem;
use rustsuite_core::organizer::organizer_store::OrganizerStore;

#[test]
fn items_can_be_added_restored_and_cleared() {
    let store = OrganizerStore::new();
    let mut it = OrganizerItem::new_with_service_request_response_caption_tool(
        Some(HttpService::new("x.example".to_string(), 443, true)),
        Some(HttpMessage::new(bytes(Some(
            "GET /a HTTP/1.1\r\nHost: x.example\r\n\r\n",
        )))),
        None,
        Some("login request".to_string()),
        Some("proxy".to_string()),
    );
    it.status = Some("in progress".to_string());
    it.notes = "check the token".to_string();
    let it = Arc::new(it);
    store.add(&it);
    assert_eq!(store.all().len(), 1, "one item");
    store.clear();
    assert_eq!(store.all().len(), 0, "cleared");
    store.restore(Some(&[Arc::clone(&it)]));
    assert_eq!(store.all().len(), 1, "restored");
}

#[test]
fn items_survive_serialization_with_their_status_notes_and_messages() {
    let mut it = OrganizerItem::new_with_service_request_response_caption_tool(
        Some(HttpService::new("app.example".to_string(), 80, false)),
        Some(HttpMessage::new(bytes(Some(
            "POST /x HTTP/1.1\r\nHost: app.example\r\n\r\nbody",
        )))),
        Some(HttpMessage::new(bytes(Some(
            "HTTP/1.1 200 OK\r\n\r\nok",
        )))),
        Some("cap".to_string()),
        Some("repeater".to_string()),
    );
    it.status = Some("done".to_string());
    it.notes = "verified".to_string();
    let list = vec![it];

    // Note: Java's ObjectOutputStream / ObjectInputStream byte round-trip is replaced by
    // serde_json bytes, per AGENTS.md.
    let encoded = serde_json::to_vec(&list).expect("serialize organizer items");
    let back: Vec<OrganizerItem> =
        serde_json::from_slice(&encoded).expect("deserialize organizer items");

    assert_eq!(back.len(), 1, "one item back");
    let r = &back[0];
    assert_eq!(r.status.as_deref(), Some("done"), "status survived");
    assert_eq!(r.notes, "verified", "notes survived");
    assert_eq!(r.host(), "app.example", "service survived");
    assert!(
        r.request.as_ref().is_some_and(|req| req.method() == "POST"),
        "request survived"
    );
    assert!(
        r.response
            .as_ref()
            .is_some_and(|resp| resp.status_code() == 200),
        "response survived"
    );
}
