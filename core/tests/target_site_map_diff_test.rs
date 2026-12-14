use std::sync::Arc;

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::target::site_map::SiteMap;
use rustsuite_core::target::site_map_diff::{Options, SiteMapDiff, State};

fn item(method: &str, path: &str, status: i32, body: &str) -> Arc<LogEntry> {
    let s = HttpService::parse("http://app.example/").unwrap();
    let request = format!("{} {} HTTP/1.1\r\nHost: app.example\r\n\r\n", method, path);
    let e = Arc::new(LogEntry::new(
        "proxy".to_string(),
        s,
        Some(HttpMessage::new(bytes(Some(&request)))),
    ));
    let response = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    e.set_response(Some(HttpMessage::new(bytes(Some(&response)))));
    e
}

#[test]
fn items_are_the_same_modified_deleted_or_added() {
    let one = vec![
        item("GET", "/", 200, "home"),
        item("GET", "/admin", 200, "panel"),
        item("GET", "/old", 200, "x"),
    ];
    let two = vec![
        item("GET", "/", 200, "home"),
        item("GET", "/admin", 403, "no"),
        item("GET", "/new", 200, "y"),
    ];
    let n = SiteMapDiff::counts(&SiteMapDiff::compare(&one, &two, &Options::default()));
    assert!(
        n[State::SAME.ordinal()] == 1,
        "the home page did not change"
    );
    assert!(
        n[State::MODIFIED.ordinal()] == 1,
        "the admin page answers differently"
    );
    assert!(n[State::DELETED.ordinal()] == 1, "only in the first map");
    assert!(n[State::ADDED.ordinal()] == 1, "only in the second map");
}

#[test]
fn the_choices_decide_what_matches_and_what_differs() {
    let mut o = Options::default();
    let one = vec![item("GET", "/p?id=1", 200, "a  b")];
    let two = vec![item("GET", "/p?id=2", 200, "a b")];
    assert!(
        SiteMapDiff::counts(&SiteMapDiff::compare(&one, &two, &o))[State::SAME.ordinal()] == 0,
        "the query is part of the match"
    );
    o.match_query = false;
    assert!(
        SiteMapDiff::counts(&SiteMapDiff::compare(&one, &two, &o))[State::SAME.ordinal()] == 1,
        "matched on the path; white space ignored"
    );
    o.ignore_whitespace = false;
    assert!(
        SiteMapDiff::counts(&SiteMapDiff::compare(&one, &two, &o))[State::MODIFIED.ordinal()] == 1,
        "white space now counts"
    );
}

#[test]
fn deleting_a_folder_takes_its_items_and_leaves_the_rest() {
    let m = SiteMap::new();
    m.add(item("GET", "/", 200, "h"));
    m.add(item("GET", "/a/one", 200, "1"));
    m.add(item("GET", "/a/two", 200, "2"));
    m.add(item("GET", "/b", 200, "b"));
    let root = m.root();
    let host = root.lock().unwrap().children[0].1.clone();
    assert!(
        host.lock().unwrap().entries().len() == 4,
        "four items to begin with"
    );
    let a = host
        .lock()
        .unwrap()
        .children
        .iter()
        .find(|(k, _)| k == "a")
        .map(|(_, n)| n.clone());
    assert!(m.remove(a.as_ref()), "the folder was in the map");
    assert!(
        host.lock().unwrap().entries().len() == 2,
        "the two under the folder are gone"
    );
    let neighbour_stays = {
        let host = host.lock().unwrap();
        !host.children.iter().any(|(k, _)| k == "a") && host.children.iter().any(|(k, _)| k == "b")
    };
    assert!(neighbour_stays, "its neighbour stays");
    assert!(
        m.remove(Some(&host)) && root.lock().unwrap().children.is_empty(),
        "a host goes whole"
    );
    let old = item("GET", "/gone", 200, "g");
    old.set_off_site_map(true);
    m.add(old);
    assert!(
        root.lock().unwrap().children.is_empty(),
        "an item the user deleted stays out when the project is read again"
    );
    m.add(item("GET", "/gone", 200, "g"));
    assert!(
        root.lock().unwrap().children.len() == 1,
        "the same address requested afresh is a new item and returns"
    );
}
