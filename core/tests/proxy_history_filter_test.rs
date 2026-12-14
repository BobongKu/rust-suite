//! The history and site map filter: its defaults, its toggles and the bar's wording.

use std::sync::{Arc, LazyLock};

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::scope::Scope;
use rustsuite_core::proxy::history_filter::HistoryFilter;

static SVC: LazyLock<HttpService> =
    LazyLock::new(|| HttpService::new("example.com".to_string(), 443, true));

// Note: Java shares SVC by reference; LogEntry owns its HttpService in Rust, so each entry
// receives a field-for-field copy while the scope test can still use the one static service.
fn service() -> HttpService {
    HttpService::new(SVC.host().to_string(), SVC.port(), SVC.secure())
}

fn entry(path: &str, status: i32, r#type: &str) -> LogEntry {
    let e = LogEntry::new(
        "proxy".to_string(),
        service(),
        Some(HttpMessage::new(bytes::bytes(Some(&format!(
            "GET {} HTTP/1.1\r\nHost: example.com\r\n\r\n",
            path
        ))))),
    );
    if status > 0 {
        e.set_response(Some(HttpMessage::new(bytes::bytes(Some(&format!(
            "HTTP/1.1 {} X\r\nContent-Type: {}\r\n\r\n<p>",
            status, r#type
        ))))));
    }
    e
}

#[test]
fn script_mode_the_script_decides_and_the_quick_search_still_applies() {
    let mut f = HistoryFilter::new();
    f.script_mode = true;
    // Note: Java method names use their Rhai snake_case bindings; this body is otherwise the
    // original script, including its return expression and operators.
    f.script = Some(
        "return requestResponse.has_response() && requestResponse.response().status_code() == 200;"
            .to_string(),
    );
    assert!(f.apply_script(), "the script compiles");
    assert!(f.test(&entry("/ok", 200, "text/html")), "200 shown");
    assert!(!f.test(&entry("/gone", 404, "text/html")), "404 hidden");
    assert!(!f.test(&entry("/none", 0, "")), "no response hidden");
    assert_eq!(f.summary(), "Script mode", "bar text");
    f.url_search = Some("zzz".to_string());
    assert!(
        !f.test(&entry("/ok", 200, "text/html")),
        "the quick search still narrows"
    );
    let mut thrower = HistoryFilter::new();
    thrower.script_mode = true;
    // Note: Rhai throws a value directly; there is no Java exception constructor.
    thrower.script = Some("throw \"IllegalStateException\";".to_string());
    thrower.apply_script();
    assert!(
        !thrower.test(&entry("/ok", 200, "text/html")),
        "a script that throws hides the item"
    );
}

#[test]
fn convert_to_script_keeps_the_same_items_as_the_settings() {
    let mut settings = [
        HistoryFilter::proxy_defaults(),
        HistoryFilter::site_map_defaults(),
        HistoryFilter::new(),
    ];
    settings[2].search_term = Some("Secret".to_string());
    settings[2].search_negative = true;
    settings[2].hide_without_responses = true;
    settings[2].ext_show_only_on = true;
    let items = [
        entry("/app.js", 200, "application/javascript"),
        entry("/api/items", 200, "application/json"),
        entry("/missing", 404, "text/html"),
        entry("/style.css", 200, "text/css"),
        entry("/x.png", 200, "image/png"),
        entry("/index.php", 200, "text/html"),
        entry("/err", 500, "text/plain"),
        entry("/none", 0, ""),
        entry("/a.aspx?secret=1", 302, "text/html"),
    ];
    for f in &settings {
        let mut script = f.copy();
        script.script_mode = true;
        // Note: to_script emits Rhai rather than Java, as ScriptCompiler's engine requires.
        script.script = Some(f.to_script());
        assert!(
            script.apply_script(),
            "the converted script compiles:\n{}",
            script.script.as_deref().unwrap()
        );
        for e in &items {
            assert_eq!(
                script.test(e),
                f.test(e),
                "{} under:\n{}",
                e.url(),
                script.script.as_deref().unwrap()
            );
        }
    }
}

#[test]
fn the_site_map_starts_the_way_the_reference_does() {
    let f = HistoryFilter::site_map_defaults();
    assert_eq!(
        f.summary(),
        "Hiding not found items; hiding CSS, image and general binary content; hiding 4xx responses; hiding empty folders",
        "bar text"
    );
    assert!(!f.test(&entry("/missing", 404, "text/html")), "404 hidden");
    assert!(!f.test(&entry("/style.css", 200, "text/css")), "CSS hidden");
    assert!(
        !f.test(&entry("/forbidden", 403, "text/html")),
        "4xx hidden"
    );
    assert!(f.test(&entry("/", 200, "text/html")), "a page shows");
}

#[test]
fn the_proxy_history_starts_the_way_the_reference_does() {
    let f = HistoryFilter::proxy_defaults();
    assert_eq!(
        f.summary(),
        "Hiding CSS and image content; hiding specific extensions",
        "bar text"
    );
    assert!(
        !f.test(&entry("/app.js", 200, "text/html")),
        "js extension hidden"
    );
    assert!(
        f.test(&entry("/api/items", 200, "application/json")),
        "JSON shows"
    );
    assert!(
        f.test(&entry("/missing", 404, "text/html")),
        "404 shows in the history"
    );
}

#[test]
fn scope_annotations_and_the_clear_text() {
    let mut f = HistoryFilter::new();
    assert_eq!(f.summary(), "Showing all items", "nothing active");
    assert!(f.is_everything(), "everything");
    f.in_scope_only = true;
    f.hide_not_found = true;
    f.scope = Some(Arc::new(Scope::new()));
    assert_eq!(
        f.summary(),
        "Hiding out of scope and not found items",
        "joined wording"
    );
    assert!(
        !f.test(&entry("/", 200, "text/html")),
        "out of scope hidden"
    );
    f.scope.as_ref().unwrap().include_url(&SVC, Some("/"), true);
    assert!(f.test(&entry("/", 200, "text/html")), "in scope shows");
    f.show_all();
    f.notes_only = true;
    let noted = entry("/n", 200, "text/html");
    noted.set_notes(Some("look here".to_string()));
    assert!(f.test(&noted), "noted item shows");
    assert!(!f.test(&entry("/", 200, "text/html")), "unnoted hidden");
    f.show_all();
    f.highlighted_only = true;
    noted.set_highlight(Some("red".to_string()));
    assert!(f.test(&noted), "highlighted shows");
    assert!(!f.test(&entry("/", 200, "text/html")), "plain hidden");
}

#[test]
fn extension_lists_only_apply_when_switched_on() {
    let mut f = HistoryFilter::new();
    f.ext_show_only = "php".to_string();
    assert!(f.test(&entry("/a.html", 200, "text/html")), "list off");
    f.ext_show_only_on = true;
    assert!(!f.test(&entry("/a.html", 200, "text/html")), "list on");
    assert!(
        f.test(&entry("/a.php", 200, "text/html")),
        "listed extension shows"
    );
}

#[test]
fn a_copy_carries_every_setting() {
    let mut f = HistoryFilter::site_map_defaults();
    f.search_term = Some("token".to_string());
    f.search_regex = true;
    let c = f.copy();
    assert_eq!(c.summary(), f.summary(), "same summary");
    assert_eq!(c.search_term.as_deref(), Some("token"), "search term");
    assert!(c.search_regex, "regex flag");
}

#[test]
fn a_regex_search_that_recurses_too_deep_hides_the_item_instead_of_throwing() {
    // (.|\n)* recurses once per character in java.util.regex, so a big
    // response overflows the stack. The filter runs on the event thread.
    // Note: regex/fancy_regex provide the same no-match result without a JVM stack overflow.
    let big = LogEntry::new(
        "proxy".to_string(),
        service(),
        Some(HttpMessage::new(bytes::bytes(Some(
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )))),
    );
    big.set_response(Some(HttpMessage::new(bytes::bytes(Some(&format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{}",
        "a".repeat(200_000)
    ))))));
    let mut f = HistoryFilter::new();
    f.search_term = Some("(.|\\n)*z".to_string());
    f.search_regex = true;
    assert!(!f.test(&big), "no match, no throw");
}
