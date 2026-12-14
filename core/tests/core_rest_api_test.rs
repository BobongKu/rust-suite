use std::sync::{Arc, Mutex};

use rustsuite_core::core::rest_api::RestApi;
use rustsuite_core::core::scan_task::{ScanTask, State, Type};
use rustsuite_core::core::settings::Settings;
use rustsuite_core::core::suite_context::{ScanLauncher, SuiteContext};

// Note: Java's Harness runs sequentially; Rust tests run in parallel and Settings shares
// its process-wide test store, so every case that touches Settings takes this lock.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// Note: Drop preserves the Java tests' finally cleanup when an assertion unwinds.
struct Cleanup<'a> {
    settings: &'a Settings,
    keys: &'a [&'static str],
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        for key in self.keys {
            self.settings.remove(key);
        }
    }
}

#[test]
fn a_request_needs_an_enabled_key_unless_keys_are_switched_off() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let _cleanup = Cleanup {
        settings: &s,
        keys: &[RestApi::KEYS, RestApi::NO_KEY],
    };
    let good = RestApi::new_key();
    let disabled = RestApi::new_key();
    s.set(
        RestApi::KEYS,
        &format!(
            "true\tci\t2026-01-01\t{}\nfalse\told\t2025-01-01\t{}\n",
            RestApi::hash(&good),
            RestApi::hash(&disabled)
        ),
    );
    let api = ctx.rest_api();
    assert!(
        api.handle("GET", Some("/v0.1/"), "")[0].starts_with("401"),
        "no key"
    );
    assert!(
        api.handle("GET", Some("/not-the-key/v0.1/"), "")[0].starts_with("401"),
        "a wrong key"
    );
    assert!(
        api.handle("GET", Some(&format!("/{}/v0.1/", disabled)), "")[0].starts_with("401"),
        "a disabled key"
    );
    assert!(
        api.handle("GET", Some(&format!("/{}/v0.1/", good)), "")[0].starts_with("200"),
        "the key"
    );
    assert!(
        !s.get(RestApi::KEYS, "").contains(&good),
        "the key itself is not what is stored"
    );
    s.set(RestApi::NO_KEY, "true");
    assert!(
        api.handle("GET", Some("/v0.1/"), "")[0].starts_with("200"),
        "keys switched off"
    );
}

#[test]
fn a_scan_is_started_for_each_url_and_can_be_followed_by_its_task_id() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let _cleanup = Cleanup {
        settings: &s,
        keys: &[RestApi::NO_KEY],
    };
    s.set(RestApi::NO_KEY, "true");
    let api = ctx.rest_api();
    assert!(
        api.handle("POST", Some("/v0.1/scan"), "{\"urls\":[\"http://a.test/\"]}")[0]
            .starts_with("503"),
        "no scanner yet"
    );
    let launched = Arc::new(Mutex::new(Vec::new()));
    struct Launcher {
        launched: Arc<Mutex<Vec<String>>>,
    }
    impl ScanLauncher for Launcher {
        fn launch(&self, url: &str, audit: bool) {
            self.launched
                .lock()
                .unwrap()
                .push(format!("{} {}", url, audit));
        }
    }
    ctx.set_scan_launcher(Some(Arc::new(Launcher {
        launched: Arc::clone(&launched),
    })));
    assert!(
        api.handle("POST", Some("/v0.1/scan"), "{}")[0].starts_with("400"),
        "no URLs"
    );
    assert!(
        api.handle(
            "POST",
            Some("/v0.1/scan"),
            "{\"urls\":[\"file:///etc/passwd\"]}"
        )[0]
            .starts_with("400"),
        "only http and https are scanned"
    );
    assert!(
        launched.lock().unwrap().is_empty(),
        "and nothing was launched for the refused requests"
    );
    let made = api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\", \"https://b.test/x\"], \"audit\": false}",
    );
    assert!(
        made[0].starts_with("201") && made.len() == 3,
        "created, with a Location"
    );
    let seen = launched.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            "http://a.test/ false".to_string(),
            "https://b.test/x false".to_string()
        ],
        "launched {:?}",
        seen
    );
    let status = api.handle("GET", Some(&format!("/v0.1/scan/{}", made[2])), "");
    assert!(
        status[0].starts_with("200") && status[1].contains("\"scan_status\":\"initializing\""),
        "{}",
        status[1]
    );
    assert!(
        api.handle("GET", Some("/v0.1/scan/999"), "")[0].starts_with("404"),
        "an unknown task id"
    );
    assert!(
        api.handle("GET", Some("/v0.1/scan"), "")[0].starts_with("405"),
        "the wrong method"
    );
}

#[test]
fn a_scan_request_may_name_a_configuration_and_give_a_login() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let _cleanup = Cleanup {
        settings: &s,
        keys: &[RestApi::NO_KEY],
    };
    s.set(RestApi::NO_KEY, "true");
    let api = ctx.rest_api();
    let launched = Arc::new(Mutex::new(Vec::new()));
    struct Launcher {
        launched: Arc<Mutex<Vec<String>>>,
    }
    impl ScanLauncher for Launcher {
        fn launch(&self, url: &str, audit: bool) {
            self.launched
                .lock()
                .unwrap()
                .push(format!("{} {}", url, audit));
        }

        fn launch_with(
            &self,
            url: &str,
            audit: bool,
            configuration: Option<&str>,
            username: Option<&str>,
            password: Option<&str>,
        ) {
            self.launched.lock().unwrap().push(format!(
                "{} {} [{}] [{}] [{}]",
                url,
                audit,
                configuration.unwrap_or(""),
                username.unwrap_or(""),
                password.unwrap_or("")
            ));
        }
    }
    ctx.set_scan_launcher(Some(Arc::new(Launcher {
        launched: Arc::clone(&launched),
    })));
    let made = api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\"], \"scan_configurations\": [{\"name\": \"Deep\", \"type\": \"NamedConfiguration\"}], \"application_logins\": [{\"type\": \"UsernameAndPasswordLogin\", \"username\": \"alice\", \"password\": \"a\\\"b\\\\c\"}]}",
    );
    assert!(made[0].starts_with("201"), "{}", made[0]);
    let seen = launched.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["http://a.test/ true [Deep] [alice] [a\"b\\c]".to_string()],
        "launched {:?}",
        seen
    );
    launched.lock().unwrap().clear();
    api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\"], \"application_logins\": [{\"username\": \"u\", \"password\": \"p\"}]}",
    );
    let seen = launched.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["http://a.test/ true [] [u] [p]".to_string()],
        "a login alone: {:?}",
        seen
    );
    launched.lock().unwrap().clear();
    api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\"]}",
    );
    let seen = launched.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["http://a.test/ true".to_string()],
        "neither: the plain scan, {:?}",
        seen
    );
}

#[test]
fn a_closing_bracket_inside_a_username_or_a_password_does_not_end_the_login() {
    let logins = RestApi::section(
        Some("{\"urls\": [\"http://a.test/\"], \"application_logins\": [{\"username\": \"al]ice\", \"password\": \"pa]s\\\"]s\"}], \"x\": []}"),
        "application_logins",
    );
    assert_eq!(
        RestApi::field(Some(&logins), "username"),
        "al]ice",
        "the username whole"
    );
    assert_eq!(
        RestApi::field(Some(&logins), "password"),
        "pa]s\"]s",
        "the password whole, an escaped quote and all"
    );
    assert_eq!(
        RestApi::section(Some("{\"a\": [[1, 2], [3]], \"b\": [4]}"), "a"),
        "[1, 2], [3]",
        "an array within is passed over"
    );
    assert_eq!(
        RestApi::section(Some("{\"a\": [\"never closed]"), "a"),
        "",
        "a bracket in a value that never ends closes nothing"
    );
}

#[test]
fn a_scan_configuration_that_does_not_exist_is_refused_and_nothing_is_started() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let _cleanup = Cleanup {
        settings: &s,
        keys: &[RestApi::NO_KEY],
    };
    s.set(RestApi::NO_KEY, "true");
    let api = ctx.rest_api();
    let launched = Arc::new(Mutex::new(Vec::new()));
    struct Launcher {
        launched: Arc<Mutex<Vec<String>>>,
    }
    impl ScanLauncher for Launcher {
        fn launch(&self, url: &str, _audit: bool) {
            self.launched.lock().unwrap().push(url.to_string());
        }

        fn launch_with(
            &self,
            url: &str,
            _audit: bool,
            configuration: Option<&str>,
            _username: Option<&str>,
            _password: Option<&str>,
        ) {
            self.launched.lock().unwrap().push(format!(
                "{} [{}]",
                url,
                configuration.unwrap_or("")
            ));
        }

        fn knows(&self, configuration: &str) -> bool {
            configuration == "Deep"
        }
    }
    ctx.set_scan_launcher(Some(Arc::new(Launcher {
        launched: Arc::clone(&launched),
    })));
    let refused = api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\"], \"scan_configurations\": [{\"name\": \"Nope\"}]}",
    );
    assert!(refused[0].starts_with("400"), "{}", refused[0]);
    assert!(
        refused[1].contains("Nope"),
        "the answer names it: {}",
        refused[1]
    );
    assert!(
        launched.lock().unwrap().is_empty(),
        "nothing started: {:?}",
        launched.lock().unwrap()
    );
    let made = api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\"], \"scan_configurations\": [{\"name\": \"Deep\"}]}",
    );
    assert!(made[0].starts_with("201"), "{}", made[0]);
    let seen = launched.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["http://a.test/ [Deep]".to_string()],
        "one that exists is started: {:?}",
        seen
    );
}

#[test]
fn a_scan_request_with_very_long_values_is_read_not_choked_on() {
    // A client writes the body and may send a megabyte of it: reading it must not depend on its length.
    let long_name = "u".repeat(900_000);
    let quotes = "\\\"".repeat(100_000);
    assert_eq!(
        RestApi::field(
            Some(&format!("{{\"username\": \"{}\"}}", long_name)),
            "username"
        ),
        long_name,
        "a long value comes back whole"
    );
    assert_eq!(
        RestApi::field(
            Some(&format!("{{\"password\": \"{}\"}}", quotes)),
            "password"
        ),
        "\"".repeat(100_000),
        "escaped quotes by the thousand"
    );
    assert_eq!(
        RestApi::field(
            Some(&format!("{{\"username\": \"{}", long_name)),
            "username"
        ),
        "",
        "a value that never closes is no value"
    );
    assert_eq!(
        RestApi::field(
            Some("{\"username\": 5, \"other\": \"x\"}"),
            "username"
        ),
        "",
        "a value that is not a string is no value"
    );
    assert_eq!(
        RestApi::field(Some("{\"name\": 1, \"name\" : \"b\"}"), "name"),
        "b",
        "the first that is a string"
    );
    let inner = format!("{{\"name\": \"{}\"}}", long_name);
    assert_eq!(
        RestApi::section(
            Some(&format!(
                "{{\"scan_configurations\": [{}], \"x\": []}}",
                inner
            )),
            "scan_configurations"
        ),
        inner,
        "a long array comes back whole"
    );
    assert_eq!(
        RestApi::section(
            Some(&format!("{{\"scan_configurations\": [{}", inner)),
            "scan_configurations"
        ),
        "",
        "an array that never closes is none"
    );
    assert!(
        RestApi::section(None, "a").is_empty() && RestApi::field(None, "a").is_empty(),
        "nothing in, nothing out"
    );
}

#[test]
fn a_scan_that_could_not_start_is_reported_as_failed_with_the_reason() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let s = ctx.settings();
    let _cleanup = Cleanup {
        settings: &s,
        keys: &[RestApi::NO_KEY],
    };
    s.set(RestApi::NO_KEY, "true");
    let api = ctx.rest_api();
    struct Launcher;
    impl ScanLauncher for Launcher {
        fn launch(&self, _url: &str, _audit: bool) {}
    }
    ctx.set_scan_launcher(Some(Arc::new(Launcher)));
    let id = api.handle(
        "POST",
        Some("/v0.1/scan"),
        "{\"urls\": [\"http://a.test/\"]}",
    )[2]
        .clone();
    let task = Arc::new(ScanTask::new(
        Type::AUDIT,
        "Crawl and audit of a.test",
        "Fast",
    ));
    ctx.add_task(Arc::clone(&task));
    assert!(
        api.handle("GET", Some(&format!("/v0.1/scan/{}", id)), "")[1]
            .contains("\"scan_status\":\"running\""),
        "running while it runs"
    );
    task.set_state(State::FINISHED);
    let done = api.handle("GET", Some(&format!("/v0.1/scan/{}", id)), "")[1].clone();
    assert!(
        done.contains("\"scan_status\":\"succeeded\"") && !done.contains("\"message\""),
        "one that ran to its end succeeded: {}",
        done
    );
    task.set_failure("could not log in: the \"login\" was refused");
    let failed = api.handle("GET", Some(&format!("/v0.1/scan/{}", id)), "")[1].clone();
    assert!(
        failed.contains("\"scan_status\":\"failed\""),
        "one that could not start failed: {}",
        failed
    );
    assert!(
        failed.contains("\"message\":\"could not log in: the \\\"login\\\" was refused\""),
        "and says why: {}",
        failed
    );
}

#[test]
fn text_is_escaped_in_the_json_it_answers_with() {
    let escaped = RestApi::str(Some("a\"b\\c\nd\u{1}"));
    assert_eq!(escaped, "\"a\\\"b\\\\c\\nd\\u0001\"", "{}", escaped);
}
