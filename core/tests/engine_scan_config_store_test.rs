use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustsuite_core::engine::scan_config::{
    Options, ScanConfig, Skip, INJECT_COOKIE, INJECT_QUERY, RPC_JSON,
};
use rustsuite_core::engine::scan_config_store::ScanConfigStore;

/// Saved scan configurations round-trip through the library exactly, and names
/// are safe to use as file names. Runs against a throwaway home directory.

// Note: Java's Harness runs the cases in order on one thread and System.setProperty is
// process-global; Rust runs tests in parallel, so this mutex serialises the HOME changes.
static HOME_LOCK: Mutex<()> = Mutex::new(());

// Note: System.setProperty("user.home", ...) has no std equivalent; HOME is the same
// directory (see ScanConfigStore::dir), restored and the temporary home deleted on drop like the
// finally block.
struct Home {
    prev: Option<std::ffi::OsString>,
    dir: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        match &self.prev {
            Some(prev) => std::env::set_var("HOME", prev),
            None => std::env::remove_var("HOME"),
        }
        // Note: Java's finally walks the tree in reverse order; remove_dir_all is the std form
        // of the same best-effort cleanup, with its errors swallowed like the catches.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// Note: Files.createTempDirectory("opensuite-configs") has no std equivalent; the same prefix
// is used under the process temporary directory with a unique suffix.
fn temp_dir() -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "opensuite-configs-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ));
    fs::create_dir(&p).unwrap();
    p
}

fn with_temp_home<F: FnOnce(&Path)>(body: F) {
    let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = std::env::var_os("HOME");
    let dir = temp_dir();
    std::env::set_var("HOME", &dir);
    let home = Home { prev, dir };
    body(&home.dir);
}

// Note: Java's save/load helpers wrap java.io.IOException in RuntimeException because the
// harness takes a plain Runnable; the test fails with a panic instead.
fn save(name: &str, c: &ScanConfig) {
    ScanConfigStore::save(name, c).unwrap();
}

fn load(name: &str) -> ScanConfig {
    ScanConfigStore::load(name).unwrap()
}

// Note: Java's Expect.equal prints its arguments with String.valueOf, which for these records
// is the generated toString; these render the same component list for the failure message.
fn render_options(o: &Options) -> String {
    format!(
        "Options[robots={}, sitemap={}, hiddenLinks={}, clickAll={}, userAgent={}, \
         crawlTimeoutSecs={}, auditTimeoutSecs={}, maxLocations={}, maxRequests={}, skips={}, \
         graphqlCommon={}, sitemapMax={}, apiDefinitions={}, wsdl={}, graphql={}]",
        o.robots,
        o.sitemap,
        o.hidden_links,
        o.click_all,
        o.user_agent,
        o.crawl_timeout_secs,
        o.audit_timeout_secs,
        o.max_locations,
        o.max_requests,
        render_skips(&o.skips),
        o.graphql_common,
        o.sitemap_max,
        o.api_definitions,
        o.wsdl,
        o.graphql
    )
}

// Note: java.util.List.toString prints "null" for a null list and "[a, b]" otherwise.
fn render_skips(skips: &Option<Vec<Skip>>) -> String {
    match skips {
        None => "null".to_string(),
        Some(list) => format!(
            "[{}]",
            list.iter()
                .map(render_skip)
                .collect::<Vec<String>>()
                .join(", ")
        ),
    }
}

fn render_skip(s: &Skip) -> String {
    format!(
        "Skip[parameter={}, matchType={}, expression={}, allTests={}]",
        render_optional(&s.parameter),
        render_optional(&s.match_type),
        render_optional(&s.expression),
        s.all_tests
    )
}

// Note: String.valueOf renders a null component as "null".
fn render_optional(s: &Option<String>) -> String {
    match s {
        Some(v) => v.clone(),
        None => "null".to_string(),
    }
}

#[test]
fn the_options_of_a_custom_configuration_are_saved_with_it() {
    with_temp_home(|_home| {
        // Note: Java's immutable record is built once and compared after use; Rust's Options
        // has no Clone, so this closure builds the same literal twice.
        let options = || {
            Options::new(
                false,
                true,
                false,
                true,
                Some("Probe/1.0 (test)".to_string()),
                0,
                45,
                1500,
                20000,
                Some(vec![
                    Skip {
                        parameter: Some("Cookie".to_string()),
                        match_type: Some("Is".to_string()),
                        expression: Some("asp.net_sessionid".to_string()),
                        all_tests: false,
                    },
                    Skip {
                        parameter: Some("XML attribute".to_string()),
                        match_type: Some("Matches regex".to_string()),
                        expression: Some("xmlns.*".to_string()),
                        all_tests: true,
                    },
                ]),
                true,
                250,
                false,
                true,
                false,
            )
        };
        save(
            "With options",
            &ScanConfig::preset(Some("Fast")).with(Some(options())),
        );
        let back = load("With options").more;
        let expected = options();
        assert!(
            back == expected,
            "every option, and both lists of parameters: expected <{}> but was <{}>",
            render_options(&expected),
            render_options(&back)
        );
        save("Plain", &ScanConfig::preset(Some("Fast")));
        let plain = load("Plain").more;
        let default_options = Options::default_options();
        assert!(
            plain == default_options,
            "a configuration without them keeps the engine's own: expected <{}> but was <{}>",
            render_options(&default_options),
            render_options(&plain)
        );
    });
}

#[test]
fn a_saved_configuration_loads_back_with_every_value_intact() {
    with_temp_home(|_home| {
        let c = ScanConfig::new(
            "mine".to_string(),
            7,
            15,
            false,
            true,
            20,
            4,
            300,
            "HIGH".to_string(),
            "LOW".to_string(),
            INJECT_QUERY | INJECT_COOKIE,
            RPC_JSON,
            250,
            90,
        );
        save("Night run", &c);
        let back = load("Night run");
        assert!(
            back.name == "Night run",
            "name is the library name: expected <Night run> but was <{}>",
            back.name
        );
        assert!(
            back.crawl_depth == 7,
            "crawl depth: expected <7> but was <{}>",
            back.crawl_depth
        );
        assert!(
            back.crawl_duration_min == 15,
            "crawl duration: expected <15> but was <{}>",
            back.crawl_duration_min
        );
        assert!(!back.submit_forms, "expected submit forms off");
        assert!(back.ajax_spider, "expected ajax on");
        assert!(
            back.ajax_max_duration_min == 20,
            "ajax duration: expected <20> but was <{}>",
            back.ajax_max_duration_min
        );
        assert!(
            back.ajax_max_depth == 4,
            "ajax depth: expected <4> but was <{}>",
            back.ajax_max_depth
        );
        assert!(
            back.ajax_max_states == 300,
            "ajax states: expected <300> but was <{}>",
            back.ajax_max_states
        );
        assert!(
            back.attack_strength == "HIGH",
            "strength: expected <HIGH> but was <{}>",
            back.attack_strength
        );
        assert!(
            back.alert_threshold == "LOW",
            "threshold: expected <LOW> but was <{}>",
            back.alert_threshold
        );
        assert!(
            back.injectable_mask == (INJECT_QUERY | INJECT_COOKIE),
            "injection: expected <{}> but was <{}>",
            INJECT_QUERY | INJECT_COOKIE,
            back.injectable_mask
        );
        assert!(
            back.rpc_mask == RPC_JSON,
            "body types: expected <{}> but was <{}>",
            RPC_JSON,
            back.rpc_mask
        );
        assert!(
            back.delay_ms == 250,
            "delay: expected <250> but was <{}>",
            back.delay_ms
        );
        assert!(
            back.scan_duration_min == 90,
            "scan duration: expected <90> but was <{}>",
            back.scan_duration_min
        );
    });
}

#[test]
fn names_list_sorted_exist_and_delete() {
    with_temp_home(|_home| {
        save("beta", &ScanConfig::preset(Some("Fast")));
        save("alpha", &ScanConfig::preset(Some("Deep")));
        let names = ScanConfigStore::names();
        let alpha = names.iter().position(|n| n == "alpha").map_or(-1, |i| i as i32);
        let beta = names.iter().position(|n| n == "beta").map_or(-1, |i| i as i32);
        assert!(alpha < beta, "expected sorted by name");
        assert!(ScanConfigStore::exists("alpha"), "expected exists");
        assert!(ScanConfigStore::delete("alpha"), "expected deleted");
        assert!(!ScanConfigStore::exists("alpha"), "expected gone");
    });
}

#[test]
fn a_name_with_path_characters_cannot_escape_the_library_directory() {
    with_temp_home(|home| {
        save("../escape/me", &ScanConfig::preset(Some("Fast")));
        assert!(
            !home.join("escape").exists(),
            "expected nothing written outside the library"
        );
        assert!(
            ScanConfigStore::exists("../escape/me"),
            "expected still retrievable under its own name"
        );
    });
}

#[test]
fn a_damaged_configuration_file_is_refused_with_an_ioexception_which_the_wizard_reports() {
    with_temp_home(|home| {
        // A broken backslash-u escape makes Properties.load throw IllegalArgumentException,
        // which the New scan wizard's catch (IOException only) let through to the event thread.
        let dir = home.join(".opensuite").join("scan-configs");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Damaged.properties"), "name=x\\u00zz\n").unwrap();
        // Note: Java catches Throwable and checks instanceof IOException; every failure this
        // store reports is an io::Error, so is_err() is that check and Display is the Throwable's
        // toString message.
        let thrown = ScanConfigStore::load("Damaged");
        let got = match &thrown {
            Ok(_) => "null".to_string(),
            Err(e) => e.to_string(),
        };
        assert!(thrown.is_err(), "expected an IOException, got {}", got);
    });
}

#[test]
fn a_damaged_count_of_skipped_parameters_does_not_keep_the_loader_busy() {
    with_temp_home(|home| {
        // The count is read from the file; two billion of them was a loop of
        // two billion lookups on the event thread, with the window frozen.
        let dir = home.join(".opensuite").join("scan-configs");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Huge count.properties"),
            "skips=2147483647\nskip.0=false\\tCookie\\tIs\\tsid\n",
        )
        .unwrap();
        // Note: Java's daemon thread plus join(5_000) is a thread that reports back over a
        // channel, waited on with the same five-second limit.
        let (tx, rx) = mpsc::channel();
        let t = std::thread::spawn(move || {
            let _ = tx.send(load("Huge count"));
        });
        let back = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(back) => back,
            Err(_) => panic!("expected the configuration loaded within five seconds"),
        };
        t.join().unwrap();
        let expected = Some(vec![Skip {
            parameter: Some("Cookie".to_string()),
            match_type: Some("Is".to_string()),
            expression: Some("sid".to_string()),
            all_tests: false,
        }]);
        let skips = back.more.skips;
        assert!(
            skips == expected,
            "the one skipped parameter the file holds: expected <{}> but was <{}>",
            render_skips(&expected),
            render_skips(&skips)
        );
    });
}
