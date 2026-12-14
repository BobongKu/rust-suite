use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, RwLock};

use crate::core::log_entry::LogEntry;

/// The switch and the tally for the live passive crawl, shared by the site map
/// (which does the work as traffic arrives) and the Dashboard task that shows
/// and controls it.
pub struct PassiveCrawl;

// Note: Java's private PassiveCrawl() {} constructor has no Rust counterpart; the type has no
// state, and every Java static field is one of the module statics below.

static ENABLED: AtomicBool = AtomicBool::new(true);
// Note: java.util.function.Consumer<String> and Runnable are Arc callbacks; Java's default
// no-op lambdas are a None that the two dispatch points below skip.
static LOG: RwLock<Option<Arc<dyn Fn(&str) + Send + Sync + 'static>>> = RwLock::new(None);
static CHANGED: RwLock<Option<Arc<dyn Fn() + Send + Sync + 'static>>> = RwLock::new(None);
static ADDED: AtomicI32 = AtomicI32::new(0);
static PROCESSED: AtomicI32 = AtomicI32::new(0);

impl PassiveCrawl {
    pub fn enabled() -> bool {
        ENABLED.load(Ordering::SeqCst)
    }
    pub fn set_enabled(on: bool) {
        ENABLED.store(on, Ordering::SeqCst);
    }

    /// Where the crawl reports what it added, and how it says its figures moved.
    pub fn listen(
        log_line: Option<Arc<dyn Fn(&str) + Send + Sync + 'static>>,
        on_change: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    ) {
        *LOG.write().unwrap_or_else(|e| e.into_inner()) = log_line;
        *CHANGED.write().unwrap_or_else(|e| e.into_inner()) = on_change;
    }

    pub fn items_added() -> i32 {
        ADDED.load(Ordering::SeqCst)
    }
    pub fn responses_processed() -> i32 {
        PROCESSED.load(Ordering::SeqCst)
    }
    pub fn reset() {
        ADDED.store(0, Ordering::SeqCst);
        PROCESSED.store(0, Ordering::SeqCst);
        ITEMS.write().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// What the crawl has added, newest last: host, method, URL, status code, MIME type.
    // Note: CopyOnWriteArrayList<String[]> maps to RwLock<Vec<[String; 5]>>, the allowed
    // mapping; Java hands out the live list, which an RwLock cannot, so the contents are copied
    // out (the dashboard copies them into an ArrayList anyway).
    pub fn items() -> Vec<[String; 5]> {
        ITEMS.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn record(host: &str, method: &str, path: &str, status: &str, mime: &str) {
        let mut items = ITEMS.write().unwrap_or_else(|e| e.into_inner());
        if items.len() < 5000 {
            items.push([
                host.to_string(),
                method.to_string(),
                path.to_string(),
                status.to_string(),
                mime.to_string(),
            ]);
        }
    }

    // Note: Java overloads responseProcessed(LogEntry)/responseProcessed(String) and
    // linkAdded(link, from, host, path)/linkAdded(link, from); Rust has no overloading, so the
    // entry and item forms carry the overloaded parameter in their names.
    // Note: the four methods below are package-private in Java, and their callers
    // (TargetTool, SiteMap) are not ported yet, so the unused-code lint is silenced instead of
    // widening their visibility.
    #[allow(dead_code)]
    pub(crate) fn response_processed_entry(e: &LogEntry) {
        let method = match e.request() {
            Some(r) => r.method(),
            None => String::new(),
        };
        let code = e.status();
        let status = if code == 0 {
            String::new()
        } else {
            code.to_string()
        };
        Self::record(
            e.service().host(),
            &method,
            &e.path_and_query(),
            &status,
            &e.mime_type(),
        );
        Self::response_processed(&e.url());
    }

    #[allow(dead_code)]
    pub(crate) fn link_added_item(link: &str, from: &str, host: &str, path: &str) {
        Self::record(host, "", path, "", "");
        Self::link_added(link, from);
    }

    #[allow(dead_code)]
    pub(crate) fn response_processed(url: &str) {
        PROCESSED.fetch_add(1, Ordering::SeqCst);
        ADDED.fetch_add(1, Ordering::SeqCst);
        // Note: the callback is cloned out of the lock before it runs, so a listener that
        // calls listen() again cannot deadlock on the write guard.
        let log = LOG.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(log) = log {
            log(&format!("Adding response {} to site map", url));
        }
        let changed = CHANGED.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(changed) = changed {
            changed();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn link_added(link: &str, from: &str) {
        ADDED.fetch_add(1, Ordering::SeqCst);
        let log = LOG.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(log) = log {
            log(&format!(
                "Adding link {} in response {} to site map",
                link, from
            ));
        }
        let changed = CHANGED.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(changed) = changed {
            changed();
        }
    }
}

// Note: Java declares items after reset(); the static's position here follows that layout.
static ITEMS: RwLock<Vec<[String; 5]>> = RwLock::new(Vec::new());
