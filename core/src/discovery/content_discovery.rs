//! Forced browse: request each candidate path and report the ones that exist.
//! Hits flow into the shared store and site map like any other traffic, and the
//! session hook applies so discovery works against an authenticated target.

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use crate::core::bytes::bytes;
use crate::core::debug;
use crate::core::http_client::{HttpClient, Options};
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;
use crate::core::session_hook::SessionHook;
use crate::core::suite_context::SuiteContext;

pub trait Listener: Send + Sync {
    fn hit(&self, path: &str, status: i32, length: i32);
    fn progress(&self, done: i32, total: i32);
    fn finished(&self);
}

// Note: Java's Executors.newFixedThreadPool + shutdownNow() is represented by a shared
// stop flag and condition variable that wakes sleeping workers on stop().
struct StopSignal {
    stopped: AtomicBool,
    lock: Mutex<bool>,
    cond: Condvar,
}

impl StopSignal {
    fn new() -> Self {
        Self {
            stopped: AtomicBool::new(false),
            lock: Mutex::new(false),
            cond: Condvar::new(),
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let mut guard = self.lock.lock().unwrap();
        *guard = true;
        self.cond.notify_all();
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn sleep_interruptible(&self, ms: u64) -> bool {
        let guard = self.lock.lock().unwrap();
        if *guard {
            return true;
        }
        let (guard, _) = self
            .cond
            .wait_timeout_while(guard, Duration::from_millis(ms), |stopped| !*stopped)
            .unwrap();
        *guard
    }
}

pub struct ContentDiscovery {
    ctx: Option<SuiteContext>,
    stop_signal: Mutex<Option<Arc<StopSignal>>>,
}

impl ContentDiscovery {
    pub fn new(ctx: Option<SuiteContext>) -> Self {
        Self {
            ctx,
            stop_signal: Mutex::new(None),
        }
    }

    pub fn stop(&self) {
        if let Some(signal) = self.stop_signal.lock().unwrap().as_ref() {
            signal.stop();
        }
    }

    /// A response exists for discovery purposes when it is not a 404 or an error.
    pub fn is_hit(status: i32) -> bool {
        status > 0 && status != 404
    }

    pub fn start(
        &self,
        base: HttpService,
        paths: Vec<String>,
        threads: i32,
        throttle_ms: i64,
        l: Arc<dyn Listener>,
    ) {
        let signal = Arc::new(StopSignal::new());
        *self.stop_signal.lock().unwrap() = Some(Arc::clone(&signal));
        let total = paths.len() as i32;
        l.progress(0, total);
        if total == 0 {
            l.finished();
            return;
        }

        let worker_count = threads.max(1) as usize;
        let queue = Arc::new(Mutex::new(VecDeque::from(paths)));
        let done = Arc::new(AtomicI32::new(0));

        for _ in 0..worker_count {
            let queue = Arc::clone(&queue);
            let done = Arc::clone(&done);
            let signal = Arc::clone(&signal);
            let ctx = self.ctx.clone();
            let base = base.clone();
            let l = Arc::clone(&l);
            let _ = thread::Builder::new()
                .name("discovery".to_string())
                .spawn(move || loop {
                    let next = queue.lock().unwrap().pop_front();
                    let Some(path) = next else {
                        break;
                    };
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        if signal.is_stopped() {
                            return;
                        }
                        if throttle_ms > 0 && signal.sleep_interruptible(throttle_ms as u64) {
                            return;
                        }
                        Self::probe(ctx.as_ref(), &base, &path, l.as_ref());
                    }));
                    if let Err(e) = outcome {
                        // The Future is discarded, so without this the failure is
                        // invisible and the run never reports itself finished.
                        let msg = e
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_string())
                            .or_else(|| e.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        debug::log(&format!("discovery probe {}: {}", path, msg));
                    }
                    // Counted on every path, including the stopped one, so the
                    // window's progress and finished state always resolve.
                    let d = done.fetch_add(1, Ordering::SeqCst) + 1;
                    l.progress(d, total);
                    if d == total {
                        l.finished();
                    }
                });
        }
    }

    fn probe(ctx: Option<&SuiteContext>, base: &HttpService, path: &str, l: &dyn Listener) {
        let req = HttpMessage::new(bytes(Some(&format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: OpenSuite-discovery\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path,
            Self::host_header(base)
        ))));
        let mut opt = Options::default();
        opt.follow_redirects = false;
        opt.unpack_gzip = true;
        if let Some(ctx) = ctx {
            let sessions: Arc<dyn SessionHook + Send + Sync> = ctx.sessions();
            opt.session = Some(sessions);
            opt.session_tool = "discovery".to_string();
        }
        let r = HttpClient::default().send(base, &req, &opt);
        if !r.ok() {
            return;
        }
        let response = r.response.as_ref().unwrap();
        let status = response.status_code();
        if !Self::is_hit(status) {
            return;
        }

        if let Some(ctx) = ctx {
            let e = LogEntry::new("discovery".to_string(), base.clone(), Some(req));
            e.set_response(Some(response.copy()));
            e.set_remote_ip(Some(r.remote_ip.clone()));
            ctx.store().add(e.clone());
            ctx.site_map_changed(&e);
        }
        l.hit(path, status, response.length());
    }

    fn host_header(svc: &HttpService) -> String {
        if svc.default_port() {
            svc.host().to_string()
        } else {
            format!("{}:{}", svc.host(), svc.port())
        }
    }
}
