//! Compiles and runs the script library's scripts for the whole suite, one run
//! at a time, never on the caller's thread and within a time limit.

use std::error::Error;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use crate::core::debug;
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::script::api::http_request::HttpRequest;
use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::http_response::HttpResponse;
use crate::script::api::utilities::Utilities;
use crate::script::run_result::{RunResult, Status};
use crate::script::script_compiler::ScriptCompiler;
use crate::script::script_runner::{self, ScriptRunner};

const TIMEOUT_MILLIS: i64 = 10_000;
const STILL_RUNNING: &str = "; it is still running, restart Open Suite to stop it";

pub struct ScriptEngine {
    // Note: the background warm-up thread must own its compiler reference, so the final Java
    // field is shared through an Arc rather than borrowed from self for a non-'static lifetime.
    compiler: Arc<ScriptCompiler>,
    runner: ScriptRunner,
    // Note: Java's fair ReentrantLock has no std counterpart; this Mutex preserves the
    // one-run-at-a-time exclusion, and its guard is the finally/unlock.
    one_at_a_time: Mutex<()>,
    warmed: AtomicBool,
    // Note: volatile Consumer/Runnable references are RwLock-held Arcs. open... clones the
    // reference before calling it, so the callback runs without the lock just as in Java.
    library_opener: RwLock<Arc<dyn Fn(&str) + Send + Sync>>,
    scan_checks_opener: RwLock<Arc<dyn Fn() + Send + Sync>>,
}

impl ScriptEngine {
    pub fn new() -> ScriptEngine {
        Self::with_compiler(ScriptCompiler::new(), TIMEOUT_MILLIS)
    }

    /// `compiler` is the script compiler, including one made with `without_compiler` when the
    /// runtime has none.
    // Note: Rust has no constructor overloading; this names Java's two-argument constructor.
    pub fn with_compiler(compiler: ScriptCompiler, timeout_millis: i64) -> ScriptEngine {
        ScriptEngine {
            compiler: Arc::new(compiler),
            runner: ScriptRunner::new(timeout_millis),
            one_at_a_time: Mutex::new(()),
            warmed: AtomicBool::new(false),
            library_opener: RwLock::new(Arc::new(|_name: &str| {})),
            scan_checks_opener: RwLock::new(Arc::new(|| {})),
        }
    }

    pub fn compiler(&self) -> &ScriptCompiler {
        &self.compiler
    }

    // Note: ScanChecks holds an Arc<ScriptCompiler> shared with ScriptEngine, as Java shares
    // the same ScriptCompiler reference.
    pub fn shared_compiler(&self) -> Arc<ScriptCompiler> {
        Arc::clone(&self.compiler)
    }

    pub fn abandoned_threads(&self) -> i32 {
        self.runner.abandoned()
    }

    /// Load the compiler in the background, once, so the first run does not wait for it.
    pub fn warm_up(&self) {
        if !self.compiler.available()
            || self
                .warmed
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return;
        }
        let compiler = Arc::clone(&self.compiler);
        // Note: the detached Rust thread ends with the process, as Java's daemon thread does.
        thread::Builder::new()
            .name("opensuite-script-warmup".to_string())
            .spawn(move || {
                // Note: this is a valid Rhai body for ScriptCompiler, rather than Java source.
                compiler.compile_custom_action("let a = 0;");
            })
            .expect("opensuite-script-warmup");
    }

    /// How the script library shows a script by name; set by the tool that holds the library.
    pub fn set_library_opener(&self, opener: Box<dyn Fn(&str) + Send + Sync>) {
        *self
            .library_opener
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::from(opener);
    }

    pub fn open_in_library(&self, name: &str) {
        let opener = self
            .library_opener
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        opener(name);
    }

    /// How the custom scan checks tab is shown; set by the tool that holds it.
    pub fn set_scan_checks_opener(&self, opener: Box<dyn Fn() + Send + Sync>) {
        *self
            .scan_checks_opener
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::from(opener);
    }

    pub fn open_scan_checks(&self) {
        let opener = self
            .scan_checks_opener
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        opener();
    }

    /// Run a custom action on copies of a request and its response. Blocks until
    /// the run ends, so call it off the event thread. It never throws.
    ///
    /// `response` is the response beside the request, or None; `clipboard` is where the script's
    /// clipboard text goes; setting `stop` ends this run, and a stop given before the run starts
    /// is kept.
    pub fn run_custom_action(
        &self,
        source: &str,
        svc: HttpService,
        request: HttpMessage,
        response: Option<HttpMessage>,
        clipboard: Box<dyn Fn(&str) + Send + Sync>,
        stop: &AtomicBool,
    ) -> RunResult {
        // Note: Java catches RuntimeException | LinkageError. A Rust panic is the unchecked
        // failure caught here; ScriptRunner separately catches panics from the script thread.
        match catch_unwind(AssertUnwindSafe(|| {
            self.run(source, svc, request, response, clipboard, stop)
        })) {
            Ok(result) => result,
            Err(error) => {
                let message = error
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| error.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                debug::error("script engine failed", Some(&message));
                let description = Self::describe(&std::io::Error::other(message), None);
                RunResult::failed(Status::FAILED, format!("internal error: {description}"))
            }
        }
    }

    fn run(
        &self,
        source: &str,
        svc: HttpService,
        request: HttpMessage,
        response: Option<HttpMessage>,
        clipboard: Box<dyn Fn(&str) + Send + Sync>,
        stop: &AtomicBool,
    ) -> RunResult {
        let _one_at_a_time = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        if self.runner.abandoned() >= script_runner::MAX_ABANDONED {
            return RunResult::failed(
                Status::FAILED,
                format!(
                    "{} scripts are still running and could not be stopped; restart Open Suite to stop them",
                    script_runner::MAX_ABANDONED
                ),
            );
        }
        if stop.load(Ordering::SeqCst) {
            return RunResult::failed(Status::STOPPED, "stopped".to_string());
        }
        let c = self.compiler.compile_custom_action(source);
        if !c.ok() {
            return RunResult::failed(Status::FAILED, c.errors.join("\n"));
        }
        if stop.load(Ordering::SeqCst) {
            return RunResult::failed(Status::STOPPED, "stopped".to_string());
        }

        let rr = Arc::new(Mutex::new(HttpRequestResponse::new(
            Some(HttpRequest::of(Some(svc), Some(request))),
            response.as_ref().map(|r| HttpResponse::of(Some(r))),
        )));
        let utilities = Arc::new(Utilities::new(clipboard));
        let run_rr = Arc::clone(&rr);
        let run_utilities = Arc::clone(&utilities);
        let class_name = c.class_name.clone();
        // Note: the runner's 'static thread owns Arc references to the same pair and utilities
        // that Java captures. CustomActionFn's Err is the thrown script failure in ran.value, as in
        // FilterRun; a panic remains ran.thrown. The pair lock is not read after an abandoned run.
        let ran = self.runner.call(
            move || {
                let mut pair = run_rr.lock().unwrap_or_else(|e| e.into_inner());
                c.r#fn.action(&mut pair, &run_utilities)
            },
            || stop.load(Ordering::SeqCst),
        );
        let still = if ran.abandoned { STILL_RUNNING } else { "" };

        let status = match ran.outcome {
            script_runner::Outcome::Done => {
                if ran.thrown.is_none() && !matches!(ran.value.as_ref(), Some(Err(_))) {
                    Status::OK
                } else {
                    Status::FAILED
                }
            }
            script_runner::Outcome::Timeout => Status::TIMEOUT,
            script_runner::Outcome::Stopped => Status::STOPPED,
        };
        let error = match ran.outcome {
            script_runner::Outcome::Done => {
                if let Some(thrown) = ran.thrown.as_ref() {
                    // Note: ScriptRunner carries a panic's rendered message, not a Throwable.
                    // io::Error adapts that message back to the Error describe/script_line accept.
                    Some(Self::describe(
                        &std::io::Error::other(thrown.clone()),
                        Some(&class_name),
                    ))
                } else {
                    ran.value.as_ref().and_then(|result| {
                        result
                            .as_ref()
                            .err()
                            .map(|error| Self::describe(error.as_ref(), Some(&class_name)))
                    })
                }
            }
            script_runner::Outcome::Timeout => Some(format!(
                "stopped after {} s (time limit){}",
                self.runner.timeout_seconds(),
                still
            )),
            script_runner::Outcome::Stopped => Some(format!("stopped{still}")),
        };
        let new_request = if status == Status::OK {
            rr.lock()
                .unwrap_or_else(|e| e.into_inner())
                .replacement()
                .map(|request| request.message())
        } else {
            None
        };
        RunResult {
            status,
            log: utilities.log_lines(),
            log_cut: utilities.log_cut(),
            error,
            millis: ran.millis,
            new_request,
        }
    }

    fn describe(t: &dyn Error, class_name: Option<&str>) -> String {
        let line = match class_name {
            None => -1,
            Some(class_name) => ScriptCompiler::script_line(class_name, t),
        };
        // Note: ScriptRunner and the embedded engine carry an error's rendered message rather
        // than Throwable's class and message separately, so there is no Java simple class name to
        // prepend. The line suffix is exactly the original describe's.
        format!(
            "{}{}",
            t,
            if line > 0 {
                format!(" at line {line}")
            } else {
                String::new()
            }
        )
    }
}
