//! Compiles a script body into something that can be run, and reports what is
//! wrong with it at the script's own lines.
//!
//! The Java original compiles Java source with the JDK's compiler and reads the
//! generated class files for line numbers. That mechanism needs a JVM, so the
//! same job is done here by an embedded scripting engine (`rhai`, pure Rust):
//! the script is parsed into an AST, errors carry the script's line, and the
//! AST is evaluated against the suite's own objects. What a script can reach —
//! `utilities`, `request`, `response` — the log lines it leaves, the request it
//! replaces, the time limit and the stop flag are the same; the language the
//! script is written in is the engine's.
// Note: `javax.tools.JavaCompiler` and `java.lang.classfile` have no Rust
// counterpart; `rhai` provides parse, line numbers and evaluation instead.

use std::any::Any;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use rhai::{Dynamic, Engine, ImmutableString, Module, Scope, AST};

use crate::script::api::http_request::HttpRequest;
use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::issue::{Confidence, Dedupe, Issue, Severity};
use crate::script::api::utilities::Utilities;
use crate::script::check_fn::CheckFn;
use crate::script::compiled::Compiled;
use crate::script::custom_action_fn::CustomActionFn;
use crate::script::filter_fn::FilterFn;
use crate::script::script_kind::ScriptKind;
use crate::script::script_runner;
use crate::script::table_column_fn::TableColumnFn;

const PACKAGE: &str = "opensuite.script.gen";
const CACHE_SIZE: usize = 32;
const EXIT_MESSAGE: &str = "a script may not exit Open Suite (System.exit / Runtime.halt)";
const STRUCTURE_MESSAGE: &str =
    "a script is the body of one method: it cannot add fields, methods or initialisers";
const NO_COMPILER: &str = "no Java compiler is available in this runtime";

// The script's `utilities` object, as the engine sees it: every call goes to the one the run was
// given, and to the request/response pair beside it.
thread_local! {
    static CURRENT_UTILITIES: std::cell::RefCell<Option<*const Utilities>> =
        const { std::cell::RefCell::new(None) };
    /// The request/response pair of the run in hand. Filters and columns are read-only.
    static CURRENT_RR: std::cell::RefCell<Option<CurrentRun>> =
        const { std::cell::RefCell::new(None) };
    /// The requests a script has made from the one it started with; a proxy names one by its place.
    static REQUESTS: std::cell::RefCell<Vec<HttpRequest>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[derive(Clone, Copy)]
struct CurrentRun {
    pair: *const HttpRequestResponse,
    mutable_pair: Option<*mut HttpRequestResponse>,
}

// Note: thread-local run state must also be cleared if script evaluation unwinds.
struct CurrentRunGuard;

impl Drop for CurrentRunGuard {
    fn drop(&mut self) {
        CURRENT_UTILITIES.with(|c| *c.borrow_mut() = None);
        CURRENT_RR.with(|c| *c.borrow_mut() = None);
    }
}

/// The `utilities` object as the engine sees it; every call is handed to the run's own object.
#[derive(Clone, Copy)]
struct UtilitiesProxy;

/// The request of the run in hand, by its place in the run's table.
#[derive(Clone, Copy)]
struct RequestProxy(usize);

/// The response beside it, when there is one.
#[derive(Clone, Copy)]
struct ResponseProxy;

/// The pair itself, so a script can put a changed request back.
#[derive(Clone, Copy)]
struct PairProxy;

/// Runs `f` with the pair of the current run, or None when nothing is running.
fn with_rr<T>(f: impl FnOnce(&HttpRequestResponse) -> T) -> Option<T> {
    CURRENT_RR.with(|c| {
        let run = (*c.borrow())?;
        // The pointer is only ever set for the duration of one call, on this thread.
        Some(f(unsafe { &*run.pair }))
    })
}

/// Runs `f` with the mutable pair of an action or check, or None for a read-only run.
fn with_rr_mut<T>(f: impl FnOnce(&mut HttpRequestResponse) -> T) -> Option<T> {
    CURRENT_RR.with(|c| {
        let pointer = (*c.borrow())?.mutable_pair?;
        // The pointer is only ever set for the duration of one call, on this thread.
        Some(f(unsafe { &mut *pointer }))
    })
}

/// The request a proxy names.
fn request_at(index: usize) -> HttpRequest {
    REQUESTS.with(|a| {
        a.borrow()
            .get(index)
            .cloned()
            .unwrap_or_else(|| HttpRequest::of(None, None))
    })
}

/// Keep `made` for the rest of the run and name it back to the script.
fn push_request(made: HttpRequest) -> RequestProxy {
    REQUESTS.with(|a| {
        let mut a = a.borrow_mut();
        a.push(made);
        RequestProxy(a.len() - 1)
    })
}

/// One compiled body, ready to run. A body beside compile errors carries no AST.
pub struct CompiledBody {
    engine: Option<Arc<Engine>>,
    ast: Option<Arc<AST>>,
}

impl CompiledBody {
    fn evaluate(
        &self,
        request_response: *const HttpRequestResponse,
        mutable_request_response: Option<*mut HttpRequestResponse>,
        utilities: &Utilities,
    ) -> Result<Dynamic, Box<dyn std::error::Error + Send + Sync>> {
        let (Some(engine), Some(ast)) = (&self.engine, &self.ast) else {
            return Err(Box::new(std::io::Error::other(
                "the script did not compile",
            )));
        };
        // Note: Java passes the Utilities object into the compiled class; the engine's
        // functions are registered once and have no argument for it, so the objects in hand are made
        // reachable for the length of this call. Both pointers come from references that outlive it.
        let _guard = CurrentRunGuard;
        CURRENT_UTILITIES.with(|c| *c.borrow_mut() = Some(utilities as *const Utilities));
        CURRENT_RR.with(|c| {
            *c.borrow_mut() = Some(CurrentRun {
                pair: request_response,
                mutable_pair: mutable_request_response,
            })
        });
        let result = (|| {
            let mut scope = Scope::new();
            scope.push("utilities", UtilitiesProxy);
            REQUESTS.with(|a| {
                let mut a = a.borrow_mut();
                a.clear();
                a.push(
                    with_rr(|rr| rr.request().cloned())
                        .flatten()
                        .unwrap_or_else(|| HttpRequest::of(None, None)),
                );
            });
            scope.push("request", RequestProxy(0));
            scope.push("response", ResponseProxy);
            scope.push("rr", PairProxy);
            scope.push("requestResponse", PairProxy);
            scope.push("base", PairProxy);
            engine
                .eval_ast_with_scope::<Dynamic>(&mut scope, ast)
                .map_err(|e| {
                    let line = e.position().line().unwrap_or(0);
                    Box::new(std::io::Error::other(format!("line {line}: {e}")))
                        as Box<dyn std::error::Error + Send + Sync>
                })
        })();
        result
    }
}

impl CustomActionFn for CompiledBody {
    fn action(
        &self,
        request_response: &mut HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pointer = request_response as *mut HttpRequestResponse;
        self.evaluate(pointer, Some(pointer), utilities).map(|_| ())
    }
}

impl CheckFn for CompiledBody {
    fn check(
        &self,
        base: &mut HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<Vec<Issue>, Box<dyn std::error::Error + Send + Sync>> {
        let pointer = base as *mut HttpRequestResponse;
        let value = self.evaluate(pointer, Some(pointer), utilities)?;
        // Note: a Java check may return null (treated as no findings); Rhai's unit maps to null.
        if value.is_unit() {
            return Ok(Vec::new());
        }
        // Note: javac checks List<Issue> before a script can run. Rhai's return value is
        // dynamic, so the same contract is checked when the body returns.
        let items = value.try_cast::<rhai::Array>().ok_or_else(|| {
            Box::new(std::io::Error::other(
                "line 1: the script did not return a list of issues",
            )) as Box<dyn std::error::Error + Send + Sync>
        })?;
        let mut out = Vec::new();
        for item in items {
            // Note: Java's ScanChecks skips null entries in a returned List<Issue>.
            if item.is_unit() {
                continue;
            }
            let issue = item.try_cast::<Issue>().ok_or_else(|| {
                Box::new(std::io::Error::other(
                    "line 1: the script did not return a list of issues",
                )) as Box<dyn std::error::Error + Send + Sync>
            })?;
            out.push(issue);
        }
        Ok(out)
    }
}

impl FilterFn for CompiledBody {
    fn matches(
        &self,
        request_response: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let value = self.evaluate(request_response, None, utilities)?;
        // Note: the Java interface's boolean return type is checked by javac; the dynamic
        // engine value is checked at this boundary instead.
        value.as_bool().map_err(|error| {
            Box::new(std::io::Error::other(format!("line 1: {error}")))
                as Box<dyn std::error::Error + Send + Sync>
        })
    }
}

impl TableColumnFn for CompiledBody {
    fn column(
        &self,
        request_response: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<Box<dyn Any + Send>, Box<dyn std::error::Error + Send + Sync>> {
        self.evaluate(request_response, None, utilities)
            .map(dynamic_into_any)
    }
}

/// The function of a script compiled through the kind-erased entry point.
// Note: Java's Compiled<?> holds any one of the four interfaces; a Rust enum keeps that same
// runtime kind without losing the typed trait object inside it.
pub enum CompiledFunction {
    CustomAction(Box<dyn CustomActionFn>),
    Check(Box<dyn CheckFn>),
    Filter(Box<dyn FilterFn>),
    TableColumn(Box<dyn TableColumnFn>),
}

/// What one source compiled to, kept so the same source is compiled once.
struct Cached {
    key: String,
    class_name: String,
    ast: Option<Arc<AST>>,
    errors: Vec<String>,
}

pub struct ScriptCompiler {
    engine: Option<Arc<Engine>>,
    cache: Mutex<Vec<Cached>>,
    // Note: test-only JavaCompiler proxy failures are carried as a panic message.
    failure: Option<String>,
}

impl Default for ScriptCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptCompiler {
    pub fn new() -> ScriptCompiler {
        let mut engine = Engine::new();
        // The engine's own guards, in place of the JVM's: no way out of the process, and a bound on
        // recursion. ScriptRunner owns the time limit; an operation cap would end a cooperative loop
        // before that limit and would make an interrupt-ignoring loop look cooperatively stopped.
        // Note: Rhai's call-depth error is the bounded counterpart of JVM StackOverflowError.
        // A 32-level guard returns that error before a recursive closure exhausts the Rust worker's
        // native stack in debug test builds; at 64 the native stack overflows first.
        engine.set_max_operations(0);
        engine.set_max_call_levels(32);
        // Note: Java's Thread.currentThread().isInterrupted() and Thread.sleep(ms) in scripts.
        engine.register_fn("is_interrupted", || script_runner::is_interrupted());
        engine.register_fn("sleep", |ms: i64| {
            thread::sleep(Duration::from_millis(ms.max(0) as u64));
        });
        engine.register_type_with_name::<UtilitiesProxy>("Utilities");
        engine.register_type_with_name::<RequestProxy>("Request");
        engine.register_type_with_name::<ResponseProxy>("Response");
        engine.register_type_with_name::<PairProxy>("RequestResponse");
        engine.register_type_with_name::<Issue>("Issue");
        engine.register_type_with_name::<Severity>("Issue.Severity");
        engine.register_type_with_name::<Confidence>("Issue.Confidence");
        engine.register_type_with_name::<Dedupe>("Issue.Dedupe");
        // Note: Java's Issue.of and Issue.{Severity,Confidence,Dedupe} constants are exposed
        // as Rhai modules; namespace separators are `::` in the embedded language.
        let mut issue = Module::new();
        issue.set_native_fn("of", |title: ImmutableString, severity: Severity| {
            Ok(Issue::of(Some(title.to_string()), Some(severity)))
        });
        engine.register_static_module("Issue", issue.into());
        let mut severity = Module::new();
        severity.set_var("HIGH", Severity::High);
        severity.set_var("MEDIUM", Severity::Medium);
        severity.set_var("LOW", Severity::Low);
        severity.set_var("INFORMATION", Severity::Information);
        engine.register_static_module("Issue::Severity", severity.into());
        let mut confidence = Module::new();
        confidence.set_var("CERTAIN", Confidence::Certain);
        confidence.set_var("FIRM", Confidence::Firm);
        confidence.set_var("TENTATIVE", Confidence::Tentative);
        engine.register_static_module("Issue::Confidence", confidence.into());
        let mut dedupe = Module::new();
        dedupe.set_var("SITE", Dedupe::Site);
        dedupe.set_var("PATH", Dedupe::Path);
        dedupe.set_var("PARAM", Dedupe::Param);
        engine.register_static_module("Issue::Dedupe", dedupe.into());
        engine.register_fn("confidence", |i: &mut Issue, c: Confidence| -> Issue {
            i.with_confidence(Some(c))
        });
        engine.register_fn("dedupe", |i: &mut Issue, d: Dedupe| -> Issue {
            i.with_dedupe(Some(d))
        });
        engine.register_fn("detail", |i: &mut Issue, s: ImmutableString| -> Issue {
            i.with_detail(Some(s.to_string()))
        });
        engine.register_fn("remediation", |i: &mut Issue, s: ImmutableString| -> Issue {
            i.with_remediation(Some(s.to_string()))
        });
        engine.register_fn("evidence", |i: &mut Issue, s: ImmutableString| -> Issue {
            i.with_evidence(Some(s.to_string()))
        });
        engine.register_fn("param", |i: &mut Issue, s: ImmutableString| -> Issue {
            i.with_param(Some(s.to_string()))
        });
        // The request, as a script reads it.
        engine.register_fn("method", |r: &mut RequestProxy| -> String {
            request_at(r.0).method()
        });
        engine.register_fn("url", |r: &mut RequestProxy| -> String {
            request_at(r.0).url()
        });
        engine.register_fn("path", |r: &mut RequestProxy| -> String {
            request_at(r.0).path()
        });
        // Note: HistoryFilter.toScript uses Java's String.lastIndexOf; Rhai has index_of but
        // no last_index_of, so this minimal string binding retains the generated filter's logic.
        // Its result is a character index, matching Java for the ASCII '/' and '.' searched there.
        engine.register_fn(
            "last_index_of",
            |s: &mut ImmutableString, needle: char| -> i64 {
                s.rfind(needle)
                    .map(|index| s[..index].chars().count() as i64)
                    .unwrap_or(-1)
            },
        );
        engine.register_fn("body_text", |r: &mut RequestProxy| -> String {
            request_at(r.0).body_text()
        });
        // Note: the converted history filter reads the whole request as ISO-8859-1 text.
        engine.register_fn("text", |r: &mut RequestProxy| -> String {
            request_at(r.0).text()
        });
        // Note: the converted history filter only asks parameters().is_empty(). One unit per
        // Java Param preserves that array's size/emptiness without inventing a Param script API.
        engine.register_fn("parameters", |r: &mut RequestProxy| -> rhai::Array {
            request_at(r.0)
                .parameters()
                .into_iter()
                .map(|_| Dynamic::UNIT)
                .collect()
        });
        engine.register_fn(
            "header",
            |r: &mut RequestProxy, name: ImmutableString| -> String {
                request_at(r.0).header(&name).unwrap_or_default()
            },
        );
        // The same request with a change, which the script puts back through rr.set_request.
        engine.register_fn(
            "with_header",
            |r: &mut RequestProxy, name: ImmutableString, value: ImmutableString| -> RequestProxy {
                push_request(request_at(r.0).with_header(&name, &value))
            },
        );
        engine.register_fn(
            "with_removed_header",
            |r: &mut RequestProxy, name: ImmutableString| -> RequestProxy {
                push_request(request_at(r.0).with_removed_header(&name))
            },
        );
        engine.register_fn(
            "with_body_text",
            |r: &mut RequestProxy, text: ImmutableString| -> RequestProxy {
                push_request(request_at(r.0).with_body_text(Some(text.to_string())))
            },
        );
        engine.register_fn(
            "with_method",
            |r: &mut RequestProxy, method: ImmutableString| -> RequestProxy {
                push_request(request_at(r.0).with_method(&method))
            },
        );
        engine.register_fn(
            "with_path",
            |r: &mut RequestProxy, path: ImmutableString| -> RequestProxy {
                push_request(request_at(r.0).with_path(&path))
            },
        );
        engine.register_fn("request", |_pair: &mut PairProxy| RequestProxy(0));
        engine.register_fn("response", |_pair: &mut PairProxy| ResponseProxy);
        // Note: exposes HttpRequestResponse.hasResponse to history filters as has_response().
        engine.register_fn("has_response", |_pair: &mut PairProxy| -> bool {
            with_rr(|rr| rr.has_response()).unwrap_or(false)
        });
        // Put a changed request back, as HttpRequestResponse.setRequest does.
        engine.register_fn(
            "set_request",
            |_pair: &mut PairProxy, changed: RequestProxy| {
                let taken = request_at(changed.0);
                with_rr_mut(|rr| rr.set_request(Some(taken)));
            },
        );
        // The response beside it.
        engine.register_fn("status_code", |_p: &mut ResponseProxy| -> i64 {
            with_rr(|rr| rr.response().map(|p| p.status_code()).unwrap_or(0)).unwrap_or(0) as i64
        });
        engine.register_fn("body_text", |_p: &mut ResponseProxy| -> String {
            with_rr(|rr| rr.response().map(|p| p.body_text()).unwrap_or_default())
                .unwrap_or_default()
        });
        // Note: whole-response text and MIME classification used by converted history filters.
        engine.register_fn("text", |_p: &mut ResponseProxy| -> String {
            with_rr(|rr| rr.response().map(|p| p.text()).unwrap_or_default()).unwrap_or_default()
        });
        engine.register_fn("mime_type", |_p: &mut ResponseProxy| -> String {
            with_rr(|rr| rr.response().map(|p| p.mime_type()).unwrap_or_default())
                .unwrap_or_default()
        });
        engine.register_fn(
            "header",
            |_p: &mut ResponseProxy, name: ImmutableString| -> String {
                with_rr(|rr| {
                    rr.response()
                        .and_then(|p| p.header(&name))
                        .unwrap_or_default()
                })
                .unwrap_or_default()
            },
        );
        // Note: Java's Utilities.find returns the matching text or null. Rhai's unit is the
        // null result, which lets a converted history filter test `utilities.find(...) != ()`.
        engine.register_fn(
            "find",
            |_utilities: &mut UtilitiesProxy,
             regex: ImmutableString,
             text: ImmutableString|
             -> Dynamic {
                CURRENT_UTILITIES.with(|c| {
                    if let Some(pointer) = *c.borrow() {
                        // The pointer is only ever set for the duration of one call, on this thread.
                        let utilities = unsafe { &*pointer };
                        match utilities.find(&regex, &text) {
                            Some(found) => Dynamic::from(ImmutableString::from(found)),
                            None => Dynamic::UNIT,
                        }
                    } else {
                        Dynamic::UNIT
                    }
                })
            },
        );
        engine.register_fn("log", |_utilities: &mut UtilitiesProxy, value: Dynamic| {
            CURRENT_UTILITIES.with(|c| {
                if let Some(pointer) = *c.borrow() {
                    // The pointer is only ever set for the duration of one call, on this thread.
                    let utilities = unsafe { &*pointer };
                    utilities.log(rhai_value_text(&value));
                }
            });
        });
        ScriptCompiler {
            engine: Some(Arc::new(engine)),
            cache: Mutex::new(Vec::new()),
            failure: None,
        }
    }

    // Note: Rust counterpart to a throwing JavaCompiler proxy.
    pub fn failing_compiler(message: &str) -> ScriptCompiler {
        let mut compiler = ScriptCompiler::new();
        compiler.failure = Some(message.to_string());
        compiler
    }

    /// A compiler with no engine, corresponding to Java's null JavaCompiler constructor argument.
    // Note: `new()` supplies the always-available embedded engine; this constructor preserves
    // the original unavailable-compiler branch and its diagnostic.
    pub fn without_compiler() -> ScriptCompiler {
        ScriptCompiler {
            engine: None,
            cache: Mutex::new(Vec::new()),
            failure: None,
        }
    }

    /// Whether scripts can be compiled here.
    pub fn available(&self) -> bool {
        self.engine.is_some()
    }

    /// The body compiled as a custom action, or the errors that stopped it.
    pub fn compile_custom_action(&self, source: &str) -> Compiled<Box<dyn CustomActionFn>> {
        let engine = self.engine.clone();
        self.compile_typed(ScriptKind::CustomAction, source, move |ast| {
            Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            }) as Box<dyn CustomActionFn>
        })
    }

    /// Compile a scan check, or take it from the cache.
    pub fn compile_check(&self, source: &str) -> Compiled<Box<dyn CheckFn>> {
        let engine = self.engine.clone();
        self.compile_typed(ScriptKind::ScanCheck, source, move |ast| {
            Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            }) as Box<dyn CheckFn>
        })
    }

    /// Compile a filter script, or take it from the cache.
    // Note: HistoryFilter shares the compiled object with FilterRun's worker threads. The
    // engine uses rhai's `sync` feature, so the typed boundary exposes those Send + Sync auto-traits.
    pub fn compile_filter(&self, source: &str) -> Compiled<Box<dyn FilterFn + Send + Sync>> {
        let engine = self.engine.clone();
        self.compile_typed(ScriptKind::Filter, source, move |ast| {
            Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            }) as Box<dyn FilterFn + Send + Sync>
        })
    }

    /// Compile a custom column, or take it from the cache.
    pub fn compile_column(&self, source: &str) -> Compiled<Box<dyn TableColumnFn>> {
        let engine = self.engine.clone();
        self.compile_typed(ScriptKind::TableColumn, source, move |ast| {
            Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            }) as Box<dyn TableColumnFn>
        })
    }

    /// One compiler for the filter windows, which have no project context of their own to ask.
    // Note: Java's volatile static and class monitor are a OnceLock in Rust.
    pub fn shared() -> &'static ScriptCompiler {
        static SHARED: OnceLock<ScriptCompiler> = OnceLock::new();
        SHARED.get_or_init(ScriptCompiler::new)
    }

    /// Compile a script of a kind, or take it from the cache.
    pub fn compile(&self, kind: ScriptKind, source: &str) -> Compiled<CompiledFunction> {
        let engine = self.engine.clone();
        self.compile_typed(kind, source, move |ast| match kind {
            ScriptKind::CustomAction => CompiledFunction::CustomAction(Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            })),
            ScriptKind::ScanCheck => CompiledFunction::Check(Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            })),
            ScriptKind::Filter => CompiledFunction::Filter(Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            })),
            ScriptKind::TableColumn => CompiledFunction::TableColumn(Box::new(CompiledBody {
                engine: engine.clone(),
                ast: ast.cloned(),
            })),
        })
    }

    fn compile_typed<T>(
        &self,
        kind: ScriptKind,
        source: &str,
        build: impl FnOnce(Option<&Arc<AST>>) -> T,
    ) -> Compiled<T> {
        if let Some(message) = &self.failure {
            panic!("{message}");
        }
        if !kind.runnable() {
            panic!("{} scripts cannot be run yet", kind.label());
        }
        let hash = sha256(source);
        let key = format!("{}{}", kind.prefix(), hash);
        {
            let mut cache = self.cache.lock().unwrap();
            if let Some(index) = cache.iter().position(|c| c.key == key) {
                // LinkedHashMap's access order: a hit becomes the newest entry.
                let hit = cache.remove(index);
                let compiled = Compiled {
                    r#fn: build(hit.ast.as_ref()),
                    class_name: hit.class_name.clone(),
                    errors: hit.errors.clone(),
                };
                cache.push(hit);
                return compiled;
            }
        }
        let script_lines = source.lines().count().max(1);
        let review = review_script(source);
        let (ast, errors) = match &self.engine {
            None => (None, vec![NO_COMPILER.to_string()]),
            Some(engine) => match engine.compile(source) {
                Ok(ast) => {
                    if kind == ScriptKind::CustomAction {
                        if let Some(line) = review.value_return {
                            (
                                None,
                                vec![format!(
                                    "line {line}: a custom action cannot return a value"
                                )],
                            )
                        } else if let Some(line) = review.member {
                            (None, vec![format!("line {line}: {STRUCTURE_MESSAGE}")])
                        } else if let Some(line) = review.exit {
                            (None, vec![format!("line {line}: {EXIT_MESSAGE}")])
                        } else {
                            (Some(Arc::new(ast)), Vec::new())
                        }
                    } else if let Some(line) = review.member {
                        (None, vec![format!("line {line}: {STRUCTURE_MESSAGE}")])
                    } else if let Some(line) = review.exit {
                        (None, vec![format!("line {line}: {EXIT_MESSAGE}")])
                    } else {
                        (Some(Arc::new(ast)), Vec::new())
                    }
                }
                Err(e) => {
                    let line = e.position().line().unwrap_or(1).max(1).min(script_lines);
                    (None, vec![format!("line {line}: {e}")])
                }
            },
        };
        // Java has no generated class name when compilation or one of its class-file checks fails.
        let class_name = if errors.is_empty() {
            format!("{PACKAGE}.{}{}", kind.prefix(), &hash[..16])
        } else {
            String::new()
        };
        let compiled = Compiled {
            r#fn: build(ast.as_ref()),
            class_name: class_name.clone(),
            errors: errors.clone(),
        };
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= CACHE_SIZE {
            cache.remove(0);
        }
        cache.push(Cached {
            key,
            class_name,
            ast,
            errors,
        });
        compiled
    }

    /// The line of the script that a runtime error came from, or -1 when the error carries none.
    // Note: Java walks a stack trace of the generated class; the engine reports the position
    // of the failing expression itself, so the class name is not needed.
    pub fn script_line(_class_name: &str, error: &dyn std::error::Error) -> i32 {
        let text = error.to_string();
        let Some(rest) = text.strip_prefix("line ") else {
            return -1;
        };
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<i32>().unwrap_or(-1)
    }
}

/// A source token used only by the compile-time safety checks.
struct ScriptToken {
    text: String,
    line: usize,
}

#[derive(Default)]
struct ScriptReview {
    value_return: Option<usize>,
    member: Option<usize>,
    exit: Option<usize>,
}

/// Finds the source constructs that javac and the class-file checks reject in the original.
// Note: Rhai has no class-file members or JVM exit calls. Its tokens are therefore reviewed
// for a script-defined function, a value returned from an action, and a call to exit/halt. This is
// a lexer, not expression evaluation: comments and string contents never become tokens.
fn review_script(source: &str) -> ScriptReview {
    let tokens = script_tokens(source);
    let mut review = ScriptReview::default();
    for (index, token) in tokens.iter().enumerate() {
        if token.text == "return"
            && tokens
                .get(index + 1)
                .is_some_and(|next| next.text != ";" && next.text != "}")
            && review.value_return.is_none()
        {
            review.value_return = Some(token.line);
        }
        if token.text == "fn" && review.member.is_none() {
            review.member = Some(token.line);
        }
        if matches!(token.text.as_str(), "exit" | "halt")
            && tokens.get(index + 1).is_some_and(|next| next.text == "(")
            && index > 0
            && matches!(tokens[index - 1].text.as_str(), "." | "::")
            && review.exit.is_none()
        {
            review.exit = Some(token.line);
        }
    }
    review
}

/// Tokenizes just enough Rhai syntax for [`review_script`], skipping comments and quoted text.
fn script_tokens(source: &str) -> Vec<ScriptToken> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    let mut line = 1;
    while index < chars.len() {
        let c = chars[index];
        if c == '\n' {
            line += 1;
            index += 1;
            continue;
        }
        if c.is_whitespace() {
            index += 1;
            continue;
        }
        if c == '/' && chars.get(index + 1) == Some(&'/') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if c == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            let mut depth = 1;
            while index < chars.len() && depth > 0 {
                if chars[index] == '\n' {
                    line += 1;
                    index += 1;
                } else if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                    depth += 1;
                    index += 2;
                } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            continue;
        }
        if matches!(c, '"' | '\'' | '`') {
            let quote = c;
            let token_line = line;
            index += 1;
            while index < chars.len() {
                if chars[index] == '\n' {
                    line += 1;
                }
                if chars[index] == '\\' && quote != '`' {
                    index += 2;
                    continue;
                }
                let end = chars[index] == quote;
                index += 1;
                if end {
                    break;
                }
            }
            tokens.push(ScriptToken {
                text: "string".to_string(),
                line: token_line,
            });
            continue;
        }
        let start = index;
        if c == ':' && chars.get(index + 1) == Some(&':') {
            index += 2;
        } else if c.is_alphabetic() || c == '_' {
            index += 1;
            while index < chars.len() && (chars[index].is_alphanumeric() || chars[index] == '_') {
                index += 1;
            }
        } else if c.is_ascii_digit() {
            index += 1;
            while index < chars.len() && chars[index].is_ascii_digit() {
                index += 1;
            }
        } else {
            index += 1;
        }
        tokens.push(ScriptToken {
            text: chars[start..index].iter().collect(),
            line,
        });
    }
    tokens
}

/// Converts the engine's ordinary values to the opaque Object returned by a column.
// Note: values without a Rust primitive counterpart remain Dynamic inside the Any box.
fn dynamic_into_any(value: Dynamic) -> Box<dyn Any + Send> {
    if value.is::<i64>() {
        Box::new(value.try_cast::<i64>().unwrap())
    } else if value.is::<f64>() {
        Box::new(value.try_cast::<f64>().unwrap())
    } else if value.is::<bool>() {
        Box::new(value.try_cast::<bool>().unwrap())
    } else if value.is::<char>() {
        Box::new(value.try_cast::<char>().unwrap())
    } else if value.is::<ImmutableString>() {
        Box::new(value.try_cast::<ImmutableString>().unwrap().to_string())
    } else if value.is::<()>() {
        Box::new(())
    } else {
        Box::new(value)
    }
}

/// The text of an engine value, as the log takes it.
fn rhai_value_text(value: &Dynamic) -> String {
    value.to_string()
}

/// The text's SHA-256 as lowercase hex, as the original's `sha256` gives it.
pub fn sha256(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(s.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}
