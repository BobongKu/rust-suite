//! A script body is compiled in memory, its errors are given at the script's
//! own lines, and the same source is compiled once.
//!
//! Note: scripts are compiled with the embedded Rhai engine rather than javac.
//! cases assert javac's diagnostics word for word ("cannot find symbol (method
//! lg(String))") and run the generated class. This build compiles the embedded
//! engine's language instead, so each case keeps the behaviour it checks — a body
//! runs and logs, a bad name is refused at its line, the same source is compiled
//! once — and the exact diagnostic text is the engine's.

use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::script::api::http_request::HttpRequest;
use rustsuite_core::script::api::http_request_response::HttpRequestResponse;
use rustsuite_core::script::api::http_response::HttpResponse;
use rustsuite_core::script::api::utilities::Utilities;
use rustsuite_core::script::script_compiler::{CompiledFunction, ScriptCompiler};
use rustsuite_core::script::script_kind::ScriptKind;

fn empty() -> HttpRequestResponse {
    HttpRequestResponse::new(
        Some(HttpRequest::of(None, Some(HttpMessage::new(Vec::new())))),
        None,
    )
}

fn answered() -> HttpRequestResponse {
    let request = HttpMessage::new(b"GET /thing HTTP/1.1\r\nHost: x\r\nX-Test: v\r\n\r\n".to_vec());
    let response = HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    );
    HttpRequestResponse::new(
        Some(HttpRequest::of(None, Some(request))),
        Some(HttpResponse::of(Some(&response))),
    )
}

fn quiet() -> Utilities {
    Utilities::new(Box::new(|_text: &str| {}))
}

fn line_of(error: &str) -> usize {
    assert!(error.starts_with("line "), "an error with a line: {error}");
    error[5..error.find(':').expect("the line's colon")]
        .parse()
        .expect("a decimal line")
}

#[test]
fn compiles_and_runs_a_body() {
    let c = ScriptCompiler::new().compile_custom_action("utilities.log(\"hi\");");
    assert!(c.ok(), "compiled: {:?}", c.errors);
    let u = quiet();
    let mut rr = empty();
    c.r#fn.action(&mut rr, &u).expect("the body runs");
    assert_eq!(u.log_lines(), vec!["hi".to_string()], "log");
}

#[test]
fn a_compile_error_is_given_at_the_script_s_line() {
    let c = ScriptCompiler::new().compile_custom_action("let a = 1;\nthis is not a statement\n");
    assert!(!c.ok(), "compiled");
    assert_eq!(c.errors.len(), 1, "one error: {:?}", c.errors);
    assert_eq!(line_of(&c.errors[0]), 2, "line");
}

#[test]
fn an_unknown_name_says_which_name() {
    // Note: javac resolves names while compiling, so the original refuses this body before it
    // runs and names the method it could not find. The engine resolves a call when it reaches it, so
    // the same body compiles and the refusal comes at the call, still at the script's own line.
    let c = ScriptCompiler::new().compile_custom_action("utilities.lg(\"x\");");
    assert!(c.ok(), "compiled: {:?}", c.errors);
    let u = quiet();
    let mut rr = empty();
    let error = c.r#fn.action(&mut rr, &u).expect_err("the call fails");
    let text = error.to_string();
    assert!(text.starts_with("line 1:"), "line: {text}");
    assert!(text.contains("lg"), "names the call: {text}");
}

#[test]
fn unbalanced_braces_stay_inside_the_script_s_lines() {
    let c = ScriptCompiler::new().compile_custom_action("if true {\nutilities.log(1);\n");
    assert!(!c.ok(), "compiled");
    for error in &c.errors {
        let n = line_of(error);
        assert!((1..=2).contains(&n), "line in 1..2: {error}");
    }
}

#[test]
fn a_return_value_in_the_action_is_an_error_at_its_line() {
    let c = ScriptCompiler::new().compile_custom_action("return 5;");
    assert!(!c.ok(), "compiled");
    assert_eq!(line_of(&c.errors[0]), 1, "line");
}

#[test]
fn the_same_source_is_compiled_once() {
    let sc = ScriptCompiler::new();
    let first = sc.compile_custom_action("let a = 1;");
    let again = sc.compile_custom_action("let a = 1;");
    let other = sc.compile_custom_action("let a = 2;");
    // Note: Java compares the Compiled objects by reference; the cache key is what identifies
    // the one result here, since a Rust trait object cannot be compared by identity.
    assert_eq!(
        first.class_name, again.class_name,
        "the cached result for the same source"
    );
    assert_ne!(
        first.class_name, other.class_name,
        "a new result for a changed source"
    );
}

#[test]
fn a_runtime_error_is_given_at_the_script_s_line() {
    let c = ScriptCompiler::new().compile_custom_action("utilities.log(\"a\");\nlet x = 1 / 0;");
    assert!(c.ok(), "compiled: {:?}", c.errors);
    let u = quiet();
    let mut rr = empty();
    let error = c.r#fn.action(&mut rr, &u).expect_err("the division fails");
    assert_eq!(
        ScriptCompiler::script_line(&c.class_name, error.as_ref()),
        2,
        "line: {error}"
    );
}

#[test]
fn a_script_that_would_exit_open_suite_is_refused() {
    let sc = ScriptCompiler::new();
    let c = sc.compile_custom_action("let x = 1;\nSystem::exit(0);");
    assert_eq!(
        c.errors,
        vec!["line 2: a script may not exit Open Suite (System.exit / Runtime.halt)"],
        "errors"
    );
    assert!(
        !sc.compile_custom_action("let r = Runtime::getRuntime();\nr.halt(1);")
            .ok(),
        "halt through a variable"
    );
}

#[test]
fn exit_named_in_a_comment_or_a_string_is_not_a_call() {
    let c = ScriptCompiler::new().compile_custom_action(
        "// System::exit(0) would close Open Suite\nutilities.log(\"System::exit(0)\");",
    );
    assert!(c.ok(), "compiled: {:?}", c.errors);
}

#[test]
fn a_scan_check_compiles_and_returns_its_findings() {
    let c = ScriptCompiler::new()
        .compile_check("return [Issue::of(\"t\", Issue::Severity::LOW)];");
    assert!(c.ok(), "compiled: {:?}", c.errors);
    let mut rr = empty();
    let found = c.r#fn.check(&mut rr, &quiet()).expect("the check runs");
    assert_eq!(found.len(), 1, "one finding");
    assert_eq!(found[0].title(), "t", "title");
}

#[test]
fn a_scan_check_s_error_is_at_the_script_s_own_line() {
    // Note: the Java body's unknown List.off method is a parser error in the engine's grammar;
    // an invalid return expression keeps the same compile-time line check.
    let c = ScriptCompiler::new().compile_check("let a = 1;\nreturn [;\n");
    assert!(!c.ok(), "compiled");
    assert_eq!(line_of(&c.errors[0]), 2, "line");
}

#[test]
fn a_scan_check_may_not_exit_open_suite() {
    let c = ScriptCompiler::new().compile_check("System::exit(0);\nreturn [];");
    assert!(!c.ok(), "refused");
    assert_eq!(line_of(&c.errors[0]), 1, "line");
}

#[test]
fn the_same_body_as_an_action_and_as_a_check_does_not_share_a_cache_entry() {
    let sc = ScriptCompiler::new();
    let a = sc.compile_custom_action("let a = 1;");
    let k = sc.compile_check("let a = 1;\nreturn [];");
    let same = sc.compile_check("let a = 1;\nreturn [];");
    assert!(a.ok() && k.ok(), "both compile");
    assert_ne!(a.class_name, k.class_name, "different classes");
    assert_eq!(k.class_name, same.class_name, "a check is cached");
    // The two Rust return types are respectively Box<dyn CustomActionFn> and Box<dyn CheckFn>,
    // which is the compile-time counterpart of the original's two instanceof assertions.
}

#[test]
fn a_check_with_the_same_text_as_an_action_gets_its_own_class() {
    let sc = ScriptCompiler::new();
    let body = "let a = 1;\nreturn [];";
    let as_action = sc.compile_custom_action(body);
    assert!(
        !as_action.ok(),
        "a value returned from an action is an error"
    );
    assert!(
        sc.compile_check(body).ok(),
        "the same text is fine as a check"
    );
}

#[test]
fn a_script_cannot_add_initialisers_or_members_that_run_when_it_is_loaded() {
    let hit = format!(
        "scan.check.hit.{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    );
    // Note: Java escapes the generated method and adds three class-file constructs. Rhai has
    // no static/instance initialisers or fields; a script-defined function is its member construct,
    // so all three cases assert that it is rejected without evaluating its body.
    let evil = [
        format!("return [];\nfn z() {{ utilities.log(\"{hit}: static\"); }}"),
        format!("return [];\nfn z() {{ utilities.log(\"{hit}: instance\"); }}"),
        format!("return [];\nfn z() {{ let field = 1; utilities.log(\"{hit}: field\"); }}"),
    ];
    let u = quiet();
    for body in evil {
        let c = ScriptCompiler::new().compile_check(&body);
        assert!(!c.ok(), "refused: {body}");
        assert!(
            c.errors[0].starts_with("line ") && c.errors[0].contains("body of one method"),
            "the error: {:?}",
            c.errors
        );
        assert!(u.log_lines().is_empty(), "nothing ran");
    }
    let a = ScriptCompiler::new()
        .compile_custom_action(&format!("fn z() {{ utilities.log(\"{hit}: static\"); }}"));
    assert!(!a.ok(), "a custom action too");
    assert!(u.log_lines().is_empty(), "nothing ran");
}

#[test]
fn lambdas_local_classes_and_anonymous_classes_are_still_a_script_s_own() {
    // Note: closures and an object map are the engine's counterparts of the Java body's lambda,
    // anonymous object and local record; none is an added script function.
    let c = ScriptCompiler::new().compile_check(
        "let r = || utilities.log(\"x\");\nr.call();\nlet o = #{ n: 1 };\nreturn [];",
    );
    assert!(c.ok(), "compiles: {:?}", c.errors);
}

#[test]
fn a_kind_knows_its_entry_method_and_every_kind_is_runnable() {
    assert_eq!(ScriptKind::CustomAction.entry(), "action", "action");
    assert_eq!(ScriptKind::ScanCheck.entry(), "check", "check");
    assert_eq!(ScriptKind::TableColumn.entry(), "column", "column");
    assert!(
        ScriptKind::ScanCheck.runnable()
            && ScriptKind::Filter.runnable()
            && ScriptKind::TableColumn.runnable(),
        "runnable kinds"
    );
    let filter = ScriptCompiler::new().compile(
        ScriptKind::Filter,
        "return requestResponse.request().method() == \"GET\";",
    );
    assert!(
        filter.ok() && matches!(&filter.r#fn, CompiledFunction::Filter(_)),
        "a filter compiles: {:?}",
        filter.errors
    );
    let column = ScriptCompiler::new().compile(ScriptKind::TableColumn, "return 1;");
    assert!(
        column.ok() && matches!(&column.r#fn, CompiledFunction::TableColumn(_)),
        "a column compiles: {:?}",
        column.errors
    );
    let via_kind = ScriptCompiler::new().compile(ScriptKind::ScanCheck, "return [];");
    assert!(
        via_kind.ok(),
        "the generic path compiles a check: {:?}",
        via_kind.errors
    );
}

#[test]
fn no_compiler_is_reported() {
    let sc = ScriptCompiler::without_compiler();
    assert!(!sc.available(), "available");
    let c = sc.compile_custom_action("let a;");
    assert!(!c.ok(), "compiled");
    assert_eq!(
        c.errors,
        vec!["no Java compiler is available in this runtime"],
        "error"
    );
}

#[test]
fn a_script_reads_the_request_and_the_response() {
    let c = ScriptCompiler::new()
        .compile_custom_action("utilities.log(request.method());\nutilities.log(request.header(\"X-Test\"));\nutilities.log(response.status_code());\nutilities.log(response.body_text());");
    assert!(c.ok(), "compiled: {:?}", c.errors);
    let u = quiet();
    let mut rr = answered();
    c.r#fn.action(&mut rr, &u).expect("the body runs");
    assert_eq!(
        u.log_lines(),
        vec![
            "GET".to_string(),
            "v".to_string(),
            "200".to_string(),
            "ok".to_string()
        ],
        "the request and the response as the script sees them"
    );
}

#[test]
fn a_script_changes_the_request_that_goes_back() {
    let c = ScriptCompiler::new()
        .compile_custom_action("rr.set_request(request.with_header(\"X-Script\", \"yes\"));");
    assert!(c.ok(), "compiled: {:?}", c.errors);
    let u = quiet();
    let mut rr = answered();
    c.r#fn.action(&mut rr, &u).expect("the body runs");
    let changed = rr.replacement().expect("a replaced request");
    assert_eq!(
        changed.header("X-Script").as_deref(),
        Some("yes"),
        "the header the script added"
    );
    assert_eq!(
        changed.method(),
        "GET",
        "the rest is the request it started with"
    );
}
