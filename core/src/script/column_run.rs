//! Runs a custom-column script on one row within a time limit, so a script that
//! never ends cannot hold the thread painting the table.

use std::sync::LazyLock;

use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::utilities::Utilities;
use crate::script::script_runner;
use crate::script::table_column_fn::TableColumnFn;

/// What became of one run.
// Note: Java's nested `ColumnRun.Outcome` is module-level here, since Rust has no nested
// types; DONE/TIMEOUT become Rust's CamelCase variants. Copy/PartialEq give the same value use as a
// Java enum constant.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Timeout,
}

const LIMIT_MILLIS: i64 = 1000;
// Note: Java's static final RUNNER is made when the class is loaded; a LazyLock makes it on
// first use, which is the same single instance for every call.
static RUNNER: LazyLock<script_runner::ScriptRunner> =
    LazyLock::new(|| script_runner::ScriptRunner::new_with_grace(LIMIT_MILLIS, 100));

// Note: Java's private constructor keeps the class from being instantiated; a Rust module has
// nothing to instantiate, so it has no counterpart here.

/// The time limit in whole seconds, for a message.
pub fn limit_seconds() -> i64 {
    RUNNER.timeout_seconds()
}

/// What a script computed, or how it failed.
///
/// Java record `Result(Outcome outcome, Object value, Throwable thrown)`.
// Note: Java's nullable Object value and Throwable thrown are Options, where None is null; the
// Object is the opaque `Box<dyn Any + Send>` table_column_fn documents, and a Throwable is carried as
// its rendered message, as ScriptRunner does. Java's record also generates equals/hashCode, but an
// opaque value has no equality here, so none is derived.
// Note: Java's TableColumnFn.column declares `throws Exception`, which ScriptRunner.call catches
// into `thrown`; the Rust trait reports that same failure as the Err of its Result, so a failed column
// is `Some(Err(_))` in `value`, while a panic stays the `thrown` this record keeps. The record's
// fields are still ScriptRunner.Result's own, as the Java record's are.
pub struct Result {
    pub outcome: Outcome,
    pub value: Option<
        std::result::Result<
            Box<dyn std::any::Any + Send>,
            Box<dyn std::error::Error + Send + Sync>,
        >,
    >,
    pub thrown: Option<String>,
}

/// Run the script. One that runs past the limit is TIMEOUT; one that throws reports it in its cell.
// Note: Java passes the column fn, the request response and the utilities by reference; the run
// happens on the runner's own thread, which must be 'static, so each is owned here. The column fn is
// the `Box<dyn TableColumnFn>` a holder keeps it as, as script::custom_action_fn documents.
pub fn value(
    r#fn: Box<dyn TableColumnFn + Send>,
    rr: HttpRequestResponse,
    utilities: Utilities,
) -> Result {
    let ran = RUNNER.call(move || r#fn.column(&rr, &utilities), || false);
    if ran.outcome != script_runner::Outcome::Done {
        return Result {
            outcome: Outcome::Timeout,
            value: None,
            thrown: None,
        };
    }
    Result {
        outcome: Outcome::Done,
        value: ran.value,
        thrown: ran.thrown,
    }
}
