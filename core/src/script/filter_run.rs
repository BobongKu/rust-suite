//! Runs a filter script on one item within a time limit, so that a script that
//! never ends cannot hold the thread that filters the history table.

use std::sync::LazyLock;

use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::utilities::Utilities;
use crate::script::filter_fn::FilterFn;
use crate::script::script_runner;

/// What became of one run.
// Note: Java's nested `FilterRun.Outcome` is module-level here, since Rust has no nested types;
// SHOWN/HIDDEN/TIMEOUT become Rust's CamelCase variants. Copy/PartialEq give the same value use as a
// Java enum constant.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Shown,
    Hidden,
    Timeout,
}

const LIMIT_MILLIS: i64 = 1000;
// A short grace: the caller is usually the UI thread, and a script that ignores the interrupt is left running.
// Note: Java's static final RUNNER is made when the class is loaded; a LazyLock makes it on first
// use, which is the same single instance for every call.
static RUNNER: LazyLock<script_runner::ScriptRunner> =
    LazyLock::new(|| script_runner::ScriptRunner::new_with_grace(LIMIT_MILLIS, 100));

// Note: Java's private constructor keeps the class from being instantiated; a Rust module has
// nothing to instantiate, so it has no counterpart here.

/// The time limit in whole seconds, for a message.
pub fn limit_seconds() -> i64 {
    RUNNER.timeout_seconds()
}

/// Run the script. One that throws counts as hiding the item; one that runs past the limit is TIMEOUT.
// Note: Java passes the filter, the request response and the utilities by reference; the run
// happens on the runner's own thread, which must be 'static, so each is owned here. The filter is the
// `Box<dyn FilterFn>` a compiled filter is held as, as script::custom_action_fn documents.
pub fn matches(
    r#fn: Box<dyn FilterFn + Send>,
    rr: HttpRequestResponse,
    utilities: Utilities,
) -> Outcome {
    let ran = RUNNER.call(move || r#fn.matches(&rr, &utilities), || false);
    if ran.outcome != script_runner::Outcome::Done {
        return Outcome::Timeout;
    }
    // Note: Java's FilterFn.matches declares `throws Exception`, which ScriptRunner.call catches
    // into `thrown`; the Rust trait reports that same failure as the Err of its Result, so `value` is
    // Java's Boolean or the failed matches, while a panic is still the `thrown` ScriptRunner carries.
    // Boolean.TRUE.equals(ran.value()) is then `Some(Ok(true))`, which makes a null, a false or a
    // failed value hidden, and a null thrown is `ran.thrown.is_none()`.
    if ran.thrown.is_none() && matches!(ran.value, Some(Ok(true))) {
        Outcome::Shown
    } else {
        Outcome::Hidden
    }
}
