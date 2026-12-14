//! How one run ended: the output, the error (null when OK), and the request the
//! script asked for, which is kept only when the run ended OK.

use crate::core::http_message::HttpMessage;

/// How one run ended: the output, the error (null when OK), and the request the
/// script asked for, which is kept only when the run ended OK.
///
/// Java record `RunResult(Status status, List<String> log, boolean logCut, String error, long millis, HttpMessage newRequest)`.
// Note: Java's record generates equals/hashCode; one component is an HttpMessage, which has
// Java's identity equality and no PartialEq in Rust, so no PartialEq/Eq is derived here.
// Note: Java's nullable String error and HttpMessage newRequest are Options, where None is null.
pub struct RunResult {
    pub status: Status,
    pub log: Vec<String>,
    pub log_cut: bool,
    pub error: Option<String>,
    pub millis: i64,
    pub new_request: Option<HttpMessage>,
}

// Note: Rust has no nested type declarations; Java's RunResult.Status is this module-level enum.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
// Note: the variants keep Java's constant names, hence the allow.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    OK,
    FAILED,
    TIMEOUT,
    STOPPED,
}

impl RunResult {
    // Note: Java's package-private static factory. List.of() is an empty Vec, the null
    // newRequest is None, and `error` is not null here, as in Java.
    // Note: its only Java caller, ScriptEngine, is not ported yet, so it is kept unread.
    #[allow(dead_code)]
    pub(crate) fn failed(status: Status, error: String) -> RunResult {
        RunResult {
            status,
            log: Vec::new(),
            log_cut: false,
            error: Some(error),
            millis: 0,
            new_request: None,
        }
    }
}
