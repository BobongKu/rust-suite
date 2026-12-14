use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::issue::Issue;
use crate::script::api::utilities::Utilities;

/// A scan check: looks at one request and response and returns what it found.
// Note: Java interface → object-safe Rust trait; a Java CheckFn reference is a &dyn CheckFn, and
// Compiled<CheckFn> holds the check as a Box<dyn CheckFn>.
// Note: Java's checked `throws Exception` is the Err of the Result below, so a check that fails
// reports it the way Java's throw does; List<Issue> is a Vec<Issue>.
// Note: neither parameter is ever null in Java (ScanChecks makes both), so they stay plain
// references rather than Option. base is &mut because Java hands a mutable HttpRequestResponse,
// whose setRequest changes it.
// Note: ScanChecks shares a compiled check between its worker and ScriptRunner's 'static
// threads through an Arc, so the Java interface's unconstrained object reference needs these bounds.
pub trait CheckFn: Send + Sync {
    fn check(
        &self,
        base: &mut HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<Vec<Issue>, Box<dyn std::error::Error + Send + Sync>>;
}
