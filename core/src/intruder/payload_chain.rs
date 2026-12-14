use crate::core::http_message::HttpMessage;

/// A payload set whose next payload comes from the answer to the request that
/// carried the last one, so it can only be run one request at a time. One
/// chain serves one run of the attack: it holds what it needs to know of the
/// run so far, and a new run takes a new chain.
// Note: Java interface instance methods take &self, as in core::session_hook; a chain that
// keeps state between calls holds it behind interior mutability.
pub trait PayloadChain {
    /// The payload for the first request, or null when there is none.
    // Note: Java's null String result maps to Option<String>.
    fn first(&self) -> Option<String>;

    /// The payload after the one just sent, from the answer to it, or null when the chain ends.
    // Note: Java's null String result maps to Option<String>; the answer parameter is
    // never null in Java's callers, so it stays a reference.
    fn next(&self, answer: &HttpMessage) -> Option<String>;

    /// The most requests the chain may make.
    fn limit(&self) -> i32;
}
