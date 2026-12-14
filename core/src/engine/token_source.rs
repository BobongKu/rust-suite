//! Where a scan gets the bearer token it sends. One job: obtain a token. How
//! one is asked for (client credentials today, another grant tomorrow) is the
//! implementation's business, so the scan's session handling never changes.

// Note: Rust has no nested type declarations; TokenSource.Token is the module-level Token.
/// A token and the moment, in epoch milliseconds, it stops being accepted.
///
/// Java record `Token(String value, long expiresAtMillis)`.
// Note: Java's record generates equals/hashCode; PartialEq/Eq give the component-wise value
// equality. Its value()/expiresAtMillis() accessors are the public fields below.
#[derive(PartialEq, Eq)]
pub struct Token {
    pub value: String,
    pub expires_at_millis: i64,
}

// Note: Rust has no nested interface; TokenSource is this module-level trait. Send + Sync keep
// a source usable from the scan's threads, as Java's references are. Java's `throws Exception` on
// fetch becomes std::io::Result, which carries the same message; the failure handling is unchanged.
pub trait TokenSource: Send + Sync {
    /// Ask for a fresh token. Throws with a message fit for the task log, never with a secret in it.
    fn fetch(&self) -> std::io::Result<Token>;

    /// A few words for the task log: who the token is for.
    fn describe(&self) -> String;
}
