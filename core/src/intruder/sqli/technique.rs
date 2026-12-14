//! How a probe shows that a value reaches a database query.

// Note: Java enums carry identity equality and are never mutated; Clone/Copy/PartialEq/Eq
// give the same value semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Technique {
    /// A broken statement makes the database complain in its answer.
    Error,
    /// A true and a false variant of one test, which should be answered differently.
    Boolean,
    /// A delay the answer should show.
    Time,
}
