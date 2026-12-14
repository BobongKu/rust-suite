use super::round::Round;

/// Everything a run produced; `cancelled` when it was stopped before every round was done.
///
/// Java record `RaceReport(List<Round> rounds, boolean cancelled)`.
// Note: the record's accessors rounds() and cancelled() are the public fields, and its
// generated canonical constructor is the struct literal. Java's record also generates
// equals/hashCode, but Round has no PartialEq/Eq in Rust, so no PartialEq/Eq is derived here.
pub struct RaceReport {
    pub rounds: Vec<Round>,
    pub cancelled: bool,
}
