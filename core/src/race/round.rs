use super::outcome::Outcome;

/// One round: every request's outcome, whether the meeting timed out, and the spread of the release (-1 if not measured).
///
/// Java record `Round(int number, List<Outcome> outcomes, boolean timedOut, long spreadNanos)`.
// Note: the record's accessors number(), outcomes(), timedOut() and spreadNanos() are the
// public fields, and its generated canonical constructor is the struct literal. Java's record also
// generates equals/hashCode, but Outcome contains HttpClient.Result which has no PartialEq/Eq in
// Rust, so no PartialEq/Eq is derived here.
pub struct Round {
    pub number: i32,
    pub outcomes: Vec<Outcome>,
    pub timed_out: bool,
    pub spread_nanos: i64,
}

impl Round {
    pub fn spread_millis(&self) -> f64 {
        if self.spread_nanos < 0 {
            -1.0
        } else {
            self.spread_nanos as f64 / 1_000_000.0
        }
    }
}
