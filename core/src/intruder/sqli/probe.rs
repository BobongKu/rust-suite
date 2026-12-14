//! One detection payload and what it is meant to show.

use super::technique::Technique;

/// One detection payload and what it is meant to show.
///
/// Java record `Probe(String text, Technique technique, String context, String pair, Role role,
/// int delaySeconds, int priority, String note)`.
///
/// - `text`: the value sent in place of the marked position
/// - `technique`: how it shows anything
/// - `context`: what surrounds the value in the query: number, single (a single-quoted string) or double
/// - `pair`: links the two variants of one boolean test; empty for other probes
/// - `role`: which variant of the pair this is; None for other probes
/// - `delay_seconds`: the wait a TIME probe asks for; 0 for other probes
/// - `priority`: 1 (the most likely to show something) to 9; lists run from 1 up
/// - `note`: what it tests, in plain words
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub text: String,
    pub technique: Technique,
    pub context: String,
    pub pair: String,
    pub role: Option<Role>,
    pub delay_seconds: i32,
    pub priority: i32,
    pub note: String,
}

/// Which variant of a boolean pair a probe is.
// Note: Rust has no nested type declarations; Java's Probe.Role is this module-level enum.
// The variants keep Java's constant names, so Debug prints the word Enum.name() prints.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    TRUE,
    FALSE,
}

/// The longest wait any probe may ask for.
pub const MAX_DELAY_SECONDS: i32 = 5;

// Note: Java's package-private statics, so they stay inside the package (this module's
// parent); their callers in that package are not ported yet, so the unused-code lint is silenced
// instead of widening their visibility.
#[allow(dead_code)]
pub(super) const MOST_LIKELY: i32 = 1;
#[allow(dead_code)]
pub(super) const LEAST_LIKELY: i32 = 9;
