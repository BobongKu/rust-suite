//! A source of payload strings for one payload set.
//!
//! Each generator owns a small configuration panel and can both report its
//! payload count (cheaply, for the live labels on the payloads tab) and
//! materialise the payloads when an attack runs.

// Note: Swing's JComponent is represented by the existing opaque UI type.
use crate::core::extension_hooks::JComponent;

use super::attack_type::AttackType;
use super::payload_chain::PayloadChain;

/// Hard limit on how many payloads a single set will materialise.
// Note: Java's interface constant is exposed as a module constant in Rust.
pub const CAP: i32 = 100_000;

// Note: Java's interface maps to a trait; nullable values map to Option,
// List<String> maps to Vec<String>, and Runnable maps to a boxed Send + Sync callback.
pub trait PayloadGenerator {
    /// User-visible type name, exactly as it appears in the combo.
    fn label(&self) -> String;

    /// The configuration panel shown when this type is selected.
    fn config(&self) -> JComponent;

    /// Materialised payloads, capped at `CAP`.
    fn generate(&self) -> Vec<String>;

    /// Payload count, or -1 when the count is unknown or unbounded.
    fn count(&self) -> i32;

    /// A chain when this type takes each payload from the answer to the one
    /// before; None for the usual kind, whose payloads are known before the
    /// attack starts. `base` is the value of the position it is for.
    fn chain(&self, _base: &str) -> Option<Box<dyn PayloadChain>> {
        None
    }

    /// What stops this type being used with `attack_type`, or is wrong with its
    /// settings, to be said before the attack starts; else None.
    fn problem(&self, _attack_type: AttackType) -> Option<String> {
        None
    }

    /// Register a callback fired whenever the configuration changes.
    fn on_change(&mut self, _r: Option<Box<dyn Fn() + Send + Sync>>) {}

    /// Supply the base items that transforming generators (character and case
    /// substitution) work from. Ignored by generators that produce their own
    /// payloads.
    fn set_base(&mut self, _base: Option<Vec<String>>) {}
}
