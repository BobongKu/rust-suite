//! The four Intruder attack strategies and how they consume payload sets.

use std::fmt;

// Note: Java enums carry identity equality and are never mutated; Clone/Copy/PartialEq/Eq
// give the same value semantics for the `this == PITCHFORK` comparisons below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttackType {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl AttackType {
    /// Number of payload sets this attack uses for a given position count.
    pub fn set_count(self, positions: i32) -> i32 {
        if self == AttackType::Pitchfork || self == AttackType::ClusterBomb {
            std::cmp::max(1, positions)
        } else {
            1
        }
    }

    /// Total number of requests for the given position count and set sizes.
    pub fn request_count(self, positions: i32, sizes: &[i32]) -> i64 {
        if sizes.is_empty() {
            return 0;
        }
        match self {
            // Note: Java's long arithmetic wraps silently; Rust panics on overflow in debug
            // builds, so this multiplication is explicitly wrapping to keep the Java result.
            AttackType::Sniper => (positions as i64).wrapping_mul(Self::non_neg(sizes[0]) as i64),
            AttackType::BatteringRam => Self::non_neg(sizes[0]) as i64,
            AttackType::Pitchfork => {
                let mut min = i64::MAX;
                let mut i: i32 = 0;
                while i < positions && i < sizes.len() as i32 {
                    min = std::cmp::min(min, Self::non_neg(sizes[i as usize]) as i64);
                    i += 1;
                }
                if min == i64::MAX { 0 } else { min }
            }
            AttackType::ClusterBomb => {
                let mut product: i64 = 1;
                let mut overflow = false;
                let mut i: i32 = 0;
                while i < positions && i < sizes.len() as i32 {
                    let n = Self::non_neg(sizes[i as usize]);
                    // an empty set makes the whole product 0, even after an overflow
                    if n == 0 {
                        return 0;
                    }
                    // Note: Math.multiplyExact throws ArithmeticException; checked_mul
                    // returns None and leaves `product` untouched, exactly as in Java.
                    match product.checked_mul(n as i64) {
                        Some(p) => product = p,
                        None => overflow = true,
                    }
                    i += 1;
                }
                if overflow { i64::MAX } else { product }
            }
        }
    }

    fn non_neg(n: i32) -> i32 {
        std::cmp::max(n, 0)
    }

    pub fn ordered() -> [AttackType; 4] {
        [
            AttackType::Sniper,
            AttackType::BatteringRam,
            AttackType::Pitchfork,
            AttackType::ClusterBomb,
        ]
    }
}

// Note: Java's `private final String label` is a compile-time constant, so it lives in
// `toString` as a literal match instead of an allocated field.
// Note: Java's `@Override public String toString()` maps to Display.
impl fmt::Display for AttackType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AttackType::Sniper => "Sniper attack",
            AttackType::BatteringRam => "Battering ram attack",
            AttackType::Pitchfork => "Pitchfork attack",
            AttackType::ClusterBomb => "Cluster bomb attack",
        })
    }
}
