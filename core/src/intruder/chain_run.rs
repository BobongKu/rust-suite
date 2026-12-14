//! Runs a [`PayloadChain`]: sends each payload and asks the chain for the next from the answer.
//! No Swing, no engine.

use std::fmt;

use crate::core::http_message::HttpMessage;
use crate::intruder::payload_chain::PayloadChain;

/// Why a run ended.
// Note: Rust has no nested type declarations; Java's ChainRun.End is this module-level enum.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value
// use, and the constants become Rust's CamelCase variants.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    NothingFound,
    Limit,
    Stopped,
    Failed,
}

// Note: Java's enum name is what a message prints (NOTHING_FOUND, LIMIT, STOPPED, FAILED);
// Display keeps it.
impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            End::NothingFound => "NOTHING_FOUND",
            End::Limit => "LIMIT",
            End::Stopped => "STOPPED",
            End::Failed => "FAILED",
        })
    }
}

// Note: Rust has no nested record declarations; Java's ChainRun.Ran is this module-level
// struct. Its component accessors are the public fields, and the record's equals/hashCode are
// Clone and PartialEq.
pub struct Ran {
    pub end: End,
    pub sent: i32,
}

// Note: Java's private constructor is unreachable; the class holds only static methods, so it
// is this module's free function.
/// @param send sends one payload and returns its answer, or null when none came
pub fn run(
    chain: &dyn PayloadChain,
    send: &mut dyn FnMut(&str) -> Option<HttpMessage>,
    stopped: &dyn Fn() -> bool,
) -> Ran {
    let mut payload = chain.first();
    let mut sent: i32 = 0;
    while payload.is_some() {
        if stopped() {
            return Ran {
                end: End::Stopped,
                sent,
            };
        }
        if sent >= chain.limit() {
            return Ran {
                end: End::Limit,
                sent,
            };
        }
        let answer = send(payload.as_deref().unwrap());
        sent += 1;
        if answer.is_none() {
            return Ran {
                end: if stopped() { End::Stopped } else { End::Failed },
                sent,
            };
        }
        payload = chain.next(&answer.unwrap());
        if payload.is_none() && stopped() {
            return Ran {
                end: End::Stopped,
                sent,
            };
        }
    }
    Ran {
        end: End::NothingFound,
        sent,
    }
}
