use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::core::http_mode::HttpMode;
use crate::core::start_gate::StartGate;

use super::hold::Hold;
use super::release_strategy::ReleaseStrategy;
use super::rendezvous::Rendezvous;

/// Any protocol: every send waits before it begins and all begin together. Connections are made after the
/// release, so the spread is wider than for `LastByteRelease`; it is the way for HTTP/2, whose
/// framing the Java client owns.
pub struct StartTogether;

impl ReleaseStrategy for StartTogether {
    fn id(&self) -> &'static str {
        "start-together"
    }

    fn title(&self) -> &'static str {
        "Start together"
    }

    fn help(&self) -> &'static str {
        "Starts all requests at the same moment, then each connects and sends. Works for HTTP/1 and HTTP/2, but is not a single packet."
    }

    fn supports(&self, _mode: HttpMode) -> bool {
        true
    }

    fn measures_release(&self) -> bool {
        false
    }

    fn hold(&self, rendezvous: Arc<Rendezvous>, index: usize) -> Hold {
        let gate = Gate {
            used: AtomicBool::new(false),
            rendezvous,
            index,
        };
        Hold {
            writer: None,
            gate: Some(Arc::new(gate)),
        }
    }
}

// Note: this state is Java's AtomicBoolean plus the StartGate lambda's captured rendezvous
// and index. A named private type is needed because StartGate is a Rust trait rather than a
// functional interface.
struct Gate {
    used: AtomicBool,
    rendezvous: Arc<Rendezvous>,
    index: usize,
}

impl StartGate for Gate {
    fn r#await(&self) -> io::Result<()> {
        if !self
            .used
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Ok(());
        }
        if self.rendezvous.park(self.index, Arc::new(|| {})).is_err() {
            // Note: Java turns Rendezvous.Aborted into InterruptedException("cancelled");
            // StartGate's Result carries that checked exception as an io::Error.
            return Err(io::Error::other("cancelled"));
        }
        Ok(())
    }
}
