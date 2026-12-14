use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::core::http_mode::HttpMode;
use crate::core::request_writer::RequestWriter;

use super::hold::Hold;
use super::release_strategy::ReleaseStrategy;
use super::rendezvous::Rendezvous;

// Note: Java's private static final field is module-level because the lambda it feeds becomes
// a private Rust type below.
const HELD: usize = 1;

/// HTTP/1: every request is written except its last byte, then it waits; when all are ready the last
/// bytes are written one after another in a tight loop. The server cannot begin on a request before its
/// last byte, so all begin within microseconds of each other.
pub struct LastByteRelease;

impl ReleaseStrategy for LastByteRelease {
    fn id(&self) -> &'static str {
        "last-byte"
    }

    fn title(&self) -> &'static str {
        "Last byte"
    }

    fn help(&self) -> &'static str {
        "Opens every connection first, sends all but the last byte of each request, then sends the last bytes together. HTTP/1 only."
    }

    fn supports(&self, mode: HttpMode) -> bool {
        mode == HttpMode::Http1
    }

    fn hold(&self, rendezvous: Arc<Rendezvous>, index: usize) -> Hold {
        let writer = LastByteWriter {
            used: AtomicBool::new(false),
            rendezvous,
            index,
        };
        Hold {
            writer: Some(Arc::new(writer)),
            gate: None,
        }
    }
}

// Note: this state is Java's AtomicBoolean plus the RequestWriter lambda's captured
// rendezvous and index. A named private type is needed because RequestWriter is a Rust trait
// rather than a functional interface.
struct LastByteWriter {
    used: AtomicBool,
    rendezvous: Arc<Rendezvous>,
    index: usize,
}

// Note: Java's release lambda captures the write call's OutputStream and request. Rust's
// Rendezvous::Runnable is instead 'static + Send + Sync, while RequestWriter lends those values
// only for the blocking call. Release keeps the same captured values on that call's stack, and
// ReleasePtr is their lifetime-erased pointer. park runs the action exactly once before returning,
// or returns Aborted without running it, so no dereference can outlive the call; its monitor also
// serializes the head write with the release write. std::io::Write has no Send bound, hence this
// scoped transfer is necessary to preserve Java's release-on-the-rendezvous-thread behavior.
struct Release<'a> {
    out: &'a mut dyn Write,
    request: &'a [u8],
    cut: usize,
}

#[derive(Clone, Copy)]
struct ReleasePtr(*mut ());

// SAFETY: used only for the scoped Release described above; Rendezvous executes the captured action
// at most once and finishes it before the blocking writer returns.
unsafe impl Send for ReleasePtr {}
// SAFETY: the action has exclusive access to Release and is not executed concurrently.
unsafe impl Sync for ReleasePtr {}

impl RequestWriter for LastByteWriter {
    fn write(&self, out: &mut dyn Write, request: &[u8]) -> io::Result<()> {
        // A hold serves one exchange; a resend, a redirect or a request too short to split is written at once.
        if request.len() <= HELD
            || !self
                .used
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.rendezvous.withdraw(self.index);
            out.write_all(request)?;
            return Ok(());
        }
        let cut = request.len() - HELD;
        out.write_all(&request[..cut])?;
        out.flush()?;
        let failed = Arc::new(Mutex::new(None));
        let mut release = Release { out, request, cut };
        let release_ptr = ReleasePtr((&mut release as *mut Release<'_>).cast());
        let failed_in_action = Arc::clone(&failed);
        let parked = self.rendezvous.park(
            self.index,
            Arc::new(move || {
                // Keep the Send + Sync wrapper whole in this closure rather than capturing only
                // its raw-pointer field.
                let release_ptr = release_ptr;
                // SAFETY: ReleasePtr points to the live Release on the blocked writer's stack;
                // Rendezvous runs this action before that writer can return from park.
                let release = unsafe { &mut *(release_ptr.0 as *mut Release<'_>) };
                let result = release
                    .out
                    .write_all(&release.request[release.cut..release.cut + HELD])
                    .and_then(|()| release.out.flush());
                if let Err(e) = result {
                    *failed_in_action.lock().unwrap() = Some(e);
                }
            }),
        );
        if parked.is_err() {
            return Err(io::Error::other(
                "the group was not sent: the others did not get ready in time, or it was cancelled",
            ));
        }
        // Note: Rendezvous::park has no InterruptedException in Rust, so Java's interrupt /
        // "cancelled" branch has no counterpart here.
        if let Some(e) = failed.lock().unwrap().take() {
            return Err(e);
        }
        Ok(())
    }
}
