//! Runs code on a thread with a deliberately small stack, so a test can prove
//! that an implementation cannot recurse per input character.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// The probe thread's stack size.
pub const STACK_BYTES: usize = 256 * 1024;

/// How long to wait for the probe before failing.
pub const TIMEOUT_MILLIS: u64 = 30_000;

/// Runs `r` on a [`STACK_BYTES`]-byte stack and returns whatever escaped it,
/// or `None` when it ran to completion.
// Note: Java catches a StackOverflowError; Rust cannot catch a stack
// overflow, so only panics are captured here. An overflow aborts the process.
// The escaped Throwable is carried as its rendered message.
pub fn probe<F>(r: F) -> Option<String>
where
    F: FnOnce() + Send + 'static,
{
    let escaped = Arc::new(Mutex::new(None::<String>));
    let escaped_in = Arc::clone(&escaped);
    let (done_tx, done_rx) = mpsc::channel();

    let probe = thread::Builder::new()
        .name("small-stack-probe".to_string())
        .stack_size(STACK_BYTES)
        .spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(r));
            if let Err(payload) = outcome {
                let message = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                *escaped_in.lock().unwrap() = Some(message);
            }
            let _ = done_tx.send(());
        })
        .expect("small-stack-probe thread");

    match done_rx.recv_timeout(Duration::from_millis(TIMEOUT_MILLIS)) {
        Ok(()) => {
            let _ = probe.join();
        }
        Err(_) => panic!("probe did not finish in {} ms", TIMEOUT_MILLIS),
    }

    let escaped = escaped.lock().unwrap().take();
    escaped
}
