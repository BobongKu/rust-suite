//! A meeting point for a fixed number of parties. Each party parks with an action; when every party has
//! either parked or withdrawn, one thread runs all the parked actions in index order and the parked
//! parties return. The wait has a limit and a way out ([`Rendezvous::abort`]), so nothing waits for ever.
//!
//! The thread that completes the count runs the actions, not each party for itself: the actions then
//! run back to back on one thread, which keeps the spread between them to a few microseconds instead of
//! the wake-up jitter of many threads.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Thrown to a party that parks after the release, or whose wait was cancelled.
// Note: Java's nested `Rendezvous.Aborted` is this module-level struct; its
// RuntimeException message is the Display text. Java's (message, null, false, false) also
// disables the stack trace and suppression, which have no Rust counterpart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aborted;

impl Aborted {
    pub fn new() -> Aborted {
        Aborted
    }
}

impl fmt::Display for Aborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the rendezvous is over")
    }
}

// Note: Rust has no nested type declarations; Java's private enum is module-level here, with
// the same constant order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    OPEN,
    RELEASING,
    DONE,
    ABORTED,
}

// Note: java.lang.Runnable becomes a shareable closure; the Arc is the reference Java's
// actions.clone() keeps, so the claiming thread can call every party's action.
pub type Runnable = Arc<dyn Fn() + Send + Sync + 'static>;

// Note: Java's `final Object lock` guards every field below `deadline`; this struct is that
// monitor's state, declared in the Java field order.
struct Inner {
    deadline: i64,
    actions: Vec<Option<Runnable>>,
    parked: Vec<bool>,
    withdrawn: Vec<bool>,
    released_at: Vec<i64>,
    pending: usize,
    parked_count: usize,
    timed_out: bool,
    state: State,
}

/// A meeting point for a fixed number of parties.
pub struct Rendezvous {
    // Note: Java's monitor and its wait/notifyAll; Rust splits them into a Mutex and a Condvar.
    lock: Mutex<Inner>,
    wake: Condvar,
}

impl Rendezvous {
    pub fn new(parties: usize, timeout_millis: i64) -> Rendezvous {
        if parties < 1 {
            // Note: Java's unchecked IllegalArgumentException("parties") is a panic here.
            panic!("parties");
        }
        // Note: Java long arithmetic wraps; wrapping_* keeps that. nano_time() is
        // System.nanoTime() (see its definition below).
        let deadline = nano_time().wrapping_add(timeout_millis.max(0).wrapping_mul(1_000_000));
        Rendezvous {
            lock: Mutex::new(Inner {
                deadline,
                actions: vec![None; parties],
                parked: vec![false; parties],
                withdrawn: vec![false; parties],
                released_at: vec![0; parties],
                pending: parties,
                parked_count: 0,
                timed_out: false,
                state: State::OPEN,
            }),
            wake: Condvar::new(),
        }
    }

    /// Wait here until everyone has arrived (or the limit passes), then return once the actions have run.
    // Note: Java's checked InterruptedException has no Rust counterpart, so the only Err is
    // Aborted. A Condvar wait is not interruptible, so the Java catch (InterruptedException) branch
    // that withdraws the party cannot occur.
    pub fn park(&self, index: usize, action: Runnable) -> Result<(), Aborted> {
        let mut to_run: Option<Vec<Option<Runnable>>> = None;
        {
            let mut st = self.lock.lock().unwrap();
            if st.state != State::OPEN {
                return Err(Aborted::new());
            }
            if st.parked[index] || st.withdrawn[index] {
                // Note: Java's unchecked IllegalStateException is a panic with the same message.
                panic!("party {} already took part", index);
            }
            st.actions[index] = Some(action);
            st.parked[index] = true;
            st.parked_count += 1;
            st.pending -= 1;
            if st.pending == 0 {
                to_run = Some(Self::claim(&mut st, false));
            } else {
                while st.state == State::OPEN {
                    let left = st.deadline - nano_time();
                    if left <= 0 {
                        to_run = Some(Self::claim(&mut st, true));
                        break;
                    }
                    // Note: lock.wait(millis, nanos) is Condvar::wait_timeout with the same
                    // split, and nano_time() is System.nanoTime().
                    let (guard, _) = self
                        .wake
                        .wait_timeout(
                            st,
                            Duration::from_millis((left / 1_000_000) as u64)
                                + Duration::from_nanos((left % 1_000_000) as u64),
                        )
                        .unwrap();
                    st = guard;
                }
                while to_run.is_none() && st.state == State::RELEASING {
                    st = self.wake.wait(st).unwrap();
                }
                if to_run.is_none() && st.state == State::ABORTED {
                    return Err(Aborted::new());
                }
            }
        }
        if let Some(to_run) = to_run {
            self.run_and_finish(to_run);
        }
        Ok(())
    }

    /// This party will not arrive (its connection failed). Ignored after it parked or withdrew.
    pub fn withdraw(&self, index: usize) {
        let mut to_run: Option<Vec<Option<Runnable>>> = None;
        {
            let mut st = self.lock.lock().unwrap();
            if st.state != State::OPEN || st.parked[index] || st.withdrawn[index] {
                return;
            }
            st.withdrawn[index] = true;
            st.pending -= 1;
            if st.pending == 0 && st.parked_count > 0 {
                to_run = Some(Self::claim(&mut st, false));
            }
        }
        if let Some(to_run) = to_run {
            self.run_and_finish(to_run);
        }
    }

    /// End the wait now: parked parties get [`Aborted`], nothing is released. No effect once released.
    pub fn abort(&self) {
        let mut st = self.lock.lock().unwrap();
        if st.state != State::OPEN {
            return;
        }
        st.state = State::ABORTED;
        self.wake.notify_all();
    }

    /// Whether the limit passed before everyone arrived.
    pub fn timed_out(&self) -> bool {
        self.lock.lock().unwrap().timed_out
    }

    /// `System.nanoTime()` at which each action finished, 0 for a party that was not released.
    pub fn released_at(&self) -> Vec<i64> {
        self.lock.lock().unwrap().released_at.clone()
    }

    /// Take the release for the calling thread. Call with the lock held.
    // Note: claim borrows the locked state instead of `self`, because the fields Java reaches
    // through its monitor live in Inner.
    fn claim(inner: &mut Inner, by_timeout: bool) -> Vec<Option<Runnable>> {
        inner.state = State::RELEASING;
        inner.timed_out = by_timeout;
        inner.actions.clone()
    }

    fn run_and_finish(&self, to_run: Vec<Option<Runnable>>) {
        for (i, action) in to_run.iter().enumerate() {
            let Some(action) = action else { continue };
            // Note: Java catches RuntimeException around run(); Rust has no exceptions, so a
            // panicking action is caught and dropped, with the same "the others still go" result.
            let _ = catch_unwind(AssertUnwindSafe(|| action()));
            let now = nano_time();
            self.lock.lock().unwrap().released_at[i] = now;
        }
        let mut st = self.lock.lock().unwrap();
        st.state = State::DONE;
        self.wake.notify_all();
    }
}

// Note: System.nanoTime() has an arbitrary origin and is only ever compared by difference; a
// process-wide base Instant gives the same i64 nanoseconds.
fn nano_time() -> i64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as i64
}
