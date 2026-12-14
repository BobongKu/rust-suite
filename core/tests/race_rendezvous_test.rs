use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustsuite_core::race::rendezvous::Rendezvous;

/// The rendezvous: parties wait for each other, one thread releases them, and nobody waits for ever.

#[test]
fn every_party_parks_the_actions_run_once_each_in_index_order_and_all_return() {
    let r = Arc::new(Rendezvous::new(3, 5000));
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut ts = Vec::new();
    let returned = Arc::new(AtomicI32::new(0));
    for i in (0..3).rev() {
        let idx = i;
        let r = Arc::clone(&r);
        let order = Arc::clone(&order);
        let returned = Arc::clone(&returned);
        ts.push(thread::spawn(move || {
            let action_order = Arc::clone(&order);
            // Note: park's Err is Java's Aborted; the Java catch (InterruptedException) has no
            // Rust counterpart, so the success path increments as it does there.
            r.park(
                idx as usize,
                Arc::new(move || action_order.lock().unwrap().push(idx)),
            )
            .unwrap();
            returned.fetch_add(1, Ordering::SeqCst);
        }));
    }
    join(ts);
    let order = order.lock().unwrap().clone();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message; a Java
    // List prints as [0, 1, 2], the same form Vec's Debug uses.
    assert!(
        order == vec![0, 1, 2],
        "actions run in index order, once each: expected <[0, 1, 2]> but was <{:?}>",
        order
    );
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        returned.load(Ordering::SeqCst) == 3,
        "every party returned: expected <3> but was <{}>",
        returned.load(Ordering::SeqCst)
    );
}

#[test]
fn nothing_is_released_until_the_last_party_has_arrived() {
    let r = Arc::new(Rendezvous::new(2, 5000));
    let ran = Arc::new(AtomicI32::new(0));
    let a = {
        let r = Arc::clone(&r);
        let ran = Arc::clone(&ran);
        thread::spawn(move || {
            r.park(
                0,
                Arc::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        })
    };
    sleep(150);
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        ran.load(Ordering::SeqCst) == 0,
        "one party alone releases nothing: expected <0> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
    let b = {
        let r = Arc::clone(&r);
        let ran = Arc::clone(&ran);
        thread::spawn(move || {
            r.park(
                1,
                Arc::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        })
    };
    join(vec![a, b]);
    assert!(
        ran.load(Ordering::SeqCst) == 2,
        "both actions ran after the second arrival: expected <2> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
}

#[test]
fn a_withdrawal_lets_the_others_go_withdrawing_twice_or_after_parking_changes_nothing() {
    let r = Arc::new(Rendezvous::new(3, 5000));
    let ran = Arc::new(AtomicI32::new(0));
    let a = {
        let r = Arc::clone(&r);
        let ran = Arc::clone(&ran);
        thread::spawn(move || {
            r.park(
                0,
                Arc::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        })
    };
    let b = {
        let r = Arc::clone(&r);
        let ran = Arc::clone(&ran);
        thread::spawn(move || {
            r.park(
                1,
                Arc::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        })
    };
    sleep(100);
    r.withdraw(2);
    r.withdraw(2);
    join(vec![a, b]);
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        ran.load(Ordering::SeqCst) == 2,
        "the two parked parties were released: expected <2> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
    r.withdraw(0);
    assert!(
        ran.load(Ordering::SeqCst) == 2,
        "withdrawing after parking is ignored: expected <2> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
}

#[test]
fn all_parties_withdrawn_releases_nothing_and_waits_for_nobody() {
    let r = Rendezvous::new(2, 5000);
    r.withdraw(0);
    r.withdraw(1);
    // Note: Expect.isFalse's exact failure message.
    assert!(!r.timed_out(), "expected not no timeout");
}

#[test]
fn abort_wakes_parked_parties_with_aborted_and_runs_nothing() {
    let r = Arc::new(Rendezvous::new(3, 5000));
    let ran = Arc::new(AtomicI32::new(0));
    let aborted = Arc::new(AtomicI32::new(0));
    let parked = Arc::new(Latch::new(2));
    let mut ts = Vec::new();
    for i in 0..2 {
        let idx = i;
        let r = Arc::clone(&r);
        let ran = Arc::clone(&ran);
        let aborted = Arc::clone(&aborted);
        let parked = Arc::clone(&parked);
        ts.push(thread::spawn(move || {
            parked.count_down();
            // Note: Java catches Rendezvous.Aborted here; park's Err is that throw.
            if r.park(
                idx as usize,
                Arc::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .is_err()
            {
                aborted.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    parked.await_timeout(Duration::from_secs(2));
    sleep(100);
    r.abort();
    join(ts);
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        aborted.load(Ordering::SeqCst) == 2,
        "both parked parties were told: expected <2> but was <{}>",
        aborted.load(Ordering::SeqCst)
    );
    assert!(
        ran.load(Ordering::SeqCst) == 0,
        "nothing was released: expected <0> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
    let late_ran = Arc::clone(&ran);
    let late = r
        .park(
            2,
            Arc::new(move || {
                late_ran.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .is_err();
    // Note: Expect.isTrue's exact failure message.
    assert!(
        late,
        "expected a party arriving after the abort is refused at once"
    );
}

#[test]
fn on_timeout_those_parked_are_released_and_a_late_party_is_refused() {
    let r = Arc::new(Rendezvous::new(2, 200));
    let ran = Arc::new(AtomicI32::new(0));
    let a = {
        let r = Arc::clone(&r);
        let ran = Arc::clone(&ran);
        thread::spawn(move || {
            r.park(
                0,
                Arc::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        })
    };
    join(vec![a]);
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        ran.load(Ordering::SeqCst) == 1,
        "the parked party was released at the limit: expected <1> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
    // Note: Expect.isTrue's exact failure message.
    assert!(r.timed_out(), "expected the timeout is reported");
    let late_ran = Arc::clone(&ran);
    let refused = r
        .park(
            1,
            Arc::new(move || {
                late_ran.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .is_err();
    assert!(refused, "expected the late party is refused");
    assert!(
        ran.load(Ordering::SeqCst) == 1,
        "the late action never ran: expected <1> but was <{}>",
        ran.load(Ordering::SeqCst)
    );
}

#[test]
fn the_release_time_of_each_released_party_is_recorded() {
    let r = Arc::new(Rendezvous::new(2, 5000));
    let a = {
        let r = Arc::clone(&r);
        thread::spawn(move || {
            r.park(0, Arc::new(|| {})).unwrap();
        })
    };
    let b = {
        let r = Arc::clone(&r);
        thread::spawn(move || {
            r.park(1, Arc::new(|| {})).unwrap();
        })
    };
    join(vec![a, b]);
    let at = r.released_at();
    // Note: Expect.isTrue's exact failure message.
    assert!(
        at[0] != 0 && at[1] != 0 && at[0] <= at[1],
        "expected both stamped, in index order"
    );
}

// Note: Thread.join(5000) then isAlive() has no direct Rust equivalent; this polls
// is_finished() for the same 5000 ms, and JoinHandle::join is the join that reaps the thread.
fn join(ts: Vec<JoinHandle<()>>) {
    for t in ts {
        let deadline = Instant::now() + Duration::from_millis(5000);
        while !t.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        // Note: Expect.isFalse(t.isAlive(), "thread finished") is !is_finished() in Rust.
        assert!(t.is_finished(), "expected not thread finished");
        // Note: Java's join ignores a party's uncaught exception, so the panic is dropped too.
        let _ = t.join();
    }
}

// Note: Thread.sleep(ms); Rust has no InterruptedException, so the interrupt handler is gone.
fn sleep(ms: u64) {
    thread::sleep(Duration::from_millis(ms));
}

// Note: Java's CountDownLatch(2) with countDown/await(2, TimeUnit.SECONDS); std has no latch,
// so this is the same count under a Mutex and Condvar.
struct Latch {
    count: Mutex<usize>,
    cv: Condvar,
}

impl Latch {
    fn new(count: usize) -> Latch {
        Latch {
            count: Mutex::new(count),
            cv: Condvar::new(),
        }
    }

    fn count_down(&self) {
        let mut count = self.count.lock().unwrap();
        *count -= 1;
        if *count == 0 {
            self.cv.notify_all();
        }
    }

    // Note: the Java test ignores await's timeout result and InterruptedException, so this
    // returns nothing.
    fn await_timeout(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut count = self.count.lock().unwrap();
        while *count > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let (guard, _) = self.cv.wait_timeout(count, left).unwrap();
            count = guard;
        }
    }
}
