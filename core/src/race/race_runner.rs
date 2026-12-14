use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use crate::core::http_client;
use crate::core::http_service::HttpService;

use super::batch_sender::BatchSender;
use super::outcome::Outcome;
use super::race_report::RaceReport;
use super::race_request::RaceRequest;
use super::release_strategy::ReleaseStrategy;
use super::rendezvous::Rendezvous;
use super::round::Round;
use super::sender::Sender;
use super::start_together::StartTogether;

/// Runs a group of requests in rounds. Each round makes a new `Rendezvous`, gives every request a
/// `Hold` from the strategy and sends each on its own thread. Every wait is bounded and
/// `cancel` ends the run at once; the runner knows nothing about bytes, windows or tabs.
pub struct RaceRunner {
    sender: Arc<dyn Sender>,
    batch: Option<Arc<dyn BatchSender>>,
    strategy: Arc<dyn ReleaseStrategy>,
    meet_millis: i64,
    answer_millis: i64,
    // Note: Java's volatile boolean and references are atomic or mutex-protected here.
    cancelled: AtomicBool,
    current: Mutex<Option<Arc<Rendezvous>>>,
    threads: Mutex<Vec<Arc<RequestThread>>>,
}

impl RaceRunner {
    pub const MAX_REQUESTS: i32 = 100;
    pub const MAX_ROUNDS: i32 = 100;

    /// `meet_millis` is how long the requests wait for each other; `answer_millis` is how long,
    /// after the release, the answers are waited for.
    pub fn new(
        sender: Arc<dyn Sender>,
        strategy: Arc<dyn ReleaseStrategy>,
        meet_millis: i64,
        answer_millis: i64,
    ) -> RaceRunner {
        RaceRunner::new_with_batch(sender, None, strategy, meet_millis, answer_millis)
    }

    /// `batch` is a sender that can take the whole group at once, tried before `strategy`;
    /// `None` when there is none.
    // Note: Java overloads the constructor; Rust has no overloading, so the form with a
    // BatchSender is new_with_batch and its nullable reference is Option.
    pub fn new_with_batch(
        sender: Arc<dyn Sender>,
        batch: Option<Arc<dyn BatchSender>>,
        strategy: Arc<dyn ReleaseStrategy>,
        meet_millis: i64,
        answer_millis: i64,
    ) -> RaceRunner {
        RaceRunner {
            sender,
            batch,
            strategy,
            meet_millis,
            answer_millis,
            cancelled: AtomicBool::new(false),
            current: Mutex::new(None),
            threads: Mutex::new(Vec::new()),
        }
    }

    /// Stop now: waiting requests are let go unsent, answers still awaited are given up on, no further round starts.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(b) = &self.batch {
            b.cancel();
        }
        let current = self.current.lock().unwrap().clone();
        if let Some(r) = current {
            r.abort();
        }
        let threads = self.threads.lock().unwrap().clone();
        for t in threads {
            t.interrupt();
        }
    }

    pub fn run(
        &self,
        requests: &[RaceRequest],
        rounds: i32,
        on_round: Option<&dyn Fn(&Round)>,
    ) -> RaceReport {
        if requests.is_empty() || requests.len() > Self::MAX_REQUESTS as usize {
            panic!("1 to {} requests", Self::MAX_REQUESTS);
        }
        if rounds < 1 || rounds > Self::MAX_ROUNDS {
            panic!("1 to {} rounds", Self::MAX_ROUNDS);
        }
        let mut done = Vec::new();
        let mut n = 1;
        while n <= rounds && !self.cancelled.load(Ordering::SeqCst) {
            let round = self.one_round(n, requests);
            done.push(round);
            if let Some(on_round) = on_round {
                on_round(done.last().unwrap());
            }
            n += 1;
        }
        RaceReport {
            rounds: done,
            cancelled: self.cancelled.load(Ordering::SeqCst),
        }
    }

    fn one_round(&self, number: i32, requests: &[RaceRequest]) -> Round {
        let mut declined = String::new();
        if let Some(batch) = &self.batch {
            let at_once = batch.send(number, requests, self.answer_millis);
            if let Some(at_once) = at_once {
                *self.current.lock().unwrap() = None;
                return at_once;
            }
            declined = batch.refusal();
        }
        let n = requests.len();
        let meeting = Arc::new(Rendezvous::new(n, self.meet_millis));
        *self.current.lock().unwrap() = Some(Arc::clone(&meeting));
        // Note: worker threads are 'static in Rust, so the Java arrays they write are shared
        // behind one mutex rather than borrowed from this stack.
        let state = Arc::new(Mutex::new(RoundState {
            results: std::iter::repeat_with(|| None).take(n).collect(),
            errors: std::iter::repeat_with(|| None).take(n).collect(),
            ended: vec![0; n],
            started: vec![0; n],
        }));
        let mut fell_back = vec![false; n];
        let mut ts = Vec::with_capacity(n);
        for i in 0..n {
            let idx = i;
            let rq = &requests[i];
            // A request this strategy cannot serve still takes part, by starting together with the rest.
            let use_strategy: Arc<dyn ReleaseStrategy> = if self.strategy.supports(rq.options.mode)
            {
                Arc::clone(&self.strategy)
            } else {
                Arc::new(StartTogether)
            };
            fell_back[idx] = !Arc::ptr_eq(&use_strategy, &self.strategy);
            let hold = use_strategy.hold(Arc::clone(&meeting), idx);
            let mut opt = rq.options.copy();
            opt.writer = hold.writer;
            opt.gate = hold.gate;
            opt.keep_alive = false;
            opt.follow_redirects = false;
            // Note: the Java worker captures the request and service references. Rust workers
            // own copies of those values; HttpService's copy is its same three immutable fields.
            let service = HttpService::new(
                rq.service.host().to_string(),
                rq.service.port(),
                rq.service.secure(),
            );
            let request = rq.request.copy();
            let sender = Arc::clone(&self.sender);
            let worker_state = Arc::clone(&state);
            let worker_meeting = Arc::clone(&meeting);
            // Note: Java creates every Thread before starting any of them. The start channel
            // keeps each spawned Rust thread waiting until the same start loop below.
            let (start, start_rx) = mpsc::channel();
            let done = Arc::new(Latch::new());
            let worker_done = Arc::clone(&done);
            let handle = thread::Builder::new()
                .name(format!("race-{}-{}", number, idx + 1))
                .spawn(move || {
                    start_rx.recv().unwrap();
                    worker_state.lock().unwrap().started[idx] = nano_time();
                    let sent =
                        catch_unwind(AssertUnwindSafe(|| sender.send(&service, &request, &opt)));
                    let mut state = worker_state.lock().unwrap();
                    match sent {
                        Ok(result) => state.results[idx] = Some(result),
                        Err(e) => state.errors[idx] = Some(render(e)),
                    }
                    state.ended[idx] = nano_time();
                    drop(state);
                    worker_meeting.withdraw(idx); // a request that never reached the meeting must not hold the others
                    worker_done.count_down();
                })
                .unwrap();
            // Note: Rust threads do not keep the process alive after main returns, which
            // corresponds to Java's setDaemon(true).
            let thread = handle.thread().clone();
            ts.push(Arc::new(RequestThread {
                start,
                thread,
                handle: Mutex::new(Some(handle)),
                done,
            }));
        }
        *self.threads.lock().unwrap() = ts.clone();
        for t in &ts {
            t.start();
        }
        let deadline = nano_time().wrapping_add(
            self.meet_millis
                .wrapping_add(self.answer_millis)
                .wrapping_mul(1_000_000),
        );
        let mut grace = 0; // once cancelled, every thread together gets half a second to end
        for i in 0..n {
            if self.cancelled.load(Ordering::SeqCst) && grace == 0 {
                grace = nano_time().wrapping_add(500_000_000);
            }
            let left = if self.cancelled.load(Ordering::SeqCst) {
                grace.wrapping_sub(nano_time())
            } else {
                deadline.wrapping_sub(nano_time())
            };
            // Note: Thread.join(millis, nanos) is a condvar wait followed by joining a finished
            // handle. Rust has no InterruptedException on the calling thread, so its catch / cancel
            // branch has no counterpart.
            if left > 0 {
                ts[i].join(left);
            }
            if ts[i].is_alive() {
                ts[i].interrupt();
                let mut state = state.lock().unwrap();
                state.errors[i] = Some(
                    if self.cancelled.load(Ordering::SeqCst) {
                        "cancelled"
                    } else {
                        "no answer in time"
                    }
                    .to_string(),
                );
                state.ended[i] = 0;
            }
        }
        *self.current.lock().unwrap() = None;
        let (results, errors, ended, started) = {
            let mut state = state.lock().unwrap();
            (
                state.results.iter_mut().map(Option::take).collect(),
                state.errors.iter_mut().map(Option::take).collect(),
                state.ended.clone(),
                state.started.clone(),
            )
        };
        Self::build(
            number,
            requests,
            results,
            errors,
            fell_back,
            declined,
            ended,
            started,
            meeting,
            self.strategy.measures_release(),
        )
    }

    fn build(
        number: i32,
        requests: &[RaceRequest],
        mut results: Vec<Option<http_client::Result>>,
        errors: Vec<Option<String>>,
        fell_back: Vec<bool>,
        declined: String,
        ended: Vec<i64>,
        started: Vec<i64>,
        meeting: Arc<Rendezvous>,
        measured: bool,
    ) -> Round {
        let n = requests.len();
        let mut by_end: Vec<usize> = (0..n).collect();
        by_end.sort_by(|a, b| {
            let a_end = if ended[*a] == 0 { i64::MAX } else { ended[*a] };
            let b_end = if ended[*b] == 0 { i64::MAX } else { ended[*b] };
            a_end.cmp(&b_end)
        });
        let mut order = vec![0; n];
        let mut rank = 0;
        for i in by_end {
            if ended[i] != 0 && results[i].as_ref().is_some_and(|r| r.ok()) {
                rank += 1;
                order[i] = rank;
            }
        }
        let mut outcomes = Vec::new();
        for i in 0..n {
            if fell_back[i]
                && results[i].as_ref().is_some_and(|r| r.ok())
                && !results[i]
                    .as_ref()
                    .unwrap()
                    .note
                    .starts_with("Sent with start-together")
            {
                let why = if declined.is_empty() {
                    String::new()
                } else {
                    format!(": {}", declined)
                };
                let note = format!("Sent with start-together, not a single packet{}.", why);
                let result = results[i].as_mut().unwrap();
                result.note = if result.note.is_empty() {
                    note
                } else {
                    format!("{} {}", result.note, note)
                };
            }
            let err = if let Some(e) = &errors[i] {
                Some(e.clone())
            } else if results[i].as_ref().is_some_and(|r| !r.ok()) {
                Some(results[i].as_ref().unwrap().error.clone())
            } else {
                None
            };
            let ms = if ended[i] == 0 {
                0
            } else {
                ended[i].wrapping_sub(started[i]) / 1_000_000
            };
            outcomes.push(Outcome {
                round: number,
                index: i as i32,
                label: requests[i].label.clone(),
                result: results[i].take(),
                error: err,
                order: order[i],
                millis: ms,
            });
        }
        let mut min = i64::MAX;
        let mut max = i64::MIN;
        let mut stamped = 0;
        for t in meeting.released_at() {
            if t != 0 {
                min = min.min(t);
                max = max.max(t);
                stamped += 1;
            }
        }
        Round {
            number,
            outcomes,
            timed_out: meeting.timed_out(),
            spread_nanos: if !measured || stamped < 2 {
                -1
            } else {
                max.wrapping_sub(min)
            },
        }
    }
}

// Note: the Java request arrays are shared with 'static workers through this state. Taking
// each Option for build leaves the slots in place for a timed-out worker that finishes later.
struct RoundState {
    results: Vec<Option<http_client::Result>>,
    errors: Vec<Option<String>>,
    ended: Vec<i64>,
    started: Vec<i64>,
}

// Note: CountDownLatch(1)-like completion gives Thread.join's timed wait without polling.
struct Latch {
    done: Mutex<bool>,
    wake: Condvar,
}

impl Latch {
    fn new() -> Latch {
        Latch {
            done: Mutex::new(false),
            wake: Condvar::new(),
        }
    }

    // Note: signal the one completion that Java's Thread.join waits for.
    fn count_down(&self) {
        *self.done.lock().unwrap() = true;
        self.wake.notify_all();
    }

    // Note: the timed monitor wait underneath Java's Thread.join(millis, nanos).
    fn await_nanos(&self, nanos: i64) -> bool {
        let deadline = nano_time().wrapping_add(nanos);
        let mut done = self.done.lock().unwrap();
        while !*done {
            let left = deadline.wrapping_sub(nano_time());
            if left <= 0 {
                return *done;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(done, Duration::from_nanos(left as u64))
                .unwrap();
            done = guard;
        }
        true
    }
}

// Note: Java's Thread handle, including its not-yet-started state and timed join. A finished
// handle is reaped by join; a timed-out handle is detached when dropped, as a runaway daemon is.
struct RequestThread {
    start: mpsc::Sender<()>,
    thread: Thread,
    handle: Mutex<Option<JoinHandle<()>>>,
    done: Arc<Latch>,
}

impl RequestThread {
    // Note: Thread.start releases the worker waiting on its start channel.
    fn start(&self) {
        self.start.send(()).unwrap();
    }

    // Note: Thread.interrupt() has no std counterpart. unpark is the same wake-up for code
    // parked with thread::park; it cannot interrupt sleep, so the bounded join still gives up.
    fn interrupt(&self) {
        self.thread.unpark();
    }

    fn join(&self, nanos: i64) {
        if self.done.await_nanos(nanos) {
            if let Some(handle) = self.handle.lock().unwrap().take() {
                let _ = handle.join();
            }
        }
    }

    // Note: Thread.isAlive is a live JoinHandle; a reaped handle is no longer alive.
    fn is_alive(&self) -> bool {
        self.handle
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|h| !h.is_finished())
    }
}

// Note: Java's Throwable message is a Rust string panic payload. Non-string panics have no
// Throwable class name to render, so they use the same empty rendering as ScriptRunner.
fn render(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}

// Note: System.nanoTime() has an arbitrary origin and is only ever compared by difference; a
// process-wide base Instant gives the same i64 nanoseconds.
fn nano_time() -> i64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as i64
}
