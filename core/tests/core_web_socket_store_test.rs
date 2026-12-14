//! The WebSocket frame store: without a disk store a byte cap drops the oldest
//! frames as new ones arrive, like the audit traffic cap; with one, payloads
//! move to disk off the relay thread while every column stays served from the
//! heap; adds and reads are safe concurrently; and the frame records reopen
//! byte-exact from a project store.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustsuite_core::core::project_store::{ProjectStore, Visitor, WS};
use rustsuite_core::core::web_socket_message::{Direction, Op, WebSocketMessage};
use rustsuite_core::core::web_socket_store::{Listener, WebSocketStore};

/// A text frame whose payload is exactly 1000 bytes and identifies itself.
fn frame(i: i32) -> WebSocketMessage {
    let text = format!("{:04} {}", i, "x".repeat(995));
    WebSocketMessage::new(
        1,
        Some("example.com".to_string()),
        Direction::S2c,
        Op::Text,
        Some(text.into_bytes()),
        false,
    )
}

// Note: System.currentTimeMillis() + 5000 deadline → Instant::now() + 5000 ms;
// std::thread::sleep is not interruptible.
fn await_offload(store: &WebSocketStore) {
    let deadline = Instant::now() + Duration::from_millis(5000);
    while store.resident_bytes() > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
}

// Note: Files.createTempDirectory(tag) and deleteOnExit have no std equivalent;
// the same prefix is used under the process temp directory, created fresh and removed at test end.
fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("{}{}-{}-{}", tag, std::process::id(), nanos, n));
    std::fs::create_dir(&p).unwrap();
    p
}

// Note: Java's anonymous WebSocketStore.Listener implementations are named structs here.
struct RemovedList(Arc<Mutex<Vec<WebSocketMessage>>>);

impl Listener for RemovedList {
    fn message_added(&self, _m: &WebSocketMessage) {}
    fn message_removed(&self, m: &WebSocketMessage) {
        self.0.lock().unwrap().push(m.clone());
    }
}

struct RemovedCount(Arc<AtomicI32>);

impl Listener for RemovedCount {
    fn message_added(&self, _m: &WebSocketMessage) {}
    fn message_removed(&self, _m: &WebSocketMessage) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn past_the_cap_the_oldest_frames_go_first_with_listeners_told() {
    let store = WebSocketStore::new();
    let removed = Arc::new(Mutex::new(Vec::new()));
    store.add_listener(Arc::new(RemovedList(Arc::clone(&removed))));
    store.set_cap_bytes(2500); // two frames of 1000 bytes fit, three do not
    let f1 = frame(1);
    let f2 = frame(2);
    let f3 = frame(3);
    let f4 = frame(4);
    store.add(f1.clone());
    store.add(f2.clone());
    // Note: Rust assert! preserves Expect.equal/isTrue/isFalse comparisons and exact messages.
    {
        let n = removed.lock().unwrap().len();
        assert!(
            n == 0,
            "within the cap nothing is dropped: expected <0> but was <{}>",
            n
        );
    }
    store.add(f3.clone());
    {
        let r = removed.lock().unwrap();
        assert!(
            r.len() == 1,
            "one frame dropped: expected <1> but was <{}>",
            r.len()
        );
        assert!(r[0] == f1, "expected the oldest frame");
    }
    store.add(f4.clone());
    {
        let r = removed.lock().unwrap();
        assert!(
            r.len() == 2,
            "the next oldest goes next: expected <2> but was <{}>",
            r.len()
        );
        assert!(r[1] == f2, "expected in arrival order");
    }
    let sz = store.size();
    assert!(
        sz == 2,
        "the window keeps the newest two: expected <2> but was <{}>",
        sz
    );
    let all = store.all();
    assert!(!all.contains(&f1), "expected not the dropped frame is gone");
    assert!(
        all.contains(&f3) && all.contains(&f4),
        "expected the newest frames stay"
    );
    assert!(
        store.resident_bytes() <= 2500,
        "expected payload bytes within the cap"
    );
}

#[test]
fn zero_keeps_everything_lowering_the_cap_trims_at_once() {
    let store = WebSocketStore::new();
    let removed = Arc::new(AtomicI32::new(0));
    store.add_listener(Arc::new(RemovedCount(Arc::clone(&removed))));
    store.set_cap_bytes(0);
    for i in 0..20 {
        store.add(frame(i));
    }
    let sz = store.size();
    assert!(
        sz == 20,
        "no cap keeps everything: expected <20> but was <{}>",
        sz
    );
    store.set_cap_bytes(2500);
    let sz = store.size();
    assert!(sz == 2, "trimmed to fit: expected <2> but was <{}>", sz);
    let got_removed = removed.load(Ordering::SeqCst);
    assert!(
        got_removed == 18,
        "listeners told about every dropped frame: expected <18> but was <{}>",
        got_removed
    );
    let window = store.recent(2);
    assert!(
        window.len() == 2,
        "the window is the newest frames: expected <2> but was <{}>",
        window.len()
    );
    assert!(
        window[0].text().starts_with("0018"),
        "expected oldest of the kept window first"
    );
    assert!(
        window[1].text().starts_with("0019"),
        "expected the newest last"
    );
}

#[test]
fn a_disk_backed_store_spills_payloads_and_keeps_every_frame() {
    let dir = temp_dir("ws-cols-");
    {
        let store = WebSocketStore::new();
        store.use_disk_store(&dir);
        let removed = Arc::new(Mutex::new(Vec::new()));
        store.add_listener(Arc::new(RemovedList(Arc::clone(&removed))));
        let a = frame(1);
        let b = frame(2);
        let a_payload = a.payload();
        store.add(a.clone());
        store.add(b.clone());
        await_offload(&store);

        assert!(
            a.offloaded() && b.offloaded(),
            "expected the payloads moved to disk"
        );
        let sz = store.size();
        assert!(
            sz == 2,
            "disk-backed frames are never dropped: expected <2> but was <{}>",
            sz
        );
        let rn = removed.lock().unwrap().len();
        assert!(
            rn == 0,
            "nothing dropped while payloads can spill: expected <0> but was <{}>",
            rn
        );
        let res = store.resident_bytes();
        assert!(
            res == 0,
            "no payload bytes left in the heap: expected <0> but was <{}>",
            res
        );

        // Even a cap of one byte drops nothing: offloaded frames cost
        // no heap, so eviction has nothing to do.
        store.set_cap_bytes(1);
        store.add(frame(3));
        await_offload(&store);
        let sz = store.size();
        assert!(
            sz == 3,
            "a cap never drops spilled frames: expected <3> but was <{}>",
            sz
        );
        let rn = removed.lock().unwrap().len();
        assert!(
            rn == 0,
            "still nothing dropped: expected <0> but was <{}>",
            rn
        );

        // Every table column is served from the heap index.
        let alen = a.length();
        assert!(
            alen == 1000,
            "length from the snapshot: expected <1000> but was <{}>",
            alen
        );
        assert!(
            a.preview().starts_with("0001"),
            "expected preview from the snapshot"
        );
        // The payload reloads byte-exact on demand (the detail view).
        assert!(
            a.payload() == a_payload,
            "expected payload reloads byte-exact"
        );
        assert!(
            b.text().starts_with("0002"),
            "expected text reloads on demand"
        );
        store.close_store();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_adds_and_reads_are_safe_capped_or_not() {
    let threads = 4usize;
    let per_thread = 3000i32;
    let store = Arc::new(WebSocketStore::new());
    store.set_cap_bytes(0);
    let failures = Arc::new(AtomicI32::new(0));
    let mut adders = Vec::new();
    for t in 0..threads {
        let store = Arc::clone(&store);
        let failures = Arc::clone(&failures);
        let th = thread::Builder::new()
            .name(format!("ws-add-{}", t))
            .spawn(move || {
                // Note: Java's catch (Throwable x) catches Expect AssertionErrors and
                // exceptions alike; catch_unwind captures panics from assertions or store calls.
                let res = catch_unwind(AssertUnwindSafe(|| {
                    for i in 0..per_thread {
                        store.add(frame(i));
                        if (i & 255) == 0 && store.size() >= 5 {
                            // A reader racing the writers: the window, a
                            // point lookup and a full copy.
                            let w = store.recent(5).len();
                            assert!(
                                w == 5,
                                "the window reads whole: expected <5> but was <{}>",
                                w
                            );
                            let idx = (store.size() - 1) as i32;
                            assert!(
                                store.get(idx).is_some(),
                                "a point lookup: expected a value but was null"
                            );
                            let _ = store.all();
                        }
                    }
                }));
                if res.is_err() {
                    failures.fetch_add(1, Ordering::SeqCst);
                }
            })
            .unwrap();
        adders.push(th);
    }
    for th in adders.drain(..) {
        th.join().unwrap();
    }
    let f = failures.load(Ordering::SeqCst);
    assert!(
        f == 0,
        "no concurrent add/read failures: expected <0> but was <{}>",
        f
    );
    let sz = store.size();
    let expected = threads * per_thread as usize;
    assert!(
        sz == expected,
        "every frame landed: expected <{}> but was <{}>",
        expected,
        sz
    );

    // Now with a cap: the same churn must stay within it, and the
    // accounting must match what is actually kept.
    store.set_cap_bytes(1_000_000); // a thousand 1000-byte frames
    for t in 0..threads {
        let store = Arc::clone(&store);
        let th = thread::Builder::new()
            .name(format!("ws-add-capped-{}", t))
            .spawn(move || {
                for i in 0..per_thread {
                    store.add(frame(i));
                }
            })
            .unwrap();
        adders.push(th);
    }
    for th in adders {
        th.join().unwrap();
    }
    assert!(
        store.resident_bytes() <= 1_000_000,
        "expected capped under concurrency"
    );
    let kept_bytes = store.size() as i64 * 1000;
    let res = store.resident_bytes();
    assert!(
        kept_bytes == res,
        "the accounting matches the frames kept: expected <{}> but was <{}>",
        res,
        kept_bytes
    );
}

#[test]
fn frame_records_reopen_from_a_project_store_byte_exact() {
    let dir = temp_dir("ws-round-");
    {
        let f = dir.join("frames.store");
        let store = WebSocketStore::new();
        store.use_store(Arc::new(ProjectStore::new(&f, 8 * 1024 * 1024).unwrap()));
        let a = frame(1);
        let b = frame(2);
        let c = frame(3);
        let a_payload = a.payload();
        let c_payload = c.payload();
        store.add(a.clone());
        store.add(b.clone());
        store.add(c.clone());
        await_offload(&store);
        let first = a.text();
        let second = b.text();
        store.close_store();

        let reopened = Arc::new(ProjectStore::new(&f, 8 * 1024 * 1024).unwrap());
        let mut frames = Vec::new();
        // Note: Java's lambda Visitor is a struct implementing Visitor here.
        struct WsCollector<'a> {
            frames: &'a mut Vec<WebSocketMessage>,
            reopened: Arc<ProjectStore>,
        }
        impl Visitor for WsCollector<'_> {
            fn record(&mut self, type_: u8, _offset: i64, data: Option<&[u8]>) {
                if type_ != WS {
                    return;
                }
                self.frames.push(
                    WebSocketMessage::from_index(data.unwrap(), Some(Arc::clone(&self.reopened)))
                        .unwrap(),
                );
            }
        }
        {
            let mut vis = WsCollector {
                frames: &mut frames,
                reopened: Arc::clone(&reopened),
            };
            reopened.scan(Some(&mut vis)).unwrap();
        }
        assert!(
            frames.len() == 3,
            "every frame index reopened: expected <3> but was <{}>",
            frames.len()
        );
        let t0 = frames[0].text();
        assert!(
            t0 == first,
            "order and payload preserved: expected <{}> but was <{}>",
            first,
            t0
        );
        let t1 = frames[1].text();
        assert!(
            t1 == second,
            "the middle frame preserved: expected <{}> but was <{}>",
            second,
            t1
        );
        assert!(
            frames[0].payload() == a_payload,
            "expected payload reloads byte-exact"
        );
        assert!(
            frames[2].payload() == c_payload,
            "expected the last frame too"
        );
        assert!(
            frames[0].preview().starts_with("0001"),
            "expected the snapshot travels with it"
        );
        reopened.close().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
