//! The suite-wide record of WebSocket frames, mirroring the HTTP MessageStore.
//!
//! Frame payloads are the memory hazard of a long session: when a disk
//! ProjectStore is attached, each payload is written to it on a single
//! background thread and dropped from the heap, leaving an index in memory.

use std::path::Path;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::core::debug;
use crate::core::project_options::ProjectOptions;
use crate::core::project_store::{ProjectStore, WS};
use crate::core::web_socket_message::WebSocketMessage;

pub trait Listener: Send + Sync {
    fn message_added(&self, m: &WebSocketMessage);
    /// A frame was dropped to stay within the memory cap.
    fn message_removed(&self, _m: &WebSocketMessage) {}
    /// The whole history was replaced at once (a project was restored).
    fn reloaded(&self, _all: &[WebSocketMessage]) {}
}

// Note: Java guards all, capBytes and bytes with one synchronized(this) monitor;
// grouping them under one Mutex keeps them consistent under concurrent adds, trims and clears.
struct StoreState {
    all: Vec<WebSocketMessage>,
    cap_bytes: i64,
    bytes: i64,
}

struct Inner {
    state: Mutex<StoreState>,
    listeners: Mutex<Vec<Arc<dyn Listener>>>,
    payload_store: Mutex<Option<Arc<ProjectStore>>>,
    offloader: Mutex<Option<Offloader>>,
}

impl Inner {
    // Note: Java private frameOffloaded(WebSocketMessage).
    fn frame_offloaded(&self, m: &WebSocketMessage) {
        let mut st = self.state.lock().unwrap();
        st.bytes -= m.length() as i64;
        if st.bytes < 0 {
            st.bytes = 0;
        }
    }
}

pub struct WebSocketStore {
    inner: Arc<Inner>,
}

impl WebSocketStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(StoreState {
                    all: Vec::new(),
                    cap_bytes: ProjectOptions::DEFAULT_WS_MEMORY_MB as i64 * 1024 * 1024,
                    bytes: 0,
                }),
                listeners: Mutex::new(Vec::new()),
                payload_store: Mutex::new(None),
                offloader: Mutex::new(None),
            }),
        }
    }

    /// Turn on disk-backed payloads, writing them under `dir`.
    pub fn use_disk_store(&self, dir: &Path) {
        if let Err(e) = std::fs::create_dir_all(dir) {
            debug::log(&format!(
                "could not open disk frame store; keeping frames in memory: {}",
                e
            ));
            return;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("ws-{}-{}.store", std::process::id(), nanos));
        match ProjectStore::new(&path, 32 * 1024 * 1024) {
            Ok(store) => self.use_store(Arc::new(store)),
            Err(e) => debug::log(&format!(
                "could not open disk frame store; keeping frames in memory: {}",
                e
            )),
        }
    }

    /// Attach an already-open project store as the disk backing for frame payloads.
    pub fn use_store(&self, store: Arc<ProjectStore>) {
        let old_off = self.inner.offloader.lock().unwrap().take();
        let old_store = self
            .inner
            .payload_store
            .lock()
            .unwrap()
            .replace(Arc::clone(&store));
        *self.inner.offloader.lock().unwrap() = Some(Offloader::new(
            Arc::downgrade(&self.inner),
            Arc::clone(&store),
        ));
        if let Some(o) = old_off {
            o.close();
        }
        if let Some(s) = old_store {
            let _ = s.close();
        }
    }

    /// The disk store backing frame payloads, or None when frames are kept in memory.
    pub fn disk_store(&self) -> Option<Arc<ProjectStore>> {
        self.inner.payload_store.lock().unwrap().clone()
    }

    /// Flush and close the disk store, draining anything still queued.
    pub fn close_store(&self) {
        let off = self.inner.offloader.lock().unwrap().take();
        let store = self.inner.payload_store.lock().unwrap().take();
        if let Some(o) = off {
            o.close();
        }
        if let Some(s) = store {
            let _ = s.close();
        }
    }

    pub fn add(&self, m: WebSocketMessage) {
        let removed = {
            let mut st = self.inner.state.lock().unwrap();
            st.all.push(m.clone());
            st.bytes += m.length() as i64;
            let cap = st.cap_bytes;
            let has_store = self.inner.payload_store.lock().unwrap().is_some();
            let StoreState { all, bytes, .. } = &mut *st;
            evict(all, bytes, cap, has_store)
        };
        let listeners = self.inner.listeners.lock().unwrap().clone();
        for l in &listeners {
            l.message_added(&m);
        }
        for x in &removed {
            for l in &listeners {
                l.message_removed(x);
            }
        }
        if let Some(o) = self.inner.offloader.lock().unwrap().as_ref() {
            o.submit(m);
        }
    }

    /// Payload bytes kept in memory when no disk store is attached; 0 keeps everything.
    pub fn set_cap_bytes(&self, cap: i64) {
        let removed = {
            let mut st = self.inner.state.lock().unwrap();
            st.cap_bytes = cap;
            let has_store = self.inner.payload_store.lock().unwrap().is_some();
            let StoreState { all, bytes, .. } = &mut *st;
            evict(all, bytes, cap, has_store)
        };
        if !removed.is_empty() {
            let listeners = self.inner.listeners.lock().unwrap().clone();
            for x in &removed {
                for l in &listeners {
                    l.message_removed(x);
                }
            }
        }
    }

    pub fn cap_bytes(&self) -> i64 {
        self.inner.state.lock().unwrap().cap_bytes
    }

    /// Payload bytes currently held in the heap.
    pub fn resident_bytes(&self) -> i64 {
        self.inner.state.lock().unwrap().bytes
    }

    /// Every frame, oldest first, as one copy.
    pub fn all(&self) -> Vec<WebSocketMessage> {
        self.inner.state.lock().unwrap().all.clone()
    }

    /// The newest `max` frames, oldest first.
    pub fn recent(&self, max: i32) -> Vec<WebSocketMessage> {
        let st = self.inner.state.lock().unwrap();
        let n = st.all.len();
        let from = if max <= 0 {
            n
        } else {
            n.saturating_sub(max as usize)
        };
        st.all[from..].to_vec()
    }

    pub fn get(&self, i: i32) -> Option<WebSocketMessage> {
        let st = self.inner.state.lock().unwrap();
        if i >= 0 && (i as usize) < st.all.len() {
            Some(st.all[i as usize].clone())
        } else {
            None
        }
    }

    pub fn size(&self) -> usize {
        self.inner.state.lock().unwrap().all.len()
    }

    pub fn clear(&self) {
        let mut st = self.inner.state.lock().unwrap();
        st.all.clear();
        st.bytes = 0;
    }

    /// Remove one message, as Delete item does, and tell the listeners.
    pub fn remove(&self, m: &WebSocketMessage) -> bool {
        let removed = {
            let mut st = self.inner.state.lock().unwrap();
            match st.all.iter().position(|x| x == m) {
                Some(i) => {
                    let x = st.all.remove(i);
                    st.bytes -= x.length() as i64;
                    if st.bytes < 0 {
                        st.bytes = 0;
                    }
                    true
                }
                None => false,
            }
        };
        if removed {
            let listeners = self.inner.listeners.lock().unwrap().clone();
            for l in &listeners {
                l.message_removed(m);
            }
        }
        removed
    }

    /// Replace the whole history (a project was restored).
    pub fn replace_all(&self, list: Option<Vec<WebSocketMessage>>) {
        let copy = {
            let mut st = self.inner.state.lock().unwrap();
            st.all.clear();
            if let Some(list) = list {
                st.all.extend(list);
            }
            let mut bytes = 0;
            for m in st.all.iter() {
                if !m.offloaded() {
                    bytes += m.length() as i64;
                }
            }
            st.bytes = bytes;
            st.all.clone()
        };
        let listeners = self.inner.listeners.lock().unwrap().clone();
        for l in &listeners {
            l.reloaded(&copy);
        }
    }

    pub fn add_listener(&self, l: Arc<dyn Listener>) {
        // Note: Java wraps extension listeners with ExtensionCaller; Rust keeps them directly.
        self.inner.listeners.lock().unwrap().push(l);
    }

    pub fn remove_listener(&self, l: &Arc<dyn Listener>) {
        self.inner
            .listeners
            .lock()
            .unwrap()
            .retain(|x| !Arc::ptr_eq(x, l));
    }
}

impl Default for WebSocketStore {
    fn default() -> Self {
        Self::new()
    }
}

// Note: Java private WebSocketStore.evict().
fn evict(
    all: &mut Vec<WebSocketMessage>,
    bytes: &mut i64,
    cap: i64,
    has_store: bool,
) -> Vec<WebSocketMessage> {
    if has_store || cap <= 0 || *bytes <= cap {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < all.len() && *bytes > cap {
        if all[i].offloaded() {
            i += 1;
            continue;
        }
        let x = all.remove(i);
        *bytes -= x.length() as i64;
        out.push(x);
    }
    out
}

struct Offloader {
    tx: Option<SyncSender<WebSocketMessage>>,
    thread: Option<JoinHandle<()>>,
}

impl Offloader {
    fn new(owner: Weak<Inner>, store: Arc<ProjectStore>) -> Self {
        // Note: Java bounds pending bytes at 64 MB; the bounded channel applies back pressure.
        let (tx, rx) = sync_channel::<WebSocketMessage>(1024);
        let thread = thread::Builder::new()
            .name("ws-offload".to_string())
            .spawn(move || run_offloader(owner, store, rx))
            .ok();
        Self {
            tx: Some(tx),
            thread,
        }
    }

    fn submit(&self, m: WebSocketMessage) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(m);
        }
    }

    fn close(mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// Note: the Offloader thread body.
fn run_offloader(
    owner: Weak<Inner>,
    store: Arc<ProjectStore>,
    rx: Receiver<WebSocketMessage>,
) {
    let mut last_sync = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(m) => {
                let result = m
                    .offload(&store)
                    .and_then(|_| m.index_bytes())
                    .and_then(|bytes| store.append(WS, &bytes).map(|_| ()));
                match result {
                    Ok(()) => {
                        if let Some(inner) = owner.upgrade() {
                            inner.frame_offloaded(&m);
                        }
                    }
                    Err(e) => {
                        debug::log(&format!("could not persist a websocket frame: {}", e));
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_sync.elapsed() >= Duration::from_millis(2000) {
            let _ = store.sync();
            last_sync = Instant::now();
        }
    }
    let _ = store.sync();
}
