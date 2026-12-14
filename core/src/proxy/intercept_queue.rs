//! Holds messages for the user and blocks each connection thread until its
//! message is forwarded or dropped. As in the reference, every held message,
//! HTTP and WebSocket alike, is listed at once, and the user may act on any of
//! them in any order.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::web_socket_message::{Direction, WebSocketMessage};

// Note: Rust has no nested enum declarations; InterceptQueue.Action is the
// module-level Action.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Forward,
    Drop,
}

// Note: Java's `CountDownLatch latch` is a flag and a condvar in one field, with the
// countDown/await bodies inlined in resolve/await; std has no latch.
// Note: Java shares the message references with the connection thread, the presenter and
// the UI, and HttpMessage is not Sync here (its body-offset cache is a Cell), so the mutexes
// around message and relatedRequest are the minimal stand-in that lets Arc<Pending> cross
// threads as Java's reference does. The public final service is null for a WebSocket frame
// with no live connection (ProxyTool's WsInterceptor passes null), hence Option.
pub struct Pending {
    pub service: Option<HttpService>,
    pub message: Mutex<HttpMessage>,
    pub is_request: bool,
    pub related_request: Option<Mutex<HttpMessage>>,
    /// A WebSocket message held on its way, or None for an HTTP request or response.
    pub frame: Option<WebSocketMessage>,
    /// The address of the WebSocket the message travels on, with its query.
    pub web_socket_url: Option<String>,
    /// When the message was held, for the queue's Time column.
    // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
    pub held_at: i64,
    latch: (Mutex<bool>, Condvar),
    // Note: Java's `volatile Action action` and `volatile byte[] edited` are mutex-guarded
    // here; the latch's countDown/await gives the publication the volatile writes do.
    action: Mutex<Action>,
    edited: Mutex<Option<Vec<u8>>>,
}

impl Pending {
    pub fn new(
        service: Option<HttpService>,
        message: HttpMessage,
        is_request: bool,
        related_request: Option<HttpMessage>,
    ) -> Pending {
        Pending {
            service,
            message: Mutex::new(message),
            is_request,
            related_request: related_request.map(Mutex::new),
            frame: None,
            web_socket_url: None,
            held_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
            latch: (Mutex::new(false), Condvar::new()),
            action: Mutex::new(Action::Forward),
            edited: Mutex::new(None),
        }
    }

    /// A WebSocket message, held in the same queue as HTTP.
    // Note: Java overloads the constructor; Rust has no overloading, so the WebSocket
    // form has its own name.
    pub fn new_web_socket(
        service: Option<HttpService>,
        frame: WebSocketMessage,
        web_socket_url: Option<String>,
    ) -> Pending {
        Pending {
            service,
            message: Mutex::new(HttpMessage::new(frame.payload())),
            is_request: frame.direction == Direction::C2s,
            related_request: None,
            frame: Some(frame),
            web_socket_url,
            held_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
            latch: (Mutex::new(false), Condvar::new()),
            action: Mutex::new(Action::Forward),
            edited: Mutex::new(None),
        }
    }

    pub fn resolve(&self, a: Action, edited_bytes: Option<Vec<u8>>) {
        *self.action.lock().unwrap_or_else(|e| e.into_inner()) = a;
        *self.edited.lock().unwrap_or_else(|e| e.into_inner()) = edited_bytes;
        let mut done = self.latch.0.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.latch.1.notify_all();
    }

    pub fn r#await(&self) -> Action {
        {
            let mut done = self.latch.0.lock().unwrap_or_else(|e| e.into_inner());
            while !*done {
                // Note: Java's latch.await() throws InterruptedException and the catch
                // re-interrupts the thread; std has no interruption, so this blocks instead.
                done = self.latch.1.wait(done).unwrap_or_else(|e| e.into_inner());
            }
        }
        *self.action.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn edited_bytes(&self) -> Option<Vec<u8>> {
        self.edited
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn was_edited(&self) -> bool {
        let edited = self.edited.lock().unwrap_or_else(|e| e.into_inner());
        let message = self.message.lock().unwrap_or_else(|e| e.into_inner());
        edited
            .as_ref()
            .map_or(false, |e| e.as_slice() != message.raw())
    }
}

/// Told, on any thread, of the messages now held, oldest first.
// Note: Rust has no nested interface; InterceptQueue.Presenter is the module-level
// Presenter. Java's `List<Pending>` of references is Vec<Arc<Pending>>, and Send + Sync keep
// the callback callable from the connection threads, as Java's is.
pub trait Presenter: Send + Sync {
    fn held_changed(&self, held: Vec<Arc<Pending>>);
}

pub struct InterceptQueue {
    // Note: Java's ArrayList<Pending> guarded by synchronized(this) is one mutex; the
    // list holds Arc<Pending> so the presenter, the UI and the waiting thread share identity.
    held: Mutex<Vec<Arc<Pending>>>,
    // Note: Java's `volatile Presenter presenter` is a mutex-guarded Option; the guard is
    // released before the callback so a presenter may call back into the queue.
    presenter: Mutex<Option<Arc<dyn Presenter>>>,
}

impl InterceptQueue {
    /// The no-arg constructor Java supplies implicitly: nobody to show messages to, none held.
    pub fn new() -> InterceptQueue {
        InterceptQueue {
            held: Mutex::new(Vec::new()),
            presenter: Mutex::new(None),
        }
    }

    pub fn set_presenter(&self, p: Option<Arc<dyn Presenter>>) {
        *self.presenter.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }

    /// Called on a connection thread. Blocks until the user decides.
    pub fn submit(&self, p: Arc<Pending>) -> Action {
        let has_presenter = self
            .presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !has_presenter {
            return Action::Forward;
        }
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(&p));
        self.tell();
        p.r#await()
    }

    fn tell(&self) {
        let pr = self
            .presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(pr) = pr {
            pr.held_changed(self.held());
        }
    }

    /// Called by the UI once the user has acted on `p`.
    pub fn completed(&self, p: Arc<Pending>) {
        let removed;
        {
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            // Java's List.remove(Pending) compares by identity; the class has no equals.
            match held.iter().position(|h| Arc::ptr_eq(h, &p)) {
                Some(i) => {
                    held.remove(i);
                    removed = true;
                }
                None => removed = false,
            }
        }
        if removed {
            self.tell();
        }
    }

    /// The messages held now, oldest first.
    pub fn held(&self) -> Vec<Arc<Pending>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The oldest message held, or None.
    pub fn current(&self) -> Option<Arc<Pending>> {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .first()
            .cloned()
    }

    /// How many are held behind the oldest.
    pub fn pending_count(&self) -> i32 {
        let size = self.held.lock().unwrap_or_else(|e| e.into_inner()).len() as i32;
        std::cmp::max(0, size - 1)
    }

    /// Forward everything, used when interception is switched off and by "Forward all".
    pub fn release_all(&self) {
        self.resolve_all(Action::Forward);
    }

    /// Forward or drop every message held.
    pub fn resolve_all(&self, a: Action) {
        let all;
        {
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            all = held.clone();
            held.clear();
        }
        for p in &all {
            p.resolve(a, None);
        }
        if !all.is_empty() {
            self.tell();
        }
    }

    pub fn await_idle(&self, millis: i64) -> bool {
        // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
        let end = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            + millis;
        while (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64)
            < end
        {
            if self
                .held
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                return true;
            }
            // Note: TimeUnit.MILLISECONDS.sleep(20) is interruptible in Java and the catch
            // returns false; std::thread::sleep cannot be interrupted, so this only sleeps.
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }
}
