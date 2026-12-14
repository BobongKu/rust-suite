//! Runs an Interactsh client in the background and holds the interactions
//! it collects, so the whole suite shares one collaborator session.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::core::settings::Settings;
use crate::oast::interactsh::Interactsh;
use crate::oast::interaction::Interaction;

/// Notified as interactions arrive and as the status changes.
pub trait Listener: Send + Sync {
    fn interactions_added(&self, added: &[Interaction]);
    fn status_changed(&self, status: &str);
}

struct Inner {
    settings: Option<Arc<Settings>>,
    interactions: Mutex<Vec<Interaction>>,
    listeners: Mutex<Vec<Arc<dyn Listener>>>,
    client: Mutex<Option<Arc<Interactsh>>>,
    poller: Mutex<Option<JoinHandle<()>>>,
    running: AtomicBool,
    generation: AtomicU64,
    status: Mutex<String>,
    start_lock: Mutex<()>,
    poll_lock: Mutex<()>,
    poll_cv: Condvar,
    self_ref: Weak<Inner>,
}

pub struct Collaborator {
    inner: Arc<Inner>,
}

impl Collaborator {
    pub const SERVER_KEY: &'static str = "oast.server";
    pub const TOKEN_KEY: &'static str = "oast.token";
    pub const DEFAULT_SERVER: &'static str = "https://oast.pro";

    /// The public servers, tried in this order when no server of the tester's own is set.
    pub const PUBLIC_SERVERS: [&'static str; 5] = [
        Self::DEFAULT_SERVER,
        "https://oast.live",
        "https://oast.fun",
        "https://oast.site",
        "https://oast.me",
    ];

    /// The servers to try: the tester's own and no other, or the public ones in turn.
    pub fn servers_to_try(configured: Option<&str>) -> Vec<String> {
        let mut s = configured.unwrap_or("").trim().to_string();
        while s.ends_with('/') {
            s.pop();
        }
        let lower = s.to_lowercase();
        if s.is_empty() || Self::PUBLIC_SERVERS.contains(&lower.as_str()) {
            let mut out: Vec<String> = Self::PUBLIC_SERVERS.iter().map(|s| s.to_string()).collect();
            if !s.is_empty() {
                if let Some(pos) = out.iter().position(|x| *x == lower) {
                    let chosen = out.remove(pos);
                    out.insert(0, chosen);
                }
            }
            return out;
        }
        vec![s]
    }

    const POLL_INTERVAL_MS: u64 = 5000;

    pub fn new(settings: Option<Arc<Settings>>) -> Self {
        Self {
            inner: Arc::new_cyclic(|self_ref| Inner {
                settings,
                interactions: Mutex::new(Vec::new()),
                listeners: Mutex::new(Vec::new()),
                client: Mutex::new(None),
                poller: Mutex::new(None),
                running: AtomicBool::new(false),
                generation: AtomicU64::new(0),
                status: Mutex::new("not started".to_string()),
                start_lock: Mutex::new(()),
                poll_lock: Mutex::new(()),
                poll_cv: Condvar::new(),
                self_ref: self_ref.clone(),
            }),
        }
    }

    pub fn add_listener(&self, l: Arc<dyn Listener>) {
        self.inner.listeners.lock().unwrap().push(l);
    }

    pub fn status(&self) -> String {
        self.inner.status.lock().unwrap().clone()
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
            && self
                .inner
                .client
                .lock()
                .unwrap()
                .as_ref()
                .map(|c| c.is_registered())
                .unwrap_or(false)
    }

    /// The configured server URL, or the public default.
    pub fn server_url(&self) -> String {
        let s = self
            .inner
            .settings
            .as_ref()
            .map(|s| s.get(Self::SERVER_KEY, Self::DEFAULT_SERVER))
            .unwrap_or_else(|| Self::DEFAULT_SERVER.to_string());
        if s.trim().is_empty() {
            Self::DEFAULT_SERVER.to_string()
        } else {
            s
        }
    }

    /// Register with the server and begin polling. Safe to call again to restart
    /// against a changed server. Returns None on success or an error message.
    pub fn start(&self) -> Option<String> {
        self.inner.start()
    }

    pub fn stop(&self) {
        self.inner.stop();
    }

    pub fn payload_host(&self) -> Option<String> {
        let c = self.inner.client.lock().unwrap().clone();
        c.filter(|c| c.is_registered()).map(|c| c.new_payload_host())
    }

    pub fn payload_url(&self) -> Option<String> {
        let c = self.inner.client.lock().unwrap().clone();
        c.filter(|c| c.is_registered()).map(|c| c.new_payload_url())
    }

    pub fn correlation_id(&self) -> String {
        self.inner
            .client
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.correlation_id().to_string())
            .unwrap_or_default()
    }

    pub fn interactions(&self) -> Vec<Interaction> {
        self.inner.interactions.lock().unwrap().clone()
    }

    /// Interactions whose host carries the given nonce, for a check's correlation.
    pub fn interactions_for(&self, nonce: &str) -> Vec<Interaction> {
        let corr = self.correlation_id();
        self.inner
            .interactions
            .lock()
            .unwrap()
            .iter()
            .filter(|i| i.nonce(Some(&corr)) == nonce)
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        self.inner.interactions.lock().unwrap().clear();
    }

    /// Poll the server right away instead of waiting out the interval.
    pub fn poll_now(&self) {
        let _guard = self.inner.poll_lock.lock().unwrap();
        self.inner.poll_cv.notify_all();
    }
}

impl Inner {
    fn token(&self) -> String {
        self.settings
            .as_ref()
            .map(|s| s.get(Collaborator::TOKEN_KEY, ""))
            .unwrap_or_default()
    }

    fn start(&self) -> Option<String> {
        let _guard = self.start_lock.lock().unwrap();
        self.stop_locked();
        if let Some(settings) = &self.settings {
            if settings.get("oast.mode", "default") == "none" {
                self.set_status("disabled in Settings > Project > Collaborator");
                return Some(
                    "Collaborator is disabled (Settings > Project > Collaborator).".to_string(),
                );
            }
        }
        let servers = Collaborator::servers_to_try(Some(&self.server_url()));
        let mut why: Option<String> = None;
        for server in &servers {
            let c = match Interactsh::new(Some(server), Some(&self.token())) {
                Ok(c) => c,
                Err(e) => {
                    why.get_or_insert(e);
                    continue;
                }
            };
            self.set_status(&format!("registering with {}...", c.server_host()));
            if let Some(settings) = &self.settings {
                c.poll_at(
                    Some(&settings.get("oast.polling", "")),
                    settings.get_bool("oast.pollHttp", false),
                );
            }
            match c.register() {
                Ok(()) => {
                    let c = Arc::new(c);
                    *self.client.lock().unwrap() = Some(Arc::clone(&c));
                    self.running.store(true, Ordering::SeqCst);
                    let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
                    self.set_status(&format!("registered with {}", c.server_host()));
                    // The poller holds its own Arc, so it outlives the caller's borrow.
                    let inner = self.self_ref.upgrade().expect("collaborator alive");
                    let handle = thread::Builder::new()
                        .name("oast-poller".to_string())
                        .spawn(move || inner.poll_loop(gen))
                        .ok();
                    *self.poller.lock().unwrap() = handle;
                    return None;
                }
                Err(e) => {
                    why.get_or_insert(e);
                }
            }
        }
        let tried = servers
            .iter()
            .map(|s| {
                let lower = s.to_lowercase();
                if let Some(rest) = lower.strip_prefix("https://") {
                    s[s.len() - rest.len()..].to_string()
                } else if let Some(rest) = lower.strip_prefix("http://") {
                    s[s.len() - rest.len()..].to_string()
                } else {
                    s.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let why = why.unwrap_or_default();
        self.set_status(&format!("registration failed: {}", why));
        Some(if servers.len() == 1 {
            format!("Could not register with {}: {}.", tried, why)
        } else {
            format!(
                "None of the public Collaborator servers responded ({}): {}.\n\
                 Check the internet connection, or configure a self-hosted server in the Collaborator tab's options.",
                tried, why
            )
        })
    }

    fn server_url(&self) -> String {
        let s = self
            .settings
            .as_ref()
            .map(|s| s.get(Collaborator::SERVER_KEY, Collaborator::DEFAULT_SERVER))
            .unwrap_or_else(|| Collaborator::DEFAULT_SERVER.to_string());
        if s.trim().is_empty() {
            Collaborator::DEFAULT_SERVER.to_string()
        } else {
            s
        }
    }

    fn stop(&self) {
        let _guard = self.start_lock.lock().unwrap();
        self.stop_locked();
    }

    fn stop_locked(&self) {
        self.running.store(false, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        if self.poller.lock().unwrap().take().is_some() {
            // Note: Rust cannot interrupt a thread in flight; bumping generation and
            // notifying poll_cv wakes a waiting poller and lets an in-flight poller exit
            // without blocking stop() on handle.join(), matching Java's non-blocking stop().
            let _poll_guard = self.poll_lock.lock().unwrap();
            self.poll_cv.notify_all();
        }
        *self.client.lock().unwrap() = None;
    }

    fn poll_loop(self: &Arc<Self>, gen: u64) {
        while self.running.load(Ordering::SeqCst) && self.generation.load(Ordering::SeqCst) == gen {
            let client = self.client.lock().unwrap().clone();
            let Some(c) = client else {
                break;
            };
            match c.poll() {
                Ok(fresh) => {
                    if !fresh.is_empty() {
                        self.interactions.lock().unwrap().extend(fresh.clone());
                        for l in self.listeners.lock().unwrap().iter() {
                            l.interactions_added(&fresh);
                        }
                    }
                }
                Err(e) => {
                    if !self.running.load(Ordering::SeqCst)
                        || self.generation.load(Ordering::SeqCst) != gen
                    {
                        return;
                    }
                    self.set_status(&format!("poll error: {}", e));
                }
            }
            let guard = self.poll_lock.lock().unwrap();
            // Note: recheck running/generation under poll_lock so a stop() while poll()
            // was in flight is not missed and does not sleep out POLL_INTERVAL_MS.
            if !self.running.load(Ordering::SeqCst)
                || self.generation.load(Ordering::SeqCst) != gen
            {
                return;
            }
            let _ = self
                .poll_cv
                .wait_timeout(guard, Duration::from_millis(Collaborator::POLL_INTERVAL_MS));
        }
    }

    fn set_status(&self, s: &str) {
        *self.status.lock().unwrap() = s.to_string();
        for l in self.listeners.lock().unwrap().iter() {
            l.status_changed(s);
        }
    }
}

impl Drop for Collaborator {
    fn drop(&mut self) {
        self.inner.stop();
    }
}
