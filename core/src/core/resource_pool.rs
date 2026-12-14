use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy)]
pub enum DelayMode {
    Fixed,
    Random,
    Increment,
}

pub const DEFAULT_NAME: &str = "Default resource pool";

/// A resource pool: how many requests a task may have in flight at once and
/// how it paces them. Tasks (scans, live tasks, Intruder attacks) pick a pool;
/// the pools themselves are managed under Settings > Project > Tasks. The
/// registry holds every pool for the project, starting with the default.
pub struct ResourcePool {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    name: String,
    limit_concurrent: bool,
    concurrent: i32,
    delay_on: bool,
    delay_ms: i32,
    delay_mode: DelayMode,
    increment_ms: i32,
    throttle_on: bool,
    throttle429: bool,
    throttle503: bool,
    throttle_other: String,
}

impl ResourcePool {
    pub fn new(name: String) -> ResourcePool {
        ResourcePool {
            name,
            limit_concurrent: true,
            concurrent: 10,
            delay_on: false,
            delay_ms: 0,
            delay_mode: DelayMode::Fixed,
            increment_ms: 0,
            throttle_on: false,
            throttle429: true,
            throttle503: false,
            throttle_other: String::new(),
        }
    }

    pub fn default_pool() -> ResourcePool {
        let mut p = ResourcePool::new(DEFAULT_NAME.to_string());
        p.throttle_on = true;
        p
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn set_name(&mut self, n: String) {
        self.name = n;
    }
    pub fn limit_concurrent(&self) -> bool {
        self.limit_concurrent
    }
    pub fn set_limit_concurrent(&mut self, b: bool) {
        self.limit_concurrent = b;
    }
    pub fn concurrent(&self) -> i32 {
        self.concurrent
    }
    pub fn set_concurrent(&mut self, n: i32) {
        self.concurrent = n.max(1);
    }
    pub fn delay_on(&self) -> bool {
        self.delay_on
    }
    pub fn set_delay_on(&mut self, b: bool) {
        self.delay_on = b;
    }
    pub fn delay_ms(&self) -> i32 {
        self.delay_ms
    }
    pub fn set_delay_ms(&mut self, ms: i32) {
        self.delay_ms = ms.max(0);
    }
    pub fn delay_mode(&self) -> &DelayMode {
        &self.delay_mode
    }
    pub fn set_delay_mode(&mut self, m: DelayMode) {
        self.delay_mode = m;
    }
    pub fn increment_ms(&self) -> i32 {
        self.increment_ms
    }
    pub fn set_increment_ms(&mut self, ms: i32) {
        self.increment_ms = ms.max(0);
    }
    pub fn throttle_on(&self) -> bool {
        self.throttle_on
    }
    pub fn set_throttle_on(&mut self, b: bool) {
        self.throttle_on = b;
    }
    pub fn throttle429(&self) -> bool {
        self.throttle429
    }
    pub fn set_throttle429(&mut self, b: bool) {
        self.throttle429 = b;
    }
    pub fn throttle503(&self) -> bool {
        self.throttle503
    }
    pub fn set_throttle503(&mut self, b: bool) {
        self.throttle503 = b;
    }
    pub fn throttle_other(&self) -> &str {
        &self.throttle_other
    }
    // Note: Java's `s == null ? "" : s` branch is unrepresentable for a Rust String.
    pub fn set_throttle_other(&mut self, s: String) {
        self.throttle_other = s;
    }

    /// The effective concurrency: the limit, or unbounded (a large number) when unlimited.
    pub fn effective_concurrent(&self) -> i32 {
        if self.limit_concurrent {
            self.concurrent
        } else {
            50
        }
    }

    pub fn request_delay_text(&self) -> String {
        if !self.delay_on {
            return String::new();
        }
        format!("{} ms", self.delay_ms)
    }
    pub fn random_delay_text(&self) -> String {
        if self.delay_on && matches!(self.delay_mode, DelayMode::Random) {
            "Yes".to_string()
        } else {
            String::new()
        }
    }
    pub fn delay_increment_text(&self) -> String {
        if self.delay_on && matches!(self.delay_mode, DelayMode::Increment) {
            format!("{} ms", self.increment_ms)
        } else {
            String::new()
        }
    }
    pub fn auto_throttle_text(&self) -> String {
        if self.throttle_on {
            "Yes".to_string()
        } else {
            "No".to_string()
        }
    }

    pub fn copy(&self) -> ResourcePool {
        let mut p = ResourcePool::new(self.name.clone());
        p.limit_concurrent = self.limit_concurrent;
        p.concurrent = self.concurrent;
        p.delay_on = self.delay_on;
        p.delay_ms = self.delay_ms;
        p.delay_mode = self.delay_mode;
        p.increment_ms = self.increment_ms;
        p.throttle_on = self.throttle_on;
        p.throttle429 = self.throttle429;
        p.throttle503 = self.throttle503;
        p.throttle_other = self.throttle_other.clone();
        p
    }
}

// Note: Java's `@Override public String toString()` maps to Display and prints the pool's name.
impl fmt::Display for ResourcePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

// ---- the project's registry of pools ----

// Note: java.lang.Runnable becomes a shareable closure so listeners can be copied out under the lock.
pub type Runnable = Arc<dyn Fn() + Send + Sync + 'static>;

// Note: Java's static field initializers become OnceLock-guarded mutexes (std blocking only);
// entries are shared handles so `all` and `byName` expose the live pool, as they do in Java.
static POOLS: OnceLock<Mutex<Vec<Arc<Mutex<ResourcePool>>>>> = OnceLock::new();
static LISTENERS: OnceLock<Mutex<Vec<Runnable>>> = OnceLock::new();

// Note: Java initializes POOLS inline at class load; Rust needs a OnceLock accessor.
fn pools_lock() -> &'static Mutex<Vec<Arc<Mutex<ResourcePool>>>> {
    POOLS.get_or_init(|| Mutex::new(vec![Arc::new(Mutex::new(ResourcePool::default_pool()))]))
}

// Note: Java initializes LISTENERS inline at class load; Rust needs a OnceLock accessor.
fn listeners_lock() -> &'static Mutex<Vec<Runnable>> {
    LISTENERS.get_or_init(|| Mutex::new(Vec::new()))
}

impl ResourcePool {
    // Note: Java returns an unmodifiable list of the live pools; Arc handles expose the same live entries.
    pub fn all() -> Vec<Arc<Mutex<ResourcePool>>> {
        pools_lock().lock().unwrap().clone()
    }

    // Note: Java returns the registry's live instance; the Arc handle is that same entry.
    pub fn by_name(name: &str) -> Arc<Mutex<ResourcePool>> {
        let pools = pools_lock().lock().unwrap();
        if let Some(p) = ResourcePool::by_name_or_null(&pools, name) {
            return p;
        }
        Arc::clone(&pools[0])
    }

    // Note: a Rust argument cannot be null, so Java's `p == null` guard has no reachable branch.
    pub fn add(p: Arc<Mutex<ResourcePool>>) {
        let base = {
            let pool = p.lock().unwrap();
            if pool.name.trim().is_empty() {
                "Resource pool".to_string()
            } else {
                pool.name.clone()
            }
        };
        let mut pools = pools_lock().lock().unwrap();
        let mut n = base.clone();
        let mut i = 2;
        while ResourcePool::by_name_or_null(&pools, &n).is_some() {
            n = format!("{} {}", base, i);
            i += 1;
        }
        p.lock().unwrap().name = n;
        pools.push(Arc::clone(&p));
        // Note: Java's synchronized add holds the class monitor through changed(); std's mutex is not
        // reentrant, so it is released first.
        drop(pools);
        ResourcePool::changed();
    }

    // Note: Java removes the identical instance; `Arc::ptr_eq` is that identity test for shared handles.
    pub fn remove(p: &Arc<Mutex<ResourcePool>>) {
        let mut pools = pools_lock().lock().unwrap();
        if p.lock().unwrap().name == DEFAULT_NAME {
            return;
        }
        if let Some(idx) = pools.iter().position(|q| Arc::ptr_eq(q, p)) {
            pools.remove(idx);
        }
        // Note: as in add, Java runs changed() while its synchronized monitor is still held.
        drop(pools);
        ResourcePool::changed();
    }

    // Note: Java's null-argument branch is unrepresentable for a Vec; an empty list takes the same path.
    pub fn replace_all(pools: Vec<Arc<Mutex<ResourcePool>>>) {
        let mut registry = pools_lock().lock().unwrap();
        registry.clear();
        if pools.is_empty() {
            registry.push(Arc::new(Mutex::new(ResourcePool::default_pool())));
        } else {
            registry.extend(pools);
        }
        if ResourcePool::by_name_or_null(&registry, DEFAULT_NAME).is_none() {
            registry.insert(0, Arc::new(Mutex::new(ResourcePool::default_pool())));
        }
        // Note: as in add, Java runs changed() while its synchronized monitor is still held.
        drop(registry);
        ResourcePool::changed();
    }

    // Note: the registry sits behind a mutex, so the scan takes the locked slice instead of the static field.
    fn by_name_or_null(
        pools: &[Arc<Mutex<ResourcePool>>],
        name: &str,
    ) -> Option<Arc<Mutex<ResourcePool>>> {
        for p in pools {
            if p.lock().unwrap().name == name {
                return Some(Arc::clone(p));
            }
        }
        None
    }

    pub fn add_listener(r: Runnable) {
        listeners_lock().lock().unwrap().push(r);
    }
    pub fn changed() {
        let ls: Vec<Runnable> = {
            let listeners = listeners_lock().lock().unwrap();
            listeners.clone()
        };
        for r in ls {
            r();
        }
    }
}
