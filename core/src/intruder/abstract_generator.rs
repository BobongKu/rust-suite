/// Shared change-notification plumbing for the payload generators.
// Note: Java's abstract class maps to a struct used by composition; concrete
// generators supply the remaining PayloadGenerator methods and delegate these two overrides.
pub struct AbstractGenerator {
    on_change: Option<Box<dyn Fn() + Send + Sync>>,
    pub base: Vec<String>,
}

impl AbstractGenerator {
    // Note: This explicit constructor maps Java's implicit no-arg constructor;
    // null and List.of() map to None and an empty Vec.
    pub fn new() -> Self {
        Self {
            on_change: None,
            base: Vec::new(),
        }
    }

    // Note: Java's nullable Runnable maps to Option<Box<dyn Fn() + Send + Sync>>.
    pub fn on_change(&mut self, r: Option<Box<dyn Fn() + Send + Sync>>) {
        self.on_change = r;
    }

    // Note: Java's nullable List maps to Option<Vec<String>>; None stores an empty Vec.
    pub fn set_base(&mut self, b: Option<Vec<String>>) {
        self.base = b.unwrap_or_default();
    }

    /// Notify the owning set that the count may have changed.
    pub fn fire(&self) {
        if let Some(r) = &self.on_change {
            r();
        }
    }
}
