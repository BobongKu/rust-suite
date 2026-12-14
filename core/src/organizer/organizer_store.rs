//! Holds the Organizer's saved items and notifies listeners on any change.

use std::sync::{Arc, RwLock};

use crate::organizer::organizer_item::OrganizerItem;

// Note: Rust has no nested type declarations, so Java's OrganizerStore.Listener is this
// module-level trait. Java's listeners run on whatever thread changes the store.
pub trait Listener {
    fn changed(&self);
}

pub struct OrganizerStore {
    // Note: Java's CopyOnWriteArrayList<OrganizerItem> maps to RwLock<Vec<Arc<OrganizerItem>>>,
    // the allowed mapping; the list holds the same item object a caller put in, as in Java.
    items: RwLock<Vec<Arc<OrganizerItem>>>,
    // Note: Java's CopyOnWriteArrayList<Listener> maps to RwLock<Vec<Arc<dyn Listener>>>.
    listeners: RwLock<Vec<Arc<dyn Listener + Send + Sync>>>,
}

impl OrganizerStore {
    pub fn new() -> Self {
        Self {
            items: RwLock::new(Vec::new()),
            listeners: RwLock::new(Vec::new()),
        }
    }

    // Note: a Rust argument cannot be null, so Java's `i != null` guard has no reachable
    // branch.
    pub fn add(&self, i: &Arc<OrganizerItem>) {
        self.items.write().unwrap().push(Arc::clone(i));
        self.fire();
    }

    // Note: Java's List.remove(Object) compares with equals, and OrganizerItem has no
    // equals override, so it removes by object identity; Arc::ptr_eq is that identity. Java
    // also accepts null there, which removes nothing — an Arc cannot be null.
    pub fn remove(&self, i: &Arc<OrganizerItem>) {
        {
            let mut items = self.items.write().unwrap();
            if let Some(pos) = items.iter().position(|it| Arc::ptr_eq(it, i)) {
                items.remove(pos);
            }
        }
        self.fire();
    }

    pub fn clear(&self) {
        self.items.write().unwrap().clear();
        self.fire();
    }

    pub fn all(&self) -> Vec<Arc<OrganizerItem>> {
        self.items.read().unwrap().clone()
    }

    // Note: Java's addListener accepts null and would fail on it only when fire() runs;
    // a Rust Arc cannot be null.
    pub fn add_listener(&self, l: Arc<dyn Listener + Send + Sync>) {
        self.listeners.write().unwrap().push(l);
    }

    pub fn changed(&self) {
        self.fire();
    }

    // Note: Java's for-each over a CopyOnWriteArrayList walks the snapshot taken when the
    // loop started, so a listener added while firing is not called; cloning the list under the
    // read guard and calling outside it keeps that order.
    fn fire(&self) {
        let listeners = self.listeners.read().unwrap().clone();
        for l in listeners {
            l.changed();
        }
    }

    pub fn snapshot(&self) -> Vec<Arc<OrganizerItem>> {
        self.items.read().unwrap().clone()
    }

    // Note: Java's nullable List parameter is Option; a null list only clears.
    pub fn restore(&self, list: Option<&[Arc<OrganizerItem>]>) {
        {
            let mut items = self.items.write().unwrap();
            items.clear();
            if let Some(list) = list {
                items.extend(list.iter().cloned());
            }
        }
        self.fire();
    }
}
