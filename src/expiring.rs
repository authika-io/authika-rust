//! Values that are kept for a limited time.
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

struct Entry<T> {
    value: T,
    until: Instant,
    serial: u64,
}

/// Drops its oldest entry when it is full. Every value should get the same lifetime.
pub(crate) struct Expiring<T> {
    entries: HashMap<String, Entry<T>>,
    /// The keys, oldest first.
    order: BTreeMap<u64, String>,
    serial: u64,
}

impl<T> Default for Expiring<T> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            serial: 0,
        }
    }
}

impl<T> Expiring<T> {
    /// Add or replace a value.
    pub fn put(&mut self, key: &str, value: T, lifetime: Duration, capacity: usize) {
        self.remove(key);
        let now = Instant::now();
        while let Some((_, oldest)) = self.order.first_key_value() {
            let live = self.entries.get(oldest).is_some_and(|e| e.until > now);
            if live && self.entries.len() < capacity {
                break;
            }
            let oldest = oldest.clone();
            self.remove(&oldest);
        }
        self.serial += 1;
        let (until, serial) = (now + lifetime, self.serial);
        self.order.insert(serial, key.into());
        let entry = Entry {
            value,
            until,
            serial,
        };
        self.entries.insert(key.into(), entry);
    }

    /// Return a value that has not expired.
    #[cfg(any(test, feature = "axum"))]
    pub fn get(&self, key: &str) -> Option<&T> {
        let entry = self.entries.get(key)?;
        (entry.until > Instant::now()).then_some(&entry.value)
    }

    /// Return and remove a value.
    pub fn take(&mut self, key: &str) -> Option<T> {
        let entry = self.remove(key)?;
        (entry.until > Instant::now()).then_some(entry.value)
    }

    fn remove(&mut self, key: &str) -> Option<Entry<T>> {
        let entry = self.entries.remove(key)?;
        self.order.remove(&entry.serial);
        Some(entry)
    }
}
