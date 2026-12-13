//! A map with a fixed cap on its keys, generic over the key, that the sign-in rate limits keep their per-source and
//! per-user state in: a new key past the cap gets one fixed answer, so a flood of keys cannot grow memory.
//!
//! A key belongs to one class, and each class has a cap of its own ([`Capped::CAPS`]). A key already held is always
//! found; a new key is made only while its class has room, and otherwise the map answers `None`, which the store
//! turns into its own answer when full. No key is evicted to make room: a place frees only when the store's
//! [`BoundedMap::retain`] drops a key.

use std::collections::HashMap;
use std::hash::Hash;
use std::ops::Index;

/// A key of a [`BoundedMap`]: its class, and each class's cap.
pub(crate) trait Capped: Eq + Hash {
    /// The most keys of each class the map holds, by class.
    const CAPS: &'static [usize];

    /// This key's class, an index into [`Capped::CAPS`].
    fn class(&self) -> usize;
}

/// A map whose keys of each class are held to that class's cap.
pub(crate) struct BoundedMap<K, V> {
    entries: HashMap<K, V>,
    /// Keys held, by class.
    held: Vec<usize>,
}

impl<K: Capped, V> Default for BoundedMap<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            held: vec![0; K::CAPS.len()],
        }
    }
}

impl<K: Capped, V: Default> BoundedMap<K, V> {
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    /// Whether a new key of `key`'s class would be made.
    pub(crate) fn has_room(&self, key: &K) -> bool {
        let class = key.class();
        self.held[class] < K::CAPS[class]
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    /// `key`'s value, made empty if the key is new and its class has room; `None` if it is new and its class is full.
    pub(crate) fn get_or_insert(&mut self, key: K) -> Option<&mut V> {
        if !self.entries.contains_key(&key) {
            if !self.has_room(&key) {
                return None;
            }
            self.held[key.class()] += 1;
        }
        Some(self.entries.entry(key).or_default())
    }

    /// Keeps the keys `keep` answers true for; each dropped key frees a place in its class.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let held = &mut self.held;
        self.entries.retain(|k, v| {
            let kept = keep(k, v);
            if !kept {
                held[k.class()] -= 1;
            }
            kept
        });
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    /// Keys held, by class.
    #[cfg(test)]
    pub(crate) fn held(&self) -> &[usize] {
        &self.held
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K: Capped, V> Index<&K> for BoundedMap<K, V> {
    type Output = V;

    fn index(&self, key: &K) -> &V {
        &self.entries[key]
    }
}

#[cfg(test)]
mod tests;
