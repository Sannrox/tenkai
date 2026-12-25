//! A small stand-in for the standard ordered collections, for the proofs: the
//! prover cannot bound a search through a tree. Sets are bit masks over the
//! proofs' finite universe. The test below holds it to the real collections.

#[cfg(kani)]
use crate::auth_context::AuthError;
use crate::auth_context::DeliveryCapability;

pub const CAPABILITIES: [DeliveryCapability; 4] = [
    DeliveryCapability::Read,
    DeliveryCapability::Publish,
    DeliveryCapability::Management,
    DeliveryCapability::Debug,
];

pub const NAMES: [&str; 3] = ["a", "b", "c"];

/// Capability names cut to one letter, so every string has one length.
#[cfg(kani)]
pub fn parse_delivery_capability(name: &str) -> Result<DeliveryCapability, AuthError> {
    Ok(match name.as_bytes()[0] {
        b'r' => DeliveryCapability::Read,
        b'p' => DeliveryCapability::Publish,
        b'm' => DeliveryCapability::Management,
        _ => DeliveryCapability::Debug,
    })
}

/// A value of the proofs' finite universe.
pub trait Symbol {
    fn index(&self) -> u8;
}
impl Symbol for &str {
    fn index(&self) -> u8 {
        self.as_bytes()[0] - b'a'
    }
}
impl Symbol for DeliveryCapability {
    fn index(&self) -> u8 {
        *self as u8
    }
}

pub struct BTreeSet<T> {
    bits: u8,
    of: std::marker::PhantomData<T>,
}
impl<T> Clone for BTreeSet<T> {
    fn clone(&self) -> Self {
        Self {
            bits: self.bits,
            of: self.of,
        }
    }
}
impl<T> Default for BTreeSet<T> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T> BTreeSet<T> {
    pub fn new() -> Self {
        Self::from_bits(0)
    }
    pub fn from_bits(bits: u8) -> Self {
        Self {
            bits,
            of: std::marker::PhantomData,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.bits == 0
    }
    pub fn is_superset(&self, other: &Self) -> bool {
        other.bits & !self.bits == 0
    }
    pub fn clear(&mut self) {
        self.bits = 0;
    }
}
impl<T: Symbol> BTreeSet<T> {
    pub fn contains(&self, value: &T) -> bool {
        self.bits & (1 << value.index()) != 0
    }
    pub fn insert(&mut self, value: T) {
        self.bits |= 1 << value.index();
    }
}
impl BTreeSet<DeliveryCapability> {
    pub fn iter(&self) -> Members {
        Members(self.bits)
    }
}
/// The members of a capability set, lowest first.
pub struct Members(u8);
impl Iterator for Members {
    type Item = &'static DeliveryCapability;
    fn next(&mut self) -> Option<Self::Item> {
        let at = if self.0 & 1 != 0 {
            0
        } else if self.0 & 2 != 0 {
            1
        } else if self.0 & 4 != 0 {
            2
        } else if self.0 & 8 != 0 {
            3
        } else {
            return None;
        };
        self.0 &= !(1 << at);
        Some(&CAPABILITIES[at])
    }
}
impl<T: Symbol> Extend<T> for BTreeSet<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, values: I) {
        for value in values {
            self.insert(value);
        }
    }
}
impl<T: Symbol> FromIterator<T> for BTreeSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Self {
        let mut set = Self::new();
        set.extend(values);
        set
    }
}
impl IntoIterator for BTreeSet<DeliveryCapability> {
    type Item = DeliveryCapability;
    type IntoIter = std::iter::Copied<Members>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter().copied()
    }
}
impl<'a> IntoIterator for BTreeSet<&'a str> {
    type Item = &'a str;
    type IntoIter = std::iter::Empty<&'a str>;
    fn into_iter(self) -> Self::IntoIter {
        unreachable!("the proofs stop at the merge result")
    }
}

/// A map keyed by the one-letter names.
#[derive(Clone)]
pub struct BTreeMap<K, V> {
    slots: [Option<V>; 3],
    of: std::marker::PhantomData<K>,
}
impl<'a, V: Default> BTreeMap<&'a str, V> {
    pub fn new() -> Self {
        Self {
            slots: [None, None, None],
            of: std::marker::PhantomData,
        }
    }
    pub fn len(&self) -> usize {
        usize::from(self.slots[0].is_some())
            + usize::from(self.slots[1].is_some())
            + usize::from(self.slots[2].is_some())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn first_key_value(&self) -> Option<(&&'static str, &V)> {
        match &self.slots {
            [Some(value), _, _] => Some((&"a", value)),
            [_, Some(value), _] => Some((&"b", value)),
            [_, _, Some(value)] => Some((&"c", value)),
            _ => None,
        }
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.slots.iter().flatten()
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.slots[usize::from(key.as_bytes()[0] - b'a')].as_ref()
    }
    pub fn entry(&mut self, key: &'a str) -> &mut Option<V> {
        &mut self.slots[usize::from(key.as_bytes()[0] - b'a')]
    }
}
pub trait OrDefault<V> {
    fn or_default(self) -> V;
}
impl<'a, V: Default> OrDefault<&'a mut V> for &'a mut Option<V> {
    fn or_default(self) -> &'a mut V {
        self.get_or_insert_with(V::default)
    }
}

#[cfg(test)]
mod tests {
    use std::collections;

    use super::*;

    /// Every operation the merge uses, on every pair of sets.
    fn agrees<T: Symbol + Ord + Copy + std::fmt::Debug>(universe: &[T]) {
        let subset = |bits: usize| {
            let chosen = move |(at, _): &(usize, &T)| bits & (1 << at) != 0;
            universe
                .iter()
                .enumerate()
                .filter(chosen)
                .map(|(_, value)| *value)
        };
        for left in 0..1 << universe.len() {
            for right in 0..1 << universe.len() {
                let mut model: BTreeSet<T> = subset(left).collect();
                let mut real: collections::BTreeSet<T> = subset(left).collect();
                let (model_right, real_right) = (subset(right).collect(), subset(right).collect());
                assert_eq!(
                    model.is_superset(&model_right),
                    real.is_superset(&real_right)
                );
                model.extend(subset(right));
                real.extend(subset(right));
                assert_eq!(model.is_empty(), real.is_empty());
                for value in universe {
                    assert_eq!(model.contains(value), real.contains(value), "{value:?}");
                }
                model.clear();
                assert!(model.is_empty());
            }
        }
    }

    #[test]
    fn the_stand_in_behaves_like_the_standard_collections() {
        agrees(&CAPABILITIES);
        agrees(&NAMES);
        for bits in 0..16 {
            let model = BTreeSet::<DeliveryCapability>::from_bits(bits);
            let real: collections::BTreeSet<_> = model.clone().into_iter().collect();
            assert!(
                CAPABILITIES
                    .iter()
                    .all(|it| real.contains(it) == model.contains(it))
            );
            assert!(model.iter().eq(real.iter()));
        }
        for first in NAMES {
            for second in NAMES {
                let mut model: BTreeMap<&str, u8> = BTreeMap::new();
                let mut real: collections::BTreeMap<&str, u8> = collections::BTreeMap::new();
                assert!(model.is_empty());
                for (value, key) in [(1, first), (2, second)] {
                    *model.entry(key).or_default() += value;
                    *real.entry(key).or_default() += value;
                }
                assert_eq!(model.len(), real.len());
                assert_eq!(model.first_key_value(), real.first_key_value());
                assert!(model.values().eq(real.values()));
                assert!(NAMES.iter().all(|key| model.get(key) == real.get(key)));
            }
        }
    }
}
