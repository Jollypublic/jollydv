use super::*;

/// A key of class 0, capped at 2, or of class 1, capped at 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum K {
    A(u8),
    B(u8),
}

impl Capped for K {
    const CAPS: &'static [usize] = &[2, 1];

    fn class(&self) -> usize {
        match self {
            K::A(_) => 0,
            K::B(_) => 1,
        }
    }
}

#[test]
fn a_class_holds_its_cap_and_refuses_one_more() {
    let mut map = BoundedMap::<K, u32>::default();
    *map.get_or_insert(K::A(0)).unwrap() += 1;
    *map.get_or_insert(K::A(1)).unwrap() += 1;
    assert!(!map.has_room(&K::A(2)));
    assert_eq!(map.get_or_insert(K::A(2)), None);
    assert!(!map.contains_key(&K::A(2)));
    // A key already held is found at the cap, its value kept.
    assert_eq!(map.get_or_insert(K::A(0)).copied(), Some(1));
    assert_eq!(map[&K::A(0)], 1);
    assert_eq!((map.held(), map.len()), (&[2, 0][..], 2));
}

#[test]
fn each_class_has_its_own_cap() {
    let mut map = BoundedMap::<K, u32>::default();
    map.get_or_insert(K::A(0)).unwrap();
    assert!(map.get_or_insert(K::B(0)).is_some());
    assert_eq!(map.get_or_insert(K::B(1)), None);
    assert!(map.has_room(&K::A(1)));
    assert!(map.get_or_insert(K::A(1)).is_some());
    assert_eq!(map.held(), [2, 1]);
}

#[test]
fn a_removal_frees_a_place_in_its_class_only() {
    let mut map = BoundedMap::<K, u32>::default();
    for k in [K::A(0), K::A(1), K::B(0)] {
        map.get_or_insert(k).unwrap();
    }
    map.retain(|k, _| *k != K::A(0));
    assert_eq!(map.held(), [1, 1]);
    assert!(map.get_or_insert(K::A(2)).is_some());
    assert_eq!(map.get_or_insert(K::A(3)), None);
    assert_eq!(map.get_or_insert(K::B(1)), None);
    assert_eq!(map.keys().count(), 3);
}
