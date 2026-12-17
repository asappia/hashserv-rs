// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn invalid_hash_is_rejected_before_allocating_a_method() {
    let mut store = Store::default();
    let bad = "f".repeat(63);
    let error = store.report("m", "t", "o", &bad).unwrap_err();
    assert_eq!(error.to_string(), "Invalid unihash");
    assert!(store.methods.is_empty() && store.known.is_empty());
}

#[test]
fn read_only_misses_never_reserve_outputs() {
    let mut store = Store::default();
    let first = "0".repeat(64);
    let second = "1".repeat(64);
    assert_eq!(store.report_read_only("m", "o", &first).unwrap(), first);
    assert!(store.methods.is_empty());
    store.report("m", "t", "o", &second).unwrap();
    assert_eq!(store.report_read_only("m", "o", &first).unwrap(), second);
    assert_eq!(store.get("m", "t"), Some(second.as_str()));
    assert!(!store.exists(&first));
}

#[test]
fn existing_equivalence_wins_without_indexing_losing_candidates() {
    let mut store = Store::default();
    let canonical = "a".repeat(64);
    let rejected = "b".repeat(64);
    store.report_equiv("m", "a", &canonical).unwrap();
    for t in ["a", "b", "c"] {
        assert_eq!(store.report("m", t, "out", &rejected).unwrap(), canonical);
    }
    assert_eq!(store.methods["m"].tasks.len(), 3);
    assert_eq!(store.methods["m"].outputs.len(), 1);
    assert_eq!(store.known, HashSet::from([canonical]));
}
