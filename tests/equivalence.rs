// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use hashserv_model::{InvalidUnihash, Store};

#[test]
fn same_output_converges_only_within_one_method() {
    let mut db = Store::default();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    assert_eq!(db.report("m", "t1", "out", &a).unwrap(), a);
    assert_eq!(db.report("m", "t2", "out", &b).unwrap(), a);
    assert!(!db.exists(&b));
    assert_eq!(db.report("other", "t2", "out", &b).unwrap(), b);
    assert_eq!(db.get("m", "t2"), Some(a.as_str()));
    assert!(db.exists(&b));
}

#[test]
fn diverging_output_preserves_both_first_mappings() {
    let mut db = Store::default();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    db.report("m", "first", "x", &a).unwrap();
    db.report("m", "second", "y", &b).unwrap();
    assert_eq!(db.report("m", "second", "x", &a).unwrap(), b);
    assert_eq!(db.report("m", "third", "x", &b).unwrap(), a);
    assert_eq!(db.report("m", "second", "z", &a).unwrap(), b);
    assert_eq!(db.report("m", "fourth", "z", &a).unwrap(), b);
}

#[test]
fn reader_reports_are_side_effect_free() {
    let mut db = Store::default();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    db.report("m", "task", "known", &a).unwrap();
    assert_eq!(db.report_read_only("m", "known", &b).unwrap(), a);
    assert_eq!(db.report_read_only("m", "new", &b).unwrap(), b);
    assert_eq!(db.report_read_only("m", "new", &a).unwrap(), a);
    assert!(!db.exists(&b));
}

#[test]
fn explicit_equivalence_wins_before_first_output() {
    let mut db = Store::default();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    assert_eq!(db.report_equiv("m", "task", &a).unwrap(), a);
    assert_eq!(db.report_equiv("m", "task", &b).unwrap(), a);
    assert_eq!(db.report("m", "task", "out", &b).unwrap(), a);
    assert_eq!(db.report_read_only("m", "out", &b).unwrap(), a);
}

#[test]
fn invalid_reports_cannot_create_mappings() {
    let mut db = Store::default();
    for bad in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        assert_eq!(db.report("m", "t", "o", &bad), Err(InvalidUnihash));
        assert_eq!(db.report_equiv("m", "t", &bad), Err(InvalidUnihash));
        assert_eq!(db.report_read_only("m", "o", &bad), Err(InvalidUnihash));
        assert_eq!(db.get("m", "t"), None);
        assert!(!db.exists(&bad));
    }
}
