// SPDX-License-Identifier: GPL-2.0-only
use super::*;
#[test]
fn different_users_have_different_verifiers() {
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"key", "ab", "c"));
    assert_eq!(token().len(), 64);
    assert_ne!(token(), token());
    assert!(parse_perms(vec!["@root".into()]).is_err());
}
