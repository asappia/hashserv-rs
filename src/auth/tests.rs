// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn different_users_have_different_verifiers() {
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"key", "ab", "c"));
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"new", "a", "bc"));
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"key", "a", "bd"));
}

#[test]
fn native_credentials_verify_only_with_the_original_salt_and_secret() {
    let secret = token();
    assert_eq!(secret.len(), 64);
    assert_ne!(secret, token());
    let stored = native_hash(&secret);
    let salt = stored.split(':').nth(1).unwrap();
    assert!(eq(&stored, &hash(salt, &secret)));
    assert!(!eq(&stored, &hash(salt, "wrong")));
    assert!(!eq(&stored, &hash("other", &secret)));
}

#[test]
fn permissions_are_normalized_without_granting_admin_access() {
    let input = ["@report", "@none", "@read", "@report"];
    let perms = parse_perms(input.into_iter().map(str::to_owned).collect()).unwrap();
    assert_eq!(expanded(&perms), json!(["@read", "@report"]));
    assert!(parse_perms(vec!["@none".into()]).unwrap().is_empty());
    assert!(parse_perms(vec!["@read".into(), "@root".into()]).is_err());
    assert_eq!(expanded(&["@all".into()]), json!(ALL));
}
