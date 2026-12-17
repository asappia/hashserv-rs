// SPDX-License-Identifier: GPL-2.0-only
use super::token_ttl_seconds;

#[test]
fn token_lifetime_in_days() {
    assert_eq!(token_ttl_seconds(None, None).unwrap(), 7_776_000);
    assert_eq!(token_ttl_seconds(Some("100"), None).unwrap(), 8_640_000);
    assert_eq!(token_ttl_seconds(None, Some("3600")).unwrap(), 3600);
    assert_eq!(token_ttl_seconds(Some("1"), Some("3600")).unwrap(), 86_400);
    for invalid in ["0", "-1", "1.5", "3mo", ""] {
        assert!(token_ttl_seconds(Some(invalid), None).is_err());
    }
}
