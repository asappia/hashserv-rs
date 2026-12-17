// SPDX-License-Identifier: GPL-2.0-only
use super::*;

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

#[test]
fn cookie_lookup_requires_an_exact_name_and_preserves_equals() {
    let mut headers = HeaderMap::new();
    assert_eq!(cookie(&headers, "__Host-hs"), None);
    let value = "__Host-hs-login=challenge; __Host-hs=abc==";
    headers.insert("cookie", value.parse().unwrap());
    assert_eq!(cookie(&headers, "__Host-hs"), Some("abc=="));
    assert_eq!(cookie(&headers, "__Host"), None);
}

#[test]
fn session_cookie_has_host_only_security_attributes() {
    assert_eq!(
        set_cookie("__Host-hs", "token", 900),
        "__Host-hs=token; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax"
    );
}

#[test]
fn device_actions_cannot_inject_an_account_role() {
    let input = json!({"action":"create","label":"laptop","role":"publisher"});
    assert!(serde_json::from_value::<Action>(input).is_err());
    let input = json!({"id":1,"role":"reader","admin":true});
    assert!(serde_json::from_value::<RoleChange>(input).is_err());
}
