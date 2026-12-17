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

use crate::identity::tests::{claims, policy, signer, subject};
use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use std::sync::atomic::{AtomicBool, Ordering};
use tower::ServiceExt;

async fn portal() -> Result<(Shared, Arc<AtomicBool>)> {
    let (id, enabled) = policy().await?;
    let portal = Portal {
        db: Db::open(":memory:", false, true).await?,
        id,
        endpoint: "wss://cache.example.org".into(),
        key: vec![42; 32],
        age: 180,
        ttl: token_ttl_seconds(Some("100"), None)?,
        admins: HashSet::from(["admin".to_owned()]),
        stats: Default::default(),
        challenges: Default::default(),
        sessions: Default::default(),
    };
    Ok((Arc::new(portal), enabled))
}

async fn session(p: &Shared, name: &str) -> Result<HeaderMap> {
    let subject = subject(name);
    let epoch = p.check(&subject, true).await?;
    let csrf = random();
    let mut headers = HeaderMap::new();
    headers.insert("cookie", format!("__Host-hs={name}").parse()?);
    headers.insert("x-csrf-token", csrf.parse()?);
    let session = Session {
        subject,
        csrf,
        epoch,
        expires: now() + 900,
    };
    p.sessions.lock().unwrap().insert(name.to_owned(), session);
    Ok(headers)
}

async fn request(p: &Shared, h: &HeaderMap, path: &str, body: Value) -> Result<Response> {
    let mut req = if body.is_null() {
        Request::get(path).body(Body::empty())?
    } else {
        Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))?
    };
    req.headers_mut().extend(h.clone());
    Ok(routes(p.clone()).oneshot(req).await?)
}

async fn api(p: &Shared, h: &HeaderMap, path: &str, body: Value) -> Result<Value> {
    let r = request(p, h, path, body).await?;
    assert_eq!(r.status(), StatusCode::OK, "{path}");
    assert_eq!(r.headers()["cache-control"], "no-store");
    let bytes = to_bytes(r.into_body(), 64 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

const DEVICES: &str = "/api/devices";
const USERS: &str = "/api/admin/users";

#[tokio::test]
async fn rotation_replaces_only_the_secret_and_revoke_all_ends_the_session() -> Result<()> {
    let (p, _) = portal().await?;
    let alice = session(&p, "alice").await?;
    let bob = session(&p, "bob").await?;
    let create = json!({"action":"create","label":"  laptop  "});
    let start = now();
    let first = api(&p, &alice, DEVICES, create.clone()).await?;
    let name = &first["username"];
    let expires = first["expires"].as_i64().unwrap();
    assert!((start + 8_640_000..=now() + 8_640_000).contains(&expires));
    let rotate = json!({"action":"rotate","username":name});
    let revoke = json!({"action":"revoke","username":name});
    let mut no_csrf = alice.clone();
    no_csrf.remove("x-csrf-token");
    for (user, body) in [
        (&bob, rotate.clone()),
        (&bob, revoke.clone()),
        (&no_csrf, rotate.clone()),
        (&alice, json!({"action":"rotate","username":name,"scope":"write"})),
    ] {
        let response = request(&p, user, DEVICES, body).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let second = api(&p, &alice, DEVICES, rotate.clone()).await?;
    assert_eq!(second["username"], *name);
    assert_ne!(first["token"], second["token"]);
    let stamp: String = sqlx::query_scalar("SELECT verifier FROM hs_devices")
        .fetch_one(&p.db.pool)
        .await?;
    let expected = verifier(&p.key, name.as_str().unwrap(), second["token"].as_str().unwrap());
    assert_eq!(stamp, expected);
    let view = api(&p, &alice, DEVICES, Value::Null).await?;
    assert_eq!(view["devices"][0]["label"], "laptop");
    assert_eq!(view["devices"][0]["scope"], "read");
    assert!(!view.to_string().contains(second["token"].as_str().unwrap()));
    assert_eq!(api(&p, &bob, DEVICES, Value::Null).await?["devices"], json!([]));
    api(&p, &alice, DEVICES, revoke).await?;
    let denied = request(&p, &alice, DEVICES, rotate).await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    api(&p, &alice, DEVICES, create).await?;
    api(&p, &alice, DEVICES, json!({"action":"revoke-all"})).await?;
    assert!(p.session(&alice, false).await.is_err());
    p.session(&bob, false).await?;
    let again = session(&p, "alice").await?;
    let view = api(&p, &again, DEVICES, Value::Null).await?;
    assert_eq!(view["devices"], json!([]));
    Ok(())
}

#[tokio::test]
async fn only_admins_grant_publishing_and_demotion_revokes_only_write_tokens() -> Result<()> {
    let (p, _) = portal().await?;
    let admin = session(&p, "admin").await?;
    let dev = session(&p, "dev").await?;
    let users = api(&p, &admin, USERS, Value::Null).await?;
    assert_eq!(users["users"][0]["admin"], true);
    let target = &users["users"][1];
    assert_eq!(target["subject"], "dev");
    assert_eq!(target["role"], "reader");
    let promote = json!({"id":target["id"],"role":"publisher"});
    let write = json!({"action":"create","label":"ci","scope":"write"});
    for (path, body) in [(USERS, Value::Null), (USERS, promote.clone()), (DEVICES, write.clone())] {
        let denied = request(&p, &dev, path, body).await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    let read = json!({"action":"create","label":"read"});
    let first = api(&p, &dev, DEVICES, read).await?;
    api(&p, &admin, USERS, promote).await?;
    api(&p, &dev, DEVICES, write).await?;
    let view = api(&p, &dev, DEVICES, Value::Null).await?;
    assert_eq!(view["role"], "publisher");
    assert_eq!(view["devices"].as_array().unwrap().len(), 2);
    assert_eq!(view["devices"][0]["scope"], "read");
    assert_eq!(view["devices"][1]["scope"], "write");
    let demote = json!({"id":target["id"],"role":"reader"});
    api(&p, &admin, USERS, demote).await?;
    let view = api(&p, &dev, DEVICES, Value::Null).await?;
    assert_eq!(view["role"], "reader");
    assert_eq!(view["devices"].as_array().unwrap().len(), 1);
    assert_eq!(view["devices"][0]["username"], first["username"]);
    let events: Vec<String> = sqlx::query_scalar("SELECT action FROM hs_audit ORDER BY id")
        .fetch_all(&p.db.pool)
        .await?;
    assert_eq!(events, ["login","login","create","grant-publisher","issue-write","create","remove-publisher"]);
    Ok(())
}

#[tokio::test]
async fn directory_denial_invalidates_devices_roles_and_session_epochs() -> Result<()> {
    let (p, allowed) = portal().await?;
    let admin = session(&p, "admin").await?;
    let users = api(&p, &admin, USERS, Value::Null).await?;
    let role = json!({"id":users["users"][0]["id"],"role":"publisher"});
    api(&p, &admin, USERS, role).await?;
    let issue = json!({"action":"create","scope":"write","label":"build"});
    api(&p, &admin, DEVICES, issue).await?;
    allowed.store(false, Ordering::SeqCst);
    p.reconcile().await?;
    assert!(p.session(&admin, false).await.is_err());
    allowed.store(true, Ordering::SeqCst);
    assert!(p.check(&subject("admin"), false).await.is_err());
    let next_epoch = p.check(&subject("admin"), true).await?;
    assert_eq!(next_epoch, 2);
    assert!(p.session(&admin, false).await.is_err());
    let fresh = session(&p, "admin").await?;
    let view = api(&p, &fresh, DEVICES, Value::Null).await?;
    assert_eq!(view["role"], "reader");
    assert_eq!(view["devices"], json!([]));
    Ok(())
}
