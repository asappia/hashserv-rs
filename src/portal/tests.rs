// SPDX-FileCopyrightText: 2026 Alessandro Sappia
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

pub(super) async fn portal() -> Result<(Shared, Arc<AtomicBool>)> {
    let (id, enabled) = policy().await?;
    let portal = Portal {
        db: Db::open(":memory:", false, true).await?,
        id,
        endpoint: "wss://cache.example.org".into(),
        key: vec![42; 32],
        age: 180,
        lifecycle: Lifecycle::load()?,
        ttl: token_ttl_seconds(Some("100"), None)?,
        admins: HashSet::from(["admin".to_owned()]),
        stats: Default::default(),
        private_stats: false,
        trusted_proxies: Default::default(),
        challenges: Default::default(),
        sessions: Default::default(),
    };
    Ok((Arc::new(portal), enabled))
}

pub(super) async fn session(p: &Shared, name: &str) -> Result<HeaderMap> {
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
    req.extensions_mut()
        .insert(ConnectInfo("127.0.0.1:1234".parse::<SocketAddr>()?));
    req.headers_mut().extend(h.clone());
    Ok(routes(p.clone(), 4096).oneshot(req).await?)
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
        (
            &alice,
            json!({"action":"rotate","username":name,"scope":"write"}),
        ),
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
    let expected = verifier(
        &p.key,
        name.as_str().unwrap(),
        second["token"].as_str().unwrap(),
    );
    assert_eq!(stamp, expected);
    let view = api(&p, &alice, DEVICES, Value::Null).await?;
    assert_eq!(view["devices"][0]["label"], "laptop");
    assert_eq!(view["devices"][0]["scope"], "read");
    assert!(!view.to_string().contains(second["token"].as_str().unwrap()));
    assert_eq!(
        api(&p, &bob, DEVICES, Value::Null).await?["devices"],
        json!([])
    );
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
    for (path, body) in [
        (USERS, Value::Null),
        (USERS, promote.clone()),
        (DEVICES, write.clone()),
    ] {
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
    assert_eq!(
        events,
        [
            "login",
            "login",
            "create",
            "grant-publisher",
            "issue-write",
            "create",
            "remove-publisher"
        ]
    );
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

#[tokio::test]
async fn login_consumes_state_once_and_logout_needs_the_session_csrf_token() -> Result<()> {
    let (mut p, _) = portal().await?;
    let sign = signer(&mut Arc::get_mut(&mut p).unwrap().id).await?;
    let old = session(&p, "old").await?;
    let login = request(&p, &old, "/login", Value::Null).await?;
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    let pending = login.headers()["set-cookie"]
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    let mut h = old.clone();
    h.insert("cookie", format!("{pending}; __Host-hs=old").parse()?);
    let state = {
        let challenges = p.challenges.lock().unwrap();
        let c = &challenges.pending[cookie(&h, "__Host-hs-login").unwrap()].1;
        sign(claims(c))?;
        c.state.clone()
    };
    let callback = format!("/callback?code=example&state={state}");
    let unrelated = request(&p, &h, "/callback?code=unrelated&state=wrong", Value::Null).await?;
    assert_eq!(unrelated.status(), StatusCode::FORBIDDEN);
    let success = request(&p, &h, &callback, Value::Null).await?;
    assert_eq!(success.status(), StatusCode::SEE_OTHER);
    assert_eq!(success.headers()["location"], "/");
    assert!(p.session(&old, false).await.is_err());
    let replay = request(&p, &h, &callback, Value::Null).await?;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    let cookie = success.headers()["set-cookie"]
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    h.insert("cookie", cookie.parse()?);
    let state = api(&p, &h, DEVICES, Value::Null).await?;
    assert_eq!(state["admin"], false);
    let rejected = request(&p, &h, "/logout", json!({})).await?;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    h.insert("x-csrf-token", state["csrf"].as_str().unwrap().parse()?);
    let logout = request(&p, &h, "/logout", json!({})).await?;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert!(logout.headers()["set-cookie"]
        .to_str()?
        .contains("Max-Age=0"));
    let denied = request(&p, &h, DEVICES, Value::Null).await?;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn stats_count_distinct_hashes_and_share_a_snapshot_across_users() -> Result<()> {
    let (p, _) = portal().await?;
    let h = session(&p, "developer").await?;
    let other = session(&p, "second").await?;
    let path = "/api/stats";
    let denied = request(&p, &HeaderMap::new(), path, Value::Null).await?;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    for t in ["a", "b"] {
        let data = json!({"method":"m","taskhash":t,"outhash":t,"unihash":"a".repeat(64)});
        p.db.record(&data, None, None, false).await?;
    }
    let first = api(&p, &h, path, Value::Null).await?;
    assert_eq!(first["mappings"], 2);
    assert_eq!(first["outputs"], 2);
    assert_eq!(first["unihashes"], 1);
    assert_eq!(first["methods"], 1);
    let data = json!({"method":"other","taskhash":"a","unihash":"b".repeat(64)});
    p.db.record(&data, None, None, false).await?;
    assert_eq!(api(&p, &other, path, Value::Null).await?, first);
    let expired = std::time::Instant::now() - Duration::from_secs(61);
    *p.stats.lock().await = Some((expired, first));
    let fresh = api(&p, &h, path, Value::Null).await?;
    assert_eq!(fresh["mappings"], 3);
    assert_eq!(fresh["unihashes"], 2);
    assert_eq!(fresh["outputs"], 2);
    assert_eq!(fresh["methods"], 2);
    Ok(())
}

#[tokio::test]
async fn portal_serves_static_assets_with_security_headers_and_checks_readiness() -> Result<()> {
    let (p, _) = portal().await?;
    let h = HeaderMap::new();
    for path in ["/", "/app.js", "/main.css"] {
        let r = request(&p, &h, path, Value::Null).await?;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        assert_eq!(r.headers()["referrer-policy"], "no-referrer");
        let csp = r.headers()["content-security-policy"].to_str()?;
        assert!(csp.contains("frame-ancestors 'none'"));
    }
    let large = request(&p, &h, DEVICES, json!({"label":"a".repeat(4096)})).await?;
    assert_eq!(large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    for path in ["/ready", "/metrics"] {
        assert_eq!(
            request(&p, &h, path, Value::Null).await?.status(),
            StatusCode::NOT_FOUND
        );
    }
    let probe = crate::metrics_routes(p.db.clone(), None, true, None)?;
    let ready = || {
        probe
            .clone()
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
    };
    assert_eq!(ready().await?.status(), StatusCode::OK);
    p.db.pool.close().await;
    assert_eq!(ready().await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn user_pages_have_no_overlap_or_foreign_identities() -> Result<()> {
    let (p, _) = portal().await?;
    let mut tx = p.db.pool.begin().await?;
    for i in 0..52 {
        let mut id = subject(&format!("member-{i}"));
        if i == 0 {
            id = id.replace("test-client", "other");
        }
        sqlx::query("INSERT INTO hs_grants(subject,checked) VALUES($1,$2)")
            .bind(id)
            .bind(now())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let first = p.users(0).await?;
    assert_eq!(first["users"].as_array().unwrap().len(), 49);
    assert_eq!(first["users"][0]["subject"], "member-1");
    assert_eq!(first["users"][48]["subject"], "member-49");
    let second = p.users(first["next"].as_i64().unwrap()).await?;
    assert_eq!(second["users"].as_array().unwrap().len(), 2);
    assert_eq!(second["users"][0]["subject"], "member-50");
    assert!(second["next"].is_null());
    Ok(())
}

#[test]
fn advertised_endpoint_is_secure_and_contains_no_credentials_or_whitespace() {
    assert!(validate_endpoint("wss://cache.example.org:8686/hashserv").is_ok());
    for invalid in [
        "cache.example.org",
        "ws://cache.example.org",
        "https://cache.example.org",
        "wss://name:secret@cache.example.org",
        "wss://cache.example.org/new line",
        "wss://cache.example.org/\nnext",
    ] {
        assert!(validate_endpoint(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn reconciliation_period_must_be_shorter_than_the_grant_lifetime() -> Result<()> {
    assert_eq!(sync_period(None, 180)?, Duration::from_secs(60));
    assert_eq!(sync_period(Some("1"), 2)?, Duration::from_secs(1));
    for value in ["0", "-1", "1.5", "180", "181"] {
        assert!(sync_period(Some(value), 180).is_err());
    }
    assert!(sync_period(None, 60).is_err());
    Ok(())
}

#[tokio::test]
async fn expired_sessions_and_stale_grants_cannot_issue_credentials() -> Result<()> {
    let (p, _) = portal().await?;
    let h = session(&p, "dev").await?;
    let issue = json!({"action":"create","label":"laptop"});
    sqlx::query("UPDATE hs_grants SET checked=0")
        .execute(&p.db.pool)
        .await?;
    let stale = request(&p, &h, DEVICES, issue.clone()).await?;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
    p.check(&subject("dev"), false).await?;
    p.sessions.lock().unwrap().get_mut("dev").unwrap().expires = 0;
    let expired = request(&p, &h, DEVICES, issue).await?;
    assert_eq!(expired.status(), StatusCode::FORBIDDEN);
    let fresh = session(&p, "dev").await?;
    let view = api(&p, &fresh, DEVICES, Value::Null).await?;
    assert_eq!(view["devices"], json!([]));
    Ok(())
}

#[tokio::test]
async fn login_capacity_is_fair_and_forwarding_requires_a_trusted_peer() -> Result<()> {
    let (mut p, _) = portal().await?;
    let start = |index: u16| {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", format!("192.0.2.{index}").parse().unwrap());
        h
    };
    for i in 1..=32 {
        let r = request(&p, &start(i), "/login", Value::Null).await?;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
    }
    let denied = request(&p, &start(33), "/login", Value::Null).await?;
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    let peer = "127.0.0.1".parse()?;
    Arc::get_mut(&mut p).unwrap().trusted_proxies =
        crate::proxy::Proxies::parse(r#"["127.0.0.1"]"#, "x-real-ip")?;
    let other = request(&p, &start(34), "/login", Value::Null).await?;
    assert_eq!(other.status(), StatusCode::SEE_OTHER);
    let mut logins = p.challenges.lock().unwrap();
    assert_eq!(logins.pending.len(), 33);
    assert!(logins.admit(peer, now() + 301));
    assert!(logins.pending.is_empty());
    Ok(())
}

#[tokio::test]
async fn private_inventory_and_csrf_failure_responses_are_consistent() -> Result<()> {
    let (mut p, _) = portal().await?;
    Arc::get_mut(&mut p).unwrap().private_stats = true;
    let h = session(&p, "reader").await?;
    let admin = session(&p, "admin").await?;
    let denied = request(&p, &h, "/api/stats", Value::Null).await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        api(&p, &admin, "/api/stats", Value::Null).await?["mappings"],
        0
    );
    let mut lengths = vec![];
    for i in [0, 32, 63] {
        let mut wrong = h.clone();
        let mut token = h["x-csrf-token"].as_bytes().to_vec();
        token[i] = if token[i] == b'x' { b'y' } else { b'x' };
        wrong.insert("x-csrf-token", token.try_into()?);
        for path in ["/logout", DEVICES] {
            let response = request(&p, &wrong, path, json!({"action":"revoke-all"})).await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            lengths.push(to_bytes(response.into_body(), 1024).await?.len());
        }
    }
    assert!(lengths.iter().all(|n| *n == lengths[0]));
    p.session(&h, true).await?;
    Ok(())
}

#[tokio::test]
async fn lifecycle_limits_preserve_revocation_and_bound_audit_and_device_history() -> Result<()> {
    let (mut p, _) = portal().await?;
    Arc::get_mut(&mut p).unwrap().lifecycle = Lifecycle {
        changes: 4,
        devices: 1,
        audit_rows: 2,
    };
    let alice = session(&p, "alice").await?;
    let user = p.session(&alice, true).await?;
    sqlx::query("INSERT INTO hs_publishers(subject) VALUES($1)")
        .bind(&user.subject)
        .execute(&p.db.pool)
        .await?;
    let create = json!({"action":"create","label":"builder","scope":"write"});
    let first = api(&p, &alice, DEVICES, create.clone()).await?;
    assert_eq!(
        request(&p, &alice, DEVICES, create.clone()).await?.status(),
        StatusCode::FORBIDDEN
    );
    api(
        &p,
        &alice,
        DEVICES,
        json!({"action":"revoke","username":first["username"]}),
    )
    .await?;
    let second = api(
        &p,
        &alice,
        DEVICES,
        json!({"action":"create","label":"replacement"}),
    )
    .await?;
    assert_ne!(first["username"], second["username"]);
    let rotate = json!({"action":"rotate","username":second["username"]});
    let (a, b) = tokio::join!(
        request(&p, &alice, DEVICES, rotate.clone()),
        request(&p, &alice, DEVICES, rotate)
    );
    let mut codes = [a?.status().as_u16(), b?.status().as_u16()];
    codes.sort();
    assert_eq!(codes, [200, 403]);
    api(
        &p,
        &alice,
        DEVICES,
        json!({"action":"revoke","username":second["username"]}),
    )
    .await?;
    assert_eq!(
        request(&p, &alice, DEVICES, create.clone()).await?.status(),
        StatusCode::FORBIDDEN
    );
    for (table, expected) in [
        ("hs_devices", 1),
        ("hs_write_tokens", 0),
        ("hs_audit", 2),
        ("hs_lifecycle", 1),
    ] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                .fetch_one(&p.db.pool)
                .await?;
        assert_eq!(n, expected, "{table}");
    }
    let n: i64 = sqlx::query_scalar("SELECT events FROM hs_audit_rollup WHERE action='revoke'")
        .fetch_one(&p.db.pool)
        .await?;
    assert_eq!(n, 2);
    sqlx::query("UPDATE hs_lifecycle SET since=0")
        .execute(&p.db.pool)
        .await?;
    api(&p, &alice, DEVICES, create).await?;
    Ok(())
}
