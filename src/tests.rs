// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use serde_json::json;

#[test]
fn protocol_fields_must_be_strings() {
    assert_eq!(field(&json!({"key":"ok"}), "key").unwrap(), "ok");
    for request in [json!({}), json!({"key":false}), json!({"key":null})] {
        assert!(field(&request, "key").is_err());
    }
}

#[test]
fn unihash_requires_exactly_64_lowercase_hex_digits() {
    let hash = "0123456789abcdef".repeat(4);
    assert_eq!(valid(&json!({"unihash":hash})).unwrap(), hash);
    for bad in [
        json!({}),
        json!({"unihash":0}),
        json!({"unihash":hash.to_uppercase()}),
        json!({"unihash":"0".repeat(63)}),
        json!({"unihash":"0".repeat(65)}),
        json!({"unihash":"é".repeat(32)}),
    ] {
        assert!(valid(&bad).is_err());
    }
}

#[test]
fn incompatible_server_options_are_rejected() {
    for args in [
        ["--mixed-auth", "--managed-only"],
        ["--grant-roles", "--no-migrate"],
        ["--restrict-reader", "--migrate-only"],
        ["--max-staleness", "1"],
        ["--max-staleness", "3601"],
    ] {
        assert!(Options::try_parse_from(["server", args[0], args[1]]).is_err());
    }
    let opt = Options::try_parse_from(["server", "--managed-only", "--read-only"]).unwrap();
    assert!(opt.read_only && opt.managed_only);
}

pub(crate) async fn app(args: &[&str]) -> Result<Arc<App>> {
    let opt = Options::try_parse_from(["hashserv-rs"].into_iter().chain(args.iter().copied()))?;
    let db = db::Db::open(":memory:", false, true).await?;
    App::new(db, opt, vec![], vec![42; 32])
}

#[tokio::test]
async fn invalid_access_modes_fail_before_opening_storage() {
    for (flags, expected) in [
        ("--anon-perms @all", "anonymous user management"),
        ("--read-only --migrate-only", "reader cannot"),
        ("--read-only --upstream host:42", "reader cannot"),
        ("--managed-only --anon-perms @read", "managed access"),
        ("--mixed-auth --anon-perms @report", "mixed authentication"),
    ] {
        let args = ["server", "--database", ":memory:"];
        let opt = Options::parse_from(args.into_iter().chain(flags.split_whitespace()));
        let err = run(opt).await.unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[tokio::test]
async fn migration_only_returns_without_starting_a_listener() -> Result<()> {
    let options = Options::try_parse_from([
        "server",
        "--database",
        ":memory:",
        "--migrate-only",
        "--admin-user",
        "operator",
        "--admin-password",
        "fixture",
    ])?;
    timeout(Duration::from_secs(5), run(options)).await??;
    Ok(())
}

pub(crate) async fn operator(app: &App) -> Result<auth::User> {
    auth::bootstrap(app, "operator", "test-only").await?;
    let mut op = auth::User::default();
    let login = json!({"username":"operator","token":"test-only"});
    op.authenticate(app, &login).await?;
    Ok(op)
}

#[tokio::test]
async fn connection_limit_releases_the_slot_after_a_protocol_error() -> Result<()> {
    let server = app(&["--max-connections", "1", "--log", "debug"]).await?;
    let (io, peer) = tokio::io::duplex(4096);
    spawn(server.clone(), io, false, None, None);
    let mut client = Wire::accept(peer, false).await?;
    let exchange = async {
        assert_eq!(server.slots.available_permits(), 0);
        let (other, socket) = tokio::io::duplex(128);
        spawn(server.clone(), other, false, None, None);
        assert!(Wire::accept(socket, false).await?.recv().await.is_err());
        client.send("OEHASHEQUIV 1.1").await?;
        client.send("").await?;
        client.write(&json!({"ping":null})).await?;
        assert_eq!(client.read().await?, json!({"alive":true}));
        client.write(&json!({"unknown":null})).await?;
        assert!(client.recv().await.is_err());
        let _permit = server.slots.acquire().await?;
        assert_eq!(server.requests.load(Ordering::Relaxed), 1);
        Ok::<(), anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), exchange).await??;
    Ok(())
}

#[tokio::test]
async fn readiness_depends_on_storage_but_liveness_does_not() -> Result<()> {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;
    let server = app(&[]).await?;
    let router = metrics_routes(server.db.clone(), Some(server.clone()), true, None)?;
    let get = |path: &str| {
        router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
    };
    assert_eq!(get("/ready").await?.status(), StatusCode::OK);
    let _slot = server.slots.acquire().await?;
    server.requests.store(25, Ordering::Relaxed);
    server.errors.store(2, Ordering::Relaxed);
    let r = get("/metrics").await?;
    let body = to_bytes(r.into_body(), 4096).await?;
    let text = std::str::from_utf8(&body)?;
    for line in [
        "hashserv_requests_total 25",
        "hashserv_errors_total 2",
        "hashserv_connections 1",
        "hashserv_backfill_pending 0",
    ] {
        assert!(text.lines().any(|s| s == line));
    }
    server.db.pool.close().await;
    assert_eq!(
        get("/ready").await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(get("/live").await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn incompatible_tls_and_listener_settings_never_start_serving() -> Result<()> {
    for (addr, args, expected) in [
        ("wss://127.0.0.1:0", vec![], "missing certificate"),
        (
            "ws://127.0.0.1:0",
            vec!["--tls-cert", "/dev/null"],
            "TLS needs wss://",
        ),
        (
            "wss://127.0.0.1:0",
            vec!["--tls-cert", "/dev/null", "--tls-key", "/dev/null"],
            "invalid TLS key",
        ),
    ] {
        let base = [
            "server",
            "--database",
            ":memory:",
            "--bind",
            addr,
            "--metrics-bind",
            "127.0.0.1:0",
        ];
        let opt = Options::try_parse_from(base.into_iter().chain(args))?;
        let err = timeout(Duration::from_secs(5), run(opt))
            .await?
            .unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }
    Ok(())
}

#[tokio::test]
async fn unix_listener_sets_group_permissions_and_serves_bitbake_requests() -> Result<()> {
    let path = std::env::temp_dir().join(format!("hashserv-{}.sock", uuid::Uuid::new_v4()));
    let addr = format!("unix://{}", path.display());
    let server = app(&["--bind", &addr]).await?;
    let client = Options::try_parse_from(["client", "--upstream", &addr])?;
    let exchange = async {
        let permissions = std::fs::metadata(&path)?.permissions();
        assert_eq!(permissions.mode() & 0o777, 0o660);
        let mut wire = Wire::connect(&client).await?;
        wire.write(&json!({"ping":null})).await?;
        assert_eq!(wire.read().await?, json!({"alive":true}));
        Ok::<(), anyhow::Error>(())
    };
    // Binding happens on the first poll, before the listener waits for a client.
    let result = tokio::select! {
        biased;
        exit = listen(server) => return exit,
        result = timeout(Duration::from_secs(5), exchange) => result,
    };
    std::fs::remove_file(path)?;
    result?
}

#[tokio::test]
async fn portal_cannot_run_inside_a_migration_process() -> Result<()> {
    let options = Options::try_parse_from([
        "server",
        "--database",
        ":memory:",
        "--portal-bind",
        "127.0.0.1:0",
        "--migrate-only",
    ])?;
    let err = run(options).await.unwrap_err();
    assert_eq!(err.to_string(), "portal needs a separate process");
    Ok(())
}

#[tokio::test]
async fn pings_do_not_extend_the_login_deadline() -> Result<()> {
    let server = app(&["--login-seconds", "5"]).await?;
    tokio::time::pause();
    let (io, peer) = tokio::io::duplex(4096);
    spawn(server.clone(), io, false, None, None);
    let mut client = Wire::accept(peer, false).await?;
    client.send("OEHASHEQUIV 1.1").await?;
    client.send("").await?;
    for _ in 0..2 {
        client.write(&json!({"ping":null})).await?;
        assert_eq!(client.read().await?["alive"], true);
        tokio::time::advance(Duration::from_secs(3)).await;
    }
    tokio::task::yield_now().await;
    assert!(client.recv().await.is_err());
    assert_eq!(server.slots.available_permits(), server.opt.max_connections);
    assert_eq!(
        server.inflight.available_permits(),
        server.opt.inflight_bytes
    );
    Ok(())
}

#[tokio::test]
async fn login_releases_pending_capacity_and_existing_sessions_keep_working() -> Result<()> {
    let app = app(&["--max-connections", "4"]).await?;
    operator(&app).await?;
    let ip = Some("192.0.2.1".parse()?);
    let (io, peer) = tokio::io::duplex(4096);
    spawn(app.clone(), io, false, None, ip);
    let mut client = Wire::accept(peer, false).await?;
    client.send("OEHASHEQUIV 1.1").await?;
    client.send("").await?;
    let login = json!({"auth":{"username":"operator","token":"test-only"}});
    client.write(&login).await?;
    assert_eq!(client.read().await?["result"], true);
    let (other, _idle) = tokio::io::duplex(128);
    spawn(app.clone(), other, false, None, ip);
    assert_eq!(app.slots.available_permits(), 2);
    assert!(app.admission.admit(ip).is_none());
    client.write(&json!({"ping":null})).await?;
    assert_eq!(client.read().await?["alive"], true);
    Ok(())
}

#[tokio::test]
async fn telemetry_requires_a_secret_off_loopback() -> Result<()> {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let app = app(&[]).await?;
    let routes = |token| metrics_routes(app.db.clone(), Some(app.clone()), false, token);
    assert!(routes(None).is_err());
    assert!(routes(Some("short".into())).is_err());
    let token = auth::random();
    let router = routes(Some(token.clone()))?;
    for path in ["/ready", "/metrics"] {
        for bearer in [None, Some("wrong"), Some(token.as_str())] {
            let mut req = Request::get(path);
            if let Some(s) = bearer {
                req = req.header("authorization", format!("Bearer {s}"));
            }
            let res = router.clone().oneshot(req.body(Body::empty())?).await?;
            assert_eq!(
                res.status(),
                if bearer == Some(&token) {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
        }
    }
    assert_eq!(
        router
            .oneshot(Request::get("/live").body(Body::empty())?)
            .await?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn log_classification_never_includes_protocol_values() {
    let detail = anyhow::anyhow!("fixture\r\n\u{1b} private");
    assert_eq!(debug_reason(&detail), "protocol or authorization error");
    assert_eq!(
        debug_reason(&std::io::Error::other("fixture").into()),
        "I/O error"
    );
}

#[tokio::test]
async fn live_leases_isolate_principals_across_logins() -> Result<()> {
    let server = app(&["--max-connections", "12", "--connections-per-account", "1"]).await?;
    let mut admin = operator(&server).await?;
    let other_account = admin
        .admin(
            &server,
            "new-user",
            &json!({"username":"other","permissions":["@read"]}),
        )
        .await?;
    let other_token = other_account["token"].as_str().unwrap().to_owned();
    let login = |name: &'static str| {
        let server = server.clone();
        let token = if name == "other" {
            other_token.clone()
        } else {
            "test-only".into()
        };
        async move {
            let (io, peer) = tokio::io::duplex(4096);
            spawn(server, io, false, None, Some("192.0.2.3".parse()?));
            let mut client = Wire::accept(peer, false).await?;
            client.send("OEHASHEQUIV 1.1").await?;
            client.send("").await?;
            client
                .write(&json!({"auth":{"username":name,"token":token}}))
                .await?;
            ensure!(client.read().await?["result"] == true);
            Ok::<_, anyhow::Error>(client)
        }
    };
    let first = login("operator").await?;
    assert!(login("operator").await.is_err());
    let mut other = login("other").await?;
    drop(first);
    other.write(&json!({"ping":null})).await?;
    assert_eq!(other.read().await?["alive"], true);
    let _again = login("operator").await?;
    Ok(())
}

#[tokio::test]
async fn ws_upgrades_attribute_pending_logins_before_protocol_greeting() -> Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{
        client_async,
        tungstenite::{client::IntoClientRequest, Message},
    };
    let app = app(&[
        "--pending-per-ip",
        "1",
        "--trusted-proxy-ips",
        r#"["192.0.2.0/24"]"#,
        "--proxy-header",
        "x-forwarded-for",
    ])
    .await?;
    let connect = |addr: &'static str| {
        let app = app.clone();
        async move {
            let (a, b) = tokio::io::duplex(8192);
            spawn(app, a, true, None, Some("192.0.2.10".parse()?));
            let mut req = "ws://localhost/".into_client_request()?;
            req.headers_mut().insert("x-forwarded-for", addr.parse()?);
            let (mut client, _) = client_async(req, b).await?;
            for line in ["OEHASHEQUIV 1.1", "needs-headers: true", ""] {
                client.send(Message::text(line)).await?;
            }
            let ok = client.next().await.context("no header reply")??;
            ensure!(ok.to_text()?.is_empty());
            Ok::<_, anyhow::Error>(client)
        }
    };
    let _first = connect("198.51.100.1:4321").await?;
    assert!(connect("198.51.100.2, 198.51.100.1:6789").await.is_err());
    let _second = connect("198.51.100.2").await?;
    assert!(connect("unknown").await.is_err());
    Ok(())
}

#[tokio::test]
async fn anonymous_ws_admission_is_bounded_before_upgrade_without_using_session_slots() -> Result<()>
{
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{client_async, tungstenite::Message};
    let opt = Options::try_parse_from([
        "server",
        "--max-connections",
        "8",
        "--max-pending-handshakes-per-ip",
        "1",
        "--max-pending-proxy-handshakes",
        "1",
        "--trusted-proxy-ips",
        r#"["192.0.2.0/24"]"#,
        "--proxy-header",
        "x-forwarded-for",
        "--handshake-timeout-seconds",
        "2",
    ])?;
    let db = db::Db::open(":memory:", false, true).await?;
    let app = App::new(db, opt, vec!["@read".to_owned()], vec![])?;
    tokio::time::pause();
    let start = |ip| {
        let (a, b) = tokio::io::duplex(8192);
        spawn(app.clone(), a, true, None, Some(ip));
        b
    };
    let direct = "198.51.100.1".parse()?;
    let _stalled = start(direct);
    let _proxied = start("192.0.2.10".parse()?);
    assert!(app.handshakes.admit(Some(direct)).is_none());
    assert_eq!(app.upgrades.available_permits(), 0);
    assert_eq!(app.slots.available_permits(), 8);
    let (mut client, _) = client_async("ws://localhost/", start("198.51.100.2".parse()?)).await?;
    assert_eq!(app.slots.available_permits(), 8);
    for line in ["OEHASHEQUIV 1.1", "needs-headers: true", ""] {
        client.send(Message::text(line)).await?;
    }
    assert!(client
        .next()
        .await
        .context("missing greeting")??
        .to_text()?
        .is_empty());
    assert_eq!(app.slots.available_permits(), 7);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(app.handshakes.admit(Some(direct)).is_some());
    assert_eq!(app.upgrades.available_permits(), 1);
    assert_eq!(app.slots.available_permits(), 7);
    Ok(())
}

#[tokio::test]
async fn bootstrap_never_restores_rotated_demoted_or_deleted_administrator() -> Result<()> {
    let app = app(&[]).await?;
    let mut admin = operator(&app).await?;
    let rotated = admin
        .admin(&app, "refresh-token", &json!({"username":"operator"}))
        .await?;
    auth::bootstrap(&app, "operator", "test-only").await?;
    let mut fresh = auth::User::default();
    assert!(fresh
        .authenticate(&app, &json!({"username":"operator","token":"test-only"}))
        .await
        .is_err());
    fresh.authenticate(&app, &rotated).await?;
    admin
        .admin(
            &app,
            "set-user-perms",
            &json!({"username":"operator","permissions":["@read"]}),
        )
        .await?;
    auth::bootstrap(&app, "operator", "test-only").await?;
    fresh.authenticate(&app, &rotated).await?;
    assert!(!fresh.can(&app, "@user-admin"));
    fresh
        .admin(&app, "delete-user", &json!({"username":"operator"}))
        .await?;
    auth::bootstrap(&app, "operator", "test-only").await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&app.db.pool)
        .await?;
    assert_eq!(count, 0);
    Ok(())
}
