// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn stream_queries_require_exactly_two_fields() {
    assert_eq!(split(" m\t task ").unwrap(), ("m", "task"));
    for line in ["", "m", "m task extra"] {
        assert!(split(line).is_err());
    }
}

#[test]
fn statistics_use_sample_deviation_and_handle_empty_sets() {
    let mut stats = Stats::default();
    assert_eq!(stats.snapshot()["requests"]["stdev"], 0.0);
    stats.record(2.0);
    assert_eq!(stats.snapshot()["requests"]["stdev"], 0.0);
    stats.record(4.0);
    stats.record(6.0);
    assert_eq!(
        stats.snapshot()["requests"],
        json!({"num":3,"total_time":12.0,"average":4.0,"max_time":6.0,"stdev":2.0})
    );
}

use crate::tests::{app, operator};
use tokio::net::TcpListener;

async fn pair() -> Result<(Wire, Wire)> {
    let (a, b) = tokio::io::duplex(65536);
    Ok((Wire::accept(a, false).await?, Wire::accept(b, false).await?))
}

#[tokio::test]
async fn read_permission_allows_equivalence_lookup_without_publishing() -> Result<()> {
    let server = app(&[]).await?;
    let mut admin = operator(&server).await?;
    let mut reader = User::default();
    let data =
        json!({"method":"m","taskhash":"a","unihash":"a".repeat(64),"outhash":"o","owner":"spoof"});
    assert!(dispatch(&server, &mut reader, "get", &data).await.is_err());
    let result = dispatch(&server, &mut admin, "report", &data).await?;
    assert_eq!(result, row("m", "a", &"a".repeat(64)));
    let add = json!({"username":"reader","permissions":["@read"]});
    let login = dispatch(&server, &mut admin, "new-user", &add).await?;
    dispatch(&server, &mut reader, "auth", &login).await?;
    let full = json!({"method":"m","taskhash":"a","all":true});
    let stored = dispatch(&server, &mut reader, "get", &full).await?;
    assert_eq!(stored["owner"], "operator");
    let mut other = json!({"method":"m","taskhash":"b","unihash":"b".repeat(64),"outhash":"o"});
    assert_eq!(
        lookup(&server, &User::default(), "get-outhash", &other).await?,
        stored
    );
    for output in ["o", "new"] {
        other["outhash"] = json!(output);
        let answer = dispatch(&server, &mut reader, "report", &other).await?;
        let expected = if output == "o" { &data } else { &other };
        assert_eq!(answer["unihash"], expected["unihash"]);
        assert!(lookup(&server, &User::default(), "get", &other)
            .await?
            .is_null());
    }
    for op in ["report-equiv", "gc-status", "reset-stats"] {
        assert!(dispatch(&server, &mut reader, op, &other).await.is_err());
    }
    let saved = dispatch(&server, &mut admin, "report-equiv", &other).await?;
    assert_eq!(
        lookup(&server, &User::default(), "get", &other).await?,
        saved
    );
    measure(&server, Instant::now());
    let before = dispatch(&server, &mut admin, "reset-stats", &Value::Null).await?;
    let after = dispatch(&server, &mut reader, "get-stats", &Value::Null).await?;
    assert_eq!(before["requests"]["num"], 1);
    assert_eq!(after["requests"]["num"], 0);
    Ok(())
}

#[tokio::test]
async fn streams_preserve_order_and_return_to_rpc_after_end() -> Result<()> {
    let server = app(&[]).await?;
    let mut admin = operator(&server).await?;
    let hash = "a".repeat(64);
    dispatch(&server, &mut admin, "report-equiv", &row("m", "t", &hash)).await?;
    let (mut client, mut peer) = pair().await?;
    let login = json!({"auth":{"username":"operator","token":"test-only"}});
    client.write(&login).await?;
    client.write(&json!({"get-stream":null})).await?;
    for line in ["m t", "m missing", "END"] {
        client.send(line).await?;
    }
    client.write(&json!({"exists-stream":null})).await?;
    let absent = "f".repeat(64);
    let short = "e".repeat(40);
    let shorter = "d".repeat(30);
    for line in [
        hash.as_str(),
        absent.as_str(),
        short.as_str(),
        shorter.as_str(),
        "END",
    ] {
        client.send(line).await?;
    }
    client.write(&json!({"gc-mark-stream":null})).await?;
    let mark = json!({"mark":"keep","where":{"taskhash":"t"}});
    client.write(&mark).await?;
    client.send("END").await?;
    client.write(&json!({"gc-status":null})).await?;
    client.write(&json!({"ping":null})).await?;
    client.write(&json!({"ping":null,"auth":null})).await?;
    let err = timeout(Duration::from_secs(5), run(&server, &mut peer, None)).await?;
    assert_eq!(err.unwrap_err().to_string(), "invalid request");
    drop(peer);
    assert_eq!(client.read().await?["result"], true);
    for expected in [
        [hash.as_str(), "", "ok"].as_slice(),
        ["true", "false", "false", "false", "ok"].as_slice(),
    ] {
        assert_eq!(client.read().await?, "ok");
        for line in expected {
            assert_eq!(client.recv().await?, *line);
        }
    }
    assert_eq!(client.read().await?, "ok");
    assert_eq!(client.read().await?["count"], 1);
    assert_eq!(client.recv().await?, "ok");
    assert_eq!(client.read().await?["keep"], 1);
    assert_eq!(client.read().await?, json!({"alive":true}));
    Ok(())
}

#[tokio::test]
async fn invoke_errors_hide_database_details_and_close_the_session() -> Result<()> {
    let server = app(&[]).await?;
    operator(&server).await?;
    sqlx::query("DROP TABLE unihashes_v3")
        .execute(&server.db.pool)
        .await?;
    for authenticated in [false, true] {
        let (mut client, mut peer) = pair().await?;
        if authenticated {
            let auth = json!({"auth":{"username":"operator","token":"test-only"}});
            client.write(&auth).await?;
        }
        let get = json!({"get":{"method":"m","taskhash":"t"}});
        client.write(&get).await?;
        assert!(
            timeout(Duration::from_secs(5), run(&server, &mut peer, None))
                .await?
                .is_err()
        );
        drop(peer);
        if authenticated {
            assert_eq!(client.read().await?["result"], true);
        }
        let reply = client.read().await?;
        let message = field(&reply["invoke-error"], "message")?;
        if authenticated {
            assert_eq!(message, "storage error");
        } else {
            assert!(message.contains("not allowed"));
        }
        assert!(client.recv().await.is_err());
    }
    assert_eq!(server.errors.load(Ordering::Relaxed), 2);
    Ok(())
}

async fn accept_upstream(listener: &TcpListener) -> Result<Wire> {
    let mut peer = Wire::accept(listener.accept().await?.0, false).await?;
    peer.handshake().await?;
    Ok(peer)
}

#[tokio::test]
async fn upstream_stream_forwards_only_misses_and_backfills_metadata() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let server = app(&["--upstream", &addr]).await?;
    let mut admin = operator(&server).await?;
    let known = row("m", "local", &"a".repeat(64));
    dispatch(&server, &mut admin, "report-equiv", &known).await?;
    let upstream = async {
        let mut peer = accept_upstream(&listener).await?;
        assert_eq!(peer.read().await?, json!({"get-stream":null}));
        peer.write(&json!("ok")).await?;
        assert_eq!(peer.recv().await?, "m remote");
        assert_eq!(peer.recv().await?, "END");
        peer.send(&"b".repeat(64)).await?;
        peer.send("ok").await?;
        let mut query = accept_upstream(&listener).await?;
        let mut data = row("m", "remote", &"b".repeat(64));
        data["all"] = json!(true);
        assert_eq!(query.read().await?, json!({"get":data}));
        data["outhash"] = json!("output");
        data["PN"] = json!("package");
        query.write(&data).await
    };
    let local = async {
        let (mut client, mut peer) = pair().await?;
        for line in ["m local", "m remote", "m   remote", "END"] {
            client.send(line).await?;
        }
        stream(&server, &admin, &mut peer, "get-stream").await?;
        assert_eq!(client.read().await?, "ok");
        assert_eq!(client.recv().await?, "a".repeat(64));
        assert_eq!(client.recv().await?, "b".repeat(64));
        assert_eq!(client.recv().await?, "b".repeat(64));
        assert_eq!(client.recv().await?, "ok");
        dispatch(&server, &mut admin, "backfill-wait", &Value::Null).await?;
        let full = server.db.full("m", "remote", false, true).await?;
        assert_eq!(full["PN"], "package");
        Ok::<(), anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(upstream, local)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn authenticated_upstream_denial_fails_one_drain_without_caching_the_hash() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let server = app(&[
        "--upstream",
        &addr,
        "--upstream-user",
        "cache",
        "--upstream-token",
        "fixture",
    ])
    .await?;
    let mut admin = operator(&server).await?;
    let upstream = async {
        let mut peer = accept_upstream(&listener).await?;
        let auth = json!({"auth":{"username":"cache","token":"fixture"}});
        assert_eq!(peer.read().await?, auth);
        peer.write(&json!({"result":true})).await?;
        assert_eq!(peer.read().await?["get"]["all"], true);
        peer.write(&json!({"invoke-error":{"message":"denied"}}))
            .await
    };
    let local = async {
        let item = row("m", "remote", &"b".repeat(64));
        enqueue_backfill(&server, &admin, item)?;
        let drain = dispatch(&server, &mut admin, "backfill-wait", &Value::Null);
        assert_eq!(
            drain.await.unwrap_err().to_string(),
            "upstream backfill failed"
        );
        let next = dispatch(&server, &mut admin, "backfill-wait", &Value::Null).await?;
        assert_eq!(next["tasks"], 0);
        assert!(server.db.get("m", "remote").await?.is_none());
        assert_eq!(server.errors.load(Ordering::Relaxed), 1);
        Ok::<(), anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(upstream, local)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn reports_preserve_the_upstream_mapping_and_lookup_populates_the_cache() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let server = app(&["--upstream", &addr]).await?;
    let mut admin = operator(&server).await?;
    let upstream = async {
        let mut peer = accept_upstream(&listener).await?;
        let q = peer.read().await?;
        assert_eq!(q["get-outhash"]["outhash"], "same");
        peer.write(&row("m", "other", &"c".repeat(64))).await?;
        let mut peer = accept_upstream(&listener).await?;
        assert_eq!(peer.read().await?["get"]["taskhash"], "remote");
        peer.write(&row("m", "remote", &"d".repeat(64))).await
    };
    let local = async {
        let mut report = row("m", "local", &"a".repeat(64));
        report["outhash"] = json!("same");
        let answer = dispatch(&server, &mut admin, "report", &report).await?;
        assert_eq!(answer, row("m", "local", &"c".repeat(64)));
        let q = json!({"taskhash":"remote","method":"m"});
        let fetched = lookup(&server, &User::default(), "get", &q).await?;
        assert_eq!(fetched, row("m", "remote", &"d".repeat(64)));
        let cached = server.db.get("m", "remote").await?;
        assert_eq!(cached, Some("d".repeat(64)));
        Ok::<(), anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(upstream, local)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn stats_do_not_publish_login_latency_and_can_be_private() -> Result<()> {
    let server = app(&["--private-stats"]).await?;
    let mut admin = operator(&server).await?;
    let (mut client, mut peer) = pair().await?;
    client
        .write(&json!({"auth":{"username":"operator","token":"test-only"}}))
        .await?;
    let mut user = User::default();
    request(&server, &mut peer, &mut user).await?;
    assert_eq!(client.read().await?["result"], true);
    let stats = dispatch(&server, &mut admin, "get-stats", &Value::Null).await?;
    assert_eq!(stats["requests"]["num"], 1);
    assert_eq!(stats["requests"]["total_time"], 0.0);
    let login = admin
        .admin(
            &server,
            "new-user",
            &json!({"username":"reader","permissions":["@read"]}),
        )
        .await?;
    user.authenticate(&server, &login).await?;
    assert!(dispatch(&server, &mut user, "get-stats", &Value::Null)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn full_responses_hold_capacity_until_the_write_completes_or_is_cancelled() -> Result<()> {
    blocked_reply(false).await
}

#[tokio::test]
async fn revocation_interrupts_a_blocked_personal_reply_and_releases_capacity() -> Result<()> {
    blocked_reply(true).await
}

async fn blocked_reply(personal: bool) -> Result<()> {
    use crate::limits::Budget;
    use crate::wire::REPLY_RESERVATION;
    let app = app(&["--mixed-auth"]).await?;
    let mut user = operator(&app).await?;
    let data = json!({"method":"test","taskhash":"a","outhash":"out","unihash":"a".repeat(64),"outhash_siginfo":"x".repeat(65536)});
    dispatch(&app, &mut user, "report", &data).await?;
    if personal {
        user = crate::auth::tests::managed(&app).await?;
    }
    let (a, b) = tokio::io::duplex(512);
    let budget = Budget::new(app.inflight.clone(), false);
    budget.assign(&app.accounts, user.account().unwrap())?;
    let mut peer = Wire::bounded(a, false, budget.clone()).await?;
    let mut client = Wire::accept(b, false).await?;
    client
        .write(&json!({"get":{"method":"test","taskhash":"a","all":true}}))
        .await?;
    let cap = app.full_replies.available_permits();
    let local = budget.replies().unwrap();
    {
        let work = request(&app, &mut peer, &mut user);
        tokio::pin!(work);
        tokio::select! {
            res=&mut work=>panic!("unexpected completion {res:?}"),
            header=client.recv()=>assert_eq!(header?,r#"{"chunk-stream":null}"#)
        }
        assert_eq!(
            app.full_replies.available_permits(),
            cap - REPLY_RESERVATION as usize
        );
        assert_eq!(local.available_permits(), 0);
        if personal {
            sqlx::query("UPDATE hs_devices SET revoked=1")
                .execute(&app.db.pool)
                .await?;
            let err = timeout(Duration::from_secs(5), &mut work)
                .await?
                .unwrap_err();
            assert!(err.to_string().contains("revoked"), "{err}");
        }
    }
    assert_eq!(app.full_replies.available_permits(), cap);
    assert_eq!(local.available_permits(), 1);
    Ok(())
}

#[tokio::test]
async fn malformed_websocket_stream_item_never_reaches_native_upstream() -> Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{client_async, tungstenite::Message};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let server = app(&[
        "--upstream",
        &addr,
        "--upstream-user",
        "cache",
        "--upstream-token",
        "fixture",
    ])
    .await?;
    let mut admin = operator(&server).await?;
    let login = admin
        .admin(
            &server,
            "new-user",
            &json!({"username":"reader","permissions":["@read"]}),
        )
        .await?;
    let mut reader = User::default();
    reader.authenticate(&server, &login).await?;
    let (a, b) = tokio::io::duplex(65536);
    let (mut client, mut peer) = tokio::try_join!(
        async { Ok::<_, anyhow::Error>(client_async("ws://localhost/", a).await?.0) },
        Wire::accept(b, true)
    )?;
    let client_work = async {
        assert_eq!(
            client
                .next()
                .await
                .context("missing stream greeting")??
                .into_text()?,
            "\"ok\""
        );
        client.send(Message::Text("invalid\nitem".into())).await?;
        Ok::<(), anyhow::Error>(())
    };
    let server_work = async {
        let err = stream(&server, &reader, &mut peer, "exists-stream")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("delimiter"));
        Ok::<(), anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(client_work, server_work)
    })
    .await??;
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
    Ok(())
}
