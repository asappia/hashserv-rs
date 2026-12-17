// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use tokio::io::{duplex, AsyncWriteExt};

async fn input(bytes: &[u8]) -> Wire {
    let (mut peer, server) = duplex(bytes.len() + 1);
    peer.write_all(bytes).await.unwrap();
    drop(peer);
    Wire::accept(server, false).await.unwrap()
}

#[tokio::test]
async fn handshake_negotiates_headers_without_consuming_the_first_request() {
    let (peer, server) = duplex(512);
    let mut peer = Wire::accept(peer, false).await.unwrap();
    let mut server = Wire::accept(server, false).await.unwrap();
    peer.send("OEHASHEQUIV 1.1").await.unwrap();
    peer.send("Needs-Headers: true").await.unwrap();
    peer.send("").await.unwrap();
    peer.write(&json!({"ping":null})).await.unwrap();
    server.handshake().await.unwrap();
    assert_eq!(server.read().await.unwrap(), json!({"ping":null}));
    drop(server);
    assert_eq!(peer.recv().await.unwrap(), "");
}

#[tokio::test]
async fn handshake_rejects_other_versions_malformed_and_excess_headers() {
    let other = b"OEHASHEQUIV 1.0\n\n";
    assert!(input(other).await.handshake().await.is_err());
    let bad = b"OEHASHEQUIV 1.1\nbroken\n\n";
    assert!(input(bad).await.handshake().await.is_err());
    let many = format!("OEHASHEQUIV 1.1\n{}\n", "X: ok\n".repeat(64));
    assert!(input(many.as_bytes()).await.handshake().await.is_err());
}

#[tokio::test]
async fn utf8_and_trailing_spaces_survive_chunk_boundaries() {
    for text in [
        "a".repeat(32764),
        "a".repeat(32765),
        format!("{}é-end", "a".repeat(32764)),
        format!("{} -end", "a".repeat(32764)),
    ] {
        let (a, b) = duplex(65536);
        let mut sender = Wire::accept(a, false).await.unwrap();
        let mut reader = Wire::accept(b, false).await.unwrap();
        let value = json!(text);
        sender.write(&value).await.unwrap();
        sender.write(&Value::Null).await.unwrap();
        drop(sender);
        assert_eq!(reader.read().await.unwrap(), value);
        assert_eq!(reader.read().await.unwrap(), Value::Null);
    }
}

#[tokio::test]
async fn incomplete_chunks_and_overlong_lines_are_rejected() {
    let mut truncated = input(b"{\"chunk-stream\":null}\n\"complete but unterminated\"\n").await;
    assert!(truncated.read().await.is_err());
    let line = format!("{}\n", "a".repeat(65537));
    assert!(input(line.as_bytes()).await.recv().await.is_err());
}

#[tokio::test]
async fn websocket_skips_control_frames_and_rejects_binary_payloads() -> Result<()> {
    let (a, b) = duplex(65536);
    let server = Wire::accept(a, true);
    let client = tokio_tungstenite::client_async("ws://localhost/", b);
    let (server, client) = tokio::join!(server, client);
    let mut server = server?;
    let (mut client, _) = client?;
    client.send(Message::Ping(vec![1].into())).await?;
    client.send(Message::Text("query".into())).await?;
    assert_eq!(server.recv().await?, "query");
    server.send("result").await?;
    assert_eq!(client.next().await.unwrap()?, Message::Pong(vec![1].into()));
    assert_eq!(
        client.next().await.unwrap()?,
        Message::Text("result".into())
    );
    client.send(Message::Binary(vec![2].into())).await?;
    assert!(server.recv().await.is_err());
    Ok(())
}

#[tokio::test]
async fn limits_apply_before_chunk_reassembly_and_websocket_decoding() -> Result<()> {
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    let bytes = Arc::new(Semaphore::new(1024));
    let (mut peer, server) = duplex(128);
    let mut wire = Wire::bounded(server, false, Budget::new(bytes.clone(), true)).await?;
    peer.write_all(b"{\"chunk-stream\":null}\n").await?;
    let work = async move {
        let _ = wire.read().await;
    };
    let handle = tokio::spawn(work);
    tokio::task::yield_now().await;
    assert!(bytes.available_permits() < 1024);
    handle.abort();
    assert!(handle.await.unwrap_err().is_cancelled());
    assert_eq!(bytes.available_permits(), 1024);

    let pool = Arc::new(Semaphore::new(128 * 1024));
    let (a, b) = duplex(65536);
    let server = Wire::bounded(a, true, Budget::new(pool.clone(), true));
    let client = tokio_tungstenite::client_async("ws://localhost/", b);
    let (server, client) = tokio::join!(server, client);
    let mut wire = server?;
    let (mut peer, _) = client?;
    peer.send(Message::Text("x".repeat(crate::limits::PRE_AUTH).into()))
        .await?;
    assert!(wire.recv().await.is_err());
    drop(wire);
    assert_eq!(pool.available_permits(), 128 * 1024);
    Ok(())
}

#[test]
fn structural_limit_allows_long_metadata_but_rejects_unbounded_trees() {
    let plain = json!({"info":"{}[],:\\\"".repeat(8192)});
    assert_eq!(Wire::decode(&plain.to_string(), None).unwrap(), plain);
    assert!(Wire::decode(&json!(vec![0; 4200]).to_string(), None).is_err());
}

#[tokio::test(start_paused = true)]
async fn incomplete_body_expires_but_an_idle_authenticated_client_survives() -> Result<()> {
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    use tokio::time::{timeout, Duration};
    let pool = Arc::new(Semaphore::new(2048));
    let (mut peer, server) = duplex(128);
    let mut wire = Wire::bounded(server, false, Budget::new(pool.clone(), false)).await?;
    assert!(timeout(Duration::from_secs(60), wire.read()).await.is_err());
    peer.write_all(b"{\"chunk-stream\":null}\n").await?;
    let error = wire.read().await.unwrap_err();
    assert!(error.to_string().contains("timed out"));
    drop(wire);
    assert_eq!(pool.available_permits(), 2048);
    let budget = Budget::new(pool.clone(), true);
    let other = Budget::new(pool.clone(), true);
    let object = r#"{"ping":null}"#;
    Wire::decode(object, Some(&budget))?;
    assert!(pool.available_permits() < 2048 - object.len());
    assert!(other.processing(2048).is_err());
    drop(budget);
    other.processing(2048)?;
    Ok(())
}

#[tokio::test]
async fn fragmented_large_websocket_reply_is_one_text_message() -> Result<()> {
    use tokio_tungstenite::tungstenite::Message;
    let (a, b) = duplex(4096);
    let (server, client) = tokio::join!(
        Wire::accept(a, true),
        tokio_tungstenite::client_async("ws://localhost/", b)
    );
    let mut wire = server?;
    let (mut client, _) = client?;
    let response = json!({"sig":"台é".repeat(35000)});
    let (sent, reply) = tokio::join!(wire.write(&response), client.next());
    sent?;
    let Message::Text(data) = reply.unwrap()? else {
        panic!("text expected")
    };
    assert_eq!(serde_json::from_str::<Value>(&data)?, response);
    Ok(())
}
