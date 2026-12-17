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
