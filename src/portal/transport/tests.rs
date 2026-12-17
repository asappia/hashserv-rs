// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::super::tests::{portal, session};
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn pending() -> Body {
    Body::from_stream(futures_util::stream::pending::<
        Result<axum::body::Bytes, std::io::Error>,
    >())
}

#[tokio::test]
async fn partial_headers_expire_and_release_socket_capacity() -> Result<()> {
    let (p, _) = portal().await?;
    let limits = Limits {
        per_ip: 1,
        connections: 2,
        header: Duration::from_secs(2),
        ..Limits::load()?
    };
    let server = Server::new(p, limits);
    tokio::time::pause();
    let addr = "192.0.2.1:42".parse()?;
    let ticket = server.admit(addr).unwrap();
    assert!(server.admit(addr).is_none());
    let other = server.admit("192.0.2.2:43".parse()?).unwrap();
    assert!(server.admit("192.0.2.3:44".parse()?).is_none());
    drop(other);
    let (io, mut client) = tokio::io::duplex(2048);
    client.write_all(b"GET / HTTP/1.1\r\nHost: local").await?;
    timeout(
        Duration::from_secs(4),
        server.connection(io, addr, ticket, CancellationToken::new()),
    )
    .await?;
    let mut received = Vec::new();
    client.read_to_end(&mut received).await?;
    assert!(!received.starts_with(b"HTTP/1.1 200"));
    assert!(server.admit(addr).is_some());
    Ok(())
}

#[tokio::test]
async fn protected_posts_check_session_and_csrf_before_body_and_limit_work_per_ip() -> Result<()> {
    let (p, _) = portal().await?;
    let headers = session(&p, "user").await?;
    let limits = Limits {
        per_ip: 1,
        body: Duration::from_secs(2),
        bytes: 64,
        ..Limits::load()?
    };
    let server = Server::new(p, limits);
    let addr = "192.0.2.1:42".parse()?;
    let post = |body| {
        let mut req = Request::post("/api/devices").body(body).unwrap();
        *req.headers_mut() = headers.clone();
        req
    };
    tokio::time::pause();
    for missing in ["cookie", "x-csrf-token"] {
        let mut req = post(pending());
        req.headers_mut().remove(missing);
        let response = timeout(Duration::from_millis(100), server.handle(addr, req)).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()["connection"], "close");
    }
    let slow = server.handle(addr, post(pending()));
    tokio::pin!(slow);
    assert!(futures_util::poll!(&mut slow).is_pending());
    let index = || Request::get("/").body(Body::empty()).unwrap();
    assert_eq!(
        server.handle(addr, index()).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        server
            .handle("192.0.2.2:42".parse()?, index())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(slow.await.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        server
            .handle(addr, post(Body::from(vec![0u8; 65])))
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    Ok(())
}

#[tokio::test]
async fn reused_proxy_connections_attribute_each_request_and_drain_on_shutdown() -> Result<()> {
    use tokio::net::TcpStream;
    let (mut p, _) = portal().await?;
    Arc::get_mut(&mut p).unwrap().trusted_proxies =
        crate::proxy::Proxies::parse(r#"["127.0.0.1"]"#, "x-real-ip")?;
    let limits = Limits {
        per_ip: 1,
        ..Limits::load()?
    };
    let server = Server::new(p, limits);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stop = CancellationToken::new();
    let task = tokio::spawn(
        server
            .clone()
            .serve_until(listener, stop.clone().cancelled_owned()),
    );
    let _busy = server.requests.admit(Some("192.0.2.1".parse()?)).unwrap();

    let mut conn = TcpStream::connect(addr).await?;
    conn.write_all(
        concat!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 192.0.2.2\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 192.0.2.1\r\n\r\n",
        )
        .as_bytes(),
    )
    .await?;
    let mut responses = String::new();
    timeout(Duration::from_secs(5), conn.read_to_string(&mut responses)).await??;
    assert!(responses.starts_with("HTTP/1.1 200 "));
    assert!(responses.contains("HTTP/1.1 429 "));

    let mut missing = TcpStream::connect(addr).await?;
    missing
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut response = String::new();
    timeout(
        Duration::from_secs(5),
        missing.read_to_string(&mut response),
    )
    .await??;
    assert!(response.starts_with("HTTP/1.1 400 "));

    let mut idle = TcpStream::connect(addr).await?;
    idle.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 192.0.2.3\r\n\r\n")
        .await?;
    let mut status = [0; 12];
    timeout(Duration::from_secs(5), idle.read_exact(&mut status)).await??;
    assert_eq!(&status, b"HTTP/1.1 200");
    stop.cancel();
    timeout(Duration::from_secs(5), task).await???;
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), idle.read_to_end(&mut rest)).await??;
    assert!(!rest.is_empty());
    Ok(())
}
