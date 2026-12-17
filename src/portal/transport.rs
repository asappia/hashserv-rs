// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Bound portal sockets before parsing HTTP, then attribute each request.
//! Proxies can reuse an HTTP connection for different clients.
use super::{routes, Shared};
use crate::limits::{Admission, Pending};
use anyhow::{ensure, Result};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::watch,
    task::JoinSet,
    time::{timeout, timeout_at, Instant},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub(super) struct Limits {
    connections: usize,
    per_ip: usize,
    requests: usize,
    header: Duration,
    body: Duration,
    request: Duration,
    idle: Duration,
    bytes: usize,
}
impl Limits {
    pub(super) fn load() -> Result<Self> {
        fn setting(key: &str, default: usize, max: usize) -> Result<usize> {
            let name = format!("HS_PORTAL_{key}");
            let n = match std::env::var(&name) {
                Ok(s) => s.parse()?,
                Err(std::env::VarError::NotPresent) => default,
                Err(e) => return Err(e.into()),
            };
            ensure!((1..=max).contains(&n), "invalid {name}");
            Ok(n)
        }
        let seconds = |key, default| -> Result<_> {
            Ok(Duration::from_secs(setting(key, default, 3600)? as u64))
        };
        Ok(Self {
            connections: setting("MAX_CONNECTIONS", 256, 65536)?,
            per_ip: setting("MAX_CONNECTIONS_PER_IP", 32, 65536)?,
            requests: setting("MAX_CONCURRENT_REQUESTS", 128, 65536)?,
            header: seconds("HEADER_TIMEOUT_SECONDS", 10)?,
            body: seconds("BODY_TIMEOUT_SECONDS", 10)?,
            request: seconds("REQUEST_TIMEOUT_SECONDS", 30)?,
            idle: seconds("IDLE_TIMEOUT_SECONDS", 60)?,
            bytes: setting("MAX_BODY_BYTES", 4096, 65536)?,
        })
    }
}

pub(super) struct Server {
    portal: Shared,
    router: Router,
    sockets: Arc<Admission>,
    requests: Arc<Admission>,
    limits: Limits,
}
fn reject(status: StatusCode) -> Response {
    // Never attempt to drain an unread or timed-out body for reuse.
    (
        status,
        [
            (header::CONNECTION, "close"),
            (header::CACHE_CONTROL, "no-store"),
        ],
    )
        .into_response()
}
impl Server {
    pub(super) fn new(portal: Shared, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            router: routes(portal.clone(), limits.bytes),
            portal,
            sockets: Admission::bounded(limits.connections, limits.per_ip, limits.idle),
            requests: Admission::bounded(limits.requests, limits.per_ip, limits.request),
            limits,
        })
    }

    fn admit(&self, peer: SocketAddr) -> Option<Pending> {
        let direct = !self.portal.trusted_proxies.trusted(peer.ip());
        self.sockets.admit(direct.then_some(peer.ip()))
    }

    async fn handle(&self, peer: SocketAddr, req: Request<Body>) -> Response {
        let Some(ip) = self.portal.trusted_proxies.client(peer.ip(), req.headers()) else {
            return reject(StatusCode::BAD_REQUEST);
        };
        let Some(ticket) = self.requests.admit(Some(ip)) else {
            return reject(StatusCode::TOO_MANY_REQUESTS);
        };
        // All portal POSTs require an existing session. Reject locally before
        // consuming the body. Handlers still revalidate against storage.
        if req.method() == Method::POST && self.portal.local_session(req.headers(), true).is_err() {
            return reject(StatusCode::FORBIDDEN);
        }
        let work = async {
            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(ConnectInfo(peer));
            let bytes = match timeout(self.limits.body, to_bytes(body, self.limits.bytes)).await {
                Err(_) => return reject(StatusCode::REQUEST_TIMEOUT),
                Ok(Err(_)) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
                Ok(Ok(bytes)) => bytes,
            };
            let req = Request::from_parts(parts, Body::from(bytes));
            self.router.clone().oneshot(req).await.unwrap()
        };
        timeout_at(ticket.deadline, work)
            .await
            .unwrap_or_else(|_| reject(StatusCode::REQUEST_TIMEOUT))
    }

    async fn connection<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: T,
        peer: SocketAddr,
        permit: Pending,
        shutdown: CancellationToken,
    ) {
        // Reset the idle deadline only at request boundaries. Slow partial
        // headers and bodies cannot extend either of their absolute deadlines.
        let (activity, mut idle) = watch::channel(permit.deadline);
        let service = service_fn(|req: Request<hyper::body::Incoming>| {
            let activity = &activity;
            async move {
                activity.send_replace(Instant::now() + self.limits.request + self.limits.idle);
                let response = self.handle(peer, req.map(Body::new)).await;
                activity.send_replace(Instant::now() + self.limits.idle);
                Ok::<_, Infallible>(response)
            }
        });
        let conn = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(self.limits.header)
            .serve_connection(TokioIo::new(io), service);
        tokio::pin!(conn);
        loop {
            let deadline = *idle.borrow_and_update();
            tokio::select! {
                _ = &mut conn => break,
                _ = shutdown.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = timeout(self.limits.request, conn).await;
                    break;
                }
                _ = idle.changed() => (),
                _ = tokio::time::sleep_until(deadline) => {
                    if *idle.borrow() <= Instant::now() { break }
                }
            }
        }
        drop(permit);
    }

    pub(super) async fn serve(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        self.serve_until(listener, crate::shutdown()).await
    }

    async fn serve_until(
        self: Arc<Self>,
        listener: TcpListener,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<()> {
        tokio::pin!(stop);
        let shutdown = CancellationToken::new();
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => break,
                _ = tasks.join_next(), if !tasks.is_empty() => (),
                accepted = listener.accept() => {
                    let (io,peer) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    if let Some(ticket) = self.admit(peer) {
                        let server = self.clone();
                        let token = shutdown.clone();
                        tasks.spawn(async move {server.connection(io,peer,ticket,token).await});
                    }
                }
            }
        }
        shutdown.cancel();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

#[cfg(test)]
mod tests;
