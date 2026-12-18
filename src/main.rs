// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! BitBake hash equivalence server and optional credential portal.
//!
//! # Follow a request
//!
//! 1. [`listen`] accepts a connection and [`wire::Wire`] negotiates OEHASHEQUIV 1.1.
//! 2. [`rpc::run`] authenticates the connection and dispatches requests.
//! 3. [`auth::User`] checks permissions and [`db::Db`] resolves the mapping.
//! 4. On a configured writer, [`rpc::backfill`] fetches metadata from the upstream.
//!
//! # Personal credentials
//!
//! A separate process runs [`portal::serve`]. It uses [`identity::Identity`] to
//! authenticate users and refresh their access. The portal and hash servers
//! share database grants and a device key. The client sends a device credential
//! over WSS and never needs to handle the browser login.
//!
//! This reference includes private implementation details. See the
//! [operator guide](https://asappia.github.io/hashserv-rs/) for deployment.

mod auth;
mod db;
mod identity;
mod limits;
mod portal;
mod proxy;
mod rpc;
mod wire;
use anyhow::{ensure, Context, Result};
use axum::{http::StatusCode, routing::get, Router};
use clap::Parser;
use serde_json::Value;
use std::{
    fs::File,
    io::{BufReader, Write},
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, UnixListener},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{
    rustls::{self, ServerConfig},
    TlsAcceptor,
};
use wire::Wire;

/// Command-line options and their environment variable bindings.
#[derive(Parser)]
#[command(version, about)]
struct Options {
    #[arg(
        short,
        long,
        env = "HASHSERVER_BIND",
        default_value = "unix://./hashserve.sock"
    )]
    bind: String,
    #[arg(
        short,
        long,
        env = "HASHSERVER_DB",
        default_value = "./hashserv.db",
        hide_env_values = true
    )]
    database: String,
    #[arg(short, long, env = "HASHSERVER_LOG_LEVEL", default_value = "WARNING")]
    log: String,
    #[arg(short, long, env = "HASHSERVER_UPSTREAM")]
    upstream: Option<String>,
    #[arg(long, env = "HASHSERVER_UPSTREAM_USER", requires = "upstream_token")]
    upstream_user: Option<String>,
    #[arg(
        long,
        env = "HASHSERVER_UPSTREAM_TOKEN",
        hide_env_values = true,
        requires = "upstream_user"
    )]
    upstream_token: Option<String>,
    #[arg(short,long,env="HASHSERVER_READ_ONLY",value_parser=clap::builder::BoolishValueParser::new())]
    read_only: bool,
    #[arg(long, env = "HASHSERVER_ANON_PERMS", default_value = "@none")]
    anon_perms: String,
    #[arg(long, env = "HASHSERVER_ADMIN_USER", requires = "admin_password")]
    admin_user: Option<String>,
    #[arg(
        long,
        env = "HASHSERVER_ADMIN_PASSWORD",
        hide_env_values = true,
        requires = "admin_user"
    )]
    admin_password: Option<String>,
    #[arg(long, env = "HASHSERVER_DB_USERNAME")]
    db_username: Option<String>,
    #[arg(long, env = "HASHSERVER_DB_PASSWORD", hide_env_values = true)]
    db_password: Option<String>,
    #[arg(long)]
    reuseport: bool,
    /// Accept only portal credentials, subject to the endpoint access mode.
    #[arg(long)]
    managed_only: bool,
    /// Accept native accounts and scoped portal credentials.
    #[arg(long, conflicts_with = "managed_only")]
    mixed_auth: bool,
    #[arg(long,env="HS_MAX_STALENESS",default_value="180",value_parser=clap::value_parser!(i64).range(2..=3600))]
    max_staleness: i64,
    #[arg(long, env = "HS_MAX_CONNECTIONS", default_value = "512")]
    max_connections: usize,
    #[arg(long, env = "HS_CONNECTIONS_PER_ACCOUNT", default_value = "128")]
    connections_per_account: usize,
    #[arg(long, env = "HS_SESSION_SECONDS", default_value = "86400", value_parser=clap::value_parser!(u64).range(1..=31536000))]
    session_seconds: u64,
    #[arg(long, env = "HS_TRUSTED_PROXY_IPS", default_value = "[]")]
    trusted_proxy_ips: String,
    #[arg(long, env = "HS_PROXY_HEADER", default_value = "x-real-ip")]
    proxy_header: String,
    #[arg(long, env = "HS_MAX_PENDING_HANDSHAKES", default_value = "256")]
    max_pending_handshakes: usize,
    #[arg(long, env = "HS_MAX_PENDING_HANDSHAKES_PER_IP", default_value = "128")]
    max_pending_handshakes_per_ip: usize,
    #[arg(long, env = "HS_MAX_PENDING_PROXY_HANDSHAKES", default_value = "32")]
    max_pending_proxy_handshakes: usize,
    #[arg(long, env = "HS_HANDSHAKE_TIMEOUT_SECONDS", default_value = "10", value_parser=clap::value_parser!(u64).range(1..=300))]
    handshake_timeout_seconds: u64,
    #[arg(long, env = "HS_PENDING_PER_IP", default_value = "16")]
    pending_per_ip: usize,
    #[arg(long, env = "HS_LOGIN_SECONDS", default_value = "15")]
    login_seconds: u64,
    #[arg(long, env = "HS_INFLIGHT_BYTES", default_value = "50331648")]
    inflight_bytes: usize,
    #[arg(long, env = "HS_PRIVATE_STATS", value_parser = clap::builder::BoolishValueParser::new())]
    private_stats: bool,
    /// Kubelet exec probe for the pod-local listener in distroless images.
    #[arg(long, value_parser = ["live","ready"])]
    probe: Option<String>,
    #[arg(long, env = "HS_LIVE_BIND")]
    live_bind: Option<String>,
    #[arg(long, env = "HS_METRICS_BIND")]
    metrics_bind: Option<String>,
    #[arg(long)]
    tls_cert: Option<String>,
    #[arg(long)]
    tls_key: Option<String>,
    #[arg(long, conflicts_with = "bootstrap_only")]
    migrate_only: bool,
    /// Provision the first native administrator and exit; never reset credentials.
    #[arg(long, requires = "admin_user", conflicts_with_all = ["portal_bind", "read_only", "managed_only"])]
    bootstrap_only: bool,
    #[arg(long, env = "HS_PORTAL_BIND")]
    portal_bind: Option<String>,
    #[arg(long)]
    no_migrate: bool,
    #[arg(long, requires = "migrate_only", conflicts_with = "no_migrate")]
    grant_roles: bool,
    #[arg(long, requires = "grant_roles")]
    restrict_reader: bool,
}
/// Database pool, connection budget, counters and backfill queue for one process.
struct App {
    db: db::Db,
    opt: Options,
    anon: Vec<String>,
    key: Vec<u8>,
    dummy_native: String,
    dummy_managed: String,
    stats: Mutex<rpc::Stats>,
    requests: AtomicU64,
    errors: AtomicU64,
    proxies: proxy::Proxies,
    accounts: Arc<limits::Accounts>,
    handshakes: Arc<limits::Admission>,
    upgrades: Arc<Semaphore>,
    // Two full 16 MiB records with room for decoding, encoding and transport copies.
    full_replies: Semaphore,
    slots: Arc<Semaphore>,
    admission: Arc<limits::Admission>,
    inflight: Arc<Semaphore>,
    queue: tokio::sync::mpsc::Sender<rpc::Work>,
    backfills: Arc<Mutex<rpc::Backfills>>,
}
impl App {
    fn new(db: db::Db, opt: Options, anon: Vec<String>, key: Vec<u8>) -> Result<Arc<Self>> {
        let slots = Arc::new(Semaphore::new(opt.max_connections));
        let (queue, rx) = tokio::sync::mpsc::channel(8192);
        let app = Arc::new(App {
            proxies: proxy::Proxies::parse(&opt.trusted_proxy_ips, &opt.proxy_header)?,
            accounts: limits::Accounts::new(
                opt.max_connections,
                opt.connections_per_account,
                opt.inflight_bytes,
            ),
            handshakes: limits::Admission::bounded(
                opt.max_pending_handshakes.min(opt.max_connections),
                opt.max_pending_handshakes_per_ip,
                Duration::from_secs(opt.handshake_timeout_seconds),
            ),
            upgrades: Arc::new(Semaphore::new(
                opt.max_pending_proxy_handshakes.min(opt.max_connections),
            )),
            full_replies: Semaphore::new(2 * wire::REPLY_RESERVATION as usize),
            admission: limits::Admission::new(
                opt.max_connections,
                opt.pending_per_ip,
                Duration::from_secs(opt.login_seconds),
            ),
            inflight: Arc::new(Semaphore::new(opt.inflight_bytes)),
            db,
            opt,
            anon,
            dummy_native: auth::native_hash(&auth::random()),
            dummy_managed: auth::verifier(&key, &auth::random(), &auth::random()),
            key,
            slots,
            queue,
            backfills: Arc::default(),
            stats: Mutex::default(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        });
        tokio::spawn(rpc::backfill(Arc::downgrade(&app), rx));
        Ok(app)
    }
}

fn field<'a>(d: &'a Value, k: &str) -> Result<&'a str> {
    d[k].as_str()
        .with_context(|| format!("missing string field {k}"))
}
fn valid(d: &Value) -> Result<&str> {
    let u = d["unihash"].as_str().unwrap_or("");
    ensure!(
        u.len() == 64
            && u.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "Invalid unihash"
    );
    Ok(u)
}
fn device_key() -> Result<Vec<u8>> {
    let key = std::env::var("HS_DEVICE_KEY").context("missing HS_DEVICE_KEY")?;
    ensure!(key.len() >= 32, "HS_DEVICE_KEY is too short");
    Ok(key.into_bytes())
}
fn tls(opt: &Options) -> Result<TlsAcceptor> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(
        opt.tls_cert.as_ref().context("missing certificate")?,
    )?))
    .collect::<std::io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(File::open(
        opt.tls_key.as_ref().context("missing key")?,
    )?))?
    .context("invalid TLS key")?;
    let provider = rustls::crypto::CryptoProvider::get_default()
        .context("TLS provider not installed")?
        .clone();
    Ok(TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?,
    )))
}
async fn metrics(db: db::Db, app: Option<Arc<App>>, bind: &str) -> Result<()> {
    let listener = TcpListener::bind(bind).await?;
    let token = std::env::var("HS_METRICS_TOKEN").ok();
    let routes = metrics_routes(db, app, listener.local_addr()?.ip().is_loopback(), token)?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, routes).await;
    });
    Ok(())
}

fn metrics_routes(
    db: db::Db,
    app: Option<Arc<App>>,
    local: bool,
    token: Option<String>,
) -> Result<Router> {
    let query = if app.is_some() {
        "SELECT 1 FROM unihashes_v3 LIMIT 1"
    } else {
        "SELECT 1 FROM hs_grants LIMIT 1"
    };
    let mut private = Router::new().route(
        "/ready",
        get(move || async move {
            if sqlx::query(query).execute(&db.pool).await.is_ok() {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    if let Some(app) = app {
        private = private.route("/metrics",get(move||async move{
            format!("hashserv_requests_total {}\nhashserv_errors_total {}\nhashserv_connections {}\nhashserv_backfill_pending {}\n",app.requests.load(Ordering::Relaxed),app.errors.load(Ordering::Relaxed),app.opt.max_connections-app.slots.available_permits(),app.queue.max_capacity()-app.queue.capacity())
        }));
    }
    if let Some(secret) = token {
        ensure!(
            secret.len() >= 32 && secret.bytes().all(|b| b.is_ascii_graphic()),
            "invalid telemetry token"
        );
        let bearer = Arc::new(format!("Bearer {secret}"));
        private = private.route_layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let expected = bearer.clone();
                async move {
                    let valid = request
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|s| auth::eq(s, &expected));
                    if valid {
                        Ok(next.run(request).await)
                    } else {
                        Err(StatusCode::UNAUTHORIZED)
                    }
                }
            },
        ));
    } else {
        ensure!(local, "non-loopback telemetry requires HS_METRICS_TOKEN");
    }
    Ok(private.route("/live", get(|| async { "ok" })))
}

async fn probe(path: &str) -> Result<()> {
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()?
        .get(format!("http://127.0.0.1:9090/{path}"))
        .send()
        .await?;
    ensure!(response.status() == StatusCode::OK, "probe failed");
    Ok(())
}

// Never reflect protocol fields, credentials, URLs or control characters to logs.
fn debug_reason(e: &anyhow::Error) -> &'static str {
    if e.is::<sqlx::Error>() {
        "storage error"
    } else if e.is::<std::io::Error>() {
        "I/O error"
    } else if e.is::<tokio::time::error::Elapsed>() {
        "timeout"
    } else {
        "protocol or authorization error"
    }
}

fn spawn<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    app: Arc<App>,
    io: T,
    ws: bool,
    tls: Option<TlsAcceptor>,
    peer: Option<std::net::IpAddr>,
) {
    let proxy = peer.filter(|ip| ws && app.proxies.trusted(*ip));
    let upgrade = if proxy.is_some() {
        let Ok(ticket) = app.upgrades.clone().try_acquire_owned() else {
            return;
        };
        Some(ticket)
    } else {
        None
    };
    // Bound all WS handshakes before any TLS work, including anonymous
    // endpoints. Proxies get a separate pool until the source is known.
    let mut setup_ticket = if ws && proxy.is_none() {
        let Some(ticket) = app.handshakes.admit(peer) else {
            return;
        };
        Some(ticket)
    } else {
        None
    };
    let mut pending = if app.anon.is_empty() && proxy.is_none() {
        let Some(ticket) = app.admission.admit(peer) else {
            return;
        };
        Some(ticket)
    } else {
        None
    };
    let permit = if ws {
        None
    } else {
        let Ok(slot) = app.slots.clone().try_acquire_owned() else {
            return;
        };
        Some(slot)
    };
    let start = tokio::time::Instant::now();
    let deadline =
        start + Duration::from_secs(app.opt.handshake_timeout_seconds.min(app.opt.login_seconds));
    tokio::spawn(async move {
        let budget = limits::Budget::new(app.inflight.clone(), ws || pending.is_some());
        let init = async {
            let mut client = peer;
            let mut wire = if let Some(ip) = proxy {
                let (wire, actual) = match tls {
                    Some(a) => Wire::proxied(a.accept(io).await?, budget, &app.proxies, ip).await?,
                    None => Wire::proxied(io, budget, &app.proxies, ip).await?,
                };
                setup_ticket = Some(app.handshakes.admit(Some(actual)).context("setup limit")?);
                if app.anon.is_empty() {
                    let mut ticket = app.admission.admit(Some(actual)).context("login limit")?;
                    ticket.deadline = start + Duration::from_secs(app.opt.login_seconds);
                    pending = Some(ticket);
                }
                client = Some(actual);
                wire
            } else {
                match tls {
                    Some(a) => Wire::bounded(a.accept(io).await?, true, budget).await?,
                    None => Wire::bounded(io, ws, budget).await?,
                }
            };
            drop(upgrade);
            if let Some(ip) = client {
                wire.bind_source(&app.accounts, ip)?;
            }
            if pending.is_none() {
                wire.assign(
                    &app.accounts,
                    format!("anonymous:{:?}", client.map(limits::source)),
                )?;
            }
            wire.handshake().await?;
            Ok::<_, anyhow::Error>(wire)
        };
        if let Ok(Ok(mut wire)) = tokio::time::timeout_at(deadline, init).await {
            let _hold = match permit {
                Some(slot) => slot,
                None => {
                    let Ok(slot) = app.slots.clone().try_acquire_owned() else {
                        return;
                    };
                    slot
                }
            };
            drop(setup_ticket);
            wire.finish(pending.is_none());
            let lifetime = Duration::from_secs(app.opt.session_seconds);
            if let Ok(Err(e)) = timeout(lifetime, rpc::run(&app, &mut wire, pending)).await {
                if app.opt.log.eq_ignore_ascii_case("debug") {
                    eprintln!("connection ended: {}", debug_reason(&e));
                }
            }
        }
    });
}
/// Accept Unix sockets, TCP, WebSocket or TLS WebSocket connections until shutdown.
async fn listen(app: Arc<App>) -> Result<()> {
    let opt = &app.opt;
    if let Some(path) = opt.bind.strip_prefix("unix://") {
        use std::os::fd::AsRawFd;
        let path = std::path::Path::new(path);
        let dir = File::open(
            path.parent()
                .unwrap_or(std::path::Path::new("."))
                .to_str()
                .filter(|v| !v.is_empty())
                .unwrap_or("."),
        )?;
        let short = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .join(path.file_name().context("socket name")?);
        let listener = UnixListener::bind(if path.as_os_str().len() >= 106 {
            short.as_path()
        } else {
            path
        })?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        println!("{}", opt.bind);
        std::io::stdout().flush()?;
        loop {
            tokio::select! {
                _=shutdown()=>{std::fs::remove_file(path)?;return Ok(())}
                result=listener.accept()=>spawn(app.clone(),result?.0,false,None,None)
            }
        }
    }
    let prefix = if opt.bind.starts_with("wss://") {
        "wss://"
    } else if opt.bind.starts_with("ws://") {
        "ws://"
    } else {
        ""
    };
    let addr = opt.bind[prefix.len()..].split('/').next().unwrap();
    let addr = if addr.starts_with(':') {
        format!("0.0.0.0{addr}")
    } else {
        addr.to_owned()
    };
    let addr = tokio::net::lookup_host(addr)
        .await?
        .next()
        .context("no bind address")?;
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    if opt.reuseport {
        socket.set_reuseport(true)?;
    }
    socket.bind(addr)?;
    let listener = socket.listen(1024)?;
    let acceptor = if prefix == "wss://" {
        Some(tls(opt)?)
    } else {
        ensure!(
            opt.tls_cert.is_none() && opt.tls_key.is_none(),
            "TLS needs wss://"
        );
        None
    };
    println!("{prefix}{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    loop {
        tokio::select! {
            _=shutdown()=>return Ok(()),
            result=listener.accept()=>{let (io,peer)=result?;io.set_nodelay(true)?;spawn(app.clone(),io,!prefix.is_empty(),acceptor.clone(),Some(peer.ip()));}
        }
    }
}
async fn shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
    tokio::select! {_=term.recv()=>(),_=tokio::signal::ctrl_c()=>()}
}
#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider already installed"))?;
    run(Options::parse()).await
}

/// Validate the selected role before migrating, serving HTTP or accepting BitBake clients.
async fn run(opt: Options) -> Result<()> {
    if let Some(path) = &opt.probe {
        return probe(path).await;
    }
    ensure!(
        (1..=65536).contains(&opt.max_connections)
            && opt.pending_per_ip > 0
            && (1..=65536).contains(&opt.max_pending_handshakes)
            && (1..=65536).contains(&opt.max_pending_handshakes_per_ip)
            && (1..=65536).contains(&opt.max_pending_proxy_handshakes)
            && opt.connections_per_account > 0
            && (1..=300).contains(&opt.login_seconds)
            && (1..=Semaphore::MAX_PERMITS).contains(&opt.inflight_bytes),
        "invalid resource limits"
    );
    let anon = auth::parse_perms(
        opt.anon_perms
            .split(',')
            .filter(|v| !v.is_empty())
            .map(String::from)
            .collect(),
    )?;
    ensure!(
        !anon.iter().any(|v| v == "@all" || v == "@user-admin"),
        "anonymous user management forbidden"
    );
    ensure!(
        !opt.read_only || (opt.upstream.is_none() && !opt.migrate_only && opt.admin_user.is_none()),
        "reader cannot migrate, bootstrap or backfill"
    );
    ensure!(
        !opt.managed_only || (anon.is_empty() && opt.admin_user.is_none()),
        "managed access requires anonymous access and native bootstrap disabled"
    );
    ensure!(
        !opt.mixed_auth || anon.is_empty(),
        "mixed authentication requires anonymous access disabled"
    );
    let key = if opt.managed_only || opt.mixed_auth {
        device_key()?
    } else {
        vec![]
    };
    if let Some(s) = &opt.db_username {
        std::env::set_var("HASHSERVER_DB_USERNAME", s);
    }
    if let Some(s) = &opt.db_password {
        std::env::set_var("HASHSERVER_DB_PASSWORD", s);
    }
    let db = db::Db::open(&opt.database, opt.read_only, !opt.no_migrate).await?;
    if opt.grant_roles {
        let grants = include_str!("../deploy/grants.sql");
        let mut tx = db.pool.begin().await?;
        for stmt in grants.split(';').filter(|s| !s.trim().is_empty()) {
            // Statements are split only from the compile-time included grants.sql.
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&mut *tx)
                .await?;
        }
        if !opt.restrict_reader {
            sqlx::query("GRANT SELECT ON users TO hashserv_reader")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    }
    if let Some(bind) = &opt.live_bind {
        let listener = TcpListener::bind(bind).await?;
        tokio::spawn(async move {
            let routes = Router::new().route("/live", get(|| async { "ok" }));
            let _ = axum::serve(listener, routes).await;
        });
    }
    if let Some(addr) = &opt.portal_bind {
        ensure!(
            !opt.read_only && !opt.migrate_only && opt.admin_user.is_none(),
            "portal needs a separate process"
        );
        let proxies = proxy::Proxies::parse(&opt.trusted_proxy_ips, &opt.proxy_header)?;
        if let Some(bind) = &opt.metrics_bind {
            metrics(db.clone(), None, bind).await?;
        }
        return portal::serve(db, addr, opt.max_staleness, opt.private_stats, proxies).await;
    }
    // Migration must never consume or restore administrator credentials.
    if opt.migrate_only {
        return Ok(());
    }
    let app = App::new(db, opt, anon, key)?;
    if let (Some(n), Some(p)) = (&app.opt.admin_user, &app.opt.admin_password) {
        auth::bootstrap(&app, n, p).await?;
    }
    if app.opt.bootstrap_only {
        return Ok(());
    }
    if let Some(addr) = &app.opt.metrics_bind {
        metrics(app.db.clone(), Some(app.clone()), addr).await?;
    }
    listen(app).await
}

#[cfg(test)]
mod tests;
