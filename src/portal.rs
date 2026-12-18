// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! HTTP handlers for SSO login, token management, roles and hash counts.
//!
//! Pending logins and browser sessions live in this process. A session carries
//! the epoch of its grant. Revocation can invalidate all previous sessions
//! without having to locate every session cookie.

use crate::{
    auth::{eq, random, verifier},
    db::{Db, Tx},
    identity::{setting, Challenge, Identity},
    sqlx::{self, Row},
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use futures_util::{stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;
mod transport;
type Shared = Arc<Portal>;
#[derive(Clone)]
/// Short-lived browser session bound to an authorization epoch and CSRF token.
struct Session {
    subject: String,
    csrf: String,
    expires: i64,
    epoch: i64,
}
/// Portal state, shared with the periodic entitlement worker.
struct Portal {
    db: Db,
    id: Identity,
    endpoint: String,
    key: Vec<u8>,
    age: i64,
    ttl: i64,
    lifecycle: Lifecycle,
    admins: HashSet<String>,
    stats: tokio::sync::Mutex<Option<(std::time::Instant, Value)>>,
    challenges: Mutex<Logins>,
    trusted_proxies: crate::proxy::Proxies,
    private_stats: bool,
    sessions: Mutex<HashMap<String, Session>>,
}
fn now() -> i64 {
    Utc::now().timestamp()
}
struct Lifecycle {
    changes: i64,
    devices: i64,
    audit_rows: i64,
}

impl Lifecycle {
    fn load() -> Result<Self> {
        fn limit(name: &str, default: i64) -> Result<i64> {
            let n = match std::env::var(name) {
                Ok(v) => v.parse::<i64>()?,
                Err(std::env::VarError::NotPresent) => default,
                Err(e) => return Err(e.into()),
            };
            ensure!(n > 0, "invalid lifecycle limit");
            Ok(n)
        }
        Ok(Self {
            changes: limit("HS_TOKEN_CHANGES_PER_MINUTE", 30)?,
            devices: limit("HS_DEVICE_ROWS", 128)?,
            audit_rows: limit("HS_AUDIT_ROWS", 4096)?,
        })
    }

    // Callers hold the subject's grant lock, including across portal replicas.
    // Charge revocations too, but never prevent a user from disabling access.
    async fn charge(&self, tx: &mut Tx<'_>, subject: &str, issue: bool) -> Result<()> {
        let at = now();
        let used: i64 = sqlx::query_scalar(
            "INSERT INTO hs_lifecycle(subject,since,changes) VALUES($1,$2,1)
             ON CONFLICT(subject) DO UPDATE SET
             changes=CASE WHEN hs_lifecycle.since<=$3 THEN 1 ELSE hs_lifecycle.changes+1 END,
             since=CASE WHEN hs_lifecycle.since<=$3 THEN excluded.since ELSE hs_lifecycle.since END
             RETURNING changes",
        )
        .bind(subject)
        .bind(at)
        .bind(at - 60)
        .fetch_one(&mut **tx)
        .await?;
        ensure!(!issue || used <= self.changes, "token change limit");
        Ok(())
    }

    async fn make_room(&self, tx: &mut Tx<'_>, subject: &str) -> Result<()> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hs_devices WHERE subject=$1")
            .bind(subject)
            .fetch_one(&mut **tx)
            .await?;
        if total < self.devices {
            return Ok(());
        }
        // Reclaim only the oldest inactive slot. Never resurrect an old name.
        let retired:Option<String>=sqlx::query_scalar(
            "SELECT username FROM hs_devices WHERE subject=$1 AND (revoked=1 OR expires<=$2) ORDER BY id LIMIT 1")
            .bind(subject).bind(now()).fetch_optional(&mut **tx).await?;
        let name = retired.context("no free credential slot")?;
        sqlx::query("DELETE FROM hs_write_tokens WHERE username=$1")
            .bind(&name)
            .execute(&mut **tx)
            .await?;
        let removed=sqlx::query("DELETE FROM hs_devices WHERE username=$1 AND subject=$2 AND (revoked=1 OR expires<=$3)")
            .bind(&name).bind(subject).bind(now()).execute(&mut **tx).await?;
        ensure!(removed.rows_affected() == 1, "device changed");
        Ok(())
    }
}

impl Portal {
    // Preserve existing audit evidence and keep the portal role append-only
    // on hs_audit. Count overflow by a fixed set of actions until archival.
    async fn audit(&self, tx: &mut Tx<'_>, subject: &str, action: &str, name: &str) -> Result<()> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(subject) FROM hs_audit WHERE subject=$1")
            .bind(subject)
            .fetch_one(&mut **tx)
            .await?;
        if n >= self.lifecycle.audit_rows {
            sqlx::query("INSERT INTO hs_audit_rollup(subject,action,events,last_at) VALUES($1,$2,1,$3)
                ON CONFLICT(subject,action) DO UPDATE SET events=hs_audit_rollup.events+1,last_at=excluded.last_at")
                .bind(subject).bind(action).bind(now()).execute(&mut **tx).await?;
        } else {
            sqlx::query(
                "INSERT INTO hs_audit(subject,action,username,at_time) VALUES($1,$2,$3,$4)",
            )
            .bind(subject)
            .bind(action)
            .bind(name)
            .bind(now())
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    /// A late grant can never override a denial committed during the access check.
    async fn check(&self, subject: &str, login: bool) -> Result<i64> {
        let before = now();
        let epoch = sqlx::query_scalar::<_, i64>("SELECT epoch FROM hs_grants WHERE subject=$1")
            .bind(subject)
            .fetch_optional(&self.db.pool)
            .await?
            .unwrap_or(0);
        let allowed = self.id.entitled(subject).await?;
        let mut tx = self.db.pool.begin().await?;
        if !allowed {
            sqlx::query("INSERT INTO hs_grants(subject,checked,active) VALUES($1,$2,0) ON CONFLICT(subject) DO UPDATE SET epoch=hs_grants.epoch+1,active=0,checked=excluded.checked")
                .bind(subject).bind(before).execute(&mut *tx).await?;
            sqlx::query("UPDATE hs_devices SET revoked=1 WHERE subject=$1 AND revoked=0")
                .bind(subject)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM hs_publishers WHERE subject=$1")
                .bind(subject)
                .execute(&mut *tx)
                .await?;
            self.audit(&mut tx, subject, "deny", "").await?;
            tx.commit().await?;
            anyhow::bail!("directory denial")
        }
        ensure!(now() - before < self.age, "stale directory data");
        let rows = if epoch == 0 && login {
            sqlx::query("INSERT INTO hs_grants(subject,checked) VALUES($1,$2) ON CONFLICT(subject) DO NOTHING").bind(subject).bind(before).execute(&mut *tx).await?
        } else {
            sqlx::query("UPDATE hs_grants SET checked=$1,active=1 WHERE subject=$2 AND epoch=$3 AND checked<=$4 AND (active=1 OR $5=1)")
                .bind(before).bind(subject).bind(epoch).bind(before).bind(i64::from(login)).execute(&mut *tx).await?
        };
        ensure!(rows.rows_affected() == 1, "concurrent grant change");
        if login {
            self.audit(&mut tx, subject, "login", "").await?;
        }
        tx.commit().await?;
        Ok(epoch.max(1))
    }
    /// Refresh access for recently checked accounts and users with live devices.
    async fn reconcile(&self) -> Result<()> {
        let subjects=sqlx::query_scalar::<_,String>("SELECT subject FROM hs_grants WHERE active=1 AND (checked>$1 OR EXISTS(SELECT 1 FROM hs_devices d WHERE d.subject=hs_grants.subject AND revoked=0 AND expires>$2))")
            .bind(now()-900).bind(now()).fetch_all(&self.db.pool).await?;
        stream::iter(subjects)
            .for_each_concurrent(8, |s| async move {
                if self.check(&s, false).await.is_err() {
                    eprintln!("directory check denied or unavailable");
                }
            })
            .await;
        Ok(())
    }
    fn local_session(&self, h: &HeaderMap, csrf: bool) -> Result<Session> {
        let id = cookie(h, "__Host-hs").context("no session")?;
        let session = self
            .sessions
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .context("unknown session")?;
        ensure!(session.expires > now(), "expired");
        if csrf {
            ensure!(valid_csrf(h, &session), "CSRF check failed");
        }
        Ok(session)
    }
    async fn session(&self, h: &HeaderMap, csrf: bool) -> Result<Session> {
        let session = self.local_session(h, csrf)?;
        let grant = sqlx::query(
            "SELECT 1 FROM hs_grants WHERE subject=$1 AND epoch=$2 AND active=1 AND checked>=$3",
        )
        .bind(&session.subject)
        .bind(session.epoch)
        .bind(now() - self.age)
        .fetch_optional(&self.db.pool)
        .await?;
        ensure!(grant.is_some(), "revoked session");
        Ok(session)
    }
    fn admin(&self, s: &Session) -> bool {
        self.id
            .subject_id(&s.subject)
            .is_some_and(|id| self.admins.contains(&id))
    }
    async fn devices(&self, s: &Session) -> Result<Value> {
        let publisher = sqlx::query("SELECT 1 FROM hs_publishers WHERE subject=$1")
            .bind(&s.subject)
            .fetch_optional(&self.db.pool)
            .await?
            .is_some();
        let rows = sqlx::query(
            "SELECT d.username,d.label,d.expires,
             CASE WHEN w.username IS NULL THEN 'read' ELSE 'write' END AS scope
             FROM hs_devices d LEFT JOIN hs_write_tokens w ON w.username=d.username
             WHERE d.subject=$1 AND d.revoked=0 AND d.expires>$2 ORDER BY d.id",
        )
        .bind(&s.subject)
        .bind(now())
        .fetch_all(&self.db.pool)
        .await?;
        let mut devices = vec![];
        for r in rows {
            devices.push(json!({
                "username":r.try_get::<String,_>("username")?,
                "label":r.try_get::<String,_>("label")?,
                "expires":r.try_get::<i64,_>("expires")?,
                "scope":r.try_get::<String,_>("scope")?
            }));
        }
        Ok(json!({
            "devices":devices,"csrf":s.csrf,"endpoint":self.endpoint,"ttl":self.ttl,
            "role":if publisher {"publisher"} else {"reader"},"admin":self.admin(s)
        }))
    }
    /// Issue, rotate or revoke credentials after checking session ownership.
    async fn change(&self, s: &Session, d: Action) -> Result<Value> {
        ensure!(
            d.scope.is_none() || d.action == "create",
            "only new tokens can select a scope"
        );
        let issue = matches!(d.action.as_str(), "create" | "rotate");
        if issue {
            ensure!(
                self.check(&s.subject, false).await? == s.epoch,
                "access changed"
            );
        }
        let mut tx = self.db.pool.begin().await?;
        let lock=sqlx::query("UPDATE hs_grants SET checked=checked WHERE subject=$1 AND epoch=$2 AND active=1 AND checked>=$3")
            .bind(&s.subject).bind(s.epoch).bind(now()-self.age).execute(&mut *tx).await?;
        ensure!(lock.rows_affected() == 1, "invalid session");
        self.lifecycle.charge(&mut tx, &s.subject, issue).await?;
        let name = d.username.as_deref().unwrap_or("");
        let mut result = json!({"ok":true});
        match d.action.as_str() {
            "revoke-all" => {
                sqlx::query("UPDATE hs_devices SET revoked=1 WHERE subject=$1")
                    .bind(&s.subject)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("UPDATE hs_grants SET epoch=epoch+1 WHERE subject=$1")
                    .bind(&s.subject)
                    .execute(&mut *tx)
                    .await?;
                self.audit(&mut tx, &s.subject, "revoke-all", "").await?;
            }
            "revoke" => {
                let n=sqlx::query("UPDATE hs_devices SET revoked=1 WHERE subject=$1 AND username=$2 AND revoked=0")
                    .bind(&s.subject).bind(name).execute(&mut *tx).await?.rows_affected();
                ensure!(n == 1, "unknown device");
                self.audit(&mut tx, &s.subject, "revoke", name).await?;
            }
            "create" | "rotate" => {
                let username = if d.action == "create" {
                    format!("dev-{}", Uuid::new_v4())
                } else {
                    name.to_owned()
                };
                let secret = random();
                let stamp = verifier(&self.key, &username, &secret);
                let expires = now() + self.ttl;
                if d.action == "rotate" {
                    let n=sqlx::query("UPDATE hs_devices SET verifier=$1,expires=$2 WHERE username=$3 AND subject=$4 AND revoked=0 AND expires>$5")
                        .bind(&stamp).bind(expires).bind(&username).bind(&s.subject).bind(now()).execute(&mut *tx).await?.rows_affected();
                    ensure!(n == 1, "unknown device");
                } else {
                    let scope = d.scope.as_deref().unwrap_or("read");
                    ensure!(matches!(scope, "read" | "write"), "invalid token scope");
                    let label = d.label.as_deref().unwrap_or("").trim();
                    ensure!(
                        !label.is_empty()
                            && label.len() <= 80
                            && !label.chars().any(char::is_control),
                        "invalid label"
                    );
                    let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM hs_devices WHERE subject=$1 AND revoked=0 AND expires>$2")
                        .bind(&s.subject).bind(now()).fetch_one(&mut *tx).await?;
                    ensure!(count < 10, "device quota exceeded");
                    self.lifecycle.make_room(&mut tx, &s.subject).await?;
                    sqlx::query("INSERT INTO hs_devices(username,subject,label,verifier,expires) VALUES($1,$2,$3,$4,$5)")
                        .bind(&username).bind(&s.subject).bind(label).bind(&stamp).bind(expires).execute(&mut *tx).await?;
                    if scope == "write" {
                        let n = sqlx::query(
                            "INSERT INTO hs_write_tokens(username)
                             SELECT $1 FROM hs_publishers WHERE subject=$2",
                        )
                        .bind(&username)
                        .bind(&s.subject)
                        .execute(&mut *tx)
                        .await?
                        .rows_affected();
                        ensure!(n == 1, "publisher role required");
                        self.audit(&mut tx, &s.subject, "issue-write", &username)
                            .await?;
                    }
                }
                self.audit(&mut tx, &s.subject, &d.action, &username)
                    .await?;
                result = json!({"username":username,"token":secret,"expires":expires,"endpoint":self.endpoint});
            }
            _ => anyhow::bail!("invalid action"),
        }
        tx.commit().await?;
        Ok(result)
    }
}
#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    after: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleChange {
    id: i64,
    role: String,
}
impl Portal {
    async fn users(&self, after: i64) -> Result<Value> {
        let rows = sqlx::query(
            "SELECT g.id,g.subject,
             CASE WHEN p.subject IS NULL THEN 'reader' ELSE 'publisher' END AS role
             FROM hs_grants g LEFT JOIN hs_publishers p ON p.subject=g.subject
             WHERE g.active=1 AND g.id>$1 ORDER BY g.id LIMIT 51",
        )
        .bind(after)
        .fetch_all(&self.db.pool)
        .await?;
        let mut users = vec![];
        let mut cursor = None;
        for (index, r) in rows.iter().take(50).enumerate() {
            let id = r.try_get::<i64, _>("id")?;
            if let Some(sub) = self.id.subject_id(&r.try_get::<String, _>("subject")?) {
                users.push(json!({
                    "id":id,"subject":sub,"admin":self.admins.contains(&sub),
                    "role":r.try_get::<String,_>("role")?
                }));
            }
            if rows.len() > 50 && index == 49 {
                cursor = Some(id);
                break;
            }
        }
        Ok(json!({"users":users,"next":cursor}))
    }
    /// Change publishing rights and revoke outstanding write tokens on demotion.
    async fn set_role(&self, s: &Session, change: RoleChange) -> Result<()> {
        ensure!(self.admin(s), "admin required");
        ensure!(matches!(change.role.as_str(), "reader" | "publisher"));
        ensure!(self.check(&s.subject, false).await? == s.epoch);
        let mut tx = self.db.pool.begin().await?;
        // Lock in a stable order even when two admins update each other.
        let lock = if self.db.pg {
            "SELECT id FROM hs_grants WHERE subject=$1 OR id=$2 ORDER BY id FOR UPDATE"
        } else {
            "UPDATE hs_grants SET checked=checked WHERE subject=$1 OR id=$2"
        };
        sqlx::query(lock)
            .bind(&s.subject)
            .bind(change.id)
            .execute(&mut *tx)
            .await?;
        let target: String = sqlx::query_scalar(
            "SELECT subject FROM hs_grants WHERE id=$1 AND active=1 AND EXISTS
             (SELECT 1 FROM hs_grants WHERE subject=$2 AND epoch=$3 AND active=1 AND checked>=$4)",
        )
        .bind(change.id)
        .bind(&s.subject)
        .bind(s.epoch)
        .bind(now() - self.age)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(self.id.subject_id(&target).is_some(), "unknown user");
        let action = if change.role == "publisher" {
            sqlx::query("INSERT INTO hs_publishers(subject) VALUES($1) ON CONFLICT DO NOTHING")
                .bind(&target)
                .execute(&mut *tx)
                .await?;
            "grant-publisher"
        } else {
            sqlx::query("DELETE FROM hs_publishers WHERE subject=$1")
                .bind(&target)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE hs_devices SET revoked=1 WHERE subject=$1 AND revoked=0
                 AND username IN (SELECT username FROM hs_write_tokens)",
            )
            .bind(&target)
            .execute(&mut *tx)
            .await?;
            "remove-publisher"
        };
        self.audit(&mut tx, &s.subject, action, &target).await?;
        tx.commit().await?;
        Ok(())
    }
    /// Cache a shared snapshot for 60 seconds to avoid repeated DISTINCT scans.
    async fn hash_stats(&self) -> Result<Value> {
        let mut cache = self.stats.lock().await;
        if let Some((at, value)) = cache.as_ref() {
            if at.elapsed() < Duration::from_secs(60) {
                return Ok(value.clone());
            }
        }
        let row = sqlx::query("SELECT mappings,unihashes,outputs,methods FROM hs_hash_stats")
            .fetch_one(&self.db.pool)
            .await?;
        let value = json!({
            "mappings":row.try_get::<i64,_>("mappings")?,
            "unihashes":row.try_get::<i64,_>("unihashes")?,
            "outputs":row.try_get::<i64,_>("outputs")?,
            "methods":row.try_get::<i64,_>("methods")?,
            "asOf":now()
        });
        *cache = Some((std::time::Instant::now(), value.clone()));
        Ok(value)
    }
}
async fn users(
    State(p): State<Shared>,
    h: HeaderMap,
    Query(page): Query<Page>,
) -> Result<Json<Value>, StatusCode> {
    let s = p
        .session(&h, false)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if !p.admin(&s) {
        return Err(StatusCode::FORBIDDEN);
    }
    p.users(page.after)
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}
async fn set_role(
    State(p): State<Shared>,
    h: HeaderMap,
    Json(change): Json<RoleChange>,
) -> Result<Json<Value>, StatusCode> {
    let s = p
        .session(&h, true)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    p.set_role(&s, change)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(json!({"ok":true})))
}
async fn stats(State(p): State<Shared>, h: HeaderMap) -> Result<Json<Value>, StatusCode> {
    let s = p
        .session(&h, false)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if p.private_stats && !p.admin(&s) {
        return Err(StatusCode::FORBIDDEN);
    }
    p.hash_stats()
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}
fn cookie<'a>(h: &'a HeaderMap, key: &str) -> Option<&'a str> {
    h.get("cookie")?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|v| v.trim().split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}
fn set_cookie(key: &str, value: &str, seconds: i64) -> String {
    format!("{key}={value}; Path=/; Max-Age={seconds}; HttpOnly; Secure; SameSite=Lax")
}
/// Keep a separate short rate window even when callbacks consume their state.
/// Only a peer with no outstanding login may use the final reserve.
#[derive(Default)]
struct Logins {
    pending: HashMap<String, (IpAddr, Challenge)>,
    starts: HashMap<IpAddr, (i64, usize)>,
}
impl Logins {
    fn admit(&mut self, peer: IpAddr, at: i64) -> bool {
        self.pending.retain(|_, (_, c)| c.expires > at);
        self.starts.retain(|_, (start, _)| at < *start + 30);
        let count = self.pending.values().filter(|(ip, _)| *ip == peer).count();
        if self.pending.len() >= 4096
            || (self.pending.len() >= 3584 && count > 0)
            || count >= 32
            || (self.starts.len() >= 8192 && !self.starts.contains_key(&peer))
        {
            return false;
        }
        let (_, used) = self.starts.entry(peer).or_insert((at, 0));
        if *used >= 32 {
            return false;
        }
        *used += 1;
        true
    }
}

async fn login(
    State(p): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Result<Response, StatusCode> {
    let peer = p
        .trusted_proxies
        .client(addr.ip(), &h)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut logins = p.challenges.lock().unwrap();
    if !logins.admit(crate::limits::source(peer), now()) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let (challenge, url) =
        p.id.begin()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let id = random();
    logins
        .pending
        .insert(id.clone(), (crate::limits::source(peer), challenge));
    Ok((
        [("set-cookie", set_cookie("__Host-hs-login", &id, 300))],
        Redirect::to(&url),
    )
        .into_response())
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: String,
}
async fn callback(
    State(p): State<Shared>,
    h: HeaderMap,
    Query(q): Query<Callback>,
) -> Result<Response, StatusCode> {
    let deny = StatusCode::FORBIDDEN;
    let key = cookie(&h, "__Host-hs-login").ok_or(deny)?;
    let c = {
        let mut logins = p.challenges.lock().unwrap();
        let (_, c) = logins.pending.get(key).ok_or(deny)?;
        if c.expires <= now() || !eq(&c.state, &q.state) {
            return Err(deny);
        }
        // Compare and consume under one lock, before exchanging the code.
        logins.pending.remove(key).ok_or(deny)?.1
    };
    let subject = p.id.exchange(&c, &q.code).await.map_err(|_| deny)?;
    let epoch = p.check(&subject, true).await.map_err(|_| deny)?;
    let id = random();
    let mut sessions = p.sessions.lock().unwrap();
    sessions.retain(|_, s| s.expires > now());
    if sessions.len() >= 16384 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if let Some(old) = cookie(&h, "__Host-hs") {
        sessions.remove(old);
    }
    sessions.insert(
        id.clone(),
        Session {
            subject,
            epoch,
            csrf: random(),
            expires: now() + 900,
        },
    );
    Ok((
        axum::response::AppendHeaders([
            ("set-cookie", set_cookie("__Host-hs", &id, 900)),
            ("set-cookie", set_cookie("__Host-hs-login", "", 0)),
        ]),
        Redirect::to("/"),
    )
        .into_response())
}
async fn list(State(p): State<Shared>, h: HeaderMap) -> Result<Json<Value>, StatusCode> {
    let session = p
        .session(&h, false)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    p.devices(&session)
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    action: String,
    username: Option<String>,
    label: Option<String>,
    scope: Option<String>,
}
async fn change(
    State(p): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Action>,
) -> Result<Json<Value>, StatusCode> {
    let session = p
        .session(&h, true)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    p.change(&session, d)
        .await
        .map(Json)
        .map_err(|_| StatusCode::FORBIDDEN)
}
fn valid_csrf(h: &HeaderMap, session: &Session) -> bool {
    h.get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| eq(v, &session.csrf))
}
async fn logout(State(p): State<Shared>, h: HeaderMap) -> Result<Response, StatusCode> {
    let id = cookie(&h, "__Host-hs").ok_or(StatusCode::UNAUTHORIZED)?;
    let mut sessions = p.sessions.lock().unwrap();
    if sessions.get(id).is_some_and(|s| valid_csrf(&h, s)) {
        sessions.remove(id);
        return Ok((
            [("set-cookie", set_cookie("__Host-hs", "", 0))],
            StatusCode::NO_CONTENT,
        )
            .into_response());
    }
    Err(StatusCode::FORBIDDEN)
}

// Keep the API and stored timestamps in seconds. Accept the old environment
// variable for standalone deployments which have not switched to days yet.
fn token_ttl_seconds(days: Option<&str>, legacy: Option<&str>) -> Result<i64> {
    let seconds = match (days, legacy) {
        (Some(value), _) => {
            let days = value.parse::<u32>().context("invalid HS_TOKEN_TTL_DAYS")?;
            i64::from(days) * 86_400
        }
        (None, Some(value)) => i64::from(value.parse::<u32>().context("invalid HS_TOKEN_TTL")?),
        (None, None) => 90 * 86_400,
    };
    ensure!(seconds > 0, "token lifetime must be positive");
    Ok(seconds)
}

fn validate_endpoint(endpoint: &str) -> Result<()> {
    let url = url::Url::parse(endpoint)?;
    ensure!(
        url.scheme() == "wss"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && !endpoint.chars().any(char::is_whitespace),
        "expected WSS endpoint"
    );
    Ok(())
}

fn sync_period(value: Option<&str>, age: i64) -> Result<Duration> {
    let period = value.unwrap_or("60").parse::<i64>()?;
    ensure!(period > 0 && period < age, "invalid sync period");
    Ok(Duration::from_secs(period as u64))
}

/// Start the portal HTTP service and periodically reconcile access grants.
pub async fn serve(
    db: Db,
    addr: &str,
    age: i64,
    private_stats: bool,
    trusted_proxies: crate::proxy::Proxies,
) -> Result<()> {
    let endpoint = setting("HS_BITBAKE_ENDPOINT")?;
    validate_endpoint(&endpoint)?;
    let ttl = token_ttl_seconds(
        std::env::var("HS_TOKEN_TTL_DAYS").ok().as_deref(),
        std::env::var("HS_TOKEN_TTL").ok().as_deref(),
    )?;
    let period = sync_period(std::env::var("HS_SYNC_PERIOD").ok().as_deref(), age)?;
    let p = Arc::new(Portal {
        db,
        id: Identity::new().await?,
        endpoint,
        key: crate::device_key()?,
        age,
        ttl,
        lifecycle: Lifecycle::load()?,
        admins: serde_json::from_str(
            &std::env::var("HS_ADMIN_SUBJECTS").unwrap_or_else(|_| "[]".into()),
        )
        .context("HS_ADMIN_SUBJECTS must be a JSON array of OIDC subjects")?,
        stats: tokio::sync::Mutex::default(),
        private_stats,
        trusted_proxies,
        challenges: Mutex::default(),
        sessions: Mutex::default(),
    });
    let worker = p.clone();
    tokio::spawn(async move {
        loop {
            if worker.reconcile().await.is_err() {
                eprintln!("directory reconciliation unavailable");
            }
            tokio::time::sleep(period).await;
        }
    });
    let server = transport::Server::new(p, transport::Limits::load()?);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("{}", listener.local_addr()?);
    server.serve(listener).await
}

fn routes(p: Shared, max_body: usize) -> Router {
    Router::new().route("/",get(||async{Html(include_str!("../web/index.html"))}))
        .route("/app.js",get(||async{([("content-type","text/javascript")],include_str!("../web/app.js"))}))
        .route("/main.css",get(||async{([("content-type","text/css")],include_str!("../web/main.css"))}))
        .route("/login",get(login)).route("/callback",get(callback))
        .route("/api/devices",get(list).post(change)).route("/logout",post(logout))
        .route("/api/admin/users",get(users).post(set_role))
        .route("/api/stats",get(stats))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::map_response(|mut r:Response|async move{
            for (k,v) in [("cache-control","no-store"),("referrer-policy","no-referrer"),("x-content-type-options","nosniff"),
                ("content-security-policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")]{
                r.headers_mut().insert(k,v.parse().unwrap());
            }
            r
        })).with_state(p)
}

#[cfg(test)]
mod tests;
