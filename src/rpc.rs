// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Dispatch OEHASHEQUIV requests and preserve the order of streaming replies.
//!
//! The stream handler sends only misses to the upstream. A bounded worker
//! fetches full records asynchronously. A drain reports any failures since
//! the previous drain.

use crate::{auth::User, field, sqlx, valid, App, Wire};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};

/// Online request timings with sample standard deviation.
#[derive(Default)]
pub struct Stats {
    n: u64,
    total: f64,
    max: f64,
    mean: f64,
    m2: f64,
}
impl Stats {
    fn record(&mut self, x: f64) {
        self.n += 1;
        self.total += x;
        self.max = self.max.max(x);
        let delta = x - self.mean;
        self.mean += delta / self.n as f64;
        self.m2 += delta * (x - self.mean);
    }
    fn snapshot(&self) -> Value {
        let sd = if self.n < 2 {
            0.
        } else {
            (self.m2 / (self.n - 1) as f64).sqrt()
        };
        json!({"requests":{"num":self.n,"total_time":self.total,"average":self.mean,"max_time":self.max,"stdev":sd}})
    }
}
fn measure(app: &App, start: Instant) {
    app.stats
        .lock()
        .unwrap()
        .record(start.elapsed().as_secs_f64());
    app.requests.fetch_add(1, Ordering::Relaxed);
}
fn row(m: &str, t: &str, u: &str) -> Value {
    json!({"method":m,"taskhash":t,"unihash":u})
}
async fn upstream(app: &App, op: &str, d: &Value) -> Result<Value> {
    timeout(Duration::from_secs(15), async {
        let mut remote = Wire::connect(&app.opt).await?;
        remote.write(&json!({(op):d})).await?;
        let v = remote.read().await?;
        ensure!(v.get("invoke-error").is_none(), "upstream denied query");
        Ok(v)
    })
    .await?
}

// Limit the queued + executing work attributable to any one identity.
const BACKFILLS_PER_ACCOUNT: usize = 512;
const BACKFILLS_GLOBAL: usize = 4096;

#[derive(Default)]
pub struct Backfills {
    keys: HashSet<(String, String)>,
    accounts: HashMap<String, usize>,
}

// Keep admission until the work is completed or discarded, including send errors.
pub struct BackfillTicket {
    state: Arc<Mutex<Backfills>>,
    key: (String, String),
    account: String,
}
impl Drop for BackfillTicket {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        state.keys.remove(&self.key);
        if let Some(n) = state.accounts.get_mut(&self.account) {
            *n -= 1;
            if *n == 0 {
                state.accounts.remove(&self.account);
            }
        }
    }
}
fn admit_backfill(
    state: &Arc<Mutex<Backfills>>,
    account: &str,
    key: (String, String),
) -> Result<Option<BackfillTicket>> {
    let mut pending = state.lock().unwrap();
    if pending.keys.contains(&key) {
        return Ok(None);
    }
    ensure!(
        pending.keys.len() < BACKFILLS_GLOBAL,
        "upstream backfill busy"
    );
    ensure!(
        pending.accounts.get(account).copied().unwrap_or(0) < BACKFILLS_PER_ACCOUNT,
        "account backfill limit reached"
    );
    pending.keys.insert(key.clone());
    *pending.accounts.entry(account.to_owned()).or_default() += 1;
    Ok(Some(BackfillTicket {
        state: state.clone(),
        key,
        account: account.to_owned(),
    }))
}

fn enqueue_backfill(app: &App, user: &User, data: Value) -> Result<()> {
    let key = (
        field(&data, "method")?.to_owned(),
        field(&data, "taskhash")?.to_owned(),
    );
    let account = user.account().unwrap_or_else(|| "anonymous".into());
    if let Some(ticket) = admit_backfill(&app.backfills, &account, key)? {
        app.queue
            .try_send(Work::Fetch(data, ticket))
            .map_err(|_| anyhow::anyhow!("upstream backfill busy"))?;
    }
    Ok(())
}

/// Ordered work items for asynchronous upstream caching.
pub enum Work {
    Fetch(Value, BackfillTicket),
    Drain(oneshot::Sender<bool>),
}
/// Fetch full records and signal waiting clients when earlier requests have drained.
pub async fn backfill(app: std::sync::Weak<App>, mut rx: mpsc::Receiver<Work>) {
    let mut success = true;
    while let Some(work) = rx.recv().await {
        let Some(app) = app.upgrade() else { break };
        match work {
            Work::Drain(done) => {
                let _ = done.send(success);
                success = true;
            }
            Work::Fetch(v, _ticket) => {
                let result: Result<()> = async {
                    let m = field(&v, "method")?;
                    let t = field(&v, "taskhash")?;
                    if !app.db.full(m, t, false, true).await?.is_null() {
                        return Ok(());
                    }
                    let mut q = v.clone();
                    q["all"] = json!(true);
                    let full = upstream(&app, "get", &q).await?;
                    let entry = if full.is_null() { &v } else { &full };
                    app.db.record(entry, None, None, true).await?;
                    Ok(())
                }
                .await;
                if result.is_err() {
                    success = false;
                    app.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}
async fn lookup(app: &App, user: &User, op: &str, d: &Value) -> Result<Value> {
    let m = field(d, "method")?;
    let t = field(d, "taskhash")?;
    let result = if op == "get-outhash" {
        app.db
            .full(m, field(d, "outhash")?, true, d["with_unihash"] != false)
            .await?
    } else if d["all"] == true {
        app.db.full(m, t, false, true).await?
    } else {
        app.db
            .get(m, t)
            .await?
            .map(|u| row(m, t, &u))
            .unwrap_or_default()
    };
    if !result.is_null() || app.opt.upstream.is_none() {
        return Ok(result);
    }
    let value = upstream(app, op, d).await?;
    if user.managed {
        user.check(app).await?;
    }
    if !value.is_null() && value["unihash"].is_string() {
        app.db.record(&value, None, None, true).await?;
    }
    Ok(value)
}
async fn dispatch(app: &App, user: &mut User, op: &str, d: &Value) -> Result<Value> {
    let db = &app.db;
    match op {
        "ping" => return Ok(json!({"alive":true})),
        "auth" => return user.authenticate(app, d).await,
        "get-user" | "get-all-users" | "become-user" | "refresh-token" | "set-user-perms"
        | "new-user" | "delete-user" => return user.admin(app, op, d).await,
        "get" | "get-outhash" | "report" | "report-equiv" | "get-stats" | "backfill-wait" => {
            user.require(app, "@read")?
        }
        _ => user.require(app, "@db-admin")?,
    }
    match op {
        "get" | "get-outhash" => lookup(app, user, op, d).await,
        "report" | "report-equiv" => {
            let proposed = valid(d)?;
            let (m, t) = (field(d, "method")?, field(d, "taskhash")?);
            let u = if op == "report-equiv" {
                user.require(app, "@report")?;
                db.record(
                    &row(m, t, proposed),
                    Some((user, app.opt.max_staleness)),
                    None,
                    false,
                )
                .await?
            } else {
                let o = field(d, "outhash")?;
                db.check_report(d, user.name.as_deref())?;
                if app.opt.read_only || !user.can(app, "@report") {
                    lookup(
                        app,
                        user,
                        "get-outhash",
                        &json!({"method":m,"taskhash":t,"outhash":o}),
                    )
                    .await?["unihash"]
                        .as_str()
                        .unwrap_or(proposed)
                        .to_owned()
                } else {
                    let prior = if app.opt.upstream.is_some()
                        && db.full(m, o, true, true).await?.is_null()
                    {
                        upstream(
                            app,
                            "get-outhash",
                            &json!({"method":m,"taskhash":t,"outhash":o}),
                        )
                        .await?
                    } else {
                        Value::Null
                    };
                    if !prior.is_null() {
                        valid(&prior)?;
                    }
                    db.record(
                        d,
                        Some((user, app.opt.max_staleness)),
                        prior["unihash"].as_str(),
                        false,
                    )
                    .await?
                }
            };
            Ok(row(m, t, &u))
        }
        "get-stats" | "reset-stats" => {
            if app.opt.private_stats {
                user.require(app, "@db-admin")?;
            }
            let mut stats = app.stats.lock().unwrap();
            let result = stats.snapshot();
            if op == "reset-stats" {
                *stats = Stats::default();
            }
            Ok(result)
        }
        "backfill-wait" => {
            let tasks = app.queue.max_capacity() - app.queue.capacity();
            let (tx, rx) = oneshot::channel();
            app.queue.send(Work::Drain(tx)).await?;
            ensure!(rx.await?, "upstream backfill failed");
            Ok(json!({"tasks":tasks}))
        }
        _ => db.maintenance(op, d).await,
    }
}
fn split(line: &str) -> Result<(&str, &str)> {
    let mut fields = line.split_whitespace();
    let m = fields.next().context("missing method")?;
    let t = fields.next().context("missing taskhash")?;
    ensure!(fields.next().is_none(), "invalid query");
    Ok((m, t))
}
// Canonicalize the protocol item before local lookup or crossing a transport
// boundary. A WebSocket message is not necessarily a single native line.
fn stream_item(op: &str, line: &str) -> Result<String> {
    ensure!(!line.contains(['\r', '\n']), "invalid stream delimiter");
    match op {
        "exists-stream" => {
            // Lookups may use short or legacy hashes. Publishing still
            // requires SHA-256; hexadecimal lookup keys cannot inject frames.
            ensure!(
                !line.is_empty() && line.len() <= 64 && line.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid unihash query"
            );
            Ok(line.to_owned())
        }
        "get-stream" => {
            let (m, t) = split(line)?;
            ensure!(
                !m.chars().any(char::is_control) && !t.chars().any(char::is_control),
                "invalid stream item"
            );
            Ok(format!("{m} {t}"))
        }
        _ => Ok(line.to_owned()),
    }
}
async fn stream(app: &App, user: &User, w: &mut Wire, op: &str) -> Result<()> {
    user.require(
        app,
        if op == "gc-mark-stream" {
            "@db-admin"
        } else {
            "@read"
        },
    )?;
    w.write(&json!("ok")).await?;
    let remote = op != "gc-mark-stream" && app.opt.upstream.is_some();
    loop {
        let mut batch = vec![];
        let mut end = false;
        let mut line = timeout(Duration::from_secs(1800), w.recv()).await??;
        let start = Instant::now();
        loop {
            if line == "END" || line.is_empty() {
                end = true;
                break;
            }
            ensure!(line.len() <= 65536, "query too large");
            batch.push(stream_item(op, &line)?);
            if !remote || batch.len() >= 128 {
                break;
            }
            match timeout(Duration::from_millis(1), w.recv()).await {
                Err(_) => break,
                Ok(v) => line = v?,
            }
        }
        user.check(app).await?;
        let mut results = vec![];
        for s in &batch {
            results.push(match op {
                "gc-mark-stream" => Some(
                    app.db
                        .maintenance("gc-mark", &serde_json::from_str(s)?)
                        .await?
                        .to_string(),
                ),
                "exists-stream" => app.db.exists(s).await?.then(|| "true".to_string()),
                _ => {
                    let (m, t) = split(s)?;
                    app.db.get(m, t).await?
                }
            });
        }
        if remote && results.iter().any(Option::is_none) {
            timeout(Duration::from_secs(30), async {
                let mut up = Wire::connect(&app.opt).await?;
                up.write(&json!({(op):null})).await?;
                ensure!(up.read().await? == "ok", "upstream refused stream");
                // Send each normalized miss once; restore one reply per input
                // in its original order, even when callers repeat a key.
                let mut positions: HashMap<&str, usize> = HashMap::new();
                let mut misses: Vec<(&str, Vec<usize>)> = Vec::new();
                for (i, (s, r)) in batch.iter().zip(&results).enumerate() {
                    if r.is_none() {
                        if let Some(&group) = positions.get(s.as_str()) {
                            misses[group].1.push(i);
                        } else {
                            positions.insert(s.as_str(), misses.len());
                            misses.push((s.as_str(), vec![i]));
                            up.send(s).await?;
                        }
                    }
                }
                up.send("END").await?;
                for (s, indices) in misses {
                    let value = up.recv().await?;
                    if op == "get-stream" && !value.is_empty() {
                        let (m, t) = split(s)?;
                        let data = row(m, t, &value);
                        valid(&data)?;
                        enqueue_backfill(app, user, data)?;
                    }
                    if op == "exists-stream" {
                        ensure!(
                            matches!(value.as_str(), "true" | "false"),
                            "invalid upstream exists reply"
                        );
                    }
                    for i in indices {
                        results[i] = Some(value.clone());
                    }
                }
                ensure!(up.recv().await? == "ok", "upstream stream failed");
                Ok::<(), anyhow::Error>(())
            })
            .await??;
        }
        if user.managed {
            user.check(app).await?;
        }
        for r in results {
            let miss = if op == "exists-stream" { "false" } else { "" };
            w.send(r.as_deref().unwrap_or(miss)).await?;
            measure(app, start);
        }
        w.finish(false);
        if end {
            return w.send("ok").await;
        }
    }
}
async fn watch(app: &App, user: &User) -> Result<()> {
    if !user.managed {
        std::future::pending::<()>().await;
    }
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        user.check(app).await?;
    }
}
/// Serve one authenticated or anonymous connection after the protocol greeting.
pub async fn run(
    app: &App,
    w: &mut Wire,
    mut pending: Option<crate::limits::Pending>,
) -> Result<()> {
    let mut user = User::default();
    loop {
        let work = request(app, w, &mut user);
        if let Some(ticket) = &pending {
            tokio::time::timeout_at(ticket.deadline, work).await??;
            if user.name.is_some() {
                pending = None;
            }
        } else {
            work.await?;
        }
        w.finish(pending.is_none());
    }
}

async fn request(app: &App, w: &mut Wire, user: &mut User) -> Result<()> {
    let msg = tokio::select! {
        r=watch(app,user)=>return r,
        r=timeout(Duration::from_secs(1800),w.read())=>r??
    };
    let obj = msg.as_object().context("request must be an object")?;
    ensure!(obj.len() == 1, "invalid request");
    let (op, d) = obj.iter().next().unwrap();
    match op.as_str() {
        "ping"
        | "auth"
        | "get"
        | "get-outhash"
        | "get-stream"
        | "exists-stream"
        | "get-stats"
        | "get-db-usage"
        | "get-db-query-columns"
        | "report"
        | "get-user"
        | "get-all-users"
        | "become-user" => {}
        "report-equiv" if !app.opt.read_only && (!user.managed || user.can(app, "@report")) => {}
        "reset-stats" | "backfill-wait" | "remove" | "gc-mark" | "gc-mark-stream" | "gc-sweep"
        | "gc-status" | "clean-unused" | "refresh-token" | "set-user-perms" | "new-user"
        | "delete-user"
            if !app.opt.read_only && !user.managed => {}
        _ => anyhow::bail!("unrecognized command"),
    }
    // Retain the identity that started this request across asynchronous
    // dispatch, even if an authentication RPC changes the connection user.
    let original = user.managed.then(|| user.clone());
    let work = execute(app, w, user, op, d, original.as_ref());
    if let Some(u) = &original {
        tokio::select! {
            biased;
            r = watch(app, u) => r,
            result = work => result,
        }
    } else {
        work.await
    }
}

async fn execute(
    app: &App,
    w: &mut Wire,
    user: &mut User,
    op: &str,
    d: &Value,
    original: Option<&User>,
) -> Result<()> {
    // Reserve before loading output metadata. Hold through the entire write
    // (including chunked replies) so clients cannot queue materialized records.
    let full = match op {
        "get" => d["all"] == true || app.opt.upstream.is_some(),
        "report" => app.opt.read_only || !user.can(app, "@report") || app.opt.upstream.is_some(),
        "get-outhash" | "get-all-users" => true,
        _ => false,
    };
    let _reply = if full {
        Some(
            timeout(Duration::from_secs(30), async {
                let local = w.reply_slot().await?;
                let global = app
                    .full_replies
                    .acquire_many(crate::wire::REPLY_RESERVATION)
                    .await?;
                Ok::<_, anyhow::Error>((local, global))
            })
            .await??,
        )
    } else {
        None
    };
    let start = Instant::now();
    let res = if op.ends_with("-stream") {
        stream(app, user, w, op).await.map(|_| None)
    } else {
        user.check(app).await?;
        let r = dispatch(app, user, op, d).await;
        if op == "auth" {
            // Keep the operation count without publishing login timings.
            app.stats.lock().unwrap().record(0.0);
            app.requests.fetch_add(1, Ordering::Relaxed);
        } else {
            measure(app, start);
        }
        r.map(Some)
    };
    // Check once more even for requests shorter than the polling interval.
    // The outer watcher also covers blocked writes and error replies.
    if let Some(u) = original {
        u.check(app).await?;
    }
    if user.managed && matches!(op, "auth" | "become-user") {
        user.check(app).await?;
    }
    match res {
        Ok(Some(v)) => {
            if matches!(op, "auth" | "become-user") {
                w.assign(&app.accounts, user.account().context("missing account")?)?;
            }
            timeout(Duration::from_secs(30), w.write(&v)).await??;
        }
        Ok(None) => (),
        Err(e) => {
            app.errors.fetch_add(1, Ordering::Relaxed);
            if op.ends_with("-stream") && !e.to_string().contains("not allowed") {
                return Err(e);
            }
            let message = if e.is::<sqlx::Error>() {
                "storage error".into()
            } else {
                e.to_string()
            };
            w.write(&json!({"invoke-error":{"message":message}}))
                .await?;
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod security_regressions {
    use super::*;

    #[test]
    fn stream_items_cannot_cross_line_boundaries() -> Result<()> {
        let hash = "a".repeat(64);
        assert_eq!(stream_item("exists-stream", &hash)?, hash);
        for short in ["a".repeat(40), "b".repeat(30)] {
            assert_eq!(stream_item("exists-stream", &short)?, short);
        }
        assert!(stream_item("exists-stream", &"a".repeat(65)).is_err());
        assert_eq!(stream_item("get-stream", "method   task")?, "method task");
        for item in ["x\ny", "x\ry", "END\n", "{\"chunk-stream\":null}", ""] {
            assert!(stream_item("exists-stream", item).is_err());
        }
        assert!(stream_item("get-stream", "method\ntask").is_err());
        assert!(stream_item("get-stream", "method task extra").is_err());
        Ok(())
    }

    #[test]
    fn single_flight_and_per_account_admission_release() -> Result<()> {
        let state = Arc::new(Mutex::new(Backfills::default()));
        let key = ("method".to_owned(), "task".to_owned());
        let first = admit_backfill(&state, "alice", key.clone())?.unwrap();
        assert!(admit_backfill(&state, "bob", key.clone())?.is_none());
        let mut tickets = vec![];
        for i in 1..BACKFILLS_PER_ACCOUNT {
            tickets
                .push(admit_backfill(&state, "alice", ("method".into(), i.to_string()))?.unwrap());
        }
        assert!(admit_backfill(&state, "alice", ("method".into(), "extra".into())).is_err());
        assert!(admit_backfill(&state, "bob", ("method".into(), "extra".into()))?.is_some());
        drop(first);
        assert!(admit_backfill(&state, "alice", key)?.is_some());
        drop(tickets);
        assert!(state.lock().unwrap().keys.is_empty());
        Ok(())
    }
}
