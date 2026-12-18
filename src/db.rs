// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Persistent hash mappings, output metadata and maintenance operations.
//!
//! SQLite uses a single connection. PostgreSQL coordinates multiple writers
//! with transaction locks. A task mapping belongs to a method, while the
//! existence check searches across methods.

mod quota;
use crate::{field, valid};
use anyhow::{ensure, Result};
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::{any::AnyPoolOptions, Any, AnyPool, AssertSqlSafe, Row, Transaction};
use std::time::Duration;

/// Columns accepted for filtering task mappings.
pub const U: &[&str] = &["method", "taskhash", "unihash", "gc_mark"];
const O: &[&str] = &[
    "method",
    "taskhash",
    "outhash",
    "owner",
    "PN",
    "PV",
    "PR",
    "task",
    "outhash_siginfo",
];

/// Shared SQLx pool and backend selection for one database.
#[derive(Clone)]
pub struct Db {
    pub pool: AnyPool,
    pub(crate) pg: bool,
    quota: quota::Quota,
}

/// Transaction shared by persistence and authorization checks.
pub type Tx<'a> = Transaction<'a, Any>;

impl Db {
    /// Connect to a SQLite path or PostgreSQL URL. Only writable connections may migrate.
    pub async fn open(path: &str, ro: bool, migrate: bool) -> Result<Self> {
        sqlx::any::install_default_drivers();
        let pg = path.starts_with("postgres");
        let mut url = if pg {
            path.replace("postgresql+asyncpg://", "postgresql://")
        } else {
            let filename = path
                .strip_prefix("sqlite+aiosqlite:///")
                .or_else(|| path.strip_prefix("sqlite://"))
                .unwrap_or(path);
            ensure!(
                !filename.contains('?') && !filename.contains('#'),
                "use a plain SQLite path"
            );
            if filename == ":memory:" {
                ensure!(!ro, "an in-memory database cannot be opened read-only");
                "sqlite::memory:".into()
            } else {
                format!("sqlite://{filename}?mode={}", if ro { "ro" } else { "rwc" })
            }
        };
        if pg {
            let mut parsed = url::Url::parse(&url)?;
            if let Ok(s) = std::env::var("HASHSERVER_DB_USERNAME") {
                parsed
                    .set_username(&s)
                    .map_err(|_| anyhow::anyhow!("invalid username"))?;
            }
            if let Ok(s) = std::env::var("HASHSERVER_DB_PASSWORD") {
                parsed
                    .set_password(Some(&s))
                    .map_err(|_| anyhow::anyhow!("invalid password"))?;
            }
            url = parsed.to_string();
        }
        let mut options = AnyPoolOptions::new();
        if url == "sqlite::memory:" {
            // Recycling the only connection would discard the entire database.
            options = options.idle_timeout(None).max_lifetime(None);
        }
        let pool = options
            .max_connections(if pg { 12 } else { 1 })
            .acquire_timeout(Duration::from_secs(4))
            .after_connect(move |conn, _| {
                Box::pin(async move {
                    if pg && ro {
                        sqlx::query("SET default_transaction_read_only = on")
                            .execute(&mut *conn)
                            .await?;
                    }
                    if !pg {
                        sqlx::query("PRAGMA busy_timeout=10000")
                            .execute(&mut *conn)
                            .await?;
                    }
                    Ok(())
                })
            })
            .connect(&url)
            .await?;
        let db = Self {
            pool,
            pg,
            quota: quota::Quota::load()?,
        };
        if !ro && migrate {
            db.migrate().await?;
        }
        Ok(db)
    }

    async fn migrate(&self) -> Result<()> {
        if !self.pg {
            sqlx::query("PRAGMA journal_mode=WAL")
                .execute(&self.pool)
                .await?;
        }
        let id = if self.pg {
            "BIGSERIAL PRIMARY KEY"
        } else {
            "INTEGER PRIMARY KEY AUTOINCREMENT"
        };
        let mut tx = self.pool.begin().await?;
        if self.pg {
            sqlx::query("SELECT pg_advisory_xact_lock(707110)")
                .execute(&mut *tx)
                .await?;
        }
        // Existing databases may already have revoked/deleted administrators.
        // Never reopen bootstrap on upgrade, even when the users table is empty.
        let users_table = if self.pg {
            "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name='users'"
        } else {
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
        };
        let existing = sqlx::query(users_table)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        for (table,fields) in [
            ("unihashes_v3","method TEXT NOT NULL, taskhash TEXT NOT NULL, unihash TEXT NOT NULL, gc_mark TEXT NOT NULL, UNIQUE(method,taskhash)"),
            ("outhashes_v2",r#"method TEXT NOT NULL, taskhash TEXT NOT NULL, outhash TEXT NOT NULL, created TIMESTAMP, owner TEXT, "PN" TEXT, "PV" TEXT, "PR" TEXT, task TEXT, outhash_siginfo TEXT, UNIQUE(method,taskhash,outhash)"#),
            ("users","username TEXT NOT NULL UNIQUE, token TEXT NOT NULL, permissions TEXT NOT NULL"),
            ("config","name TEXT NOT NULL UNIQUE, value TEXT"),
            ("hs_grants","subject TEXT NOT NULL UNIQUE, checked BIGINT NOT NULL, epoch BIGINT NOT NULL DEFAULT 1, active BIGINT NOT NULL DEFAULT 1"),
            ("hs_devices","username TEXT NOT NULL UNIQUE, subject TEXT NOT NULL, label TEXT NOT NULL, verifier TEXT NOT NULL, expires BIGINT NOT NULL, revoked BIGINT NOT NULL DEFAULT 0, last_used BIGINT NOT NULL DEFAULT 0"),
            ("hs_audit","subject TEXT NOT NULL, action TEXT NOT NULL, username TEXT NOT NULL, at_time BIGINT NOT NULL")
        ] {
            // All identifiers and column definitions above are static schema literals.
            sqlx::query(AssertSqlSafe(format!("CREATE TABLE IF NOT EXISTS {table} (id {id}, {fields})"))).execute(&mut *tx).await?;
        }
        for sql in [
            "CREATE TABLE IF NOT EXISTS hs_lifecycle (subject TEXT PRIMARY KEY REFERENCES hs_grants(subject), since BIGINT NOT NULL, changes BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS hs_audit_rollup (subject TEXT NOT NULL, action TEXT NOT NULL, events BIGINT NOT NULL, last_at BIGINT NOT NULL, PRIMARY KEY(subject,action))",
            "CREATE INDEX IF NOT EXISTS hs_audit_subject ON hs_audit(subject)",
            "CREATE TABLE IF NOT EXISTS hs_charges (kind TEXT NOT NULL, record_id BIGINT NOT NULL, principal TEXT NOT NULL, cost BIGINT NOT NULL, PRIMARY KEY(kind,record_id))",
            "CREATE TABLE IF NOT EXISTS hs_usage (principal TEXT PRIMARY KEY, cost BIGINT NOT NULL, records BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS hs_publishers (subject TEXT PRIMARY KEY REFERENCES hs_grants(subject))",
            "CREATE TABLE IF NOT EXISTS hs_write_tokens (username TEXT PRIMARY KEY REFERENCES hs_devices(username))",
            "CREATE INDEX IF NOT EXISTS unihash_lookup_v1 ON unihashes_v3(unihash)",
            "CREATE INDEX IF NOT EXISTS outhash_lookup_v3 ON outhashes_v2(method,outhash)",
            "CREATE INDEX IF NOT EXISTS hs_principal ON hs_devices(subject, revoked, expires)",
        ] {
            sqlx::query(sql).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO config(name,value) VALUES('hs-native-bootstrap',$1) ON CONFLICT(name) DO NOTHING")
            .bind(if existing { "consumed" } else { "pending" })
            .execute(&mut *tx).await?;
        let old = if self.pg {
            "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name='unihashes_v2'"
        } else {
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='unihashes_v2'"
        };
        if sqlx::query(old).fetch_optional(&mut *tx).await?.is_some() {
            ensure!(
                sqlx::query("SELECT 1 FROM unihashes_v3 LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?
                    .is_none(),
                "ambiguous hash schema"
            );
            sqlx::query("INSERT INTO unihashes_v3(method,taskhash,unihash,gc_mark) SELECT method,taskhash,unihash,'' FROM unihashes_v2 ORDER BY id").execute(&mut *tx).await?;
            sqlx::query("ALTER TABLE unihashes_v2 RENAME TO hs_v2_backup")
                .execute(&mut *tx)
                .await?;
        }
        // The portal can read aggregate counts without access to build metadata.
        let view = if self.pg {
            "CREATE OR REPLACE VIEW"
        } else {
            "CREATE VIEW IF NOT EXISTS"
        };
        // The view prefix is selected from two static dialect alternatives.
        sqlx::query(AssertSqlSafe(format!(
            "{view} hs_hash_stats AS SELECT COUNT(*) AS mappings, COUNT(DISTINCT unihash) AS unihashes,
             COUNT(DISTINCT method) AS methods, (SELECT COUNT(*) FROM outhashes_v2) AS outputs
             FROM unihashes_v3"
        )))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Return the unihash stored for a method and task hash.
    pub async fn get(&self, m: &str, t: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT unihash FROM unihashes_v3 WHERE method=$1 AND taskhash=$2")
                .bind(m)
                .bind(t)
                .fetch_optional(&self.pool)
                .await?,
        )
    }
    /// Check for a unihash across all methods.
    pub async fn exists(&self, u: &str) -> Result<bool> {
        Ok(
            sqlx::query("SELECT 1 FROM unihashes_v3 WHERE unihash=$1 LIMIT 1")
                .bind(u)
                .fetch_optional(&self.pool)
                .await?
                .is_some(),
        )
    }
    /// Return the oldest matching output or JSON null. `output` switches the key from
    /// taskhash to outhash. `joined` requires a live task mapping.
    pub async fn full(&self, m: &str, k: &str, output: bool, joined: bool) -> Result<Value> {
        let key = if output { "outhash" } else { "taskhash" };
        let (extra, join) = if joined {
            (
                ",u.unihash,u.gc_mark",
                " JOIN unihashes_v3 u ON o.method=u.method AND o.taskhash=u.taskhash",
            )
        } else {
            ("", "")
        };
        let sql = format!(
            r#"SELECT CAST(o.id AS BIGINT) AS id,o.method,o.taskhash,o.outhash,CAST(o.created AS TEXT) AS created,o.owner,o."PN",o."PV",o."PR",o.task,o.outhash_siginfo{extra} FROM outhashes_v2 o{join} WHERE o.method=$1 AND o.{key}=$2 ORDER BY o.created,o.id LIMIT 1"#
        );
        // The key, join and extra columns are selected exclusively from literals.
        let Some(r) = sqlx::query(AssertSqlSafe(sql))
            .bind(m)
            .bind(k)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(Value::Null);
        };
        let mut v = json!({"id":r.try_get::<i64,_>("id")?});
        for &col in O {
            v[col] = json!(r.try_get::<Option<String>, _>(col)?);
        }
        v["created"] = json!(r
            .try_get::<Option<String>, _>("created")?
            .map(|s| s.replacen(' ', "T", 1)));
        if joined {
            v["unihash"] = json!(r.try_get::<String, _>("unihash")?);
            if !self.pg {
                v["gc_mark"] = json!(r.try_get::<String, _>("gc_mark")?);
            }
        }
        Ok(v)
    }

    async fn lock(&self, tx: &mut Tx<'_>) -> Result<()> {
        // Coordinate maintenance with reports across independent writer pods.
        if self.pg {
            sqlx::query("SELECT pg_advisory_xact_lock(707111)")
                .execute(&mut **tx)
                .await?;
        } else {
            sqlx::query("UPDATE config SET value=value WHERE 0=1")
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }
    pub fn check_report(&self, d: &Value, owner: Option<&str>) -> Result<()> {
        self.quota.check(d, owner)?;
        Ok(())
    }

    /// Record a report and return the winning unihash. A local mapping takes
    /// precedence over an upstream fallback. Cached reports can preserve upstream
    /// timestamps. Named writes recheck the actor inside the transaction.
    pub async fn record(
        &self,
        d: &Value,
        actor: Option<(&crate::auth::User, i64)>,
        fallback: Option<&str>,
        cache: bool,
    ) -> Result<String> {
        let (m, t, proposed) = (field(d, "method")?, field(d, "taskhash")?, valid(d)?);
        let owner = actor.and_then(|(user, _)| user.name.as_deref());
        let sizes = self.quota.check(d, owner)?;
        let mut tx = self.pool.begin().await?;
        self.lock(&mut tx).await?;
        let principal = match actor {
            Some((user, age)) => user.check_write(&mut tx, self.pg, age).await?,
            None => "upstream".to_string(),
        };
        self.quota
            .preflight(&mut tx, &principal, d, cache, sizes)
            .await?;
        let mut output = None;
        let mut winner = fallback.unwrap_or(proposed).to_owned();
        let mut insert = true;
        if let Some(o) = d["outhash"].as_str() {
            let created = if cache {
                d["created"].as_str().map(str::to_owned)
            } else {
                None
            }
            .unwrap_or_else(|| Utc::now().to_rfc3339());
            let date = if self.pg {
                "CAST($4 AS TIMESTAMP)"
            } else {
                "$4"
            };
            let sql = format!(
                r#"INSERT INTO outhashes_v2(method,taskhash,outhash,created,owner,"PN","PV","PR",task,outhash_siginfo) VALUES($1,$2,$3,{date},$5,$6,$7,$8,$9,$10) ON CONFLICT(method,taskhash,outhash) DO NOTHING RETURNING CAST(id AS BIGINT)"#
            );
            // The only interpolation is the static dialect-specific date expression.
            let mut q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql))
                .bind(m)
                .bind(t)
                .bind(o)
                .bind(created)
                .bind(owner.or(d["owner"].as_str()));
            for col in &O[4..] {
                q = q.bind(d[*col].as_str());
            }
            output = q.fetch_optional(&mut *tx).await?;
            insert = output.is_some() || cache;
            if insert && !cache {
                if let Some(u)=sqlx::query_scalar::<_,String>("SELECT u.unihash FROM outhashes_v2 o JOIN unihashes_v3 u ON u.method=o.method AND u.taskhash=o.taskhash WHERE o.method=$1 AND o.outhash=$2 AND o.taskhash<>$3 ORDER BY o.created,o.id LIMIT 1")
                    .bind(m).bind(o).bind(t).fetch_optional(&mut *tx).await? {winner=u;}
            }
        }
        let mut mapping = None;
        if insert {
            mapping = sqlx::query_scalar::<_, i64>("INSERT INTO unihashes_v3(method,taskhash,unihash,gc_mark) VALUES($1,$2,$3,COALESCE((SELECT value FROM config WHERE name='gc-mark'),'')) ON CONFLICT(method,taskhash) DO NOTHING RETURNING CAST(id AS BIGINT)")
                .bind(m).bind(t).bind(&winner).fetch_optional(&mut *tx).await?;
        }
        self.quota
            .charge(&mut tx, &principal, mapping, output, sizes)
            .await?;
        let actual = sqlx::query_scalar::<_, String>(
            "SELECT unihash FROM unihashes_v3 WHERE method=$1 AND taskhash=$2",
        )
        .bind(m)
        .bind(t)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(actual.unwrap_or_else(|| proposed.to_owned()))
    }

    /// Dispatch database statistics, mark and sweep, removal and unused output cleanup.
    pub async fn maintenance(&self, op: &str, d: &Value) -> Result<Value> {
        if op == "get-db-query-columns" {
            let mut cols = U.iter().chain(O).copied().collect::<Vec<_>>();
            cols.sort();
            cols.dedup();
            return Ok(json!({"columns":cols}));
        }
        if op == "get-db-usage" {
            let mut usage = json!({});
            for table in ["config", "users", "unihashes_v3", "outhashes_v2"] {
                // Table names come exclusively from the fixed array above.
                let n: i64 =
                    sqlx::query_scalar(AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                        .fetch_one(&self.pool)
                        .await?;
                usage[table] = json!({"rows":n});
            }
            return Ok(json!({"usage":usage}));
        }
        let mut tx = self.pool.begin().await?;
        self.lock(&mut tx).await?;
        let current = sqlx::query_scalar::<_, Option<String>>(
            "SELECT value FROM config WHERE name='gc-mark'",
        )
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        let mut count = 0;
        match op {
            "gc-status" => {
                let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unihashes_v3")
                    .fetch_one(&mut *tx)
                    .await?;
                let keep: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM unihashes_v3 WHERE gc_mark=$1")
                        .bind(current.as_deref().unwrap_or(""))
                        .fetch_one(&mut *tx)
                        .await?;
                tx.commit().await?;
                return Ok(json!({"mark":current,"keep":keep,"remove":total-keep}));
            }
            "gc-sweep" => {
                let mark = field(d, "mark")?;
                ensure!(
                    !mark.is_empty() && current.as_deref() == Some(mark),
                    "'{}' is not the current mark. Refusing to sweep",
                    mark
                );
                count = sqlx::query("DELETE FROM unihashes_v3 WHERE gc_mark<>$1")
                    .bind(mark)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                sqlx::query("UPDATE config SET value=NULL WHERE name='gc-mark'")
                    .execute(&mut *tx)
                    .await?;
            }
            "clean-unused" => {
                let age = d["max_age_seconds"]
                    .as_i64()
                    .ok_or_else(|| anyhow::anyhow!("invalid age"))?;
                let limit = Utc::now()
                    .checked_sub_signed(
                        chrono::Duration::try_seconds(age)
                            .ok_or_else(|| anyhow::anyhow!("invalid age"))?,
                    )
                    .ok_or_else(|| anyhow::anyhow!("invalid date"))?;
                let cmp = if self.pg {
                    "created < CAST($1 AS TIMESTAMP)"
                } else {
                    "julianday(created)<julianday($1)"
                };
                // cmp is one of two static SQL fragments; the timestamp remains bound.
                count=sqlx::query(AssertSqlSafe(format!("DELETE FROM outhashes_v2 WHERE {cmp} AND NOT EXISTS(SELECT 1 FROM unihashes_v3 u WHERE u.method=outhashes_v2.method AND u.taskhash=outhashes_v2.taskhash)"))).bind(limit.to_rfc3339()).execute(&mut *tx).await?.rows_affected();
            }
            "remove" | "gc-mark" => {
                let filters = d["where"]
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("invalid where"))?;
                let marking = op == "gc-mark";
                if marking {
                    sqlx::query("INSERT INTO config(name,value) VALUES('gc-mark',$1) ON CONFLICT(name) DO UPDATE SET value=excluded.value").bind(field(d,"mark")?).execute(&mut *tx).await?;
                }
                for (table, cols) in [("unihashes_v3", U), ("outhashes_v2", O)] {
                    if marking && table == "outhashes_v2" {
                        continue;
                    }
                    let mut cond = Vec::new();
                    let mut args = Vec::new();
                    for &k in cols {
                        if let Some(v) = filters.get(k).filter(|v| !v.is_null()) {
                            args.push(
                                v.as_str()
                                    .ok_or_else(|| anyhow::anyhow!("invalid filter"))?,
                            );
                            cond.push(format!("\"{k}\"=\u{24}{}", args.len()));
                        }
                    }
                    if cond.is_empty() {
                        continue;
                    }
                    let action = if marking {
                        format!("UPDATE {table} SET gc_mark=(SELECT value FROM config WHERE name='gc-mark')")
                    } else {
                        format!("DELETE FROM {table}")
                    };
                    let sql = format!("{action} WHERE {}", cond.join(" AND "));
                    // Table and column names come from U/O and fixed table literals;
                    // placeholders are generated indices, while every filter value is bound.
                    let mut q = sqlx::query(AssertSqlSafe(sql));
                    for a in args {
                        q = q.bind(a);
                    }
                    count += q.execute(&mut *tx).await?.rows_affected();
                }
            }
            _ => anyhow::bail!("unknown maintenance command"),
        }
        if count > 0 && matches!(op, "gc-sweep" | "remove" | "clean-unused") {
            quota::reconcile(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(json!({"count":count}))
    }
}

#[cfg(test)]
mod tests;
