// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Native accounts and personal device credentials.
//!
//! A connection starts with the anonymous permissions. A login replaces its
//! identity. A managed writer must pass both the endpoint policy and a fresh
//! transactional check of its device, grant, scope and Publisher role.

use crate::{field, sqlx, sqlx::Row, App};
use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use subtle::ConstantTimeEq;

const ALL: &[&str] = &["@all", "@db-admin", "@read", "@report", "@user-admin"];
/// Generate 48 random bytes encoded as unpadded URL-safe Base64.
pub fn random() -> String {
    let mut b = [0u8; 48];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
fn token() -> String {
    random().replace('-', ".")
}
fn hash(salt: &str, secret: &str) -> String {
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(secret)
        .finalize();
    format!("sha256:{salt}:{digest:x}")
}
pub(crate) fn native_hash(secret: &str) -> String {
    hash(&format!("{:016x}", OsRng.next_u64()), secret)
}
/// Verify a BitBake native credential using the salt stored with the digest.
fn verify_native(stored: &str, secret: &str) -> bool {
    stored
        .strip_prefix("sha256:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(salt, _)| !salt.is_empty() && eq(&hash(salt, secret), stored))
}
/// Bind a device secret to its username using the deployment key.
pub fn verifier(key: &[u8], username: &str, secret: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC supports arbitrary keys");
    mac.update(b"hashserv-rs/device/v1\0");
    mac.update(username.as_bytes());
    mac.update(&[0]);
    mac.update(secret.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}
pub(crate) fn eq(x: &str, y: &str) -> bool {
    bool::from(x.as_bytes().ct_eq(y.as_bytes()))
}
/// Validate and deduplicate the permission list. The `@none` marker grants nothing.
pub fn parse_perms(mut p: Vec<String>) -> Result<Vec<String>> {
    p.retain(|v| v != "@none");
    p.sort();
    p.dedup();
    let unknown = p
        .iter()
        .filter(|v| !ALL.contains(&v.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    ensure!(
        unknown.is_empty(),
        "Unknown permissions {}",
        unknown.join(", ")
    );
    Ok(p)
}
fn expanded(p: &[String]) -> Value {
    if p.iter().any(|v| v == "@all") {
        json!(ALL)
    } else {
        json!(p)
    }
}
/// Identity and permission snapshot for a single protocol connection.
#[derive(Default, Clone)]
pub struct User {
    pub name: Option<String>,
    perms: Vec<String>,
    stamp: String,
    pub managed: bool,
    subject: Option<String>,
    // Endpoint policy is immutable. Native sessions can inherit anonymous
    // @report on an explicitly open server, just as in User::can.
    public_report: bool,
}
impl User {
    pub fn account(&self) -> Option<String> {
        self.subject
            .as_ref()
            .map(|id| format!("managed:{id}"))
            .or_else(|| self.name.as_ref().map(|name| format!("native:{name}")))
    }
    /// Check the user and anonymous grants. User administration requires an explicit grant.
    pub fn can(&self, app: &App, perm: &str) -> bool {
        let allows = |perms: &[String]| perms.iter().any(|p| p == perm || p == "@all");
        allows(&self.perms) || (perm != "@user-admin" && allows(&app.anon))
    }
    /// Return a protocol permission error if the requested grant is missing.
    pub fn require(&self, app: &App, perm: &str) -> Result<()> {
        ensure!(
            self.can(app, perm),
            "{} is not allowed to access permissions(s) {}",
            self.name.as_deref().unwrap_or("Anonymous user"),
            perm
        );
        Ok(())
    }
    /// Acquire the same grant lock as issuance, rotation, revocation and role
    /// changes. Recheck the verifier after waiting for any upstream response.
    pub async fn check_write(
        &self,
        tx: &mut crate::db::Tx<'_>,
        pg: bool,
        age: i64,
    ) -> Result<String> {
        if !self.managed {
            let Some(name) = self.name.as_deref() else {
                return Ok("anonymous".into());
            };
            // Serialize with UPDATE/DELETE until commit. SQLite has already
            // taken the writer lock in Db::lock. Do not query via the pool.
            let sql = if pg {
                "SELECT token,permissions FROM users WHERE username=$1 FOR SHARE"
            } else {
                "SELECT token,permissions FROM users WHERE username=$1"
            };
            let current = Self::native(tx, name, sql)
                .await?
                .context("write access revoked")?;
            ensure!(
                self.matches(&current)
                    && (self.public_report
                        || current
                            .perms
                            .iter()
                            .any(|p| matches!(p.as_str(), "@report" | "@all"))),
                "write access revoked"
            );
            return Ok(format!("native:{name}"));
        }
        let name = self.name.as_deref().unwrap_or_default();
        if pg {
            sqlx::query("SELECT g.id FROM hs_grants g JOIN hs_devices d ON g.subject=d.subject WHERE d.username=$1 FOR SHARE OF g")
                .bind(name).fetch_one(&mut **tx).await?;
        }
        let Some((stamp, write, subject)) = Self::device(tx, name, age).await? else {
            anyhow::bail!("write access revoked")
        };
        ensure!(write && eq(&stamp, &self.stamp), "write access revoked");
        Ok(format!("managed:{subject}"))
    }
    async fn device(
        conn: &mut sqlx::AnyConnection,
        name: &str,
        age: i64,
    ) -> Result<Option<(String, bool, String)>> {
        let now = Utc::now().timestamp();
        let row = sqlx::query(
            "SELECT d.verifier,d.subject, CASE WHEN p.subject IS NOT NULL AND w.username IS NOT NULL
             THEN 'write' ELSE 'read' END AS scope
             FROM hs_devices d JOIN hs_grants g ON d.subject=g.subject
             LEFT JOIN hs_publishers p ON p.subject=d.subject
             LEFT JOIN hs_write_tokens w ON w.username=d.username
             WHERE d.username=$1 AND d.revoked=0 AND d.expires>$2
             AND g.active=1 AND g.checked>=$3 AND g.checked<=$4",
        )
        .bind(name)
        .bind(now)
        .bind(now - age)
        .bind(now + 5)
        .fetch_optional(conn)
        .await?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some((
            r.try_get("verifier")?,
            r.try_get::<String, _>("scope")? == "write",
            r.try_get("subject")?,
        )))
    }
    fn uses_device(app: &App, name: &str) -> bool {
        app.opt.managed_only || (app.opt.mixed_auth && name.starts_with("dev-"))
    }
    async fn find(app: &App, name: &str) -> Result<Option<Self>> {
        if Self::uses_device(app, name) {
            let mut conn = app.db.pool.acquire().await?;
            let device = Self::device(&mut conn, name, app.opt.max_staleness).await?;
            Ok(device.map(|(stamp, write, subject)| Self {
                subject: Some(subject),
                name: Some(name.into()),
                perms: if write && !app.opt.read_only {
                    vec!["@read".into(), "@report".into()]
                } else {
                    vec!["@read".into()]
                },
                stamp,
                managed: true,
                public_report: false,
            }))
        } else {
            let mut conn = app.db.pool.acquire().await?;
            let sql = "SELECT token,permissions FROM users WHERE username=$1";
            let mut user = Self::native(&mut conn, name, sql).await?;
            if let Some(u) = &mut user {
                u.public_report = app.anon.iter().any(|p| p == "@report");
            }
            Ok(user)
        }
    }

    async fn native(
        conn: &mut sqlx::AnyConnection,
        name: &str,
        sql: &'static str,
    ) -> Result<Option<Self>> {
        let row = sqlx::query(sql).bind(name).fetch_optional(conn).await?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Self {
            name: Some(name.into()),
            perms: parse_perms(
                r.try_get::<String, _>("permissions")?
                    .split_whitespace()
                    .map(String::from)
                    .collect(),
            )?,
            stamp: r.try_get("token")?,
            ..Default::default()
        }))
    }
    fn matches(&self, current: &Self) -> bool {
        eq(&current.stamp, &self.stamp)
            && current.perms == self.perms
            && current.subject == self.subject
            && current.managed == self.managed
    }
    /// Reject an open session if its verifier or effective permissions have changed.
    pub async fn check(&self, app: &App) -> Result<()> {
        if let Some(name) = &self.name {
            let valid = Self::find(app, name)
                .await?
                .is_some_and(|u| self.matches(&u));
            ensure!(valid, "Credential expired or revoked");
        }
        Ok(())
    }
    /// Verify a username and token and replace the connection identity on success.
    pub async fn authenticate(&mut self, app: &App, d: &Value) -> Result<Value> {
        let name = field(d, "username")?;
        let secret = field(d, "token")?;
        ensure!(name.len() <= 1024, "username too long");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let account = Self::find(app, name).await?;
        let stamp = account.as_ref().map(|u| u.stamp.as_str());
        let valid = if Self::uses_device(app, name) {
            eq(
                &verifier(&app.key, name, secret),
                stamp.unwrap_or(&app.dummy_managed),
            )
        } else {
            verify_native(stamp.unwrap_or(&app.dummy_native), secret)
        };
        if let Some(u) = account.filter(|_| valid) {
            *self = u;
            return Ok(json!({"result":true,"username":name,"permissions":self.perms}));
        }
        // Include the lookup and verifier in BitBake's failure delay.
        tokio::time::sleep_until(deadline).await;
        anyhow::bail!("Unable to authenticate as {}", name)
    }
    /// Handle the native account RPCs. Device owners rotate secrets through the portal.
    pub async fn admin(&mut self, app: &App, op: &str, d: &Value) -> Result<Value> {
        let own = self.name.as_deref();
        let name = d
            .get("username")
            .and_then(Value::as_str)
            .or(own)
            .unwrap_or("")
            .to_string();
        ensure!(name.len() <= 1024, "username too long");
        if !(matches!(op, "refresh-token" | "delete-user" | "get-user") && own == Some(&name)) {
            self.require(app, "@user-admin")?;
        }
        ensure!(
            !self.managed || op == "get-user",
            "manage personal credentials in the portal"
        );
        ensure!(
            !app.opt.mixed_auth || !name.starts_with("dev-") || self.managed,
            "reserved device namespace"
        );
        let pool = &app.db.pool;
        let mut result = json!({"username":name});
        match op {
            "get-user" | "become-user" => {
                let Some(u) = Self::find(app, &name).await? else {
                    ensure!(op == "get-user", "User {} doesn't exist", name);
                    return Ok(Value::Null);
                };
                result["permissions"] = expanded(&u.perms);
                if op == "become-user" {
                    *self = u;
                }
            }
            "get-all-users" => {
                let mut users = vec![];
                use futures_util::TryStreamExt;
                let mut remaining = 16 * 1024 * 1024usize;
                let mut rows =
                    sqlx::query("SELECT username,permissions FROM users ORDER BY username")
                        .fetch(pool);
                while let Some(r) = rows.try_next().await? {
                    let p = parse_perms(
                        r.try_get::<String, _>("permissions")?
                            .split_whitespace()
                            .map(String::from)
                            .collect(),
                    )?;
                    let username = r.try_get::<String, _>("username")?;
                    let charge =
                        512 + username.len() + p.iter().map(|s| 64 + s.len()).sum::<usize>();
                    remaining = remaining
                        .checked_sub(charge)
                        .context("account list too large")?;
                    users.push(json!({"username":username,"permissions":expanded(&p)}));
                }
                return Ok(json!({"users":users}));
            }
            "new-user" | "set-user-perms" => {
                let p = parse_perms(
                    serde_json::from_value(d["permissions"].clone())
                        .map_err(|_| anyhow::anyhow!("Unexpected type for permissions"))?,
                )?;
                result["permissions"] = expanded(&p);
                if op == "new-user" {
                    let secret = token();
                    let n=sqlx::query("INSERT INTO users(username,permissions,token) VALUES($1,$2,$3) ON CONFLICT(username) DO NOTHING")
                        .bind(&name).bind(p.join(" ")).bind(native_hash(&secret)).execute(pool).await?.rows_affected();
                    ensure!(n == 1, "Cannot create new user '{}'", name);
                    result["token"] = json!(secret);
                } else {
                    let n = sqlx::query("UPDATE users SET permissions=$1 WHERE username=$2")
                        .bind(p.join(" "))
                        .bind(&name)
                        .execute(pool)
                        .await?
                        .rows_affected();
                    ensure!(n == 1, "No user named '{}' exists", name);
                }
            }
            "refresh-token" => {
                let secret = token();
                let stamp = native_hash(&secret);
                let n = sqlx::query("UPDATE users SET token=$1 WHERE username=$2")
                    .bind(&stamp)
                    .bind(&name)
                    .execute(pool)
                    .await?
                    .rows_affected();
                ensure!(n == 1, "No user named '{}' exists", name);
                if own == Some(&name) {
                    self.stamp = stamp;
                }
                result["token"] = json!(secret);
            }
            "delete-user" => {
                let n = sqlx::query("DELETE FROM users WHERE username=$1")
                    .bind(&name)
                    .execute(pool)
                    .await?
                    .rows_affected();
                ensure!(n == 1, "No user named '{}' exists", name);
            }
            _ => anyhow::bail!("Unknown user command"),
        }
        Ok(result)
    }
}
/// Consume the database's first-account provisioning opportunity exactly once.
pub async fn bootstrap(app: &App, name: &str, secret: &str) -> Result<()> {
    ensure!(
        !secret.is_empty() && !name.is_empty() && name.len() <= 1024 && !app.opt.read_only,
        "invalid bootstrap configuration"
    );
    ensure!(
        !app.opt.mixed_auth || !name.starts_with("dev-"),
        "reserved device namespace"
    );
    let mut tx = app.db.pool.begin().await?;
    // This conditional write serializes competing bootstraps on both databases.
    // The marker and account creation commit together, or neither does.
    let claimed = sqlx::query(
        "UPDATE config SET value='consumed' WHERE name='hs-native-bootstrap' AND value='pending'",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if claimed == 1 {
        sqlx::query("INSERT INTO users(username,permissions,token) SELECT $1,'@all',$2 WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT(username) DO NOTHING")
            .bind(name).bind(native_hash(secret)).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
#[cfg(test)]
pub(crate) mod tests;
