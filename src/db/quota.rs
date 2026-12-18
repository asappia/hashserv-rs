// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Shared accounting for net growth since migration. All mutations use the
//! report/maintenance transaction and its cross-process database lock.
use super::{Tx, O};
use crate::sqlx::{self, Row};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub(super) struct Quota {
    pub report: usize,
    pub bytes: i64,
    pub rows: i64,
    pub total_bytes: i64,
    pub total_rows: i64,
}

impl Quota {
    pub fn load() -> Result<Self> {
        fn limit(key: &str, fallback: i64) -> Result<i64> {
            let value = match std::env::var(key) {
                Ok(s) => s.parse().with_context(|| format!("invalid {key}"))?,
                Err(std::env::VarError::NotPresent) => fallback,
                Err(e) => return Err(e.into()),
            };
            ensure!(value > 0, "{key} must be positive");
            Ok(value)
        }
        let report = limit("HS_REPORT_BYTES", 1 << 20)?;
        ensure!(report <= 16 << 20, "report limit exceeds protocol maximum");
        Ok(Self {
            report: report as usize,
            bytes: limit("HS_WRITER_BYTES", 1 << 30)?,
            rows: limit("HS_WRITER_ROWS", 1_000_000)?,
            total_bytes: limit("HS_TOTAL_BYTES", 5 << 30)?,
            total_rows: limit("HS_TOTAL_ROWS", 5_000_000)?,
        })
    }

    /// Only stored fields count. Estimate space for each row and its indexes.
    pub fn check(&self, d: &Value, owner: Option<&str>) -> Result<(i64, i64)> {
        let mut size = 0;
        for (index, &key) in O.iter().enumerate() {
            let s = d[key].as_str().unwrap_or_default();
            let n = if key == "owner" {
                owner.unwrap_or(s)
            } else {
                s
            }
            .len();
            let max = match index {
                0..=2 => 1024,
                8 => self.report,
                _ => 65536,
            };
            ensure!(n <= max, "report field too large");
            size += n;
        }
        ensure!(size <= self.report, "report too large");
        let keys = |name: &str| d[name].as_str().map_or(0, str::len);
        let pair = keys("method") + keys("taskhash");
        let mapping = 512 + 2 * pair;
        let output = 512 + size + pair + keys("method") + 2 * keys("outhash");
        Ok((mapping as i64, output as i64))
    }

    /// Reject over-budget growth before writing large values or consuming IDs.
    /// Duplicate reports near the limit pay only for genuinely new rows.
    pub async fn preflight(
        &self,
        tx: &mut Tx<'_>,
        writer: &str,
        data: &Value,
        cache: bool,
        sizes: (i64, i64),
    ) -> Result<()> {
        let key = format!("{:x}", Sha256::digest(writer.as_bytes()));
        let sql = "SELECT principal,cost,records FROM hs_usage WHERE principal IN ($1,'total')";
        let mut bytes = self.bytes.min(self.total_bytes);
        let mut rows = self.rows.min(self.total_rows);
        for usage in sqlx::query(sql).bind(key).fetch_all(&mut **tx).await? {
            let (b, r) = if usage.try_get::<String, _>("principal")? == "total" {
                (self.total_bytes, self.total_rows)
            } else {
                (self.bytes, self.rows)
            };
            bytes = bytes.min(b - usage.try_get::<i64, _>("cost")?);
            rows = rows.min(r - usage.try_get::<i64, _>("records")?);
        }
        let output = data["outhash"].as_str();
        if rows >= 2 && bytes >= sizes.0 + sizes.1 {
            return Ok(());
        }
        let m = data["method"].as_str();
        let t = data["taskhash"].as_str();
        if let Some(o) = output {
            let sql = "SELECT 1 FROM outhashes_v2 WHERE method=$1 AND taskhash=$2 AND outhash=$3";
            let exists = sqlx::query(sql)
                .bind(m)
                .bind(t)
                .bind(o)
                .fetch_optional(&mut **tx)
                .await?
                .is_some();
            if exists && !cache {
                return Ok(());
            }
            if !exists {
                ensure!(rows >= 1 && bytes >= sizes.1, "storage quota exceeded");
                rows -= 1;
                bytes -= sizes.1;
            }
        }
        if rows < 1 || bytes < sizes.0 {
            let sql = "SELECT 1 FROM unihashes_v3 WHERE method=$1 AND taskhash=$2";
            let existing = sqlx::query(sql)
                .bind(m)
                .bind(t)
                .fetch_optional(&mut **tx)
                .await?;
            ensure!(existing.is_some(), "storage quota exceeded");
        }
        Ok(())
    }

    pub async fn charge(
        &self,
        tx: &mut Tx<'_>,
        writer: &str,
        mapping: Option<i64>,
        output: Option<i64>,
        sizes: (i64, i64),
    ) -> Result<()> {
        let mut count = 0_i64;
        let mut bytes = 0;
        let principal = format!("{:x}", Sha256::digest(writer.as_bytes()));
        for (kind, id, size) in [("u", mapping, sizes.0), ("o", output, sizes.1)] {
            if let Some(id) = id {
                sqlx::query(
                    "INSERT INTO hs_charges(kind,record_id,principal,cost) VALUES($1,$2,$3,$4)",
                )
                .bind(kind)
                .bind(id)
                .bind(&principal)
                .bind(size)
                .execute(&mut **tx)
                .await?;
                count += 1;
                bytes += size;
            }
        }
        if count == 0 {
            return Ok(());
        }
        for (key, max_bytes, max_rows) in [
            (principal.as_str(), self.bytes, self.rows),
            ("total", self.total_bytes, self.total_rows),
        ] {
            ensure!(
                bytes <= max_bytes && count <= max_rows,
                "storage quota exceeded"
            );
            let changed = sqlx::query(
                "INSERT INTO hs_usage(principal,cost,records) VALUES($1,$2,$3)
                 ON CONFLICT(principal) DO UPDATE SET cost=hs_usage.cost+excluded.cost,
                 records=hs_usage.records+excluded.records
                 WHERE hs_usage.cost<=$4 AND hs_usage.records<=$5",
            )
            .bind(key)
            .bind(bytes)
            .bind(count)
            .bind(max_bytes - bytes)
            .bind(max_rows - count)
            .execute(&mut **tx)
            .await?;
            ensure!(changed.rows_affected() == 1, "storage quota exceeded");
        }
        Ok(())
    }
}

/// Reclaim only actually deleted rows. Sweeping a mapping can leave its output live.
pub(super) async fn reconcile(tx: &mut Tx<'_>) -> Result<()> {
    for sql in [
        "DELETE FROM hs_charges WHERE kind='u' AND NOT EXISTS
         (SELECT 1 FROM unihashes_v3 u WHERE u.id=hs_charges.record_id)",
        "DELETE FROM hs_charges WHERE kind='o' AND NOT EXISTS
         (SELECT 1 FROM outhashes_v2 o WHERE o.id=hs_charges.record_id)",
        "DELETE FROM hs_usage",
        "INSERT INTO hs_usage SELECT principal,SUM(cost),COUNT(*) FROM hs_charges GROUP BY principal",
        "INSERT INTO hs_usage SELECT 'total',COALESCE(SUM(cost),0),COUNT(*) FROM hs_charges",
    ] {
        sqlx::query(sql).execute(&mut **tx).await?;
    }
    Ok(())
}
