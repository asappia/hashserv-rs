// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;

async fn database() -> Result<Db> {
    Db::open(":memory:", false, true).await
}

fn report(task: &str, output: &str, hash: &str) -> Value {
    json!({"method":"m","taskhash":task,"outhash":output,"unihash":hash})
}

#[tokio::test]
async fn memory_databases_are_private_and_paths_cannot_override_open_mode() -> Result<()> {
    let a = database().await?;
    let b = database().await?;
    a.record(&report("a", "out", &"a".repeat(64)), None, None, false)
        .await?;
    assert_eq!(b.get("m", "a").await?, None);
    for path in [":memory:", "file?mode=rw", "file#fragment"] {
        assert!(Db::open(path, true, false).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn migration_preserves_legacy_data_and_is_repeatable() -> Result<()> {
    let db = Db::open(":memory:", false, false).await?;
    sqlx::query("CREATE TABLE unihashes_v2(id INTEGER, method TEXT, taskhash TEXT, unihash TEXT)")
        .execute(&db.pool)
        .await?;
    sqlx::query("INSERT INTO unihashes_v2 VALUES(1, 'm', 't', 'legacy')")
        .execute(&db.pool)
        .await?;
    db.migrate().await?;
    db.migrate().await?;
    assert_eq!(db.get("m", "t").await?.as_deref(), Some("legacy"));
    let backup: String = sqlx::query_scalar("SELECT unihash FROM hs_v2_backup")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(backup, "legacy");
    sqlx::query("ALTER TABLE hs_v2_backup RENAME TO unihashes_v2")
        .execute(&db.pool)
        .await?;
    assert!(db.migrate().await.is_err());
    assert_eq!(db.get("m", "t").await?.as_deref(), Some("legacy"));
    Ok(())
}

#[tokio::test]
async fn duplicate_and_equivalent_reports_keep_the_first_mapping() -> Result<()> {
    let db = database().await?;
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let first = report("one", "output", &a);
    assert_eq!(db.record(&first, None, None, false).await?, a);
    for t in ["one", "two"] {
        let later = report(t, "output", &b);
        assert_eq!(db.record(&later, None, None, false).await?, a);
    }
    assert!(!db.exists(&b).await?);
    let mut other = report("one", "output", &b);
    other["method"] = json!("other");
    assert_eq!(db.record(&other, None, None, false).await?, b);
    let usage = db.maintenance("get-db-usage", &Value::Null).await?;
    assert_eq!(usage["usage"]["unihashes_v3"]["rows"], 3);
    assert_eq!(usage["usage"]["outhashes_v2"]["rows"], 3);
    Ok(())
}

#[tokio::test]
async fn cached_metadata_and_output_lookup_preserve_the_original_fields() -> Result<()> {
    let db = database().await?;
    let hash = "a".repeat(64);
    let mut record = report("task", "out", &hash);
    record["PN"] = json!("δοκιμή");
    record["owner"] = json!("ci");
    record["created"] = json!("2020-02-01 09:10:11");
    db.record(&record, None, None, true).await?;
    let row = db.full("m", "task", false, true).await?;
    assert_eq!(row["created"], "2020-02-01T09:10:11");
    assert_eq!(row["PN"], record["PN"]);
    assert_eq!(row["owner"], "ci");
    assert_eq!(row["unihash"], hash);
    assert_eq!(row["gc_mark"], "");
    assert!(row["PV"].is_null());
    let output = db.full("m", "out", true, false).await?;
    assert!(output.get("unihash").is_none());
    assert_eq!(output["id"], row["id"]);
    assert!(db.full("m", "absent", true, true).await?.is_null());
    Ok(())
}

#[tokio::test]
async fn garbage_collection_protects_new_reports_and_rejects_stale_marks() -> Result<()> {
    let db = database().await?;
    for task in ["live", "orphan"] {
        let mut data = report(task, task, &"a".repeat(64));
        data["created"] = json!("2001-01-01 00:00:00");
        db.record(&data, None, None, true).await?;
    }
    let mark = json!({"mark":"current","where":{"taskhash":"live"}});
    assert_eq!(db.maintenance("gc-mark", &mark).await?["count"], 1);
    db.record(&report("new", "o", &"b".repeat(64)), None, None, false)
        .await?;
    let wrong = json!({"mark":"old"});
    assert!(db.maintenance("gc-sweep", &wrong).await.is_err());
    let status = db.maintenance("gc-status", &Value::Null).await?;
    assert_eq!(status, json!({"mark":"current","keep":2,"remove":1}));
    assert_eq!(db.maintenance("gc-sweep", &mark).await?["count"], 1);
    assert!(db.maintenance("gc-sweep", &mark).await.is_err());
    assert!(db.get("m", "orphan").await?.is_none());
    assert!(db.full("m", "orphan", false, false).await?.is_object());
    let age = json!({"max_age_seconds":3600});
    assert_eq!(db.maintenance("clean-unused", &age).await?["count"], 1);
    assert!(db.full("m", "orphan", false, false).await?.is_null());
    assert!(db.full("m", "live", false, true).await?.is_object());
    assert!(db.get("m", "new").await?.is_some());
    Ok(())
}

#[tokio::test]
async fn remove_uses_bound_values_and_rolls_back_invalid_filters() -> Result<()> {
    let db = database().await?;
    let task = "x'y";
    db.record(&report(task, "out", &"c".repeat(64)), None, None, false)
        .await?;
    let columns = db.maintenance("get-db-query-columns", &Value::Null).await?;
    let fields = columns["columns"].as_array().unwrap();
    assert!(fields.contains(&json!("PN")));
    assert_eq!(fields.iter().filter(|v| **v == "method").count(), 1);
    let bad = json!({"where":{"taskhash":task,"owner":7}});
    assert!(db.maintenance("remove", &bad).await.is_err());
    assert!(db.get("m", task).await?.is_some());
    for filters in [json!({}), json!({"unrecognized":"x"}), json!({"PN":null})] {
        let q = json!({"where":filters});
        assert_eq!(db.maintenance("remove", &q).await?["count"], 0);
    }
    let query = json!({"where":{"taskhash":task,"method":"m"}});
    assert_eq!(db.maintenance("remove", &query).await?["count"], 2);
    assert!(db.get("m", task).await?.is_none());
    assert!(db.maintenance("unknown", &Value::Null).await.is_err());
    Ok(())
}

#[tokio::test]
async fn usage_counts_distinguish_mappings_from_output_rows() -> Result<()> {
    let db = database().await?;
    let data = report("task", "out", &"e".repeat(64));
    for _ in 0..2 {
        db.record(&data, None, None, false).await?;
    }
    let mapping = json!({"method":"m","taskhash":"other","unihash":"e".repeat(64)});
    db.record(&mapping, None, None, false).await?;
    let stats = db.maintenance("get-db-usage", &Value::Null).await?;
    assert_eq!(stats["usage"]["unihashes_v3"]["rows"], 2);
    assert_eq!(stats["usage"]["outhashes_v2"]["rows"], 1);
    assert_eq!(stats["usage"]["users"]["rows"], 0);
    Ok(())
}
