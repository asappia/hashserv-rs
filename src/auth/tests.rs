// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn different_users_have_different_verifiers() {
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"key", "ab", "c"));
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"new", "a", "bc"));
    assert_ne!(verifier(b"key", "a", "bc"), verifier(b"key", "a", "bd"));
}

#[test]
fn native_credentials_verify_only_with_the_original_salt_and_secret() {
    let secret = token();
    assert_eq!(secret.len(), 64);
    let stored = native_hash(&secret);
    assert!(verify_native(&stored, &secret));
    assert!(!verify_native(&stored, &token()));

    // Keep the original digest but swap in a freshly generated salt.
    let other = native_hash(&secret);
    let (prefix, _) = other.rsplit_once(':').unwrap();
    let (_, digest) = stored.rsplit_once(':').unwrap();
    assert!(!verify_native(&format!("{prefix}:{digest}"), &secret));
}

#[test]
fn native_credentials_require_a_stored_salt() {
    let secret = token();
    let digest = Sha256::digest(secret.as_bytes());
    assert!(!verify_native(&format!("sha256::{digest:x}"), &secret));
    assert!(!verify_native(&format!("sha256:{digest:x}"), &secret));
    assert!(!verify_native("", &secret));
}

#[test]
fn permissions_are_normalized_without_granting_admin_access() {
    let input = ["@report", "@none", "@read", "@report"];
    let perms = parse_perms(input.into_iter().map(str::to_owned).collect()).unwrap();
    assert_eq!(expanded(&perms), json!(["@read", "@report"]));
    assert!(parse_perms(vec!["@none".into()]).unwrap().is_empty());
    assert!(parse_perms(vec!["@read".into(), "@root".into()]).is_err());
    assert_eq!(expanded(&["@all".into()]), json!(ALL));
}

#[tokio::test]
async fn native_rotation_keeps_the_issuing_session_and_invalidates_other_logins() -> Result<()> {
    let app = crate::tests::app(&[]).await?;
    let mut admin = crate::tests::operator(&app).await?;
    let request = json!({"username":"builder","permissions":["@read","@report"]});
    let first = admin.admin(&app, "new-user", &request).await?;
    assert!(admin.admin(&app, "new-user", &request).await.is_err());
    let mut builder = User::default();
    builder.authenticate(&app, &first).await?;
    let older = builder.clone();
    let next = builder.admin(&app, "refresh-token", &Value::Null).await?;
    assert_ne!(first["token"], next["token"]);
    builder.check(&app).await?;
    assert!(older.check(&app).await.is_err());
    let mut authenticated = User::default();
    authenticated.authenticate(&app, &next).await?;
    assert!(authenticated.can(&app, "@report"));
    assert!(!authenticated.can(&app, "@user-admin"));
    let mut denied = User::default();
    assert!(denied.authenticate(&app, &first).await.is_err());
    assert!(denied.name.is_none());
    Ok(())
}

#[tokio::test]
async fn changing_permissions_or_deleting_accounts_ends_existing_access() -> Result<()> {
    let app = crate::tests::app(&[]).await?;
    let mut admin = crate::tests::operator(&app).await?;
    let request = json!({"username":"alice","permissions":["@read"]});
    let account = admin.admin(&app, "new-user", &request).await?;
    let mut alice = User::default();
    alice.authenticate(&app, &account).await?;
    let info = alice.admin(&app, "get-user", &Value::Null).await?;
    assert_eq!(info["permissions"], json!(["@read"]));
    let roster = admin.admin(&app, "get-all-users", &Value::Null).await?;
    assert_eq!(roster["users"][0], info);
    assert_eq!(roster["users"][1]["permissions"], json!(ALL));
    assert!(!roster
        .to_string()
        .contains(account["token"].as_str().unwrap()));
    let grant = json!({"username":"alice","permissions":["@report","@read"]});
    assert!(alice.admin(&app, "set-user-perms", &grant).await.is_err());
    assert!(alice
        .admin(&app, "get-all-users", &Value::Null)
        .await
        .is_err());
    admin.admin(&app, "set-user-perms", &grant).await?;
    assert!(alice.check(&app).await.is_err());
    alice.authenticate(&app, &account).await?;
    alice.require(&app, "@report")?;
    let mut impersonator = admin.clone();
    impersonator.admin(&app, "become-user", &request).await?;
    assert_eq!(impersonator.name.as_deref(), Some("alice"));
    assert!(impersonator.require(&app, "@user-admin").is_err());
    admin.admin(&app, "delete-user", &request).await?;
    assert!(alice.check(&app).await.is_err());
    assert!(impersonator.check(&app).await.is_err());
    assert!(admin.admin(&app, "get-user", &request).await?.is_null());
    assert!(admin.admin(&app, "become-user", &request).await.is_err());
    Ok(())
}

#[tokio::test]
async fn invalid_roles_and_reserved_device_names_are_rejected() -> Result<()> {
    let app = crate::tests::app(&["--mixed-auth"]).await?;
    assert!(bootstrap(&app, "", "password").await.is_err());
    let mut admin = crate::tests::operator(&app).await?;
    for request in [
        json!({"username":"dev-reserved","permissions":["@all"]}),
        json!({"username":"user","permissions":"@read"}),
        json!({"username":"user","permissions":["unknown"]}),
    ] {
        assert!(admin.admin(&app, "new-user", &request).await.is_err());
    }
    let missing = json!({"username":"missing","permissions":["@read"]});
    for op in ["set-user-perms", "refresh-token", "delete-user", "unknown"] {
        assert!(admin.admin(&app, op, &missing).await.is_err());
    }
    Ok(())
}

pub(crate) async fn managed(app: &App) -> Result<User> {
    let now = Utc::now().timestamp();
    sqlx::query("INSERT INTO hs_grants(subject,checked) VALUES('alice',$1)")
        .bind(now)
        .execute(&app.db.pool)
        .await?;
    sqlx::query(
        "INSERT INTO hs_devices(username,subject,label,verifier,expires)
         VALUES('dev-a','alice','laptop',$1,$2)",
    )
    .bind(verifier(&app.key, "dev-a", "test"))
    .bind(now + 3600)
    .execute(&app.db.pool)
    .await?;
    for sql in [
        "INSERT INTO hs_publishers(subject) VALUES('alice')",
        "INSERT INTO hs_write_tokens(username) VALUES('dev-a')",
    ] {
        sqlx::query(sql).execute(&app.db.pool).await?;
    }
    let login = json!({"username":"dev-a","token":"test"});
    let mut user = User::default();
    user.authenticate(app, &login).await?;
    Ok(user)
}

#[tokio::test]
async fn personal_tokens_are_capped_and_cannot_use_native_account_management() -> Result<()> {
    let app = crate::tests::app(&["--managed-only", "--read-only"]).await?;
    let mut user = managed(&app).await?;
    let info = user.admin(&app, "get-user", &Value::Null).await?;
    assert_eq!(info["permissions"], json!(["@read"]));
    for op in ["refresh-token", "delete-user", "get-all-users"] {
        assert!(user.admin(&app, op, &Value::Null).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn writes_recheck_grants_and_credentials_inside_the_transaction() -> Result<()> {
    let record = json!({"method":"m","taskhash":"t","outhash":"o","unihash":"a".repeat(64)});
    for change in [
        "DELETE FROM hs_publishers",
        "DELETE FROM hs_write_tokens",
        "UPDATE hs_devices SET verifier='replaced'",
        "UPDATE hs_devices SET expires=0",
        "UPDATE hs_devices SET revoked=1",
        "UPDATE hs_grants SET checked=0",
        "UPDATE hs_grants SET active=0",
    ] {
        let app = crate::tests::app(&["--mixed-auth"]).await?;
        let user = managed(&app).await?;
        user.check(&app).await?;
        user.require(&app, "@report")?;
        sqlx::query(change).execute(&app.db.pool).await?;
        assert!(user.check(&app).await.is_err(), "{change}");
        let write = app.db.record(&record, Some((&user, 180)), None, false);
        assert!(write.await.is_err(), "{change}");
        assert!(app.db.get("m", "t").await?.is_none());
        assert!(app.db.full("m", "o", true, false).await?.is_null());
    }
    Ok(())
}

#[tokio::test]
async fn managed_devices_and_rotation_share_the_subjects_quota() -> Result<()> {
    let app = crate::tests::app(&["--mixed-auth"]).await?;
    let first = managed(&app).await?;
    let row = json!({"method":"m","taskhash":"first","unihash":"a".repeat(64)});
    app.db
        .record(&row, Some((&first, 180)), None, false)
        .await?;
    sqlx::query(
        "INSERT INTO hs_devices(username,subject,label,verifier,expires)
         SELECT 'dev-b',subject,'other',$1,expires FROM hs_devices WHERE username='dev-a'",
    )
    .bind(verifier(&app.key, "dev-b", "test"))
    .execute(&app.db.pool)
    .await?;
    sqlx::query("INSERT INTO hs_write_tokens(username) VALUES('dev-b')")
        .execute(&app.db.pool)
        .await?;
    let mut second = User::default();
    let login = json!({"username":"dev-b","token":"test"});
    second.authenticate(&app, &login).await?;
    sqlx::query("UPDATE hs_devices SET verifier=$1 WHERE username='dev-a'")
        .bind(verifier(&app.key, "dev-a", "new"))
        .execute(&app.db.pool)
        .await?;
    assert!(first.check(&app).await.is_err());
    let mut rotated = User::default();
    let login = json!({"username":"dev-a","token":"new"});
    rotated.authenticate(&app, &login).await?;
    assert!(first.account().is_some());
    assert_eq!(first.account(), second.account());
    assert_eq!(first.account(), rotated.account());
    for (t, user) in [("second", second), ("rotated", rotated)] {
        let row = json!({"method":"m","taskhash":t,"unihash":"a".repeat(64)});
        app.db.record(&row, Some((&user, 180)), None, false).await?;
    }
    let sql = "SELECT records FROM hs_usage WHERE principal<>'total'";
    let records = sqlx::query_scalar::<_, i64>(sql)
        .fetch_all(&app.db.pool)
        .await?;
    assert_eq!(records, [3]);
    Ok(())
}

#[tokio::test]
async fn stale_native_sessions_cannot_report_or_create_equivalences() -> Result<()> {
    for change in [
        "UPDATE users SET permissions='@read'",
        "UPDATE users SET token='rotated'",
        "DELETE FROM users",
    ] {
        let app = crate::tests::app(&[]).await?;
        let user = crate::tests::operator(&app).await?;
        user.check(&app).await?;
        user.require(&app, "@report")?;
        sqlx::query(change).execute(&app.db.pool).await?;
        for row in [
            json!({"method":"m","taskhash":"t","outhash":"o","unihash":"b".repeat(64)}),
            json!({"method":"m","taskhash":"t","unihash":"b".repeat(64)}),
        ] {
            let err = app
                .db
                .record(&row, Some((&user, 180)), None, false)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("revoked"), "{change}: {err}");
            assert!(app.db.get("m", "t").await?.is_none());
            assert!(app.db.full("m", "o", true, false).await?.is_null());
        }
    }
    Ok(())
}
