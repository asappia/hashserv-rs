// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use serde_json::json;

#[test]
fn protocol_fields_must_be_strings() {
    assert_eq!(field(&json!({"key":"ok"}), "key").unwrap(), "ok");
    for request in [json!({}), json!({"key":false}), json!({"key":null})] {
        assert!(field(&request, "key").is_err());
    }
}

#[test]
fn unihash_requires_exactly_64_lowercase_hex_digits() {
    let hash = "0123456789abcdef".repeat(4);
    assert_eq!(valid(&json!({"unihash":hash})).unwrap(), hash);
    for bad in [
        json!({}),
        json!({"unihash":0}),
        json!({"unihash":hash.to_uppercase()}),
        json!({"unihash":"0".repeat(63)}),
        json!({"unihash":"0".repeat(65)}),
        json!({"unihash":"é".repeat(32)}),
    ] {
        assert!(valid(&bad).is_err());
    }
}

#[test]
fn incompatible_server_options_are_rejected() {
    for args in [
        ["--mixed-auth", "--managed-only"],
        ["--grant-roles", "--no-migrate"],
        ["--restrict-reader", "--migrate-only"],
        ["--max-staleness", "1"],
        ["--max-staleness", "3601"],
    ] {
        assert!(Options::try_parse_from(["server", args[0], args[1]]).is_err());
    }
    let opt = Options::try_parse_from(["server", "--managed-only", "--read-only"]).unwrap();
    assert!(opt.read_only && opt.managed_only);
}

pub(crate) async fn app(args: &[&str]) -> Result<Arc<App>> {
    let opt = Options::try_parse_from(["hashserv-rs"].into_iter().chain(args.iter().copied()))?;
    let db = db::Db::open(":memory:", false, true).await?;
    Ok(App::new(db, opt, vec![], vec![42; 32]))
}

#[tokio::test]
async fn invalid_access_modes_fail_before_opening_storage() {
    for (flags, expected) in [
        ("--anon-perms @all", "anonymous user management"),
        ("--read-only --migrate-only", "reader cannot"),
        ("--read-only --upstream host:42", "reader cannot"),
        ("--managed-only --anon-perms @read", "managed access"),
        ("--mixed-auth --anon-perms @report", "mixed authentication"),
    ] {
        let args = ["server", "--database", ":memory:"];
        let opt = Options::parse_from(args.into_iter().chain(flags.split_whitespace()));
        let err = run(opt).await.unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[tokio::test]
async fn migration_only_returns_without_starting_a_listener() -> Result<()> {
    let options = Options::try_parse_from([
        "server",
        "--database",
        ":memory:",
        "--migrate-only",
        "--admin-user",
        "operator",
        "--admin-password",
        "fixture",
    ])?;
    timeout(Duration::from_secs(5), run(options)).await??;
    Ok(())
}

pub(crate) async fn operator(app: &App) -> Result<auth::User> {
    auth::bootstrap(app, "operator", "test-only").await?;
    let mut op = auth::User::default();
    let login = json!({"username":"operator","token":"test-only"});
    op.authenticate(app, &login).await?;
    Ok(op)
}
