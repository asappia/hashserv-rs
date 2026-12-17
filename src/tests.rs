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
