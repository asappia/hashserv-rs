// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn endpoint_requires_https_without_userinfo_or_fragments() {
    assert!(endpoint("https://id.example.org/oidc", false).is_ok());
    for url in [
        "http://id.example.org",
        "http://127.0.0.1",
        "https://login:secret@id.example.org",
        "https://id.example.org/#fragment",
        "relative/path",
    ] {
        assert!(endpoint(url, false).is_err());
    }
    assert!(endpoint("http://127.0.0.1:8000", true).is_ok());
    assert!(endpoint("http://id.example.org", true).is_err());
}

fn provider() -> Identity {
    let issuer = "https://id.example.org";
    let url = Url::parse(issuer).unwrap();
    Identity {
        http: Client::new(),
        issuer: issuer.into(),
        client: "test-client".into(),
        secret: "client-secret".into(),
        redirect: "https://portal.example.org/callback".into(),
        authorization: url.clone(),
        token: url.clone(),
        keys: url.clone(),
        access: url,
        access_token: "access-secret".into(),
        group: None,
        directory_claim: "sub".into(),
    }
}

#[test]
fn admin_subject_is_bound_to_issuer_and_client() {
    let id = provider();
    let subject = |iss: &str, client: &str| {
        serde_json::to_string(&(iss, client, "sub-1", "directory-1")).unwrap()
    };
    let own = subject(&id.issuer, &id.client);
    assert_eq!(id.subject_id(&own).as_deref(), Some("sub-1"));
    assert_eq!(id.subject_id("sub-1"), None);
    assert_eq!(id.subject_id(&subject(&id.issuer, "other")), None);
    assert_eq!(id.subject_id(&subject("other", &id.client)), None);
}

#[test]
fn login_challenges_are_unique_and_keep_secrets_out_of_the_url() {
    let id = provider();
    let (challenge, redirect) = id.begin().unwrap();
    let (other, _) = id.begin().unwrap();
    assert_ne!(challenge.state, other.state);
    assert_ne!(challenge.nonce, other.nonce);
    assert_ne!(challenge.pkce, other.pkce);
    for secret in [&challenge.pkce, &id.secret, &id.access_token] {
        assert!(!redirect.contains(secret));
    }
    let url = Url::parse(&redirect).unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(params["state"], challenge.state);
    assert_eq!(params["nonce"], challenge.nonce);
    assert_eq!(params["code_challenge_method"], "S256");
    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(&challenge.pkce));
    assert_eq!(params["code_challenge"], expected);
}

use axum::{
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use serde_json::json;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tokio::net::TcpListener;

async fn serve(routes: Router) -> Result<Url> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = Url::parse(&format!("http://{}/", listener.local_addr()?))?;
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    Ok(url)
}

pub(crate) fn subject(name: &str) -> String {
    json!(["https://id.example.org", "test-client", name, name]).to_string()
}

pub(crate) async fn policy() -> Result<(Identity, Arc<AtomicBool>)> {
    let allowed = Arc::new(AtomicBool::new(true));
    let enabled = allowed.clone();
    let check = move |headers: HeaderMap, Json(q): Json<Value>| async move {
        assert_eq!(headers["authorization"], "Bearer access-secret");
        assert_eq!(q["iss"], "https://id.example.org");
        assert_eq!(q["client_id"], "test-client");
        match q["sub"].as_str().unwrap() {
            "unavailable" => (StatusCode::SERVICE_UNAVAILABLE, Json(Value::Null)),
            "malformed" => (StatusCode::OK, Json(json!({"allowed":"true"}))),
            _ => {
                let decision = json!({"allowed":enabled.load(Ordering::SeqCst)});
                (StatusCode::OK, Json(decision))
            }
        }
    };
    let mut id = provider();
    id.access = serve(Router::new().route("/", post(check))).await?;
    Ok((id, allowed))
}

#[tokio::test]
async fn policy_distinguishes_denial_from_directory_failure() -> Result<()> {
    let (id, allowed) = policy().await?;
    assert!(id.entitled(&subject("developer")).await?);
    assert!(!id.entitled("developer").await?);
    let foreign = subject("developer").replace("test-client", "other");
    assert!(!id.entitled(&foreign).await?);
    allowed.store(false, Ordering::SeqCst);
    assert!(!id.entitled(&subject("developer")).await?);
    for name in ["unavailable", "malformed"] {
        assert!(id.entitled(&subject(name)).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn scim_requires_an_exact_active_member_and_matching_directory_id() -> Result<()> {
    use axum::extract::Path;
    let lookup = |headers: HeaderMap, Path(name): Path<String>| async move {
        assert_eq!(headers["authorization"], "Bearer access-secret");
        assert_eq!(headers["accept"], "application/scim+json");
        match name.as_str() {
            "gone" => (StatusCode::NOT_FOUND, Json(Value::Null)),
            "offline" => (StatusCode::SERVICE_UNAVAILABLE, Json(Value::Null)),
            _ => {
                let group = if name == "outsider" { "other" } else { "read" };
                let value = json!({
                    "id":if name == "mismatch" {"different"} else {&name},
                    "active":name != "disabled", "groups":[{"value":group}]
                });
                (StatusCode::OK, Json(value))
            }
        }
    };
    let mut id = provider();
    id.access = serve(Router::new().route("/Users/{name}", get(lookup))).await?;
    id.group = Some("read".into());
    assert!(id.entitled(&subject("user/a")).await?);
    for name in ["gone", "outsider", "disabled"] {
        assert!(!id.entitled(&subject(name)).await?);
    }
    for name in ["offline", "mismatch", ".", ".."] {
        assert!(id.entitled(&subject(name)).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn discovery_binds_metadata_to_the_configured_issuer() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let root = format!("http://{}", listener.local_addr()?);
    let metadata = json!({
        "issuer":root,"authorization_endpoint":format!("{root}/authorize"),
        "token_endpoint":format!("{root}/token"),"jwks_uri":format!("{root}/keys")
    });
    let route = "/.well-known/openid-configuration";
    let routes = Router::new().route(route, get(move || async move { Json(metadata) }));
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    let config = |key: &str| match key {
        "HS_OIDC_ISSUER" | "HS_ACCESS_URL" | "HS_PORTAL_URL" => Ok(root.clone()),
        "HS_ACCESS_MODE" => Ok("scim".to_owned()),
        "HS_DIRECTORY_CLAIM" => anyhow::bail!("optional setting"),
        _ => Ok("fixture".to_owned()),
    };
    let id = Identity::from_settings(config, true).await?;
    assert_eq!(id.directory_claim, "sub");
    assert_eq!(id.group.as_deref(), Some("fixture"));
    assert_eq!(id.redirect, format!("{root}/callback"));
    assert_eq!(id.keys.path(), "/keys");
    assert!(Identity::from_settings(config, false).await.is_err());
    let mismatch = |key: &str| match key {
        "HS_OIDC_ISSUER" => Ok(format!("{root}/")),
        _ => config(key),
    };
    assert!(Identity::from_settings(mismatch, true).await.is_err());
    Ok(())
}

// Each test process signs its own short-lived ID tokens. No credentials on disk.
pub(crate) async fn signer(id: &mut Identity) -> Result<impl Fn(Value) -> Result<()>> {
    use aws_lc_rs::{
        rand::SystemRandom,
        rsa::{KeyPair, KeySize, PublicKeyComponents},
        signature::{KeyPair as _, RSA_PKCS1_SHA256},
    };
    use std::sync::OnceLock;
    static KEY: OnceLock<KeyPair> = OnceLock::new();
    let key = KEY.get_or_init(|| KeyPair::generate(KeySize::Rsa2048).unwrap());
    let public = PublicKeyComponents::<Vec<u8>>::from(key.public_key());
    let keys = json!({"keys":[{
        "kid":"test","kty":"RSA","use":"sig",
        "n":URL_SAFE_NO_PAD.encode(public.n),
        "e":URL_SAFE_NO_PAD.encode(public.e)
    }]});
    let token = Arc::new(Mutex::new(String::new()));
    let issued = token.clone();
    let routes = Router::new()
        .route("/keys", get(move || async move { Json(keys) }))
        .route(
            "/token",
            post(move || async move { Json(json!({"id_token":issued.lock().unwrap().clone()})) }),
        );
    let root = serve(routes).await?;
    id.keys = root.join("keys")?;
    id.token = root.join("token")?;
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(
        &json!({"alg":"RS256","typ":"JWT","kid":"test"}),
    )?);
    Ok(move |claims| {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let message = format!("{header}.{payload}");
        let mut signature = vec![0; key.public_key().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .map_err(|_| anyhow::anyhow!("test JWT signing failed"))?;
        *token.lock().unwrap() = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
        Ok(())
    })
}

pub(crate) fn claims(c: &Challenge) -> Value {
    let now = Utc::now().timestamp();
    json!({"iss":"https://id.example.org","sub":"developer","aud":"test-client",
        "nonce":c.nonce,"iat":now,"auth_time":now,"exp":now+300})
}

#[tokio::test]
async fn exchange_checks_signed_claims_against_this_login() -> Result<()> {
    let mut id = provider();
    let sign = signer(&mut id).await?;
    let (challenge, _) = id.begin()?;
    let good = claims(&challenge);
    sign(good.clone())?;
    assert_eq!(id.exchange(&challenge, "code").await?, subject("developer"));
    for (name, bad) in [
        ("nonce", json!("replayed")),
        ("aud", json!("foreign")),
        ("iss", json!("https://other.example.org")),
        ("azp", json!("foreign")),
        ("aud", json!(["test-client", "second"])),
        ("iat", json!(0)),
        ("auth_time", Value::Null),
        ("exp", json!(0)),
        ("sub", json!("")),
    ] {
        let mut invalid = good.clone();
        invalid[name] = bad;
        sign(invalid)?;
        assert!(id.exchange(&challenge, "code").await.is_err(), "{name}");
    }
    Ok(())
}
