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
