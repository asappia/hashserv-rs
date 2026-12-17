// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Provider-neutral OIDC login and independent live authorization checks.
use crate::{auth::random, field};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;
use url::Url;

/// Read a required, nonempty environment setting.
pub fn setting(k: &str) -> Result<String> {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .with_context(|| format!("missing {k}"))
}
/// One pending login with state, nonce, PKCE verifier and expiry.
pub struct Challenge {
    pub state: String,
    nonce: String,
    pkce: String,
    pub expires: i64,
}
/// OIDC client and independent live authorization source.
pub struct Identity {
    http: Client,
    issuer: String,
    client: String,
    secret: String,
    redirect: String,
    authorization: Url,
    token: Url,
    keys: Url,
    access: Url,
    access_token: String,
    group: Option<String>,
    directory_claim: String,
}

fn endpoint(value: &str, fixture: bool) -> Result<Url> {
    let url = Url::parse(value)?;
    ensure!(
        (url.scheme() == "https" || (fixture && url.host_str() == Some("127.0.0.1")))
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid SSO endpoint"
    );
    Ok(url)
}

impl Identity {
    /// Load provider metadata and verify its issuer against the configured value.
    pub async fn new() -> Result<Self> {
        let fixture = cfg!(debug_assertions) && std::env::var("HS_TEST_AUTHORITY").is_ok();
        Self::from_settings(setting, fixture).await
    }

    async fn from_settings(
        setting: impl Fn(&str) -> Result<String>,
        fixture: bool,
    ) -> Result<Self> {
        let issuer = setting("HS_OIDC_ISSUER")?;
        let base = setting("HS_PORTAL_URL")?;
        for addr in [&issuer, &base] {
            ensure!(endpoint(addr, fixture)?.query().is_none(), "invalid URL");
        }
        let http = Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let root = issuer.trim_end_matches('/');
        let metadata: Value = http
            .get(format!("{root}/.well-known/openid-configuration"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(
            metadata["issuer"] == issuer,
            "SSO discovery issuer mismatch"
        );
        let access = endpoint(&setting("HS_ACCESS_URL")?, fixture)?;
        let group = match setting("HS_ACCESS_MODE")?.as_str() {
            "scim" => Some(setting("HS_READER_GROUP")?),
            "policy" => None,
            _ => anyhow::bail!("HS_ACCESS_MODE must be scim or policy"),
        };
        let directory_claim = setting("HS_DIRECTORY_CLAIM").unwrap_or_else(|_| "sub".into());
        Ok(Self {
            http,
            issuer,
            client: setting("HS_OIDC_CLIENT")?,
            secret: setting("HS_OIDC_SECRET")?,
            redirect: format!("{}/callback", base.trim_end_matches('/')),
            authorization: endpoint(field(&metadata, "authorization_endpoint")?, fixture)?,
            token: endpoint(field(&metadata, "token_endpoint")?, fixture)?,
            keys: endpoint(field(&metadata, "jwks_uri")?, fixture)?,
            access,
            access_token: setting("HS_ACCESS_TOKEN")?,
            group,
            directory_claim,
        })
    }

    /// Create a five-minute challenge and the corresponding authorization URL.
    pub fn begin(&self) -> Result<(Challenge, String)> {
        let c = Challenge {
            state: random(),
            nonce: random(),
            pkce: random(),
            expires: Utc::now().timestamp() + 300,
        };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(c.pkce.as_bytes()));
        let mut url = self.authorization.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &self.client),
            ("redirect_uri", &self.redirect),
            ("scope", "openid"),
            ("state", &c.state),
            ("nonce", &c.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "login"),
            ("max_age", "0"),
        ]);
        Ok((c, url.into()))
    }
    /// Exchange a code, verify the signed ID token and bind the subject to this client.
    pub async fn exchange(&self, c: &Challenge, code: &str) -> Result<String> {
        let data: Value = self
            .http
            .post(self.token.clone())
            .basic_auth(&self.client, Some(&self.secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.redirect),
                ("code_verifier", &c.pkce),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let token = field(&data, "id_token")?;
        let header = decode_header(token)?;
        ensure!(header.alg == Algorithm::RS256, "wrong algorithm");
        let kid = header.kid.context("missing key id")?;
        let jwks: Value = self
            .http
            .get(self.keys.clone())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let jwk = jwks["keys"]
            .as_array()
            .context("invalid keys")?
            .iter()
            .find(|k| {
                k["kid"] == kid && k["kty"] == "RSA" && (k["use"].is_null() || k["use"] == "sig")
            })
            .context("unknown key")?;
        let key = DecodingKey::from_rsa_components(field(jwk, "n")?, field(jwk, "e")?)?;
        let mut rules = Validation::new(Algorithm::RS256);
        rules.set_audience(&[&self.client]);
        rules.set_issuer(&[&self.issuer]);
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        rules.validate_nbf = true;
        rules.leeway = 10;
        let v = decode::<Value>(token, &key, &rules)?.claims;
        let now = Utc::now().timestamp();
        ensure!(
            v["nonce"]
                .as_str()
                .is_some_and(|v| crate::auth::eq(v, &c.nonce)),
            "invalid nonce"
        );
        if v.get("azp").is_some() || v["aud"].as_array().is_some_and(|a| a.len() > 1) {
            ensure!(v["azp"] == self.client, "invalid authorized party");
        }
        for name in ["iat", "auth_time"] {
            ensure!(
                (now - 300..=now + 10).contains(&v[name].as_i64().context("missing login time")?),
                "login too old"
            );
        }
        let sub = field(&v, "sub")?;
        let id = field(&v, &self.directory_claim)?;
        ensure!(!sub.is_empty() && !id.is_empty(), "missing identity");
        // Never interpret a subject issued by another authority in this directory.
        Ok(serde_json::to_string(&(
            &self.issuer,
            &self.client,
            sub,
            id,
        ))?)
    }

    /// Return the subject only when both issuer and client match this deployment.
    pub fn subject_id(&self, subject: &str) -> Option<String> {
        let (issuer, client, sub, _) =
            serde_json::from_str::<(String, String, String, String)>(subject).ok()?;
        (issuer == self.issuer && client == self.client).then_some(sub)
    }
    /// Check SCIM membership or policy. An explicit denial returns `false`. A service
    /// failure returns an error so that the caller can apply the staleness limit.
    pub async fn entitled(&self, subject: &str) -> Result<bool> {
        let Ok((issuer, client, sub, id)) =
            serde_json::from_str::<(String, String, String, String)>(subject)
        else {
            return Ok(false);
        };
        if issuer != self.issuer || client != self.client {
            return Ok(false);
        }
        if let Some(group) = &self.group {
            ensure!(id != "." && id != "..", "invalid directory id");
            let mut url = self.access.clone();
            url.path_segments_mut()
                .map_err(|_| anyhow::anyhow!("invalid directory URL"))?
                .pop_if_empty()
                .push("Users")
                .push(&id);
            let response = self
                .http
                .get(url)
                .bearer_auth(&self.access_token)
                .header("Accept", "application/scim+json")
                .send()
                .await?;
            if response.status() == StatusCode::NOT_FOUND {
                return Ok(false);
            }
            ensure!(response.status() == StatusCode::OK, "directory unavailable");
            let user: Value = response.json().await?;
            ensure!(user["id"] == id, "directory identity mismatch");
            return Ok(user["active"] == true
                && user["groups"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item["value"] == *group)));
        }

        let response = self
            .http
            .post(self.access.clone())
            .bearer_auth(&self.access_token)
            .json(&serde_json::json!({"iss": issuer, "sub": sub, "client_id": client}))
            .send()
            .await?;
        ensure!(response.status() == StatusCode::OK, "policy unavailable");
        let decision: Value = response.json().await?;
        decision["allowed"]
            .as_bool()
            .context("invalid access decision")
    }
}

#[cfg(test)]
pub(crate) mod tests;
