// SPDX-License-Identifier: GPL-2.0-only
//! Keycloak is the SAML service provider. Rust receives a signed OIDC ID token.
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
use uuid::Uuid;

pub fn setting(k: &str) -> Result<String> {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .with_context(|| format!("missing {k}"))
}
pub struct Challenge {
    pub state: String,
    nonce: String,
    pkce: String,
    pub expires: i64,
}
pub struct Identity {
    http: Client,
    issuer: String,
    client: String,
    secret: String,
    redirect: String,
    alias: String,
    tenant: String,
    group: String,
    application: String,
    graph_id: String,
    graph_secret: String,
    graph: String,
    authority: String,
}
impl Identity {
    pub fn new() -> Result<Self> {
        let issuer = setting("HS_OIDC_ISSUER")?;
        let base = setting("HS_PORTAL_URL")?;
        let mut graph = "https://graph.microsoft.com/v1.0".to_string();
        let mut authority = "https://login.microsoftonline.com".to_string();
        let mut fixture = false;
        if cfg!(debug_assertions) {
            if let Ok(mock) = setting("HS_TEST_AUTHORITY") {
                ensure!(
                    mock.starts_with("http://127.0.0.1:")
                        && Url::parse(&mock)?.host_str() == Some("127.0.0.1"),
                    "invalid test authority"
                );
                graph = format!("{mock}/v1.0");
                authority = mock;
                fixture = true;
            }
        }
        for addr in [&issuer, &base] {
            let url = Url::parse(addr)?;
            ensure!(
                (url.scheme() == "https" || (fixture && url.host_str() == Some("127.0.0.1")))
                    && url.host().is_some()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && !addr.ends_with('/'),
                "expected HTTPS URL without trailing slash"
            );
        }
        let id = |k: &str| -> Result<String> { Ok(Uuid::parse_str(&setting(k)?)?.to_string()) };
        Ok(Self {
            http: Client::builder()
                .timeout(Duration::from_secs(8))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            issuer,
            client: setting("HS_OIDC_CLIENT")?,
            secret: setting("HS_OIDC_SECRET")?,
            redirect: format!("{base}/callback"),
            alias: setting("HS_SAML_ALIAS")?,
            tenant: id("HS_TENANT_ID")?,
            group: id("HS_READER_GROUP")?,
            application: id("HS_ENTERPRISE_APP")?,
            graph_id: id("HS_GRAPH_CLIENT")?,
            graph_secret: setting("HS_GRAPH_SECRET")?,
            graph,
            authority,
        })
    }
    fn endpoint(&self, name: &str) -> String {
        format!("{}/protocol/openid-connect/{name}", self.issuer)
    }
    pub fn begin(&self) -> Result<(Challenge, String)> {
        let c = Challenge {
            state: random(),
            nonce: random(),
            pkce: random(),
            expires: Utc::now().timestamp() + 300,
        };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(c.pkce.as_bytes()));
        let mut url = Url::parse(&self.endpoint("auth"))?;
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &self.client),
            ("redirect_uri", &self.redirect),
            ("scope", "openid"),
            ("state", &c.state),
            ("nonce", &c.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("kc_idp_hint", &self.alias),
            ("prompt", "login"),
            ("max_age", "0"),
        ]);
        Ok((c, url.into()))
    }
    pub async fn exchange(&self, c: &Challenge, code: &str) -> Result<String> {
        let data: Value = self
            .http
            .post(self.endpoint("token"))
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
            .get(self.endpoint("certs"))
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
            v["nonce"] == c.nonce
                && v["azp"] == self.client
                && v["idp"] == self.alias
                && v["tid"] == self.tenant,
            "invalid identity"
        );
        for name in ["iat", "auth_time"] {
            ensure!(
                (now - 300..=now + 10).contains(&v[name].as_i64().context("missing login time")?),
                "login too old"
            );
        }
        let oid = Uuid::parse_str(field(&v, "oid")?)?;
        Ok(format!("{}:{oid}", self.tenant))
    }
    pub async fn access_token(&self) -> Result<String> {
        let url = format!("{}/{}/oauth2/v2.0/token", self.authority, self.tenant);
        let v: Value = self
            .http
            .post(url)
            .form(&[
                ("client_id", self.graph_id.as_str()),
                ("client_secret", &self.graph_secret),
                ("scope", "https://graph.microsoft.com/.default"),
                ("grant_type", "client_credentials"),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(field(&v, "access_token")?.to_owned())
    }
    async fn read(&self, token: &str, url: &str) -> Result<Option<Value>> {
        ensure!(
            url.starts_with(&format!("{}/", self.graph)),
            "invalid pagination origin"
        );
        let response = self.http.get(url).bearer_auth(token).send().await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(response.error_for_status()?.json().await?))
    }
    async fn contains(&self, token: &str, mut url: String, key: &str) -> Result<bool> {
        for _ in 0..1000 {
            let Some(page) = self.read(token, &url).await? else {
                return Ok(false);
            };
            if page["value"]
                .as_array()
                .context("invalid Graph page")?
                .iter()
                .any(|row| row[key] == self.group)
            {
                return Ok(true);
            }
            match page["@odata.nextLink"].as_str() {
                Some(next) => url = next.to_string(),
                None => return Ok(false),
            }
        }
        anyhow::bail!("pagination limit")
    }
    pub async fn entitled(&self, token: &str, subject: &str) -> Result<bool> {
        let (tenant, user) = subject.split_once(':').context("malformed subject")?;
        if tenant != self.tenant {
            return Ok(false);
        }
        let oid = Uuid::parse_str(user)?;
        let person = format!("{}/users/{oid}", self.graph);
        let app = format!("{}/servicePrincipals/{}", self.graph, self.application);
        for target in [&person, &app] {
            let Some(v) = self
                .read(token, &format!("{target}?$select=id,accountEnabled"))
                .await?
            else {
                return Ok(false);
            };
            if v["accountEnabled"] != true {
                return Ok(false);
            }
        }
        if !self
            .contains(token, format!("{person}/memberOf?$select=id"), "id")
            .await?
        {
            return Ok(false);
        }
        self.contains(
            token,
            format!("{app}/appRoleAssignedTo?$select=principalId"),
            "principalId",
        )
        .await
    }
}
