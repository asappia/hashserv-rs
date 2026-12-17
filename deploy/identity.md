# SAML and personal BitBake credentials

## Trust boundary

Entra ID is the SAML identity provider. Keycloak acts as the SAML service provider and issues signed OIDC ID tokens to the Rust confidential client. The Rust process never accepts SAML XML, email-based identity headers, browser-supplied permissions or an Entra password. This deployment requires the broker. Configuring a SAML metadata URL directly on the Rust process is unsupported.

1. Create a dedicated enterprise application in the expected tenant. Require assignment, assign the designated reader security group directly and limit administration of that group. Set up the Keycloak SAML broker endpoint and audience in Entra. Require signatures, issuer, audience, destination, correlation and expiry validation in the broker. Test certificate rollover and reject replayed responses.
2. Disable password login, automatic account linking by email, local registration and account linking from other providers for this realm or dedicated browser flow. Require the Entra broker for the portal and force a fresh login. Keep the broker alias equal to portal.samlAlias.
3. Register a confidential authorization-code client. Set an exact HTTPS callback of `https://credentials.example.org/callback`, allow PKCE S256, and use RS256. Restrict allowed origins. The issuer must be the exact Keycloak realm URL without a trailing slash.
4. Map the trusted Entra tenant and object identifiers to signed string claims `tid` and `oid`. Map the current broker session's identity provider alias to `idp` using a session mapper. Never source the alias from an editable profile field. Set the ID token audience and authorized party to the portal client ID. Include `sub`, `iat`, `auth_time`, `nonce`, `exp`, and `iss`. The portal checks login freshness within five minutes. Use synchronized clocks.
5. Register a confidential Graph application in the same tenant. Give it admin-consented application access to read the enabled state of users and the enterprise service principal, direct group membership and app role assignments. Verify each request below using the deployed app in staging. No Graph write access is used. Set portal.enterpriseAppId to the **service principal object ID** of the SAML application. Set portal.graphClientId to the **client ID** of the Graph app.
6. Store two separate confidential client secrets and a random device key (at least 32 random bytes, e.g. 64 hexadecimal characters) in the identity Secret. Provision the same key to all managed readers. Treat a key rotation as invalidating issued credentials. Force re-enrollment after rotation. Strip query strings from ingress logs and never record Authorization, Cookie, Set-Cookie or response bodies.

The portal runs as a single replica because its pending logins and 15-minute browser sessions are in memory. Restarting it requires users to sign in again. Device verifiers and entitlement records persist across restarts. The deployment uses a Recreate strategy for the portal. Configure availability and operational limits with this in mind.

## Entitlement decisions

| Check | Graph v1.0 |
|---|---|
| Enabled user | GET /users/{oid}?$select=id,accountEnabled |
| Enabled enterprise application | GET /servicePrincipals/{servicePrincipalId}?$select=id,accountEnabled |
| Direct group membership | GET /users/{oid}/memberOf?$select=id |
| Reader group assigned to application | GET /servicePrincipals/{servicePrincipalId}/appRoleAssignedTo?$select=principalId |

The configured group must match both lists. Any assignment to this dedicated app counts. Nested membership, role-specific access and arbitrary Conditional Access changes are outside this policy. The checker follows same-origin pagination and uses a client credentials token. A confirmed denial increments the grant epoch, revokes all devices and invalidates browser sessions in a transaction. An older positive response cannot reverse that change. Re-enabling a denied principal requires a new login and newly issued credentials.

A directory error blocks issuance and rotation. Existing credentials stop working when the last successful decision is older than 180 seconds by default. Polling runs 60 seconds after the previous pass, with up to eight subjects checked concurrently. Include Graph propagation and reconciliation time when measuring revocation. A temporary outage can recover access for an otherwise valid credential. A confirmed denial permanently revokes it. A managed reader checks each operation and polls idle sessions every second. Revoking an Entra browser session alone does not automatically revoke a BitBake token. Use **Revoke all** or remove directory access. For emergency containment, isolate the reader Service and stop the reader pods while CI keeps its separate writer.

## User flow and API

Sign in, enter a device label and create a credential. The server fixes the role to @read and generates a unique username and a random 48-byte password. It stores only a keyed HMAC-SHA-256 verifier bound to that username. There are at most ten live devices per principal. The default lifetime is **90 days**. Select **Rotate token** next to a device to invalidate its previous token immediately. Rotation keeps the username, generates a new password and restarts the full lifetime. Replace that device’s entry in ~/.netrc.

Set the lifetime in whole days. For example, use the following Helm override for 100 days.

```yaml
portal:
  tokenTTLDays: 100
```

Each day is 24 hours from issuance. This setting affects only new and rotated tokens. Existing tokens keep their expiration date. Revocation and the directory checks above continue to apply throughout the lifetime. When upgrading, replace the old portal.tokenTTL value in seconds with portal.tokenTTLDays in days.

Copy the line displayed by the portal into a private `~/.netrc` file. Use the exact same WSS address including port and path in local.conf. Replace a previous entry for that address when rotating. Never commit the password.

```text
machine wss://hashes.example.org/ws login dev-REPLACE password REPLACE
```

```sh
chmod 600 ~/.netrc
bitbake-hashclient --address wss://hashes.example.org/ws get-user
```

```bitbake
BB_HASHSERVE = "wss://hashes.example.org/ws"
```

Use a signature handler that supports hash equivalence. Check the revision used by your build for .netrc handling. Always use the direct endpoint for personal credentials. A local auto server with a shared upstream has a different authentication boundary.

| Request | Behavior |
|---|---|
| GET /login, GET /callback | One-use login state, nonce, PKCE, signed ID token and current Graph checks |
| GET /api/devices | Return this principal's live devices, endpoint, TTL and CSRF token. No password is returned |
| POST /api/devices | JSON action create with label, rotate or revoke with username, or revoke-all |
| POST /logout | End the browser session. Existing device credentials remain usable |

Send the session cookie and the X-CSRF-Token header on mutations. Credentials are returned only on creation or rotation. The UI hides the returned password after three minutes or on dismissal. Clear the clipboard after saving it. Portal session and state cookies require secure HTTPS. Keep the ingress private until testing real SAML, the Graph application permissions and revocation with a disposable account.

## Runtime settings

The Helm [values file](../charts/hashserv-rs/values.yaml) and [example](portal-values.yaml) map to HS_PORTAL_URL, HS_BITBAKE_ENDPOINT, HS_OIDC_ISSUER, HS_OIDC_CLIENT, HS_OIDC_SECRET, HS_SAML_ALIAS, HS_TENANT_ID, HS_ENTERPRISE_APP, HS_READER_GROUP, HS_GRAPH_CLIENT, HS_GRAPH_SECRET, HS_DEVICE_KEY, HS_TOKEN_TTL_DAYS, HS_MAX_STALENESS and HS_SYNC_PERIOD. The last two settings use seconds. For standalone deployments, HS_TOKEN_TTL_DAYS takes precedence over the legacy HS_TOKEN_TTL in seconds. Only debug builds support the explicitly configured loopback identity fixture used by the tests.
