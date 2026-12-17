# SSO and personal BitBake credentials

## Login

Use an OpenID Connect (OIDC) provider directly, or configure a broker to accept SAML 2.0 from the organization's SSO provider. The portal uses the same OIDC interface in both cases. The public login page contains the service name and **Sign in with SSO**.

1. Register a confidential authorization code client with PKCE S256, client_secret_basic, RS256 ID tokens and an exact redirect URI such as `https://credentials.example.org/callback`. Require a fresh login and an auth_time claim. Restrict the app to authorized users.
2. Set portal.issuer to the exact HTTPS issuer and portal.clientId to the registered client. The portal loads /.well-known/openid-configuration relative to the issuer at startup. The returned issuer must match exactly. Authorization, token and JWKS endpoints come from that document. The client secret goes in the oidc-secret Secret key.
3. The portal validates the signature, issuer, audience, nonce, freshness, expiry, subject and authorized party when supplied or required for multiple audiences. Use immutable subject identifiers. Never link identities by email. For SAML, enforce assertion signature, destination, audience, freshness, replay prevention and the expected upstream login method at the broker.
4. Select one live authorization source below. Give it an independent read-only bearer credential in access-token. Provision the same random device-key on all managed and mixed endpoints and on the portal. Use at least 32 bytes of entropy. Rotating this key requires issuing new credentials.
5. Use TLS at ingress and suppress callback query strings, cookies, authorization headers and response bodies in logs. The portal runs one replica because pending logins and 15-minute sessions are in memory. Restarting it requires a new login. Device verifiers and grants persist.

## Ongoing access

The SSO provider authenticates users. An independent HTTPS access service checks whether each user still qualifies for a token. Configure it at login, creation, rotation and for the periodic worker with one of these settings.

| portal.accessMode | portal.accessUrl | Required response |
|---|---|---|
| scim | SCIM 2.0 base, e.g. https://directory.example.org/scim/v2 | GET /Users/{id} returns the same id, active set to true and groups containing the configured portal.readerGroupId as a value |
| policy | HTTPS decision endpoint | POST a JSON object with iss, sub and client_id. Return HTTP 200 and a JSON object with a Boolean allowed field |

SCIM uses the signed sub claim as the directory identifier by default. Use portal.directoryClaim for a different immutable, administrator-controlled claim. A missing account (404), disabled user or absent reader group denies access. Ensure the SCIM service returns complete group membership. Use policy mode when access depends on other application assignments, nested groups or additional rules. For example, a decision endpoint receives the following body.

```json
{"iss":"https://sso.example.org","sub":"user-17","client_id":"hashserv-portal"}
```

A positive response is `{"allowed":true}`. Return `{"allowed":false}` for a confirmed denial. Return a non-success status for temporary service failures. Both modes use a bearer credential and reject redirects.

A confirmed denial revokes all devices, increments the subject epoch and invalidates browser sessions. An older positive decision cannot reverse a committed denial. The portal blocks issuance on errors. Managed access expires after 180 seconds without a successful check by default. The worker waits 60 seconds between passes and checks up to eight users concurrently. Each server checks managed credentials on every request and polls idle sessions every second. A temporary outage may recover, while confirmed revocation requires a new login and credential. Signing out of SSO alone may leave directory access unchanged.

**Upgrade note.** Configure the generic issuer and access service, provision access-token and reissue any portal credentials created under the previous provider-specific subject format. Previous grants cannot be safely associated by email. Revoke old grants before cutover. Native accounts are unchanged.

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
| GET /login, GET /callback | One-use login state, nonce, PKCE, signed ID token and current access checks |
| GET /api/devices | Return this principal's live devices, endpoint, TTL and CSRF token. No password is returned |
| POST /api/devices | JSON action create with label, rotate or revoke with username, or revoke-all |
| POST /logout | End the browser session. Existing device credentials remain usable |

Send the session cookie and the X-CSRF-Token header on mutations. Credentials are returned only on creation or rotation. The UI hides the returned password after three minutes or on dismissal. Clear the clipboard after saving it. Portal session and state cookies require secure HTTPS. Keep the ingress private until testing real SSO, the live access policy and revocation with a disposable account.

## Runtime settings

The Helm [values file](../charts/hashserv-rs/values.yaml) and [example](portal-values.yaml) supply HS_PORTAL_URL, HS_BITBAKE_ENDPOINT, HS_OIDC_ISSUER, HS_OIDC_CLIENT, HS_OIDC_SECRET, HS_ACCESS_MODE, HS_ACCESS_URL, HS_ACCESS_TOKEN, HS_DIRECTORY_CLAIM, HS_READER_GROUP, HS_DEVICE_KEY, HS_TOKEN_TTL_DAYS, HS_MAX_STALENESS and HS_SYNC_PERIOD. The last two settings use seconds. For standalone deployments, HS_TOKEN_TTL_DAYS takes precedence over the legacy HS_TOKEN_TTL in seconds. Only debug builds accept explicitly enabled loopback HTTP identity fixtures.
