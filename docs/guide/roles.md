# Control who can publish

Personal writes require three conditions at the same time. The account has the **Publisher** role, the device has a **Read and write** token and the endpoint accepts writes. A portal administrator manages those roles independently of their own publishing rights.

## Assign a role

1. Configure `portal.adminSubjects` with the exact OIDC subject values for this client. Use the identity provider’s immutable subject identifiers.
2. Have the user sign in once. Confirm their subject with the SSO administrator.
3. Open **Manage access**, locate the account and select **Grant write access**. Confirm the change.

[![Manage access showing a Publisher and a Reader and their different available actions](screens/1440-admin.png)](screens/1440-admin.png)

## Issue a write token

Ask the publisher to create a new token in **My tokens** and select **Read and write**. Older read-only tokens keep their original scope when rotated.

[![Publisher selecting Read and write in the Token access control](screens/1440-publisher.png)](screens/1440-publisher.png)

| Account | New token | Endpoint | Persistent reports |
|---|---|---|---|
| Reader | Read only | Either | No |
| Publisher | Read only | Either | No |
| Publisher | Read and write | Read only | No |
| Publisher | Read and write | Read-write | Yes |

**Remove write access** revokes the user’s write tokens. Their read-only tokens continue to work. A confirmed directory denial revokes all their devices and removes the Publisher role. Review [ongoing access checks](deploy/identity.md#ongoing-access) before rollout.

## Token lifetime

The default is 90 days. To use 100 days, merge this override into your Helm values and upgrade the release with its existing settings.

```yaml
portal:
  tokenTTLDays: 100
```

Standalone deployments use `HS_TOKEN_TTL_DAYS=100`. The setting affects new and rotated credentials. Existing expiration dates stay unchanged.

## Read the hash inventory

The dashboard shows database-wide counts for signed-in users. The portal reuses the snapshot for up to 60 seconds. Reload to check for a newer snapshot.

| Counter | What it counts |
|---|---|
| Task mappings | Distinct method and task hash pairs |
| Unique unihashes | Distinct unihash values across methods |
| Output records | Stored output rows |
| Methods | Distinct signature methods in the mappings |

Multiple tasks can share one unihash. These counts describe stored data. To measure reuse in a particular build, check its setscene results.
