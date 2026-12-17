# Connect BitBake with a personal token

Use the portal address supplied by your administrator. The screenshots on this page use synthetic accounts and hash counts. Your organization provides the actual portal and server addresses.

## 1. Sign in and name the device

Choose **Sign in with SSO** and complete the login with your organization’s provider.

![Portal sign-in screen with the Sign in with SSO button](screens/1440-login.png){ .login-shot }

In **My tokens**, enter a name you will recognize later, such as `build-laptop`. Readers get read-only access. If you have the [Publisher role](roles.md), choose **Read and write** only for a device that should report results. Select **Create credential**.

[![Reader creating a credential for build-laptop below the hash inventory](screens/1440-create.png)](screens/1440-create.png)

## 2. Save the password once

1. Select **Copy .netrc line**. The portal displays the password once and hides it after three minutes.
2. Create `~/.netrc` if necessary and restrict its permissions before pasting the line.
3. Open the file in a private editor and paste the copied line. Keep only one entry for that endpoint. Preserve entries for other services.
4. Select **I’ve saved it** and clear your clipboard.

```sh
touch ~/.netrc
chmod 600 ~/.netrc
```

The example below shows the format. Use the values from your own portal.

```text
machine wss://hashes.example.org/ws login dev-REPLACE password REPLACE
```

!!! warning "Keep the password out of the build configuration"
    Store it in your private `.netrc` file. Never paste the password into `local.conf`, a support ticket or a repository. If you close the panel before saving, rotate the token.

## 3. Verify the endpoint and account

Add the line shown by the portal to `conf/local.conf`. Use the exact WSS address from the `machine` field, including any port and path. A local automatic hash server would use a separate upstream connection.

```ini
BB_HASHSERVE = "wss://hashes.example.org/ws"
```

Check the logged-in identity in the same environment that runs BitBake.

```sh
bitbake-hashclient --address wss://hashes.example.org/ws get-user
```

Look for the device username and `@read`. A write token on a read-write endpoint also shows `@report`. If you see an anonymous connection, verify the home directory of the build user, the exact endpoint spelling and your BitBake revision’s `.netrc` support.

## 4. Rotate or revoke a token

Find the device under **Active devices**. Select **Rotate token** and confirm. This invalidates the old password immediately. Replace the corresponding line in `~/.netrc` and run `get-user` again. The username and scope stay the same. Rotation restarts the configured lifetime, which defaults to 90 days.

<picture class="device-shot">
  <source media="(max-width: 560px)" srcset="../screens/390-devices.png">
  <img src="../screens/1440-devices.png" alt="Active devices with Rotate token and Revoke controls for build-laptop">
</picture>

[View the phone layout](screens/390-devices.png) · [View the desktop layout](screens/1440-devices.png)

| Action | Effect |
|---|---|
| Sign out | Ends this browser session. Existing device tokens keep working. |
| Revoke | Invalidates the selected device. Use this for a lost laptop. |
| Revoke all | Revokes all your device credentials and invalidates existing portal sessions. |

Each account supports up to ten live devices. An administrator can change the [lifetime in days](roles.md#token-lifetime). Loss of directory access can invalidate credentials before the expiry date.
