# Get Alive Page changes

Changes in GET response which changes the returned message for the GET alive page
Respons should be "I am still alive!!" : "Please enter your username."

Commit 23c95c71: Changed GET response page

When checking if server is alive or not, this code will output the following response page:
<message>I am still alive !!</message>

Original PR [here](https://msazure.visualstudio.com/One/_git/Intune-Svc-MobileAccess/commit/23c95c71a2d716e35da1fb29f088649be3bef3d8?refName=refs/heads/develop)

## PAM authentication regression fix

Commit b39eb34d decouples the GET health response from authentication-form
generation. When PAM token authentication is enabled with
`pam[use-token=yes]`, the PAM authentication type includes the
username/password flag. The shared response handler therefore appended username
and password input elements after the health message, producing invalid XML:

```xml
<message>I am still alive!!</message>
<input type="text" name="username" label="Username:" />
<input type="password" name="password" label="Password:" />
```

An unknown, non-VPN user agent requesting `GET /` now receives only the stable
health response:

```xml
<message>I am still alive!!</message>
```

This response is independent of whether OIDC or PAM token authentication is
configured. Authentication-form generation for recognized VPN clients and
other request paths is unchanged. The PAM integration test verifies the exact
health response.

## Regression coverage

`tunnel-worker-auth` links the production response handler and checks the exact
health body, XML content type, Content-Length, HTTP/1.0 and HTTP/1.1 framing,
and completion of the response. Cases cover PAM token, OIDC bearer, and
username/password authentication across the initial and pending auth states,
with a pre-login banner and available groups configured. Neither banners,
groups, nor login inputs may contaminate the health body.

The same test verifies that recognized OpenConnect and AnyConnect clients
retain their login forms, that non-root paths do not take the health-only
shortcut, and that response write failures propagate to the caller.

After configuring with `-Dpam=enabled`, run:

```sh
meson test -C build --suite tunnel-regression --print-errorlogs
```

These tests run without root, a VPN device, or external services, and are
included in GitHub CI.