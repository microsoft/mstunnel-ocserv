# Mise for Ocserv

Adding in Changes to add mise to Ocserv.
What these changes do:
- pam.c: Add in logic for pam init and sets up our struct. sets up our "use token" variable which controls if we are using pam or not. This config is set by tenant config from background service on the Tunnel VM
- pam.h: adds the use_token struct for use throughout code flow logic
- sec-mod-auth.c: If we're using pam and use-token is enabled, we'll set username to confidential because we are using token auth, there is no username
- subconfig.c: reads our use_token value from config
- worker-auth.c: sets logic to use token auth vs username/password auth
- Testing framework lacks module support to bring in a mise library to do token only auth.  igot around this by passing a fake password so the input wouldn't complain, but the username is replaced with a test token during the test pass. E2E tests were done locally to test functionality

Original PR [here](https://gitlab.com/openconnect/ocserv/-/merge_requests/454#9f621eb5fd3bcb2fa5c7bd228c9b1ad42edc46c8) from Gitlab

Mise Work [item](https://msazure.visualstudio.com/Intune/_workitems/edit/31852027)

## Automated regression coverage

The `tunnel-regression` Meson suite now covers the ocserv-owned token flow
without the historical fake-password workaround:

- `bearer-auth` checks scheme validation, case-insensitive schemes, and bounded
  authorization buffers, including missing and truncated inputs.
- `tunnel-worker-auth` links production `worker-auth.c` and exchanges real
  protobuf messages with a local fake sec-mod peer. It checks that invalid
  schemes never connect to sec-mod, that a complete Bearer header is forwarded
  unchanged (including long tokens), that posted credentials do not override
  it, and that success or rejection replies control cookie issuance. Tokens
  must not appear in the captured worker logs or HTTP responses.
- `tunnel-pam-token` calls the production PAM module through `pam_auth_funcs`.
  A mock of the external PAM API checks the configured service, complete
  authorization value, remote IP, immediate token authentication, account
  checks, resolved PAM_USER identity, and handle cleanup. Negative cases cover
  missing tokens and failures in PAM startup, authentication, and account
  management. Password-mode configuration and conversations remain covered.

Configure with `meson setup build -Dpam=enabled -Doidc-auth=enabled`, then run
`meson test -C build --suite tunnel-regression --print-errorlogs`. GitHub CI
requires PAM and runs these tests as part of the full suite. Checks remain
active in release builds with `NDEBUG`.

These are ocserv boundary tests, not validation of the external MISE PAM
module or real Entra token validation. The fake sec-mod peer does not execute
the production sec-mod authentication dispatcher. End-to-end MISE testing is
still needed for those components.