---
title: worker process requirements
generator: requirements-from-implementation
process: worker
id-prefix: REQ-WORKER
sources:
  - src/worker.c
  - src/worker-vpn.c
  - src/worker-auth.c
  - src/worker-resume.c
  - src/worker-privs.c
  - src/worker-misc.c
  - src/isolate.c
  - src/tlslib.c
  - src/worker.h
  - doc/design.md#the-worker-processes
  - doc/requirements/internal/ipc.md
  - doc/requirements/internal/sec-mod.md
---

# worker Process Requirements

The worker is unprivileged, seccomp-confined, and handles exactly one
client's TLS/DTLS session and HTTP(S) authentication exchange. It has no
direct access to credentials, private keys, or the ban database — these are
delegated to sec-mod (REQ-IPC-050) and main (`ws_add_score_to_ip` /
`WORKER_BAN_IP`, REQ-IPC-080) respectively. This document covers the
worker's own state machine: startup/config receipt, privilege drop, seccomp
filter, TLS/DTLS session setup, the HTTP authentication handlers, and cookie
finalization.

## INIT

### REQ-WORKER-INIT-001 — Worker refuses to run without OCSERV_ENV_WORKER_STARTUP_MSG

**Requirement:** `main()` MUST check for the `OCSERV_ENV_WORKER_STARTUP_MSG`
environment variable and `exit(EXIT_FAILURE)` with a diagnostic if absent,
before any other initialization — the worker binary MUST NOT be runnable
standalone.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker.c:71-75
**Acceptance:** negative, local — run `ocserv-worker` directly (no env var
set); confirm it prints "This application is part of ocserv and should not
be run in isolation" and exits non-zero without opening any sockets.
**Links:** —

### REQ-WORKER-INIT-002 — set_ws_from_env bounds-checks every variable-length field before memcpy

**Requirement:** `set_ws_from_env()` MUST validate
`msg->secmod_addr.len <= sizeof(ws->secmod_addr)`,
`msg->remote_addr.len <= sizeof(ws->remote_addr)`,
`msg->our_addr.len <= sizeof(ws->our_addr)`, and
`msg->sec_auth_init_hmac.len <= sizeof(ws->sec_auth_init_hmac)` —
returning failure (and the worker exiting) if any check fails — before
copying the corresponding field with `memcpy`.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker.c:277-307
**Acceptance:** [SEC] negative, unit — construct a `WorkerStartupMsg` with
`secmod_addr.len` (or each of the other three fields) larger than the
destination struct field; confirm `set_ws_from_env` returns 0 and the
worker exits via `return 1` in `main()`, rather than overflowing
`ws->secmod_addr`/etc. This is the worker-side mirror of REQ-IPC-041's
schema-diff concern — even if main never sends an oversized field, the
worker MUST NOT trust that invariant blindly, since `WorkerStartupMsg` is
attacker-influenced indirectly (fields like `remote_addr`/`our_addr`
ultimately derive from the client's connection).
**Links:** REQ-IPC-040, REQ-IPC-041

### REQ-WORKER-INIT-003 — drop_privileges performs chroot, then chdir("/"), then setgid/setuid, in that order

**Requirement:** If `chroot_dir` is configured, `drop_privileges()` MUST
`chdir(chroot_dir)`, then `chroot(chroot_dir)`, then `chdir("/")` — in this
order — each step fatal (`exit(EXIT_FAILURE)`) on failure. `setgid`/
`setgroups` (if `gid != -1` and currently root) MUST be performed before
`setuid` (if `uid != -1` and currently root) — reversing this order would
leave the process unable to change its group membership after dropping
root.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/isolate.c:127-184
**Acceptance:** [SEC] negative, local — configure `chroot`, `run-as-user`,
`run-as-group`; after worker startup, confirm (a) the worker's filesystem
root is the configured chroot directory (e.g. via `/proc/<pid>/root`), (b)
`getuid()`/`getgid()` in the worker match the configured non-root
user/group, and (c) `getgroups()` returns exactly the configured group
(supplementary groups dropped via `setgroups(1, &gid)`).
**Links:** —

### REQ-WORKER-INIT-004 — drop_privileges sets RLIMIT_NPROC to 0 after privilege drop

**Requirement:** `drop_privileges()` MUST call
`setrlimit(RLIMIT_NPROC, {0,0})` as its final step, preventing the worker
(now unprivileged) from forking any child process. A failure to set this
limit MUST be logged but is non-fatal (the worker continues — some
container/seccomp environments deny `setrlimit` itself).
**Strength:** MUST
**Status:** DERIVED
**Source:** src/isolate.c:186-193
**Acceptance:** [SEC] negative, local — after worker startup, attempt
`fork()` from within the worker (e.g. a debug build hook); confirm it fails
with `EAGAIN`/`ENOMEM` due to `RLIMIT_NPROC=0`. This is defense-in-depth: a
worker that achieved arbitrary code execution still cannot spawn a shell via
`fork`+`exec`.
**Links:** REQ-WORKER-INIT-005

### REQ-WORKER-INIT-005 — Worker syscall filter is a fixed allowlist; unlisted syscalls terminate the process

**Requirement:** When built with `HAVE_LIBSECCOMP`, `disable_system_calls()`
MUST install a seccomp filter whose default action is
`SCMP_ACT_ERRNO(ENOSYS)` (or `SCMP_ACT_TRAP` under
`USE_SECCOMP_TRAP`, which logs via `oc_syslog` and calls
`exit(EXIT_FAILURE)` from `sigsys_action`) for any syscall not on the
explicit allowlist. The allowlist MUST be installed (`seccomp_load`)
before the worker processes any client-supplied data. `ioctl` is
allowed ONLY for `SIOCGIFMTU` (`SCMP_A1(SCMP_CMP_EQ, SIOCGIFMTU)`) — no
other `ioctl` request codes are permitted. On 32-bit systems that
have it, the allowlist MUST include `_llseek` next to `lseek`: 32-bit
glibc seeks with it, and glibc 2.36's `dprintf()`, which `syslog()` uses
for the stderr copy of a message (`LOG_PERROR`), writes nothing when that
seek fails, so the worker's log lines would be lost. `_llseek` permits
nothing that `lseek` does not, and 64-bit systems do not use it.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-privs.c:disable_system_calls()
**Acceptance:** [SEC] negative, local — with seccomp enabled
(`ISOLATE_WORKERS=true`, not ASAN/coverage build), attempt to trigger a
disallowed syscall from the worker (e.g. `socketpair`, `execve`, `ptrace`,
or `ioctl` with a request other than `SIOCGIFMTU`); confirm the worker
terminates (under `SCMP_ACT_ERRNO`: the call fails with `ENOSYS` and
whatever error handling follows; under `SCMP_ACT_TRAP`: the process exits
via `SIGSYS`/`sigsys_action`). A worker that gained code execution via a
parsing bug MUST NOT be able to `execve()` a shell or `ptrace()` another
process. Positive, CI (i386/Debian job, isolated workers) — tests that read
the worker's log lines from the server output, such as
`tests/test-dtls-error-fallback`, find them.
**Links:** REQ-WORKER-INIT-004

### REQ-WORKER-INIT-006 — seccomp filter is conditionally relaxed only for socket_wrapper test environments

**Requirement:** `readlink`/`readlinkat` MUST be added to the seccomp
allowlist ONLY when `SOCKET_WRAPPER_DIR` is set in the environment (test
harness). Production deployments (no `SOCKET_WRAPPER_DIR`) MUST NOT have
these syscalls available to the worker.
**Strength:** MUST NOT
**Status:** DERIVED
**Source:** src/worker-privs.c:107-112
**Acceptance:** [SEC] negative, local — run a production-configured worker
(no `SOCKET_WRAPPER_DIR`) and confirm `readlink`/`readlinkat` are rejected
by the seccomp filter. Confirmed no other env-var-gated relaxations exist in
`disable_system_calls()` (src/worker-privs.c:71-220, the only function
adding `seccomp_rule_add(ctx, SCMP_ACT_ALLOW, ...)` rules, called from
src/worker-vpn.c:881): every other `ADD_SYSCALL(...)` invocation in that
function is unconditional — `SOCKET_WRAPPER_DIR` is the only `getenv()` check
in the file, gating exactly the `readlink`/`readlinkat` pair.
**Links:** REQ-WORKER-INIT-005

### REQ-WORKER-INIT-007 — The worker's signal stack is large enough for the host CPU's signal frame

**Requirement:** `ocsigaltstack()` MUST allocate a signal stack of at least
64 KiB, or `SIGSTKSZ` if that is larger, whichever C library the worker is
built with. `SIGSTKSZ` alone is insufficient: musl defines it as a constant
8 KiB, which the kernel can reject with `ENOMEM` on CPUs with large extended
state (e.g. AMX), and the worker then exits before serving the client.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-misc.c:ocsigaltstack()
**Acceptance:** CI — the `seccomp/Alpine` job (musl) passes its tests on hosts
where an 8 KiB signal stack is rejected, with no `sigaltstack: Out of memory`
in the worker's log.
**Links:** —

---

## AUTH

The credential-delegation principle and certificate-username-extraction
requirements formerly numbered `REQ-WORKER-AUTH-001..003` have moved to
`internal/authentication.md`, alongside the full per-auth-method requirements
pass. The old IDs are kept reserved (not reused) for citation stability:

| Old ID | New ID |
|--------|--------|
| `REQ-WORKER-AUTH-001` | `REQ-AUTH-AUTH-007` |
| `REQ-WORKER-AUTH-002` | `REQ-AUTH-AUTH-008` |
| `REQ-WORKER-AUTH-003` | `REQ-AUTH-AUTH-009` |

`REQ-WORKER-AUTH-001..003` are `WITHDRAWN` (relocated; see table above). The
cookie/camouflage/IPC-validation requirements below
(`REQ-WORKER-AUTH-004..006`) remain here — they concern worker session/cookie
handling rather than authentication-method semantics.

### REQ-WORKER-AUTH-004 — Camouflage gate: failed cookie auth under camouflage returns 405, not 401/503, until the secret is matched

**Requirement:** When `camouflage` is configured and
`ws->camouflage_check_passed == 0`, a failed `cookie_authenticate_or_exit()`
MUST respond `405 Method Not Allowed` (indistinguishable from a non-VPN web
server's response to an unexpected method) rather than `401`/`503`, which
would reveal the presence of an ocserv endpoint to an unauthenticated
prober. `check_camouflage_url()` sets `camouflage_check_passed = 1` only
when the request URL's query string begins with `camouflage_secret`,
followed either by its end or by `&` and further parameters, OR when
`ws->auth_state >= S_AUTH_COOKIE` (i.e. the client has already gotten past
the camouflage gate once this session). The secret MUST be removed from the
URL before the request is dispatched, and the parameters after it kept, so
that a redirect back from an identity provider, which appends its own
parameters to the registered URI, reaches its handler (REQ-AUTH-AUTH-043).
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-auth.c:1044-1057, src/worker-vpn.c
(`check_camouflage_url` and its call site)
**Acceptance:** [SEC] negative — with `camouflage` configured and a secret
set, send a CONNECT request with an invalid cookie and no/incorrect
camouflage query string; confirm the response is `405`, not `401` or
`503`. Positive: append `?<camouflage-secret>` to the URL with an invalid
cookie; confirm the response reverts to `401`/`503` (camouflage passed,
real error now shown). Positive: `?<camouflage-secret>&a=b` passes, and the
handler sees `?a=b`. Negative: the secret after another parameter
(`?a=b&<camouflage-secret>`) or with characters appended to it does not
pass. tests/test-camouflage covers the secret ahead of other parameters and
with characters appended; tests/test-oidc-code-flow covers the secret after
another parameter, and the parameters after the secret reaching the
handler, as the browser login only completes if they do.
**Links:** —

### REQ-WORKER-AUTH-005 — Cookie auth reply from main is strictly validated before TUN claim and config acceptance

**Requirement:** `recv_cookie_auth_reply()`, on `AUTH__REP__OK`, MUST
validate (failing with `ERR_AUTH_FAIL` and NOT installing `ws->user_config`
or `ws->tun_fd` otherwise): `msg->vname`, `msg->config`, `msg->user_name`
all non-NULL; `msg->sid.len == sizeof(ws->sid)`;
`msg->session_id.len == sizeof(ws->session_id)`;
`msg->secmod_addr.len <= sizeof(ws->secmod_addr)`; and that
`tun_claim(ws->tun_fd)` succeeds for the fd received via
`send_socket_msg_to_worker` (REQ-IPC-023). Any failure MUST result in
`ERR_AUTH_FAIL` and the worker exiting via `cookie_authenticate_or_exit()`'s
`exit_worker(ws)` path — never falling through to `tun_mainloop` with a
partially-populated `ws->user_config`.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-auth.c:721-867, src/worker-auth.c:1024-1060
**Acceptance:** [SEC] negative, local — (requires fault injection in main or
a test double for `AUTH_COOKIE_REP`) send `AUTH__REP__OK` with `sid.len`
one byte short of `SID_SIZE`; confirm the worker treats this as
`ERR_AUTH_FAIL`, never sets `ws->sid_set = 1`, and exits rather than
proceeding into `connect_handler`.
**Links:** REQ-IPC-023, REQ-IPC-024

### REQ-WORKER-AUTH-006 — user_config from AuthCookieReplyMsg is a borrowed pointer; freed only on the error path

**Requirement:** On `AUTH__REP__OK`, `ws->user_config = msg->config` MUST
alias memory owned by the unpacked `AuthCookieReplyMsg` (`msg`) for the
remainder of the worker's lifetime — `recv_cookie_auth_reply()` MUST NOT
call `auth_cookie_reply_msg__free_unpacked(msg, &pa)` on the success path.
On any error path (`ret < 0`), it MUST free `msg` and set
`ws->user_config = NULL` to avoid a dangling pointer.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-auth.c:856-866 (comment explicitly documents this
lifetime contract)
**Acceptance:** [SEC] This is a memory-safety invariant rather than a
behaviorally-observable one, and is covered by the existing `asan/clang/Fedora`
CI job (.gitlab-ci.yml:403-414) rather than a dedicated test. That job runs
with `DISABLE_ASAN_BROKEN_TESTS=1`, which `tests/common.sh:33-36` translates
into `ISOLATE_WORKERS=false` — i.e. worker processes run under ASAN/LSAN
instrumentation instead of seccomp isolation. `recv_cookie_auth_reply()` is
called from `auth_cookie_request()` (src/worker-auth.c:1102) on every
successful connection, and `ws->user_config` is dereferenced throughout
`worker-vpn.c` for the life of the worker, so the `AUTH__REP__OK` success
path (and the subsequent free of `msg`/`ws->user_config` at worker exit) is
exercised by every CONNECT-flow `root_scripts` test (e.g.
`test-cookie-timeout`, `traffic`) that job runs. A pass of `asan/clang/Fedora`
with no LeakSanitizer/ASAN report against `recv_cookie_auth_reply` or
`ws->user_config` is sufficient acceptance; no new test required.
**Links:** —

### REQ-WORKER-AUTH-007 — `ws_switch_auth_to_next()` gates every worker-initiated reset to `S_AUTH_INACTIVE`; each fallback strictly advances or fails closed

**Requirement:** `post_auth_handler()` MUST NOT reset `ws->auth_state` to
`S_AUTH_INACTIVE` (and thereby re-send `CMD_SEC_AUTH_INIT` on the current
connection) except immediately after a successful call to
`ws_switch_auth_to_next(ws)` (return value non-zero). There are exactly two
such call sites, and no other code path may perform this reset:
  - **Missing certificate** (`src/worker-auth.c:1744-1755`): while still in
    the `ws->auth_state == S_AUTH_INACTIVE` branch, if `AUTH_TYPE_CERTIFICATE`
    is selected and `ws->cert_auth_ok == 0`, the fallback fires *before* this
    attempt's `CMD_SEC_AUTH_INIT` is ever built or sent
    (`send_msg_to_secmod(..., CMD_SEC_AUTH_INIT, ...)` is at
    `src/worker-auth.c:1823-1834`, after this check) — sec-mod has no
    `client_entry_st` for this attempt at all.
  - **GSSAPI ticket verification failure** (`src/worker-auth.c:1932-1941`):
    after a `CMD_SEC_AUTH_INIT`/`CMD_SEC_AUTH_CONT` round-trip to sec-mod for
    `AUTH_TYPE_GSSAPI` returns `ret < 0`, the fallback fires *after* sec-mod
    has already created a `client_entry_st` for this pid and set its status
    to `PS_AUTH_FAILED` (`handle_sec_auth_res()`,
    `src/sec-mod-auth.c:435-441`). The immediately following
    `CMD_SEC_AUTH_INIT` for the next method is therefore a second
    `SEC_AUTH_INIT` on the same worker pid, which is the specific case
    REQ-SECMOD-SESSION-007 requires sec-mod to special-case (replace the
    `PS_AUTH_FAILED` entry rather than reject the request).

  `ws_switch_auth_to_next()` (`src/worker-auth.c:140-158`) sets
  `ws->selected_auth->enabled = 0` on the failed method before searching for
  the next enabled one — `ws->selected_auth` points into
  `WSSCONFIG(ws)` (`&ws->vhost->static_config`), the worker's own
  process-private copy of the vhost's auth-method list (received at worker
  startup; not shared with other workers or with main/sec-mod), so a method
  once disabled by a fallback is never reselected for the remainder of this
  connection, and disabling it has no effect on any other client's
  connection. If no other enabled method remains, `ws_switch_auth_to_next()`
  returns 0 and both call sites `goto auth_fail` instead of resetting to
  `S_AUTH_INACTIVE` — a connection can therefore never loop indefinitely
  through fallbacks, and (as a consequence relevant to
  REQ-SECMOD-SESSION-007) a single worker pid can cause sec-mod to replace a
  `PS_AUTH_FAILED` entry at most once per distinct GSSAPI-then-something-else
  fallback on that connection, not repeatedly.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-auth.c:140-158 (`ws_switch_auth_to_next`);
src/worker-auth.c:1744-1755, 1932-1941 (the two call sites);
src/sec-mod-auth.c:435-441 (`handle_sec_auth_res`, `PS_AUTH_FAILED`
transition); src/worker.h:223-224 (`WSRCONFIG`/`WSSCONFIG`)
**Acceptance:** positive, `tests/test-cert-opt-pass` — connecting without a
client certificate to a vhost configured with `auth = "certificate"` falling
back to a password method completes authentication via the pre-secmod
fallback branch. positive, `tests/test-gssapi-opt-pass` — a failed GSSAPI
attempt followed by a password fallback on the same connection completes
authentication via the post-secmod fallback branch (this is also
REQ-SECMOD-SESSION-007's acceptance test, from the sec-mod side of the same
exchange). [SEC] negative — configure a vhost with only `auth = "gssapi"`
(no fallback method enabled); confirm a failed GSSAPI attempt reaches
`auth_fail` (connection terminated) rather than resetting to
`S_AUTH_INACTIVE` and re-prompting.
**Links:** REQ-SECMOD-SESSION-007, REQ-AUTH-AUTH-031, REQ-AUTH-AUTH-032

### REQ-WORKER-AUTH-008 — A missing client certificate is logged at `LOG_ERR` only when certificate authentication was mandatory

**Requirement:** `verify_certificate_cb()` MUST NOT log
`GNUTLS_E_NO_CERTIFICATE_FOUND` at `LOG_ERR` when the certificate was merely
optional for this vhost (`WSRCONFIG(ws)->cisco_client_compat != 0` or
`WSRCONFIG(ws)->cert_req != GNUTLS_CERT_REQUIRE`, per REQ-AUTH-INIT-005) —
log at `LOG_INFO` instead and return `0` so authentication falls back to the
next method (REQ-WORKER-AUTH-007). `LOG_ERR` is reserved for
`cert_req == GNUTLS_CERT_REQUIRE`, where the missing certificate is fatal.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/tlslib.c:292-385 (`verify_certificate_cb`)
**Acceptance:** positive, `tests/test-cert-opt-pass` — connecting without a
client certificate to a vhost with `auth = "plain[...]"`,
`enable-auth = "certificate"` MUST NOT produce a `LOG_ERR` "no certificate
was found" line, but MUST still produce one at `LOG_INFO`. No dedicated
negative test: for `cert_req == GNUTLS_CERT_REQUIRE`, GnuTLS itself rejects
the handshake before `verify_certificate_cb()` runs at all, so that branch
isn't reachable via the standard connection path.
**Links:** REQ-AUTH-INIT-005, REQ-WORKER-AUTH-007

---

## SEC

### REQ-WORKER-SEC-001 — Private-key operations are marshaled to sec-mod; the worker never holds the private key

**Requirement:** `key_cb_sign_data_func`, `key_cb_sign_hash_func`,
`key_cb_sign_func`, and `key_cb_decrypt_func` (installed via
`gnutls_privkey_import_ext4`/`_ext2` with
`GNUTLS_PRIVKEY_IMPORT_AUTO_RELEASE`) MUST each call
`key_cb_common_func()`, which sends `CMD_SEC_SIGN_DATA` /
`CMD_SEC_SIGN_HASH` / `CMD_SEC_SIGN` / `CMD_SEC_DECRYPT` to sec-mod over
`cdata->sa` (the sec-mod socket address recorded at certificate-load time)
and returns sec-mod's result — the `gnutls_privkey_t` registered in the
worker's TLS credentials holds no exploitable key material, only `cdata`
(vhost name, key index, socket address).
**Strength:** MUST
**Status:** DERIVED
**Source:** src/tlslib.c:793-836, src/tlslib.c:893-930; REQ-IPC-050
**Acceptance:** [SEC] negative, local — after worker startup (post
`drop_privileges`+seccomp), search the worker's heap/memory for the PEM
private key's byte pattern (e.g. via a debug build that logs the key,
compared against `/proc/<pid>/maps` + `gcore`); confirm it is absent — only
sec-mod's process memory contains it. This is the core privilege-boundary
invariant restated from the worker's perspective; REQ-IPC-050 covers the
IPC framing.
**Links:** REQ-IPC-050

### REQ-WORKER-SEC-002 — TLS session resumption data is size-capped before being sent to sec-mod

**Requirement:** `resume_db_store()` MUST reject (return
`GNUTLS_E_DB_ERROR` without contacting sec-mod) any resumption `data.size >
MAX_SESSION_DATA_SIZE` or `key.size > GNUTLS_MAX_SESSION_ID`.
`resume_db_fetch()`/`resume_db_delete()` MUST similarly reject
`key.size > GNUTLS_MAX_SESSION_ID` before sending `RESUME_FETCH_REQ`/
`RESUME_DELETE_REQ`.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-resume.c:82-206
**Acceptance:** [SEC] negative, unit — call `resume_db_store` with a
`gnutls_datum_t` larger than `MAX_SESSION_DATA_SIZE`; confirm it returns
`GNUTLS_E_DB_ERROR` and `connect_to_secmod()` is never called (no socket
opened). This bounds the size of data sec-mod must store per session
(REQ-IPC-060) and prevents a malicious/buggy TLS stack from using session
tickets as an amplification vector against sec-mod's memory.
**Links:** REQ-IPC-060, REQ-IPC-061

### REQ-WORKER-SEC-003 — DTLS-PSK key is derived per-session via gnutls_prf from the already-authenticated TLS master secret

**Requirement:** `setup_dtls_psk_keys()` MUST derive the DTLS-PSK key via
`gnutls_prf(ws->session, ..., PSK_LABEL, ...)` over the existing
(authenticated) CSTP TLS session — it MUST NOT proceed
(`oclog(...); return -1`) if `ws->session == NULL` (no CSTP session to
derive from). The legacy DTLS path (`setup_legacy_dtls_keys`) similarly
requires `ws->req.selected_ciphersuite != NULL`, failing otherwise.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:273-381
**Acceptance:** unit, local — attempt DTLS setup before CSTP TLS handshake
completes (`ws->session == NULL`); confirm `setup_dtls_psk_keys` returns -1
and no DTLS session is established. This ensures the DTLS channel is always
cryptographically bound to an already-authenticated TLS session — a DTLS
channel cannot be the *first* authenticated channel for a worker.
**Links:** —

### REQ-WORKER-SEC-004 — Ban-score reports to main are advisory for final reports; main's verdict on non-final reports is enforced by immediate worker exit

**Requirement:** `ws_add_score_to_ip()` MUST send a `WORKER_BAN_IP`
(`BanIpMsg`) to main and act on `BanIpReplyMsg` (REQ-IPC-080) as follows:
the worker holds no ban database and cannot itself decide whether an IP is
banned — that decision is made by main (`add_str_ip_to_ban_list`,
`check_if_banned`, REQ-MAIN-SEC-002..007). For a **final** report
(`final == 1`, sent only from `exit_worker_reason()` when the worker has
already decided to exit for `reason`/`discon_reason`), the worker MUST NOT
let `reply->reply` alter that already-decided exit. For a **non-final**
report (`final == 0`, e.g. on a scoring event during an active session),
the worker MUST treat `reply->reply != AUTH__REP__OK` as main's
instruction to terminate the *current* connection immediately
(`exit(EXIT_FAILURE)`) — main is the sole authority on whether the ban
threshold (`max_ban_score`) has been exceeded, but the worker enforces that
single verdict locally.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:479-531 (`ws_add_score_to_ip`: `if (final == 0
&& reply->reply != AUTH__REP__OK) exit(EXIT_FAILURE);`); src/worker-vpn.c:600-618
(`exit_worker_reason` — calls `ws_add_score_to_ip(ws, 0, 1, reason)` only
after unconditionally committing to `talloc_free(ws->main_pool)` +
`worker_exit(EXIT_FAILURE)`, which execute regardless of `reply->reply`);
src/worker-kkdcp.c:153 (`ws_add_score_to_ip(ws,
WSRCONFIG(ws)->ban_points_kkdcp, 0, 0)` — the only `final == 0` call site);
src/ipc.proto:209-214 (`ban_ip_reply_msg.reply` comment: "whether to
disconnect the user"); src/main-worker-cmd.c:298-310 (`CMD_BAN_IP` handler —
`reply.reply = AUTH__REP__FAILED` iff `add_str_ip_to_ban_list()` reports the
score now exceeds `max_ban_score`, else `AUTH__REP__OK`)
**Acceptance:** [SEC] Confirmed by tracing both call sites of
`ws_add_score_to_ip`:
  - **Final report** (`exit_worker_reason`, `final=1`): the `exit()` check
    at worker-vpn.c:525 is gated on `final == 0`, so `reply->reply` has no
    effect — the worker exits for the reason it already had, independent of
    the ban reply. Positive test: drive a session to `exit_worker_reason`
    with `ws->ban_points > 0` while main's reply is `AUTH__REP__FAILED`;
    confirm the worker's exit code/log reflects `discon_reason`, not the
    ban reply.
  - **Non-final report** (`worker-kkdcp.c`, `final=0`): if main replies
    `AUTH__REP__FAILED` (max-ban-score exceeded for this IP), the worker
    calls `exit(EXIT_FAILURE)` immediately, tearing down the current
    connection. Positive test: configure a low `max-ban-score`, trigger
    repeated `ban_points_kkdcp`-scoring KKDCP requests from one IP; confirm
    the worker exits once main reports `AUTH__REP__FAILED`, and that the
    *next* connection attempt from that IP is rejected by main per
    REQ-MAIN-SEC-002..007 (the ban now applies to future connections too,
    not just this one).
  - Negative: confirm a worker cannot use `BanIpReplyMsg` to learn ban-list
    state for *other* IPs — `ban_ip_msg.ip = ws->remote_ip_str` is always the
    worker's own peer address (worker-vpn.c:500), so the reply is scoped to
    that single IP only.
**Links:** REQ-IPC-080, REQ-MAIN-SEC-002, REQ-MAIN-SEC-005

---

## NET

### REQ-WORKER-NET-001 — Virtual host selection from TLS SNI happens before credentials are set, and falls back to default vhost

**Requirement:** `hello_hook_func()` (or its `peek_client_hello` fallback
for GnuTLS < 3.4) MUST call `find_vhost(ws->vconfig, hostname)` using the
TLS ClientHello's `server_name` extension (parsed via manual
`SKIP8`/`SKIP16` traversal of the handshake message, bounds-checked against
`msg->size` and `sizeof(ws->buffer) - 1` at each step), and MUST call
`SET_VHOST_CREDS` (selecting the matching vhost's certificate/key
credentials for the handshake) regardless of whether a matching vhost was
found — falling back to the default vhost. A client requesting an unknown
hostname MUST NOT cause the handshake to abort; it proceeds with the
default vhost's credentials (logged at `LOG_INFO`).
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:671-836
**Acceptance:** unit, local — connect with SNI set to a hostname not
matching any configured vhost; confirm the handshake completes using the
default vhost's certificate, and the server logs "client requested hostname
... does not match known vhost". [SEC] negative — send a ClientHello with a
server_name extension whose declared length (`hsize`) would read past
`msg->size` or past `sizeof(ws->buffer)`; confirm `hello_hook_func` detects
this (`hsize == 0 || hsize + pos > msg->size || hsize > sizeof(ws->buffer) -
1`) and aborts SNI parsing (`goto finish`) without an out-of-bounds
`memcpy`.
**Links:** —

### REQ-WORKER-NET-002 — connect_handler only accepts the literal CONNECT target /CSCOSSLC/tunnel

**Requirement:** `connect_handler()` MUST respond `404` and close the
connection (`cstp_fatal_close` + `exit_worker`) for any CONNECT request
whose `req->url` is neither `/CSCOSSLC/tunnel` nor `CSCOSSLC/tunnel`
(the latter accommodating a known Clavister Android client defect). This
check MUST happen after `cookie_authenticate_or_exit()` — i.e. an
unauthenticated client gets the cookie-auth error response, not a 404,
regardless of the URL it requested.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:2075-2085
**Acceptance:** negative, local — with a valid cookie, send
`CONNECT /not-the-tunnel-path HTTP/1.1`; confirm `404` and connection
close. With an invalid/absent cookie and the same bad path, confirm the
cookie-auth error (REQ-WORKER-AUTH-005) is returned, not `404` — ordering
matters for camouflage (REQ-WORKER-AUTH-004).
**Links:** REQ-WORKER-AUTH-004, REQ-WORKER-AUTH-005

### REQ-WORKER-NET-003 — DTLS is enabled only if UDP is configured, not disabled by user config, and a TLS master secret was captured

**Requirement:** `connect_handler()` MUST set
`DTLS_ACTIVE(ws)->udp_state = DTLS_INACTIVE(ws)->udp_state = UP_WAIT_FD`
(enabling DTLS) only if ALL of: `WSSCONFIG(ws)->udp_port != 0`,
`!WSRCONFIG(ws)->no_udp` (REQ-IPC AUTH_COOKIE_REP `config.no_udp`,
REQ-WORKER-AUTH-005), and `req->master_secret_set != 0` (the TLS handshake
exposed a master secret via the `SSLKEYLOGFILE`-style hook). If any
condition fails, DTLS MUST remain `UP_DISABLED` and `ws->master_secret`
MUST NOT be populated from `req->master_secret`.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:2157-2168
**Acceptance:** unit, local — (a) set `no_udp` for a user (via sec-mod
per-user config) and confirm `X-DTLS-*` headers are absent / DTLS never
activates for that session even though `udp-port` is globally configured;
(b) configure `udp-port = 0` and confirm the same.
**Links:** REQ-WORKER-SEC-003

### REQ-WORKER-NET-004 — The event loop reads bursts from the TUN device, the TLS connection and the DTLS sessions

**Requirement:** For each wakeup of the event loop, `tun_watcher_cb()` MUST
read up to `READ_BURST_MAX` packets from the TUN device, `tls_watcher_cb()`
up to `READ_BURST_MAX` CSTP records from the TLS connection, and
`dtls_watcher_cb()` up to `READ_BURST_MAX` records from its DTLS session, so
that the worker does not make one `epoll_wait()` call per packet (#423) and
the client's records do not wait behind TUN bursts (#762). Each loop MUST
stop as soon as nothing more is ready, and the TLS and DTLS loops also once
`tun_enqueue_write()` has paused the input watchers, as a further packet
would find the TUN write slot busy and be dropped. The DTLS loop MUST also
stop once its session has ended (REQ-WORKER-NET-007).
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:113-116 (`READ_BURST_MAX`), src/worker-vpn.c:1674-1676
and src/worker-vpn.c:1811-1813 (`dtls_mainloop()` and `tls_mainloop()` report
whether they read a record), src/worker-vpn.c:3136-3160 (`tls_watcher_cb`),
src/worker-vpn.c:3162-3181 (`tun_watcher_cb`), src/worker-vpn.c:3183-3214
(`dtls_watcher_cb`); src/worker-vpn.c:2641, src/tun.c:755 and
src/worker-misc.c:142 (non-blocking TLS socket, TUN device and UDP socket)
**Acceptance:** positive, CI (root) — `tests/test-cstp-burst`: CSTP records
sent back to back are all answered while the client sends nothing more, so
a loop that waited for one more record would hold back the last reply.
Negative, CI (root) — the same test: a malformed record within a burst still
ends the session (REQ-PROTO-DATA-001). The TUN and DTLS loops are exercised
by every test that sends traffic through the tunnel.
**Links:** REQ-PROTO-DATA-001, REQ-WORKER-NET-007

### REQ-WORKER-NET-005 — GnuTLS keeps the worker's TLS session in user space, even when its configuration enables kernel TLS

**Requirement:** The worker MUST give the TLS session of the client's
connection its own pull function, which reads as GnuTLS's default one does
(`recv()` on the connection), so that GnuTLS never hands the session to the
kernel (kTLS). The worker does not work on kTLS sessions (#766); among
other problems, with GnuTLS 3.8.13 `gnutls_record_recv_packet()`, which reads
the tunnel's packets, has no kTLS path
(https://gitlab.com/gnutls/gnutls/-/work_items/1968). A GnuTLS built with
kTLS enables it when its system-wide configuration has `ktls = true`, offers
applications no documented way to keep it off, and does not enable it on a
session that has its own pull or push function (lib/handshake.c:2881-2889 in
GnuTLS 3.8.13). This requirement MUST be re-validated when GnuTLS fixes that
issue or documents such a way.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:863-873 (`tls_pull`), src/worker-vpn.c:981
**Acceptance:** local, manual (root, a GnuTLS built with kTLS, the `tls`
kernel module) — with `ktls = true` in the `[global]` section of the GnuTLS
configuration, `gnutls-cli` gets kTLS on its connection to the server
(`ss -ti` lists `tcp-ulp-tls` on its socket), while the server's end of a
VPN session's connection has no `tls` ULP and the tunnel carries traffic.
**Links:** REQ-WORKER-INIT-005

### REQ-WORKER-NET-006: The DTLS handshake starts only after setup completes, and processes the buffered ClientHello without a new socket event

**Requirement:** DTLS setup, including MTU initialization, MUST complete before the first handshake step executes. The buffered ClientHello MUST be processed without requiring another socket-readiness notification. Note: Because the initial ClientHello packet is already read into the internal buffer, a new I/O event will never trigger and DTLS session will fail to establish if the code waits for it.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:dtls_mainloop()
**Acceptance:** local — (a) Confirm by call graph inspection that all execution logic within `case UP_SETUP:` in `dtls_mainloop()` fully completes before proceeding to `case UP_HANDSHAKE:`. (b) Connect a client to the server and check that DTLS session is established.
**Links:** —

### REQ-WORKER-NET-007: Ended, failed or replaced DTLS sessions and sockets leave no watcher or open socket behind

**Requirement:** When a DTLS session reaches EOF, fails its handshake, fails with a DTLS error (REQ-WORKER-NET-009), or is replaced, or its socket is replaced by one main forwards, the worker MUST stop its watcher and close the old socket; a replaced socket's watcher moves to the new socket, and stays paused if `tun_enqueue_write()` paused it. A UDP socket that main forwards without a ClientHello (`hello = 0`) carries records of an existing session; the worker MUST close it unless the active DTLS session is established (`UP_ACTIVE` or `UP_INACTIVE`) and decrypts the socket's first record, so that the records a client keeps sending after its session ended do not leave a socket behind.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:dtls_mainloop(), dtls_stop(), dtls_fail(), dtls_set_socket(); src/worker-misc.c:recv_from_new_fd(), handle_commands_from_main()
**Acceptance:** local — (a) Confirm by code inspection that the watcher is stopped and its associated socket is closed when `gnutls_record_recv_packet()` returns `0` (EOF), when the DTLS handshake fails, and in `dtls_fail()`. CI (TUN) — `tests/test-dtls-error-fallback`: (b) after the server's DTLS session fails, while the client still sends DTLS records, the server logs that it discarded the forwarded UDP socket and the worker holds no UDP socket (`ss -uanp`); (c) after the client establishes a new DTLS session, the worker holds only one UDP socket. CI (TUN) — `tests/test-dtls-port-change`: (d) with an established DTLS session and a DTLS DPD of 90 seconds, change the client's UDP source port with stateless `nft` rewrites in its namespace, as a NAT rebinding would; the worker accepts the socket main forwards, pings through the tunnel succeed over DTLS, and the worker holds one UDP socket, connected to the new port.
**Links:** REQ-WORKER-NET-009

### REQ-WORKER-NET-008 — A full-tunnel session is told to send all DNS queries through the VPN

**Requirement:** In its CONNECT response the worker MUST send
`X-CSTP-Tunnel-All-DNS: true` when the session is a full tunnel — its
`route` list is empty, which is also how main hands over a `route` that
requests the default route (REQ-CONFIG-CFG-013) — whatever the value of
`tunnel-all-dns`. For
any other session it MUST send `X-CSTP-Tunnel-All-DNS` with the session's
`tunnel-all-dns` value: the user's or group's if its file sets it, the
vhost's otherwise, `false` if neither sets it. The header tells AnyConnect
clients to send every DNS query to the `X-CSTP-DNS` servers through the VPN,
even when split tunneling is in use; a full tunnel already sends all its
traffic through the VPN, and the header keeps DNS queries out of its
`no-route` networks. The OpenConnect client does not use the header.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c (`connect_handler`, "X-CSTP-Tunnel-All-DNS");
doc/sample.config `tunnel-all-dns`
**Acceptance:** CI (TUN) — `tests/test-route-default`, reading the CONNECT
reply with `oc-client.py connect`: (a) a vhost with `route = default` and without
`tunnel-all-dns` sends `true`; (b) a vhost with no `route` sends `true`;
(c) a vhost with `route = default` and `tunnel-all-dns = false` sends
`true`; (d) a user file with `route = default` and `tunnel-all-dns = false`
sends `true`; (e) negative: a vhost with a split `route` and without
`tunnel-all-dns` sends `false`; (f) a vhost with a split `route` and
`tunnel-all-dns = true` sends `true`. `tests/test-user-config` keeps
checking that a user's `tunnel-all-dns` overrides the vhost's on a split
tunnel.
**Note:** before this requirement only a `route = default` in a user's or
group's file, or from RADIUS, sent `true` regardless of `tunnel-all-dns`; a
vhost full tunnel sent the `tunnel-all-dns` value, by default `false`,
although `doc/sample.config` has described `true` as the default for a
default route since the option was added. An explicit
`tunnel-all-dns = false` has no effect on a full tunnel.
**Links:** REQ-CONFIG-CFG-013, REQ-PROTO-CONN-007

### REQ-WORKER-NET-009: A DTLS error ends only that DTLS session; the VPN session continues over CSTP

**Requirement:** DTLS is a supplementary channel next to CSTP. When a fatal GnuTLS error occurs on a DTLS session — while sending data, a DPD request or a DPD response, while receiving, or in a rehandshake — or a client requests a DTLS rehandshake sooner than half of `rekey-time` after the last one, or the setup of a new DTLS session fails, the worker MUST end that DTLS session only (REQ-WORKER-NET-007) and MUST NOT terminate the VPN session. Packets that would have used that DTLS session MUST be sent over CSTP, and the worker MUST accept a new DTLS session from the client. A data packet whose DTLS send failed MUST be sent over CSTP instead of being dropped. Errors on the CSTP session or the TUN device, and a client disconnect, terminate the VPN session as before.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:dtls_fail(), dtls_mainloop(), tun_mainloop(), periodic_check(), parse_data(), dtls_watcher_cb()
**Acceptance:** CI (TUN) — `tests/test-dtls-error-fallback`: (a) with an established DTLS session, make the server's UDP sends fail (`nft` drop on output, `sendto()` returns `EPERM`); the worker's ID in `occtl show user` is unchanged and pings through the tunnel succeed; (b) after the drop rule is removed, the client establishes a new DTLS session in the same worker. `tests/test-dtls-rehandshake` covers the rehandshake (REQ-WORKER-NET-010). local — confirm by code inspection that the too-early rehandshake and the DTLS setup failure paths in `dtls_mainloop()`, and a failed send of a DTLS DPD response in `parse_data()`, end only the DTLS session.
**Note:** before this requirement these errors terminated the worker, and with it the CSTP connection (#774).
**Links:** REQ-WORKER-NET-007, REQ-WORKER-NET-010

### REQ-WORKER-NET-010: A DTLS rehandshake runs as event-loop steps and does not hold up CSTP or TUN traffic

**Requirement:** When a client requests a DTLS rehandshake, the worker MUST run it in the `UP_HANDSHAKE` state of that DTLS session, one non-blocking `gnutls_handshake()` step per event, with the same error handling as the handshake of a new DTLS session; it MUST NOT loop until the handshake finishes. While the rehandshake runs, packets for that session MUST be sent over CSTP, and CSTP and TUN traffic MUST continue to be processed. A completed rehandshake MUST return the session to `UP_ACTIVE` without making it the other DTLS slot; a failed one ends the DTLS session (REQ-WORKER-NET-009).
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:dtls_mainloop()
**Acceptance:** CI (TUN) — `tests/test-dtls-rehandshake` with `rekey-method = ssl`: (a) a client-initiated DTLS rehandshake completes ("DTLS rehandshake completed") and pings through the tunnel succeed; (b) once the server has received the first record of a later rehandshake, all further UDP between client and server is dropped (`nft` in the client namespace); pings through the tunnel succeed during the following 30 seconds and the worker's ID in `occtl show user` is unchanged.
**Note:** before this requirement the rehandshake looped on `GNUTLS_E_AGAIN` over the non-blocking socket until it finished or timed out after 60 seconds, and the worker processed no other traffic meanwhile (#774).
**Links:** REQ-WORKER-NET-006, REQ-WORKER-NET-009, REQ-WORKER-NET-011

### REQ-WORKER-NET-011: A DTLS handshake that does not complete in time ends that DTLS session

**Requirement:** A DTLS handshake, of a new session or a rehandshake (REQ-WORKER-NET-010), that has not completed within the total timeout set by `gnutls_dtls_set_timeouts()` in `setup_dtls_connection()` (60 seconds) MUST end that DTLS session (REQ-WORKER-NET-009), also when the client sends nothing further. `periodic_check()` MUST therefore run a handshake step for every DTLS session in `UP_HANDSHAKE`, so that GnuTLS reports the timeout at most `PERIODIC_CHECK_TIME` seconds after it expires.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:periodic_check(), dtls_mainloop()
**Acceptance:** CI (TUN) — `tests/test-dtls-rehandshake`, continuing REQ-WORKER-NET-010 (b): (c) within 110 seconds of the rehandshake (the 60 second timeout, `PERIODIC_CHECK_TIME` and the 10 second period of the timer that calls `periodic_check()`) the server logs "error in DTLS handshake" with the GnuTLS timeout error, and the worker's ID is unchanged; (d) after the drop is removed, the client establishes a new DTLS session in that worker.
**Note:** before this requirement a handshake step ran only when a datagram arrived, so a handshake with a silent client stayed in `UP_HANDSHAKE` until the client set up a new DTLS session.
**Links:** REQ-WORKER-NET-009, REQ-WORKER-NET-010

### REQ-WORKER-NET-012: CSTP data selects CSTP for outbound VPN traffic

**Requirement:** When processing a CSTP record whose header and length have
passed validation, if the active DTLS channel is `UP_ACTIVE` and the record
type is `AC_PKT_DATA` or `AC_PKT_COMPRESSED`, the worker MUST immediately
mark that DTLS channel `UP_INACTIVE`, independently of the UDP idle age and
`switch-to-tcp-timeout`. Outbound VPN data MUST use CSTP while DTLS remains
inactive. CSTP keepalives, DPD requests or responses, and unknown packet
types MUST NOT by themselves make this channel selection. A client sends
VPN data over CSTP while DTLS is up only when DTLS stopped working for it
(e.g. the UDP path is blocked or broken), so that the worker keeps
serving that client over CSTP instead of sending into a DTLS channel the
client no longer receives; keepalives and DPD carry no such signal, as
the client sends them over CSTP also while DTLS works.
**Strength:** MUST
**Status:** DERIVED
**Source:** src/worker-vpn.c:parse_cstp_data(), parse_data(), tls_mainloop(),
tun_mainloop()
**Acceptance:** local — with active DTLS and no intervening DTLS record,
send a correctly framed CSTP data packet, then a negotiated compressed-data
packet in a separate run; confirm the next outbound VPN data uses CSTP
without waiting for a UDP idle interval. Check with recent UDP activity
and a nonzero `switch-to-tcp-timeout`, and with
`switch-to-tcp-timeout = 0`. Negative: with the outgoing idle switch
disabled, send CSTP keepalive, DPD request, DPD response and an unknown type
separately, then confirm outbound VPN data still uses DTLS. No automated
test currently distinguishes these channel-selection cases.
**Note:** The independent UDP-idle policy in `tun_mainloop()` remains
unchanged; a later DTLS record may reactivate DTLS. Framing validation does
not imply successful decompression or IP-payload validation.
**Links:** REQ-WORKER-NET-009, REQ-WORKER-NET-010, REQ-WORKER-NET-011

## Completeness notes

- **`worker-vpn.c` main loops** (`tls_mainloop`, `dtls_mainloop`,
  `tun_mainloop`, `parse_data`/`parse_cstp_data`/`parse_dtls_data`,
  ~2600 lines combined): the per-packet CSTP/DTLS framing and tun-bridging
  protocol is largely *protocol*-level (what bytes mean) rather than
  process-security — those requirements belong in
  `protocol/sources/anyconnect.md` (AC-CLIENT-*) and `protocol/unified.md`
  (REQ-PROTO-DATA-*), not here. `[UNDOCUMENTED: candidate
  REQ-WORKER-NET-* if a process-boundary-relevant invariant is found in
  these loops, e.g. bounds-checking of attacker-controlled length fields
  before `tun_enqueue_write`.]` How many packets or records the event loop
  reads per wakeup is REQ-WORKER-NET-004.
- **`worker-kkdcp.c`** (GSSAPI KKDCP proxying, 334 lines): not examined in
  this pass. `[UNDOCUMENTED: candidate REQ-WORKER-AUTH-* / REQ-WORKER-NET-*
  covering how KKDCP requests are validated/forwarded — this is a
  worker-to-KDC proxy path and warrants its own security review given it
  involves the worker making outbound network connections.]`
- **`worker-proxyproto.c`** (492 lines, PROXY protocol v1/v2 parsing): not
  examined. `[UNDOCUMENTED: candidate REQ-WORKER-NET-* — this is the
  worker-side counterpart to REQ-MAIN-INIT-005's open question about
  post-PROXY-header ban enforcement; also a natural place for
  length/bounds-checking requirements on attacker-controlled proxy headers.]`
- **`worker-svc.c`** (Cisco SVC/AnyConnect-specific binary protocol
  handling, 304 lines): deferred to `protocol/sources/anyconnect.md`
  (AC-CLIENT-*) per the project layout — this is client-compatibility
  protocol surface, not a process-isolation concern.
- **`worker-http.c`/`worker-http-handlers.c`** (HTTP parsing via llhttp,
  ~1187 lines combined): the HTTP request/response framing itself
  (header limits, method routing) is protocol-level;
  `MAX_HTTP_REQUESTS`/`requests_left` (src/worker-vpn.c:860) bounds the
  number of pipelined requests per TLS connection — `[UNDOCUMENTED:
  candidate REQ-WORKER-NET-* if this bound has security significance
  beyond resource exhaustion, e.g. preventing auth-state confusion across
  pipelined requests.]`
- **GSSAPI/KKDCP ASN.1 init** (`asn1_array2tree(kkdcp_asn1_tab, ...)`,
  src/worker.c:175-182): fatal on failure at startup; not analyzed further.
