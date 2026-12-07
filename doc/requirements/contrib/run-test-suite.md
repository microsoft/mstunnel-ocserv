---
title: test-suite runner in a virtme-ng guest
generator: requirements-elicitation
process: n/a
id-prefix: REQ-VNG
sources:
  - contrib/run-test-suite-vng.sh
  - tests/meson.build
  - tests/common.sh
  - tests/kerberos
  - contrib/test-run-test-suite-vng.sh
  - .gitlab-ci.yml
  - AGENTS.md
---

# Test-Suite Runner in a virtme-ng Guest

`contrib/run-test-suite-vng.sh` runs the ocserv test suite (`meson setup`,
`ninja`, `meson test`) inside a virtme-ng (vng) guest, so that the tests
requiring root, network namespaces and `/dev/net/tun` run without root on
the host and without modifying the host. It is a developer tool: it is not
installed, not run by CI, and is not part of ocserv's runtime behavior.

## Scope

**Core objective.** Let two kinds of invoker run the full test suite on a
Fedora host:

1. a developer at their own shell, who wants the quickest start and has
   access to the whole host filesystem (*host-root mode*);
2. an agent confined to a subset of the host — the invoking user's files,
   QEMU and `/dev/kvm` — that cannot read the host root filesystem
   (*rootfs mode*).

**Explicit constraints.**
- Invoking the script with no option MUST select rootfs mode with a default
  rootfs (REQ-VNG-CLI-001).
- Host-root mode MUST remain available as the alternative (REQ-VNG-CLI-001).
- A guest rootfs MUST live under `~/tmp/vng-roots/<name>/`
  (REQ-VNG-CFG-001).

**Implicit constraints.**
- `[IMPLICIT]` The host is Fedora with dnf5 (`dnf --use-host-config`), rpm
  and virtme-ng; the rootfs is built from the host's configured Fedora
  release and repositories.
- `[IMPLICIT: Linux-only]` vng boots a Linux kernel under QEMU; the tests'
  namespaces and TUN devices are Linux interfaces. No BSD equivalent is
  provided or expected (REQ-GEN-COMPAT-001: BSD is best-effort).
- `[IMPLICIT]` Creating or adding packages to a rootfs runs
  `dnf --installroot`, which requires root on the host; it is performed via
  `sudo`. An invoker without `sudo` (the agent) can therefore run rootfs mode
  only against a rootfs that is already complete (REQ-VNG-SEC-003).
- `[IMPLICIT]` The x86 kernel command line is limited to 2048 bytes; vng
  places its guest command there (REQ-VNG-ENV-004).

**In scope.** Mode selection, rootfs location and validation, dependency
provisioning (host and rootfs), what the guest can read and write, guest
preparation needed by the tests, environment forwarding, and where results
are written.

**Out of scope.** Build variants that need different `meson setup` options
(ASAN, UBSAN, coverage, `seccomp-trap`), which remain CI jobs; distributions
other than Fedora; architectures other than the host's; running individual
tests' logic (governed by `internal/testing.md`).

**Acceptance tests.** The automated acceptance criteria below are checked
by `contrib/test-run-test-suite-vng.sh`, run directly by a developer. It
replaces `vng`, `sudo` and `rpm` with logging stubs and points `HOME` at a
scratch directory, so it needs no root, KVM or network. Like the script it
tests, it lives in `contrib/` and is not registered in `tests/meson.build`:
REQ-GEN-TEST-001 governs the tests in `tests/`, which test ocserv itself.
Criteria marked *manual* need a real boot on a host with KVM.

## Glossary use

*Guest*, *host-root mode*, *rootfs mode*, *rootfs name* and *complete
rootfs* are defined in `doc/requirements/README.md`'s Glossary.

---

### REQ-VNG-CLI-001 — The script MUST run in rootfs mode with the rootfs named `default` unless `--host-root` is given, and in host-root mode when it is

**Requirement:** When invoked without `--host-root`, the script MUST run the
test suite in rootfs mode, using the rootfs named by `VNG_ROOT`, or the
rootfs named `default` when `VNG_ROOT` is unset or empty. When invoked with
`--host-root`, the script MUST run in host-root mode and MUST ignore
`VNG_ROOT`. These are the only two modes.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh option parsing (`HOST_ROOT`),
`VNG_ROOT` default
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with a stubbed
`vng`, (1) no option boots with `--root ~/tmp/vng-roots/default`; (2)
`VNG_ROOT=other` boots with `--root ~/tmp/vng-roots/other`; (3)
`--host-root` boots with `-r` and no `--root`, even with `VNG_ROOT` set.
local (no root, run directly)
**Links:** REQ-VNG-CFG-001

---

### REQ-VNG-CLI-002 — Tests MUST be selected only with `--tests`; without it, the full suite MUST run

**Requirement:** Each `--tests` option MUST take one value, either as the
next argument or as `--tests=<value>`, holding one or more test names
separated by commas; the option MAY be repeated. The script MUST pass the
names of every `--tests` option, unchanged and in order, as the test
arguments of `meson test` in the guest. When no `--tests` option is given,
`meson test` MUST run every registered test. A `--tests` option without a
value or with an empty value MUST be rejected as REQ-VNG-CLI-007 describes.
**Strength:** MUST / MAY
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh option parsing (`TESTS`), guest
script (`meson test ... "$@"`)
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with
`--tests test-pass,kerberos --tests=test-otp`, the `vng` stub receives
`test-pass`, `kerberos`, `test-otp` as the final three arguments; without
`--tests`, the last argument is the forwarded-environment argument;
negative: `--tests` with no value and `--tests=` each exit 2 without
starting the `vng` stub. local (no root, run directly)
**Links:** REQ-VNG-CLI-007

---

### REQ-VNG-CLI-003 — The script MUST exit with the guest's test-suite status, and non-zero without booting when its preconditions fail

**Requirement:** The script MUST exit with status 0 only when `meson setup`,
`ninja` and `meson test` all succeed in the guest, and otherwise with the
first non-zero status among them. When a precondition fails — `vng` not
installed, an invalid rootfs name (REQ-VNG-SEC-001), a missing or
incomplete rootfs under `--no-install` (REQ-VNG-CLI-005), or no kernel in
the rootfs — the script MUST print the reason to stderr and exit non-zero
without starting `vng`.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh guest script (`rc`), `resolve_root()`,
`check_root_packages()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: a stubbed `vng`
that exits 3 makes the script exit 3; negative: each precondition failure
above exits non-zero, prints a reason, and leaves the stub's call log
empty. local (no root, run directly)
**Links:** REQ-VNG-SEC-001, REQ-VNG-CLI-005

---

### REQ-VNG-CLI-004 — `--build-root` MUST create or refresh the rootfs and MUST NOT run the test suite

**Requirement:** With `--build-root`, the script MUST create the rootfs
named by `VNG_ROOT` (default `default`) if it does not exist, install every
package of REQ-VNG-ENV-001 into it, upgrade the packages already installed,
and exit; it MUST NOT start `vng`.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `build_root()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with stubbed
`sudo`, `--build-root` invokes `dnf --installroot=<root> ... install` and
`... upgrade` and never the `vng` stub. local (no root, run directly)
**Links:** REQ-VNG-ENV-001, REQ-VNG-SEC-004

---

### REQ-VNG-CLI-005 — `--no-install` MUST NOT invoke `sudo` or `dnf`; in rootfs mode it MUST fail when the rootfs is missing or incomplete

**Requirement:** With `--no-install`, the script MUST NOT invoke `sudo` or
`dnf`. In host-root mode it MUST then run with whatever is installed on the
host. In rootfs mode, if the rootfs does not exist or is not a complete
rootfs, it MUST list the missing packages (or state that the rootfs does not
exist), name `--build-root` as the remedy, and exit non-zero.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `INSTALL`, `check_root_packages()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — negative: with `--no-install`,
(1) a missing rootfs and (2) a rootfs whose stubbed `rpm --root` query
reports a package missing both exit non-zero, print the package or the
missing rootfs, and leave the `sudo` and `vng` stubs' call logs empty.
local (no root, run directly)
**Links:** REQ-VNG-ENV-001, REQ-VNG-SEC-003

---

### REQ-VNG-CFG-001 — A guest rootfs MUST be the directory `~/tmp/vng-roots/<name>/`, selected by name

**Requirement:** `VNG_ROOT` MUST be interpreted as a rootfs name, and the
rootfs MUST be the directory `${HOME}/tmp/vng-roots/<name>/`. The script
MUST pass only that directory's resolved path to `dnf --installroot`,
`chown` and `vng --root`.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `VNG_ROOTS_DIR`, `resolve_root()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with `HOME`
pointing at a temporary directory, `VNG_ROOT=fedora` boots with
`--root $HOME/tmp/vng-roots/fedora`. local (no root, run directly)
**Links:** REQ-VNG-SEC-001

---

### REQ-VNG-SEC-001 — The script MUST NOT use a rootfs whose name is a path or whose resolved location is outside `~/tmp/vng-roots/`

**Requirement:** The script MUST NOT create, modify or boot a rootfs when
`VNG_ROOT` contains `/`, is `.` or `..`, or when the physical path of
`~/tmp/vng-roots/<name>` (after resolving symlinks) is not a direct child
of the physical path of `~/tmp/vng-roots`. In each case it MUST exit
non-zero before invoking `sudo`, `dnf`, `chown` or `vng`, so that a
mistyped or hostile name cannot make the root-run `dnf`/`chown` act on, or
the guest read, an arbitrary host directory.
**Strength:** MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `resolve_root()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — negative: `VNG_ROOT` set to
`../x`, an absolute path, `..`, and a name that is a symlink to a directory
outside `~/tmp/vng-roots/` each exit non-zero with `--build-root` and
without it, leaving the `sudo` and `vng` stubs' call logs empty. local
(no root, run directly)
**Links:** REQ-VNG-CFG-001

---

### REQ-VNG-SEC-002 — In rootfs mode the guest MUST NOT be given any host path other than the rootfs, the source tree and the log directory, and MUST boot the rootfs's kernel

**Requirement:** In rootfs mode, the script MUST pass to `vng` the rootfs
as `--root`, the source tree read-only, and `LOG_DIR` read-write, and MUST
NOT pass any other host directory. The source tree and `LOG_DIR` MUST be
passed as their physical paths (every symlink resolved), because
virtiofsd does not follow a symlink given as the directory it exports, and
the guest then sees a mount point that is not a directory. It MUST boot the newest kernel image
installed in the rootfs (`<root>/usr/lib/modules/<version>/vmlinuz`,
highest version by `sort -V`), not the host's, so that an invoker who can
read only its own files, QEMU and `/dev/kvm` is able to run the suite.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `vng_args` (rootfs branch),
`KIMG`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with two kernel
images in a fake rootfs, the `vng` stub receives the higher version's
image after `-r`; invoked through a symlink to the source tree, with
`LOG_DIR` given through a symlink, the stub receives the physical paths of
both; negative: its arguments contain exactly one `--rodir`
(the source tree) and one `--rwdir` (`LOG_DIR`), and no host path outside
the rootfs, the source tree and `LOG_DIR`. Real boot: manual, on a host
with KVM.
**Links:** REQ-VNG-SEC-005

---

### REQ-VNG-SEC-003 — Rootfs mode with a complete rootfs MUST NOT invoke `sudo` or `dnf`

**Requirement:** In rootfs mode, when the rootfs exists and is a complete
rootfs, the script MUST NOT invoke `sudo` or `dnf`, so that an invoker
without root on the host can run the suite.
**Strength:** MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `check_root_packages()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — negative: with a fake
rootfs whose stubbed `rpm --root` query reports every package installed,
a run without `--no-install` leaves the `sudo` stub's call log empty.
local (no root, run directly)
**Links:** REQ-VNG-ENV-001

---

### REQ-VNG-SEC-004 — After the script installs packages into a rootfs, every file in it MUST be owned by the invoking user

**Requirement:** After every `dnf --installroot` run, the script MUST change
the owner and group of every file in the rootfs to the invoking user's,
because virtiofsd runs as that user and MUST be able to read every file
it serves to the guest.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `root_dnf()` (`chown -R`)
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with stubbed
`sudo`, each `dnf --installroot` invocation is followed by
`chown -R <uid>:<gid> <root>`. Real ownership: manual, `find <root>
! -user $(id -u)` prints nothing after `--build-root`.
**Links:** REQ-VNG-CLI-004

---

### REQ-VNG-SEC-005 — The guest's writes MUST NOT persist outside `LOG_DIR`

**Requirement:** The guest's root filesystem MUST be read-only to the
guest, with `/etc`, `/var` and, in rootfs mode, `/tmp` as overlays whose
writes are discarded when the guest exits; in rootfs mode the source tree
MUST be read-only. The only host directory the guest writes to MUST be
`LOG_DIR`, so that tests that modify system files (`tests/kerberos` edits
`/etc/hosts` and `/etc/krb5.conf`) leave neither the host nor the rootfs
changed.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `vng` invocation
(`--overlay-rwdir`, no `--rw`)
**Acceptance:** contrib/test-run-test-suite-vng.sh — negative: the `vng` stub's
arguments never contain `--rw`, and contain `--overlay-rwdir` for `/etc`
and `/var` in both modes and for `/tmp` in rootfs mode. Real run: manual,
after `kerberos` runs, the host's (or rootfs's) `/etc/hosts` has no
`kerberos.test` entry.
**Links:** REQ-VNG-SEC-002

---

### REQ-VNG-ENV-001 — The script MUST provision the build and test dependencies in the root the guest uses, unless `--no-install` is given

**Requirement:** The dependency set is the packages listed in the script's
`BUILD_PKGS` and `TEST_PKGS`; a rootfs additionally needs `ROOTFS_PKGS`
(kernel, modules, and the tools vng's guest init uses). Without
`--no-install`:
  (a) in host-root mode, the script MUST install on the host each package
      of the dependency set, plus `virtme-ng`, that `rpm -q` reports
      missing;
  (b) in rootfs mode, the script MUST query each package of the
      dependency set and `ROOTFS_PKGS` with `rpm --root <root> -q`, and
      when any is missing — or the rootfs does not exist — install them
      into the rootfs as REQ-VNG-CLI-004 does and query them again; if
      any is still missing, it MUST list those packages and exit
      non-zero without starting `vng`, and otherwise MUST proceed.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `install_missing()`,
`check_root_packages()`, `BUILD_PKGS`, `TEST_PKGS`, `ROOTFS_PKGS`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with stubbed
`rpm` reporting one package missing in the rootfs, the `sudo` stub logs a
`dnf --installroot` install naming that package; negative: when the
stubbed `rpm` still reports it missing afterwards, the script exits
non-zero, names it, and never starts the `vng` stub. local (no root, run directly)
**Links:** REQ-VNG-CLI-005, REQ-VNG-SEC-003

---

### REQ-VNG-ENV-002 — Before building, the guest MUST load `tun`, point `/dev/stdout` and `/dev/stderr` at each process's own descriptors, and give `/var/kerberos` an empty writable directory

**Requirement:** Before `meson setup`, the guest script MUST:
  (a) load the `tun` module, and exit non-zero if that fails, so that tests
      creating TUN devices do not fail with `Can't open /dev/net/tun`;
  (b) make `/dev/stdout` and `/dev/stderr` symlinks to `/proc/self/fd/1`
      and `/proc/self/fd/2`, because vng points them at single-writer
      virtio ports to the host terminal and output written to them (e.g.
      `KRB5_TRACE=/dev/stderr`) MUST reach the meson logs;
  (c) mount a tmpfs on `/var/kerberos`, and exit non-zero if that fails,
      because the host's `/var/kerberos/krb5kdc` is mode 0700 root and the
      overlay cannot copy up the files `tests/kerberos` overwrites.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh guest script
**Acceptance:** manual — a full run in each mode passes the TUN tests
(e.g. `test-ipv4-p2p`) and `kerberos`, and the kerberos test's
`testlog.txt` entry contains `KRB5_TRACE` lines. Not runnable without
KVM.
**Links:** REQ-VNG-ENV-005

---

### REQ-VNG-ENV-003 — The script MUST forward the test-suite environment variables to the guest's tests

**Requirement:** For each of `VERBOSE`, `COVERAGE`, `ISOLATE_WORKERS`,
`DISABLE_ASAN_BROKEN_TESTS` and `OCSERV_TEST_REQUIRE_MPTCP` that is set
and non-empty on the host, the script MUST set the same variable with the
same value in the guest environment of `meson test`, because vng does not
forward the host environment. Unset or empty variables MUST NOT be set in
the guest.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `test_env`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: with
`VERBOSE=1`, the `vng` stub receives ` VERBOSE=1` as the guest script's
environment argument; negative: without any of them it receives an empty
argument. local (no root, run directly)
**Links:** —

---

### REQ-VNG-ENV-004 — The guest command MUST be passed in a file so the kernel command line stays within 2048 bytes

**Requirement:** The script MUST write the guest commands to a file in
`LOG_DIR` and pass `vng` only `sh <file>` and its arguments, MUST remove
the file when the script exits, and MUST NOT pass the guest commands
inline, because vng places its command on the kernel command line, which
the kernel silently truncates beyond 2048 bytes, cutting vng's `init=` and
leaving the guest idle.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `GUEST_SCRIPT`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: the `vng` stub
receives `sh <LOG_DIR path>/.guest-script.sh` after `--`, the file exists
while the stub runs, and it is absent after the script exits. local (no root,
run directly)
**Links:** —

---

### REQ-VNG-ENV-005 — The script MUST enable the Kerberos tests exactly when the guest root has `krb5kdc`, and build OIDC when its libraries are present

**Requirement:** The script MUST pass `-Dkerberos-tests=true` to
`meson setup` when `/usr/sbin/krb5kdc` is executable in the root the guest
uses (the rootfs in rootfs mode, the host in host-root mode), and MUST NOT
pass it otherwise. It MUST pass `-Doidc-auth=auto`, so that OIDC is built
and tested only when its libraries are installed. It MUST append
`MESON_OPTIONS` after these.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `setup_options`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: a fake rootfs
with an executable `usr/sbin/krb5kdc` yields `-Dkerberos-tests=true` in
the setup-options argument; negative: one without it does not. local (no root,
run directly)
**Links:** REQ-VNG-ENV-002

---

### REQ-VNG-LOG-001 — The script MUST leave the run's meson logs, and the logs of daemons the tests start, in `LOG_DIR/meson-logs`

**Requirement:** Before booting, the script MUST remove any previous
`LOG_DIR/meson-logs`. After the tests, the guest MUST copy the build's
`meson-logs` directory to `LOG_DIR/meson-logs`, and copy each of
`/var/log/krb5kdc.log`, `/var/log/krb5libs.log` and `/var/log/kadmind.log`
that exists into it, because the guest discards `/var` on exit. The script
MUST print the path of `testlog.txt` before exiting. `LOG_DIR` defaults
to `<source tree>/vng-logs`.
**Strength:** MUST
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `LOG_DIR`, guest script
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: a stale
`LOG_DIR/meson-logs` is gone when the `vng` stub runs, and the script
prints `Logs: <LOG_DIR>/meson-logs/testlog.txt`. Log contents: manual,
after a real run.
**Links:** —

---

### REQ-VNG-ENV-006 — The script MUST create the guest's mount points in the rootfs even when its top directory is read-only, and MUST restore that directory's mode

**Requirement:** vng creates a `--rodir`/`--rwdir` mount point with
`mkdir` inside the read-only guest root, so the directories `/ocserv-src`
and `/ocserv-logs` MUST exist in the rootfs before `vng` starts. When
either is missing, the script MUST create it, both in `--build-root` and
before booting, also when the rootfs's top directory is not writable by
its owner (Fedora's `filesystem` package installs `/` as mode 0555), by
adding the owner's write permission for the duration of the `mkdir` only;
it MUST then restore the top directory's original mode, and MUST NOT
invoke `sudo` for this. When both exist, the script MUST NOT change the
top directory's mode.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `make_mount_points()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: a fake
complete rootfs whose top directory is mode 0555 and lacks both mount
points boots (the `vng` stub runs), has both mount points afterwards, and
its top directory is mode 0555 again; negative: the `sudo` stub's call log
stays empty. local (no root, run directly)
**Links:** REQ-VNG-SEC-002, REQ-VNG-SEC-003, REQ-VNG-CLI-004

---

### REQ-VNG-CLI-006 — `--help` MUST print the usage to stdout and exit 0 without doing anything else

**Requirement:** When `--help` is given, the script MUST print a usage text
to stdout naming both modes, every option (`--host-root`, `--tests`,
`--no-install`, `--build-root`, `--help`) and every environment variable it
reads, and MUST exit 0 without invoking `sudo`, `dnf`, `rpm` or `vng` and
without creating or removing any file.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh `usage()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — positive: `--help` exits
0 and its stdout names each option; negative: the `sudo` and `vng` stubs'
call logs stay empty and `~/tmp/vng-roots` is not created. local (no root,
run directly)
**Links:** REQ-VNG-CLI-007

---

### REQ-VNG-CLI-007 — The script MUST reject unknown options, non-option arguments and conflicting options before doing anything else

**Requirement:** When an argument is not one of the options of
REQ-VNG-CLI-006 (an argument not starting with `--`, such as a bare test
name, is not one), when `--tests` lacks a value, or when
`--build-root` is combined with `--host-root`, the script MUST print the
offending argument and a pointer to `--help` to stderr and exit 2, without
invoking `sudo`, `dnf`, `rpm` or `vng` and without creating or removing
any file.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** contrib/run-test-suite-vng.sh option parsing, `usage_error()`
**Acceptance:** contrib/test-run-test-suite-vng.sh — negative: `--bogus`,
`test-pass` (a bare name), `--tests` without a value, and
`--host-root --build-root` each exit 2, print `--help` on stderr, and leave
the `sudo` and `vng` stubs' call logs empty. local (no root, run directly)
**Links:** REQ-VNG-CLI-002, REQ-VNG-CLI-006
