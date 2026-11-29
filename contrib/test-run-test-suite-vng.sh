#!/bin/bash
#
# Copyright (C) 2026 Nikos Mavrogiannopoulos
#
# This file is part of ocserv.
#
# ocserv is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 2 of the License, or (at
# your option) any later version.
#
# ocserv is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

# Checks contrib/run-test-suite-vng.sh against
# doc/requirements/contrib/run-test-suite.md (REQ-VNG-*). vng, sudo and rpm
# are replaced by stubs that log their arguments, and HOME points at a
# scratch directory, so no VM is booted, nothing runs as root, and the real
# ~/tmp/vng-roots is never touched. Not part of the meson test suite; run
# it directly: contrib/test-run-test-suite-vng.sh

CONTRIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${CONTRIB}/run-test-suite-vng.sh"
REPO="$(cd "${CONTRIB}/.." && pwd)"

if ! test -x "${SCRIPT}"; then
	echo "FAIL: cannot find executable ${SCRIPT}"
	exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/test-run-vng.XXXXXX")" || exit 1
mkdir -p "${WORK}/bin"
trap 'rm -rf "${WORK}"' EXIT

# One argument per line, so tests can match whole arguments.
cat > "${WORK}/bin/vng" <<'EOF'
#!/bin/bash
printf '%s\n' "$@" > "${STUB_DIR}/vng.log"
script=""
prev=""
for a in "$@"; do
	test "$prev" = "sh" && test -z "$script" && script=$a
	prev=$a
done
# the guest script's path is a guest path; map it back for rootfs mode
host_script=$script
case "$script" in
/ocserv-logs/*) host_script="${LOG_DIR}/${script#/ocserv-logs/}" ;;
esac
test -f "$host_script" && echo yes > "${STUB_DIR}/guest-script-existed"
test -e "${LOG_DIR}/meson-logs" && echo yes > "${STUB_DIR}/stale-logs-seen"
exit "${VNG_STUB_RC:-0}"
EOF

# Logs each call; "installs" (clears the rpm missing list) when asked to.
cat > "${WORK}/bin/sudo" <<'EOF'
#!/bin/bash
echo "$*" >> "${STUB_DIR}/sudo.log"
if test "${SUDO_INSTALLS:-0}" = 1 && test "$1" = dnf; then
	: > "${STUB_DIR}/rpm-missing"
fi
exit 0
EOF

# rpm -E %fedora; rpm [--root R] -q --quiet PKG (missing if listed)
cat > "${WORK}/bin/rpm" <<'EOF'
#!/bin/bash
if test "$1" = "-E"; then
	echo 45
	exit 0
fi
pkg=${!#}
test -f "${STUB_DIR}/rpm-missing" &&
	grep -qx -- "$pkg" "${STUB_DIR}/rpm-missing" && exit 1
exit 0
EOF
chmod +x "${WORK}/bin/vng" "${WORK}/bin/sudo" "${WORK}/bin/rpm"

failures=0
fail() {
	echo "FAIL: $*"
	failures=$((failures + 1))
}

# setup_case: fresh HOME, logs and stub state for one case
setup_case() {
	CASE_HOME="${WORK}/home.$1"
	STUB_DIR="${WORK}/stub.$1"
	LOG_DIR="${WORK}/logs.$1"
	rm -rf "$CASE_HOME" "$STUB_DIR" "$LOG_DIR"
	mkdir -p "$CASE_HOME/tmp/vng-roots" "$STUB_DIR" "$LOG_DIR"
	: > "${STUB_DIR}/sudo.log"
	ROOTS="${CASE_HOME}/tmp/vng-roots"
}

# make_root NAME [nokernel] [nokdc]: a fake rootfs with two kernels
make_root() {
	local r="${ROOTS}/$1"
	mkdir -p "$r/usr/sbin"
	if test "$2" != nokernel; then
		for v in 6.9.0-1.fc45.x86_64 6.10.1-1.fc45.x86_64; do
			mkdir -p "$r/usr/lib/modules/$v"
			touch "$r/usr/lib/modules/$v/vmlinuz"
		done
	fi
	if test "$3" != nokdc; then
		printf '#!/bin/sh\n' > "$r/usr/sbin/krb5kdc"
		chmod +x "$r/usr/sbin/krb5kdc"
	fi
}

# run_script [VAR=value...] -- [script arguments...]
run_script() {
	local envs=()
	while test "$1" != "--"; do
		envs+=("$1")
		shift
	done
	shift
	env -u VNG_ROOT -u VERBOSE -u COVERAGE -u ISOLATE_WORKERS \
		-u DISABLE_ASAN_BROKEN_TESTS -u OCSERV_TEST_REQUIRE_MPTCP \
		-u MESON_OPTIONS \
		HOME="$CASE_HOME" PATH="${WORK}/bin:${PATH}" \
		STUB_DIR="$STUB_DIR" LOG_DIR="$LOG_DIR" "${envs[@]}" \
		"${SCRIPT_PATH:-$SCRIPT}" "$@" > "${STUB_DIR}/out" 2>&1
	RC=$?
}

vng_called() { test -f "${STUB_DIR}/vng.log"; }
sudo_called() { test -s "${STUB_DIR}/sudo.log"; }
vng_has() { grep -qxF -- "$1" "${STUB_DIR}/vng.log"; }
# vng_after ARG: the argument following ARG
vng_after() { grep -xF -A1 -- "$1" "${STUB_DIR}/vng.log" | sed -n 2p; }
vng_count() { grep -c -- "$1" "${STUB_DIR}/vng.log"; }

# --- REQ-VNG-CLI-001, CFG-001, SEC-002, SEC-003, SEC-005, ENV-003/4/5,
# LOG-001, CLI-002: default rootfs, complete, full run
setup_case default
make_root default
mkdir -p "${LOG_DIR}/meson-logs"
run_script VERBOSE=1 -- --tests test-pass,kerberos --tests=test-otp
test $RC = 0 || fail "default run: expected exit 0, got $RC: $(cat "${STUB_DIR}/out")"
if ! vng_called; then
	fail "default run: vng was not started"
else
	test "$(vng_after --root)" = "${ROOTS}/default" ||
		fail "default run: expected --root ${ROOTS}/default, got '$(vng_after --root)'"
	test "$(vng_after -r)" = "${ROOTS}/default/usr/lib/modules/6.10.1-1.fc45.x86_64/vmlinuz" ||
		fail "default run: expected the 6.10.1 kernel, got '$(vng_after -r)'"
	test "$(vng_count '^--rodir')" = 1 && vng_has "--rodir=/ocserv-src=${REPO}" ||
		fail "default run: expected exactly --rodir=/ocserv-src=${REPO}"
	test "$(vng_count '^--rwdir')" = 1 && vng_has "--rwdir=/ocserv-logs=${LOG_DIR}" ||
		fail "default run: expected exactly --rwdir=/ocserv-logs=${LOG_DIR}"
	vng_has --rw && fail "default run: vng got --rw"
	for d in /etc /var /tmp; do
		grep -xF -A1 -- --overlay-rwdir "${STUB_DIR}/vng.log" | grep -qxF "$d" ||
			fail "default run: no --overlay-rwdir $d"
	done
	tail -n 3 "${STUB_DIR}/vng.log" | tr '\n' ' ' | grep -qx "test-pass kerberos test-otp " ||
		fail "default run: --tests names not passed last: $(tail -n 3 "${STUB_DIR}/vng.log" | tr '\n' ' ')"
	vng_has " VERBOSE=1" || fail "default run: VERBOSE=1 not forwarded"
	grep -q -- "-Dkerberos-tests=true" "${STUB_DIR}/vng.log" ||
		fail "default run: krb5kdc in rootfs but no -Dkerberos-tests=true"
	test "$(vng_after --)" = sh || fail "default run: guest command is not 'sh <file>'"
	test -f "${STUB_DIR}/guest-script-existed" ||
		fail "default run: guest script file did not exist while vng ran"
	test -f "${STUB_DIR}/stale-logs-seen" &&
		fail "default run: stale meson-logs not removed before boot"
fi
test -e "${LOG_DIR}/.guest-script.sh" && fail "default run: guest script not removed"
sudo_called && fail "default run: complete rootfs but sudo was called: $(cat "${STUB_DIR}/sudo.log")"
grep -qxF "Logs: ${LOG_DIR}/meson-logs/testlog.txt" "${STUB_DIR}/out" ||
	fail "default run: Logs: line missing"

# --- REQ-VNG-CLI-001, CFG-001: named rootfs
setup_case named
make_root fedora
run_script VNG_ROOT=fedora --
test "$(vng_after --root)" = "${ROOTS}/fedora" ||
	fail "VNG_ROOT=fedora: expected --root ${ROOTS}/fedora, got '$(vng_after --root)'"

# --- REQ-VNG-CLI-001: --host-root ignores VNG_ROOT
setup_case hostroot
make_root fedora
run_script VNG_ROOT=fedora -- --host-root --no-install
test $RC = 0 || fail "--host-root: expected exit 0, got $RC: $(cat "${STUB_DIR}/out")"
if vng_called; then
	vng_has --root && fail "--host-root: vng got --root"
	test "$(vng_after -r)" = "--rwdir" ||
		fail "--host-root: expected '-r' to boot the host kernel, got '-r $(vng_after -r)'"
	vng_has "$REPO" || fail "--host-root: source tree not passed as host path"
else
	fail "--host-root: vng was not started"
fi
sudo_called && fail "--host-root --no-install: sudo was called"

# --- REQ-VNG-CLI-003: exit status of the guest run
setup_case status
make_root default
run_script VNG_STUB_RC=3 --
test $RC = 3 || fail "guest status 3: expected exit 3, got $RC"

# --- REQ-VNG-ENV-003, ENV-005 negative: nothing forwarded, no krb5kdc
setup_case noenv
make_root default "" nokdc
run_script --
test "$(tail -n 1 "${STUB_DIR}/vng.log")" = "" ||
	fail "no --tests: expected the environment argument last, got '$(tail -n 1 "${STUB_DIR}/vng.log")'"
test "$(vng_after "-Doidc-auth=auto ")" = "" ||
	fail "no env: expected an empty environment argument, got '$(vng_after "-Doidc-auth=auto ")'"
grep -q -- "-Dkerberos-tests" "${STUB_DIR}/vng.log" &&
	fail "no krb5kdc in rootfs: -Dkerberos-tests passed"

# --- REQ-VNG-SEC-001: names that are paths or escape ~/tmp/vng-roots
setup_case names
mkdir -p "${WORK}/outside"
ln -s "${WORK}/outside" "${ROOTS}/escape"
for name in ../x "${ROOTS}/x" .. escape; do
	for mode in run build; do
		rm -f "${STUB_DIR}/vng.log"
		: > "${STUB_DIR}/sudo.log"
		if test $mode = build; then
			run_script VNG_ROOT="$name" -- --build-root
		else
			run_script VNG_ROOT="$name" --
		fi
		test $RC != 0 || fail "VNG_ROOT='$name' ($mode): expected failure, got exit 0"
		test -s "${STUB_DIR}/out" || fail "VNG_ROOT='$name' ($mode): no reason printed"
		vng_called && fail "VNG_ROOT='$name' ($mode): vng was started"
		sudo_called && fail "VNG_ROOT='$name' ($mode): sudo was called"
	done
done

# --- REQ-VNG-CLI-005: --no-install with a missing rootfs
setup_case noinst-missing
run_script -- --no-install
test $RC != 0 || fail "--no-install, no rootfs: expected failure, got exit 0"
grep -q -- --build-root "${STUB_DIR}/out" ||
	fail "--no-install, no rootfs: --build-root not named: $(cat "${STUB_DIR}/out")"
vng_called && fail "--no-install, no rootfs: vng was started"
sudo_called && fail "--no-install, no rootfs: sudo was called"

# --- REQ-VNG-CLI-005: --no-install with an incomplete rootfs
setup_case noinst-incomplete
make_root default
echo haproxy > "${STUB_DIR}/rpm-missing"
run_script -- --no-install
test $RC != 0 || fail "--no-install, incomplete rootfs: expected failure, got exit 0"
grep -q haproxy "${STUB_DIR}/out" ||
	fail "--no-install, incomplete rootfs: haproxy not listed: $(cat "${STUB_DIR}/out")"
vng_called && fail "--no-install, incomplete rootfs: vng was started"
sudo_called && fail "--no-install, incomplete rootfs: sudo was called"

# --- REQ-VNG-ENV-001, SEC-004: missing package installed into the rootfs
setup_case install
make_root default
echo haproxy > "${STUB_DIR}/rpm-missing"
run_script SUDO_INSTALLS=1 --
test $RC = 0 || fail "install: expected exit 0, got $RC: $(cat "${STUB_DIR}/out")"
grep -q "^dnf .*--installroot=${ROOTS}/default .*install.* haproxy" "${STUB_DIR}/sudo.log" ||
	fail "install: no dnf --installroot install of haproxy: $(cat "${STUB_DIR}/sudo.log")"
tail -n 1 "${STUB_DIR}/sudo.log" | grep -qx "chown -R $(id -u):$(id -g) ${ROOTS}/default" ||
	fail "install: dnf not followed by chown -R to the user: $(tail -n 1 "${STUB_DIR}/sudo.log")"
vng_called || fail "install: vng not started after a successful install"

# --- REQ-VNG-ENV-001 negative: package still missing after install
setup_case install-fails
make_root default
echo haproxy > "${STUB_DIR}/rpm-missing"
run_script --
test $RC != 0 || fail "install fails: expected failure, got exit 0"
grep -q haproxy "${STUB_DIR}/out" || fail "install fails: haproxy not listed"
vng_called && fail "install fails: vng was started"

# --- REQ-VNG-CLI-004, SEC-004: --build-root creates, upgrades, chowns
setup_case build
run_script -- --build-root
test $RC = 0 || fail "--build-root: expected exit 0, got $RC: $(cat "${STUB_DIR}/out")"
grep -q "^dnf .*--installroot=${ROOTS}/default .* install " "${STUB_DIR}/sudo.log" ||
	fail "--build-root: no dnf install: $(cat "${STUB_DIR}/sudo.log")"
grep -q "^dnf .*--installroot=${ROOTS}/default .* upgrade" "${STUB_DIR}/sudo.log" ||
	fail "--build-root: no dnf upgrade"
tail -n 1 "${STUB_DIR}/sudo.log" | grep -qx "chown -R $(id -u):$(id -g) ${ROOTS}/default" ||
	fail "--build-root: does not end with chown -R to the user"
vng_called && fail "--build-root: vng was started"

# --- REQ-VNG-CLI-003: complete rootfs without a kernel
setup_case nokernel
make_root default nokernel
run_script --
test $RC != 0 || fail "no kernel: expected failure, got exit 0"
vng_called && fail "no kernel: vng was started"

# --- REQ-VNG-SEC-002: shared directories passed as physical paths
setup_case symlinks
make_root default
ln -s "$(cd "$REPO" && pwd -P)" "${WORK}/repo-link"
ln -s "$LOG_DIR" "${WORK}/logs-link"
SCRIPT_PATH="${WORK}/repo-link/contrib/run-test-suite-vng.sh"
LOG_DIR="${WORK}/logs-link" run_script --
unset SCRIPT_PATH
test $RC = 0 || fail "symlinked paths: expected exit 0, got $RC: $(cat "${STUB_DIR}/out")"
vng_has "--rodir=/ocserv-src=$(cd "$REPO" && pwd -P)" ||
	fail "symlinked paths: source tree not passed physically: $(grep -- --rodir "${STUB_DIR}/vng.log")"
vng_has "--rwdir=/ocserv-logs=$(cd "${WORK}/logs-link" && pwd -P)" ||
	fail "symlinked paths: LOG_DIR not passed physically: $(grep -- --rwdir "${STUB_DIR}/vng.log")"

# --- REQ-VNG-ENV-006: mount points in a rootfs whose / is mode 0555
setup_case ro-top
make_root default
chmod 0555 "${ROOTS}/default"
run_script --
test $RC = 0 || fail "0555 rootfs: expected exit 0, got $RC: $(cat "${STUB_DIR}/out")"
vng_called || fail "0555 rootfs: vng was not started"
for d in ocserv-src ocserv-logs; do
	test -d "${ROOTS}/default/$d" || fail "0555 rootfs: /$d not created"
done
test "$(stat -c %a "${ROOTS}/default")" = 555 ||
	fail "0555 rootfs: expected mode 555 restored, got $(stat -c %a "${ROOTS}/default")"
sudo_called && fail "0555 rootfs: sudo was called"
chmod 0755 "${ROOTS}/default"

# --- REQ-VNG-CLI-006: --help
setup_case help
rmdir "$ROOTS"
run_script -- --help
test $RC = 0 || fail "--help: expected exit 0, got $RC"
for opt in --host-root --tests --no-install --build-root --help VNG_ROOT LOG_DIR; do
	grep -q -- "$opt" "${STUB_DIR}/out" || fail "--help: '$opt' not in the usage text"
done
vng_called && fail "--help: vng was started"
sudo_called && fail "--help: sudo was called"
test -e "$ROOTS" && fail "--help: created ${ROOTS}"

# --- REQ-VNG-CLI-007, CLI-002: rejected arguments
setup_case badargs
make_root default
for args in "--bogus" "test-pass" "--tests" "--tests=" "--host-root --build-root"; do
	rm -f "${STUB_DIR}/vng.log"
	: > "${STUB_DIR}/sudo.log"
	run_script -- $args
	test $RC = 2 || fail "'$args': expected exit 2, got $RC"
	grep -q -- --help "${STUB_DIR}/out" || fail "'$args': no pointer to --help"
	vng_called && fail "'$args': vng was started"
	sudo_called && fail "'$args': sudo was called"
done

if test $failures != 0; then
	echo "${failures} check(s) failed"
	exit 1
fi
echo "all checks passed"
exit 0
