#!/bin/bash
# Run the ocserv test suite in a virtme-ng (vng) guest, so the tests needing
# root, network namespaces and /dev/net/tun run without root on the host and
# without modifying it. Requirements: doc/requirements/contrib/run-test-suite.md

set -e

usage() {
	cat <<'USAGE_EOF'
Usage: contrib/run-test-suite-vng.sh [options]

Runs meson setup, ninja and meson test for this source tree in a vng guest.

Modes:
  (default)        rootfs mode: boot the Fedora rootfs ~/tmp/vng-roots/NAME/
                   (NAME is $VNG_ROOT, or "default") and the kernel in it;
                   the guest sees no host files except that rootfs, the
                   source tree (read-only) and the log directory. Missing
                   packages are installed into the rootfs with sudo dnf.
  --host-root      quick mode for interactive use: share the host's root
                   filesystem read-only and boot the host kernel; missing
                   packages are installed on the host with sudo dnf.

Options:
  --tests NAME[,NAME...]
                   run only these tests (repeatable); default: all tests
  --no-install     never run sudo or dnf; in rootfs mode, fail if the
                   rootfs is missing or lacks a package
  --build-root     create or refresh the rootfs, then exit
  --help           show this help and exit

Environment:
  VNG_ROOT         rootfs name under ~/tmp/vng-roots/ (default: default)
  LOG_DIR          where meson-logs/ is copied (default: <repo>/vng-logs)
  MESON_OPTIONS    extra 'meson setup' options
  VNG_CPUS         guest CPUs (default: nproc)
  VNG_MEMORY       guest memory (default: 4G)
  VERBOSE, COVERAGE, ISOLATE_WORKERS, DISABLE_ASAN_BROKEN_TESTS,
  OCSERV_TEST_REQUIRE_MPTCP
                   passed to the tests in the guest (see AGENTS.md)
USAGE_EOF
}

usage_error() {
	echo "$(basename "$0"): $*" >&2
	echo "Try '$0 --help'." >&2
	exit 2
}

HOST_ROOT=0
INSTALL=1
BUILD_ROOT=0
TESTS=()
while test $# -gt 0; do
	case "$1" in
	--help)
		usage
		exit 0
		;;
	--host-root)
		HOST_ROOT=1
		;;
	--no-install)
		INSTALL=0
		;;
	--build-root)
		BUILD_ROOT=1
		;;
	--tests)
		test $# -ge 2 && test -n "$2" || usage_error "--tests needs a test name"
		IFS=, read -r -a names <<<"$2"
		TESTS+=("${names[@]}")
		shift
		;;
	--tests=*)
		test -n "${1#--tests=}" || usage_error "--tests needs a test name"
		IFS=, read -r -a names <<<"${1#--tests=}"
		TESTS+=("${names[@]}")
		;;
	*)
		usage_error "unknown option or argument '$1'"
		;;
	esac
	shift
done

if test "$HOST_ROOT" = 1 && test "$BUILD_ROOT" = 1; then
	usage_error "--build-root builds a rootfs; it cannot be used with --host-root"
fi

# Physical paths: virtiofsd does not follow a symlink given as the
# directory it exports, so vng must get the real directories.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
LOG_DIR="${LOG_DIR:-${REPO_ROOT}/vng-logs}"
VNG_CPUS="${VNG_CPUS:-$(nproc)}"
VNG_MEMORY="${VNG_MEMORY:-4G}"
VNG_ROOTS_DIR="${HOME}/tmp/vng-roots"
if test "$HOST_ROOT" = 1; then
	VNG_ROOT=""
else
	VNG_ROOT="${VNG_ROOT:-default}"
fi

# Where the source tree and the log directory appear in a separate rootfs
GUEST_SRC=/ocserv-src
GUEST_LOGS=/ocserv-logs

BUILD_PKGS=(
	meson ninja-build gcc pkgconf-pkg-config gperf
	gnutls-devel nettle-devel libev-devel readline-devel libtalloc-devel
	protobuf-c-devel protobuf-c-compiler
	pam-devel libseccomp-devel radcli-devel krb5-devel
	libtasn1-devel libtasn1-tools liboath-devel libnl3-devel
	libmaxminddb-devel lz4-devel systemd-devel
	libcurl-devel cjose-devel jansson-devel
	ipcalc rubygem-ronn-ng
)

# openconnect-devel only provides openconnect.pc, which the ac-*-cipher
# tests use to check the client version.
TEST_PKGS=(
	openconnect openconnect-devel gnutls-utils openssl
	iproute iputils procps-ng psmisc
	haproxy freeradius iperf3 nftables iptables-nft
	jq curl nmap-ncat tcpdump python3 expect libfaketime xxd
	socket_wrapper pam_wrapper nss_wrapper uid_wrapper
	krb5-server krb5-workstation gssntlmssp
)

# What a separate rootfs needs on top of the above to boot under vng. rpm
# is not declared by pkgconf-pkg-config, but Fedora's pkg-config wrapper
# runs 'rpm --eval' to find the real binary and fails without it.
ROOTFS_PKGS=(
	kernel-core kernel-modules-core kernel-modules
	bash coreutils util-linux kmod systemd-udev
	findutils grep sed gawk which git rpm
)

install_missing() {
	local missing=() pkg

	if ! command -v rpm >/dev/null || ! command -v dnf >/dev/null; then
		echo "rpm/dnf not found; skipping dependency installation" >&2
		return
	fi

	for pkg in "${BUILD_PKGS[@]}" "${TEST_PKGS[@]}" virtme-ng; do
		rpm -q --quiet "$pkg" || missing+=("$pkg")
	done

	if test ${#missing[@]} = 0; then
		echo "All dependencies are installed"
		return
	fi

	echo "Installing missing packages: ${missing[*]}"
	sudo dnf install -y --skip-unavailable "${missing[@]}"
}

# Guest rootfses live only in ~/tmp/vng-roots/<name>/; VNG_ROOT names one.
check_root_name() {
	case "$VNG_ROOT" in
	*/* | . | ..)
		echo "VNG_ROOT must be a name under ${VNG_ROOTS_DIR}/, not a path" >&2
		exit 1
		;;
	esac
}

# Replaces VNG_ROOT by the rootfs's physical path, refusing one that
# resolves (e.g. through a symlink) outside ~/tmp/vng-roots/.
resolve_root() {
	local roots dir

	if ! dir="$(cd "${VNG_ROOTS_DIR}/${VNG_ROOT}" 2>/dev/null && pwd -P)"; then
		echo "no rootfs ${VNG_ROOTS_DIR}/${VNG_ROOT}; build it with --build-root" >&2
		exit 1
	fi
	roots="$(cd "$VNG_ROOTS_DIR" && pwd -P)"
	if test "$(dirname "$dir")" != "$roots"; then
		echo "${VNG_ROOTS_DIR}/${VNG_ROOT} resolves outside ${VNG_ROOTS_DIR}/" >&2
		exit 1
	fi
	VNG_ROOT=$dir
}

# Creates the rootfs directory if needed, then resolves it.
create_root() {
	if ! test -e "${VNG_ROOTS_DIR}/${VNG_ROOT}" &&
		! test -L "${VNG_ROOTS_DIR}/${VNG_ROOT}"; then
		mkdir -p "${VNG_ROOTS_DIR}/${VNG_ROOT}"
	fi
	resolve_root
}

# dnf runs as root, so the rootfs is handed back to the invoking user after
# every run: virtiofsd runs as that user and must read every file in it.
root_dnf() {
	sudo dnf -y --installroot="$VNG_ROOT" \
		--releasever="$(rpm -E %fedora)" --use-host-config \
		--setopt=install_weak_deps=False "$@"
	sudo chown -R "$(id -u):$(id -g)" "$VNG_ROOT"
}

# vng creates its mount points with mkdir in the read-only guest root, so
# they must exist beforehand. Fedora's filesystem package makes / mode 0555;
# the owner may still lift that briefly, without sudo.
make_mount_points() {
	local mode

	if test -d "${VNG_ROOT}${GUEST_SRC}" && test -d "${VNG_ROOT}${GUEST_LOGS}"; then
		return
	fi
	mode=$(stat -c %a "$VNG_ROOT")
	chmod u+w "$VNG_ROOT"
	mkdir -p "${VNG_ROOT}${GUEST_SRC}" "${VNG_ROOT}${GUEST_LOGS}" || {
		chmod "$mode" "$VNG_ROOT"
		exit 1
	}
	chmod "$mode" "$VNG_ROOT"
}

# Prints the packages of the dependency set missing from the rootfs.
missing_root_packages() {
	local pkg

	for pkg in "${ROOTFS_PKGS[@]}" "${BUILD_PKGS[@]}" "${TEST_PKGS[@]}"; do
		rpm --root "$VNG_ROOT" -q --quiet "$pkg" || echo "$pkg"
	done
}

# Makes the rootfs complete, installing what is missing unless --no-install.
check_root_packages() {
	local missing

	if ! test -e "${VNG_ROOTS_DIR}/${VNG_ROOT}" &&
		! test -L "${VNG_ROOTS_DIR}/${VNG_ROOT}"; then
		if test "$INSTALL" = 0; then
			echo "no rootfs ${VNG_ROOTS_DIR}/${VNG_ROOT}; build it with --build-root" >&2
			exit 1
		fi
		create_root
		root_dnf install --skip-unavailable \
			"${ROOTFS_PKGS[@]}" "${BUILD_PKGS[@]}" "${TEST_PKGS[@]}"
	else
		resolve_root
	fi

	missing=$(missing_root_packages)
	if test -n "$missing" && test "$INSTALL" = 1; then
		echo "Installing missing packages into ${VNG_ROOT}:" $missing
		root_dnf install --skip-unavailable $missing
		missing=$(missing_root_packages)
	fi
	if test -n "$missing"; then
		echo "rootfs ${VNG_ROOT} lacks:" $missing >&2
		echo "install them with --build-root" >&2
		exit 1
	fi
}

if test "$BUILD_ROOT" = 1; then
	check_root_name
	create_root
	root_dnf install --skip-unavailable \
		"${ROOTFS_PKGS[@]}" "${BUILD_PKGS[@]}" "${TEST_PKGS[@]}"
	root_dnf upgrade
	make_mount_points
	echo "Rootfs ready in ${VNG_ROOT}"
	exit 0
fi

if ! command -v vng >/dev/null; then
	echo "vng (virtme-ng) is not installed" >&2
	exit 1
fi

if test -n "$VNG_ROOT"; then
	check_root_name
	check_root_packages
	KIMG=$(ls "$VNG_ROOT"/usr/lib/modules/*/vmlinuz 2>/dev/null |
		sort -V | tail -n 1)
	if test -z "$KIMG"; then
		echo "no kernel in ${VNG_ROOT}; build it with --build-root" >&2
		exit 1
	fi
	make_mount_points
elif test "$INSTALL" = 1; then
	install_missing
fi

# oidc-auth=auto builds OIDC (and its tests) when cjose & co. are present
setup_options="-Doidc-auth=auto"
if test -x "${VNG_ROOT}/usr/sbin/krb5kdc"; then
	setup_options="${setup_options} -Dkerberos-tests=true"
fi
setup_options="${setup_options} ${MESON_OPTIONS:-}"

# vng does not forward the host environment to the guest
test_env=""
for var in VERBOSE COVERAGE ISOLATE_WORKERS DISABLE_ASAN_BROKEN_TESTS \
	OCSERV_TEST_REQUIRE_MPTCP; do
	if test -n "${!var:-}"; then
		test_env="${test_env} ${var}=${!var}"
	fi
done

mkdir -p "$LOG_DIR"
LOG_DIR="$(cd "$LOG_DIR" && pwd -P)"
rm -rf "${LOG_DIR}/meson-logs"

# The guest root is read-only. The build goes to the guest's private /tmp;
# /etc and /var are overlays so that tests writing there (e.g. kerberos
# edits /etc/hosts) never modify the root.
#
# vng passes its command on the kernel command line, which is limited to
# 2048 bytes and silently truncated (losing vng's init=) beyond that, so the
# guest script goes in a file in the shared log directory instead.
GUEST_SCRIPT="${LOG_DIR}/.guest-script.sh"
trap 'rm -f "$GUEST_SCRIPT"' EXIT
cat > "$GUEST_SCRIPT" <<'GUEST_EOF'
set -u
cd "$1"; log_dir=$2; meson_options=$3; test_env=$4; shift 4
test -n "$test_env" && export $test_env
build=/tmp/ocserv-build
modprobe tun || exit 1
# krb5-server installs /var/kerberos/krb5kdc as 0700 root. When the guest
# shares the host root, the guest root is the host user on that filesystem,
# so the overlay cannot copy up the files the kerberos test overwrites; give
# it an empty directory instead.
mount -t tmpfs tmpfs /var/kerberos || exit 1
# vng points /dev/stdout and /dev/stderr at single-writer virtio ports that
# go to the host terminal; tests writing there (e.g. KRB5_TRACE=/dev/stderr)
# must reach their own fds so the output lands in the meson logs.
ln -sf /proc/self/fd/1 /dev/stdout
ln -sf /proc/self/fd/2 /dev/stderr
rc=0
meson setup "$build" $meson_options || rc=$?
test $rc = 0 && { ninja -C "$build" || rc=$?; }
test $rc = 0 && { meson test -C "$build" --no-rebuild "$@" || rc=$?; }
cp -r "$build/meson-logs" "$log_dir/" 2>/dev/null
# daemons the tests start (e.g. krb5kdc) log to /var/log, which the guest
# discards on exit
for f in /var/log/krb5kdc.log /var/log/krb5libs.log /var/log/kadmind.log; do
	test -f "$f" && cp "$f" "$log_dir/meson-logs/"
done
exit $rc
GUEST_EOF

if test -n "$VNG_ROOT"; then
	vng_args=(-r "$KIMG" --root "$VNG_ROOT"
		--rodir="${GUEST_SRC}=${REPO_ROOT}"
		--rwdir="${GUEST_LOGS}=${LOG_DIR}"
		--overlay-rwdir /tmp)
	guest_src=$GUEST_SRC
	guest_logs=$GUEST_LOGS
else
	vng_args=(-r --rwdir "$LOG_DIR")
	guest_src=$REPO_ROOT
	guest_logs=$LOG_DIR
fi

rc=0
vng "${vng_args[@]}" --user root --cpus "$VNG_CPUS" --memory "$VNG_MEMORY" \
	--overlay-rwdir /etc --overlay-rwdir /var \
	-- sh "${guest_logs}/.guest-script.sh" "$guest_src" "$guest_logs" \
	"$setup_options" "$test_env" ${TESTS[@]+"${TESTS[@]}"} || rc=$?

echo "Logs: ${LOG_DIR}/meson-logs/testlog.txt"
exit $rc
