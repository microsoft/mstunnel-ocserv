test_inc = [top_inc, src_inc, src_build_inc, common_inc]

test_base_deps = [common_dep, ccan_dep, nettle_dep, talloc_dep, llhttp_dep, protobuf_dep, ipc_dep]

# Tests run with cwd = build tests/ dir; source paths in configs use @SRCDIR@
test_workdir = meson.current_build_dir()

test_env = environment()
test_env.set('srcdir',       meson.current_source_dir())
test_env.set('top_builddir', meson.build_root())
test_env.set('builddir',     meson.current_build_dir())
test_env.set('LSAN_OPTIONS', 'suppressions=' + meson.current_source_dir() / 'asan.supp')
test_env.set('SERV',         meson.build_root() / 'src' / 'ocserv')
test_env.set('OCCTL',        meson.build_root() / 'src' / 'occtl' / 'occtl')
test_env.set('OCPASSWD',     meson.build_root() / 'src' / 'ocpasswd' / 'ocpasswd')

# --------------------------------------------------------------------------
# Generate raddb directory in the build tree
# radiusd.conf is generated from radiusd.conf.in with RADIUS_LIBDIR substituted.
# All other static files are copied so radiusd -d <raddb_build_dir> works.
# The subdir() call below outputs files into build/tests/data/raddb/.
# --------------------------------------------------------------------------

raddb_build_dir = meson.current_build_dir() / 'data' / 'raddb'
test_env.set('RADDB_DIR', raddb_build_dir)
subdir('data/raddb')

radiusclient_build_dir = meson.current_build_dir() / 'data' / 'radiusclient'
test_env.set('RADIUSCLIENT_DIR', radiusclient_build_dir)
subdir('data/radiusclient')

# --------------------------------------------------------------------------
# C unit tests
# --------------------------------------------------------------------------

unit_tests = {
  'str-test':       {'src': ['str-test.c'],      'args': [], 'timeout': 30},
  'str-test2':      {'src': ['str-test2.c'],     'args': [], 'timeout': 30},
  'bearer-auth':     {'src': ['bearer-auth.c'],   'args': [], 'timeout': 30},
  'kkdcp-parsing':  {'src': ['kkdcp-parsing.c'], 'args': [], 'timeout': 30},
  'json-escape':    {'src': ['json-escape.c'],   'args': [], 'timeout': 30},
  'ban-ips':        {'src': ['ban-ips.c'],        'args': ['-DUNDER_TEST'], 'timeout': 120},
  'port-parsing':   {'src': ['port-parsing.c'],  'args': ['-DUNDER_TEST'], 'timeout': 30},
  'human_addr':     {'src': ['human_addr.c'],    'args': ['-DUNDER_TEST'], 'timeout': 30},
  'valid-hostname': {'src': ['valid-hostname.c'], 'args': [], 'timeout': 30},
  'url-escape':     {'src': ['url-escape.c'],    'args': ['-DUNDER_TEST'], 'timeout': 30},
  'html-escape':    {'src': ['html-escape.c'],   'args': ['-DUNDER_TEST'], 'timeout': 30},
  'ipv4-prefix':    {'src': ['ipv4-prefix.c'],   'args': ['-DUNDER_TEST'], 'timeout': 30},
  'ipv6-prefix':    {'src': ['ipv6-prefix.c'],   'args': ['-DUNDER_TEST'], 'timeout': 30},
  'proxyproto-v1':  {'src': ['proxyproto-v1.c'], 'args': [], 'timeout': 30},
  'proxyproto-v2':  {'src': ['proxyproto-v2.c'], 'args': [], 'timeout': 30},
  'route-sanity-check': {'src': ['route-sanity-check.c'], 'args': ['-DUNDER_TEST'], 'timeout': 30},
  'sec-mod-instance': {'src': ['sec-mod-instance.c'], 'args': [], 'timeout': 30},
  'sec-mod-heap': {'src': ['sec-mod-heap.c'], 'args': [], 'timeout': 30},
  'sec-mod-heap-no-trim': {'src': ['sec-mod-heap.c'], 'args': ['-DTEST_WITHOUT_MALLOC_TRIM'], 'timeout': 30},
}

foreach name, cfg : unit_tests
  exe = executable(name, cfg['src'],
    c_args: cfg['args'],
    dependencies: test_base_deps,
    include_directories: test_inc,
  )
  test(name, exe, env: test_env, workdir: test_workdir, timeout: cfg['timeout'],
    suite: name == 'bearer-auth' ? ['tunnel-regression'] : [])
endforeach

# geo-lookup: occtl's location lookup against databases generated from
# geo-*.json instead of the system ones, whose contents vary
python3 = find_program('python3', required: false)
if maxmind_dep.found() and python3.found()
  geo_dbs = []
  foreach db : ['country', 'city']
    geo_dbs += custom_target('geo-' + db + '.mmdb',
      input: ['mkmmdb.py', 'geo-' + db + '.json'],
      output: 'geo-' + db + '.mmdb',
      command: [python3, '@INPUT@', '@OUTPUT@'],
      # CI runs meson test --no-rebuild, which skips the test's depends
      build_by_default: true,
    )
  endforeach
  geo_lookup_exe = executable('geo-lookup',
    ['geo-lookup.c', files('../src/occtl/maxmind.c')],
    c_args: [
      '-DMAXMINDDB_LOCATION_COUNTRY="' + geo_dbs[0].full_path() + '"',
      '-DMAXMINDDB_LOCATION_CITY="' + geo_dbs[1].full_path() + '"',
    ],
    dependencies: [maxmind_dep],
    include_directories: test_inc,
  )
  test('geo-lookup', geo_lookup_exe, depends: geo_dbs,
    env: test_env, workdir: test_workdir, timeout: 30)
endif

# config-inherit: exercises vhost config inheritance (#705).
# Textually includes config.c and its dependencies so that the static
# parse_cfg_file() is accessible from the test.  Requires gnutls (for
# gnutls_idna_map / gnutls_check_version called from config.c) and inih
# (for ini_parse).
config_inherit_exe = executable('config-inherit', 'config-inherit.c',
  c_args: ['-DOCSERV_WORKER_PROCESS'],
  dependencies: test_base_deps + [gnutls_dep, inih_dep, ipc_dep, pcl_dep],
  include_directories: test_inc,
)
test('config-inherit', config_inherit_exe,
  env: test_env, workdir: test_workdir, timeout: 30)

if pam_dep.found()
  tunnel_worker_auth_exe = executable('tunnel-worker-auth',
    ['tunnel-worker-auth.c', '../src/worker-auth.c', '../src/str.c', '../src/html.c'],
    dependencies: test_base_deps + [gnutls_dep],
    include_directories: test_inc,
  )
  test('tunnel-worker-auth', tunnel_worker_auth_exe,
    suite: 'tunnel-regression', env: test_env, workdir: test_workdir, timeout: 30)

  tunnel_pam_token_exe = executable('tunnel-pam-token',
    ['tunnel-pam-token.c', '../src/auth/pam.c', '../src/auth-unix.c',
     '../src/subconfig.c', '../src/str.c'],
    dependencies: test_base_deps + [gnutls_dep, pam_dep, pcl_dep],
    include_directories: test_inc,
  )
  test('tunnel-pam-token', tunnel_pam_token_exe,
    suite: 'tunnel-regression', env: test_env, workdir: test_workdir, timeout: 30)

  # Verifies that the PROT_NONE guard page beneath the PCL coroutine stack
  # converts a stack overflow into a crash (#619, #657). Linux only.
  pam_guard_page_exe = executable('pam-guard-page', 'pam-guard-page.c',
    dependencies: test_base_deps + [pcl_dep],
    include_directories: test_inc,
  )
  test('pam-guard-page', pam_guard_page_exe,
    env: test_env, workdir: test_workdir, timeout: 30)
endif

# gen_oidc_test_data (only when OIDC enabled)
if oidc_enabled
  gen_oidc_exe = executable('gen_oidc_test_data', 'generate_oidc_test_data.c',
    dependencies: test_base_deps + [cjose_dep, jansson_dep],
    include_directories: test_inc,
  )
  # stands in for a client of the external browser mode
  executable('oidc-strap-client', 'oidc-strap-client.c',
    dependencies: test_base_deps + [gnutls_dep],
    include_directories: test_inc,
  )
endif

# --------------------------------------------------------------------------
# Shell script tests – always run
# --------------------------------------------------------------------------

always_scripts = [
  'ocpasswd-test',
  'test-owasp-headers',
  'test-replay',
  'test-fw-normalize-route',
  'test-http-limits',
  'test-http-smuggling',
  'test-cookie-sid-overflow',
  'test-select-group-length-warning',
  'test-vhost-name-length',
  'test-vhost-select-group',
  'test-occtl-local',
]

foreach s : always_scripts
  test(s, find_program(s),
    env:     test_env,
    timeout: 120,
    workdir: test_workdir,
  )
endforeach

# --------------------------------------------------------------------------
# Doc build regression tests – only meaningful when ronn(-ng) generates the
# manpage (see doc/meson.build)
# --------------------------------------------------------------------------

if ronn.found()
  test('test-manpage-configfile', find_program('test-manpage-configfile'),
    args:    [ocserv8_manpage.full_path()],
    depends: [ocserv8_manpage],
    env:     test_env,
    timeout: 30,
    workdir: test_workdir,
  )
endif

# --------------------------------------------------------------------------
# Shell script tests – require cwrap
# --------------------------------------------------------------------------

if have_cwrap
  # syslog-shim: LD_PRELOAD library used by test-syslog-facility to intercept
  # openlog(3) and record the facility argument without a real syslog daemon.
  syslog_shim = shared_library('syslog-shim', 'syslog-shim.c',
    dependencies: [meson.get_compiler('c').find_library('dl', required: false)],
    install: false,
  )
  test_env.set('SYSLOG_SHIM', syslog_shim.full_path())

  cwrap_scripts = [
    'test-pass', 'test-pass-cert', 'test-pass-cert-rfc822name',
    'test-cert', 'test-group-pass', 'test-pass-group-cert',
    'test-pass-group-cert-no-pass', 'test-sighup',
    'test-enc-key', 'test-sighup-key-change',
    'test-san-cert', 'test-pass-opt-cert',
    'test-cert-opt-pass',
    'haproxy-auth', 'test-maintenance', 'resumption',
    'test-group-name', 'flowcontrol', 'banner', 'invalid-configs',
    'haproxy-proxyproto', 'haproxy-proxyproto-v1',
    'drain-server', 'drain-server-fail',
    'test-ignore-querystring-of-post',
    'test-group-cert', 'test-group-cert-autoselect',
    'test-fork', 'test-pass-svc', 'test-cert-svc',
    'test-secmod-kill', 'test-syslog-facility',
  ]

  if have_cwrap_all
    cwrap_scripts += ['test-vhost']
  endif

  foreach s : cwrap_scripts
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
    )
  endforeach

  # gssapi tests are expected to fail on Ubuntu22 (openssl doesn't support md4)
  # https://bugs.launchpad.net/ubuntu/+source/gss-ntlmssp/+bug/1995915
  foreach s : ['test-gssapi', 'test-gssapi-opt-pass', 'test-gssapi-opt-cert']
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
      suite:   'gssapi',
    )
  endforeach

  if have_cwrap_pam
    # Detection module for the pam_auth_deinit coroutine-safety test (#657).
    pam_abort_mod = shared_module('pam_abort_test', 'pam-abort-mod.c',
      dependencies: [pam_dep],
      name_prefix:  '',
      install:      false,
    )

    # Generate PAM test data files from templates into builddir/data/pam/
    # common.sh expects: ${builddir}/data/pam/{nss-passwd,nss-group,ocserv}
    pam_conf = configuration_data({
      'ROOTUID':       run_command('id', '-u', check: true).stdout().strip(),
      'ROOTGID':       run_command('id', '-g', check: true).stdout().strip(),
      'PAMWRAPDIR':    cwrap_pam_dep.get_variable(pkgconfig: 'modules',
                                                  default_value: '/usr/lib/pam_wrapper'),
      'PAM_ABORT_MOD': pam_abort_mod.full_path(),
    })
    subdir('data/pam')

    foreach s : ['test-pam', 'test-pam-noauth']
      test(s, find_program(s),
        env:     test_env,
        timeout: 180,
        workdir: test_workdir,
      )
    endforeach

    test('test-pam-abort', find_program('test-pam-abort'),
      env:     test_env,
      timeout: 90,
      workdir: test_workdir,
    )

    if get_option('kerberos-tests')
      test('kerberos', find_program('kerberos'),
        env:     test_env,
        timeout: 300,
        workdir: test_workdir,
      )
    endif
  endif

  if oath_dep.found()
    foreach s : ['test-otp-cert', 'test-otp']
      test(s, find_program(s),
        env:     test_env,
        timeout: 180,
        workdir: test_workdir,
      )
    endforeach
  endif
endif

# new-cert tests (Ed25519, RSA-PSS) require GnuTLS >= 3.6.0
if gnutls_new_certs
  foreach s : ['server-cert-ed25519', 'server-cert-rsa-pss']
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
    )
  endforeach
endif

# OIDC test
if oidc_enabled
  test('test-oidc', find_program('test-oidc'),
    env:          test_env,
    timeout:      180,
    workdir:      test_workdir,
  )
  test('test-oidc-code-flow', find_program('test-oidc-code-flow'),
    env:          test_env,
    timeout:      180,
    workdir:      test_workdir,
    priority:     0,
  )
  test('test-oidc-routes', find_program('test-oidc-routes'),
    env:          test_env,
    timeout:      60,
    workdir:      test_workdir,
    priority:     0,
  )
endif

# tun tests (require /dev/net/tun)
if get_option('tun-tests')
  foreach s : ['no-route-default', 'no-route-group', 'test-route-default',
               'test-fw-env-routes']
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
    )
  endforeach
endif

if have_cwrap_pam
  subdir('data/pam-acct')
endif

# --------------------------------------------------------------------------
# Shell script tests – require root / namespaces
# --------------------------------------------------------------------------

if get_option('root-tests')
  if host_machine.system() == 'linux' and python3.found() and cc.has_function('malloc_trim', prefix: '#include <malloc.h>')
    idle_heap_shim = shared_library('idle-heap-shim', 'idle-heap-shim.c',
      dependencies: [cc.find_library('dl', required: false)],
      include_directories: test_inc,
      install: false,
    )
    test('test-idle-heap-reclaim', python3,
      args: [files('test-idle-heap-reclaim.py'),
             meson.build_root() / 'src' / 'ocserv',
             idle_heap_shim.full_path(),
             meson.current_source_dir()],
      env: test_env,
      timeout: 45,
      workdir: test_workdir,
    )
  endif

  # mptcp-shim: LD_PRELOAD library used by test-listen-mptcp to make
  # openconnect connect with Multipath TCP.
  if cc.has_header_symbol('netinet/in.h', 'IPPROTO_MPTCP')
    mptcp_shim = shared_library('mptcp-shim', 'mptcp-shim.c',
      dependencies: [cc.find_library('dl', required: false)],
      install: false,
    )
    test_env.set('MPTCP_SHIM', mptcp_shim.full_path())
  endif

  foreach s : ['test-fw-script', 'fw-ocserv', 'fw-ocserv-ports-routes',
               'fw-ocserv-group-default']
    test(s, find_program(s),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
      suite:   'fw',
    )
  endforeach

  root_scripts = [
    'haproxy-connect', 'test-iroute', 'test-multi-cookie',
    'test-pass-script', 'idle-timeout', 'idle-timeout-icmpv6', 'test-year-2038',
    'test-cookie-timeout', 'test-cookie-timeout-2',
    'test-cookie-sec-mod-instance',
    'test-explicit-ip', 'test-ipv4-p2p', 'test-ipv6-p2p',
    'test-cookie-invalidation',
    'test-user-config', 'test-append-routes', 'test-ban',
    'multiple-routes', 'json', 'test-udp-listen-host',
    'test-max-same-1', 'test-vhost-udp-port-inheritance',
    'apple-ios', 'ipv6-iface', 'test-no-udp',
    'test-cstp-send-hang', 'test-cstp-burst', 'test-mtu-connect',
    'disconnect-user', 'disconnect-user2', 'terminate-commands',
    'ping-leases', 'test-ban-local', 'test-client-bypass-protocol',
    'ipv6-small-net', 'test-camouflage', 'test-camouflage-norealm',
    'vhost-traffic', 'defvhost-traffic',
    'test-occtl', 'test-occtl-commands', 'no-ipv6-ocv3',
    'test-config-per-group', 'test-config-per-group-url-pass',
    'test-config-per-group-url-cert', 'test-multiple-client-ip',
    'terminate-user-multi-secmod', 'test-occtl-fd-inherit',
    'test-rekey-tls13', 'test-rekey-tls12', 'test-listen-mptcp',
    'test-listen-mptcp-fallback', 'test-listen-families',
    'test-dtls-error-fallback', 'test-dtls-port-change',
    'test-dtls-rehandshake',
  ]

  foreach s : root_scripts
    test(s, find_program(s),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
    )
  endforeach

  # iperf3-heavy tests: each spawns many worker processes under load.
  # Under ASAN, concurrent execution exhausts per-process shadow memory and
  # triggers a worker-crash / reconnect storm.  Serialise them when
  # -Dserial-heavy-tests=true is set (used by the ASAN CI job).
  heavy_root_scripts = [
    'session-timeout',
    'traffic', 'bandwidth', 'lz4-compression', 'lzs-compression',
    'aes256-cipher', 'aes128-cipher',
    'oc-aes256-gcm-cipher', 'oc-aes128-gcm-cipher',
    'ac-aes128-gcm-cipher', 'ac-aes256-gcm-cipher',
    'no-dtls-cipher', 'psk-negotiate', 'psk-negotiate-match',
  ]

  _heavy_parallel = not get_option('serial-heavy-tests')
  foreach s : heavy_root_scripts
    test(s, find_program(s),
      env:         test_env,
      timeout:     300,
      workdir:     test_workdir,
      is_parallel: _heavy_parallel,
    )
  endforeach

  # PAM accounting test requires PAM support compiled in and pam_wrapper
  if have_cwrap_pam
    test('test-pass-pam-acct', find_program('test-pass-pam-acct'),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
    )
  endif

  if get_option('namespaces').enabled()
    test('test-namespace-listen', find_program('test-namespace-listen'),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
    )
  endif

  if radcli_dep.found()
    foreach s : ['radius', 'radius-group', 'radius-multi-group',
                 'radius-multi-group-comma', 'radius-otp', 'radius-config',
                 'radius-ipv6-prefix', 'radius-reconnect-acct']
      test(s, find_program(s),
        env:     test_env,
        timeout: 300,
        workdir: test_workdir,
        depends: [raddb_chmod_stamp],
      )
    endforeach
  endif

  test('test-script-multi-user', find_program('test-script-multi-user'),
    env:     test_env,
    timeout: 300,
    workdir: test_workdir,
  )
endif
