#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        print("SKIP: isolated Linux root daemon test")
        return 77
    server, shim, source = (Path(arg).resolve() for arg in sys.argv[1:])
    generated = subprocess.run(
        [
            "bash", "-c",
            'source "$1" >&2 || exit $?; printf "%s\\n" "$VPNNET"',
            "--", str(source / "random-vpnnet.sh"),
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if generated.returncode != 0:
        raise RuntimeError(
            "FAIL: VPN network generation failed:\n"
            f"{generated.stdout}{generated.stderr}"
        )
    network = generated.stdout.strip()
    if not network or "\n" in network:
        raise RuntimeError(f"FAIL: invalid generated VPN network: {network!r}")

    with tempfile.TemporaryDirectory(prefix="ocserv-idle-heap-") as directory:
        work = Path(directory)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = work / "server.config"
        config.write_text(
            f'auth = "certificate"\n'
            f'listen-host = 127.0.0.1\n'
            f'tcp-port = {port}\n'
            f'udp-port = 0\n'
            f'server-cert = {source / "certs" / "server-cert.pem"}\n'
            f'server-key = {source / "certs" / "server-key.pem"}\n'
            f'ca-cert = {source / "certs" / "ca.pem"}\n'
            f'cert-user-oid = 0.9.2342.19200300.100.1.1\n'
            f'run-as-user = nobody\n'
            f'device = vpns\n'
            f'ipv4-network = {network}\n'
            f'socket-file = {work / "socket"}\n'
            f'pid-file = {work / "server.pid"}\n'
            f'sec-mod-scale = 1\n'
            f'sec-mod-db-cleanup-time = 1\n',
            encoding="ascii",
        )
        samples = work / "samples"
        environment = dict(
            os.environ,
            LD_PRELOAD=str(shim),
            OCSERV_HEAP_TEST_LOG=str(samples),
        )
        with (work / "server.log").open("w+") as log:
            process = subprocess.Popen(
                [str(server), "-f", "-d", "1", "-c", str(config)],
                env=environment,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                deadline = time.monotonic() + 10
                before = None
                lowest_after = None
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        log.seek(0)
                        raise RuntimeError(
                            f"FAIL: test daemon exited {process.returncode}\n"
                            f"{log.read()}"
                        )
                    if samples.exists():
                        for line in samples.read_text().splitlines(keepends=True):
                            if not line.endswith("\n"):
                                continue
                            phase, value = line.split()
                            if phase == "before":
                                before = int(value)
                            elif phase == "after":
                                value = int(value)
                                lowest_after = (
                                    value if lowest_after is None
                                    else min(lowest_after, value)
                                )
                        if before is not None and lowest_after is not None:
                            released = before - lowest_after
                            if released >= 6144:
                                print(
                                    "PASS: automatic idle maintenance released "
                                    f"{released} kB; Private_Dirty "
                                    f"{before} -> {lowest_after} kB; "
                                    "live allocation intact; no clients"
                                )
                                return 0
                    time.sleep(0.1)
                log.seek(0)
                raise RuntimeError(
                    "FAIL: expected >=6144 kB reclaimed by idle maintenance; "
                    f"before={before}, lowest_after={lowest_after}\n{log.read()}"
                )
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
    return 1


if __name__ == "__main__":
    sys.exit(main())
