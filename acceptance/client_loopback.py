"""Observe sing-box retry behavior against an IPv4 loopback failure only."""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

from acceptance.client_prepare import isolated


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    s.settimeout(0.1)
    return s


def observe(core):
    with listener() as target, listener() as slot:
        port = slot.getsockname()[1]
        row = dict(
            type="vless",
            tag="fixture",
            uuid="00000000-0000-4000-8000-000000000000",
            server="127.0.0.1",
            server_port=target.getsockname()[1],
            tls=dict(enabled=True, server_name="local.invalid"),
            transport=dict(type="ws", path="/video/fixture", headers={"Host": "local.invalid"}),
        )
        config = isolated(row, port)
        slot.close()
        with subprocess.Popen(
            [str(core), "run", "-c", "stdin"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                proc.stdin.write(json.dumps(config).encode())
                proc.stdin.close()
                until = time.monotonic() + 5
                while True:
                    if proc.poll() is not None or time.monotonic() > until:
                        raise RuntimeError("local core not ready")
                    try:
                        client = socket.create_connection(("127.0.0.1", port), timeout=0.3)
                        break
                    except OSError:
                        time.sleep(0.05)
                with client:
                    client.sendall(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\nfixture")
                    deadline = time.monotonic() + 6
                    connections = 0
                    while time.monotonic() < deadline:
                        try:
                            peer, _ = target.accept()
                        except TimeoutError:
                            continue
                        with peer:
                            peer.settimeout(1)
                            if peer.recv(1) != b"\x16":
                                raise RuntimeError("expected TLS handshake")
                            connections += 1
                    if not connections or proc.poll() is not None:
                        raise RuntimeError("inconclusive fixture")
                    return dict(
                        loopback_tcp_attempts=connections,
                        observation_seconds=6,
                        worker_requests=0,
                        ceiling_verified=False,
                    )
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=4)


if __name__ == "__main__":
    print(json.dumps(observe(Path(sys.argv[1]).resolve(strict=True))))
