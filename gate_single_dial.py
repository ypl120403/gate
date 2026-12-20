"""One upstream TCP connection per pre-reserved VLESS/WS pilot sample."""

import base64
import ipaddress
import select
import socket
import threading
import time
from contextlib import contextmanager


def _resolve(host, port):
    if not isinstance(host, str) or not host or "%" in host or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid pilot endpoint")
    rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not rows:
        raise ValueError("empty pilot resolution")
    for family, _, _, _, addr in rows:
        ip = ipaddress.ip_address(addr[0])
        if (
            family not in (socket.AF_INET, socket.AF_INET6)
            or not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or addr[3]))
        ):
            raise ValueError("non-public pilot endpoint")
    # Dial one numeric answer only, without a second DNS lookup or fallback.
    return rows[0][0], rows[0][4]


def _core_connect(sock, local, addr):
    """One authenticated CONNECT to the same isolated core, never the system proxy."""
    port, password = local
    target = f"{ipaddress.IPv4Address(addr[0])}:{addr[1]}"
    token = base64.b64encode(("gate:" + password).encode()).decode()
    sock.connect(("127.0.0.1", port))
    sock.sendall((f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                  f"Proxy-Authorization: Basic {token}\r\n\r\n").encode())
    response = bytearray()
    while not response.endswith(b"\r\n\r\n"):
        part = sock.recv(1)
        if not part or len(response) >= 4096:
            raise OSError("core dial unavailable")
        response.extend(part)
    if response.split(b" ", 2)[:2] != [b"HTTP/1.1", b"200"]:
        raise OSError("core dial rejected")


def _reject(listener, stats):
    # Never pass a second socket to the upstream dialer.
    extra, _ = listener.accept()
    extra.close()
    stats["blocked_local_redials"] += 1


def _relay(listener, endpoint, armed, stop, interface=None, stats=None, core_dial=None, audit=False):
    clock_start = None
    operation = "local_accept"

    def elapsed():
        return round((time.monotonic() - clock_start) * 1000, 1)

    try:
        listener.settimeout(0.1)
        while not stop.is_set():
            try:
                peer, _ = listener.accept()
                break
            except socket.timeout:
                continue
        else:
            return
        with peer:
            if not audit:
                listener.close()
            if not armed.is_set() or stop.is_set():
                return
            clock_start = time.monotonic()
            prefix = bytearray()
            if audit:
                stats["upstream_attempts"] = 1
                if "_exchange_start" in stats:
                    stats["dial_start_ms"] = round((clock_start - stats["_exchange_start"]) * 1000, 1)
            family, addr = endpoint
            with socket.socket(family, socket.SOCK_STREAM) as upstream:
                operation = "core_connect" if core_dial is not None else "entry_connect"
                upstream.settimeout(4)
                if core_dial is not None:
                    _core_connect(upstream, core_dial, addr)
                    if stats is not None:
                        stats["core_connect"] = True
                elif interface is not None:
                    # Windows IP_UNICAST_IF takes a network-order IPv4 index.
                    index, local = interface
                    upstream.setsockopt(socket.IPPROTO_IP, 31, index.to_bytes(4, "big"))
                    upstream.bind((local, 0))
                if core_dial is None:
                    upstream.connect(addr)
                    if stats is not None:
                        stats["entry_tcp"] = True
                if audit:
                    stats["core_connect_ms" if core_dial else "entry_tcp_ms"] = elapsed()
                peer.settimeout(4)
                sources = [peer, upstream] + ([listener] if audit else [])
                while not stop.is_set():
                    operation = "select"
                    for src in select.select(sources, [], [], 0.1)[0]:
                        if src is listener:
                            operation = "local_accept"
                            _reject(listener, stats)
                            continue
                        operation = "remote_read" if src is upstream else "client_read"
                        data = src.recv(65536)
                        if stats is not None and data:
                            key = "received" if src is upstream else "sent"
                            if audit and not stats.get(key):
                                stats["first_" + key + "_ms"] = elapsed()
                            if key == "received" and len(prefix) < 6:
                                # Only the first TLS record header and message type, even if split.
                                prefix.extend(data[:6-len(prefix)])
                                if len(prefix) == 6 and prefix[1] == 3:
                                    if prefix[0] == 22 and prefix[5] == 2:
                                        stats["server_hello"] = True
                                        if audit:
                                            stats["server_hello_ms"] = elapsed()
                                    elif prefix[0] == 21:
                                        stats["tls_alert"] = True
                            stats[key] = stats.get(key, 0) + len(data)
                        if not data:
                            if audit:
                                stats["first_eof_ms"] = elapsed()
                                stats["first_eof"] = "remote_side" if src is upstream else "client_side"
                            return
                        operation = "client_write" if src is upstream else "remote_write"
                        (peer if src is upstream else upstream).sendall(data)
    except OSError as exc:
        if audit:
            stats["relay_error"] = type(exc).__name__
            stats["relay_operation"] = operation
            if clock_start is not None:
                stats["relay_error_ms"] = elapsed()
    finally:
        if audit:
            while not stop.is_set():
                try:
                    _reject(listener, stats)
                except socket.timeout:
                    continue
                except OSError:
                    break


@contextmanager
def single_dial(conf, interface=None, *, stats=None, core_dial=None, audit=False):
    if audit:
        if stats is None:
            raise ValueError("redial audit requires local counters")
        stats.update(upstream_attempts=0, blocked_local_redials=0)
    (server,) = conf["settings"]["vnext"]
    stream = conf["streamSettings"]
    if (
        conf.get("protocol") != "vless"
        or stream["network"] != "ws"
        or stream["security"] != "tls"
        or not stream["tlsSettings"]["serverName"]
        or stream["tlsSettings"]["allowInsecure"] is not False
        or stream["tlsSettings"]["serverName"] != stream["wsSettings"]["headers"]["Host"]
    ):
        raise ValueError("invalid pilot TLS binding")
    endpoint = _resolve(server["address"], server["port"])
    if core_dial is not None and (interface is not None or endpoint[0] != socket.AF_INET):
        raise ValueError("ambiguous dial mode")
    if interface is not None:
        import sys

        if sys.platform != "win32" or endpoint[0] != socket.AF_INET or type(interface[0]) != int or interface[0] <= 0:
            raise ValueError("invalid Windows IPv4 interface")
        ipaddress.IPv4Address(interface[1])
    armed, stop = threading.Event(), threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        server["address"], server["port"] = listener.getsockname()
        worker = threading.Thread(target=_relay, args=(listener, endpoint, armed, stop, interface, stats, core_dial, audit), daemon=True)
        worker.start()
        try:
            yield armed.set
        finally:
            stop.set()
            worker.join(10)
            if worker.is_alive():
                raise RuntimeError("pilot relay did not stop")
