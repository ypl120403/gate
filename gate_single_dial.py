"""One upstream TCP connection per pre-reserved VLESS/WS pilot sample."""

import base64
import ipaddress
import select
import socket
import threading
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
            if audit:
                stats["upstream_attempts"] = 1
            family, addr = endpoint
            with socket.socket(family, socket.SOCK_STREAM) as upstream:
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
                peer.settimeout(4)
                sources = [peer, upstream] + ([listener] if audit else [])
                while not stop.is_set():
                    for src in select.select(sources, [], [], 0.1)[0]:
                        if src is listener:
                            _reject(listener, stats)
                            continue
                        data = src.recv(65536)
                        if stats is not None and data:
                            key = "received" if src is upstream else "sent"
                            if key == "received" and not stats.get(key) and len(data) >= 6 and data[1] == 3:
                                if data[0] == 22 and data[5] == 2:
                                    stats["server_hello"] = True
                                elif data[0] == 21:
                                    stats["tls_alert"] = True
                            stats[key] = stats.get(key, 0) + len(data)
                        if not data:
                            if audit:
                                stats["first_eof"] = "remote_side" if src is upstream else "client_side"
                            return
                        (peer if src is upstream else upstream).sendall(data)
    except OSError as exc:
        if audit:
            stats["relay_error"] = type(exc).__name__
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
