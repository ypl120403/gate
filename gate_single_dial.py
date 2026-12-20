"""One upstream TCP connection per pre-reserved VLESS/WS pilot sample."""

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


def _relay(listener, endpoint, armed, stop, interface=None, stats=None):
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
            listener.close()
            if not armed.is_set() or stop.is_set():
                return
            family, addr = endpoint
            with socket.socket(family, socket.SOCK_STREAM) as upstream:
                upstream.settimeout(4)
                if interface is not None:
                    # Windows IP_UNICAST_IF takes a network-order IPv4 index.
                    index, local = interface
                    upstream.setsockopt(socket.IPPROTO_IP, 31, index.to_bytes(4, "big"))
                    upstream.bind((local, 0))
                upstream.connect(addr)
                if stats is not None:
                    stats["entry_tcp"] = True
                peer.settimeout(4)
                while not stop.is_set():
                    for src in select.select([peer, upstream], [], [], 0.1)[0]:
                        data = src.recv(65536)
                        if stats is not None and data:
                            key = "received" if src is upstream else "sent"
                            stats[key] = stats.get(key, 0) + len(data)
                        if not data:
                            return
                        (peer if src is upstream else upstream).sendall(data)
    except OSError:
        # Close on first failure. Never dial an alternate address.
        return


@contextmanager
def single_dial(conf, interface=None, *, stats=None):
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
        worker = threading.Thread(target=_relay, args=(listener, endpoint, armed, stop, interface, stats), daemon=True)
        worker.start()
        try:
            yield armed.set
        finally:
            stop.set()
            worker.join(10)
            if worker.is_alive():
                raise RuntimeError("pilot relay did not stop")
