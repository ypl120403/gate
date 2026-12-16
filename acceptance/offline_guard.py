import sys


def audit(event, args):
    if event in (
        "socket.connect",
        "socket.getaddrinfo",
        "socket.sendto",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
    ):
        host = args[1] if event in ("socket.connect", "socket.sendto") else args[0]
        if isinstance(host, tuple):
            host = host[0]
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise RuntimeError("network forbidden")


sys.addaudithook(audit)
