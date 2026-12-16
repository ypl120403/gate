"""Run explicitly selected regression files with non-loopback Python sockets denied."""

import os
import sys
from pathlib import Path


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
            raise RuntimeError("non-loopback socket forbidden in acceptance")


if __name__ == "__main__":
    sys.addaudithook(audit)
    os.environ["GIT_ALLOW_PROTOCOL"] = "file"
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    sys.path.insert(0, str(root))
    import pytest

    raise SystemExit(pytest.main(["-p", "no:cacheprovider", *sys.argv[1:]]))
