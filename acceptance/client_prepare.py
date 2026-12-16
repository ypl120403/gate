"""Offline, single-route sing-box configuration check. Never starts a listener."""

import argparse
import json
import subprocess
from pathlib import Path
from uuid import UUID


def isolated(row, port=39181):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("invalid loopback port")
    if set(row) != {"type", "tag", "uuid", "server", "server_port", "tls", "transport"} or row["type"] != "vless":
        raise ValueError("unsupported outbound")
    tls, ws = row["tls"], row["transport"]
    if set(tls) != {"enabled", "server_name"} or tls["enabled"] is not True:
        raise ValueError("strict TLS required")
    if set(ws) != {"type", "headers", "path"} or ws["type"] != "ws" or ws["headers"] != {"Host": tls["server_name"]}:
        raise ValueError("unexpected transport")
    for name in (row["server"], tls["server_name"], ws["path"], row["uuid"]):
        if not isinstance(name, str) or not name or not name.isascii() or not name.isprintable() or " " in name:
            raise ValueError("invalid route")
    if (
        not ws["path"].startswith("/video/")
        or not ws["path"][7:].split("?")[0]
        or str(UUID(row["uuid"])) != row["uuid"]
    ):
        raise ValueError("invalid WS path or identifier")
    if type(row["server_port"]) is not int or not 1 <= row["server_port"] <= 65535:
        raise ValueError("invalid remote port")
    return {
        "log": {"disabled": True},
        "inbounds": [{"type": "http", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [dict(row, tag="measured")],
        "route": {"final": "measured"},
    }


def verify(rows, core, port):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 500:
        raise ValueError("invalid sample count")
    passed = 0
    for row in rows:
        try:
            payload = json.dumps(isolated(row, port)).encode()
            result = subprocess.run(
                [str(core), "check", "-c", "stdin"],
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
                check=False,
            )
            passed += int(result.returncode == 0)
        except (ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            continue
    return {"samples": len(rows), "accepted": passed, "rejected": len(rows) - passed}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("fixture", type=Path)
    p.add_argument("core", type=Path)
    p.add_argument("--port", type=int, default=39181)
    args = p.parse_args()
    try:
        summary = verify(json.loads(args.fixture.read_bytes())["outbounds"], args.core.resolve(strict=True), args.port)
    except (ValueError, KeyError, TypeError, OSError):
        raise SystemExit("fixture or core unavailable") from None
    print(json.dumps(summary))
    raise SystemExit(int(summary["rejected"] != 0))
