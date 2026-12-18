"""Only compare externally observed IPv4 on the same route in a short window."""

import ipaddress
import math
import re


def verdict(samples, route, now, expected=None, *, profile=None):
    """Legacy diagnostic comparisons never confer eligibility. Admission requires profile."""
    if type(now) not in (float, int) or not 0 < now < 2**53:
        return "unknown"
    if profile is not None and (
        not isinstance(profile, str)
        or not re.fullmatch("[a-f0-9]{64}", profile)
        or not isinstance(route, dict)
        or set(route) != {"entry", "host", "port"}
        or not isinstance(expected, str)
    ):
        return "unknown"
    if not route or not isinstance(samples, dict) or set(samples) != {"cn", "cloudflare", "claude"}:
        return "unknown"
    ips = set()
    for key, row in samples.items():
        try:
            if not isinstance(row, dict) or not isinstance(row["ip"], str):
                return "unknown"
            if profile is not None and (
                row["profile"] != profile
                or row["target"] not in ((TARGETS[key], "https://myip.ipip.net/") if key == "cn" else (TARGETS[key],))
                or row["ok"] is not True
                or row["tls_verified"] is not True
                or type(row["status"]) is not int
                or row["status"] != 200
                or type(row["route"]["port"]) is not int
            ):
                return "unknown"
            t = row["at"]
            if row["route"] != route or type(t) not in (int, float) or not math.isfinite(t) or not 0 <= now - t <= 120:
                return "unknown"
            ip = ipaddress.IPv4Address(row["ip"])
            if not ip.is_global or ip.is_multicast:
                return "unknown"
            ips.add(str(ip))
        except (KeyError, TypeError, ValueError, OverflowError):
            return "unknown"
    return "consistent" if len(ips) == 1 and (expected is None or expected in ips) else "mismatch"


TARGETS = {
    "cn": "https://4.ipw.cn/",
    "cloudflare": "https://www.cloudflare.com/cdn-cgi/trace",
    "claude": "https://claude.ai/cdn-cgi/trace",
}


def parse_target(url, body):
    if url not in TARGETS.values() and url != "https://myip.ipip.net/":
        return None
    try:
        text = body.decode("utf8").strip()
        if url == "https://myip.ipip.net/":
            import re

            match = re.match(r"^当前 IP：([0-9.]+)\s", text)
            if not match:
                return None
            text = match[1]
        elif url != TARGETS["cn"]:
            lines = text.splitlines()
            if [line for line in lines if line.startswith("h=")] != ["h=" + url.split("/")[2]]:
                return None
            (text,) = [line[3:] for line in lines if line.startswith("ip=")]
        ip = ipaddress.IPv4Address(text)
        return str(ip) if ip.is_global and not ip.is_multicast else None
    except (ValueError, UnicodeError):
        return None
