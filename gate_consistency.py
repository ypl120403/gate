"""Only compare externally observed IPv4 on the same route in a short window."""
import ipaddress
import math

def verdict(samples, route, now, expected=None):
    if not route or not isinstance(samples,dict) or set(samples)!={"cn","cloudflare","claude"}:
        return "unknown"
    ips=set()
    for row in samples.values():
        try:
            t=row["at"]
            if row["route"]!=route or type(t) not in (int,float) or not math.isfinite(t) or not 0<=now-t<=120:
                return "unknown"
            ip=ipaddress.IPv4Address(row["ip"])
            if not ip.is_global or ip.is_multicast:
                return "unknown"
            ips.add(str(ip))
        except (KeyError,TypeError,ValueError):
            return "unknown"
    return "consistent" if len(ips)==1 and (expected is None or expected in ips) else "mismatch"
