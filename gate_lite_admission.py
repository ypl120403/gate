"""Client evidence admission for the simplified Gate pilot.

No Cloudflare API credential required for this admission decision. Known
server-side errors veto the route. Missing telemetry is explicitly unknown,
not zero errors. This is a pilot admission policy, not production authority.
"""
import ipaddress
import math
from urllib.parse import urlsplit
import gate_route_quality as q
import vpngate

def admit(report,*,route,expected_exit,now,telemetry=None):
    try:
        if (report['version']!=1 or report['complete'] is not False
            or report['telemetry'] is not None
            or report['profile']!=route['profile']
            or report['route']!={k:route[k] for k in ('entry','host','port')}
            or report['expected_exit']!=expected_exit
            or not ipaddress.ip_address(expected_exit).is_global
            or not q.number(now,1,1e12)):
            return None
        if (vpngate.normalize_endpoint(route['entry'])!=route['entry']
            or vpngate.normalize_hostname(route['host'])!=route['host']
            or type(route['port']) is not int or not 1<=route['port']<=65535):
            return None
        target=urlsplit(report['target'])
        if (target.scheme!='https' or not target.hostname or target.username or target.password
            or target.query or target.fragment or any(target.hostname==x or target.hostname.endswith('.'+x)
            for x in ('speed.cloudflare.com','cp.cloudflare.com'))):return None
        rows=report['samples']
        if not isinstance(rows,list) or len(rows)!=3:return None
        start,end=report['started_at'],report['finished_at']
        if not q.number(start,1,now) or not q.number(end,start,now) or now-start>q.MAX_AGE:return None
        stamps=[];times=[]
        for r in rows:
            if (set(r)!= {'at','ok','exit','ttfb_ms','tls_verified'}
                or r['ok'] is not True or r['tls_verified'] is not True
                or r['exit']!=expected_exit or not q.number(r['ttfb_ms'],0,15000)
                or not q.number(r['at'],start,end)):
                return None
            stamps.append(r['at']);times.append(r['ttfb_ms'])
        if any(b-a<60 for a,b in zip(stamps,stamps[1:])):return None
        state='unavailable'
        if telemetry is not None:
            if not isinstance(telemetry,dict):return None
            if any(type(telemetry.get(k)) is not int or telemetry[k]<0 for k in ('cpu_errors','disconnect_errors','requests')):return None
            if telemetry['cpu_errors'] or telemetry['disconnect_errors'] or telemetry['requests']>6:return None
            # No claim of complete server coverage unless independently attested.
            state='observed_no_known_errors' if telemetry['requests'] else 'unavailable'
        return {'entry':route['entry'],'host':route['host'],'port':route['port'],
                'profile':route['profile'],'observed_at':stamps[-1],
                'valid_until':start+q.MAX_AGE,'ttfb_median_ms':sorted(times)[1],
                'client_verified':True,'monitoring':state,
                'production_qualified':False}
    except (KeyError,TypeError,ValueError,OverflowError):return None
