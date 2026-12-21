"""Cooperative route intake, evidence admission and retry state.

Never grants network calls itself: the measurement adapter must reserve from
the existing protected budget. State and evidence are private. A proposed
replacement must still pass the existing production publication guard.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from urllib.parse import urlencode
import base64
import uuid

from gate_budget import BudgetError
import gate_route_evidence as evidence
import gate_route_quality as quality
import gate_client_canary as canary
import vpngate

MAX_STATE = 200
RETRY = 3600
MAX_RETRY = 24 * 3600


@dataclass(frozen=True)
class Candidate:
    entry: str
    host: str
    port: int
    expected_exit: str

    @property
    def key(self):
        return (self.entry, self.host, self.port)

    def native_link(self, *, project_host, uuid_value, fingerprint, alpn):
        # Match original EdgeTunnel's native JSON key order and XOR/base64 path.
        # This adapter supports the canonical TLS/WS profile only.
        if (vpngate.normalize_endpoint(self.entry) != self.entry
                or vpngate.normalize_hostname(self.host) != self.host
                or not re.fullmatch(r'vpn[0-9]+\.opengw\.net', self.host)
                or type(self.port) is not int or not 1 <= self.port <= 65535
                or vpngate.normalize_hostname(project_host) != project_host):
            raise ValueError('invalid candidate or project')
        ident = str(uuid.UUID(uuid_value))
        if ident != uuid_value or uuid.UUID(ident).version != 4:
            raise ValueError('canonical UUIDv4 required')
        d = dict(type='sstp', username='vpn', password='vpn',
                 hostname=self.host, port=self.port)
        raw = json.dumps(d, separators=(',', ':')).encode()
        key = ident.encode()
        path = '/video/' + base64.b64encode(bytes(x ^ key[i % len(key)] for i,x in enumerate(raw))).decode()
        q = dict(security='tls', type='ws', host=project_host, fp=fingerprint,
                 sni=project_host, path=path, encryption='none', alpn=alpn)
        return 'vless://' + ident + '@' + self.entry + '?' + urlencode(q)


def empty(profile):
    if not re.fullmatch('[0-9a-f]{64}',profile):
        raise ValueError('invalid profile')
    return {'version':1,'profile':profile,'records':[]}


def key(row):
    return (row['entry'],row['host'],row['port'])


def validate_state(state,profile,now):
    if not isinstance(state,dict) or set(state)!= {'version','profile','records'} or state['version']!=1 or state['profile']!=profile:
        raise ValueError('private state identity mismatch')
    if not isinstance(state['records'],list) or len(state['records'])>MAX_STATE:
        raise ValueError('invalid private state size')
    seen=set()
    for r in state['records']:
        if set(r)!= {'entry','host','port','failures','retry_at','updated_at','evidence'}:
            raise ValueError('invalid route state fields')
        if (vpngate.normalize_endpoint(r['entry']) != r['entry']
            or vpngate.normalize_hostname(r['host']) != r['host']
            or type(r['port']) is not int or not 1<=r['port']<=65535
            or type(r['failures']) is not int or not 0<=r['failures']<=100
            or not quality.number(r['updated_at'],1,now)
            or not quality.number(r['retry_at'],r['updated_at'],r['updated_at']+MAX_RETRY)
            or key(r) in seen):
            raise ValueError('invalid route state')
        seen.add(key(r))
        if r['evidence'] is not None:
            d=r['evidence']
            if (not isinstance(d,dict) or d.get('profile')!=profile
                or not isinstance(d.get('routes'),list) or len(d['routes'])!=1
                or key(d['routes'][0])!=key(r) or r['failures']!=0):
                raise ValueError('private evidence binding mismatch')
            # Validate schema even if the evidence has since expired.
            quality.eligible_routes(json.dumps(d),profile,[r['entry']],now)
    return state


def _hold_failed_sessions(records, observations, profile, now):
    """Invalidate only a failed physical entry + SSTP endpoint, never a whole country or host."""
    from gate_session_evidence import failed_binding
    for observation in observations:
        failure = failed_binding(observation, profile, now)
        if failure is None:
            continue
        k, stamp = failure
        entry, host, port = k
        if (not isinstance(entry, str) or not isinstance(host, str)
                or vpngate.normalize_endpoint(entry) != entry or vpngate.normalize_hostname(host) != host
                or type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("invalid session route")
        old = records.get(k)
        if old and old["updated_at"] >= stamp:
            continue  # replay or a newer probe already superseded this observation
        if not old and (stamp + RETRY <= now or len(records) >= MAX_STATE):
            continue
        # Do not extend a cooldown through replay or create success evidence.
        records[k] = dict(entry=entry, host=host, port=port, failures=max(1, old["failures"] if old else 0),
                          retry_at=max(stamp + RETRY, old["retry_at"] if old else 0),
                          updated_at=stamp, evidence=None)


def cycle(state,candidates,*,profile,now,measure,attest,quarantine=(),limit=1,clock=None,session_pairs=()):
    """Measure bounded fresh candidates; no retries or fallback to untested pairs.

    measure(candidate) returns an incomplete real canary report or raises.
    attest(report) returns independently scoped telemetry, never a guessed count.
    This function intentionally does not initiate a fresh measurement when
    state integrity, authority, or evidence collection is unavailable.
    """
    if type(limit) is not int or not 1<=limit<=3:
        raise ValueError('invalid cycle limit')
    clock=clock or (lambda:now)
    state=copy.deepcopy(validate_state(state,profile,now))
    records={key(r):r for r in state['records']}
    if session_pairs:
        if not isinstance(session_pairs, (list, tuple)) or len(session_pairs) > MAX_STATE:
            raise ValueError("invalid number of session pairs")
        _hold_failed_sessions(records, session_pairs, profile, now)
    blocked=set(quarantine)
    attempted=0
    success=0
    deferred=False
    seen=set()
    for c in candidates:
        if attempted>=limit: break
        k=c.key
        if k in seen or (c.host,c.port) in blocked: continue
        seen.add(k)
        previous=records.get(k)
        if previous and previous['retry_at']>now: continue
        attempted+=1
        accepted=None
        try:
            report=measure(c)
            if (report.get('profile')!=profile or key(report['route'])!=k
                or report.get('expected_exit')!=c.expected_exit):
                raise ValueError('candidate measurement identity mismatch')
            telemetry=attest(report)
            accepted=evidence.assemble(report,telemetry,now=clock())
        except BudgetError:
            # Budget refusal is not a route failure; retain prior fresh evidence.
            deferred=True
            break
        except (OSError,ValueError,TypeError,KeyError,RuntimeError):
            # Do not retain older success for a route that has just failed.
            accepted=None
        stamp=clock()
        if not quality.number(stamp,now,now+MAX_RETRY):
            raise ValueError('cycle clock moved outside bound')
        failures=0 if accepted else min(100,1+(previous['failures'] if previous else 0))
        delay=RETRY if accepted else min(MAX_RETRY,RETRY*2**min(failures-1,5))
        records[k]=dict(entry=c.entry,host=c.host,port=c.port,
                        failures=failures,retry_at=stamp+delay,updated_at=stamp,evidence=accepted)
        if accepted: success+=1
        # Unknown measurement or telemetry stops the round; no cascade of retries.
        if not accepted: break
    current=clock()
    # Keep bounded state; recent failures survive for retry suppression.
    retained=sorted(records.values(),key=lambda r:(-r['updated_at'],key(r)))[:MAX_STATE]
    selected=[]
    for r in retained:
        if (r['host'],r['port']) in blocked or r['evidence'] is None: continue
        if quality.eligible_routes(json.dumps(r['evidence']),profile,[r['entry']],current):
            selected.append(r['evidence']['routes'][0])
    selected.sort(key=lambda r:(sorted(s['ttfb_ms'] for s in r['samples'])[len(r['samples'])//2],key(r)))
    unique={}
    for r in selected:
        unique.setdefault((r['host'],r['port']),r)
    selected=list(unique.values())[:5]
    qualified={'version':1,'profile':profile,'routes':selected}
    if selected:
        # Apply the existing exact-route admission policy to the combined set.
        quality.eligible_routes(json.dumps(qualified),profile,[r['entry'] for r in selected],current)
    new={'version':1,'profile':profile,'records':retained}
    validate_state(new,profile,current)
    return new,qualified if selected else None,{'attempted':attempted,'accepted':success,
         'fresh_evidence_routes':len(selected),'publication_authorized':False,'budget_deferred':deferred,
         'decision':'stage_for_production_guard' if selected else 'retain_previous_with_warning'}


def profile_for(candidate,**settings):
    link=candidate.native_link(project_host=settings['project_host'],uuid_value=settings['uuid_value'],
                               fingerprint=settings['fingerprint'],alpn=settings['alpn'])
    return canary.parse_link(link,settings['project_host'],settings['deployment'])
