"""Opt-in bounded real-route test using an isolated Xray process.

Reads an actual native VLESS/WS/TLS link from a private file, validates its
SSTP identity, and tests an operator-authorized HTTPS IP-JSON endpoint.
Does not alter system proxy, EdgeTunnel, subscriptions or production state.
The output is deliberately INCOMPLETE until independent scoped telemetry is
attached. No claim of verified Cloudflare billing or automatic publication.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.parse import parse_qsl, urlsplit, unquote
import uuid

import gate_measure as measure
from gate_budget import BudgetError, GitStore
from gate_budget_guard import configured_budget
import vpngate

SAMPLES = 3
GAP = 61


def parse_link(link, own_host, deployment, *, native_control=False):
    if not isinstance(link,str) or len(link)>16384 or any(ord(c)<32 for c in link):
        raise ValueError('invalid native link')
    p=urlsplit(link)
    if p.scheme!='vless' or not p.username or p.password or not p.hostname or not p.port or p.path:
        raise ValueError('only native VLESS/WS/TLS supported')
    ident=str(uuid.UUID(p.username))
    if uuid.UUID(ident).version!=4 or ident!=p.username.lower():
        raise ValueError('invalid route identity')
    pairs=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=32)
    q=dict(pairs)
    if len(q)!=len(pairs) or set(q)-{'security','type','host','fp','sni','path','encryption','alpn','allowInsecure'}:
        raise ValueError('unsupported transport option; no approximation')
    if (q.get('type')!='ws' or q.get('security')!='tls' or q.get('encryption','none')!='none' or
        q.get('host')!=own_host or q.get('sni')!=own_host or vpngate.normalize_hostname(own_host)!=own_host or
        q.get('allowInsecure','0') not in ('0','false') or not deployment or len(deployment)>128):
        raise ValueError('route not bound to authorized project or unsupported settings')
    path=q.get('path','')
    if native_control:
        # Deliberately support only the unambiguous native root path.
        # Custom path/proxyIP/early-data controls require separate validation.
        if path != '/':
            raise ValueError('control requires original unchained root path')
        host, port = None, None
    else:
        if not path.startswith('/video/') or '?' in path or '#' in path or '\\' in path:
            raise ValueError('only canonical native chain path supported; early-data/random-path not supported')
        raw=base64.b64decode(unquote(path[7:]),validate=True)
        key=ident.encode()
        d=json.loads(bytes(x^key[i%len(key)] for i,x in enumerate(raw)))
        if not isinstance(d,dict): raise ValueError('invalid decoded route')
        host=d.get('hostname'); port=d.get('port')
        if (d.get('type')!='sstp' or d.get('username')!='vpn' or d.get('password')!='vpn' or
            vpngate.normalize_hostname(host)!=host or type(port) is not int or not 1<=port<=65535):
            raise ValueError('native SSTP identity mismatch')
    entry=vpngate.normalize_endpoint(f'[{p.hostname}]:{p.port}' if ':' in p.hostname else f'{p.hostname}:{p.port}')
    if not entry: raise ValueError('invalid entry')
    tls={'serverName':own_host,'allowInsecure':False}
    if q.get('fp'): tls['fingerprint']=q['fp']
    if q.get('alpn'): tls['alpn']=q['alpn'].split(',')
    profile=hashlib.sha256(json.dumps({'deployment':deployment,'server':own_host,'uuid':ident,'tls':tls,'transport':'vless-ws-tls'},sort_keys=True,separators=(',',':')).encode()).hexdigest()
    outbound={'protocol':'vless','settings':{'vnext':[{'address':p.hostname,'port':p.port,'users':[{'id':ident,'encryption':'none'}]}]},
              'streamSettings':{'network':'ws','security':'tls','tlsSettings':tls,'wsSettings':{'path':path,'headers':{'Host':own_host}}},'mux':{'enabled':False}}
    return {'entry':entry,'host':host,'port':port,'profile':profile},outbound


def local_config(outbound, port):
    return {'log':{'loglevel':'none'},'inbounds':[{'listen':'127.0.0.1','port':port,'protocol':'http','settings':{}}],
            'outbounds':[outbound]}


def collect(budget, route, url, expected, port, *, sample=measure.sample, sleep=time.sleep, now=time.time, split=False):
    """Three planned client attempts, no retries; stop on first failure.
    Conservative full reservation remains charged even on early stop. The
    number of Cloudflare invocations must be independently observed.
    """
    measure.endpoint(url)
    if not measure.parse_ip(json.dumps({'ip':expected})):
        raise ValueError('expected global exit required')
    u=urlsplit(url)
    if any(u.hostname==x or u.hostname.endswith('.'+x) for x in ('speed.cloudflare.com','cp.cloudflare.com')):
        raise ValueError('local speed-test endpoint prohibited')
    lease,n,reason=budget.reserve(SAMPLES,minimum=SAMPLES,purpose='measurement',measurement_limit=min(100,budget.limit//10),pace_seconds=3600,split_pace=split)
    if not lease or n!=SAMPLES:
        raise BudgetError('no safe canary reservation: '+reason)
    rows=[]
    started=now()
    for i in range(n):
        if i: sleep(GAP)
        stamp=now()
        r=sample(url,'ip',port)
        ok=r.get('ok') is True and r.get('observed_ip')==expected
        rows.append({'at':stamp,'ok':ok,'exit':r.get('observed_ip'),'ttfb_ms':r.get('timing_ms',{}).get('time_starttransfer'),'tls_verified':r.get('ok') is True})
        if not ok: break
    budget.finish(lease,n,cooldown=3600 if not all(r['ok'] for r in rows) else 0)
    return {'started_at':started,'finished_at':now(),'version':1,'profile':route['profile'],'route':{k:route[k] for k in ('entry','host','port')},'target':url,'expected_exit':expected,'samples':rows,'telemetry':None,'complete':False,'planned_attempts':n}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--uri-file',type=Path,required=True);p.add_argument('--own-host',required=True);p.add_argument('--deployment-id',required=True)
    p.add_argument('--xray',type=Path,required=True);p.add_argument('--url',required=True);p.add_argument('--expected-exit',required=True)
    p.add_argument('--git-ledger',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--public-dir',type=Path,default=Path('public'));p.add_argument('--authorized',action='store_true',required=True)
    a=p.parse_args()
    try:
        if os.environ.get('GATE_CLOUD_BUDGET')!='true':
            raise ValueError('existing cloud budget required, no independent ledger')
        if any(x.resolve().is_relative_to(a.public_dir.resolve()) for x in (a.uri_file,a.output)) or a.output.exists():
            raise ValueError('private input and new private output required')
        if not a.xray.is_file() or not a.git_ledger.is_dir(): raise ValueError('existing core and authority clone required')
        with a.uri_file.open(encoding='utf8') as f: link=f.read(16385).strip()
        route,outbound=parse_link(link,a.own_host,a.deployment_id)
        measure.check_curl()
        measure.endpoint(a.url)
        budget=configured_budget(GitStore(str(a.git_ledger),init=False),1000,a.public_dir)
        with tempfile.TemporaryDirectory(prefix='gate-canary-') as tmp:
            with socket.socket() as s:
                s.bind(('127.0.0.1',0));port=s.getsockname()[1]
            cfg=Path(tmp)/'config.json'
            with os.fdopen(os.open(cfg,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w',encoding='utf8') as f:
                json.dump(local_config(outbound,port),f)
            proc=subprocess.Popen([str(a.xray.resolve()),'run','-c',str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=measure.clean_env())
            try:
                # Only a loopback TCP readiness test; never contacts the project.
                for _ in range(30):
                    if proc.poll() is not None: raise ValueError('core startup failed')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2): pass
                        break
                    except OSError: time.sleep(.2)
                else: raise ValueError('core startup timeout')
                result=collect(budget,route,a.url,a.expected_exit,port,split=os.environ.get('GATE_SPLIT_PACE')=='true')
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=3)
                    except subprocess.TimeoutExpired: proc.kill();proc.wait(timeout=3)
        with os.fdopen(os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w',encoding='utf8') as f:
            json.dump(result,f,indent=2,allow_nan=False)
        return 0 if len(result['samples'])==SAMPLES and all(r['ok'] for r in result['samples']) else 2
    except (OSError,ValueError,TypeError,KeyError,BudgetError,subprocess.SubprocessError):
        print('Canary refused/failed. No production changes; check private route, core and existing cloud budget.')
        return 2


if __name__=='__main__':
    raise SystemExit(main())
