"""Controlled original EdgeTunnel / Gate A-B pilot.

Read-only Pages profile; existing shared budget; no subscription publication.
Inputs are existing private VLESS links from the real deployment. Native
control currently supports canonical unchained / only. A live tail is not an
exhaustive billing log: this writer never marks either arm complete.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import time
import uuid

import gate_client_canary as canary
import gate_live_pilot as live
import gate_pages_tail as tail
import gate_measure as measure
import gate_production as production
import gate_runtime_guard as runtime
from gate_budget import GitStore
from gate_budget_cloud import GitHubAuthority
from gate_budget_guard import configured_budget
import vpngate

SAMPLES = 3
CHARGE = 18  # Six paired attempts plus three exit checks, two charges each.
GAP = 61


def prepare(chain_link, native_link, settings):
    chain, a = canary.parse_link(chain_link, settings['project_host'], settings['deployment'])
    control, b = canary.parse_link(native_link, settings['project_host'], settings['deployment'],
                                  native_control=True)
    if ((chain['entry'], chain['profile']) != (control['entry'], control['profile'])
            or a['settings']['vnext'][0]['users'][0]['id'] != settings['uuid_value']
            or b['settings']['vnext'][0]['users'][0]['id'] != settings['uuid_value']):
        raise ValueError('native/chain profile or ingress mismatch')
    expected_tls={'serverName':settings['project_host'],'allowInsecure':False}
    if settings['fingerprint']: expected_tls['fingerprint']=settings['fingerprint']
    if settings['alpn']: expected_tls['alpn']=settings['alpn'].split(',')
    if a['streamSettings']['tlsSettings'] != expected_tls:
        raise ValueError('transport differs from verified deployment')
    return chain, a, b


def collect(probe, expected_exit, *, now=time.time, sleep=time.sleep):
    """Alternate arm order; one actual HTTPS transaction per arm per sample.

    Stop on first failure; no retry. Start-to-start separation is conservative.
    The adapter reserves the total budget before executing any of these calls.
    """
    rows={'chain':[], 'native':[]}
    started=now()
    for i in range(1,SAMPLES+1):
        if i>1: sleep(GAP)
        arms=('native','chain') if i%2 else ('chain','native')
        for arm in arms:
            stamp=now()
            r=probe(arm,i)
            ok=r.get('ok') is True and (arm!='chain' or r.get('observed_ip')==expected_exit)
            row={'at':stamp,'ok':ok,'tls_verified':r.get('ok') is True}
            row.update(exit=r.get('observed_ip'),ttfb_ms=r.get('timing_ms',{}).get('time_starttransfer'))
            rows[arm].append(row)
            if not ok:
                return rows,started,now()
    return rows,started,now()


def run(args, env=os.environ):
    if (env.get('GITHUB_ACTIONS')!='true' or env.get('GITHUB_REPOSITORY')!=live.REPO
            or env.get('GITHUB_REF')!='refs/heads/development/gate-2-control'):
        raise ValueError('isolated approved runner required')
    for key in ('GATE_CF_TAIL_TOKEN','GATE_GITHUB_TOKEN','GATE_STATE_TOKEN','GATE_CHAIN_LINK',
                'GATE_NATIVE_CONTROL_LINK','GATE_EXPECTED_EXIT','GATE_PILOT_XRAY'):
        if not env.get(key): raise ValueError('required private input missing')
    if args.output.exists() or args.output.resolve().is_relative_to(Path('public').resolve()):
        raise ValueError('new private output required')
    expected=measure.parse_ip(json.dumps({'ip':env['GATE_EXPECTED_EXIT']}))
    core=Path(env['GATE_PILOT_XRAY']).resolve()
    if not expected or not core.is_file(): raise ValueError('invalid private pilot inputs')
    measure.check_curl()
    settings=live.profile(env['GATE_CF_TAIL_TOKEN'])
    route, chain, native=prepare(env['GATE_CHAIN_LINK'],env['GATE_NATIVE_CONTROL_LINK'],settings)
    if (route['host'],route['port']) in vpngate.parse_runtime_quarantine(env.get('GATE_RUNTIME_QUARANTINE','')):
        raise ValueError('quarantined route')
    env.update(GATE_CLOUD_ANCHOR=live.ANCHOR,GATE_CLOUD_RULES_VERIFIED='true',
               GATE_CLOUD_REPOSITORY=live.REPO,GATE_CLOUD_BUDGET='true',
               GATE_INIT_BUDGET='false')
    production.verify_authority(GitHubAuthority(live.REPO,env['GATE_GITHUB_TOKEN']),
                               GitHubAuthority('ypl120403/gate-state',env['GATE_STATE_TOKEN']),env)
    budget=configured_budget(GitStore('.',init=False),1000,Path('public'))
    lease,n,_=budget.reserve(CHARGE,minimum=CHARGE,purpose='measurement',measurement_limit=100,pace_seconds=3600)
    if not lease or n!=CHARGE:
        raise ValueError('shared budget deferred')
    ok=False
    try:
        nonce={k:uuid.uuid4().hex for k in ('chain','native')}
        scope={'chain':tail.ScopedEvents(live.HOST,chain['streamSettings']['wsSettings']['path'],nonce['chain']),
               'native':tail.ScopedEvents(live.HOST,'/',nonce['native'],native_control=True)}
        with tail.PagesTail(env['GATE_CF_TAIL_TOKEN'],live.ACCOUNT,live.PROJECT,settings['deployment'],scope['chain']) as cs, \
             tail.PagesTail(env['GATE_CF_TAIL_TOKEN'],live.ACCOUNT,live.PROJECT,settings['deployment'],scope['native']) as ns:
            def probe(arm,i):
                return live.probe_one(core,chain if arm=='chain' else native,nonce[arm],i,live.TARGET)
            rows,start,end=collect(probe,expected)
            time.sleep(8)
        unchanged=live.profile(env['GATE_CF_TAIL_TOKEN'])==settings
        reports={}
        for arm in ('chain','native'):
            base={'version':1,'profile':route['profile'],'route':{k:route[k] for k in ('entry','host','port')},
                  'target':live.TARGET,'samples':rows[arm],'started_at':start,'finished_at':end,
                  'telemetry':None,'complete':False}
            if arm=='chain': base['expected_exit']=expected
            stream=cs if arm=='chain' else ns
            reports[arm]={'report':base,'observation':scope[arm].assess(base,start=stream.started_at,
                                            end=stream.ended_at,healthy=stream.healthy)}
        ok=unchanged and all(len(rows[k])==SAMPLES and all(s['ok'] for s in rows[k])
                             and reports[k]['observation']['all_planned_samples_observed'] for k in rows)
        result={'version':1,'deployment_unchanged':unchanged,'arms':reports,
                'all_planned_samples_observed':ok,'strict_release_authorized':False}
        if ok:
            from gate_equivalent import inspect_pair
            try:
                result["quality"]=inspect_pair(result,route["profile"],live.TARGET,time.time())
            except (ValueError,TypeError,KeyError):
                ok=False
        if ok:
            from gate_consistency import TARGETS, verdict
            binding = reports["chain"]["report"]["route"]
            checks = {}
            for i,(name,url) in enumerate(dict(TARGETS,cn="https://myip.ipip.net/").items(),1):
                at=time.time()
                x=live.probe_one(core,chain,uuid.uuid4().hex,i,url)
                checks[name]=dict(at=at,target=url,profile=route["profile"],route=binding,
                    tls_verified=x.get("ok") is True,ok=x.get("ok"),status=x.get("status"),ip=x.get("observed_ip"))
                if x.get("ok") is not True or x.get("observed_ip")!=expected:
                    break
            result["consistency"]=checks
            result["deployment_unchanged"]=live.profile(env["GATE_CF_TAIL_TOKEN"])==settings
            ok=result["deployment_unchanged"] and verdict(checks,binding,time.time(),expected,profile=route["profile"])=="consistent"
        result["quality_verified"]=ok
        with os.fdopen(os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w',encoding='utf8') as f:
            json.dump(result,f,indent=2,allow_nan=False)
        return 0 if ok else 2
    finally:
        budget.finish(lease,CHARGE,cooldown=0 if ok else 3600)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--authorized',action='store_true',required=True)
    a=p.parse_args()
    try: return run(a)
    except Exception:
        print('Paired pilot refused or incomplete; no release authorization.')
        return 2


if __name__=='__main__':raise SystemExit(main())
