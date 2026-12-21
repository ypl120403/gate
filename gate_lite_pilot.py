"""Simplified, budgeted integration pilot; no production publication.

Reuse the existing detection endpoint. A separate native client credential
is required only for end-to-end validation. Cloudflare monitoring is optional.
An unknown server log state is never reported as zero errors.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import time
import uuid
from urllib.parse import urlsplit
import gate_auto_intake as intake
import gate_cycle_control as cycle
import gate_lite_admission as admission
import gate_live_pilot as live
import gate_measure as measure
import gate_production as prod
from gate_budget import GitStore, ReservedSession, RUN_WINDOW
from gate_budget_cloud import GitHubAuthority
from gate_budget_guard import configured_budget
import vpngate

STUDY=49767078567
CHARGE=8
MARGIN=60

def budget_headroom(ledger,stamp):
    if any(e['active'] for e in ledger['entries'].values()):
        return 0
    if ledger['cooldown']>stamp:return 0
    entries=[e for e in ledger['entries'].values() if 0<=stamp-e['at']<25*3600+MARGIN]
    used=sum(e['count'] for e in entries)
    recent=sum(e['count'] for e in entries if stamp-e['at']<2*RUN_WINDOW+MARGIN)
    return max(0,min(1000-used,40-recent))

def settings(env):
    if env.get('GATE_CF_TAIL_TOKEN'):
        try:return live.profile(env['GATE_CF_TAIL_TOKEN'])
        except Exception:pass
    ident=env.get('EDGETUNNEL_UUID','').lower()
    if not ident:return None
    if str(uuid.UUID(ident))!=ident or uuid.UUID(ident).version!=4:
        raise ValueError('invalid native UUID')
    # Native profile confirmed from read-only Pages configuration. Recheck
    # configuration on changes; this branch is a controlled pilot only.
    return dict(project_host=live.HOST,uuid_value=ident,fingerprint='chrome',alpn='',
                deployment='5fe2d3a6-ab3f-4ebd-a492-a33af231a77a')

def check_worker(cfg,node,budget,lease,allowance,started,mono):
    with vpngate.make_session(pool_size=1,retries=0) as raw:
        raw.trust_env=False
        session=ReservedSession(raw,allowance,started,mono)
        try:r=vpngate.check_one(node,session,cfg.worker_base,cfg.check_timeout)
        finally:session.seal()
    return r,session.attempts

def run(status,env=os.environ):
    if (env.get('GITHUB_ACTIONS')!='true' or env.get('GITHUB_REPOSITORY')!=live.REPO
        or env.get('GITHUB_REF')!=live.BRANCH):
        raise ValueError('approved isolated runner required')
    env.update(GATE_CLOUD_ANCHOR=live.ANCHOR,GATE_CLOUD_RULES_VERIFIED='true',
               GATE_CLOUD_REPOSITORY=live.REPO,GATE_CLOUD_BUDGET='true',
               GATE_INIT_BUDGET='false',GATE_REQUIRE_ROUTE_EVIDENCE='false',
               CHECK_BACKEND='legacy',PROBE_443='false')
    if not all(env.get(k) for k in ('DOMAIN','GATE_GITHUB_TOKEN','GATE_STATE_TOKEN')):
        status['phase']='missing_existing_authority';return 2
    pub=GitHubAuthority(live.REPO,env['GATE_GITHUB_TOKEN'])
    priv=GitHubAuthority('ypl120403/gate-state',env['GATE_STATE_TOKEN'])
    stamp=prod.verify_authority(pub,priv,env)
    old,_,_=pub.get('/actions/runs/'+str(STUDY))
    if old.get('head_branch')!='validation/gate-128-study' or old.get('status')!='completed':
        status['phase']='old_study_not_stopped';return 2
    status['old_study_stopped']=True
    tip,stamp,_=pub.sample()
    ledger,stamp2=prod.read_json(pub,'/contents/budget.json?ref='+tip)
    from gate_budget import validate
    validate(ledger)
    from gate_health import snapshot
    health=snapshot(ledger,stamp2)
    status['available_conservative_budget']=min(budget_headroom(ledger,stamp2),health['pilot_request_headroom'])
    status['budget_blockers']=health['pilot_blockers']
    status['next_measurement_expiry']=health['next_measurement_expiry']
    if status['available_conservative_budget']<CHARGE:
        status['phase']='budget_protected';return 2
    cfg=vpngate.Config.load()
    if urlsplit(cfg.worker_base).scheme!='https':
        raise ValueError('HTTPS detector required')
    status['existing_detector_configured']=True
    report,nodes=intake.discover(cfg,int(stamp2)//3600)
    status['fresh_intake']=report
    native=settings(env)
    status['native_credential_available']=native is not None
    status['monitoring']='not_verified'
    if not nodes:
        status['phase']='no_candidates';return 2
    # Without a native client credential, do not consume the budget on a
    # partial test that cannot yield a usable tested route.
    if native is None:
        status['phase']='native_credential_required';return 2
    core=Path(env['GATE_PILOT_XRAY']).resolve()
    if not core.is_file():raise ValueError('verified client required')
    measure.check_curl()
    budget=configured_budget(GitStore('.',init=False),1000,Path('public'))
    started,mono=time.time(),time.monotonic()
    lease,n,reason=budget.reserve(CHARGE,minimum=CHARGE,pace_seconds=3600,purpose='measurement',measurement_limit=100)
    if not lease or n!=CHARGE:
        status['phase']='budget_deferred';status['budget_reason']=reason;return 2
    status['reserved']=n
    success=False
    try:
        node=nodes[0]
        result,attempts=check_worker(cfg,node,budget,lease,2,started,mono)
        status['detector_attempts']=attempts
        status['detector_success']=result.get('success') is True
        status['detector_failure_code']=result.get('failure_code')
        expected=measure.parse_ip(json.dumps({'ip':(result.get('exit') or {}).get('ip')}))
        if result.get('success') is not True or not expected:
            status['phase']='detector_failed_or_exit_unknown';return 2
        cand=cycle.Candidate(live.HOST+':443',node.host,node.port,expected)
        route,outbound=cycle.profile_for(cand,**native)
        nonce=uuid.uuid4().hex
        rows=[]
        begin=time.time()
        for i in range(1,4):
            if i>1:time.sleep(61)
            if not 0<=time.monotonic()-mono<RUN_WINDOW-30:
                raise ValueError('reservation expiry')
            stamp=time.time()
            status['client_attempts']+=1
            r=live.probe_one(core,outbound,nonce,i,live.TARGET)
            ok=r.get('ok') is True and r.get('observed_ip')==expected
            rows.append(dict(at=stamp,ok=ok,exit=r.get('observed_ip'),
                ttfb_ms=r.get('timing_ms',{}).get('time_starttransfer'),tls_verified=r.get('ok') is True))
            if not ok:break
        end=time.time()
        report={'version':1,'profile':route['profile'],'route':{k:route[k] for k in ('entry','host','port')},
                'target':live.TARGET,'expected_exit':expected,'samples':rows,'telemetry':None,
                'complete':False,'started_at':begin,'finished_at':end}
        qualified=admission.admit(report,route=route,expected_exit=expected,now=time.time())
        status['samples_passed']=sum(r['ok'] for r in rows)
        if not qualified:
            status['phase']='client_evidence_failed';return 2
        # No publication here. The exact measured route is staged as an
        # artifact, not silently substituted for the current subscription.
        line=f"{qualified['entry']}#Gate-verified-pilot$sstp://vpn:vpn@{qualified['host']}:{qualified['port']}\n"
        import gate_runtime_guard as guard
        if guard.verify(line,cfg.runtime_quarantine)!=1:raise ValueError('invalid staged route')
        Path('lite-staged-nodes.txt').write_text(line,encoding='utf8')
        status['client_verified']=True
        status['ttfb_median_ms']=qualified['ttfb_median_ms']
        status['phase']='client_verified_staged_not_published'
        success=True
        return 0
    finally:
        budget.finish(lease,CHARGE,cooldown=0 if success else 3600)

def main():
    status={'phase':'preflight','reserved':0,'detector_attempts':0,'client_attempts':0,
            'samples_passed':0,'client_verified':False,'production_deployed':False,
            'subscription_changed':False}
    try:code=run(status)
    except Exception as e:
        status['phase']='refused_or_failed';status['error_type']=type(e).__name__;code=2
    Path('lite-status.json').write_text(json.dumps(status,indent=2),encoding='utf8')
    print(json.dumps(status))
    return code

if __name__=='__main__':raise SystemExit(main())
