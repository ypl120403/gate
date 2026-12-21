"""One bounded, opt-in fresh-node pilot against the existing Pages deployment.

No production or trial subscription publication. Read-only profile discovery,
protected shared budget, isolated client process and scoped live log coverage.
The only new credential is a narrowly scoped Cloudflare API token; do not
include it or the project UUID in reports.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from unittest.mock import patch
import uuid

import requests
import gate_auto_intake as intake
import gate_client_canary as canary
import gate_cycle_control as cycle
import gate_measure as measure
import gate_pages_tail as tail
from gate_single_dial import single_dial
import gate_production as production
from gate_budget import GitStore
from gate_budget_cloud import GitHubAuthority
from gate_budget_guard import configured_budget
import vpngate

ACCOUNT='9e61c1e39d1676af7a48247b89376ed5'
PROJECT='edgetunnel-test'
HOST='edtest.zafue.cc.cd'
REPO='ypl120403/gate'
BRANCH='refs/heads/validation/edgetunnel-adaptation-20261217'
ANCHOR='8f75ecc94a781d56bd0ca4e628ed81a6d68a937d'
TARGET='https://ipinfo.io/json'
CHARGE=6

def read_json(session,path,*,envelope=True):
    with session.get(tail.API+path,timeout=(5,10),stream=True,allow_redirects=False) as r:
        if r.status_code!=200:raise ValueError('profile read refused')
        raw=bytearray()
        for chunk in r.iter_content(8192):
            raw.extend(chunk)
            if len(raw)>1024*1024:raise ValueError('oversized profile')
        d=json.loads(raw)
        if envelope:
            if d.get('success') is not True:raise ValueError('profile API error')
            return d['result']
        return d

def profile(token):
    with requests.Session() as session:
        session.trust_env=False
        session.headers.update({'Authorization':'Bearer '+token,'Accept':'application/json'})
        p=read_json(session,'/accounts/'+ACCOUNT+'/pages/projects/'+PROJECT)
        deployment=p['canonical_deployment']['id']
        if p['name']!=PROJECT or HOST not in p['domains'] or not re.fullmatch('[0-9a-f-]{36}',deployment):
            raise ValueError('project deployment mismatch')
        d=p['deployment_configs']['production']
        uid=d['env_vars']['UUID']['value'].lower()
        if str(uuid.UUID(uid))!=uid or uuid.UUID(uid).version!=4:
            raise ValueError('unsupported UUID profile')
        kv=d['kv_namespaces']['KV']
        if isinstance(kv,dict):kv=kv.get('namespace_id') or kv.get('id')
        if not isinstance(kv,str) or not re.fullmatch('[0-9a-f]{32}',kv):raise ValueError('KV identity mismatch')
        v=read_json(session,'/accounts/'+ACCOUNT+'/storage/kv/namespaces/'+kv+'/values/config.json',envelope=False)
        if ((v.get('协议类型') or v.get('协议'))!='vless' or v.get('传输协议')!='ws'
            or v.get('HOSTS')!=[HOST] or str(v.get('UUID','')).lower()!=uid
            or any(v.get(k) is not False for k in ('启用0RTT','随机路径','ECH'))
            or v.get('TLS分片') or v.get('Fingerprint')!='chrome'
            or not isinstance(v.get('ALPN'),str)):
            raise ValueError('unsupported native configuration; no approximation')
        return dict(project_host=HOST,uuid_value=uid,fingerprint=v['Fingerprint'],alpn=v['ALPN'],deployment=deployment)

def singbox_config(conf, port):
    """Translate only the strict WS/TLS template after redirect to the one-shot relay."""
    edge, = conf["settings"]["vnext"]
    stream = conf["streamSettings"]
    tls, ws = stream["tlsSettings"], stream["wsSettings"]
    if (edge["address"] != "127.0.0.1" or tls.get("fingerprint") != "chrome"
            or tls.get("alpn") or tls.get("allowInsecure") is not False
            or tls["serverName"] != HOST or ws["headers"]["Host"] != HOST):
        raise ValueError("unsupported pilot profile")
    user, = edge["users"]
    outbound = dict(type="vless", server=edge["address"], server_port=edge["port"],
                    uuid=user["id"], packet_encoding="xudp",
                    tls=dict(enabled=True, server_name=HOST, insecure=False,
                             utls=dict(enabled=True, fingerprint="chrome")),
                    transport=dict(type="ws", path=ws["path"], headers=ws["headers"]))
    return {"log":{"disabled":True}, "inbounds":[dict(type="http",listen="127.0.0.1",listen_port=port)],
            "outbounds":[outbound]}


def add_core_dial(config, local, ip, dest):
    config["inbounds"].append(dict(type="http", tag="egress", listen="127.0.0.1",
        listen_port=local[0], users=[dict(username="gate", password=local[1])]))
    config["outbounds"].append(dict(type="direct", tag="physical"))
    config["route"] = dict(auto_detect_interface=True, rules=[
        dict(inbound="egress", ip_cidr=[ip+"/32"], port=dest, outbound="physical"),
        dict(inbound="egress", action="reject")])


def probe_one(core,outbound,nonce,index,url,*,interface=None,workload=None,engine="xray",core_egress=False,
              download_budget=None):
    conf=copy.deepcopy(outbound)
    conf['streamSettings']['wsSettings']['headers'].update({'X-Gate-Run':nonce,'X-Gate-Sample':str(index)})
    clean={k:v for k,v in os.environ.items() if k in ('PATH','HOME','LANG','LC_ALL','TMPDIR','SYSTEMROOT')}
    if engine not in ("xray", "sing-box") or (engine == "sing-box" and workload is None):
        raise ValueError("unsupported client mode")
    if workload == "download" or download_budget is not None:
        if (workload != "download" or download_budget is None or engine != "sing-box"
                or url != "https://cachefly.cachefly.net/50mb.test"):
            raise ValueError("isolated download needs the exact approved target and its own lease")
    if workload == "exit":
        from gate_consistency import TARGETS
        if engine != "sing-box" or url not in (*TARGETS.values(), "https://myip.ipip.net/"):
            raise ValueError("unsupported exit measurement")
    stats = {}
    local = None
    if core_egress:
        if engine != "sing-box" or interface is not None:
            raise ValueError("core egress requires standalone sing-box")
        import ipaddress
        edge = conf["settings"]["vnext"][0]
        ip = str(ipaddress.IPv4Address(edge["address"]))
        dest = edge["port"]
        if dest not in (443, 8443):
            raise ValueError("unsupported entry")
        with socket.socket() as tmp_sock:
            tmp_sock.bind(("127.0.0.1", 0))
            local = (tmp_sock.getsockname()[1], uuid.uuid4().hex)
    dial = single_dial(conf, interface, stats=stats, core_dial=local, audit=workload is not None)
    with dial as arm, tempfile.TemporaryDirectory(prefix='gate-live-pilot-') as tmp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        path=Path(tmp)/'config.json'
        with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w',encoding='utf8') as f:
            config = singbox_config(conf,port) if engine=="sing-box" else canary.local_config(conf,port)
            if local:
                add_core_dial(config, local, ip, dest)
            json.dump(config, f)
        proc=subprocess.Popen([str(core),'run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=clean)
        try:
            for _ in range(30):
                if proc.poll() is not None:raise ValueError('client startup failure')
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.2):pass
                    break
                except OSError:time.sleep(.2)
            else:raise ValueError('client startup timeout')
            if workload == "download":
                # The relay stays closed until the shared authority reserves
                # two request units and a full MiB. No separate pilot permit.
                result = measure.measure(
                    download_budget, url, count=1, mode="download", proxy_port=port, isolated_client=True,
                    worker_requests_per_sample=2, measurement_limit=100, arm_download=arm,
                    client_label="sing-box", site_label="operator",
                )
                time.sleep(0.5)
                result["transport"] = dict(stats)
                return result
            if workload is not None and workload != "exit":
                from gate_lifetime import observe
                result = observe(port,workload,arm,trace=stats)
                # Allow the isolated core to finish or attempt an immediate
                # redial. Additional accepts are closed locally, never sent.
                time.sleep(0.5)
                stats.pop("_exchange_start", None)
                result["transport"] = dict(stats)
                if not result["ok"] and "dial_start_ms" in stats:
                    complete = [r["completed_ms"] for r in result["rows"] if "completed_ms" in r]
                    if complete and stats.get("first_eof") == "remote_side":
                        gap = stats["dial_start_ms"] + stats["first_eof_ms"] - complete[-1]
                        if gap >= 0:
                            result["remote_eof_after_response_ms"] = round(gap, 1)
                    if complete and stats.get("relay_operation") == "remote_read":
                        gap = stats["dial_start_ms"] + stats["relay_error_ms"] - complete[-1]
                        if gap >= 0:
                            result["remote_read_error_after_response_ms"] = round(gap, 1)
                if not result["ok"]:
                    from gate_entry_probe import failure_scope
                    result["failure_scope"] = failure_scope(result)
                return result
            send = measure._curl_sample

            def authorized_send(*args, **kwargs):
                # measure.sample checks the thread-local reservation first.
                arm()
                return send(*args, **kwargs)

            with patch.dict(os.environ,clean,clear=True), patch.object(measure, '_curl_sample', authorized_send):
                result = measure.sample(url,'ip',port)
            if workload == "exit":
                time.sleep(0.5)
                result["transport"] = dict(stats)
            return result
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)

def run(status,*,env=os.environ):
    if (env.get('GITHUB_ACTIONS')!='true' or env.get('GITHUB_REPOSITORY')!=REPO
        or env.get('GITHUB_REF')!=BRANCH):
        raise ValueError('isolated approved runner required')
    keys=('GATE_CF_TAIL_TOKEN','GATE_GITHUB_TOKEN','GATE_STATE_TOKEN','DOMAIN','GATE_PILOT_XRAY')
    missing=[k for k in keys if not env.get(k)]
    status['missing']=missing
    if missing:
        status['phase']='blocked_missing_credentials';return 2
    core=Path(env['GATE_PILOT_XRAY']).resolve()
    if not core.is_file():raise ValueError('verified core unavailable')
    settings=profile(env['GATE_CF_TAIL_TOKEN'])
    status['profile_verified']=True
    env['GATE_CLOUD_ANCHOR']=ANCHOR
    pub=GitHubAuthority(REPO,env['GATE_GITHUB_TOKEN'])
    priv=GitHubAuthority('ypl120403/gate-state',env['GATE_STATE_TOKEN'])
    production.verify_authority(pub,priv,env)
    env.update(GATE_CLOUD_RULES_VERIFIED='true',GATE_CLOUD_REPOSITORY=REPO,
               GATE_CLOUD_BUDGET='true',GATE_INIT_BUDGET='false',
               GATE_REQUIRE_ROUTE_EVIDENCE='false',CHECK_BACKEND='legacy',PROBE_443='false')
    status['budget_authority_verified']=True
    cfg=vpngate.Config.load()
    report,nodes=intake.discover(cfg,int(time.time())//3600)
    status['fresh_intake']=report
    chosen=next((n for n in nodes if measure.parse_ip(json.dumps({'ip':n.ip}))),None)
    if chosen is None:
        status['phase']='no_fresh_candidate';return 2
    cand=cycle.Candidate(HOST+':443',chosen.host,chosen.port,chosen.ip)
    route,outbound=cycle.profile_for(cand,**settings)
    nonce=uuid.uuid4().hex
    scope=tail.ScopedEvents(HOST,outbound['streamSettings']['wsSettings']['path'],nonce)
    budget=configured_budget(GitStore('.',init=False),1000,Path('public'))
    lease,n,reason=budget.reserve(CHARGE,minimum=CHARGE,purpose='measurement',measurement_limit=100,pace_seconds=3600)
    if not lease or n!=CHARGE:
        status['phase']='budget_deferred';status['budget_reason']=reason;return 2
    status['reserved']=n
    successful=False
    try:
        with tail.PagesTail(env['GATE_CF_TAIL_TOKEN'],ACCOUNT,PROJECT,settings['deployment'],scope) as stream:
            started=time.time()
            rows=[]
            for i in range(1,4):
                if i>1:time.sleep(61)
                stamp=time.time()
                status['attempts']+=1
                r=probe_one(core,outbound,nonce,i,TARGET)
                ok=r.get('ok') is True and r.get('observed_ip')==cand.expected_exit
                rows.append(dict(at=stamp,ok=ok,exit=r.get('observed_ip'),
                    ttfb_ms=r.get('timing_ms',{}).get('time_starttransfer'),tls_verified=r.get('ok') is True))
                if not ok:break
            finished=time.time()
            time.sleep(8)
        private_report={'version':1,'profile':route['profile'],'route':{k:route[k] for k in ('entry','host','port')},
                        'target':TARGET,'expected_exit':cand.expected_exit,'samples':rows,
                        'telemetry':None,'complete':False,'started_at':started,'finished_at':finished}
        a=scope.assess(private_report,start=stream.started_at,end=stream.ended_at,healthy=stream.healthy)
        # Detect any production deployment change before interpreting observations.
        after=profile(env['GATE_CF_TAIL_TOKEN'])
        unchanged=after==settings
        status.update(samples_passed=sum(x['ok'] for x in rows),
              observed_invocations=a['telemetry']['requests'],
              observed_cpu_errors=a['telemetry']['cpu_errors'],
              observed_disconnect_errors=a['telemetry']['disconnect_errors'],
              all_planned_samples_observed=a['all_planned_samples_observed'],
              deployment_unchanged=unchanged)
        successful=unchanged and len(rows)==3 and all(x['ok'] for x in rows) and a['all_planned_samples_observed']
        status['phase']='controlled_samples_observed' if successful else 'controlled_test_failed_or_incomplete'
        return 0 if successful else 2
    finally:
        # Conservative reservation includes potential extra invocations; never
        # infer exact Cloudflare billing from client attempts or sampled logs.
        budget.finish(lease,CHARGE,cooldown=0 if successful else 3600)

def main():
    status={'phase':'preflight','attempts':0,'reserved':0,'samples_passed':0,
            'production_deployed':False,'subscription_changed':False,
            'strict_release_authorized':False}
    try:
        code=run(status)
    except Exception:
        status['phase']='refused_or_failed';code=2
    Path('pilot-status.json').write_text(json.dumps(status,indent=2),encoding='utf8')
    print(json.dumps(status))
    return code

if __name__=='__main__':raise SystemExit(main())
