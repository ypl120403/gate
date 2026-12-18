"""Request-control RC regressions; all evidence and nodes are synthetic."""
import copy
import json
from dataclasses import replace

import pytest

import gate_request_cost as cost
import gate_route_quality as q
import vpngate as v
from tests.helpers import make_config
from tests.test_route_quality import NOW, ENTRY, HOST, PROFILE, evidence, data


def control(d=None):
    d = d or evidence()
    r = d['routes'][0]
    t = copy.deepcopy(r['telemetry'])
    t['internal_errors'] = 0
    return {'version': 1, 'profile': PROFILE, 'controls': [{
        'route_sha256': cost.route_digest(r), 'entry': r['entry'], 'target': r['target'],
        'samples': [{k: s[k] for k in ('at','ok','tls_verified')} for s in r['samples']],
        'telemetry': t, 'gate_internal_errors': 0}]}


def qualified(d, c, entries=(ENTRY,), now=NOW):
    return q.eligible_routes(json.dumps(d), PROFILE, entries, now,
                            native_control_raw=json.dumps(c), require_native_control=True)


def test_equal_native_request_cost_passes():
    d=evidence()
    assert len(qualified(d, control(d))) == 1


def test_request_amplification_vetoes_every_route():
    d=evidence()
    d['routes'][0]['telemetry']['requests']=4
    c=control(d)
    c['controls'][0]['telemetry']['requests']=3
    assert qualified(d,c)==()


@pytest.mark.parametrize('reason', ['missing_scope','missing_logs','cpu','disconnect','internal',
    'gate_internal','wrong_target','wrong_entry','wrong_hash','bad_tls','failed','zero_count',
    'more_than_two_per_sample','far_apart','stale','too_close','short_window','missing_sample'])
def test_incomplete_or_mismatched_control_cannot_publish(reason):
    d=evidence()
    c=control(d)
    row=c['controls'][0]
    t=row['telemetry']
    if reason=='missing_scope': row['entry']=''
    if reason=='missing_logs': t['complete']=False
    if reason=='cpu': t['cpu_errors']=1
    if reason=='disconnect': t['disconnect_errors']=1
    if reason=='internal': t['internal_errors']=1
    if reason=='gate_internal': row['gate_internal_errors']=1
    if reason=='wrong_target': row['target']='https://other.example.net/ip'
    if reason=='wrong_entry': row['entry']='other.example.net:443'
    if reason=='wrong_hash': row['route_sha256']='b'*64
    if reason=='bad_tls': row['samples'][0]['tls_verified']=False
    if reason=='failed': row['samples'][0]['ok']=False
    if reason=='zero_count': t['requests']=0
    if reason=='more_than_two_per_sample': t['requests']=7
    if reason=='far_apart': row['samples'][0]['at']-=1000; t['start']-=1000
    if reason=='stale': t['start']=NOW-q.MAX_AGE-1
    if reason=='too_close': row['samples'][1]['at']=row['samples'][0]['at']+1
    if reason=='short_window': t['end']=row['samples'][-1]['at']-1
    if reason=='missing_sample': row['samples'].pop()
    assert qualified(d,c)==()


def test_control_must_be_from_same_profile_and_unique():
    d=evidence(); c=control(d)
    c['profile']='b'*64
    with pytest.raises(ValueError): qualified(d,c)
    c=control(d); c['controls'].append(copy.deepcopy(c['controls'][0]))
    with pytest.raises(ValueError): qualified(d,c)


def test_bad_fast_route_cannot_preempt_qualified_route():
    d=evidence(); other=copy.deepcopy(d['routes'][0])
    other['entry']='edge2.example.net:443'
    for s in other['samples']: s['ttfb_ms']=1
    other['telemetry']['requests']=6
    d['routes'].append(other)
    c=control(d)
    wrong=control({'routes':[other]})['controls'][0]
    wrong['telemetry']['requests']=3
    c['controls'].append(wrong)
    assert qualified(d,c,(ENTRY,other['entry']))[0].entry==ENTRY


def test_control_expiry_limits_route_validity():
    d=evidence(); c=control(d); c['controls'][0]['telemetry']['start']-=10
    r=qualified(d,c)[0]
    assert r.valid_until==c['controls'][0]['telemetry']['start']+q.MAX_AGE


def test_stable_legacy_entry_and_remark_under_reorder(monkeypatch):
    cfg=make_config(stable_route_identity=True,max_publish_total=30)
    d=data()
    old=v.build_nodes_text(d,list(cfg.edge_hosts),cfg)
    d['countries']['JP']['nodes'].reverse()
    for n in d['countries']['JP']['nodes']: n['latency_ms']=500
    # Same route membership (distinct hosts); changing country/class metadata
    # or ordering should not change the chosen ingress and stable alias.
    for n in d['countries']['JP']['nodes']:
        if n['host']==HOST and n['port']==443: n['latency_ms']=1
    # Use one endpoint per host to separate admission/ranking from identity.
    d['countries']['JP']['nodes']=[n for n in d['countries']['JP']['nodes'] if n['port']==443]
    reference=v.build_nodes_text(d,list(cfg.edge_hosts),cfg)
    d['countries']['JP']['nodes'].reverse()
    for n in d['countries']['JP']['nodes']: n['residential']='residential'
    assert v.build_nodes_text(d,list(reversed(cfg.edge_hosts)),cfg)==reference
    assert all('#Gate-' in x for x in old.splitlines())


def test_strict_stable_remark_is_verified(monkeypatch):
    monkeypatch.setattr(v.time,'time',lambda:NOW)
    cfg=make_config(stable_route_identity=True,require_route_evidence=True,require_native_control=True,
                    qualified_routes=qualified(evidence(),control()),edge_hosts=(ENTRY,))
    d=data()
    line=v.build_nodes_text(d,[ENTRY],cfg)
    assert line==f"{ENTRY}#{v.stable_route_remark(ENTRY,HOST,995)}$sstp://vpn:vpn@{HOST}:995\n"
    assert q.verify_subscription(line,cfg,NOW)==1
    with pytest.raises(ValueError): q.verify_subscription(line.replace('Gate-', 'Other-'),cfg,NOW)
    assert v.build_nodes_text(d,[ENTRY],replace(cfg,runtime_quarantine=frozenset({(HOST,995)})))==''


def test_missing_control_fails_config_before_network(monkeypatch):
    for k,value in {'CHECK_WORKER':'https://worker.example.net/check?sstp=vpn:vpn@',
          'HOSTS_ENTRY':ENTRY,'GATE_RUNTIME_PROFILE':PROFILE,'GATE_REQUIRE_ROUTE_EVIDENCE':'true',
          'GATE_REQUIRE_NATIVE_CONTROL':'true','GATE_STABLE_ROUTE_ID':'true',
          'GATE_RUNTIME_EVIDENCE_JSON':json.dumps(evidence())}.items():
        monkeypatch.setenv(k,value)
    monkeypatch.setattr(v.time,'time',lambda:NOW)
    monkeypatch.delenv('GATE_NATIVE_CONTROL_JSON',raising=False)
    with pytest.raises(v.ConfigError): v.Config.load()
    monkeypatch.setenv('GATE_NATIVE_CONTROL_JSON',json.dumps(control()))
    cfg=v.Config.load()
    assert cfg.require_native_control and cfg.stable_route_identity
    monkeypatch.setenv('GATE_STABLE_ROUTE_ID','false')
    with pytest.raises(v.ConfigError): v.Config.load()


def test_paired_pilot_alternates_and_stops_on_first_failure():
    from gate_paired_pilot import collect
    calls=[]
    now=[NOW]
    def probe(arm,i):
        calls.append((arm,i))
        return {'ok':True,'observed_ip':'8.8.8.8','timing_ms':{'time_starttransfer':100}}
    def sleep(s): now[0]+=s
    rows,start,end=collect(probe,'8.8.8.8',now=lambda:now[0],sleep=sleep)
    assert calls==[('native',1),('chain',1),('chain',2),('native',2),('native',3),('chain',3)]
    assert len(rows['chain'])==len(rows['native'])==3
    assert end-start==122
    calls.clear()
    rows,_,_=collect(lambda arm,i:(calls.append((arm,i)) or {'ok':False}),
                     '8.8.8.8',now=lambda:now[0],sleep=sleep)
    assert calls==[('native',1)] and not rows['chain']


def test_native_control_uses_real_root_and_same_profile():
    import gate_paired_pilot as pilot
    from gate_cycle_control import Candidate
    from urllib.parse import urlsplit,parse_qsl,urlencode,urlunsplit
    settings=dict(project_host='owner.example.net',uuid_value='12345678-1234-4234-8234-123456789abc',
                  fingerprint='chrome',alpn='',deployment='fixture')
    link=Candidate(ENTRY,HOST,995,'8.8.8.8').native_link(project_host=settings['project_host'],
              uuid_value=settings['uuid_value'],fingerprint='chrome',alpn='')
    p=urlsplit(link); options=dict(parse_qsl(p.query,keep_blank_values=True)); options['path']='/'
    native=urlunsplit(p._replace(query=urlencode(options)))
    route,a,b=pilot.prepare(link,native,settings)
    assert a['streamSettings']['wsSettings']['path'].startswith('/video/')
    assert b['streamSettings']['wsSettings']['path']=='/'
    assert route['entry']==ENTRY
    with pytest.raises(ValueError): pilot.prepare(link,link,settings)
    with pytest.raises(ValueError): pilot.prepare(link,native.replace(ENTRY,'other.example.net:443'),settings)
