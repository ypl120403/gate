import copy
import json
from dataclasses import replace
import time

import pytest

import gate_route_quality as q
import vpngate as v
from tests.helpers import make_config

PROFILE='a'*64
NOW=1797511000
ENTRY='edge.example.net:443'
HOST='vpn123.opengw.net'


def evidence():
    return {'version':1,'profile':PROFILE,'routes':[{'entry':ENTRY,'host':HOST,'port':995,
        'target':'https://authorized.example.net/ip','expected_exit':'8.8.8.8',
        'samples':[{'at':NOW-240+i*60,'ok':True,'exit':'8.8.8.8','ttfb_ms':100+i,'tls_verified':True} for i in range(3)],
        'telemetry':{'start':NOW-241,'end':NOW-119,'complete':True,'requests':3,'cpu_errors':0,'disconnect_errors':0}}]}


def routes(d=None, entries=(ENTRY,), now=NOW):
    return q.eligible_routes(json.dumps(d or evidence()), PROFILE, entries, now)


def data():
    def node(host,port,latency):
        return {'host':host,'port':port,'residential':'unknown','success':True,'latency_ms':latency,'country_code':'JP','country':'Japan'}
    return v.build_outputs([node(HOST,995,200),node(HOST,443,1),node('unknown.opengw.net',443,1)],3,3,'test',1,0)


def test_exact_pair_overrides_unmeasured_fast_route(monkeypatch):
    monkeypatch.setattr(v.time,'time',lambda: NOW)
    cfg=make_config(require_route_evidence=True, qualified_routes=routes(),edge_hosts=(ENTRY,),max_publish_total=30)
    d=data()
    text=v.build_nodes_text(d,['other.example.net:443',ENTRY],cfg)
    assert text.startswith(ENTRY+'#') and text.endswith(HOST+':995\n')
    assert len(text.splitlines())==1
    v.record_publish_counts(d,cfg)
    assert d['stats']['published']==1
    assert q.verify_subscription(text,cfg,NOW)==1
    with pytest.raises(ValueError): q.verify_subscription(text.replace(ENTRY,'other.example.net:443'),cfg,NOW)
    with pytest.raises(ValueError): q.verify_subscription(text.replace(':995',':443'),cfg,NOW)
    with pytest.raises(ValueError): q.verify_subscription(text,cfg,NOW+q.MAX_AGE)
    with pytest.raises(v.ConfigError): v.build_nodes_text(d,['other.example.net:443'],cfg)
    assert v.build_nodes_text(d,[ENTRY],replace(cfg,runtime_quarantine=frozenset({(HOST,995)})))==''


@pytest.mark.parametrize('kind',['cpu','disconnect','requests','incomplete','failed','bad_tls','wrong_exit','too_close','stale','entry','short_window'])
def test_unqualified_records_abstain(kind):
    d=evidence(); r=d['routes'][0]; t=r['telemetry']; s=r['samples']
    if kind=='cpu': t['cpu_errors']=1
    if kind=='disconnect': t['disconnect_errors']=1
    if kind=='requests': t['requests']=7
    if kind=='incomplete': t['complete']=False
    if kind=='failed': s[0]['ok']=False
    if kind=='bad_tls': s[0]['tls_verified']=False
    if kind=='wrong_exit': s[0]['exit']='1.1.1.1'
    if kind=='too_close': s[1]['at']=s[0]['at']+1
    if kind=='short_window': t['start']=s[0]['at']+1
    assert routes(d,entries=('other.example.net:443',) if kind=='entry' else (ENTRY,),now=NOW+q.MAX_AGE if kind=='stale' else NOW)==()


@pytest.mark.parametrize('kind',['profile','duplicate','fake_speedtest','invalid_port','invalid_host','bad_target'])
def test_invalid_evidence_refused(kind):
    d=evidence(); r=d['routes'][0]
    if kind=='profile': d['profile']='b'*64
    if kind=='duplicate': d['routes'].append(copy.deepcopy(r))
    if kind=='fake_speedtest': r['target']='https://cp.cloudflare.com/generate_204'
    if kind=='invalid_port': r['port']=True
    if kind=='invalid_host': r['host']='bad..net'
    if kind=='bad_target': r['target']='http://example.net/ip'
    with pytest.raises(ValueError): routes(d)


def test_config_requires_private_evidence_and_explicit_ingress(monkeypatch):
    monkeypatch.setenv('CHECK_WORKER','https://worker.example.net/check?sstp=vpn:vpn@')
    monkeypatch.setenv('GATE_REQUIRE_ROUTE_EVIDENCE','true')
    monkeypatch.delenv('HOSTS_ENTRY',raising=False)
    monkeypatch.delenv('EDGE_HOSTS',raising=False)
    with pytest.raises(v.ConfigError): v.Config.load()
    monkeypatch.setenv('HOSTS_ENTRY',ENTRY)
    monkeypatch.setenv('GATE_RUNTIME_PROFILE',PROFILE)
    monkeypatch.setenv('GATE_RUNTIME_EVIDENCE_JSON',json.dumps(evidence()))
    monkeypatch.setattr(time,'time',lambda: NOW)
    cfg=v.Config.load()
    assert cfg.require_route_evidence and len(cfg.qualified_routes)==1
    monkeypatch.setattr(v,'fetch_optimal_endpoints',lambda *_: pytest.fail('unverified ingress fetch'))
    assert v.get_combined_edge_hosts(cfg,object())==[ENTRY]


def test_same_endpoint_chooses_best_verified_entry():
    d=evidence(); second=copy.deepcopy(d['routes'][0]); second['entry']='edge2.example.net:443'
    for s in second['samples']: s['ttfb_ms']=50
    d['routes'].append(second)
    assert routes(d,entries=(ENTRY,second['entry']))[0].entry==second['entry']


def test_report_assembly_requires_exact_identity_and_entire_interval():
    import hashlib
    import gate_route_evidence as a
    d=evidence(); r=d['routes'][0]; t=r['telemetry']
    report={'version':1,'profile':PROFILE,'route':{k:r[k] for k in ('entry','host','port')},
            'target':r['target'],'expected_exit':r['expected_exit'],'samples':r['samples'],
            'telemetry':None,'complete':False,'started_at':t['start'],'finished_at':t['end']}
    tel={'report_sha256':hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
         'profile':PROFILE,'route':report['route'],'telemetry':copy.deepcopy(t)}
    assert a.assemble(report,tel,now=NOW)==d
    wrong=copy.deepcopy(tel);wrong['route']['port']=443
    with pytest.raises(ValueError):a.assemble(report,wrong,now=NOW)
    wrong=copy.deepcopy(tel);wrong['telemetry']['end']-=1
    with pytest.raises(ValueError):a.assemble(report,wrong,now=NOW)
    wrong=copy.deepcopy(tel);wrong['telemetry']['cpu_errors']=1
    with pytest.raises(ValueError):a.assemble(report,wrong,now=NOW)


def test_evidence_expires_from_first_sample_not_last(monkeypatch):
    cfg=make_config(require_route_evidence=True,qualified_routes=routes())
    assert q.choose(cfg,{'host':HOST,'port':995},NOW+q.MAX_AGE-239) is None


def test_strict_mode_caps_published_rows_even_if_legacy_cap_unlimited(monkeypatch):
    monkeypatch.setattr(v.time,'time',lambda:NOW)
    d=data(); d['countries']['JP']['nodes'][1]['host']='vpn2.opengw.net'
    # Use two separately qualified routes and explicit cap 1.
    rs=(q.Route(ENTRY,HOST,995,NOW-120,100,NOW+100),q.Route(ENTRY,'vpn2.opengw.net',443,NOW-120,50,NOW+100))
    cfg=make_config(require_route_evidence=True,qualified_routes=rs,route_publish_limit=1,max_publish_total=0)
    assert len(v.select_for_publish(d,cfg))==1


def test_same_verified_ip_is_published_once(monkeypatch):
    monkeypatch.setattr(v.time, 'time', lambda: NOW)
    d=data()
    other='vpn2.opengw.net'
    d['countries']['JP']['nodes'][1]['host']=other
    for node in d['countries']['JP']['nodes']:
        if node['host']==HOST:
            node['port']=995
        elif node['host']==other:
            node['port']=443
    first=q.Route(ENTRY,HOST,995,NOW-120,100,NOW+100,'8.8.8.8')
    second=q.Route(ENTRY,other,443,NOW-120,50,NOW+100,'8.8.8.8')
    cfg=make_config(require_route_evidence=True,qualified_routes=(first,second))
    text=v.build_nodes_text(d,[ENTRY],cfg)
    assert len(text.splitlines())==1 and other in text
    assert q.verify_subscription(text,cfg,NOW)==1
    with pytest.raises(ValueError,match='duplicate'):
        q.verify_subscription(text+text,cfg,NOW)
    different=replace(cfg,qualified_routes=(first,replace(second,expected_exit='1.1.1.1')))
    assert len(v.build_nodes_text(d,[ENTRY],different).splitlines())==2
