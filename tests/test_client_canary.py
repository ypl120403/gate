import base64
import json
from urllib.parse import urlencode

import pytest

import gate_client_canary as c
from gate_budget import Budget, LocalStore

UUID='00000000-0000-4000-8000-000000000001'
HOST='owner.example.net'


def link(**overrides):
    raw=json.dumps({'type':'sstp','hostname':'vpn123.opengw.net','port':995,'username':'vpn','password':'vpn'}).encode()
    enc=base64.b64encode(bytes(x^UUID.encode()[i%len(UUID)] for i,x in enumerate(raw))).decode()
    q={'security':'tls','type':'ws','host':HOST,'sni':HOST,'path':'/video/'+enc,'encryption':'none','fp':'chrome'}
    q.update(overrides)
    return f'vless://{UUID}@edge.example.net:443?'+urlencode(q)+'#test'


def test_parse_preserves_native_path_and_uses_isolated_core():
    route,out=c.parse_link(link(),HOST,'deployment-A')
    assert route['entry']=='edge.example.net:443' and route['host']=='vpn123.opengw.net' and route['port']==995
    assert 'uuid' not in route and UUID not in str(route)
    assert c.parse_link(link(),HOST,'deployment-B')[0]['profile']!=route['profile']
    conf=c.local_config(out,12345)
    assert conf['inbounds'][0]['listen']=='127.0.0.1' and conf['outbounds'][0]['mux']['enabled'] is False
    assert conf['outbounds'][0]['streamSettings']['tlsSettings']['allowInsecure'] is False


@pytest.mark.parametrize('q',[{'host':'other.example.net'},{'allowInsecure':'1'},{'security':'none'},{'type':'grpc'},{'path':'/'},{'extra':'1'},{'sni':'other.example.net'}])
def test_unsupported_or_wrong_project_refused(q):
    with pytest.raises(ValueError): c.parse_link(link(**q),HOST,'deployment-A')


def test_bounded_canary_preserves_budget_and_never_invents_telemetry(tmp_path):
    b=Budget(LocalStore(tmp_path/'b.sqlite'),1000,clock=lambda:1000)
    route,_=c.parse_link(link(),HOST,'deployment-A')
    calls=[]; times=iter([999,1000,1061,1122,1123])
    def sample(*args):
        calls.append(args); return {'ok':True,'observed_ip':'8.8.8.8','timing_ms':{'time_starttransfer':130}}
    r=c.collect(b,route,'https://test.example.net/ip','8.8.8.8',12345,sample=sample,sleep=lambda _:None,now=lambda:next(times))
    assert len(calls)==3 and r['telemetry'] is None and not r['complete']
    assert all(x['ok'] for x in r['samples'])
    state=b.store.update(lambda s:s.copy())
    assert sum(e['count'] for e in state['entries'].values())==3


def test_first_failure_stops_without_refunding_uncertain_attempts(tmp_path):
    b=Budget(LocalStore(tmp_path/'b.sqlite'),1000,clock=lambda:1000)
    route,_=c.parse_link(link(),HOST,'deployment-A')
    calls=[]
    def sample(*args):
        calls.append(args);return {'ok':True,'observed_ip':'1.1.1.1','timing_ms':{'time_starttransfer':100}}
    r=c.collect(b,route,'https://test.example.net/ip','8.8.8.8',12345,sample=sample,sleep=lambda _:None,now=lambda:1000)
    assert len(calls)==1 and r['samples'][0]['ok'] is False
    state=b.store.update(lambda s:s.copy())
    assert sum(e['count'] for e in state['entries'].values())==3 and state['cooldown']==4600
