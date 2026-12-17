import pytest
import vpngate
from tests.helpers import make_config


def node(host,port,latency=10):
    return {'host':host,'port':port,'residential':'unknown','success':True,'latency_ms':latency,'country_code':'JP','country':'Japan'}


def test_exact_quarantine_preserves_alternate_port_and_native_format():
    data = vpngate.build_outputs([node('a.opengw.net',995,1),node('a.opengw.net',443,20),node('b.opengw.net',443)],3,3,'test',1,0)
    cfg=make_config(runtime_quarantine=vpngate.parse_runtime_quarantine('A.opengw.net:995'))
    result=vpngate.build_nodes_text(data,['edge.invalid:443'],cfg)
    assert '$sstp://vpn:vpn@a.opengw.net:995' not in result
    assert '$sstp://vpn:vpn@a.opengw.net:443' in result
    assert '$sstp://vpn:vpn@b.opengw.net:443' in result
    vpngate.record_publish_counts(data,cfg)
    assert data['stats']['published']==2


def test_retained_pool_row_cannot_bypass_quarantine():
    blocked=node('a.opengw.net',995)
    blocked['pool_origin']='retained'
    blocked['success']=None
    data={'countries':{'JP':{'code':'JP','name':'Japan','count':1,'nodes':[blocked]}}}
    cfg=make_config(runtime_quarantine=frozenset({('a.opengw.net',995)}))
    assert vpngate.select_for_publish(data,cfg)==[]
    assert vpngate.build_nodes_text(data,['edge.invalid:443'],cfg)==''


@pytest.mark.parametrize('bad',['a.opengw.net','*.opengw.net:995','https://a.opengw.net:995','a.opengw.net:0','a.opengw.net:65536','a.opengw.net:995,','a.opengw.net:995#secret','a..net:995'])
def test_invalid_policy_fails_closed(bad):
    with pytest.raises(vpngate.ConfigError):
        vpngate.parse_runtime_quarantine(bad)


def test_config_and_exact_endpoint(monkeypatch):
    monkeypatch.setenv('CHECK_WORKER','https://worker.example.net/check?sstp=vpn:vpn@')
    monkeypatch.setenv('GATE_RUNTIME_QUARANTINE','A.opengw.net:995,a.opengw.net:995')
    cfg=vpngate.Config.load()
    assert cfg.runtime_quarantine==frozenset({('a.opengw.net',995)})
    assert vpngate.runtime_quarantined('A.opengw.net',995,cfg)
    assert not vpngate.runtime_quarantined('a.opengw.net',443,cfg)
    assert not vpngate.runtime_quarantined('b.opengw.net',995,cfg)


def test_all_candidates_quarantined_zero_checks_and_old_bytes(monkeypatch,tmp_path):
    cfg=make_config(runtime_quarantine=frozenset({('a.opengw.net',443)}),public_dir=str(tmp_path),probe_443=False)
    previous=tmp_path/'nodes.txt'; previous.write_text('prior artifact')
    monkeypatch.setattr(vpngate.Config,'load',lambda:cfg)
    monkeypatch.setattr(vpngate,'collect_sstp_nodes',lambda *_:([{}],[vpngate.Node('a.opengw.net',443,'192.0.2.1','Japan','JP')],'test'))
    monkeypatch.setattr(vpngate,'check_all',lambda *_:pytest.fail('unexpected detection'))
    with pytest.raises(SystemExit):
        vpngate.main()
    assert previous.read_text()=='prior artifact'


@pytest.mark.parametrize('backend,budget,max_nodes,expected',[('edgetunnel',40,0,39),('edgetunnel',40,10,10),('edgetunnel',1,0,0),('legacy',40,0,40)])
def test_budget_includes_native_login(backend,budget,max_nodes,expected):
    cfg=make_config(check_backend=backend,request_budget=budget,max_check_nodes=max_nodes)
    assert cfg.effective_request_limit==expected


def test_native_insufficient_budget_never_logs_in(monkeypatch,tmp_path):
    cfg=make_config(check_backend='edgetunnel',request_budget=1,public_dir=str(tmp_path),probe_443=False)
    monkeypatch.setattr(vpngate.Config,'load',lambda:cfg)
    monkeypatch.setattr(vpngate,'collect_sstp_nodes',lambda *_:([{}],[vpngate.Node('a.opengw.net',443,'192.0.2.1','Japan','JP')],'test'))
    monkeypatch.setattr(vpngate,'login_edgetunnel',lambda *_:pytest.fail('unexpected login'))
    monkeypatch.setattr(vpngate,'check_all',lambda *_:pytest.fail('unexpected detection'))
    with pytest.raises(SystemExit):
        vpngate.main()
