import vpngate as v
import gate_auto_intake as a
from tests.helpers import make_config


def node(i, port=995, ping=10):
    return v.Node(f'vpn{i}.opengw.net', port, '192.0.2.1', 'Japan', 'JP', ping, 100)


def test_rotates_without_reintroducing_quarantine():
    ns = [node(i, ping=i) for i in range(20)] + [node(0)]
    q = frozenset({('vpn0.opengw.net',995)})
    p = a.plan(ns,q,0)
    r = a.plan(ns,q,1)
    assert len(p)==len(r)==5
    assert not ({(n.host,n.port) for n in p} & {(n.host,n.port) for n in r})
    assert all((n.host,n.port) not in q for n in p+r)


def test_discovery_is_not_evidence(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('active probe called')
    for name in ('login_edgetunnel','check_one','check_all','main'):
        monkeypatch.setattr(v,name,forbidden)
    def source(cfg,session):
        assert not cfg.probe_443 and not session.trust_env
        return [{}], [node(1)], 'fixture'
    report, nodes = a.discover(make_config(),0,collect=source)
    assert len(nodes)==1 and report['planned']==1
    assert report['active_probe_requests']==report['verified_routes']==0
    assert report['publishable'] is False
