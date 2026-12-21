import json
import shutil
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gate_budget import Budget, LocalStore
from gate_history import record_history
from gate_measure import check_curl, endpoint, measure, parse_metrics, sample, summarize
from gate_planner import plan
from tests.test_phase3_planner import SCOPE, pool, record


def metric(ip='8.8.8.8'):
    body=json.dumps({'ip':ip}).encode()
    times=dict(time_namelookup=.001,time_connect=.003,time_appconnect=.01,time_starttransfer=.03,time_total=.04)
    return parse_metrics(json.dumps({**times,'response_code':200,'ssl_verify_result':0,'size_download':len(body),'http_connect':200}),0,body,'ip',True)


@pytest.mark.parametrize('url',['http://example.org','https://x@y.example/','https://example.org/?secret=1','https://example.org/#x','https://example.org:0','https://example.org/\n'])
def test_bad_endpoint(url):
    with pytest.raises(ValueError): endpoint(url)


def test_summary_mismatch_and_sample_limit():
    assert summarize([metric()]*3,'8.8.8.8')['expected_ip_comparison']=='all_observed_match'
    assert summarize([metric(),metric('1.1.1.1')],'8.8.8.8')['expected_ip_comparison']=='mismatch_observed'
    assert summarize([metric()],'8.8.8.8')['expected_ip_comparison']=='insufficient_evidence'
    assert summarize([metric()]*3)['route_identity_verified'] is False
    assert summarize([metric()]*3)['tail_estimate_low_sample'] is True
    assert metric('127.0.0.1')['ok'] is False


@pytest.mark.parametrize("granted,status,size", [
    (False,206,1048576), (True,206,1048576), (True,200,1048576), (True,206,1024)])
def test_single_transfer_never_arms_before_a_full_request_and_byte_grant(monkeypatch, granted, status, size):
    import gate_measure as m
    events=[]
    class Fixture:
        limit=1000
        expiry_margin=60
        def reserve(self,count,**kw):
            assert count==kw["minimum"]==2 and kw["measurement_bytes"]==1048576
            assert kw["pace_seconds"]==3600 and kw["measurement_limit"]==100
            events.append("reserve")
            return ("fixture",2,"reserved") if granted else (None,0,"measurement_quota")
        def finish(self,key,n,cooldown):
            assert key=="fixture" and n==2
            events.append("finish")
            return n
    def local(*args):
        events.append("body")
        return {"ok":True,"status":status,"bytes":size,"download_mbps":32,
                "timing_ms":{"time_starttransfer":100}}
    monkeypatch.setattr(m,"_verify_authority",lambda _:events.append("authority"))
    monkeypatch.setattr(m,"check_curl",lambda:None)
    monkeypatch.setattr(m,"_curl_sample",local)
    r=measure(Fixture(),"https://fixture.invalid/transfer",count=1,mode="download",proxy_port=1234,
              isolated_client=True,worker_requests_per_sample=2,arm_download=lambda:events.append("arm"))
    assert events==(["authority","reserve","arm","body","finish"] if granted else ["authority","reserve"])
    if granted:
        assert r["samples"][0]["ok"] == (status==206 and size==1048576)
        assert r["accounting"]["request_charge"]==2
    else:
        assert not r["samples"]


def test_download_does_not_accept_a_local_authority(tmp_path):
    from gate_budget import BudgetError
    with pytest.raises(BudgetError):
        measure(Budget(LocalStore(tmp_path/'local.db')),"https://fixture.invalid/transfer",
                count=1,mode="download",proxy_port=1234,isolated_client=True,
                worker_requests_per_sample=2,arm_download=lambda:pytest.fail("unreserved transfer"))


def test_budget_and_failure(tmp_path):
    b=Budget(LocalStore(tmp_path/'ledger'),limit=5)
    r=measure(b,'https://fixture.invalid',3,probe=lambda *_:metric())
    assert r['summary']['successes']==3
    assert measure(b,'https://fixture.invalid',3,probe=lambda *_:pytest.fail('overspend'))['status']=='budget_exhausted'
    r=measure(b,'https://fixture.invalid',2,probe=lambda *_:{'ok':False,'status':429})
    assert r['summary']['attempts']==1 and r['status']=='stopped_early'
    assert measure(b,'https://fixture.invalid',1,probe=lambda *_:metric())['summary']['successes']==1
    assert measure(b,'https://fixture.invalid',1,probe=lambda *_:pytest.fail('overspend'))['status']=='budget_exhausted'


def test_recovery_after_quiet_period():
    ns=pool(400); start=100000
    h=record_history({},[record(n,False) for n in ns[:100]],start,scope=SCOPE)
    for offset in (1,2,3):
        h=record_history(h,[record(n) for n in ns[:100]],start+86400+offset,scope=SCOPE)
    p=plan(ns,h,20,0,start+86404,SCOPE)
    assert sum(n in ns[:100] for n in p)==10
    h=record_history(h,[record(ns[0],False)],start+86405,scope=SCOPE)
    p=plan(ns,h,20,0,start+86406,SCOPE)
    assert sum(n in ns[:100] for n in p)==15


def test_live_loopback_tls(tmp_path):
    if not shutil.which('openssl') or not shutil.which('curl'):
        pytest.skip('optional local TLS fixture requires curl and openssl')
    check_curl()
    key,cert=tmp_path/'key.pem',tmp_path/'cert.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(key),'-out',str(cert),'-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1'],check=True,capture_output=True)
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path=='/redirect':
                self.send_response(302);self.send_header('Location','https://127.0.0.1:1/');self.end_headers();return
            body=b'{"ip":"8.8.8.8"}' if self.path=='/ip' else b'x'*70000
            self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body[:1]);self.wfile.flush();time.sleep(.20);self.wfile.write(body[1:])
        def log_message(self,*a):pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    try:
        url=f'https://127.0.0.1:{server.server_port}'
        assert sample(url+'/ip','ip',ca_file=cert)['observed_ip']=='8.8.8.8'
        assert not sample(url+'/ip','ip')['ok']
        assert not sample(url+'/redirect','ip',ca_file=cert)['ok']
        assert not sample(url+'/download','ip',ca_file=cert)['ok']
        assert sample(url+'/download','download',ca_file=cert)['download_mbps']>0
    finally:
        server.shutdown();server.server_close();t.join()


def test_publish_floor(monkeypatch,tmp_path):
    import vpngate as v
    from tests.test_integration import prepare_env, CHECK_OK
    from tests.helpers import FakeResponse
    from tests.test_phase1_resource_guard import Scenario
    public=tmp_path/'public'
    prepare_env(monkeypatch,'http://127.0.0.1:9999',public,GATE_INCREMENTAL='true',PROBE_443='false')
    ns=pool(4)
    monkeypatch.setattr(v,'collect_sstp_nodes',lambda *_:([{}]*len(ns),ns,'fixture'))
    s=Scenario(lambda *_:FakeResponse(CHECK_OK));monkeypatch.setattr(v,'make_session',lambda **_:s)
    public.mkdir(exist_ok=True);(public/'nodes.txt').write_text('old')
    monkeypatch.setenv('GATE_MIN_PUBLISH_LINES','5')
    with pytest.raises(SystemExit):v.main()
    assert (public/'nodes.txt').read_text()=='old' and s.calls==4
