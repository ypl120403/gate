import copy
import hashlib
import json
import pytest
import gate_cycle_control as c
from tests.test_route_quality import evidence, PROFILE, NOW, ENTRY, HOST

def fixtures():
    r=evidence()['routes'][0]
    report={'version':1,'profile':PROFILE,'route':{k:r[k] for k in ('entry','host','port')},
            'target':r['target'],'expected_exit':r['expected_exit'],'samples':r['samples'],
            'telemetry':None,'complete':False,'started_at':r['telemetry']['start'],'finished_at':r['telemetry']['end']}
    t={'report_sha256':hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
       'profile':PROFILE,'route':report['route'],'telemetry':r['telemetry']}
    return report,t

def test_native_candidate_roundtrip():
    candidate=c.Candidate(ENTRY,HOST,995,'8.8.8.8')
    route,out=c.profile_for(candidate,project_host='owner.example.net',
       uuid_value='00000000-0000-4000-8000-000000000001',fingerprint='chrome',alpn='h2,http/1.1',deployment='d1')
    assert (route['entry'],route['host'],route['port'])==candidate.key
    assert out['streamSettings']['tlsSettings']['allowInsecure'] is False

def test_fresh_admission_still_requires_production_guard():
    report,t=fixtures()
    candidate=c.Candidate(ENTRY,HOST,995,'8.8.8.8')
    s,d,stats=c.cycle(c.empty(PROFILE),[candidate],profile=PROFILE,now=NOW,
        measure=lambda _:report,attest=lambda _:t)
    assert d==evidence() and stats['accepted']==1
    assert stats['publication_authorized'] is False
    assert s['records'][0]['retry_at']==NOW+3600

def test_failed_telemetry_stops_round_and_backoff_prevents_retry():
    report,t=fixtures()
    candidate=c.Candidate(ENTRY,HOST,995,'8.8.8.8')
    bad=copy.deepcopy(t);bad['telemetry']['complete']=False
    calls=[]
    s,d,stats=c.cycle(c.empty(PROFILE),[candidate,c.Candidate(ENTRY,'vpn2.opengw.net',995,'8.8.8.8')],
       profile=PROFILE,now=NOW,measure=lambda x:(calls.append(x) or report),attest=lambda _:bad,limit=2)
    assert len(calls)==1 and d is None and stats['accepted']==0
    assert stats['decision']=='retain_previous_with_warning'
    s,d,stats=c.cycle(s,[candidate],profile=PROFILE,now=NOW+1,
        measure=lambda _:pytest.fail('backoff violation'),attest=lambda _:bad)
    assert stats['attempted']==0 and d is None

def test_quarantine_and_expiry_exclude_previous_success():
    report,t=fixtures()
    candidate=c.Candidate(ENTRY,HOST,995,'8.8.8.8')
    s,d,_=c.cycle(c.empty(PROFILE),[candidate],profile=PROFILE,now=NOW,measure=lambda _:report,attest=lambda _:t)
    for stamp,blocked in ((NOW+1,[(HOST,995)]),(NOW+21600,[])):
        _,d,stats=c.cycle(s,[],profile=PROFILE,now=stamp,measure=lambda _:pytest.fail('unexpected probe'),attest=lambda _:t,quarantine=blocked)
        assert d is None and stats['publication_authorized'] is False

def test_profile_mismatch_does_not_probe():
    with pytest.raises(ValueError):
        c.cycle(c.empty('b'*64),[],profile=PROFILE,now=NOW,
          measure=lambda _:pytest.fail('unexpected probe'),attest=lambda _:None)

def test_new_failed_measurement_revokes_prior_evidence():
    report,t=fixtures()
    candidate=c.Candidate(ENTRY,HOST,995,'8.8.8.8')
    s,_,_=c.cycle(c.empty(PROFILE),[candidate],profile=PROFILE,now=NOW,measure=lambda _:report,attest=lambda _:t)
    def fail(_): raise RuntimeError('budget or probe failed')
    s,d,stats=c.cycle(s,[candidate],profile=PROFILE,now=NOW+3600,measure=fail,attest=lambda _:t)
    assert d is None and s['records'][0]['failures']==1 and s['records'][0]['evidence'] is None
