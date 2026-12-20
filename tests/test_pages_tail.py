import pytest
from gate_pages_tail import ScopedEvents
from tests.test_route_quality import NOW
from tests.test_cycle_control import fixtures

HOST='owner.example.net'
PATH='/video/abc='
NONCE='a'*32

def event(i,stamp,**kw):
    r={'event':{'request':{'url':'https://'+HOST+PATH,'method':'GET','headers':{'X-Gate-Run':NONCE,'X-Gate-Sample':str(i)}},'response':{'status':101}},'outcome':'ok','exceptions':[],'eventTimestamp':stamp*1000}
    r.update(kw);return r

def make():
    report,_=fixtures()
    return report,ScopedEvents(HOST,PATH,NONCE)

def assess(report,scope,healthy=True):
    return scope.assess(report,start=NOW-300,end=NOW,healthy=healthy)

def test_all_three_observed_never_claim_exhaustive_count():
    r,s=make()
    for i,a in enumerate(r['samples'],1):s.ingest(event(i,a['at']))
    a=assess(r,s)
    assert a['all_planned_samples_observed'] and a['telemetry']['requests']==3
    assert not a['telemetry']['complete'] and not a['strict_release_authorized']

@pytest.mark.parametrize('fault',['missing','duplicate','bad_path','canceled','cpu','stream','unknown'])
def test_incomplete_or_bad_trace_cannot_pass(fault):
    r,s=make()
    for i,a in enumerate(r['samples'],1):
        if fault=='missing' and i==1:continue
        e=event(i,a['at'])
        if i==1:
            if fault=='bad_path':e['event']['request']['url']='https://'+HOST+'/other'
            if fault=='canceled':e['outcome']='canceled'
            if fault=='cpu':e['outcome']='exceededCpu'
        s.ingest(e)
        if fault=='duplicate' and i==1:s.ingest(e)
    if fault=='unknown':s.ingest({'warning':'sampling'})
    a=assess(r,s,healthy=fault!='stream')
    assert not a['all_planned_samples_observed'] and not a['telemetry']['complete']


def test_upgrade_and_delivery_are_independent():
    report,scope=make()
    for i,sample in enumerate(report["samples"],1):
        e=event(i,sample["at"])
        if i==1:
            del e["event"]["response"]
        if i==2:
            sample.update(ok=False,tls_verified=False)
        if i==3:
            sample.update(ok=False,tls_verified=True)
        scope.ingest(e)
    result=assess(report,scope)
    assert not result["all_planned_samples_observed"]
    assert result["observed_upgrades"]==2
    assert result["sample_phases"]==["unknown_upgrade","upgrade_without_verified_https","https_validation_failed"]


def test_duplicate_events_do_not_mask_missing_sample():
    report,scope=make()
    for i in [1,1,3]:
        scope.ingest(event(i,report["samples"][i-1]["at"]))
    result=assess(report,scope)
    assert result["sample_phases"][:2]==["multiple_invocations","no_scoped_event"]
    assert not result["all_planned_samples_observed"]
