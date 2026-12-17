import copy
import pytest
import gate_lite_admission as lite
from tests.test_cycle_control import fixtures
from tests.test_route_quality import NOW

def test_missing_telemetry_does_not_block_client_proof():
    r,_=fixtures()
    route={**r['route'],'profile':r['profile']}
    a=lite.admit(r,route=route,expected_exit=r['expected_exit'],now=NOW)
    assert a['client_verified'] and a['monitoring']=='unavailable'
    assert a['production_qualified'] is False

@pytest.mark.parametrize('fault',['cpu','disconnect','amplification','exit','tls','gap','stale','route'])
def test_known_risk_or_invalid_client_proof_is_rejected(fault):
    r,t=fixtures();route={**r['route'],'profile':r['profile']}
    logs=copy.deepcopy(t['telemetry'])
    if fault=='cpu':logs['cpu_errors']=1
    if fault=='disconnect':logs['disconnect_errors']=1
    if fault=='amplification':logs['requests']=7
    if fault=='exit':r['samples'][1]['exit']='1.1.1.1'
    if fault=='tls':r['samples'][0]['tls_verified']=False
    if fault=='gap':r['samples'][1]['at']=r['samples'][0]['at']+1
    if fault=='route':route['port']=443
    assert lite.admit(r,route=route,expected_exit=r['expected_exit'],
        now=NOW+(21600 if fault=='stale' else 0),telemetry=logs) is None
