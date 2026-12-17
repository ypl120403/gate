from datetime import datetime, timezone
import json
from pathlib import Path

import pytest

import gate_production as prod
import gate_runtime_guard as guard


BLOCKED = frozenset({('a.opengw.net', 995)})


def native(host='a.opengw.net', port=443):
    return f'edge.invalid:443#节点$sstp://vpn:vpn@{host}:{port}\n'


def test_exact_native_endpoint_and_case():
    assert guard.verify(native('A.opengw.net', 443), BLOCKED) == 1
    with pytest.raises(guard.RuntimeGuardError):
        guard.verify(native('A.opengw.net', 995), BLOCKED)


@pytest.mark.parametrize('line',['', 'fixture', native().replace('sstp:', 'http:'),
    native().replace(':443\n', ':443?x=1\n'), native().replace('vpn:vpn@','vpn:vpn@evil@'),
    native().replace('#节点', '#节点#other'), native().replace('a.opengw.net','a..net'),
    native(port=0), native(port=65536), native().replace('节点', '节\t点')])
def test_reject_ambiguous_or_non_native(line):
    with pytest.raises(guard.RuntimeGuardError):
        guard.verify(line, BLOCKED)


def test_final_production_handoff_blocks_quarantined_artifact():
    data=json.dumps({'generated_at':'2026-12-17 00:00:00 UTC','stats':{'published':1}}).encode()
    now=datetime(2026,12,17,tzinfo=timezone.utc)
    prod.validate_publication((data,b'<html></html>',native().encode()),now,runtime_quarantine=BLOCKED)
    with pytest.raises(guard.RuntimeGuardError):
        prod.validate_publication((data,b'<html></html>',native(port=995).encode()),now,runtime_quarantine=BLOCKED)


def test_production_workflow_has_conservative_incident_default():
    s=(Path(__file__).resolve().parents[1]/'.github/workflows/gate-production.yml').read_text()
    assert "vars.GATE_RUNTIME_QUARANTINE || 'vpn976179965.opengw.net:995,vpn133692637.opengw.net:1451'" in s
    assert "vars.GATE_PRODUCTION_ENABLED == 'true'" in s


def test_synthetic_aggregate_arithmetic_no_fault_claim():
    r=guard.concentration([{'path_id':'A','requests':600},{'path_id':'B','requests':500},
                           {'path_id':'residual','requests':100}])
    assert r['requests']==1200 and r['top_two_requests']==1100
    assert r['top_two_share']==pytest.approx(1100/1200)
    assert not r['fault_proven'] and not r['billing_count_verified'] and not r['automatic_quarantine_authorized']


@pytest.mark.parametrize('rows',[[{'path_id':'a','requests':-1}], [{'path_id':'a','requests':True}],
    [{'path_id':'/video/secret','requests':1}], [{'path_id':'a','requests':1},{'path_id':'a','requests':2}]])
def test_bad_aggregate(rows):
    with pytest.raises(guard.RuntimeGuardError):
        guard.concentration(rows)
