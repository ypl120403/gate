import pytest
import gate_lite_pilot as p

def ledger(count=68,at=1000,active=False):
    return {'cooldown':0,'entries':{'a':{'at':at,'count':count,'active':active}}}

def test_previous_overrun_blocks_until_margin_expires():
    assert p.budget_headroom(ledger(),8259)==0
    assert p.budget_headroom(ledger(),8260)==40

def test_shared_headroom_and_active_reservation():
    assert p.budget_headroom(ledger(38),1100)==2
    assert p.budget_headroom(ledger(1,active=True),1100)==0

def test_no_cloudflare_token_is_not_required_for_static_native_profile():
    assert p.settings({}) is None
    s=p.settings({'EDGETUNNEL_UUID':'00000000-0000-4000-8000-000000000001'})
    assert s['project_host']==p.live.HOST and s['alpn']==''

def test_wrong_runner_rejected():
    with pytest.raises(ValueError):p.run({},env={})
