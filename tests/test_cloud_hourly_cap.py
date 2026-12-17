from gate_budget import Budget, LocalStore

def make(tmp_path):
    clock=[100000]
    b=Budget(LocalStore(tmp_path/'budget.sqlite'),1000,clock=lambda:clock[0],expiry_margin=60,hourly_cap=40)
    return b,clock

def test_unpaced_request_and_large_minimum_never_bypass_cloud_cap(tmp_path):
    b,clock=make(tmp_path)
    assert b.reserve(68,minimum=68)[2]=='hard_hourly_cap'
    k,n,_=b.reserve(68)
    assert n==40
    b.finish(k,40)
    assert b.reserve(1,purpose='measurement')[2]=='hard_hourly_cap'
    clock[0]+=7259
    assert b.reserve(1)[2]=='hard_hourly_cap'
    clock[0]+=1
    k,n,_=b.reserve(1000)
    assert n==40

def test_cross_purpose_and_prior_oversized_ledger_entries(tmp_path):
    b,clock=make(tmp_path)
    old=Budget(b.store,1000,clock=lambda:clock[0])
    k,n,_=old.reserve(68)
    old.finish(k,n)
    assert b.reserve(1,pace_seconds=3600)[2]=='hard_hourly_cap'
    clock[0]+=7260
    k,n,_=b.reserve(25,purpose='detection')
    b.finish(k,n)
    k,n,_=b.reserve(20,purpose='measurement')
    assert n==15

def test_unused_reservation_can_be_released_but_only_after_settlement(tmp_path):
    b,clock=make(tmp_path)
    k,n,_=b.reserve(40)
    assert b.reserve(1)[2]=='active_run'
    b.finish(k,3)
    k,n,_=b.reserve(40)
    assert n==37
