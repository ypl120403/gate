from gate_planner import plan
from tests.test_phase3_planner import pool, SCOPE


def test_repeat_failure_defers_without_removing():
    a,b=pool(2)
    h={f"{x.host}:443":dict(scope=SCOPE,source_ip=x.ip,last_seen=t,outcomes=out)
       for x,t,out in ((a,1000,[False,False]),(b,1010,[True]))}
    assert plan([a,b],h,1,0,1100,SCOPE)==[b]
    assert plan([a],h,1,0,1100,SCOPE)==[a]
    assert plan([a,b],h,1,0,8200,SCOPE)==[a]
    h[f"{a.host}:443"]['source_ip']="192.0.2.9"
    assert plan([a,b],h,1,0,1100,SCOPE)==[a]
