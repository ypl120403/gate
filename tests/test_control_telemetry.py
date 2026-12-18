from gate_health import snapshot
from gate_budget import empty
from tests.test_pages_tail import make, assess, event


def test_status_reports_hourly_headroom_including_unsettled():
    s = empty()
    s.update(last=100, entries={"lease":dict(at=100,count=38,active=True,purpose="detection")})
    assert snapshot(s, 100)["budget_headroom"] == 0
    assert snapshot(s, 3800)["budget_headroom"] == 2
    assert snapshot(s, 7360)["budget_headroom"] == 40


def test_tail_distinguishes_resource_and_disconnect():
    r, scope = make()
    for i, result in enumerate(["exceededResources", "internalError", "responseStreamDisconnected"],1):
        scope.ingest(event(i, r["samples"][i-1]["at"], outcome=result))
    a = assess(r,scope)
    assert a["resource_exceeded"] == a["internal_errors"] == a["telemetry"]["disconnect_errors"] == 1
    assert a["telemetry"]["cpu_errors"] == 0
    assert a["sample_counts"] == [1,1,1]
    assert not a["all_planned_samples_observed"] and not a["telemetry"]["complete"]

