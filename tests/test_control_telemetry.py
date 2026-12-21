from gate_health import snapshot
from gate_budget import empty
from tests.test_pages_tail import make, assess, event


def test_status_reports_hourly_headroom_including_unsettled():
    s = empty()
    s.update(last=100, entries={"lease":dict(at=100,count=38,active=True,purpose="detection")})
    assert snapshot(s, 100)["budget_headroom"] == 0
    assert snapshot(s, 3800)["budget_headroom"] == 2
    assert snapshot(s, 7360)["budget_headroom"] == 40


def test_pilot_specific_headroom_never_mistakes_daily_capacity_for_client_quota():
    from gate_budget import WINDOW, CLOUD_MARGIN, PILOT_BODY, MEASUREMENT_BYTES_CAP
    ledger = empty()
    ledger.update(last=100, entries={"test":dict(at=100, count=100, active=False,
                  purpose="measurement", measurement_bytes=100*PILOT_BODY)})
    import copy
    original = copy.deepcopy(ledger)
    now = 100 + WINDOW + CLOUD_MARGIN
    s = snapshot(ledger,now-1)
    assert s["budget_headroom"] == 40 and s["pilot_request_headroom"] == 0
    assert s["pilot_blockers"] == ["measurement_quota"] and s["next_measurement_expiry"] == now
    assert snapshot(ledger,now)["pilot_request_headroom"] == 40 and ledger == original
    row=ledger["entries"]["test"]
    row.update(count=5, measurement_bytes=MEASUREMENT_BYTES_CAP-3*PILOT_BODY)
    assert snapshot(ledger,now-1)["pilot_request_headroom"] == 3
    row.update(measurement_bytes=MEASUREMENT_BYTES_CAP)
    assert snapshot(ledger,now-1)["pilot_blockers"] == ["measurement_byte_quota"]
    row.update(measurement_bytes=PILOT_BODY)
    ledger["split_policy"]=dict(at=100,limit=1000,period=3600)
    assert snapshot(ledger,now-1)["pilot_blockers"] == ["policy_conflict"]
    assert snapshot(ledger,now)["pilot_blockers"] == []


def test_tail_distinguishes_resource_and_disconnect():
    r, scope = make()
    for i, result in enumerate(["exceededResources", "internalError", "responseStreamDisconnected"],1):
        scope.ingest(event(i, r["samples"][i-1]["at"], outcome=result))
    a = assess(r,scope)
    assert a["resource_exceeded"] == a["internal_errors"] == a["telemetry"]["disconnect_errors"] == 1
    assert a["telemetry"]["cpu_errors"] == 0
    assert a["sample_counts"] == [1,1,1]
    assert not a["all_planned_samples_observed"] and not a["telemetry"]["complete"]

