import pytest
from gate_session_evidence import describe, paired, scoped_events


def sample(arm, latency):
    stats = dict(upstream_attempts=1, blocked_local_redials=0, dial_start_ms=20, server_hello_ms=125)
    result = dict(ok=True, planned=3, attempts=3, verified_responses=3, tls_ms=latency,
                  initial_response_ms=latency+80, rows=[{"verified":True} for _ in range(3)], transport=stats)
    return dict(arm=arm, entry="N1", group=0, mode="browse", at=500, marker=arm, result=result)


def test_matched_reuse_failure_is_not_a_second_dial():
    n, c = sample("native", 550), sample("A", 1900)
    c["result"].update(ok=False, attempts=2, rows=[{"verified":True}], verified_responses=1,
                       failure_scope="reuse_failure", failed_phase="response_headers")
    report = paired(n, c, [["native",101,1]], [["chain",101,1]])
    assert report["chain_only_interruption"] and report["same_observed_upgrade_count"]
    assert report["chain"]["dials"] == 1 and report["chain"]["verified"] == 1
    assert report["chain"]["after_hello_ms"] == 1755 and report["delta_tls_ms"] == 1350
    assert not report["chain"]["live_billing_verified"]


def test_never_guess_websocket_status_from_target_tls_or_hello():
    n, c = sample("native", 550), sample("A", 1900)
    result=c["result"]
    result.update(ok=False, attempts=0, rows=[], verified_responses=0, failed_phase="target_tls")
    result.pop("tls_ms")
    report=paired(n, c)
    assert report["same_observed_upgrade_count"] is report["delta_tls_ms"] is None
    assert report["chain"]["upgrades"] is None and report["chain"]["stage"] == "unknown"
    assert describe(result, "browse", native=False, events=[["chain",101,1]])[
        "stage"] == "upgrade_seen_target_tls_incomplete"
    assert describe(result, "browse", native=False, events=[["chain",503,1]])[
        "stage"] == "edge_response_without_observed_upgrade"
    with pytest.raises(ValueError):
        scoped_events([["native",101,1]], False)


@pytest.mark.parametrize("field,value", [
    ("entry","S1"), ("group",1), ("mode","steady"), ("at",1401), ("marker","native"), ("arm","native")])
def test_mixed_pair_rejected(field,value):
    n, c = sample("native", 550), sample("A", 1900)
    c[field]=value
    with pytest.raises(ValueError):
        paired(n,c)


def test_local_and_remote_duplication_are_independent():
    n, c = sample("native", 550), sample("A", 1900)
    c["result"]["transport"]["blocked_local_redials"]=1
    report=paired(n,c,[["native",101,1]],[["chain",101,1]])
    assert report["chain_only_extra_dial_attempt"] and not report["chain"]["extra_observed"]
    report=paired(n,c,[["native",101,1]],[["chain",101,2]])
    assert report["chain"]["extra_observed"] and not report["same_observed_upgrade_count"]
    c["result"]["rows"].pop()
    with pytest.raises(ValueError):
        paired(n,c)


def feedback():
    from gate_consistency import TARGETS
    from tests.test_route_quality import PROFILE, HOST, NOW, ENTRY
    n, c = sample("native", 550), sample("A", 1900)
    for row in (n, c):
        row.update(entry=ENTRY, profile=PROFILE, target=TARGETS["cloudflare"],
                   at=NOW+5, end=NOW+10)
    c.update(endpoint=dict(host=HOST, port=995))
    c["result"].update(ok=False, attempts=0, rows=[], verified_responses=0, failed_phase="target_tls")
    c["result"].pop("tls_ms")
    return dict(native=n, chain=c, deployment_unchanged=True, native_events=[["native",101,1]],
                chain_events=[["chain",101,1]])


def test_observed_failure_invalidates_only_one_route_and_never_grants_requests():
    import gate_cycle_control as cycle
    from tests.test_route_quality import PROFILE, HOST, NOW, ENTRY
    from tests.test_cycle_control import fixtures
    a=cycle.Candidate(ENTRY, HOST, 995, "8.8.8.8")
    backup=cycle.Candidate("alternate.example.net:443", HOST, 995, "8.8.8.8")
    report, telemetry=fixtures()
    state, evidence, _=cycle.cycle(cycle.empty(PROFILE), [a], profile=PROFILE, now=NOW,
                                measure=lambda _:report, attest=lambda _:telemetry)
    assert evidence and state["records"][0]["evidence"]
    data=feedback()
    def never(*_):
        pytest.fail("hold or replay issued an extra probe")
    def run(s):
        return cycle.cycle(s,[a], profile=PROFILE,now=NOW+15,measure=never,attest=never,session_pairs=[data])
    held, evidence, stats=run(state)
    assert not evidence and not stats["publication_authorized"] and stats["attempted"]==0
    assert held["records"][0]["retry_at"]==NOW+10+cycle.RETRY
    assert run(held)[0]==held
    calls=[]
    cycle.cycle(held,[a,backup],profile=PROFILE,now=NOW+20,
                measure=lambda c:calls.append(c.key) or {},attest=never)
    assert calls==[backup.key]
    data["chain_events"]=[]
    assert run(state)[0] == state
    data["native"]["profile"]="b"*64
    with pytest.raises(ValueError):
        run(state)


def test_same_native_failure_and_late_replay_cannot_disqualify_a_chain():
    from gate_session_evidence import failed_binding
    from tests.test_route_quality import PROFILE, NOW
    data=feedback()
    data["native"]["result"]["ok"]=False
    assert failed_binding(data, PROFILE, NOW+16) is None
    with pytest.raises(ValueError):
        failed_binding(feedback(), PROFILE, NOW+86400)
