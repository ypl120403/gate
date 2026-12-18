import copy
from gate_equivalent import stage
from tests.test_route_quality import evidence, PROFILE, NOW, ENTRY
from tests.test_full_request_control import qualified, control


def test_separate_routes():
    d = evidence()
    q = qualified(d, control(d))
    r = d["routes"][0]
    r.update(profile=PROFILE, route=dict(entry=ENTRY, host=r["host"], port=r["port"]))
    a = dict(report=r, observation=dict(sample_counts=[1] * 3, all_planned_samples_observed=True))
    p = dict(deployment_unchanged=True, arms=dict(chain=a, native=copy.deepcopy(a)))

    def run(routes=q, catalog=None):
        return stage([p, p], PROFILE, r["target"], NOW, routes, catalog or {}, set())

    assert len(run()["ordinary"]) == 1 and "$" not in run()["ordinary"][0]
    assert "$sstp://" in run()["specified"][0]
    assert not run(())["specified"] and not run()["residential"]
    assert run(catalog={"8.8.8.8": NOW + 60})["residential"] == run()["specified"]
    a["observation"]["sample_counts"][0] = 2
    assert not run()["specified"]
    a["observation"]["sample_counts"][0] = 1
    r["samples"][0]["exit"] = "1.1.1.1"
    assert not run()["specified"]
