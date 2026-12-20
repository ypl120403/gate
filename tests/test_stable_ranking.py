"""Choice between independently admitted routes to the same verified exit."""

import copy
import json

import gate_route_quality as quality
from tests.test_full_request_control import control
from tests.test_route_quality import ENTRY, NOW, PROFILE, evidence

ALTERNATE = "z.example.net:8443"


def rank(first, second, *, keep=True, failed=False, reverse=False, drift=False):
    d = evidence()
    a = d["routes"][0]
    b = copy.deepcopy(a)
    b["entry"] = ALTERNATE
    if drift:
        b["expected_exit"] = "1.1.1.1"
    for row, timings in ((a, first), (b, second)):
        for sample, value in zip(row["samples"], timings, strict=True):
            sample.update(ttfb_ms=value, exit=row["expected_exit"])
    if failed:
        b["telemetry"]["disconnect_errors"] = 1
    d["routes"] = [b, a] if reverse else [a, b]
    controls = control({"routes": [a]})
    controls["controls"].extend(control({"routes": [b]})["controls"])
    return quality.eligible_routes(
        json.dumps(d), PROFILE, [ENTRY, ALTERNATE], NOW, native_control_raw=json.dumps(controls),
        require_native_control=True, keep_backups=keep,
    )


def test_lower_measured_cost_beats_lexical_order_and_443():
    for keep in (True, False):
        for reverse in (True, False):
            result = rank([1600, 1520, 1680], [510, 500, 520], keep=keep, reverse=reverse)
            assert result[0].entry == ALTERNATE and result[0].latency_ms == 510
            assert len(result) == (2 if keep else 1)


def test_stability_and_noise():
    assert rank([105, 100, 9000], [400, 395, 405])[0].entry == ALTERNATE
    assert rank([200, 205, 201], [195, 193, 190])[0].entry == ENTRY
    assert rank([1080] * 3, [1000] * 3)[0].entry == ENTRY
    assert rank([1400] * 3, [100] * 3, failed=True)[0].entry == ENTRY
    assert not rank([1400] * 3, [100] * 3, drift=True, keep=False)
