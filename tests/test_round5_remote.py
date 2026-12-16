import pytest

import gate_checkpoint_bridge as b
import gate_observations as obs
import gate_remote_state as r
from tests.test_E_backend_run import P, S, record
from tests.test_E_checkpoint_bridge import authority as authority_fixture

authority = authority_fixture


def run(a, task, first=False, now=10):
    p, q, anchor = a
    return r.transaction(
        r.Remote(p.path),
        r.Remote(q.path),
        pin_ref=b.PIN_REF,
        checkpoint_prefix=b.PREFIX,
        anchor=anchor,
        scope=S,
        policy=P,
        as_of=now,
        task=task,
        initialize=first,
    )


def test_hosted_ephemeral_staging_remote_roundtrip(authority, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    pin1, x = run(authority, lambda w: (record(w, "1", 10), False)[1], first=True)
    assert x.publication is None

    def task(w):
        assert len(obs.ObservationJournal(w / "observations.sqlite", w / "public").snapshot(S)) == 1
        record(w, "2", 11, publish=True)
        return True

    pin2, y = run(authority, task, now=11)
    assert pin2 != pin1 and y.publication and authority[1].read_pin()[1]["generation"] == 2
    assert authority[0].tip(b.PREFIX + y.version) == y.version


def test_remote_pin_failure_leaves_old_state(authority, monkeypatch):
    p, q, anchor = authority
    pin1, _ = run(authority, lambda _: False, first=True)
    old = r.Remote.append

    def append(self, repo, ref, prior, new):
        if ref == b.PIN_REF:
            raise r.RemoteError("injected")
        return old(self, repo, ref, prior, new)

    monkeypatch.setattr(r.Remote, "append", append)
    with pytest.raises(r.RemoteError, match="injected"):
        run(authority, lambda w: (record(w, "2", 11, publish=True), True)[1], now=11)
    assert q.read_pin()[0] == pin1
    assert len(p.git("for-each-ref", b.PREFIX).splitlines()) == 2


def test_remote_missing_authority_ref_no_task(authority):
    p, q, anchor = authority
    q.git("update-ref", "-d", b.PIN_REF, anchor)
    with pytest.raises(r.RemoteError):
        run(authority, lambda _: pytest.fail("task ran"), first=True)
