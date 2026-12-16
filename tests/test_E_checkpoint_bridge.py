import json
import subprocess

import pytest

import gate_checkpoint_bridge as b
import gate_checkpoint_store as cs
import gate_observations as obs
from tests.test_E_backend_run import P, S, record


def repo(path, private=False):
    subprocess.run(["git", "init", "--bare", str(path)], capture_output=True, check=True)
    path.chmod(0o700)
    return b.BareRepo(path, private=private)


@pytest.fixture
def authority(tmp_path):
    private = repo(tmp_path / "private.git", True)
    public = repo(tmp_path / "public.git")
    marker = dict(schema=1, status="uninitialized", generation=0, checkpoint_commit=None)
    blob = public.git("hash-object", "-w", "--stdin", data=json.dumps(marker).encode()).strip()
    tree = public.git("mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
    pin = public.git("commit-tree", tree, data=b"Fixture bootstrap\n").decode().strip()
    public.git("update-ref", b.PIN_REF, pin, cs.ZERO)
    return private, public, pin


def execute(a, task, *, first=False, now=10):
    private, public, pin = a
    return b.run(private, public, pin, S, P, as_of=now, task=task, initialize=first)


def test_actual_backend_state_and_publication_cross_repo(authority):
    private, public, pin = authority

    def first(work):
        record(work, "1", 10)
        return False

    pin1, a = execute(authority, first, first=True)
    assert a.publication is None and not a.completed
    assert public.read_pin()[1]["checkpoint_commit"] == a.version

    def second(work):
        assert len(obs.ObservationJournal(work / "observations.sqlite", work / "public").snapshot(S)) == 1
        record(work, "2", 11, publish=True)
        return True

    pin2, z = execute((private, public, pin1), second, now=11)
    assert z.completed and z.publication and pin2 != pin1
    assert public.read_pin()[1]["generation"] == 2
    assert private.tip(b.PREFIX + z.version) == z.version
    assert public.git("ls-tree", "--name-only", pin2) == b"state-pin.json\n"
    assert private.tip(b.PREFIX + a.version) == a.version


def test_orphan_checkpoint_after_pin_failure(authority, monkeypatch):
    private, public, pin = authority
    pin1, a = execute(authority, lambda _: False, first=True)

    def task(work):
        record(work, "2", 11, publish=True)
        return True

    with monkeypatch.context() as m:

        def fail(*args):
            raise b.BridgeError("synthetic pin write failure")

        m.setattr(public, "append_pin", fail)
        with pytest.raises(b.BridgeError, match="pin write failure"):
            execute((private, public, pin1), task, now=11)
    assert public.read_pin()[0] == pin1
    assert len(private.git("for-each-ref", "--format=%(refname)", b.PREFIX).splitlines()) == 2

    def recovery(work):
        assert not (work / "public" / "nodes.txt").exists()
        assert not obs.ObservationJournal(work / "observations.sqlite", work / "public").snapshot(S)
        record(work, "3", 12)
        return False

    _, z = execute((private, public, pin1), recovery, now=12)
    assert z.publication is None and z.version != a.version


def test_stale_public_pin_refuses_before_task(authority):
    execute(authority, lambda _: False, first=True)
    with pytest.raises(b.BridgeError, match="unexpected authority tip"):
        execute(authority, lambda _: pytest.fail("task ran"), first=True)


def test_missing_private_checkpoint_fails_closed(authority):
    private, public, _ = authority
    pin, a = execute(authority, lambda _: False, first=True)
    private.git("update-ref", "-d", b.PREFIX + a.version, a.version)
    with pytest.raises(b.BridgeError, match="missing or changed"):
        execute((private, public, pin), lambda _: pytest.fail("task ran"), now=11)


def test_no_automatic_pin_initialization(authority):
    private, public, pin = authority
    public.git("update-ref", "-d", b.PIN_REF, pin)
    with pytest.raises(b.BridgeError, match="authority missing"):
        execute(authority, lambda _: pytest.fail("task ran"), first=True)


def test_refused_task_with_changed_output_never_updates_pin(authority):
    private, public, pin = authority

    def task(work):
        record(work, "1", 10, publish=True)
        return False

    with pytest.raises(ValueError, match="refused task changed"):
        execute(authority, task, first=True)
    assert public.read_pin()[0] == pin
    assert not private.git("for-each-ref", b.PREFIX).strip()


def test_cloud_rejected_until_real_adapter_verified(tmp_path, monkeypatch):
    r = repo(tmp_path / "private.git", True)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(b.BridgeError, match="offline"):
        b.BareRepo(r.path, private=True)


def test_two_writers_one_public_pin(authority):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    private, public, pin = authority
    pin1, _ = execute(authority, lambda _: False, first=True)
    gate = Barrier(2)

    def writer(tag):
        def task(work):
            record(work, tag, 11, publish=True)
            gate.wait(timeout=10)
            return True

        try:
            return execute((private, public, pin1), task, now=11)
        except (b.BridgeError, cs.StoreError):
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(writer, ("1", "2")))
    accepted = [r for r in results if r is not None]
    assert len(accepted) == 1
    head, marker = public.read_pin()
    assert (head, marker["checkpoint_commit"]) == (accepted[0][0], accepted[0][1].version)
    assert marker["generation"] == 2
