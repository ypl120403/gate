"""A guarded refusal must not starve the next isolated run of verified observations."""

import pytest

import gate_member_shadow
import gate_observations
import gate_output_binding
import gate_output_journal
import vpngate as v
from gate_history import load_history
from gate_planner import plan, scope_for
from tests.test_E2_publish_guard import RAW, P
from tests.test_integration import CHECK_OK, make_csv, prepare_env, server  # noqa: F401
from tests.test_phase3_planner import pool


def test_guard_refusal_keeps_first_observation_private(server, monkeypatch, tmp_path, capsys):  # noqa: F811
    public = tmp_path / "public"
    public.mkdir()
    previous = {"nodes.txt": b"old nodes", "data.json": b"{}", "index.html": b"old page"}
    for name, content in previous.items():
        (public / name).write_bytes(content)
    journal_path = tmp_path / "observations.sqlite"
    output_path = tmp_path / "output.sqlite"
    prepare_env(
        monkeypatch,
        server(make_csv(), CHECK_OK),
        public,
        GATE_INCREMENTAL="true",
        PROBE_443="false",
        GATE_SHADOW_JOURNAL=str(journal_path),
        GATE_LOCAL_OUTPUT_JOURNAL=str(output_path),
        GATE_LOCAL_OUTPUT_BINDING="true",
        GATE_SHADOW_MEMBERSHIP="true",
        GATE_EXPERIMENTAL_PERSISTENT_POOL="true",
        GATE_EXPERIMENTAL_PUBLISH_GUARD=RAW,
    )
    cfg = v.Config.load()
    scope = scope_for(cfg)
    gate_observations.initialize(journal_path, public)
    journal = gate_observations.ObservationJournal(journal_path, public)
    gate_member_shadow.initialize(journal, scope, P, as_of=1)
    gate_output_journal.initialize(output_path, public)
    gate_output_journal.initialize_binding(output_path, public, gate_output_binding.manifest(journal, scope))
    _, nodes, _ = v.collect_sstp_nodes(cfg, v.make_session(pool_size=1))
    assert len(nodes) == 1
    with pytest.raises(SystemExit) as stop:
        v.main()
    assert stop.value.code == 2
    assert {p.name: p.read_bytes() for p in public.iterdir()} == previous
    assert gate_member_shadow.read(journal, scope, P, as_of=v.time.time()) == ()
    assert len(journal.snapshot(scope)) == 1
    history = load_history(cfg.history_file)
    assert [x["outcomes"] for x in history.values()] == [[True]]
    # A new runner can read this private file and re-check the just-observed node.
    assert nodes[0] in plan(pool(20) + nodes, history, 4, 0, v.time.time(), scope)
    assert "本轮初筛通过，待复检 1" in capsys.readouterr().out


def test_incremental_success_is_recorded_only_once(server, monkeypatch, tmp_path):  # noqa: F811
    public = tmp_path / "public"
    prepare_env(monkeypatch, server(make_csv(), CHECK_OK), public, GATE_INCREMENTAL="true", PROBE_443="false")
    v.main()
    assert (public / "nodes.txt").is_file()
    assert [x["outcomes"] for x in load_history(v.Config.load().history_file).values()] == [[True]]


def test_history_write_failure_refuses_publication(server, monkeypatch, tmp_path):  # noqa: F811
    public = tmp_path / "public"
    public.mkdir()
    (public / "nodes.txt").write_bytes(b"old subscription")
    prepare_env(monkeypatch, server(make_csv(), CHECK_OK), public, GATE_INCREMENTAL="true", PROBE_443="false")
    original = v.atomic_write_text

    def fail_history(path, *args, **kwargs):
        if path == v.Config.load().history_file:
            raise OSError("fixture: private history write failed")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(v, "atomic_write_text", fail_history)
    with pytest.raises(SystemExit) as stop:
        v.main()
    assert stop.value.code == 2
    assert {p.name: p.read_bytes() for p in public.iterdir()} == {"nodes.txt": b"old subscription"}
