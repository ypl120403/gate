import pytest

from acceptance.rehearse import budget_drill, rehearse


def test_release_digest_required(tmp_path):
    path = tmp_path / "untrusted.tar"
    path.write_bytes(b"not a trusted backup")
    with pytest.raises(ValueError, match="digest"):
        rehearse(path)
    assert path.read_bytes() == b"not a trusted backup"


def test_restart_retains_full_unsettled_charge(tmp_path):
    assert budget_drill(tmp_path / "test.db") == {"post_crash_remaining": 924, "corruption_blocked": True}
