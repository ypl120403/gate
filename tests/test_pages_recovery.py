import io
import json
import tarfile
from datetime import datetime, timedelta, timezone

import pytest

from pages_recovery import restore_artifact

NOW = datetime(2026, 12, 9, 4, 50, tzinfo=timezone.utc)


def make_archive(path, *, generated=NOW, published=1, extra=None, link=False):
    data = {"generated_at": generated.strftime("%Y-%m-%d %H:%M:%S UTC"), "stats": {"published": published}}
    files = {"./data.json": json.dumps(data).encode(), "./index.html": b"<html></html>", "./nodes.txt": b"fixture\n"}
    if extra:
        files[extra] = b"unexpected"
    with tarfile.open(path, "w") as artifact:
        root = tarfile.TarInfo(".")
        root.type = tarfile.DIRTYPE
        artifact.addfile(root)
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            if link and name.endswith("nodes.txt"):
                member.type = tarfile.SYMTYPE
                member.linkname = "data.json"
                member.size = 0
                artifact.addfile(member)
            else:
                artifact.addfile(member, io.BytesIO(content))


def test_recovers_verified_files(tmp_path):
    archive = tmp_path / "artifact.tar"
    out = tmp_path / "public"
    make_archive(archive)
    restore_artifact(archive, out, NOW)
    assert {p.name for p in out.iterdir()} == {"data.json", "index.html", "nodes.txt"}
    assert (out / "nodes.txt").read_bytes() == b"fixture\n"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"generated": NOW - timedelta(hours=3)},
        {"generated": NOW + timedelta(hours=1)},
        {"published": 2},
        {"published": 0},
        {"extra": "../outside"},
        {"link": True},
    ],
)
def test_rejects_invalid_artifact_without_writing(tmp_path, kwargs):
    archive = tmp_path / "artifact.tar"
    out = tmp_path / "public"
    make_archive(archive, **kwargs)
    with pytest.raises(ValueError):
        restore_artifact(archive, out, NOW)
    assert not out.exists()
    assert not (tmp_path / "outside").exists()


def test_pinned_rollback_can_stage_older_known_release(tmp_path):
    import hashlib

    archive = tmp_path / "artifact.tar"
    out = tmp_path / "public"
    make_archive(archive, generated=NOW - timedelta(days=3))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    restore_artifact(archive, out, NOW, rollback_sha256=digest)
    assert (out / "nodes.txt").read_bytes() == b"fixture\n"


@pytest.mark.parametrize("pin", ["0" * 64, "bad"])
def test_unverified_rollback_does_not_stage_or_touch_existing_files(tmp_path, pin):
    archive = tmp_path / "artifact.tar"
    out = tmp_path / "current"
    make_archive(archive, generated=NOW - timedelta(days=3))
    out.mkdir()
    (out / "nodes.txt").write_bytes(b"existing\n")

    with pytest.raises(ValueError, match="digest"):
        restore_artifact(archive, out, NOW, rollback_sha256=pin)
    assert (out / "nodes.txt").read_bytes() == b"existing\n"


def test_pinned_rollback_still_refuses_future_artifact(tmp_path):
    import hashlib

    archive = tmp_path / "artifact.tar"
    out = tmp_path / "public"
    make_archive(archive, generated=NOW + timedelta(hours=1))
    with pytest.raises(ValueError, match="timestamp"):
        restore_artifact(archive, out, NOW, rollback_sha256=hashlib.sha256(archive.read_bytes()).hexdigest())
    assert not out.exists()


def test_pinned_rollback_does_not_overwrite_existing_directory(tmp_path):
    import hashlib

    archive = tmp_path / "artifact.tar"
    out = tmp_path / "current"
    make_archive(archive, generated=NOW - timedelta(days=3))
    out.mkdir()
    (out / "nodes.txt").write_bytes(b"existing\n")
    with pytest.raises(FileExistsError):
        restore_artifact(archive, out, NOW, rollback_sha256=hashlib.sha256(archive.read_bytes()).hexdigest())
    assert (out / "nodes.txt").read_bytes() == b"existing\n"
