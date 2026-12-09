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


@pytest.mark.parametrize("kwargs", [
    {"generated": NOW - timedelta(hours=3)},
    {"generated": NOW + timedelta(hours=1)},
    {"published": 2},
    {"published": 0},
    {"extra": "../outside"},
    {"link": True},
])
def test_rejects_invalid_artifact_without_writing(tmp_path, kwargs):
    archive = tmp_path / "artifact.tar"
    out = tmp_path / "public"
    make_archive(archive, **kwargs)
    with pytest.raises(ValueError):
        restore_artifact(archive, out, NOW)
    assert not out.exists()
    assert not (tmp_path / "outside").exists()
