"""Validate a recent Pages artifact and restore its three static files."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gate_quality import subscriptions

PAGES_FILES = {"data.json", "index.html", "nodes.txt"}
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
MAX_AGE = timedelta(hours=2)


def restore_artifact(
    archive: Path, output: Path, now: datetime | None = None, *, rollback_sha256: str | None = None
) -> None:
    """Stage a recent artifact or the exact bytes of a previously verified release.

    A pinned rollback relaxes only the maximum age. It never publishes, and its
    successful staging does not prove that older nodes still work.
    """
    with archive.open("rb") as source:
        raw = source.read(MAX_ARTIFACT_BYTES + 1)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("Pages artifact exceeds the recovery size limit")
    if rollback_sha256 is not None and (
        not re.fullmatch(r"[0-9a-f]{64}", rollback_sha256) or hashlib.sha256(raw).hexdigest() != rollback_sha256
    ):
        raise ValueError("Rollback artifact digest does not match the approved release")
    files: dict[str, bytes] = {}
    grouped: dict[str, bytes] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as artifact:
        for number, member in enumerate(artifact):
            if number >= 700:
                raise ValueError("Too many Pages archive entries")
            name = member.name.removeprefix("./")
            if member.isdir() and name in ("", ".", "groups"):
                continue
            is_group = re.fullmatch(r"groups/([A-Za-z-]{1,24})\.txt", name)
            if (not is_group and name not in PAGES_FILES) or not member.isfile() or name in files or name in grouped:
                raise ValueError("Unexpected member in Pages artifact")
            total += member.size
            if member.size <= 0 or total > MAX_ARTIFACT_BYTES:
                raise ValueError("Invalid Pages file size")
            stream = artifact.extractfile(member)
            if stream is None:
                raise ValueError("Unreadable Pages file")
            if is_group:
                grouped[name] = stream.read()
            else:
                files[name] = stream.read()
    if files.keys() != PAGES_FILES:
        raise ValueError("Pages artifact is incomplete")

    try:
        data = json.loads(files["data.json"].decode("utf-8"))
        generated = datetime.strptime(data["generated_at"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
        published = data["stats"]["published"]
        lines = [line for line in files["nodes.txt"].decode("utf-8").splitlines() if line.strip()]
        files["index.html"].decode("utf-8")
        # Never restore arbitrary tar paths or treat old derived feeds as authoritative.
        expected = subscriptions(data, files["nodes.txt"].decode("utf-8"))
        if grouped and grouped != {f"groups/{k}.txt": content for k, content in expected.items()}:
            raise ValueError("Mismatched group subscriptions")
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
        raise ValueError("Invalid Pages artifact data") from exc
    if type(published) is not int or published <= 0 or published != len(lines):
        raise ValueError("Pages artifact publication count is inconsistent")
    age = (now or datetime.now(timezone.utc)) - generated
    if age < -timedelta(minutes=5) or (rollback_sha256 is None and age > MAX_AGE):
        raise ValueError("Pages artifact timestamp is outside the recovery window")

    output.mkdir(parents=True, exist_ok=False)
    for name, content in files.items():
        (output / name).write_bytes(content)
    if expected:
        (output / "groups").mkdir()
        for key, content in expected.items():
            (output / "groups" / f"{key}.txt").write_bytes(content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--rollback-sha256", help="Exact SHA-256 from the independently verified release record")
    args = parser.parse_args()
    restore_artifact(args.archive, args.output, rollback_sha256=args.rollback_sha256)
    print("Pages artifact validated and restored; no detection requests sent.")
