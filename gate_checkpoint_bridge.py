"""Coordinate a private immutable checkpoint with an independent public pin.

Offline integration candidate: local bare repositories only. The public
repository receives only a generation and private commit identifier. No
budget authority, live detection, credentials or deployment. A failed pin CAS
leaves an orphan private checkpoint; the next task restores only the pin.
"""

import json
import os
import re
import subprocess
from pathlib import Path

import gate_backend_run as backend
import gate_checkpoint_store as cs
import gate_staging

PIN_REF = "refs/heads/gate-state-pin-v1"
PIN_FILE = "state-pin.json"
PREFIX = "refs/heads/checkpoints/"
SHA = re.compile(r"[0-9a-f]{40}")


class BridgeError(ValueError):
    pass


class BareRepo:
    def __init__(self, path, *, private=False):
        self.path = Path(path).absolute()
        if (
            os.name != "posix"
            or (os.environ.get("GITHUB_ACTIONS") == "true" and not gate_staging.allowed(path))
            or self.path.resolve() != self.path
            or not self.path.is_dir()
        ):
            raise BridgeError("offline non-link repository required")
        if private and self.path.stat().st_mode & 0o077:
            raise BridgeError("private repository required")
        if self.git("rev-parse", "--is-bare-repository") != b"true\n":
            raise BridgeError("bare repository required")
        if self.git("rev-parse", "--show-object-format") != b"sha1\n":
            raise BridgeError("unsupported repository format")

    def git(self, *args, data=None, allow=()):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_ALLOW_PROTOCOL="file",
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_NAME="Checkpoint bridge",
            GIT_AUTHOR_EMAIL="checkpoint@example.invalid",
            GIT_COMMITTER_NAME="Checkpoint bridge",
            GIT_COMMITTER_EMAIL="checkpoint@example.invalid",
        )
        r = subprocess.run(
            ["git", "--git-dir=" + str(self.path), "-c", "core.hooksPath=/dev/null", *args],
            input=data,
            capture_output=True,
            timeout=30,
            env=env,
        )
        if r.returncode not in (0, *allow):
            raise BridgeError("git operation failed: " + args[0])
        return r.stdout

    def tip(self, ref):
        value = self.git("rev-parse", "--verify", "--quiet", ref, allow=(1,)).decode().strip()
        if not value:
            return cs.ZERO
        if not SHA.fullmatch(value):
            raise BridgeError("invalid ref")
        return value

    def read_pin(self):
        tip = self.tip(PIN_REF)
        if tip == cs.ZERO:
            raise BridgeError("pin authority missing; no automatic initialization")
        entries = self.git("ls-tree", "-z", tip).split(b"\0")
        if (
            len(entries) != 2
            or entries[1]
            or not entries[0].startswith(b"100644 blob ")
            or not entries[0].endswith(b"\tstate-pin.json")
        ):
            raise BridgeError("invalid marker tree")
        blob = entries[0].split(b"\t")[0].split()[-1].decode()
        if int(self.git("cat-file", "-s", blob)) > 4096:
            raise BridgeError("marker exceeds limit")
        marker = json.loads(self.git("cat-file", "blob", blob))
        if (
            not isinstance(marker, dict)
            or set(marker) != {"schema", "status", "generation", "checkpoint_commit"}
            or type(marker["schema"]) is not int
            or marker["schema"] != 1
            or type(marker["generation"]) is not int
            or marker["generation"] < 0
        ):
            raise BridgeError("invalid marker")
        if marker["generation"] == 0:
            if marker["status"] != "uninitialized" or marker["checkpoint_commit"] is not None:
                raise BridgeError("invalid initial marker")
        elif (
            marker["status"] != "ready"
            or not isinstance(marker["checkpoint_commit"], str)
            or not SHA.fullmatch(marker["checkpoint_commit"])
            or marker["checkpoint_commit"] == cs.ZERO
        ):
            raise BridgeError("invalid checkpoint marker")
        if self.tip(PIN_REF) != tip:
            raise BridgeError("marker changed during read")
        return tip, marker

    def append_pin(self, expected, prior, version):
        if not SHA.fullmatch(version) or version == cs.ZERO:
            raise BridgeError("invalid checkpoint commit")
        tip, current = self.read_pin()
        if (tip, current) != (expected, prior):
            raise BridgeError("pin conflict before commit")
        marker = dict(schema=1, status="ready", generation=prior["generation"] + 1, checkpoint_commit=version)
        blob = self.git("hash-object", "-w", "--stdin", data=json.dumps(marker, sort_keys=True).encode()).strip()
        tree = self.git("mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
        commit = self.git("commit-tree", tree, "-p", expected, data=b"Advance checkpoint marker\n").decode().strip()
        self.git("update-ref", PIN_REF, commit, expected)
        if self.read_pin() != (commit, marker):
            raise BridgeError("marker readback mismatch")
        return commit


def _new_store(path):
    subprocess.run(["git", "init", "--bare", str(path)], capture_output=True, check=True, timeout=30)
    path.chmod(0o700)
    return cs.LocalCheckpointStore(path)


def _import(private, local, version):
    ref = PREFIX + version
    if private.tip(ref) != version:
        raise BridgeError("pinned private checkpoint missing or changed")
    local._git("fetch", "--no-tags", str(private.path), ref)
    if local._git("rev-parse", "FETCH_HEAD").decode().strip() != version:
        raise BridgeError("private fetch mismatch")
    local._git("update-ref", cs.REF, version, cs.ZERO)
    if private.tip(ref) != version:
        raise BridgeError("private checkpoint changed during fetch")


def run(private, authority, expected_pin, scope, policy, *, as_of, task, initialize=False):
    """Only return staged publication after both stores independently read back.

    Requires an independently trusted public tip; callers must protect this
    ref from deletion/rollback. Local fixture mode does not enforce GitHub
    rules. Existing private commits are never overwritten or auto-recovered.
    """
    if not isinstance(private, BareRepo) or not isinstance(authority, BareRepo) or private.path == authority.path:
        raise BridgeError("separate repositories required")
    if private.path.stat().st_mode & 0o077:
        raise BridgeError("private state must remain private")
    pin, marker = authority.read_pin()
    if not isinstance(expected_pin, str) or pin != expected_pin:
        raise BridgeError("unexpected authority tip")
    first = marker["generation"] == 0
    if type(initialize) is not bool or initialize != first:
        raise BridgeError("explicit first-use initialization required")
    previous = cs.ZERO if first else marker["checkpoint_commit"]
    with gate_staging.temporary(prefix="gate-bridge-") as d:
        base = Path(d)
        local = _new_store(base / "local.git")
        if not first:
            _import(private, local, previous)
        if authority.read_pin() != (pin, marker):
            raise BridgeError("authority changed before task")
        result = backend.run_task(local, previous, scope, policy, as_of=as_of, task=task, initialize=first)
        version = result.version
        ref = PREFIX + version
        current = private.tip(ref)
        if current == cs.ZERO:
            local._git("push", str(private.path), f"{version}:{ref}")
        elif current != version:
            raise BridgeError("immutable private ref conflict")
        # Read from a fresh repository rather than trust the staging copy.
        verify = _new_store(base / "verify.git")
        _import(private, verify, version)
        restored = verify.restore(base / "restored", scope, version)
        _, snapshot, linked = backend._state(restored, scope)
        if result.publication is not None and (not linked or snapshot != result.publication):
            raise BridgeError("private publication readback mismatch")
        if authority.read_pin() != (pin, marker):
            raise BridgeError("authority conflict; orphan checkpoint not published")
        final = pin if version == previous else authority.append_pin(pin, marker, version)
        if authority.read_pin()[0] != final or private.tip(ref) != version:
            raise BridgeError("final state readback mismatch")
        return final, result
