"""Private, offline checkpoint version store. Local bare Git only.

The caller supplies the independently recorded expected tip. No remote access,
credentials, budget authority, detection, or publication. A successful commit
is not a claim of current service availability. Never expose this repo publicly.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import gate_observations as obs
import gate_output_binding as binding
import gate_output_journal as out
import gate_staging
import gate_state_checkpoint as cp

REF = "refs/heads/private-state-v1"
ZERO = "0" * 40
SHA = re.compile(r"[0-9a-f]{40}")
LIMITS = {
    cp.OBS: cp.MAX_DB,
    cp.MANIFEST: cp.MAX_MANIFEST,
    cp.HISTORY: cp.gate_history.MAX_HISTORY_BYTES,
    **{n: out.MAX_FILE for n in out.NAMES},
}


class StoreError(ValueError):
    pass


class LocalCheckpointStore:
    def __init__(self, repo):
        if os.name != "posix" or (os.environ.get("GITHUB_ACTIONS") == "true" and not gate_staging.allowed(repo)):
            raise StoreError("offline local store only")
        self.repo = Path(repo).absolute()
        if self.repo.resolve() != self.repo or not self.repo.is_dir() or self.repo.stat().st_mode & 0o077:
            raise StoreError("private non-link repository required")
        if self._git("rev-parse", "--is-bare-repository") != b"true\n":
            raise StoreError("bare repository required")
        if self._git("rev-parse", "--show-object-format") != b"sha1\n":
            raise StoreError("unsupported repository format")

    def _git(self, *args, data=None, allow=()):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_ALLOW_PROTOCOL="file",
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_NAME="Private checkpoint",
            GIT_AUTHOR_EMAIL="checkpoint@example.invalid",
            GIT_COMMITTER_NAME="Private checkpoint",
            GIT_COMMITTER_EMAIL="checkpoint@example.invalid",
        )
        result = subprocess.run(
            ["git", "--git-dir=" + str(self.repo), "-c", "core.hooksPath=/dev/null", *args],
            input=data,
            capture_output=True,
            env=env,
            timeout=30,
        )
        if result.returncode not in (0, *allow):
            raise StoreError("local git operation failed: " + args[0])
        return result.stdout

    def tip(self):
        raw = self._git("rev-parse", "--verify", "--quiet", REF, allow=(1,)).decode().strip()
        if not raw:
            return ZERO
        if not SHA.fullmatch(raw):
            raise StoreError("invalid version tip")
        return raw

    def _require_tip(self, expected):
        if not isinstance(expected, str) or not SHA.fullmatch(expected) or self.tip() != expected:
            raise StoreError("version conflict or rollback")

    def _tree(self, commit):
        if not SHA.fullmatch(commit) or commit == ZERO:
            raise StoreError("invalid committed version")
        raw = self._git("ls-tree", "-z", commit).split(b"\0")
        result = {}
        for entry in filter(None, raw):
            fields, name = entry.decode("ascii").split("\t")
            mode, typ, sha = fields.split()
            if mode != "100644" or typ != "blob" or name not in LIMITS or name in result:
                raise StoreError("invalid checkpoint tree")
            result[name] = sha
        if cp.MANIFEST not in result or not cp.valid_files(set(result) - {cp.MANIFEST}):
            raise StoreError("invalid checkpoint tree names")
        return result

    def _extract(self, commit, dest):
        for name, sha in self._tree(commit).items():
            n = int(self._git("cat-file", "-s", sha))
            if n > LIMITS[name]:
                raise StoreError("checkpoint blob too large")
            data = self._git("cat-file", "blob", sha)
            if len(data) != n:
                raise StoreError("checkpoint blob length mismatch")
            cp._put(dest / name, data)
        return cp._sha(cp._read(dest / cp.MANIFEST, cp.MAX_MANIFEST))

    @staticmethod
    def _validated(source, target, pin, scope):
        cp.restore_checkpoint(source, target, pin, scope)
        journal = obs.ObservationJournal(target / "observations.sqlite", target / "public")
        return dict(binding.manifest(journal, scope)[1])

    def commit(self, source, pin, scope, expected, *, retention=None):
        """Append only against a trusted current tip; ZERO only for explicit first use.

        Validates the supplied snapshot and all previous observations for this
        scope. Only the trusted backend may pass its prior policy and authority
        time for retention. The deletion set is independently recomputed from
        the pinned parent, never from the caller's submitted checkpoint.
        Callers must independently retain the returned commit ID. An
        administrator controlling both repo and pin is outside this boundary.
        """
        self._require_tip(expected)
        source = Path(source).absolute()
        if source.resolve() != source or not source.is_dir():
            raise StoreError("invalid checkpoint source")
        if expected == ZERO and self._git("for-each-ref").strip():
            raise StoreError("initialization requires empty reference set")
        with gate_staging.temporary() as tmp:
            base = Path(tmp)
            # Validate a frozen private copy, then hash exactly those bytes.
            frozen = base / "copy"
            frozen.mkdir(mode=0o700)
            names = {p.name for p in source.iterdir()}
            if cp.MANIFEST not in names or not cp.valid_files(names - {cp.MANIFEST}):
                raise StoreError("unexpected checkpoint files")
            for name in names:
                cp._put(frozen / name, cp._read(source / name, LIMITS[name]))
            latest = self._validated(frozen, base / "validated", pin, scope)
            if expected != ZERO:
                prev = base / "previous"
                prev.mkdir(mode=0o700)
                prevpin = self._extract(expected, prev)
                if (prev / cp.HISTORY).exists() and not (frozen / cp.HISTORY).exists():
                    raise StoreError("previous private scheduling history missing")
                previous = self._validated(prev, base / "old", prevpin, scope)
                if retention is not None:
                    import gate_member_shadow as members

                    policy, as_of = retention
                    journal = obs.ObservationJournal(base / "old" / cp.OBS, base / "old" / "public")
                    members.read(journal, scope, policy, as_of=as_of)
                    expired = journal.expired_batches(scope, policy, as_of=as_of)
                    if expired & latest.keys():
                        raise StoreError("expired observation batch still present or reused")
                    for key in expired:
                        del previous[key]
                if any(latest.get(k) != v for k, v in previous.items()):
                    raise StoreError("previous observation evidence missing or changed")
                if prevpin == pin:
                    self._require_tip(expected)
                    return expected
            entries = []
            for name in sorted(names):
                sha = self._git("hash-object", "-w", "--stdin", data=cp._read(frozen / name, LIMITS[name])).strip()
                entries.append(b"100644 blob " + sha + b"\t" + name.encode() + b"\n")
            tree = self._git("mktree", data=b"".join(entries)).decode().strip()
            args = ["commit-tree", tree]
            if expected != ZERO:
                args += ["-p", expected]
            commit = self._git(*args, data=b"Private state checkpoint\n").decode().strip()
            # Atomic compare-and-swap: another writer can never be overwritten.
            self._git("update-ref", REF, commit, expected)
            return commit

    def restore(self, destination, scope, expected):
        """Read exactly the independently trusted current version into new storage."""
        self._require_tip(expected)
        if expected == ZERO:
            raise StoreError("no committed checkpoint")
        with gate_staging.temporary() as tmp:
            source = Path(tmp) / "checkpoint"
            source.mkdir(mode=0o700)
            pin = self._extract(expected, source)
            dest = cp.restore_checkpoint(source, destination, pin, scope)
            try:
                self._require_tip(expected)
            except BaseException:
                shutil.rmtree(dest)
                raise
            return dest
