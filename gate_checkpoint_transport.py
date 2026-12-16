"""Isolated checkpoint Git transfer. Only synthetic validation refs are supported."""

import base64
import os
import re
import subprocess
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{40}")
REF = re.compile(r"refs/heads/validation/checkpoints/[0-9]+-[0-9]+/[0-9a-f]{40}")
URL = "https://github.com/ypl120403/gate-state.git"


class TransferError(ValueError):
    pass


class Transfer:
    def __init__(self, repo, remote, *, token=None):
        self.repo = Path(repo).absolute()
        if self.repo.resolve() != self.repo or not self.repo.is_dir() or self.repo.stat().st_mode & 0o077:
            raise TransferError("private local bare repository required")
        self.env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0")
        self.remote = str(remote)
        if token is not None:
            if (
                self.remote != URL
                or os.environ.get("GITHUB_ACTIONS") != "true"
                or os.environ.get("GITHUB_REPOSITORY") != "ypl120403/gate"
                or os.environ.get("GITHUB_REF") != "refs/heads/validation/v1.2.8-cloud-preflight"
                or not isinstance(token, str)
                or not token
                or any(c.isspace() for c in token)
            ):
                raise TransferError("isolated GitHub runner required")
            self.namespace = os.environ.get("GITHUB_RUN_ID", "") + "-" + os.environ.get("GITHUB_RUN_ATTEMPT", "")
            if not re.fullmatch(r"[0-9]+-[0-9]+", self.namespace):
                raise TransferError("invalid run identity")
            auth = base64.b64encode(("x-access-token:" + token).encode()).decode()
            self.env.update(
                GIT_ALLOW_PROTOCOL="https",
                GIT_CONFIG_COUNT="3",
                GIT_CONFIG_KEY_0="http.extraHeader",
                GIT_CONFIG_VALUE_0="Authorization: Basic " + auth,
                GIT_CONFIG_KEY_1="http.followRedirects",
                GIT_CONFIG_VALUE_1="false",
                GIT_CONFIG_KEY_2="http.sslVerify",
                GIT_CONFIG_VALUE_2="true",
            )
        else:
            p = Path(remote).absolute()
            if p.resolve() != p or not p.is_dir() or p == self.repo or p.stat().st_mode & 0o077:
                raise TransferError("separate private fixture repository required")
            self.remote = str(p)
            self.namespace = "1-1"
            self.env.update(GIT_ALLOW_PROTOCOL="file")
        if self.git("rev-parse", "--is-bare-repository") != b"true\n":
            raise TransferError("bare repository required")

    def git(self, *args):
        try:
            p = subprocess.run(
                [
                    "git",
                    "--git-dir=" + str(self.repo),
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "credential.helper=",
                    *args,
                ],
                env=self.env,
                capture_output=True,
                timeout=45,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise TransferError("git transport unavailable") from None
        if p.returncode:
            raise TransferError("git operation failed: " + args[0])
        return p.stdout

    def ref(self, commit):
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise TransferError("invalid commit identity")
        ref = "refs/heads/validation/checkpoints/" + self.namespace + "/" + commit
        if not REF.fullmatch(ref):
            raise TransferError("invalid validation ref")
        return ref

    def tip(self, commit):
        ref = self.ref(commit)
        raw = self.git("ls-remote", "--refs", self.remote, ref).decode().strip()
        if not raw:
            return None
        if raw != commit + "\t" + ref:
            raise TransferError("content-addressed ref mismatch")
        return commit

    def put(self, commit):
        ref = self.ref(commit)
        if self.git("rev-parse", "--verify", commit + "^{commit}").decode().strip() != commit:
            raise TransferError("commit not present locally")
        if self.tip(commit) is None:
            # Empty expected value is create-only: never overwrite an existing ref.
            self.git("push", "--force-with-lease=" + ref + ":", self.remote, commit + ":" + ref)
        if self.tip(commit) != commit:
            raise TransferError("remote write not verified")
        return commit

    def get(self, commit):
        ref = self.ref(commit)
        if self.tip(commit) != commit:
            raise TransferError("remote checkpoint absent")
        self.git("fetch", "--no-tags", self.remote, ref)
        if self.git("rev-parse", "FETCH_HEAD").decode().strip() != commit or self.tip(commit) != commit:
            raise TransferError("checkpoint fetch mismatch")
        return commit
