"""Remote checkpoint transaction. Private bytes precede a non-force public pin CAS.

The local Git mirrors are temporary staging, never authority. A failed commit
or readback leaves the previous Pages output untouched. The budget is separate.
"""

import base64
import os
import re
import subprocess
import tempfile
from pathlib import Path

import gate_backend_run as backend
import gate_checkpoint_bridge as bridge
import gate_checkpoint_store as cs
import gate_staging

PUBLIC = "ypl120403/gate"
PRIVATE = "ypl120403/gate-state"
SHA = re.compile(r"[0-9a-f]{40}")


class RemoteError(ValueError):
    pass


class Remote:
    def __init__(self, target, *, token=None, repository=None):
        self.env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0")
        if token is None:
            p = Path(target).absolute()
            if p.resolve() != p or not p.is_dir() or p.stat().st_mode & 0o077:
                raise RemoteError("private fixture remote required")
            self.url = str(p)
            self.env["GIT_ALLOW_PROTOCOL"] = "file"
        else:
            if (
                repository not in (PUBLIC, PRIVATE)
                or target != f"https://github.com/{repository}.git"
                or os.environ.get("GITHUB_ACTIONS") != "true"
                or os.environ.get("GITHUB_REPOSITORY") != PUBLIC
                or not isinstance(token, str)
                or not token
                or any(c.isspace() for c in token)
            ):
                raise RemoteError("invalid authenticated transport")
            self.url = target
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

    def git(self, repo, *args):
        try:
            p = subprocess.run(
                ["git", "--git-dir=" + str(repo), "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=", *args],
                env=self.env,
                capture_output=True,
                timeout=90,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise RemoteError("remote git unavailable") from None
        if p.returncode:
            raise RemoteError("remote git operation failed: " + args[0])
        return p.stdout

    def tip(self, repo, ref):
        raw = self.git(repo, "ls-remote", "--refs", self.url, ref).decode().strip()
        if not raw:
            return cs.ZERO
        parts = raw.split("\t")
        if len(parts) != 2 or parts[1] != ref or not SHA.fullmatch(parts[0]):
            raise RemoteError("invalid remote ref response")
        return parts[0]

    def fetch(self, repo, remote_ref, local_ref, expected):
        if expected == cs.ZERO or self.tip(repo, remote_ref) != expected:
            raise RemoteError("remote ref changed or absent")
        self.git(repo, "fetch", "--no-tags", self.url, remote_ref + ":" + local_ref)
        if (
            self.git(repo, "rev-parse", local_ref).decode().strip() != expected
            or self.tip(repo, remote_ref) != expected
        ):
            raise RemoteError("remote fetch verification failed")

    def append(self, repo, ref, old, new):
        if not SHA.fullmatch(new) or new == cs.ZERO or self.tip(repo, ref) != old:
            raise RemoteError("remote authority conflict")
        if old == cs.ZERO:
            # Create-only; cannot replace any existing immutable reference.
            args = ["--force-with-lease=" + ref + ":"]
        else:
            # A direct child only, with server-side non-fast-forward refusal.
            parents = self.git(repo, "rev-list", "--parents", "-n", "1", new).decode().split()
            if parents != [new, old]:
                raise RemoteError("new version is not a direct child")
            args = []
        self.git(repo, "push", *args, self.url, new + ":" + ref)
        if self.tip(repo, ref) != new:
            raise RemoteError("remote write readback mismatch")


def bare(path):
    subprocess.run(["git", "init", "--bare", str(path)], capture_output=True, check=True, timeout=30)
    path.chmod(0o700)
    return path


def transaction(
    private,
    public,
    *,
    pin_ref,
    checkpoint_prefix,
    anchor,
    scope,
    policy,
    as_of,
    task,
    initialize=False,
    before_task=lambda: None,
):
    """Cooperative runner; caller validates branch protections and writer isolation.

    The only supported production names are the designated pin and checkpoint
    prefix. Validation names are restricted to separate round5 refs.
    """
    prod = pin_ref == bridge.PIN_REF and checkpoint_prefix == bridge.PREFIX
    fixture = (
        re.fullmatch(r"refs/heads/validation/(?:round5|trial)-pin-[0-9]+-[0-9]+", pin_ref)
        and re.fullmatch(r"refs/heads/validation/(?:round5|trial)-checkpoints/[0-9]+-[0-9]+/", checkpoint_prefix)
        and pin_ref.rsplit("-", 2)[-2:] == checkpoint_prefix.rstrip("/").rsplit("/", 1)[-1].split("-")
    )
    if fixture and ("/trial-" in pin_ref) != ("/trial-" in checkpoint_prefix):
        raise RemoteError("mixed validation namespaces")
    if not (prod or fixture) or not isinstance(anchor, str) or not SHA.fullmatch(anchor):
        raise RemoteError("invalid authority namespace or anchor")
    if prod and (private.url.startswith("https:") or public.url.startswith("https:")):
        if (
            os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GATE_PRODUCTION_ENABLED") != "true"
            or private.url != f"https://github.com/{PRIVATE}.git"
            or public.url != f"https://github.com/{PUBLIC}.git"
        ):
            raise RemoteError("production transaction not enabled")
    with tempfile.TemporaryDirectory(prefix="gate-remote-") as d:
        base = Path(d)
        with gate_staging.staging(base):
            a = bare(base / "authority.git")
            p = bare(base / "private.git")
            tip = public.tip(a, pin_ref)
            public.fetch(a, pin_ref, bridge.PIN_REF, tip)
            pub = bridge.BareRepo(a)
            priv = bridge.BareRepo(p, private=True)
            pub.git("merge-base", "--is-ancestor", anchor, tip)
            _, marker = pub.read_pin()
            previous = marker["checkpoint_commit"]
            if previous:
                private.fetch(p, checkpoint_prefix + previous, bridge.PREFIX + previous, previous)
            if public.tip(a, pin_ref) != tip:
                raise RemoteError("pin changed before business task")
            before_task()
            newpin, result = bridge.run(priv, pub, tip, scope, policy, as_of=as_of, task=task, initialize=initialize)
            version = result.version
            remote_ref = checkpoint_prefix + version
            if private.tip(p, remote_ref) == cs.ZERO:
                private.append(p, remote_ref, cs.ZERO, version)
            # Independent fresh private restore, including observation binding.
            fresh = bare(base / "verify.git")
            private.fetch(fresh, remote_ref, cs.REF, version)
            restored = cs.LocalCheckpointStore(fresh).restore(base / "verify-output", scope, version)
            _, snapshot, linked = backend._state(restored, scope)
            if result.publication is not None and (not linked or snapshot != result.publication):
                raise RemoteError("remote publication binding differs")
            if public.tip(a, pin_ref) != tip:
                raise RemoteError("pin conflict; private orphan not published")
            if newpin != tip:
                public.append(a, pin_ref, tip, newpin)
            verify = bare(base / "verify-pin.git")
            public.fetch(verify, pin_ref, bridge.PIN_REF, newpin)
            if bridge.BareRepo(verify).read_pin() != pub.read_pin() or private.tip(fresh, remote_ref) != version:
                raise RemoteError("independent final authority readback mismatch")
            return newpin, result
