"""Candidate GitHub authority. No branch creation, reset or deployment.
Trust boundary: protected ref, approved writers, authenticated GitHub server time.
All cloud API operations are read-only; only the existing budget store appends.
"""

from __future__ import annotations

import json
import re
import threading
import time
from email.utils import parsedate_to_datetime

import requests

from gate_budget import BRANCH, CAP, CLOUD_MARGIN, WINDOW, Budget, BudgetError, GitStore, empty, validate

SHA = re.compile(r"[0-9a-f]{40}")
RECOVERY_WAIT = WINDOW + 180  # 25h plus sample/commit uncertainty; never shorten.
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class GitHubAuthority:
    def __init__(self, repo, token, *, session=None, monotonic=time.monotonic):
        if not isinstance(repo, str) or not REPO.fullmatch(repo) or not token:
            raise BudgetError("GitHub repository and read token required")
        self.repo = repo
        self.token = token
        self.session = session or requests.Session()
        self.session.trust_env = False
        self.monotonic = monotonic

    def get(self, path):
        start = self.monotonic()
        try:
            with self.session.get(
                "https://api.github.com/repos/" + self.repo + path,
                headers={
                    "Authorization": "Bearer " + self.token,
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "Cache-Control": "no-cache, no-store",
                },
                allow_redirects=False,
                timeout=(3, 5),
                stream=True,
            ) as response:
                if response.status_code != 200 or int(response.headers.get("Age", "0")) != 0:
                    raise BudgetError("GitHub authority response unavailable or cached")
                if "next" in response.links:
                    raise BudgetError("incomplete authority response")
                stamp = parsedate_to_datetime(response.headers["Date"])
                if stamp.tzinfo is None:
                    raise ValueError("missing timezone")
                raw = bytearray()
                for chunk in response.iter_content(chunk_size=8192):
                    raw.extend(chunk)
                    if len(raw) > 1024 * 1024 or self.monotonic() - start > 10:
                        raise BudgetError("authority response exceeds limits")
                end = self.monotonic()
                if not 0 <= end - start <= 10:
                    raise BudgetError("authority time sample too slow")
                return json.loads(raw), int(stamp.timestamp()), end
        except (requests.RequestException, KeyError, ValueError, TypeError, OverflowError) as exc:
            raise BudgetError("GitHub authority could not be verified") from exc

    def sample(self):
        rules, t1, m1 = self.get("/rules/branches/" + BRANCH.rsplit("/", 1)[1])
        if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
            raise BudgetError("invalid branch rules")
        if not {"deletion", "non_fast_forward"} <= {r.get("type") for r in rules}:
            raise BudgetError("required branch protection rules absent")
        ref, t2, m2 = self.get("/git/ref/heads/" + BRANCH.rsplit("/", 1)[1])
        # Independent response samples must agree within transport uncertainty.
        if not 0 <= m2 - m1 <= 15 or abs((t2 - t1) - (m2 - m1)) > 15:
            raise BudgetError("inconsistent authority time samples")
        if not isinstance(ref, dict) or ref.get("ref") != BRANCH or not isinstance(ref.get("object"), dict):
            raise BudgetError("unexpected authority ref")
        sha = ref["object"].get("sha")
        if ref["object"].get("type") != "commit" or not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise BudgetError("invalid authority tip")
        return sha, t2, m2


class CloudStore:
    def __init__(self, store, repo, anchor, authority, *, monotonic=time.monotonic):
        if not isinstance(store, GitStore) or store.init or not isinstance(anchor, str) or not SHA.fullmatch(anchor):
            raise BudgetError("initialized git authority and pinned migration commit required")
        if not isinstance(repo, str) or not REPO.fullmatch(repo):
            raise BudgetError("invalid authority repository")
        self.store, self.repo, self.anchor = store, repo, anchor
        self.authority, self.monotonic = authority, monotonic
        self._local = threading.local()

    def clock(self):
        if getattr(self._local, "now", None) is None:
            raise BudgetError("cloud time outside transaction")
        return self._local.now

    def quarantine_existing(self, expected_tip, *, writers_stopped=False):
        """Supervised recovery of an existing, protected ref, not a grant.

        Requires independently verified writer freeze and approved current tip.
        Never creates a ref, rewrites history, or infers past consumption.
        Once committed, normal reserve() automatically waits out the cooldown.
        Missing ref, unverified time/rules, or concurrent change remain blocked.
        """
        if writers_stopped is not True or not isinstance(expected_tip, str) or not SHA.fullmatch(expected_tip):
            raise BudgetError("verified writer freeze and exact recovery tip required")
        tip, stamp, sampled = self.authority.sample()
        if tip != expected_tip or type(stamp) is not int or stamp < 0:
            raise BudgetError("recovery authority changed")
        self.store.git("fetch", "--no-tags", "origin", BRANCH)
        if self.store.git("rev-parse", "FETCH_HEAD").stdout.strip() != tip:
            raise BudgetError("recovery tip changed")
        if self.store.git("merge-base", "--is-ancestor", self.anchor, tip, allow=(1,)).returncode:
            raise BudgetError("recovery ancestry changed")
        # The previous payload is explicitly NOT trusted. Charge the full cap.
        # No old reservation can be settled against the replacement state.
        s = empty()
        s.update(
            last=stamp,
            cooldown=stamp + RECOVERY_WAIT,
            entries={"recovery-hold": {"at": stamp, "count": CAP, "active": False, "purpose": "legacy"}},
            cloud_authority={"repo": self.repo, "anchor": self.anchor, "parent": tip},
            recovery={"previous_tip": tip, "not_before": stamp + RECOVERY_WAIT},
        )
        validate(s)
        blob = self.store.git("hash-object", "-w", "--stdin", input=json.dumps(s, sort_keys=True)).stdout.strip()
        tree = self.store.git("mktree", input=f"100644 blob {blob}\tbudget.json\n").stdout.strip()
        commit = self.store.git(
            "commit-tree", tree, "-p", tip, input="Gate budget recovery hold (no grant)\n"
        ).stdout.strip()
        if not 0 <= self.monotonic() - sampled <= 30:
            raise BudgetError("recovery sample expired")
        push = self.store.git("push", "origin", f"{commit}:{BRANCH}", allow=(1,))
        if push.returncode:
            raise BudgetError("recovery conflict or write denied")
        # Ambiguous push failures must be resolved by reading the authoritative tip,
        # not by resetting state or releasing the hold.
        return {"commit": commit, "not_before": s["cooldown"], "granted": 0}

    def update(self, fn):
        tip, stamp, sampled = self.authority.sample()
        if not isinstance(tip, str) or not SHA.fullmatch(tip) or type(stamp) is not int or stamp < 0:
            raise BudgetError("invalid cloud sample")

        def checked(s):
            if not 0 <= self.monotonic() - sampled <= 30:
                raise BudgetError("cloud sample expired")
            if self.store.git("merge-base", "--is-ancestor", self.anchor, tip, allow=(1,)).returncode:
                raise BudgetError("authority ancestry changed")
            marker = s.get("cloud_authority")
            if tip == self.anchor:
                if marker is not None:
                    raise BudgetError("migration anchor already marked")
            else:
                parents = self.store.git("rev-list", "--parents", "-n", "1", tip).stdout.split()
                if len(parents) != 2 or marker != {"repo": self.repo, "anchor": self.anchor, "parent": parents[1]}:
                    raise BudgetError("ledger marker mismatch; no grant")
            self._local.now = stamp
            try:
                result = fn(s)
                s["cloud_authority"] = {"repo": self.repo, "anchor": self.anchor, "parent": tip}
                validate(s)
                return result
            finally:
                self._local.now = None

        return self.store.update(checked, expected_parent=tip, cloud_writer=True)


def cloud_budget(store, limit, repo, anchor, token, verified):
    if verified != "true" or not isinstance(store, GitStore) or store.init:
        raise BudgetError("cloud authority requires verified protected branch; no automatic initialization")
    if not isinstance(repo, str) or not REPO.fullmatch(repo):
        raise BudgetError("invalid repository")
    allowed = {
        f"https://github.com/{repo}",
        f"https://github.com/{repo}.git",
        f"git@github.com:{repo}.git",
        f"ssh://git@github.com/{repo}.git",
    }
    if any(
        store.git(*args).stdout.strip() not in allowed
        for args in [("remote", "get-url", "origin"), ("remote", "get-url", "--push", "origin")]
    ):
        raise BudgetError("authority origin does not match GitHub repository")
    authority = GitHubAuthority(repo, token)
    guarded = CloudStore(store, repo, anchor, authority)
    # Additional uncertainty margin beyond 24h + maximum one-hour send lease.
    return Budget(guarded, limit, clock=guarded.clock, expiry_margin=CLOUD_MARGIN)
