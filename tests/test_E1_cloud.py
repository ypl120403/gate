import concurrent.futures
import json
import subprocess
from email.utils import formatdate

import pytest

from gate_budget import BRANCH, WINDOW, Budget, BudgetError, GitStore
from gate_budget_cloud import CloudStore, GitHubAuthority, cloud_budget
from gate_budget_guard import configured_budget

T = 1800000000


def git(cwd, *args, check=True, input=None):
    return subprocess.run(['git', *map(str, args)], cwd=cwd, capture_output=True,
                          text=True, check=check, input=input)


def grant(b, n):
    k, count, _ = b.reserve(n, minimum=n)
    if k:
        b.finish(k, count)
    return count


class Authority:
    stamp = T
    mono = 10

    def __init__(self, remote):
        self.remote = remote

    def sample(self):
        tip = git(self.remote, 'rev-parse', BRANCH, check=False)
        if tip.returncode:
            raise BudgetError('missing ref')
        return tip.stdout.strip(), self.stamp, self.mono


@pytest.fixture
def setup(tmp_path):
    r = tmp_path / 'r.git'
    a = tmp_path / 'a'
    b = tmp_path / 'b'
    git(tmp_path, 'init', '--bare', r)
    git(tmp_path, 'clone', r, a)
    git(tmp_path, 'clone', r, b)
    git(r, 'config', 'receive.denyNonFastForwards', 'true')
    git(r, 'config', 'receive.denyDeletes', 'true')
    assert grant(Budget(GitStore(a, init=True), clock=lambda: T), 1) == 1
    authority = Authority(r)
    anchor = authority.sample()[0]

    def make(cwd=a):
        g = CloudStore(GitStore(cwd), 'owner/repo', anchor, authority, monotonic=lambda: authority.mono)
        return Budget(g, clock=g.clock, expiry_margin=60)
    return r, a, b, authority, anchor, make


def test_migrate_preserves_and_fresh_runner(setup):
    _, _, b, clock, _, make = setup
    assert grant(make(), 999) == 999
    assert grant(make(b), 1) == 0
    clock.stamp += WINDOW + 59
    assert grant(make(b), 1000) == 0
    clock.stamp += 1
    assert grant(make(b), 1000) == 1000


def test_restart_pending_reservation(setup):
    _, _, b, clock, _, make = setup
    assert make().reserve(999)[1] == 999
    clock.stamp += 3601
    assert grant(make(b), 1) == 0


def test_wall_clock_does_not_expire(setup, monkeypatch):
    _, _, b, _, _, make = setup
    assert grant(make(), 999) == 999
    monkeypatch.setattr('time.time', lambda: T + WINDOW * 10)
    assert grant(make(b), 1) == 0


def test_remote_time_backwards(setup):
    _, _, _, clock, _, make = setup
    assert grant(make(), 999) == 999
    clock.stamp -= 1
    with pytest.raises(BudgetError):
        grant(make(), 1)


def test_legacy_writer_refused(setup):
    _, a, _, _, _, make = setup
    assert grant(make(), 999) == 999
    with pytest.raises(BudgetError):
        grant(Budget(GitStore(a), clock=lambda: T), 1)


def test_protected_remote_rejects_force_and_delete(setup):
    _, a, _, _, anchor, make = setup
    assert grant(make(), 999) == 999
    assert git(a, 'push', '--force', 'origin', f'{anchor}:{BRANCH}', check=False).returncode
    assert git(a, 'push', 'origin', f':{BRANCH}', check=False).returncode
    assert grant(make(), 1) == 0


def test_stale_snapshot_appended_refused(setup):
    _, a, _, clock, anchor, make = setup
    assert grant(make(), 999) == 999
    # Accidentally restore old content as a new fast-forward commit.
    store = GitStore(a)
    tree = store.git('rev-parse', f'{anchor}^{{tree}}').stdout.strip()
    parent = clock.sample()[0]
    commit = store.git('commit-tree', tree, '-p', parent, input='accidental old snapshot\n').stdout.strip()
    store.git('push', 'origin', f'{commit}:{BRANCH}')
    with pytest.raises(BudgetError):
        grant(make(), 999)


def test_missing_ref_refused(setup):
    r, _, _, _, _, make = setup
    git(r, 'update-ref', '-d', BRANCH)
    with pytest.raises(BudgetError):
        grant(make(), 1)


def test_concurrent_two_clones(setup):
    _, a, b, _, _, make = setup
    def worker(cwd):
        try:
            return grant(make(cwd), 999)
        except BudgetError:
            return 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(worker, (a, b))) == 999
    assert grant(make(a), 1) == 0


def test_protection_bypass_boundary(setup):
    # Negative control: privileged server-side ref modification bypasses hooks.
    # Explicit trust boundary, not a passing protection requirement.
    r, _, _, _, anchor, make = setup
    assert grant(make(), 999) == 999
    git(r, 'update-ref', BRANCH, anchor)
    assert grant(make(), 999) == 999


def test_bad_anchor_or_stale_sample(setup):
    _, a, _, clock, anchor, _ = setup
    g = CloudStore(GitStore(a), 'owner/repo', anchor, clock, monotonic=lambda: clock.mono + 31)
    with pytest.raises(BudgetError):
        grant(Budget(g, clock=g.clock), 1)
    g = CloudStore(GitStore(a), 'owner/repo', 'a' * 40, clock, monotonic=lambda: clock.mono)
    with pytest.raises(BudgetError):
        grant(Budget(g, clock=g.clock), 1)


class Response:
    def __init__(self, body, stamp=T, status=200, age='0'):
        self.body = body
        self.headers = {'Date': formatdate(stamp, usegmt=True), 'Age': age}
        self.status_code = status
        self.links = {}
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return None
    def iter_content(self, **_):
        yield json.dumps(self.body).encode()


class Session:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []
    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return next(self.replies)


def rules():
    return [{'type': 'deletion'}, {'type': 'non_fast_forward'}]


def ref():
    return {'ref': BRANCH, 'object': {'type': 'commit', 'sha': 'a' * 40}}


def test_authority_requests_fixed_https_no_redirect():
    s = Session([Response(rules()), Response(ref())])
    a = GitHubAuthority('owner/repo', 'test-token', session=s, monotonic=lambda: 10)
    assert a.sample() == ('a' * 40, T, 10)
    assert all(url.startswith('https://api.github.com/repos/owner/repo/') and kw['allow_redirects'] is False
               for url, kw in s.calls)
    assert not s.trust_env


@pytest.mark.parametrize('response', [Response([]), Response(rules(), status=403),
                                      Response(rules(), age='20'), Response(rules(), status=302)])
def test_unverified_rules_refused(response):
    with pytest.raises(BudgetError):
        GitHubAuthority('owner/repo', 'test-token', session=Session([response]), monotonic=lambda: 10).sample()


def test_inconsistent_server_time_refused():
    s = Session([Response(rules()), Response(ref(), stamp=T+60)])
    with pytest.raises(BudgetError):
        GitHubAuthority('owner/repo', 'test-token', session=s, monotonic=lambda: 10).sample()


def test_configuration_no_fallback(setup, monkeypatch, tmp_path):
    _, a, _, _, anchor, _ = setup
    monkeypatch.setenv('GATE_CLOUD_BUDGET', 'true')
    monkeypatch.setenv('GATE_CLOUD_REPOSITORY', 'owner/repo')
    monkeypatch.setenv('GATE_CLOUD_ANCHOR', anchor)
    monkeypatch.setenv('GATE_GITHUB_TOKEN', 'test-token')
    monkeypatch.delenv('GATE_CLOUD_RULES_VERIFIED', raising=False)
    with pytest.raises(BudgetError):
        configured_budget(GitStore(a), 1000, tmp_path/'public')
    with pytest.raises(BudgetError):
        cloud_budget(GitStore(a), 1000, 'owner/repo', anchor, 'test-token', 'true')
