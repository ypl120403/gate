"""Private temporary workspace for a verified remote-state transaction.

This authorizes only local filesystem staging, never budget or publication.
No environment switch grants staging permission.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from tempfile import TemporaryDirectory

_root = ContextVar("gate_staging_root", default=None)


@contextmanager
def staging(root):
    p = Path(root).absolute()
    if p.resolve() != p or not p.is_dir() or p.stat().st_mode & 0o077:
        raise ValueError("private staging root required")
    t = _root.set(p)
    try:
        yield
    finally:
        _root.reset(t)


def allowed(path):
    root = _root.get()
    p = Path(path).absolute()
    return root is not None and p.resolve() == p and p.is_relative_to(root)


def temporary(*, prefix="gate-stage-"):
    return TemporaryDirectory(prefix=prefix, dir=_root.get())
