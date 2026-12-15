import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def isolate_budget(monkeypatch, tmp_path):
    monkeypatch.setenv("GATE_BUDGET_FILE", str(tmp_path / "budget.sqlite"))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GATE_DAILY_REQUEST_LIMIT", raising=False)
