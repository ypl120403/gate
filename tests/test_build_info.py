import vpngate


def test_build_info(monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    info = vpngate.build_info()
    assert info["commit"] == "a" * 12 and info["run_id"] == "12345"


def test_no_free_text_in_build(monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", "not-a-commit")
    monkeypatch.setenv("GITHUB_RUN_ID", "invalid-data")
    assert vpngate.build_info() == {"version": "2.0.0-E-private-store-candidate", "commit": "", "run_id": ""}
