import pytest

from netmon.collectors import probe


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    # investigations run live checks: never ping or connect in tests
    monkeypatch.setattr(probe, "ping", lambda ip, timeout=2: None)
    monkeypatch.setattr(probe, "tcp", lambda ip, port, timeout=2: False)
