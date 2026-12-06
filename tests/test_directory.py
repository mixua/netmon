import json
import os

import pytest
from test_netmon import T0

from netmon import ai, config, db, directory, mcp, pipeline

MAC = "00:00:5E:00:53:10"


@pytest.fixture
def cfg(tmp_path):
    f = tmp_path / "dir.json"
    f.write_text(
        json.dumps(
            {
                "generated": time.time(),
                "entries": [
                    {"mac": MAC.lower(), "ip": "192.0.2.50", "name": "Ivanov", "address": "Street 1", "active": True},
                    {"mac": "", "ip": "", "name": "Petrenko", "address": "", "active": False},
                ],
            }
        )
    )
    return {
        **config.DEFAULTS,
        "home_net": "192.0.2.0/24",
        "directory": {"file": str(f), "max_age": 86400},
        "notify": {"mode": "log", "prefix": ""},
    }


import time  # noqa: E402


def test_load_and_reload(cfg):
    assert directory.by_mac(cfg, MAC)["name"] == "Ivanov"
    assert directory.by_ip(cfg, "192.0.2.50")["mac"] == MAC
    assert directory.label(directory.load(cfg)[1]) == "абонент Petrenko (неактивний)"
    assert "Street 1" in directory.secrets(cfg)
    p = cfg["directory"]["file"]
    st = os.stat(p)
    open(p, "w").write(json.dumps({"generated": time.time(), "entries": []}))
    os.utime(p, (st.st_atime, st.st_mtime + 10))
    assert directory.load(cfg) == []


def test_bad_file(cfg):
    p = cfg["directory"]["file"]
    open(p, "w").write("{nope")
    assert directory.load(cfg) == []
    assert directory.load({**cfg, "directory": {"file": p + ".missing"}}) == []


def test_zone_neighbors(cfg):
    assert config.zone_of(cfg, "192.0.2.50") == "neighbors"
    assert config.zone_of(cfg, "192.0.2.51") == "home"


def test_new_device_subscriber(cfg):
    con = db.connect(":memory:")
    con.execute("INSERT INTO devices VALUES ('00:00:5E:00:53:99', '192.0.2.9', 'x', 1, 1, 'mikrotik')")
    pipeline.update_devices(con, cfg, {MAC: ("192.0.2.50", "phone")}, T0)
    r = con.execute("SELECT severity, title FROM incidents").fetchone()
    assert r["severity"] == "low" and "абонент Ivanov" in r["title"]


def test_redact_and_mcp(cfg):
    assert "Ivanov" not in ai.redact(cfg, "host Ivanov at Street 1")
    con = db.connect(":memory:")
    con.execute("INSERT INTO devices VALUES (?, '192.0.2.50', 'x', 1, 1, 'mikrotik')", (MAC,))
    assert mcp.call(con, cfg, "list_devices", {})[0]["subscriber"] == "абонент Ivanov"


def test_ip_label_needs_matching_mac(tmp_path):
    from netmon import db, pipeline

    p = tmp_path / "dir2.json"
    p.write_text(
        json.dumps(
            {
                "generated": 2**40,
                "entries": [{"mac": "00:00:5E:00:53:10", "ip": "192.0.2.50", "name": "Petrenko", "active": True}],
            }
        )
    )
    cfg = {**config.DEFAULTS, "directory": {"file": str(p), "max_age": 86400}}
    con = db.connect(":memory:")
    assert pipeline._names(con, cfg)["192.0.2.50"] == "абонент Petrenko"  # nothing seen on the IP yet
    con.execute("INSERT INTO devices VALUES ('00:00:5E:00:53:99', '192.0.2.50', '', 1, 1, 'mikrotik')")
    assert "192.0.2.50" not in pipeline._names(con, cfg)  # the IP now belongs to another device
