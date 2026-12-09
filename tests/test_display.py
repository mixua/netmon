import json

from netmon import ai, config, db, pipeline


def test_display_names_ips_and_unredacts(tmp_path):
    path = tmp_path / "netmon.db"
    con = db.connect(path)
    con.execute("INSERT INTO devices VALUES ('00:00:5E:00:53:01', '192.0.2.10', 'laptop', 1, 2, 'mikrotik')")
    con.execute("INSERT INTO devices VALUES ('00:00:5E:00:53:02', '192.0.2.20', 'dhcp-name', 1, 2, 'mikrotik')")
    con.execute("INSERT INTO devices VALUES ('00:00:5E:00:53:09', '192.0.2.30', '', 1, 2, 'mikrotik')")
    d = tmp_path / "dir.json"
    entries = [
        {"mac": "00:00:5E:00:53:02", "ip": "192.0.2.20", "name": "Ivanov", "address": "", "active": True},
        {"mac": "00:00:5E:00:53:77", "ip": "192.0.2.30", "name": "Stale", "address": "", "active": True},
    ]
    d.write_text(json.dumps({"generated": 2**40, "entries": entries}))
    cfg = {
        **config.DEFAULTS,
        "db": str(path),
        "names": {"192.0.2.1": "gw", "192.0.2.10": "cfg-name"},
        "directory": {"file": str(d), "max_age": 86400},
        "ai": {**config.DEFAULTS["ai"], "redact": []},
    }
    out = pipeline.display(cfg, "login from 192.0.2.10 via ssh; 192.0.2.20, 192.0.2.30, gw (192.0.2.1), 192.0.2.99")
    assert "from laptop (192.0.2.10) via" in out  # DHCP name beats config names
    assert "Ivanov (192.0.2.20)" in out  # billing name beats DHCP
    assert "Stale" not in out and " 192.0.2.30," in out  # billed MAC does not hold the IP
    assert "gw (192.0.2.1)" in out and "gw (gw (" not in out and out.endswith(" 192.0.2.99")
    assert (
        pipeline.display(cfg, f"Ризик: {ai.pseudonym('Ivanov', 'пристрій-')} і сусід-000000")
        == "Ризик: Ivanov і сусід-000000"
    )  # pseudonyms back for the owner
