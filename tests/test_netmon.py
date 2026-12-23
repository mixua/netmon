import time
from pathlib import Path

import pytest

from netmon import cli, config, db, pipeline
from netmon.collectors import mikrotik, ports, syslog

FX = Path(__file__).parent / "fixtures"
CFG = {
    **config.DEFAULTS,
    "home_net": "192.0.2.0/24",
    "names": {"192.0.2.1": "gw"},
    "notify": {"mode": "log"},
}
T0 = time.mktime((2026, 1, 2, 10, 0, 0, 0, 0, -1))


@pytest.fixture
def con():
    return db.connect(":memory:")


def test_mikrotik_parse():
    dev, static, arp = mikrotik.parse(
        (FX / "mikrotik_leases.out").read_text(), (FX / "mikrotik_arp.out").read_text(), "192.0.2.0/24"
    )
    assert set(dev) == {"00:00:5E:00:53:01", "00:00:5E:00:53:02", "00:00:5E:00:53:05", "00:00:5E:00:53:06"}
    assert dev["00:00:5E:00:53:01"] == ("192.0.2.10", "nas")
    assert dev["00:00:5E:00:53:05"] == ("192.0.2.50", "192.0.2.50")  # no name -> ip
    assert static == {"192.0.2.10"}
    assert arp == [("192.0.2.50", "00:00:5E:00:53:05"), ("192.0.2.60", "00:00:5E:00:53:06")]


def test_gnmap():
    assert ports.parse_gnmap((FX / "scan.gnmap").read_text()) == {
        ("192.0.2.10", 22),
        ("192.0.2.10", 80),
        ("192.0.2.60", 8080),
    }


def test_incident_ids_and_dedup(con):
    kw = dict(source="t", kind="k", subject="s", data={}, severity="low", title="x", window=60)
    a, new_a = db.record(con, now=T0, **kw)
    b, new_b = db.record(con, now=T0 + 30, **kw)
    c, new_c = db.record(con, now=T0 + 200, **kw)  # outside window -> new incident
    assert (a, new_a, b, new_b) == ("NS-0102-001", True, "NS-0102-001", False)
    assert (c, new_c) == ("NS-0102-002", True)
    assert con.execute("SELECT count FROM incidents WHERE id = ?", (a,)).fetchone()[0] == 2
    con.execute("UPDATE incidents SET status = 'acked' WHERE id = ?", (c,))
    d, _ = db.record(con, now=T0 + 210, **kw)  # acked incidents don't absorb
    assert d == "NS-0102-003"


def test_devices_baseline_then_new(con):
    dev = {"00:00:5E:00:53:01": ("192.0.2.10", "nas")}
    assert pipeline.update_devices(con, CFG, dev, T0) == []  # first run = silent baseline
    dev["00:00:5E:00:53:02"] = ("192.0.2.20", "phone")
    assert pipeline.update_devices(con, CFG, dev, T0 + 1) == ["NS-0102-001"]
    assert pipeline.update_devices(con, CFG, dev, T0 + 2) == []
    assert con.execute("SELECT notified FROM incidents").fetchone()[0] == 1


def test_ports_new_port_on_known_ip_only(con):
    pipeline.update_ports(con, CFG, {("192.0.2.10", 22)}, T0)
    raised = pipeline.update_ports(con, CFG, {("192.0.2.10", 22), ("192.0.2.10", 80), ("192.0.2.60", 8080)}, T0)
    assert len(raised) == 1
    assert "192.0.2.10" in con.execute("SELECT title FROM incidents").fetchone()[0]


def test_ports_follow_the_device(con):
    q = "INSERT OR REPLACE INTO dhcp_leases VALUES (?, ?, ?)"
    plug, phone = "00:00:5E:00:53:21", "00:00:5E:00:53:22"
    con.execute(q, ("192.0.2.30", plug, T0))
    con.execute(q, ("192.0.2.31", phone, T0))
    con.execute("INSERT INTO ports VALUES ('192.0.2.30', 23, ?, ?)", (T0, T0))  # history from before device_ports
    con.execute("INSERT INTO ports VALUES ('192.0.2.31', 5000, ?, ?)", (T0, T0))
    con.execute(q, ("192.0.2.40", phone, T0 + 1))
    assert pipeline.update_ports(con, CFG, {("192.0.2.30", 23), ("192.0.2.40", 5000)}, T0 + 2) == []
    con.execute(q, ("192.0.2.31", plug, T0 + 3))  # the plug takes the phone's old IP, the phone takes the plug's
    con.execute(q, ("192.0.2.30", phone, T0 + 3))
    assert pipeline.update_ports(con, CFG, {("192.0.2.31", 23), ("192.0.2.30", 5000)}, T0 + 4) == []
    # telnet on the phone is new, although this IP had it before
    assert len(pipeline.update_ports(con, CFG, {("192.0.2.30", 23), ("192.0.2.30", 5000)}, T0 + 5)) == 1


def test_ports_mac_learned_later(con):
    assert pipeline.update_ports(con, CFG, {("192.0.2.30", 23)}, T0) == []  # MAC unknown: stored under the IP
    con.execute("INSERT INTO dhcp_leases VALUES ('192.0.2.30', '00:00:5E:00:53:21', ?)", (T0 + 1,))
    assert pipeline.update_ports(con, CFG, {("192.0.2.30", 23)}, T0 + 2) == []
    assert len(pipeline.update_ports(con, CFG, {("192.0.2.30", 23), ("192.0.2.30", 80)}, T0 + 3)) == 1


def test_syslog_rules_and_merge(con):
    lines = [syslog.parse_file_line(ln) for ln in (FX / "router.log").read_text().splitlines()]
    ids = [pipeline.handle_syslog(con, CFG, src, msg, now=T0 + i) for i, (src, msg) in enumerate(lines)]
    assert ids == ["NS-0102-001", "NS-0102-001", None, "NS-0102-002", "NS-0102-003"]
    inc = con.execute("SELECT * FROM incidents WHERE id = 'NS-0102-001'").fetchone()
    assert inc["count"] == 2 and "gw (192.0.2.1)" in inc["title"]


def test_follow_tails_new_lines(tmp_path):
    p = tmp_path / "r.log"
    p.write_text("2026-01-02 10:00:00 192.0.2.1 old line\n")
    it = syslog.follow(str(p), poll=0.01)
    import threading

    def append():
        time.sleep(0.05)
        with open(p, "a") as f:
            f.write("2026-01-02 10:00:01 192.0.2.1 new ")
            f.flush()
            time.sleep(0.05)
            f.write("line\n")

    threading.Thread(target=append).start()
    assert next(it) == ("192.0.2.1", "new line")


def test_cli_import_and_list(tmp_path, capsys):
    (tmp_path / "known_macs.txt").write_text("00:00:5E:00:53:01\t192.0.2.10\tnas\n")
    (tmp_path / "known.txt").write_text("192.0.2.10 22\n")
    (tmp_path / "c.yaml").write_text(f"db: {tmp_path / 'n.db'}\nhome_net: 192.0.2.0/24\n")
    c = ["-c", str(tmp_path / "c.yaml")]
    cli.main([*c, "import-legacy", str(tmp_path)])
    assert "imported 1 devices, 1 ports" in capsys.readouterr().out
    cli.main([*c, "devices"])
    assert "00:00:5E:00:53:01" in capsys.readouterr().out
    cli.main([*c, "list"])
    assert capsys.readouterr().out == ""
