import json
import re
import threading
import time

import pytest
from test_bot import CFG, _seed_flap
from test_netmon import T0 as _T0

from netmon import config, db, investigate, pipeline
from netmon.collectors import cudy, mikrotik, probe

T0 = int(_T0)
AP = "192.0.2.200"
CAM = "00:00:5E:00:53:20"
MAC2 = "00:00:5E:00:53:21"


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("NETMON_OPENROUTER_KEY", "sk-test")


@pytest.fixture
def con():
    return db.connect(":memory:")


def cfg_for(f):
    return {**config.DEFAULTS, "ap_journal": {"file": str(f), "ap": AP}}


def line(ts, ev, mac=CAM):
    return f"{ts} wlan0 {ev} {mac}\n"


def rows(con):
    return [tuple(r) for r in con.execute("SELECT ts, event FROM wifi_events ORDER BY ts")]


def test_ingest_parse_resume_truncate_prune(con, tmp_path):
    f = tmp_path / "ap.log"
    cfg = cfg_for(f)
    f.write_text(
        line(T0 - 100, "CONNECTED", CAM.lower())
        + "garbage\n"
        + line(T0 - 40, "DISCONNECTED")
        + line(T0 - 10, "CONNECTED")[:-12]
    )  # last line is half written
    pipeline.ingest_ap_events(con, cfg, T0)
    assert rows(con) == [(T0 - 100, "CONNECTED"), (T0 - 40, "DISCONNECTED")]
    wc = con.execute("SELECT ap, mac, band, first_seen, last_seen FROM wifi_clients").fetchall()
    assert [tuple(r) for r in wc] == [(AP, CAM, "2.4G", T0 - 100, T0 - 100)]
    with f.open("a") as fh:  # the rest of the line and one more event: resume from the offset
        fh.write(line(T0 - 10, "CONNECTED")[-12:] + line(T0 - 5, "DISCONNECTED", MAC2))
    pipeline.ingest_ap_events(con, cfg, T0)
    assert len(rows(con)) == 4  # the completed line and the new one
    assert con.execute("SELECT COUNT(*) FROM wifi_events WHERE mac = ?", (MAC2,)).fetchone()[0] == 1
    f.write_text(line(T0 - 3, "CONNECTED"))  # rewritten shorter: restart from 0
    pipeline.ingest_ap_events(con, cfg, T0)
    assert (T0 - 3, "CONNECTED") in rows(con)
    assert con.execute("SELECT last_seen FROM wifi_clients WHERE mac = ?", (CAM,)).fetchone()[0] == T0 - 3
    f.write_text(line(T0 - 40 * 86400, "CONNECTED") + line(T0 - 3, "CONNECTED") + line(T0, "DISCONNECTED"))
    pipeline.ingest_ap_events(con, cfg, T0)
    assert all(ts > T0 - 30 * 86400 for ts, _ in rows(con))


def test_ingest_keeps_known_band_and_is_off_by_default(con, tmp_path):
    f = tmp_path / "ap.log"
    f.write_text(line(T0, "CONNECTED"))
    con.execute("INSERT INTO wifi_clients VALUES (?, ?, '192.0.2.77', 'cam', '5G', 1, 1)", (AP, CAM))
    pipeline.ingest_ap_events(con, config.DEFAULTS, T0)  # no file configured
    assert rows(con) == []
    pipeline.ingest_ap_events(con, cfg_for(f), T0)
    assert tuple(con.execute("SELECT ip, band, last_seen FROM wifi_clients").fetchone()) == ("192.0.2.77", "5G", T0)


def _flapping(con):
    inc, _ = _seed_flap(con)
    ev = [(T0 - 3000 + i * 100, AP, CAM, "CONNECTED" if i % 2 == 0 else "DISCONNECTED") for i in range(12)]
    ev += [(T0 - 500, AP, MAC2, "CONNECTED")]  # another client, must not show up
    con.executemany("INSERT INTO wifi_events VALUES (?, ?, ?, ?)", ev)
    return con.execute("SELECT * FROM incidents WHERE id = ?", (inc,)).fetchone()


def test_evidence_wifi_events_summary_and_iso(con):
    inc = _flapping(con)
    ev = investigate.evidence(con, CFG, inc, T0)
    assert ev["wifi_summary"] == f"6 sessions on AP {AP} in 24h, median 1m40s"
    assert len(ev["wifi_events"]) == 12 and {e["ap"] for e in ev["wifi_events"]} == {AP}
    assert ev["wifi_events"][1]["session"] == "1m40s" and "session" not in ev["wifi_events"][0]
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", ev["wifi_events"][0]["ts"])
    con.execute("INSERT INTO radio_macs VALUES ('192.0.2.40', ?, 'ath0', ?, ?)", (CAM, T0 - 5000, T0 - 4000))
    ev = investigate.evidence(con, CFG, inc, T0)
    assert not re.search(r'"(ts|created|\w*_seen)": \d{9,}', json.dumps(ev))
    assert ev["devices"][0]["last_seen"] == investigate._iso(T0) and ev["radio_macs"][0]["first_seen"].startswith("20")


def test_wifi_events_tool_tolerant_args(con):
    _flapping(con)
    out = json.loads(investigate.run_tool(con, CFG, "wifi_events", {"device": CAM.lower(), "hours": 1}, T0))
    assert out["wifi_summary"].startswith("6 sessions") and len(out["wifi_events"]) == 12
    by_ip = json.loads(investigate.run_tool(con, CFG, "wifi_events", {"mac_or_ip": "192.0.2.60"}, T0))
    assert by_ip["wifi_events"] == out["wifi_events"]


def _live_cfg(**kw):
    return {**CFG, "mikrotik": {**CFG["mikrotik"], "routers": ["192.0.2.1"], "user": "monitor", "key": None},
            "cudy": {"hosts": ["192.0.2.101"]}, **kw}  # fmt: skip


def test_live_all_checks(con, monkeypatch):
    inc = _flapping(con)
    con.execute("INSERT INTO ports VALUES ('192.0.2.60', 554, 1, 1)")
    monkeypatch.setattr(probe, "ping", lambda ip, timeout=2: True)
    monkeypatch.setattr(probe, "tcp", lambda ip, port, timeout=2: port == 554)
    monkeypatch.setattr(mikrotik, "host", lambda r, u, k, mac, ip: {"arp": [{"mac": mac, "status": "reachable"}]})

    def fake_collect(cfg, hosts=None, info=None, transport=None):
        info[hosts[0]] = {"uptime_s": 125}
        return {hosts[0]: [{"mac": CAM, "band": "2.4G"}, {"mac": MAC2, "band": "5G"}, {"mac": "x", "band": "wired"}]}

    monkeypatch.setattr(cudy, "collect", fake_collect)
    lv = investigate.live(con, _live_cfg(), inc, now=T0)
    assert lv["checked_at"].startswith("20")
    assert lv["checks"]["reach"] == {"up": True, "ping": True, "ports_open": [554]}
    assert lv["checks"]["router 192.0.2.1"]["arp"][0]["status"] == "reachable"
    assert lv["checks"]["ap 192.0.2.101"] == {"connected": True, "band": "2.4G", "clients": 2, "uptime": "2m05s"}
    assert not any(k.startswith("ap 192.0.2.102") for k in lv["checks"])  # not a configured AP


def test_live_hung_check_cut_by_deadline_and_errors(con, monkeypatch):
    inc = _flapping(con)
    gate = threading.Event()
    monkeypatch.setattr(probe, "ping", lambda ip, timeout=2: gate.wait(5) or True)

    def boom(*a):
        raise OSError("down")

    monkeypatch.setattr(mikrotik, "host", boom)
    monkeypatch.setattr(cudy, "collect", lambda *a, **k: {})
    t = time.monotonic()
    lv = investigate.live(con, _live_cfg(), inc, budget_s=0.3, now=T0)
    gate.set()
    assert time.monotonic() - t < 2
    assert lv["checks"]["reach"] == {"error": "TimeoutError"}
    assert lv["checks"]["router 192.0.2.1"] == {"error": "OSError"}
    assert lv["checks"]["ap 192.0.2.101"] == {"error": "ConnectionError"}


def test_live_runs_for_investigate_and_deep_not_challenge(con, monkeypatch):
    inc, _ = _seed_flap(con)
    seen = []
    monkeypatch.setattr(
        investigate, "live", lambda c, cf, i, **k: seen.append(1) or {"checked_at": "now", "checks": {}}
    )
    cfg = {**CFG, "ai": {**CFG["ai"], "budget": {**CFG["ai"]["budget"], "deep": 0.5}}}
    from test_bot import call, seq

    for kind in ("investigate", "deep", "challenge"):
        sent = []
        investigate.run(con, cfg, inc, kind, now=T0, transport=seq([call("Ризик 2/5")], seen=sent))
        assert ('"checked_at"' in sent[0]["messages"][1]["content"]) == (kind != "challenge")
    assert len(seen) == 2


def test_live_trimmed_last(con):
    inc = _flapping(con)
    big = {"checked_at": "t", "checks": {f"router {i}": {"x": "y" * 2000} for i in range(4)}}
    ev = investigate.evidence(con, CFG, inc, T0, big)
    assert len(json.dumps(ev, ensure_ascii=False)) <= 6000 and 0 < len(ev["live"]["checks"]) < 4


def test_cudy_uptime_parse():
    assert cudy.parse_uptime("<tr><td>Uptime</td><td>1d 02h 03m 04s</td></tr>") == 93784
    assert cudy.parse_uptime("<div>Uptime:</div><div>03:21:05</div>") == 12065
    assert cudy.parse_uptime("<p>nothing</p>") is None


def test_mikrotik_host_query_is_read_only_and_validated(monkeypatch):
    cmds = []
    monkeypatch.setattr(mikrotik, "ssh", lambda r, u, k, c, timeout=60: cmds.append(c) or "arp|X|br|reachable\nEND\n")
    out = mikrotik.host("192.0.2.1", "monitor", None, CAM.lower(), "192.0.2.60")
    assert out == {"arp": [{"mac": "X", "interface": "br", "status": "reachable"}]}
    assert not re.search(r"/(remove|set|add|disable|enable)\b", cmds[0]) and CAM in cmds[0]
    for bad in (("00:00:5E:00:53:20;/x", None), (None, '192.0.2.1"; /x')):
        with pytest.raises(ValueError):
            mikrotik.host("192.0.2.1", "monitor", None, *bad)
    monkeypatch.setattr(mikrotik, "ssh", lambda *a, **k: "")
    with pytest.raises(OSError):
        mikrotik.host("192.0.2.1", "monitor", None, CAM, None)


def test_present_snapshot_refreshes_without_event(tmp_path):
    from netmon import config, db, pipeline

    f = tmp_path / "ap.log"
    f.write_text("1000 wlan0 PRESENT 00:00:5E:00:53:21\n")
    cfg = {**config.DEFAULTS, "ap_journal": {"file": str(f), "ap": "10.0.0.5"}}
    con = db.connect(":memory:")
    pipeline.ingest_ap_events(con, cfg, 2000)
    assert con.execute("SELECT COUNT(*) FROM wifi_events").fetchone()[0] == 0
    assert con.execute("SELECT last_seen FROM wifi_clients WHERE mac = '00:00:5E:00:53:21'").fetchone()[0] == 1000


def test_cudy_uptime_repeated_label():
    from netmon.collectors import cudy

    assert cudy.parse_uptime("<td>Uptime</td><td>Uptime</td> 09:11:25 09:11:25") == 9 * 3600 + 11 * 60 + 25
    assert cudy.parse_uptime("Uptime 2 days 01:00:05") == 2 * 86400 + 3605
    assert cudy.parse_uptime("Uptime 1d 02h 03m 04s") == 86400 + 7200 + 184
