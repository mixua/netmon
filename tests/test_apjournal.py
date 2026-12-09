import json
import re
import threading
import time

import pytest
from test_bot import CFG, _seed_flap, call, seq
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
    for t, k in ((T0 - 2500, "device_gone"), (T0 - 2000, "device_back")):  # drop and recovery inside the events
        con.execute(
            "INSERT INTO events (ts, source, kind, subject, incident_id) VALUES (?, 'probe', ?, 's', ?)", (t, k, inc)
        )
    return con.execute("SELECT * FROM incidents WHERE id = ?", (inc,)).fetchone()


def test_evidence_wifi_events_summary_and_iso(con):
    inc = _flapping(con)
    ev = investigate.evidence(con, CFG, inc, T0)
    assert ev["wifi_summary_24h"].startswith(f"фон за 24 год: 6 сесій на AP {AP}, медіана 1m40s")
    assert len(ev["wifi_near"]) == 12 and {e["ap"] for e in ev["wifi_near"]} == {AP}
    assert ev["wifi_near"][1]["session"] == "1m40s" and "session" not in ev["wifi_near"][0]
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", ev["wifi_near"][0]["ts"])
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


def _polled(con, ago, rows):
    """wifi_clients rows (ap, band, mac, age of last_seen before the poll); poll time = T0 - ago."""
    con.execute("DELETE FROM wifi_clients")
    con.executemany(
        "INSERT INTO wifi_clients VALUES (?, ?, '', '', ?, ?, ?)",
        [(ap, mac, band, T0 - ago - 9e4, T0 - ago - age) for ap, band, mac, age in rows],
    )


def test_ap_health_hourly_poll_not_silent_and_stale(con):
    quiet = [("192.0.2.101", "5G", f"00:00:5E:00:53:1{i}", 3600) for i in range(3)]
    live = [("192.0.2.102", "5G", "00:00:5E:00:53:30", 0)]
    _polled(con, 57 * 60, [(a, b, m, 30) for a, b, m, _ in quiet] + live)  # 30 s before the poll
    h = investigate._ap_health(con, T0)
    assert not any(r.get("silent") or "stale" in r for r in h) and h[0]["polled_at"] == investigate._iso(
        T0 - 57 * 60, "%Y-%m-%dT%H:%M"
    )
    _polled(con, 3 * 3600, quiet + live)  # AP .101 lost clients an hour before an old poll
    h = investigate._ap_health(con, T0)
    assert all(r["stale"] and not r.get("silent") and r["age"] == "3h00m" for r in h)
    _polled(con, 600, quiet + live)  # fresh poll, .101 clients gone for an hour: really silent
    assert {r["ap"]: r["silent"] for r in investigate._ap_health(con, T0) if r["band"] == "all"} == {
        "192.0.2.101": True,
        "192.0.2.102": False,
    }
    assert (
        investigate._ap_health(con, T0, journal_ap="192.0.2.101")[-1]["silent"] is False
    )  # own poll time: it is itself the latest (rows sort "all" last)


def test_ap_health_one_quiet_band_is_not_silent(con):
    ms = [f"00:00:5E:00:53:1{i}" for i in range(3)]
    _polled(con, 600, [("192.0.2.101", "5G", m, 3600) for m in ms] + [("192.0.2.101", "2.4G", "00:00:5E:00:53:40", 0)])
    h = {r["band"]: r for r in investigate._ap_health(con, T0)}
    assert h["all"]["silent"] is False and "silent" not in h["5G"] and h["5G"]["recent"] == 0


def test_timeline_matches_telegram_and_spans_midnight(con):
    base = time.mktime((2026, 1, 8, 21, 15, 0, 0, 0, -1))
    inc = db.record(con, subject="192.0.2.60", source="probe", kind="availability", data={}, severity="high",
                    title="t", window=86400, now=base)[0]  # fmt: skip
    con.execute("DELETE FROM events")
    for dt, k in ((0, "device_gone"), (300, "device_back"), (3300, "device_gone"), (13200 + 300, "device_back")):
        con.execute(
            "INSERT INTO events (ts, source, kind, subject, incident_id) VALUES (?, 'probe', ?, 's', ?)",
            (base + dt, k, inc),
        )
    con.execute("UPDATE incidents SET count = 2 WHERE id = ?", (inc,))
    row = con.execute("SELECT * FROM incidents WHERE id = ?", (inc,)).fetchone()
    ev = investigate.evidence(con, CFG, row, base + 20000)
    assert next(iter(ev)) == "timeline" and ev["drops"] == 2 and ev["down_now"] is False
    assert ev["timeline"] == "08.01 21:15 ↓, 21:20 ↑, 22:10 ↓, 09.01 01:00 ↑"
    steps, _ = pipeline._steps(con.execute("SELECT ts, kind FROM events ORDER BY id").fetchall())
    assert "Обриви: " + ev["timeline"] == "Обриви: " + pipeline._timeline(steps)
    assert pipeline._timeline(steps[:2]) == "21:15 ↓, 21:20 ↑"  # one day: no dates


def test_wifi_near_vs_background(con):
    inc = _flapping(con)  # drop T0-2500, recovery T0-2000; session events T0-3000..T0-1900
    con.executemany(
        "INSERT INTO wifi_events VALUES (?, ?, ?, ?)",
        [(T0 - 20000, AP, CAM, "CONNECTED"), (T0 - 19900, AP, CAM, "DISCONNECTED")],  # old night session
    )
    ev = investigate.evidence(con, CFG, inc, T0)
    assert len(ev["wifi_near"]) == 12 and "wifi_near_note" not in ev
    assert (
        ev["wifi_summary_24h"].startswith(f"фон за 24 год: 7 сесій на AP {AP}")
        and "найближча" in ev["wifi_summary_24h"]
    )
    con.execute("DELETE FROM wifi_events WHERE ts >= ?", (T0 - 5000,))
    ev = investigate.evidence(con, CFG, inc, T0)
    assert ev["wifi_near"] == [] and ev["wifi_near_note"] == "у ±60 хв навколо обривів подій Wi-Fi немає"
    assert ev["wifi_summary_24h"].startswith("фон за 24 год: 1 сесій")


def test_run_ingests_journal_and_survives_failure(con, monkeypatch):
    inc, _ = _seed_flap(con)
    calls = []
    monkeypatch.setattr(pipeline, "ingest_ap_events", lambda c, cfg, now: calls.append(now))
    investigate.run(con, CFG, inc, "challenge", now=T0, transport=seq([call("Ризик 2/5")]))
    assert calls == [T0]

    def boom(*a):
        raise OSError("disk")

    monkeypatch.setattr(pipeline, "ingest_ap_events", boom)
    assert investigate.run(con, CFG, inc, "challenge", now=T0, transport=seq([call("Ризик 3/5")]))["risk"] == 3
