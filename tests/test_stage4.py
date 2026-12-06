import json
import socketserver
import threading
import time

import httpx
import pytest
from test_netmon import T0

from netmon import ai, config, db, mcp, mqtt, pipeline, review
from netmon.collectors import syslog

CFG = {
    **config.DEFAULTS,
    "ai": {**config.DEFAULTS["ai"], "enabled": True, "redact": ["Ivanov"]},
    "notify": {"mode": "log", "prefix": ""},
}


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("NETMON_OPENROUTER_KEY", "sk-test")


def rec(con, kind, sev, subject="x", now=T0, **kw):
    return db.record(
        con,
        source="t",
        kind=kind,
        subject=subject,
        data=kw,
        severity=sev,
        title=f"{kind} {subject}",
        window=60,
        now=now,
    )[0]


def seed(con):
    rec(con, "port_scan", "high", now=T0)
    rec(con, "new_device", "low", "a", now=T0 + 10)
    last = rec(con, "new_port", "medium", "b", now=T0 + 20)
    con.execute("UPDATE incidents SET status = 'acked' WHERE rule = 'port_scan'")
    for mac, ts, src in (("00:00:5E:00:53:01", T0, "mikrotik"), ("00:00:5E:00:53:02", T0, "legacy")):
        con.execute("INSERT INTO devices VALUES (?, '192.0.2.5', 'n', ?, ?, ?)", (mac, ts - 100, ts, src))
    con.execute(
        "INSERT INTO devices VALUES ('00:00:5E:00:53:03', '192.0.2.6', 'old', ?, ?, 'mikrotik')", (T0 - 9e5, T0)
    )
    ai.record_usage(con, "triage", None, "m", 0.12345, T0)
    return last


def test_remaining_length():
    enc = mqtt.remaining_length
    assert enc(0) == b"\x00" and enc(127) == b"\x7f" and enc(128) == b"\x80\x01"
    assert enc(16383) == b"\xff\x7f" and enc(16384) == b"\x80\x80\x01"


def fake_broker(rc=0):
    got = []

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            f = self.request.makefile("rb")
            got.append(f.read(2))  # CONNECT first byte + (1-byte) length is not enough: read the rest below
            n = got[-1][1]
            got.append(f.read(n))
            self.request.sendall(bytes([0x20, 2, 0, rc]))
            while b := f.read(1):
                length, shift = 0, 0
                while True:
                    d = f.read(1)[0]
                    length |= (d & 0x7F) << shift
                    shift += 7
                    if d < 128:
                        break
                got.append((b[0], f.read(length)))

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, got


def test_publish_roundtrip():
    srv, got = fake_broker()
    big = "x" * 300  # > 127 bytes: 2-byte remaining length
    mqtt.publish("127.0.0.1", srv.server_address[1], "u", "p", [("a/b", big, True), ("c", "1", False)])
    srv.shutdown()
    time.sleep(0.1)
    pubs = [p for p in got if isinstance(p, tuple)]
    assert pubs[0] == (0x31, b"\x00\x03a/b" + big.encode())
    assert pubs[1][0] == 0x30 and pubs[-1][0] == 0xE0


def test_publish_refused():
    srv, _ = fake_broker(rc=5)
    with pytest.raises(ValueError):
        mqtt.publish("127.0.0.1", srv.server_address[1], None, None, [])
    srv.shutdown()


def test_ha_messages():
    con = db.connect(":memory:")
    last = seed(con)
    cfg = {**CFG, "mqtt": config.DEFAULTS["mqtt"]}
    msgs = mqtt.ha_messages(con, cfg, T0 + 60)
    state = json.loads(dict((t, p) for t, p, _ in msgs)["netmon/state"])
    assert state["open_incidents"] == 2 and state["top_severity"] == "medium"
    assert state["last_incident"] == last and state["new_devices_24h"] == 1
    assert state["ai_cost_today"] == 0.1235 and state["ai_cost_month"] == 0.1235
    assert all(r for _, _, r in msgs) and len(msgs) == 8
    conf = json.loads(next(p for t, p, _ in msgs if t == "homeassistant/sensor/netmon/heartbeat/config"))
    assert conf["unique_id"] == "netmon_heartbeat" and conf["expire_after"] == 900


def test_review_weekly(caplog):
    con = db.connect(":memory:")
    rec(con, "new_device", "low", "Ivanov-phone")
    seen = []

    def h(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "Все тихо."}}], "usage": {"cost": 0.01}})

    out = review.weekly(con, CFG, now=T0 + 3600, transport=httpx.MockTransport(h))
    assert out == "Все тихо."
    assert "Ivanov" not in seen[0]["messages"][1]["content"] and "сусід-1" in seen[0]["messages"][1]["content"]
    assert seen[0]["model"] == CFG["ai"]["models"]["review"]
    assert con.execute("SELECT purpose, cost FROM ai_usage").fetchone()[:] == ("review", 0.01)
    assert "Тижневий огляд" in caplog.text
    assert review.weekly(con, {**CFG, "ai": {**CFG["ai"], "enabled": False}}, now=T0) is None


@pytest.fixture
def ro(tmp_path):
    p = tmp_path / "n.db"
    con = db.connect(p)
    seed(con)
    inc = rec(con, "new_device", "high", "z", now=T0 + 99)
    con.close()
    return mcp.open_ro(str(p)), inc


def rpc(con, method, params=None, id=1):
    return mcp.handle(con, CFG, {"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}})


def test_mcp(ro):
    con, inc = ro
    r = rpc(con, "initialize", {"protocolVersion": "2025-03-26"})["result"]
    assert r["protocolVersion"] == "2025-03-26" and r["serverInfo"]["name"] == "netmon"
    assert mcp.handle(con, CFG, {"method": "notifications/initialized"}) is None
    assert {t["name"] for t in rpc(con, "tools/list")["result"]["tools"]} >= {"list_incidents", "show_incident"}
    out = rpc(con, "tools/call", {"name": "list_incidents", "arguments": {"status": "all"}})["result"]
    rows = json.loads(out["content"][0]["text"])
    assert len(rows) == 4 and "created_local" in rows[0]
    out = rpc(con, "tools/call", {"name": "show_incident", "arguments": {"id": inc.lower()}})["result"]
    assert json.loads(out["content"][0]["text"])["incident"]["id"] == inc
    bad = rpc(con, "tools/call", {"name": "show_incident", "arguments": {"id": "nope"}})["result"]
    assert bad["isError"]
    assert rpc(con, "nope")["error"]["code"] == -32601
    with pytest.raises(Exception, match="readonly"):
        con.execute("INSERT INTO ai_state VALUES ('a', 'b')")


def test_raw_log(tmp_path):
    p = tmp_path / "raw.log"
    pipeline.append_raw(str(p), "192.0.2.1", "login failure\nfor user x", T0)
    pipeline.append_raw(str(p), "192.0.2.1", "second", T0)
    lines = p.read_text().splitlines()
    assert lines[0] == "2026-01-02 10:00:00 192.0.2.1 login failure for user x"
    assert syslog.parse_file_line(lines[0]) == ("192.0.2.1", "login failure for user x")
