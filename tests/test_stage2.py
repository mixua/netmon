import hashlib
import json
import time

import httpx
import pytest
from test_netmon import FX, T0

from netmon import config, db, pipeline
from netmon.collectors import airos, dahua, mikrotik, probe

CFG = {
    **config.DEFAULTS,
    "home_net": "192.0.2.0/24",
    "names": {"192.0.2.1": "gw"},
    "zones": {"iot": ["192.0.2.20"], "infra": ["192.0.2.2"]},
    "watch": {"192.0.2.30": 80},
    "airos": {"radios": [{"ip": "192.0.2.40", "name": "ptp", "neighbor_port": "ath0", "max_macs": 1}]},
    "dahua": {"nvr": "192.0.2.13"},
}
MAC = "00:00:5E:00:53:0A"


@pytest.fixture
def con():
    return db.connect(":memory:")


def sys(con, msg, i=0):
    return pipeline.handle_syslog(con, CFG, "192.0.2.1", msg, now=T0 + i)


def test_syslog_new_rules(con):
    assert sys(con, "system,debug user admin logged in from 192.0.2.9 via winbox") is None
    assert sys(con, "system,info,account user api_read logged in from 192.0.2.9 via api") is None
    assert sys(con, "system,info,account user admin logged in from 192.0.2.9 via winbox")
    rogue = "dhcp,critical,error dhcp alert on bridge: discovered unknown dhcp server, "
    assert sys(con, rogue + "mac 00:00:5e:00:53:66, ip 192.0.2.66")
    fw = "firewall,info NM-PUB2HOME forward: in:a out:b, src-mac 00:00:5E:00:53:77, proto TCP (SYN), "
    fw += "198.51.100.20:51000->192.0.2.13:554, len 60"
    assert sys(con, fw)
    rows = {r["rule"]: r for r in con.execute("SELECT * FROM incidents")}
    assert rows["router_login"]["key"] == "router_login:admin@192.0.2.9"
    assert rows["rogue_dhcp"]["key"] == "rogue_dhcp:00:00:5E:00:53:66" and rows["rogue_dhcp"]["severity"] == "critical"
    assert rows["public_to_home"]["key"] == "public_to_home:198.51.100.20"
    assert rows["public_to_home"]["title"].endswith("192.0.2.13:554")


def test_dhcp_assigned_dedups_with_collector(con):
    line = "dhcp,info defconf assigned 192.0.2.50 to 00:00:5E:00:53:05"
    assert sys(con, line) is None  # empty devices table = baseline
    assert sys(con, "dhcp,info defconf assigned 192.0.2.50 to 02:00:5E:00:53:05") is None  # randomized
    assert sys(con, "dhcp,info guest assigned 192.0.2.51 to 00:00:5E:00:53:06") is None  # other server
    assert sys(con, "dhcp,info defconf assigned 198.51.100.5 to 00:00:5E:00:53:07") is None  # outside home_net
    new = sys(con, "dhcp,info defconf assigned 192.0.2.52 to 00:00:5E:00:53:08", 1)
    assert new and sys(con, line) is None  # known now
    dev = {"00:00:5E:00:53:08": ("192.0.2.52", "cam")}
    assert pipeline.update_devices(con, CFG, dev, T0 + 2) == []
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1


def test_new_port_iot_is_high(con):
    pipeline.update_ports(con, CFG, {("192.0.2.20", 22), ("192.0.2.10", 22)}, T0)
    pipeline.update_ports(
        con, CFG, {("192.0.2.20", 22), ("192.0.2.20", 80), ("192.0.2.10", 22), ("192.0.2.10", 80)}, T0
    )
    sev = {r["key"]: r["severity"] for r in con.execute("SELECT * FROM incidents")}
    assert sev == {"new_port:192.0.2.20": "high", "new_port:192.0.2.10": "medium"}


def test_arp_change(con):
    static = {"192.0.2.10"}
    arp = [("192.0.2.20", MAC), ("192.0.2.10", "00:00:5E:00:53:0B"), ("192.0.2.99", MAC)]
    assert pipeline.update_arp(con, CFG, arp, static, T0) == []
    assert pipeline.update_arp(con, CFG, arp, static, T0 + 1) == []
    arp[0] = ("192.0.2.20", "00:00:5E:00:53:0C")
    assert len(pipeline.update_arp(con, CFG, arp, static, T0 + 2)) == 1
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert inc["severity"] == "high" and MAC in inc["title"]
    assert pipeline.update_arp(con, CFG, arp, static, T0 + 3) == []  # row updated


def test_port_forward(con):
    nat = mikrotik.parse_nat((FX / "mikrotik_nat.out").read_text())
    assert nat == {"tcp|8080|192.0.2.13|80", "udp|51000|192.0.2.15|51000|upnp"}
    assert pipeline.update_forwards(con, CFG, {"192.0.2.1": {"tcp|8080|192.0.2.13|80"}}, T0) == []  # baseline
    assert pipeline.update_forwards(con, CFG, {"192.0.2.1": nat}, T0 + 1)
    sev = {
        r["subject"]: r["severity"]
        for r in con.execute("SELECT subject, severity FROM events JOIN incidents ON incident_id = incidents.id")
    }
    assert sev == {"192.0.2.1:udp|51000|192.0.2.15|51000|upnp": "high"}
    assert pipeline.update_forwards(con, CFG, {"192.0.2.1": nat | {"tcp|22|192.0.2.14|22"}}, T0 + 2)
    assert con.execute("SELECT severity FROM incidents WHERE key LIKE '%tcp|22%'").fetchone()[0] == "medium"


def test_probe_gone_back(con, monkeypatch):
    up = {"v": False}

    def fake(addr, timeout):
        if not up["v"]:
            raise OSError
        return type("S", (), {"close": lambda self: None})()

    monkeypatch.setattr(probe.socket, "create_connection", fake)
    assert pipeline.probe_once(con, CFG, T0) == []  # 1 miss
    gone = pipeline.probe_once(con, CFG, T0 + 1)
    assert len(gone) == 1
    assert pipeline.probe_once(con, CFG, T0 + 2) == []  # not repeated
    up["v"] = True
    back = pipeline.probe_once(con, CFG, T0 + 3)
    assert len(back) == 1 and pipeline.probe_once(con, CFG, T0 + 4) == []
    assert [(r["rule"], r["count"]) for r in con.execute("SELECT rule, count FROM incidents")] == [("availability", 1)]
    assert [r["kind"] for r in con.execute("SELECT kind FROM events ORDER BY id")] == ["device_gone", "device_back"]


def _md5u(s):
    return hashlib.md5(s.encode()).hexdigest().upper()


def nvr_transport(serial="SN1", ver="2.8", state="Connected", accept=True, seen=None):
    expect = _md5u("u:RND:" + _md5u("u:REALM:hunter2"))

    def handler(req):
        b = json.loads(req.content)
        if seen is not None:
            seen.append(b)
        m = b["method"]
        if m == "global.login" and b["params"]["password"] == "":
            return httpx.Response(
                200,
                json={
                    "result": False,
                    "params": {"random": "RND", "realm": "REALM", "encryption": "Default"},
                    "session": "S1",
                },
            )
        if m == "global.login":
            assert b["params"]["password"] == expect and b["session"] == "S1"
            return httpx.Response(
                200, json={"result": accept, "session": "S2", **({} if accept else {"error": {"code": 268632085}})}
            )
        assert b["session"] == "S2"
        params = {
            "magicBox.getSoftwareVersion": {"version": {"Version": ver}},
            "LogicDeviceManager.getCameraAll": {
                "camera": [
                    {
                        "UniqueChannel": 0,
                        "Channel": 0,
                        "Enable": True,
                        "DeviceInfo": {
                            "Address": "192.0.2.61",
                            "SerialNo": serial,
                            "DeviceType": "IPC",
                            "Mac": "00:00:5e:00:53:61",
                            "Enable": True,
                        },
                    },
                    {
                        "UniqueChannel": 1,
                        "Channel": 0,
                        "Enable": True,
                        "DeviceInfo": {
                            "Address": "192.0.2.62",
                            "SerialNo": "SN9",
                            "DeviceType": "IPC",
                            "Mac": "00:00:5e:00:53:62",
                            "Enable": True,
                        },
                    },
                    {
                        "UniqueChannel": 2,
                        "Channel": 0,
                        "Enable": False,
                        "DeviceInfo": {"Address": "0.0.0.0", "Enable": False},
                    },
                ]
            },
            "LogicDeviceManager.getCameraState": {
                "states": [{"channel": 0, "connectionState": state}, {"channel": 1, "connectionState": "Empty"}]
            },
        }.get(m, {})
        return httpx.Response(200, json={"result": True, "params": params, "session": "S2"})

    return httpx.MockTransport(handler)


def test_dahua_collect(monkeypatch):
    monkeypatch.setenv("NETMON_DAHUA_NVR_USER", "u")
    monkeypatch.setenv("NETMON_DAHUA_NVR_PASSWORD", "hunter2")
    seen = []
    data = dahua.collect(CFG, nvr_transport(seen=seen))
    assert data["nvr"] == {"version": "2.8"} and sorted(data["channels"]) == [0, 1]
    assert data["channels"][0] == {
        "address": "192.0.2.61", "serial": "SN1", "type": "IPC", "mac": "00:00:5E:00:53:61", "state": "Connected"
    }  # fmt: skip
    assert [b["id"] for b in seen] == list(range(1, len(seen) + 1)) and seen[-1]["method"] == "global.logout"
    assert "hunter2" not in json.dumps(data) and "S2" not in json.dumps(data)


def test_dahua_login_rejected(monkeypatch):
    monkeypatch.setenv("NETMON_DAHUA_NVR_USER", "u")
    monkeypatch.setenv("NETMON_DAHUA_NVR_PASSWORD", "hunter2")
    seen = []
    assert dahua.collect(CFG, nvr_transport(accept=False, seen=seen)) == {}
    assert len(seen) == 2


def test_update_nvr(con, monkeypatch):
    monkeypatch.setenv("NETMON_DAHUA_NVR_USER", "u")
    monkeypatch.setenv("NETMON_DAHUA_NVR_PASSWORD", "hunter2")
    first = pipeline.update_nvr(con, CFG, dahua.collect(CFG, nvr_transport()), T0)
    assert len(first) == 1  # only ch1 (Empty) is disconnected
    assert con.execute("SELECT rule FROM incidents").fetchone()[0] == "availability"
    assert pipeline.update_nvr(con, CFG, dahua.collect(CFG, nvr_transport(state="Empty")), T0 + 1)  # ch0 drops
    back = pipeline.update_nvr(con, CFG, dahua.collect(CFG, nvr_transport()), T0 + 2)
    assert {r["kind"] for r in con.execute("SELECT kind FROM events")} >= {"camera_disconnected", "camera_reconnected"}
    assert len(back) == 2  # ch1 still disconnected + ch0 reconnected
    new = dahua.collect(CFG, nvr_transport(serial="SN2", ver="2.9"))
    pipeline.update_nvr(con, CFG, new, T0 + 3)
    rules = {r["rule"] for r in con.execute("SELECT rule FROM incidents")}
    assert {"device_swapped", "firmware_changed"} <= rules


def test_airos_parse():
    j = airos.parse_brmacs((FX / "airos_brmacs.json").read_text())
    assert j == airos.parse_brmacs((FX / "airos_brmacs.html").read_text())
    assert j == [("00:00:5E:00:53:21", "ath0"), ("00:00:5E:00:53:22", "eth0")]


def test_airos_session_and_extra_mac(con, monkeypatch):
    monkeypatch.setenv("NETMON_AIROS_USER", "u")
    monkeypatch.setenv("NETMON_AIROS_PASSWORD", "p")
    paths = []

    def handler(req):
        paths.append(req.url.path)
        if req.url.path == "/brmacs.cgi":
            return httpx.Response(200, text=(FX / "airos_brmacs.json").read_text())
        return httpx.Response(200, text="ok")

    seen = airos.collect(CFG, httpx.MockTransport(handler))
    assert paths == ["/", "/login.cgi", "/brmacs.cgi", "/logout.cgi"]
    assert pipeline.update_radio_macs(con, CFG, seen, T0) == []
    seen["192.0.2.40"] += [("00:00:5E:00:53:23", "ath0")]
    raised = pipeline.update_radio_macs(con, CFG, seen, T0 + 1)
    assert {r["rule"] for r in con.execute("SELECT rule FROM incidents")} == {"neighbor_new_mac", "neighbor_extra_mac"}
    assert len(raised) == 2


def test_port_forward_baseline_when_router_has_none():
    from netmon import config, db, pipeline

    con = db.connect(":memory:")
    cfg = {**config.DEFAULTS, "home_net": "192.0.2.0/24"}
    assert pipeline.update_forwards(con, cfg, {"192.0.2.2": set()}, 1.0) == []  # baseline, no rules
    raised = pipeline.update_forwards(con, cfg, {"192.0.2.2": {"tcp|8080|192.0.2.9|80|upnp"}}, 2.0)
    assert len(raised) == 1


def test_nat_read_needs_end_marker(monkeypatch):
    from netmon import config
    from netmon.collectors import mikrotik

    cfg = {
        **config.DEFAULTS,
        "home_net": "192.0.2.0/24",
        "mikrotik": {"user": "m", "key": None, "routers": ["r"], "iot_dst_list": "L"},
    }
    replies = {"LEASE": "00:00:5E:00:53:01|192.0.2.10|true|nas", "ARP": "", "NAT": "END"}

    def fake(router, user, key, cmd):
        return replies["NAT" if "nat" in cmd else "LEASE" if "lease" in cmd else "ARP"]

    monkeypatch.setattr(mikrotik, "ssh", fake)
    assert mikrotik.collect(cfg)[3] == {"r": set()}  # answered, no dstnat rules
    replies["NAT"] = ""  # failed/truncated read
    assert mikrotik.collect(cfg)[3] == {}


def test_login_failure_escalates(con, monkeypatch):
    sent = []
    monkeypatch.setattr(pipeline, "notify", lambda c, cfg, i: sent.append(i))
    for i in range(4):
        sys(con, "login failure for user admin from 198.51.100.7 via ssh", i)
    assert len(sent) == 1
    assert con.execute("SELECT severity FROM incidents").fetchone()[0] == "high"
    sys(con, "login failure for user admin from 198.51.100.7 via ssh", 4)
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert inc["severity"] == "critical" and inc["title"].startswith("Перебір паролів (5 спроб): ")
    assert len(sent) == 2
    sys(con, "login failure for user admin from 198.51.100.7 via ssh", 5)
    assert len(sent) == 2 and con.execute("SELECT title FROM incidents").fetchone()[0].count("Перебір") == 1


def test_iot_dests(con, monkeypatch):
    r = "192.0.2.1"
    assert pipeline.update_iot_dests(con, CFG, {r: set()}, T0) == []  # empty baseline
    assert pipeline.update_iot_dests(con, CFG, {r: {"8.8.4.4"}}, T0 + 1)
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert inc["severity"] == "medium" and "8.8.4.4" in inc["title"] and "gw" in inc["title"]
    assert pipeline.update_iot_dests(con, CFG, {r: {"8.8.4.4"}}, T0 + 2) == []  # known now

    cfg = {**CFG, "mikrotik": {"user": "m", "key": None, "routers": ["r"], "iot_dst_list": "IOT-DST"}}
    replies = {"IOT": "192.0.2.50\n198.51.100.9\nEND"}

    def fake(router, user, key, cmd):
        return (
            replies["IOT"]
            if "address-list" in cmd
            else "00:00:5E:00:53:01|192.0.2.10|true|nas"
            if "lease" in cmd
            else ""
        )

    monkeypatch.setattr(mikrotik, "ssh", fake)
    assert mikrotik.collect(cfg)[5] == {"r": {"198.51.100.9"}}  # home_net address ignored
    replies["IOT"] = "198.51.100.9\n"  # no END marker
    assert mikrotik.collect(cfg)[5] == {}


FW_OUT = "blk|false|56|3360|7\nlog|false|56|3360|6\nEND\n"


def test_parse_fw_and_failed_read_keeps_old(con, monkeypatch):
    st = mikrotik.parse_fw(FW_OUT)
    assert st["block"] == {"present": True, "enabled": True, "packets": 56, "index": "7"}
    assert st["log"] == {"present": True, "packets": 56}
    gone = mikrotik.parse_fw("END")
    assert not gone["block"]["present"] and not gone["log"]["present"]
    assert not mikrotik.parse_fw("blk|true|0|0|7\nEND")["block"]["enabled"]
    cfg = {**CFG, "mikrotik": {"user": "m", "key": None, "routers": ["r"], "iot_dst_list": "L"}}
    replies = {"fw": FW_OUT}
    monkeypatch.setattr(
        mikrotik, "ssh", lambda r, u, k, cmd: replies["fw"] if "public -> home" in cmd else "x|192.0.2.9|true|n"
    )
    assert mikrotik.collect(cfg)[6]["r"]["block"]["packets"] == 56
    replies["fw"] = ""  # failed read: nothing new
    assert mikrotik.collect(cfg)[6] == {}
    pipeline.update_fw(con, {"r": st}, T0)
    pipeline.update_fw(con, {}, T0 + 1)
    assert pipeline.fw_state(con, "r", T0 + 10)["block"]["enabled"]
    assert pipeline.fw_state(con, "r", T0 + 7300) is None  # stale


FW_LINE = "firewall,info NM-PUB2HOME forward: in:a out:b, src-mac 00:00:5E:00:53:77, proto TCP (SYN), "


def p2h(con, port=7680, i=0, dst="192.0.2.13"):
    return sys(con, f"{FW_LINE}198.51.100.20:51000->{dst}:{port}, len 60", i)


def fw(con, block, enabled=True, t=0):
    st = {"block": {"present": block, "enabled": enabled, "packets": 5}, "log": {"present": True, "packets": 5}}
    pipeline.update_fw(con, {"192.0.2.1": st}, T0 + t)


def test_p2h_severity_and_title(con):
    p2h(con)
    r = con.execute("SELECT * FROM incidents").fetchone()
    assert r["severity"] == "high" and "(" not in r["title"].split(":")[0]  # unknown: plain
    con.execute("DELETE FROM incidents")
    fw(con, True)
    p2h(con, i=1)
    r = con.execute("SELECT * FROM incidents").fetchone()
    assert r["severity"] == "medium" and "(заблоковано роутером)" in r["title"]
    con.execute("DELETE FROM incidents")
    fw(con, True, enabled=False)
    p2h(con, i=2)
    r = con.execute("SELECT * FROM incidents").fetchone()
    assert r["severity"] == "high" and "НЕ ЗАБЛОКОВАНО" in r["title"]


@pytest.fixture
def tg(monkeypatch):
    calls = []
    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")

    def post(url, json, timeout):
        calls.append((url.rsplit("/", 1)[1], json))
        return httpx.Response(
            200, json={"result": {"message_id": 100 + len(calls)}}, request=httpx.Request("POST", url)
        )

    monkeypatch.setattr(httpx, "post", post)
    return calls


def test_p2h_aggregates_and_edits_rate_limited(con, tg):
    cfg = {**CFG, "notify": {**CFG["notify"], "mode": "telegram", "telegram_chat_id": "1"}}
    fw(con, True)
    for i, port in enumerate((7680, 7680, 5353)):
        pipeline.handle_syslog(con, cfg, "192.0.2.1", f"{FW_LINE}198.51.100.20:5->192.0.2.13:{port}, len 60", T0 + i)
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert inc["count"] == 3 and inc["title"].endswith("— 3 спроб, порти 5353,7680")
    assert [c[0] for c in tg] == ["sendMessage"]  # edits suppressed within 10 min
    pipeline.handle_syslog(con, cfg, "192.0.2.1", f"{FW_LINE}198.51.100.20:5->192.0.2.13:7680, len 60", T0 + 700)
    assert [c[0] for c in tg] == ["sendMessage", "editMessageText"]
    assert "4 спроб" in tg[1][1]["text"]


def test_p2h_blocked_to_unblocked_sends_reply(con, tg):
    cfg = {**CFG, "notify": {**CFG["notify"], "mode": "telegram", "telegram_chat_id": "1"}}
    fw(con, True)
    pipeline.handle_syslog(con, cfg, "192.0.2.1", f"{FW_LINE}198.51.100.20:5->192.0.2.13:7680, len 60", T0)
    fw(con, False, t=10)
    pipeline.handle_syslog(con, cfg, "192.0.2.1", f"{FW_LINE}198.51.100.20:5->192.0.2.13:7680, len 60", T0 + 20)
    assert [c[0] for c in tg] == ["sendMessage", "sendMessage"]
    assert tg[1][1]["reply_parameters"]["message_id"] == 101 and "НЕ ЗАБЛОКОВАНО" in tg[1][1]["text"]
    assert con.execute("SELECT severity FROM incidents").fetchone()[0] == "high"


def test_p2h_profile_and_evidence(con):
    from netmon import investigate, profile

    fw(con, True)
    p2h(con)
    inc = con.execute("SELECT * FROM incidents").fetchone()
    cfg = {**CFG, "zones": {**CFG["zones"], "neighbors": []}}
    text = profile.incident_line(con, cfg, inc)
    assert text.startswith("↗ джерело:") and "⇢ ціль:" in text and text.endswith("дім")
    ev = investigate.evidence(con, cfg, inc, now=T0 + 60)
    assert ev["profile_dst"]["zone_label"] == "дім" and ev["profile_dst"]["zone_meaning"]
    assert ev["block"]["verdict"] == "заблоковано" and ev["block"]["log_packets"] == 5
    con.execute("DELETE FROM device_info")
    assert investigate.evidence(con, cfg, inc, now=T0 + 60)["block"]["verdict"] == "невідомо"


def test_block_verdict_falls_back_to_the_only_block_router(con):
    import json as _json

    from netmon import investigate

    now = 1_800_000_000
    con.execute(
        "INSERT INTO device_info (ip, info, last_seen) VALUES (?, ?, ?)",
        (
            "fw:10.0.0.2",
            _json.dumps(
                {
                    "block": {"present": True, "enabled": True, "packets": 5},
                    "log": {"present": True, "packets": 5},
                    "ts": now,
                }
            ),
            now,
        ),
    )
    con.execute(
        "INSERT INTO device_info (ip, info, last_seen) VALUES ('fw:10.0.0.1', ?, ?)",
        (_json.dumps({"block": {"present": False}, "log": {"present": False}, "ts": now}), now),
    )
    con.execute(
        "INSERT INTO incidents (id, rule, key, severity, title, created, last_seen)"
        " VALUES ('NS-0101-001', 'public_to_home', 'public_to_home:10.0.1.5', 'high', 't', ?, ?)",
        (now, now),
    )
    con.execute(
        "INSERT INTO events (ts, source, kind, subject, data, incident_id)"
        " VALUES (?, 'syslog', 'public_to_home', '10.0.1.5', '{\"dst\": \"10.0.0.9\"}', 'NS-0101-001')",
        (now,),
    )
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert investigate._block(con, now, inc)["verdict"] == "заблоковано"


IOT_LINE = "firewall,info NM-IOTNEW nm-iot: in:b out:e, src-mac 00:00:5e:00:53:77, proto TCP (SYN), "


def test_iot_new_destination_names_the_device(con, tmp_path):
    f = tmp_path / "dir.json"
    e = {"id": 7, "mac": "00:00:5E:00:53:77", "ip": "192.0.2.68", "name": "", "dhcp_name": "Watch", "active": False}
    f.write_text(json.dumps({"generated": 9e9, "entries": [e]}))
    link = "https://billing.example/u?id={id}"
    cfg = {**CFG, "directory": {**CFG.get("directory", {}), "file": str(f), "admin_url": link}}
    r = "192.0.2.1"
    a = pipeline.handle_syslog(con, cfg, r, IOT_LINE + "192.0.2.68:5000->17.57.146.22:5223, len 64", T0)
    b = pipeline.handle_syslog(con, cfg, r, IOT_LINE + "192.0.2.68:5001->8.8.4.4:443, len 64", T0 + 5)
    assert a and a == b
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (a,)).fetchone()
    assert inc["title"].startswith("Watch (192.0.2.68)") and "17.57.146.22:5223 (Apple)" in inc["title"]
    assert "8.8.4.4:443" in inc["title"]
    text = pipeline._text(cfg, inc, con=con)
    assert "Телефон" in text and "https://billing.example/u?id=7" in text  # the device, not the router
    assert pipeline.handle_syslog(con, cfg, r, IOT_LINE + "192.0.2.68:5->17.57.146.22:5223, len 64", T0 + 9) is None
    assert pipeline.handle_syslog(con, cfg, r, IOT_LINE + "192.0.2.68:5->255.255.255.0:80, len 64", T0 + 9) is None
    assert pipeline.update_iot_dests(con, cfg, {r: {"8.8.8.8"}}, T0 + 30) == []  # syslog rows are no baseline
    assert pipeline.update_iot_dests(con, cfg, {r: {"17.57.146.22", "8.8.4.4", "10.255.0.0"}}, T0 + 60) == []


def test_iot_poll_without_source_does_not_blame_router(con):
    r = "192.0.2.1"
    pipeline.update_iot_dests(con, CFG, {r: set()}, T0)
    (i,) = pipeline.update_iot_dests(con, CFG, {r: {"17.1.2.3"}}, T0 + 1)
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (i,)).fetchone()
    assert "17.1.2.3 (Apple)" in inc["title"] and pipeline.profile.incident_line(con, CFG, inc) == ""
    assert pipeline.admin_link(con, {**CFG, "directory": {"admin_url": "x{id}"}}, inc) is None


def test_router_login_names_the_current_holder(con, tmp_path):
    f, ip, old, new = tmp_path / "dir.json", "192.0.2.79", "00:00:5E:00:53:41", "02:00:5E:00:53:42"
    ent = [
        {"id": 1, "mac": old, "ip": ip, "name": "", "dhcp_name": "DESKTOP-1", "active": False},
        {"id": 2, "mac": new, "ip": ip, "name": "", "dhcp_name": "My-MacBook", "active": False},
    ]
    f.write_text(json.dumps({"generated": 9e9, "entries": ent}))
    cfg = {**CFG, "directory": {**CFG.get("directory", {}), "file": str(f), "admin_url": "https://b.example/{id}"}}
    con.execute("INSERT INTO devices VALUES (?, ?, 'DESKTOP-1', ?, ?, 'mikrotik')", (old, ip, T0 - 900000, T0 - 800000))
    r = "192.0.2.1"
    assert pipeline.handle_syslog(con, cfg, r, f"dhcp,info defconf assigned {ip} to {new}", T0 - 60) is None
    i = pipeline.handle_syslog(con, cfg, r, f"system,info,account user admin logged in from {ip} via ssh", T0)
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (i,)).fetchone()
    text = pipeline.display(cfg, pipeline._text(cfg, inc, con=con), con)
    assert f"My-MacBook ({ip})" in text and "DESKTOP-1" not in text
    assert "💻" in text and "https://b.example/2" in text
    con.execute("INSERT INTO ports VALUES (?, 80, ?, ?)", (ip, T0 - 900000, T0 - 900000))  # the old PC's port
    con.execute("INSERT INTO wifi_clients VALUES ('192.0.2.200', ?, ?, '', '5G', ?, ?)", (new, ip, T0 - 60, T0))
    assert pipeline.profile.describe(con, cfg, ip=ip)["first_seen"] == time.strftime("%d.%m", time.localtime(T0 - 60))


def test_expected_events_close_themselves(con, monkeypatch):
    sent = []
    monkeypatch.setattr(pipeline, "_send", lambda *a, **k: sent.append(a[1]) or True)
    mac, other = "02:00:5E:00:53:61", "02:00:5E:00:53:62"
    con.execute("INSERT INTO dhcp_leases VALUES ('192.0.2.61', ?, ?), ('192.0.2.62', ?, ?)", (mac, T0, other, T0))
    c = {**CFG, "syslog": {**CFG["syslog"], "expected": [f"router_login:admin@{mac}", f"rogue_dhcp:{mac.lower()}"]}}
    login = "system,info,account user {} logged in from {} via ssh"
    dhcp = "dhcp,critical,error dhcp alert on bridge: discovered unknown dhcp server, mac {}, ip 192.0.2.61"
    run = lambda msg, t=0: pipeline.handle_syslog(con, c, "192.0.2.1", msg, now=T0 + t)  # noqa: E731
    a = run(login.format("admin", "192.0.2.61"))
    assert run(login.format("admin", "192.0.2.61"), 7200) == a  # repeats of the day stay together
    b = run(dhcp.format(mac))
    row = con.execute("SELECT status, resolution, count FROM incidents WHERE id = ?", (a,)).fetchone()
    assert tuple(row) == ("acked", "expected", 2) and not sent
    assert con.execute("SELECT status FROM incidents WHERE id = ?", (b,)).fetchone()[0] == "acked"
    loud = [
        run(login.format("admin", "192.0.2.62")),
        run(login.format("anton", "192.0.2.61")),
        run(dhcp.format(other)),
        run("system,error,critical login failure for user admin from 192.0.2.61 via ssh"),
    ]
    assert len(sent) == 4
    assert {con.execute("SELECT status FROM incidents WHERE id = ?", (i,)).fetchone()[0] for i in loud} == {"open"}
    con.execute("UPDATE dhcp_leases SET mac = ? WHERE ip = '192.0.2.61'", (other,))  # another device got the IP
    run(login.format("admin", "192.0.2.61"), 90000)
    assert len(sent) == 5
