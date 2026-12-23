import json
import time

import pytest
from test_netmon import T0

from netmon import ai, bot, config, db, pipeline, profile

IP = "192.0.2.132"
PRIV = "02:00:5E:00:53:21"
ESP = "00:00:5E:00:53:30"
UNK = "04:00:5E:00:53:31"
AP = "192.0.2.200"


@pytest.fixture(autouse=True)
def oui(tmp_path, monkeypatch):
    f = tmp_path / "prefixes"
    f.write_text("# fixture\n00005E Espressif Inc\n")
    monkeypatch.setattr(profile, "OUI_FILE", str(f))
    monkeypatch.setattr(profile, "_oui", None)


@pytest.fixture
def con():
    return db.connect(":memory:")


def cfg(**kw):
    return {**config.DEFAULTS, "home_net": "192.0.2.0/24", "names": {AP: "ArcherC80"}, "notify": {"mode": "log"}, **kw}


def zones(**kw):
    return {"zones": {**config.DEFAULTS["zones"], **kw}}


def dev(con, mac, ip, name=""):
    con.execute("INSERT INTO devices VALUES (?, ?, ?, ?, ?, 'mikrotik')", (mac, ip, name or ip, T0 - 86400 * 30, T0))


def wifi(con, mac, ip, band="5G"):
    con.execute("INSERT INTO wifi_clients VALUES (?, ?, ?, '', ?, ?, ?)", (AP, mac, ip, band, T0 - 86400 * 40, T0))


def incident(con, subject):
    kw = dict(source="t", kind="new_device", subject=subject, data={}, severity="low", title="Новий", window=60)
    return con.execute("SELECT * FROM incidents WHERE id = ?", (db.record(con, **kw)[0],)).fetchone()


def test_private_mac_wifi_line(con):
    dev(con, PRIV, IP)
    wifi(con, PRIV, IP)
    con.execute("INSERT INTO ports VALUES (?, 49153, ?, ?)", (IP, T0 - 86400 * 40, T0))
    p = profile.describe(con, cfg(), mac=PRIV)
    assert p["kind"].startswith("телефон/планшет або ноутбук") and p["connection"] == "Wi-Fi 5G ArcherC80 .200"
    assert p["zone"] == "home" and "НЕ сусід" in p["zone_meaning"]
    ln = profile.line(con, cfg(), ip=IP)
    assert ln.startswith("📱 Телефон/планшет або ноутбук (приватний MAC) · Wi-Fi 5G ArcherC80 .200 · дім · вперше ")
    assert len(ln) <= 120


def test_vendor_camera_hostname_unknown_and_ports(con):
    dev(con, ESP, "192.0.2.30")
    assert profile.describe(con, cfg(), mac=ESP)["kind"] == "IoT (Espressif Inc)"
    assert profile.describe(con, cfg(), mac=ESP)["connection"] == "підключення невідоме"  # absent from APs != cable
    wifi_only = cfg(profile={"iot_wifi_only": True})
    assert profile.describe(con, wifi_only, mac=ESP)["connection"] == "Wi-Fi (точка поза наглядом)"
    assert profile.describe(con, wifi_only, mac="08:00:5E:00:53:98")["connection"] == "підключення невідоме"
    con.execute("INSERT INTO device_info VALUES ('ch0', ?, 1)", (json.dumps({"address": "192.0.2.60"}),))
    assert profile.describe(con, cfg(), ip="192.0.2.60")["kind"] == "камера"
    dev(con, UNK, "192.0.2.70", "Home-iPhone")
    assert profile.describe(con, cfg(), mac=UNK)["kind"].startswith("телефон")
    dev(con, "08:00:5E:00:53:99", "192.0.2.71")
    assert profile.describe(con, cfg(), ip="192.0.2.71")["emoji"] == "❓"
    con.execute("INSERT INTO ports VALUES ('192.0.2.71', 9100, 1, 1)")
    assert profile.describe(con, cfg(), ip="192.0.2.71")["kind"] == "принтер"
    assert profile.describe(con, cfg(**zones(infra=["192.0.2.71"])), ip="192.0.2.71")["kind"] == "роутер/точка"


def test_line_in_alert_and_investigation_post(con, monkeypatch):
    dev(con, PRIV, IP)
    wifi(con, PRIV, IP)
    inc = incident(con, PRIV)
    t = pipeline._text(cfg(), inc, con=con).split("\n")
    assert t[0].endswith("Новий") and t[1].startswith("📱 ")
    monkeypatch.setattr("netmon.investigate.run", lambda *a, **k: {"report": "REPORT", "risk": 1, "cost": 0})
    sent = []
    monkeypatch.setattr(bot, "_say", lambda cfg, text, *a, **k: sent.append(text))
    bot.investigate_post(con, cfg(), inc["id"])
    assert sent[0].split("\n")[1].startswith("📱 ") and "REPORT" in sent[0]


def test_triage_context_has_profile(con):
    dev(con, PRIV, IP)
    ctx = ai._context(con, cfg(), incident(con, PRIV))
    assert "<profile>" in ctx and "zone_meaning" in ctx


def test_new_ports(con):
    c = cfg(**zones(iot=["192.0.2.20"]))
    base = {("192.0.2.10", 22), ("192.0.2.20", 80)}
    pipeline.update_ports(con, c, base, T0)
    assert pipeline.update_ports(con, c, base | {("192.0.2.10", 49153)}, T0) == []  # home host: ignored
    assert con.execute("SELECT COUNT(*) FROM ports WHERE port = 49153").fetchone()[0] == 1  # but stored
    assert len(pipeline.update_ports(con, c, base | {("192.0.2.10", 49153), ("192.0.2.20", 49153)}, T0)) == 1
    assert len(pipeline.update_ports(con, c, base | {("192.0.2.10", 8080)}, T0)) == 1


def test_explicit_neighbors_and_pseudonym_prefixes(tmp_path):
    f = tmp_path / "d.json"
    entries = [
        {"mac": "", "ip": "192.0.2.50", "name": "Ivanov", "address": "", "active": True},
        {"mac": "", "ip": "192.0.2.51", "name": "Sidorenko", "address": "", "active": True},
    ]
    f.write_text(json.dumps({"generated": time.time(), "entries": entries}))
    c = cfg(directory={"file": str(f), "max_age": 86400}, **zones(neighbors=["198.51.100.0/24", "192.0.2.50"]))
    assert config.zone_of(c, "192.0.2.50") == "neighbors" and config.zone_of(c, "198.51.100.7") == "neighbors"
    assert config.zone_of(c, "192.0.2.51") == "home"  # own active directory device is not a neighbour
    assert config.zone_of({**c, **zones(neighbors=[])}, "192.0.2.51") == "neighbors"  # fallback heuristic
    c["ai"] = {**c["ai"], "redact": ["Petrenko"]}
    out = ai.redact(c, "Ivanov Sidorenko Petrenko")
    assert out.split() == [ai.pseudonym("Ivanov"), ai.pseudonym("Sidorenko", "пристрій-"), ai.pseudonym("Petrenko")]
    assert out.split()[1].startswith("пристрій-") and out.startswith("сусід-")
    assert ai.unredact(c, out) == "Ivanov Sidorenko Petrenko"


def test_kind_from_config_and_router_names(con):
    c = cfg(names={"192.0.2.10": "ThinkBook", "192.0.2.11": "MikroTik_ANT", "192.0.2.12": "Cam_12_WIFI"})
    kind = lambda ip: profile.describe(con, c, ip=ip)["kind"]  # noqa: E731
    assert kind("192.0.2.10") == "комп'ютер"
    assert kind("192.0.2.11") == "роутер/точка"
    assert kind("192.0.2.12") == "камера"  # "wifi" in a name is not a router hint


def test_wifi_client_is_not_called_wired(con):
    c = cfg(ap_journal={"file": None, "ap": "192.0.2.5"})
    w = "INSERT INTO wifi_clients (ap, mac, ip, name, band, first_seen, last_seen) VALUES (?, ?, ?, '', ?, 1, ?)"
    con.execute(w, (AP, PRIV, IP, "5G", T0 - 1300))
    con.execute(w, (AP, ESP, "192.0.2.7", "5G", T0 - 1300))  # same hourly poll
    con.execute(w, ("192.0.2.5", UNK, "192.0.2.8", "2.4G", T0))  # journal AP: newer snapshot must not age the poll
    con.execute("INSERT INTO radio_macs VALUES ('192.0.2.22', ?, 'LAN', 1, ?)", (PRIV, T0))  # bridges flood MACs
    assert profile.describe(con, c, ip=IP)["connection"] == "Wi-Fi 5G ArcherC80 .200"
    con.execute("UPDATE wifi_clients SET last_seen = ? WHERE mac = ?", (T0 - 9000, PRIV))
    assert "Wi-Fi 5G" in (late := profile.describe(con, c, ip=IP)["connection"]) and "востаннє" in late


def test_inventory_names_the_device(con, tmp_path):
    f = tmp_path / "inv.json"
    inv = {"manufacturer": "SONOFF", "model": "BASICR2", "name": "Pump", "area": "Garage", "integration": "sonoff"}
    f.write_text(json.dumps({"generated": time.time(), "devices": [{**inv, "mac": ESP.lower()}]}))
    c = cfg(inventory={"file": str(f), "max_age": 86400})
    dev(con, ESP, IP, "ESP_005330")
    assert profile.describe(con, c, ip=IP)["kind"] == "SONOFF BASICR2 «Pump» (HA: Garage)"
    assert profile.line(con, c, ip=IP).startswith("🔌 SONOFF BASICR2 «Pump» (HA: Garage) · дім")
    assert profile.describe(con, cfg(), ip=IP)["kind"] == "IoT"  # no inventory: hostname guess as before


def test_reused_ip_drops_the_old_name(con):
    dev(con, ESP, IP, "espressif")
    assert db.name_of(con, IP) == f"espressif ({IP})"
    w = "INSERT INTO wifi_clients (ap, mac, ip, name, band, first_seen, last_seen) VALUES (?, ?, ?, '', '2.4G', ?, ?)"
    con.execute(w, (AP, PRIV, IP, T0 + 60, T0 + 60))  # a phone took the IP after the ESP left
    assert db.name_of(con, IP) == IP and IP not in pipeline.display_names(con, cfg())
    con.execute("UPDATE devices SET last_seen = ? WHERE mac = ?", (T0 + 120, ESP))  # the ESP is back on it
    assert pipeline.display_names(con, cfg())[IP] == "espressif"
    dev(con, UNK, IP)  # a newer unnamed lease on the same IP: no stale name either
    con.execute("UPDATE devices SET last_seen = ? WHERE mac = ?", (T0 + 180, UNK))
    assert db.name_of(con, IP) == IP
