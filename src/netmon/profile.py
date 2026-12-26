"""Deterministic one-line device profile (kind, connection, zone, first seen) from data already collected."""

import json
import logging
import re
import time

from . import ai, config, db, directory, inventory, pipeline

log = logging.getLogger("netmon")
OUI_FILE = "/usr/share/nmap/nmap-mac-prefixes"
_oui: dict | None = None  # 6-hex prefix -> vendor, loaded lazily once

ROUTER, UNKNOWN = ("📡", "роутер/точка"), ("❓", "невідомий")
PHONE, PC, IOT, SOLAR, CAM = (
    ("📱", "телефон/планшет/годинник"),
    ("💻", "комп'ютер"),
    ("🔌", "IoT"),
    ("⚡", "інвертор"),
    ("📷", "камера"),
)
HOSTNAME = [
    (PHONE, r"iphone|ipad|android|galaxy|pixel|redmi|huawei|watch"),
    (PC, r"macbook|thinkbook|laptop|desktop|imac|mac mini|mbp|pc-"),
    (IOT, r"esp_|espressif|tuya|sonoff|shelly|roborock"),
    (SOLAR, r"deye|inverter|logger"),
    (CAM, r"cam|ipc|reolink|dahua|imou"),
    (
        ROUTER,
        r"archer|mikrotik|router|tp-link|\brt\b|_rt\b|switch|nanobridge|picostation|loco|apmix|^m2|^ap[_ -]|ap1300",
    ),
]
VENDOR = [
    (IOT, ("espressif", "tuya")),
    (CAM, ("hikvision", "dahua", "reolink")),
    (ROUTER, ("tp-link", "ubiquiti", "mikrotik", "routerboard", "cudy", "asus")),
    (PHONE, ("apple", "samsung", "xiaomi", "huawei", "oneplus")),
    (PC, ("intel", "realtek", "azurewave", "liteon", "murata")),
]
ZONES = {
    "home": ("дім", "дім: пристрій власника, НЕ сусід"),
    "neighbors": ("сусід", "сусід: пристрій з сусідньої зони, не власника"),
    "iot": ("IoT", "IoT: камери/датчики, мають говорити з мінімумом адрес"),
    "infra": ("інфраструктура", "інфраструктура: роутери/комутатори/NVR, статичні"),
    "internet": ("інтернет", "інтернет: стороння зовнішня адреса, НЕ пристрій власника"),
}
_MAC = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")


def _vendor(mac: str) -> str:
    global _oui
    if _oui is None:
        _oui = {}
        try:
            for ln in open(OUI_FILE, encoding="utf-8", errors="replace"):
                if not ln.startswith("#") and len(p := ln.split(None, 1)) == 2:
                    _oui[p[0].upper()] = p[1].strip()
        except OSError:
            pass
    return _oui.get(mac.replace(":", "")[:6].upper(), "")


def _ports_kind(ports: set) -> tuple:
    if 62078 in ports or any(p >= 49152 for p in ports):
        return ("📱", "Apple-пристрій (за портами)")
    for ps, kind in (({554}, CAM), ({9100}, ("🖨", "принтер")), ({8008, 8009}, ("📺", "TV/Chromecast"))):
        if ports & ps:
            return kind
    return UNKNOWN


def _kind(cfg, host: str, ip, mac, ports: set, nvr_ips: set) -> tuple:
    if ip and ip in nvr_ips:
        return CAM
    if ip and ip in cfg["zones"]["infra"]:
        return ROUTER
    for kind, rx in HOSTNAME:
        if host and re.search(rx, host):
            return kind
    local = bool(mac) and int(mac[1], 16) & 2
    if mac and not local and (v := _vendor(mac)):
        for (emoji, label), keys in VENDOR:
            if any(k in v.lower() for k in keys):
                return emoji, f"{label} ({v})"
        return "❓", v
    if local:
        return "📱", "телефон/планшет або ноутбук (приватний MAC)"
    return _ports_kind(ports)


def describe(con, cfg: dict, ip: str | None = None, mac: str | None = None) -> dict:
    mac = mac.upper() if mac else db.current_mac(con, ip) if ip else None  # not an earlier holder of a reused IP
    d = con.execute("SELECT mac, ip, name FROM devices WHERE mac = ?", (mac,)).fetchone()
    w = con.execute("SELECT mac, ip FROM wifi_clients WHERE mac = ? ORDER BY last_seen DESC", (mac,)).fetchone()
    e = (directory.by_mac(cfg, mac) if mac else None) or (directory.by_ip(cfg, ip) if ip else None)  # billing
    mac = mac or (d and d["mac"]) or (w and w["mac"]) or (e and e.get("mac")) or None
    ip = ip or (d and d["ip"]) or (w and w["ip"]) or None
    names = pipeline.display_names(con, cfg)
    wifi = con.execute("SELECT * FROM wifi_clients WHERE mac = ? ORDER BY last_seen DESC", (mac,)).fetchall()
    host = " ".join(
        x.lower()
        for x in [
            d and d["name"],
            *(r["name"] for r in wifi),
            names.get(ip) if db.current_mac(con, ip or "") in (None, mac) else own_name(con, cfg, mac or ""),
            e and (e.get("name") or e.get("dhcp_name")),
        ]
        if x and x != ip
    )
    ports = {r[0] for r in con.execute("SELECT port FROM ports WHERE ip = ?", (ip,))}
    nvr_ips = {cfg["dahua"]["nvr"]} - {None}
    for r in con.execute("SELECT info FROM device_info"):
        nvr_ips.add(json.loads(r["info"]).get("address"))
    emoji, kind = _kind(cfg, host, ip, mac, ports, nvr_ips)
    if inv := inventory.by_mac(cfg, mac):  # the owner's own registry beats every guess
        emoji, kind = (IOT[0] if emoji == UNKNOWN[0] else emoji), inventory.label(inv)

    # APs are polled hourly, the journal AP every few minutes: judge freshness by each AP's own source
    jap = cfg["ap_journal"]["ap"]

    def newest(op):
        return con.execute(f"SELECT MAX(last_seen) FROM wifi_clients WHERE ap {op} ?", (jap,)).fetchone()[0] or 0

    radio = [r for r in wifi if r["band"] != "wired"]
    conn = ""
    if radio:  # any Wi-Fi sighting beats "wired": an AP also lists other APs' clients on its LAN side
        r = radio[0]
        conn = " ".join(filter(None, ["Wi-Fi", r["band"], names.get(r["ap"], ""), "." + r["ap"].rsplit(".", 1)[-1]]))
        if r["last_seen"] < newest("IS" if r["ap"] == jap else "IS NOT") - 600:
            conn += time.strftime(" (востаннє %d.%m %H:%M)", time.localtime(r["last_seen"]))
    elif emoji == IOT[0] and cfg["profile"]["iot_wifi_only"]:  # owner: no IoT device here has Ethernet
        conn = "Wi-Fi (точка поза наглядом)"
    # otherwise unknown: a device missing from the watched APs may sit on an unwatched AP, not on a cable
    firsts = [
        t
        for q, a in (
            ("SELECT MIN(first_seen) FROM devices WHERE mac = ?", (mac,)),
            ("SELECT MIN(first_seen) FROM wifi_clients WHERE mac = ?", (mac,)),
            ("SELECT MIN(first_seen) FROM radio_macs WHERE mac = ?", (mac,)),
            # rows by IP may belong to an earlier holder: only when the device itself is unknown
            ("SELECT MIN(first_seen) FROM ports WHERE ip = ?", (None if mac else ip,)),
        )
        if (t := con.execute(q, a).fetchone()[0])
    ]
    zone = config.zone_of(cfg, ip) if ip else ""
    label, meaning = ZONES.get(zone, ("", ""))
    name = names.get(ip, "") if ip else ""
    if mac and ip and db.current_mac(con, ip) not in (None, mac):  # the IP went to another device since
        name = own_name(con, cfg, mac)
    return {
        "name": name,
        "kind": kind,
        "emoji": emoji,
        "connection": conn or "підключення невідоме",
        "first_seen": time.strftime("%d.%m", time.localtime(min(firsts))) if firsts else "",
        "zone": zone,
        "zone_label": label + (f" ({name})" if zone == "neighbors" and name else ""),
        "zone_meaning": meaning,
    }


def own_name(con, cfg: dict, mac: str) -> str:
    """Name of the device itself, wherever it is now: billing, DHCP or Wi-Fi."""
    e = directory.by_mac(cfg, mac) or {}
    row = con.execute(
        "SELECT name FROM (SELECT name, last_seen, ip FROM devices WHERE mac = :m"
        " UNION ALL SELECT name, last_seen, ip FROM wifi_clients WHERE upper(mac) = :m)"
        " WHERE name != '' AND name != ip ORDER BY last_seen DESC LIMIT 1",
        {"m": mac},
    ).fetchone()
    return e.get("name") or (row and row["name"]) or e.get("dhcp_name") or ""


def line(con, cfg: dict, ip: str | None = None, mac: str | None = None) -> str:
    p = describe(con, cfg, ip, mac)
    conn = "" if p["connection"] == "підключення невідоме" else p["connection"]
    parts = [f"{p['emoji']} {p['kind'][:1].upper()}{p['kind'][1:]}", conn, p["zone_label"]]
    parts.append(f"вперше {p['first_seen']}" if p["first_seen"] else "")
    return " · ".join(x for x in parts if x)[:120]


def subject(inc) -> tuple[str | None, str | None]:
    """(mac, ip) when the incident subject is a MAC or an IP (also 'ip:mac', 'user@ip'), else (None, None)."""
    s = inc["key"].split(":", 1)[1]
    if not inc["key"].startswith("web_") and (m := _MAC.search(s)):  # IPv6 can look like a MAC
        return m.group(0).upper(), None
    mac = inc["mac"] if "mac" in inc.keys() else None  # noqa: SIM118  (sqlite3.Row has no `in` for keys)
    s = s.rsplit("@", 1)[-1]  # router_login: the suspect is where the login came from
    return (mac, s) if ai._IP.fullmatch(s) else (None, None)


def dst_of(con, inc) -> str | None:
    """Destination IP of the incident's latest event that has one (two-party incidents)."""
    for r in con.execute("SELECT data FROM events WHERE incident_id = ? ORDER BY id DESC LIMIT 20", (inc["id"],)):
        try:
            if d := json.loads(r["data"] or "{}").get("dst"):
                return d
        except (ValueError, AttributeError):
            pass
    return None


def describe_dst(con, cfg: dict, ip: str) -> dict:
    """Profile of the target: it sits in the owner's net, so the directory 'neighbour' guess is dropped."""
    p = describe(con, cfg, ip)
    if p["zone"] == "neighbors" and not cfg["zones"].get("neighbors"):
        p |= {"zone": "home", "zone_label": ZONES["home"][0], "zone_meaning": ZONES["home"][1]}
    return p


def _short(p: dict) -> str:
    return f"{p['emoji']} {p['kind'].split(' (')[0]} · {p['zone_label']}".rstrip(" ·")


def incident_line(con, cfg: dict, inc) -> str:
    mac, ip = subject(inc)
    if not (mac or ip):
        return ""
    try:
        if dst := dst_of(con, inc):
            return f"↗ джерело: {_short(describe(con, cfg, ip, mac))} ⇢ ціль: {_short(describe_dst(con, cfg, dst))}"
        return line(con, cfg, ip, mac)
    except Exception:  # a profile must never block an alert
        log.exception("profile line failed")
        return ""
