"""SQLite store: events, incidents (NS-MMDD-NNN), devices, port baseline."""

import json
import re
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  mac TEXT PRIMARY KEY, ip TEXT, name TEXT,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, source TEXT
);
CREATE TABLE IF NOT EXISTS ports (
  ip TEXT NOT NULL, port INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (ip, port)
);
CREATE TABLE IF NOT EXISTS device_ports (device TEXT, port INTEGER, PRIMARY KEY (device, port));
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, rule TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', count INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL, last_seen INTEGER NOT NULL, notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS incidents_key ON incidents (key, last_seen);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
  subject TEXT, data TEXT, incident_id TEXT REFERENCES incidents (id)
);
CREATE INDEX IF NOT EXISTS events_incident ON events (incident_id);
CREATE TABLE IF NOT EXISTS arp_watch (ip TEXT PRIMARY KEY, mac TEXT, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS dhcp_leases (ip TEXT PRIMARY KEY, mac TEXT, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS port_forwards (
  router TEXT, rule TEXT, first_seen INTEGER, last_seen INTEGER, PRIMARY KEY (router, rule)
);
CREATE TABLE IF NOT EXISTS iot_dests (
  router TEXT, address TEXT, first_seen INTEGER, last_seen INTEGER, PRIMARY KEY (router, address)
);
CREATE TABLE IF NOT EXISTS watch (ip TEXT PRIMARY KEY, misses INTEGER NOT NULL, last_ok INTEGER);
CREATE TABLE IF NOT EXISTS device_info (ip TEXT PRIMARY KEY, info TEXT NOT NULL, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS wifi_clients (
  ap TEXT, mac TEXT, ip TEXT, name TEXT, band TEXT, first_seen INTEGER, last_seen INTEGER, PRIMARY KEY (ap, mac)
);
CREATE TABLE IF NOT EXISTS wifi_events (
  ts INTEGER, ap TEXT, mac TEXT, event TEXT, PRIMARY KEY (ts, ap, mac, event)
);
CREATE TABLE IF NOT EXISTS radio_macs (
  radio TEXT, mac TEXT, port TEXT, first_seen INTEGER, last_seen INTEGER, PRIMARY KEY (radio, mac)
);
CREATE TABLE IF NOT EXISTS ai_usage (
  id INTEGER PRIMARY KEY, ts INTEGER, purpose TEXT, incident_id TEXT, model TEXT, cost REAL
);
CREATE TABLE IF NOT EXISTS ai_state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS gh_issues (incident_id TEXT PRIMARY KEY, number INTEGER, hash TEXT, closed INTEGER);
CREATE TABLE IF NOT EXISTS mutes (key TEXT PRIMARY KEY, until INTEGER, severity TEXT, incident_id TEXT);
CREATE TABLE IF NOT EXISTS tg_messages (message_id INTEGER PRIMARY KEY, incident_id TEXT);
CREATE TABLE IF NOT EXISTS investigations (
  id INTEGER PRIMARY KEY, incident_id TEXT, ts INTEGER, kind TEXT, model TEXT, report TEXT, risk INTEGER, cost REAL
);
"""
AI_COLUMNS = {
    "ai_risk": "INTEGER",
    "ai_summary": "TEXT",
    "ai_next": "TEXT",
    "ai_cost": "REAL",
    "resolution": "TEXT",
    "mac": "TEXT",
}

SEVERITIES = ("low", "medium", "high", "critical")


def connect(path: str | Path) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    have = {r["name"] for r in con.execute("PRAGMA table_info(incidents)")}
    for col, typ in AI_COLUMNS.items():  # migrate DBs created before the AI layer
        if col not in have:
            con.execute(f"ALTER TABLE incidents ADD COLUMN {col} {typ}")
    return con


def muted_until(con: sqlite3.Connection, inc) -> int | None:
    """End of the mute of this rule + device; None if not muted or the incident is now worse than when it was muted."""
    row = con.execute(
        "SELECT until, severity FROM mutes WHERE key = ? AND until > ?", (inc["key"], time.time())
    ).fetchone()
    worse = row and SEVERITIES.index(inc["severity"]) > SEVERITIES.index(row["severity"])
    return row["until"] if row and not worse else None


def _next_id(con: sqlite3.Connection, now: float) -> str:
    # NNN keeps counting across years for the same MMDD, so IDs never collide
    prefix = time.strftime("NS-%m%d-", time.localtime(now))
    row = con.execute(
        "SELECT MAX(CAST(substr(id, 9) AS INTEGER)) FROM incidents WHERE id LIKE ?", (prefix + "%",)
    ).fetchone()
    return f"{prefix}{(row[0] or 0) + 1:03d}"


def _subject_mac(con: sqlite3.Connection, subject: str) -> str | None:
    """Device behind the subject at this moment: its IP may belong to another device tomorrow."""
    if m := re.search(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", subject):
        return m.group(0).upper()
    ip = subject.rsplit("@", 1)[-1]
    return current_mac(con, ip) if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip) else None


def record(
    con: sqlite3.Connection,
    *,
    source: str,
    kind: str,
    subject: str,
    data: dict,
    severity: str,
    title: str,
    window: float,
    now: float | None = None,
    event_kind: str | None = None,
) -> tuple[str, bool]:
    """Store an event and attach it to an incident; returns (incident_id, is_new).

    An open incident with the same rule+subject seen within `window` seconds absorbs the event (dedup).
    """
    assert severity in SEVERITIES, severity
    now = time.time() if now is None else now
    key = f"{kind}:{subject}"
    con.execute("BEGIN IMMEDIATE")
    try:
        row = con.execute(
            "SELECT id FROM incidents WHERE key = ? AND status = 'open' AND last_seen >= ? "
            "ORDER BY last_seen DESC LIMIT 1",
            (key, now - window),
        ).fetchone()
        if row:
            inc_id, new = row["id"], False
            con.execute("UPDATE incidents SET count = count + 1, last_seen = ? WHERE id = ?", (int(now), inc_id))
        else:
            inc_id, new = _next_id(con, now), True
            con.execute(
                "INSERT INTO incidents (id, rule, key, severity, title, created, last_seen, mac) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (inc_id, kind, key, severity, title, int(now), int(now), _subject_mac(con, subject)),
            )
        con.execute(
            "INSERT INTO events (ts, source, kind, subject, data, incident_id) VALUES (?, ?, ?, ?, ?, ?)",
            (int(now), source, event_kind or kind, subject, json.dumps(data, ensure_ascii=False), inc_id),
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return inc_id, new


def _holder(con: sqlite3.Connection, ip: str):
    """(mac, name) of the device seen on the IP last by any source; IPs get reused, private MACs count too."""
    row = con.execute(
        "SELECT upper(mac) mac, last_seen FROM devices WHERE ip = :ip"
        " UNION ALL SELECT upper(mac), last_seen FROM wifi_clients WHERE ip = :ip"
        " UNION ALL SELECT upper(mac), last_seen FROM arp_watch WHERE ip = :ip"
        " UNION ALL SELECT upper(mac), last_seen FROM dhcp_leases WHERE ip = :ip ORDER BY last_seen DESC LIMIT 1",
        {"ip": ip},
    ).fetchone()
    if not row or not row["mac"]:
        return None
    name = con.execute(
        "SELECT name FROM (SELECT name, last_seen FROM devices WHERE mac = :m"
        " UNION ALL SELECT name, last_seen FROM wifi_clients WHERE mac = :m)"
        " WHERE name != '' AND name != :ip ORDER BY last_seen DESC LIMIT 1",
        {"m": row["mac"], "ip": ip},
    ).fetchone()
    return {"mac": row["mac"], "name": name["name"] if name else ""}


def current_mac(con: sqlite3.Connection, ip: str) -> str | None:
    """MAC of the device that holds the IP now."""
    row = _holder(con, ip)
    return row["mac"] if row else None


def current_name(con: sqlite3.Connection, ip: str) -> str | None:
    """DHCP name of the device that holds the IP now; None once the IP went to another MAC."""
    row = _holder(con, ip)
    return row["name"] if row and row["name"] and row["name"] != ip else None


def name_of(con: sqlite3.Connection, ip: str, overrides: dict | None = None) -> str:
    """'name (ip)' if the IP is known, else the bare IP."""
    name = (overrides or {}).get(ip) or current_name(con, ip)
    return f"{name} ({ip})" if name and name != ip else ip
