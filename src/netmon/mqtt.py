"""Tiny MQTT 3.1.1 publisher (QoS 0) and Home Assistant discovery sensors. Stdlib only."""

import json
import socket
import struct
import time
from datetime import datetime

from . import ai

SEVERITIES = ("critical", "high", "medium", "low")


def _str(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def remaining_length(n: int) -> bytes:
    out = b""
    while True:
        n, d = divmod(n, 128)
        out += bytes([d | (128 if n else 0)])
        if not n:
            return out


def _packet(first: int, body: bytes) -> bytes:
    return bytes([first]) + remaining_length(len(body)) + body


def _recv(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def publish(host: str, port: int, user: str | None, password: str | None, messages: list, timeout: float = 10):
    """messages: (topic, payload str, retain)."""
    flags = 0x02 | (0x80 if user else 0) | (0x40 if user and password else 0)
    body = _str("MQTT") + bytes([4, flags]) + struct.pack(">H", 60) + _str("netmon")
    if user:
        body += _str(user) + (_str(password) if password else b"")
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(_packet(0x10, body))
        ack = _recv(s, 4)
        if ack[0] != 0x20 or ack[3] != 0:
            raise ValueError(f"connack refused: {ack[3]}")
        for topic, payload, retain in messages:
            s.sendall(_packet(0x30 | int(retain), _str(topic) + payload.encode()))
        s.sendall(b"\xe0\x00")


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))


def ha_messages(con, cfg: dict, now: float) -> list[tuple[str, str, bool]]:
    one = lambda q, *a: con.execute(q, a).fetchone()[0]  # noqa: E731
    sev = {r[0] for r in con.execute("SELECT DISTINCT severity FROM incidents WHERE status = 'open'")}
    last = con.execute("SELECT id, title, severity, created FROM incidents ORDER BY created DESC, id DESC").fetchone()
    state = {
        "open_incidents": one("SELECT COUNT(*) FROM incidents WHERE status = 'open'"),
        "top_severity": next((s for s in SEVERITIES if s in sev), "none"),
        "last_incident": last["id"] if last else "none",
        "last_title": last["title"] if last else "",
        "last_severity": last["severity"] if last else "",
        "last_created": _iso(last["created"]) if last else "",
        "new_devices_24h": one(
            "SELECT COUNT(*) FROM devices WHERE first_seen >= ? AND source != 'legacy'", now - 86400
        ),
        "ai_cost_today": round(ai.spent(con, ai.start_of(now, False)), 4),
        "ai_cost_month": round(ai.spent(con, ai.start_of(now, True)), 4),
        "heartbeat": datetime.fromtimestamp(now).astimezone().isoformat(timespec="seconds"),
    }
    topic = "netmon/state"
    attrs = "{{ {'title': value_json.last_title, 'severity': value_json.last_severity, 'created': value_json.last_created} | tojson }}"  # noqa: E501
    sensors = {
        "open_incidents": {"name": "Відкриті інциденти", "state_class": "measurement", "icon": "mdi:shield-alert"},
        "top_severity": {"name": "Найвища серйозність", "icon": "mdi:alert-octagon"},
        "last_incident": {
            "name": "Останній інцидент",
            "icon": "mdi:alert",
            "json_attributes_topic": topic,
            "json_attributes_template": attrs,
        },
        "new_devices_24h": {"name": "Нові пристрої за 24 год", "icon": "mdi:devices"},
        "ai_cost_today": {"name": "AI сьогодні", "unit_of_measurement": "USD", "device_class": "monetary"},
        "ai_cost_month": {"name": "AI за місяць", "unit_of_measurement": "USD", "device_class": "monetary"},
        "heartbeat": {"name": "Heartbeat", "device_class": "timestamp", "expire_after": 900},
    }
    prefix = cfg["mqtt"]["discovery_prefix"]
    out = []
    for obj, extra in sensors.items():
        conf = {
            "unique_id": f"netmon_{obj}",
            "default_entity_id": f"sensor.netmon_{obj}",  # stable ids, not transliterated names
            "state_topic": topic,
            "value_template": f"{{{{ value_json.{obj} }}}}",
            "device": {"identifiers": ["netmon"], "name": "netmon", "manufacturer": "netmon"},
            **extra,
        }
        out.append((f"{prefix}/sensor/netmon/{obj}/config", json.dumps(conf, ensure_ascii=False), True))
    out.append((topic, json.dumps(state, ensure_ascii=False), True))
    return out
