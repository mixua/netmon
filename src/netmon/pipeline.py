"""Collectors -> events -> incidents -> notifications."""

import logging
import os
import re
import time

import httpx

from . import db
from .collectors import mikrotik, ports, syslog

log = logging.getLogger("netmon")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def notify(con, cfg: dict, inc_id: str) -> None:
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    text = f"{inc['id']} [{inc['severity']}] {inc['title']}"
    n = cfg["notify"]
    if n["mode"] == "telegram":
        token = os.environ.get("NETMON_TELEGRAM_TOKEN")
        try:
            httpx.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": n["telegram_chat_id"], "text": text},
                timeout=15,
            ).raise_for_status()
        except httpx.HTTPError as e:
            log.error("notify %s failed: %s", inc_id, type(e).__name__)  # no URL: it carries the token
            return
    log.warning("ALERT %s", text)
    con.execute("UPDATE incidents SET notified = 1 WHERE id = ?", (inc_id,))


def _raise(con, cfg, **kw) -> str:
    inc_id, new = db.record(con, **kw)
    if new:
        notify(con, cfg, inc_id)
    return inc_id


def update_devices(con, cfg: dict, devices: dict, now: float) -> list[str]:
    baseline = con.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
    raised = []
    for mac, (ip, name) in sorted(devices.items()):
        known = con.execute("SELECT 1 FROM devices WHERE mac = ?", (mac,)).fetchone()
        con.execute(
            "INSERT INTO devices (mac, ip, name, first_seen, last_seen, source) VALUES (?, ?, ?, ?, ?, 'mikrotik')"
            " ON CONFLICT (mac) DO UPDATE SET ip = excluded.ip, last_seen = excluded.last_seen,"
            " name = CASE WHEN excluded.name != excluded.ip THEN excluded.name ELSE devices.name END",
            (mac, ip, name, int(now), int(now)),
        )
        if not known and not baseline:
            raised.append(
                _raise(
                    con,
                    cfg,
                    source="mikrotik",
                    kind="new_device",
                    subject=mac,
                    data={"ip": ip, "name": name},
                    severity="medium",
                    title=f"Новий пристрій у мережі: {name} ({ip}) · MAC {mac}",
                    window=86400,
                    now=now,
                )
            )
    if baseline:
        log.info("device baseline established (%d)", len(devices))
    return raised


def update_ports(con, cfg: dict, found: set[tuple[str, int]], now: float) -> list[str]:
    known = {(r["ip"], r["port"]) for r in con.execute("SELECT ip, port FROM ports")}
    known_ips = {ip for ip, _ in known}
    con.executemany(
        "INSERT INTO ports (ip, port, first_seen, last_seen) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (ip, port) DO UPDATE SET last_seen = excluded.last_seen",
        [(ip, p, int(now), int(now)) for ip, p in found],
    )
    if not known:
        log.info("port baseline established (%d)", len(found))
        return []
    raised = []
    # new IPs are reported by MAC (new_device), only new ports on known IPs alert here
    for ip in sorted({ip for ip, _ in found - known if ip in known_ips}):
        new = sorted(p for i, p in found - known if i == ip)
        raised.append(
            _raise(
                con,
                cfg,
                source="nmap",
                kind="new_port",
                subject=ip,
                data={"ports": new},
                severity="medium",
                title=f"Новий порт на {db.name_of(con, ip, cfg['names'])}: {' '.join(map(str, new))}",
                window=6 * 3600,
                now=now,
            )
        )
    return raised


def collect_once(con, cfg: dict, now: float | None = None) -> list[str]:
    now = time.time() if now is None else now
    raised, static = [], set()
    if cfg["mikrotik"]["routers"]:
        devices, static, ok = mikrotik.collect(cfg)
        if ok and devices:
            raised += update_devices(con, cfg, devices, now)
        else:
            log.warning("no MAC data (routers unreachable?), skipped")
    found = ports.scan(cfg, static)
    if found is None:
        log.warning("no port scan data, skipped")
    else:
        raised += update_ports(con, cfg, found, now)
    log.info("collect done: %d incident(s) touched", len(raised))
    return raised


def handle_syslog(con, cfg: dict, src: str, msg: str, now: float | None = None) -> str | None:
    hit = syslog.match(msg, cfg["syslog"]["ignore"])
    if not hit:
        return None
    rule, sev, title = hit
    names = cfg["names"]
    detail = _IP.sub(lambda m: db.name_of(con, m.group(0), names), msg[-250:])
    return _raise(
        con,
        cfg,
        source="syslog",
        kind=rule,
        subject=src,
        data={"line": msg},
        severity=sev,
        title=f"{title}: роутер {db.name_of(con, src, names)} · {detail}",
        window=3600,
        now=now,
    )


def run_syslog(con, cfg: dict) -> None:
    sc = cfg["syslog"]
    stream = syslog.follow(sc["file"]) if sc["file"] else syslog.listen_udp(sc["listen"])
    log.info("syslog watcher on %s", sc["file"] or sc["listen"])
    for src, msg in stream:
        try:
            handle_syslog(con, cfg, src, msg)
        except Exception:
            log.exception("syslog line failed")
