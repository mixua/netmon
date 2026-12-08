"""AI investigation of one incident: read-only DB tools, per-investigation cap, second-model challenge."""

import json
import logging
import re
import time

from . import ai

log = logging.getLogger("netmon")
MAX_ROUNDS = 6
_RISK = re.compile(r"Ризик\s*(\d)\s*/\s*5")


def _rows(con, sql, *args):
    return [dict(r) for r in con.execute(sql, args)]


def _incident(con, now, id):
    inc = _rows(con, "SELECT * FROM incidents WHERE id = ?", str(id).upper())
    ev = _rows(
        con,
        "SELECT ts, source, kind, subject, data FROM events WHERE incident_id = ? ORDER BY ts DESC LIMIT 20",
        str(id).upper(),
    )
    return {"incident": inc, "events": ev}


def _device(con, now, mac_or_ip=None, **kw):
    q = str(mac_or_ip or next(iter(kw.values()), ""))
    return {
        "devices": _rows(con, "SELECT * FROM devices WHERE mac = ? OR ip = ?", q.upper(), q),
        "wifi": _rows(con, "SELECT * FROM wifi_clients WHERE mac = ? OR ip = ?", q.upper(), q),
        "arp": _rows(con, "SELECT * FROM arp_watch WHERE mac = ? OR ip = ?", q.upper(), q),
        "radio": _rows(con, "SELECT * FROM radio_macs WHERE mac = ?", q.upper()),
    }


def _recent(con, now, hours=24):
    since = now - min(max(int(hours), 1), 168) * 3600
    return _rows(
        con,
        "SELECT id, rule, severity, title, status, count, last_seen, ai_risk FROM incidents "
        "WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT 50",
        since,
    )


def _syslog(con, now, contains, limit=20):
    return _rows(
        con,
        "SELECT ts, data FROM events WHERE source = 'syslog' AND instr(lower(data), lower(?)) > 0 "
        "ORDER BY ts DESC LIMIT ?",
        str(contains),
        min(max(int(limit), 1), 50),
    )


# name -> (description, {param: type}, fn); all SELECT-only
TOOLS = {
    "get_incident": ("Incident row and its last 20 events.", {"id": "string"}, _incident),
    "recent_incidents": ("Recent incidents, hours <= 168.", {"hours": "integer"}, _recent),
    "device": ("Device, Wi-Fi client, ARP and PtP radio records by MAC or IP.", {"mac_or_ip": "string"}, _device),
    "ports": (
        "Known open ports of an IP.",
        {"ip": "string"},
        lambda con, now, ip: _rows(con, "SELECT port, first_seen, last_seen FROM ports WHERE ip = ?", ip),
    ),
    "radio_macs": (
        "MACs seen behind a PtP radio.",
        {"radio_ip": "string"},
        lambda con, now, radio_ip: _rows(con, "SELECT * FROM radio_macs WHERE radio = ?", radio_ip),
    ),
    "nvr_channels": ("NVR / camera identity and state.", {}, lambda con, now: _rows(con, "SELECT * FROM device_info")),
    "iot_destinations": (
        "External destinations seen from IoT.",
        {},
        lambda con, now: _rows(con, "SELECT * FROM iot_dests"),
    ),
    "syslog_lines": (
        "Syslog events containing a substring, limit <= 50.",
        {"contains": "string", "limit": "integer"},
        _syslog,
    ),
}
SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": n,
            "description": d,
            "parameters": {"type": "object", "properties": {k: {"type": t} for k, t in p.items()}},
        },
    }
    for n, (d, p, _) in TOOLS.items()
]


def run_tool(con, cfg: dict, name: str, args: dict, now: float) -> str:
    if name not in TOOLS:
        out = {"error": f"unknown tool {name}"}
    else:
        try:
            out = TOOLS[name][2](con, now, **args)
        except Exception as e:  # bad arguments from the model: tell it, don't crash
            out = {"error": f"{type(e).__name__}: {e}"}
    return ai.redact(cfg, json.dumps(out, ensure_ascii=False, default=str))[:4000]


def _parse(text: str) -> int | None:
    m = _RISK.search(text)
    return max(1, min(5, int(m.group(1)))) if m else None


def run(con, cfg: dict, inc_id: str, kind: str = "investigate", now=None, transport=None, notice=None) -> dict | None:
    """Investigate or challenge an incident and store the report; None when AI is off or fails at once."""
    if not ai.enabled(cfg):
        return None
    now = time.time() if now is None else now
    model = cfg["ai"]["models"][kind]
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    user = ai.redact(cfg, ai._context(con, cfg, inc))
    if kind == "challenge":
        prev = con.execute(
            "SELECT report FROM investigations WHERE incident_id = ? AND kind = 'investigate' ORDER BY id DESC",
            (inc_id,),
        ).fetchone()
        user += f"\n<investigation>{ai.redact(cfg, prev['report']) if prev else 'немає'}</investigation>"
    msgs = [{"role": "system", "content": ai.load_skill(kind)}, {"role": "user", "content": user}]
    cap, total, text = cfg["ai"]["budget"]["investigation"], 0.0, ""
    try:
        for rnd in range(MAX_ROUNDS + 1):
            ai.check_budget(con, cfg, now)
            final = kind == "challenge" or rnd == MAX_ROUNDS or total >= cap
            if final and rnd:
                msgs.append({"role": "user", "content": "Ліміт вичерпано. Дай остаточну відповідь без інструментів."})
            msg, cost = ai.chat_tools(cfg, model, msgs, None if final else SCHEMAS, 1200, transport)
            ai.record_usage(con, kind, inc_id, model, cost, now)
            total += cost
            calls = None if final else msg.get("tool_calls")
            if not calls:
                text = msg.get("content") or ""
                break
            msgs.append(msg)
            for c in calls:
                try:
                    args = json.loads(c["function"].get("arguments") or "{}")
                except ValueError:
                    args = {}
                out = run_tool(con, cfg, c["function"]["name"], args if isinstance(args, dict) else {}, now)
                msgs.append({"role": "tool", "tool_call_id": c["id"], "content": out})
        if total >= cap:
            text += "\n(Звіт обмежено лімітом вартості розслідування.)"
    except ai.AIError as e:
        log.warning("ai %s %s stopped: %s", kind, inc_id, e)
        if e.notice and notice:
            notice(e.notice)
        if not total:
            return None
        text = "(Розслідування перервано, звіт неповний.)"
    risk = _parse(text)
    con.execute(
        "INSERT INTO investigations (incident_id, ts, kind, model, report, risk, cost) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (inc_id, int(now), kind, model, text, risk, total),
    )
    return {"report": text, "risk": risk, "cost": total}
