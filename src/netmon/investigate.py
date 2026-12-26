"""AI investigation of one incident: read-only DB tools, per-investigation cap, second-model challenge."""

import json
import logging
import re
import statistics
import time
from concurrent.futures import ThreadPoolExecutor, wait

from . import ai, config, pipeline, profile
from .collectors import archer, cudy, mikrotik, probe

log = logging.getLogger("netmon")
MAX_ROUNDS = 6
last_error: str | None = None  # why the latest run() returned None
_RISK = re.compile(r"Ризик\s*(\d)\s*/\s*5")


def _iso(ts, fmt="%Y-%m-%d %H:%M"):
    return time.strftime(fmt, time.localtime(ts)) if isinstance(ts, int | float) and ts else ts or None


def _rows(con, sql, *args):
    """Rows as dicts; ts / created / *_seen columns become ISO local time."""
    return [
        {k: _iso(v) if k in ("ts", "created") or k.endswith("_seen") else v for k, v in dict(r).items()}
        for r in con.execute(sql, args)
    ]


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


_OUTAGE_RULES = ("availability", "device_gone", "camera_disconnected")


def _wifi_history(con, now, mac_or_ip=None, **kw):
    q = str(mac_or_ip or next(iter(kw.values()), ""))
    rows = _rows(
        con,
        "SELECT ap, band, name, first_seen, last_seen FROM wifi_clients WHERE mac = ? OR ip = ? ORDER BY last_seen",
        q.upper(),
        q,
    )
    return rows


def _ap_health(con, now, journal_ap=None, **kw):
    """Per AP+band (+ band "all" = whole AP): clients within 10 min of the last poll vs the 24 h before; only "all" has
    silent = the whole AP went quiet.

    Poll time is global (all APs are polled together), the journal AP has its own; a poll >= 2 h old is `stale`."""
    last = dict(con.execute("SELECT ap, MAX(last_seen) FROM wifi_clients GROUP BY ap").fetchall())
    glob = max(last.values(), default=0)
    out: dict = {}
    for r in con.execute("SELECT ap, band, mac, last_seen FROM wifi_clients WHERE last_seen >= ?", (now - 2 * 86400,)):
        p = last[r["ap"]] if r["ap"] == journal_ap else glob
        for band in (r["band"], "all") if r["band"] != "wired" else (r["band"],):  # "all" = the whole AP
            h = out.setdefault((r["ap"], band), {"p": p, "recent": set(), "previous": set()})
            if r["last_seen"] >= p - 600:
                h["recent"].add(r["mac"])
            elif r["last_seen"] >= p - 86400:
                h["previous"].add(r["mac"])
    res = []
    for (ap, band), h in sorted(out.items()):
        rec, prev, stale = len(h["recent"]), len(h["previous"]), now - h["p"] >= 7200
        res.append(
            {"ap": ap, "band": band, "recent": rec, "previous": prev, "polled_at": _iso(h["p"], "%Y-%m-%dT%H:%M")}
            | ({"stale": True, "age": _dur(now - h["p"])} if stale else {})
            | ({"silent": rec == 0 and prev >= 3 and not stale} if band == "all" else {})
        )
    return res


def _outages(con, now, minutes=30, id=None, **kw):
    """Other availability incidents within +-minutes of the incident `id` (or of now)."""
    m = min(max(int(minutes), 1), 720) * 60
    c = con.execute("SELECT created FROM incidents WHERE id = ?", (str(id).upper(),)).fetchone() if id else None
    t = c[0] if c else now
    marks = ",".join("?" * len(_OUTAGE_RULES))
    return _rows(
        con,
        f"SELECT id, rule, title, count, created, last_seen FROM incidents WHERE rule IN ({marks}) AND id != ?"
        " AND ((created BETWEEN ? AND ?) OR (last_seen BETWEEN ? AND ?)) ORDER BY created LIMIT 20",
        *_OUTAGE_RULES,
        str(id).upper() if id else "",
        t - m,
        t + m,
        t - m,
        t + m,
    )


def _dur(s):
    s = int(s)
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s"


def _sessions(rows):
    """[(disconnect row, seconds)] for each DISCONNECTED that follows a CONNECTED of the same client and AP."""
    start, out = {}, []
    for r in rows:
        k = (r["ap"], r["mac"])
        if r["event"] == "CONNECTED":
            start[k] = r["ts"]
        elif (t := start.pop(k, None)) is not None:
            out.append((r, r["ts"] - t))
    return out


def _macs(con, q):
    return [
        r[0]
        for r in con.execute(
            "SELECT mac FROM wifi_clients WHERE mac = ? OR ip = ?"
            " UNION SELECT mac FROM devices WHERE mac = ? OR ip = ?",
            (q.upper(), q, q.upper(), q),
        )
    ]


def _wifi_near(con, now, q, times):
    """Events within +-60 min of drop/recovery `times` (with session lengths) and a 24 h background summary."""
    macs = _macs(con, q)
    marks = ",".join("?" * len(macs))
    rows = [
        dict(r)
        for r in con.execute(
            f"SELECT ts, ap, mac, event FROM wifi_events WHERE mac IN ({marks}) AND ts >= ? ORDER BY ts",
            (*macs, int(min([now - 86400, *times]) - 86400)),
        )
    ]
    took = {id(r): d for r, d in _sessions(rows)}
    near = [r for r in rows if any(abs(r["ts"] - t) <= 3600 for t in times)]
    per_ap: dict = {}
    for r, d in _sessions([r for r in rows if r["ts"] >= now - 86400]):
        per_ap.setdefault(r["ap"], []).append(d)
    closest = min((r["ts"] for r, _ in _sessions(rows) if r["ts"] >= now - 86400 and times), default=None,
                  key=lambda t: min(abs(t - x) for x in times))  # fmt: skip
    summary = "; ".join(f"{len(d)} сесій на AP {ap}, медіана {_dur(statistics.median(d))}" for ap, d in per_ap.items())
    near_s = f"; найближча до обривів сесія: {_iso(closest, '%H:%M')}" if closest else ""
    out = {
        "wifi_near": [
            {"ts": _iso(r["ts"], "%Y-%m-%d %H:%M:%S"), "ap": r["ap"], "event": r["event"]}
            | ({"session": _dur(took[id(r)])} if id(r) in took else {})
            for r in near
        ],
        "wifi_summary_24h": "фон за 24 год: " + (summary or "сесій немає") + near_s,
    }
    if not near:
        out["wifi_near_note"] = "у ±60 хв навколо обривів подій Wi-Fi немає"
    return out


def _timeline(con, inc, now):
    """Precomputed incident timeline (same text as the Telegram 'Обриви:' line) and the times of its state changes."""
    if inc["rule"] != "availability":
        return {
            "timeline": f"перша поява {_iso(inc['created'])}, остання {_iso(inc['last_seen'])}, подій {inc['count']}"
        }, [inc["created"], inc["last_seen"]]
    steps, down = pipeline._steps(
        con.execute("SELECT ts, kind FROM events WHERE incident_id = ? ORDER BY id", (inc["id"],)).fetchall()
    )
    return {"timeline": pipeline._timeline(steps), "drops": inc["count"], "down_now": down}, [t for t, _ in steps]


def _wifi_events(con, now, mac_or_ip=None, hours=24, **kw):
    """Last 30 association events of a client (session length on disconnects) and a per-AP summary of `hours`."""
    q = str(mac_or_ip or next(iter(kw.values()), ""))
    hours = min(max(int(hours), 1), 168)
    macs = _macs(con, q)
    marks = ",".join("?" * len(macs))
    sql = f"SELECT ts, ap, mac, event FROM wifi_events WHERE mac IN ({marks}) AND ts >= ? ORDER BY ts"
    rows = [dict(r) for r in con.execute(sql, (*macs, int(now - hours * 3600)))]
    last = [dict(r) for r in con.execute(sql + " DESC LIMIT 30", (*macs, 0))][::-1]
    took = {id(r): d for r, d in _sessions(last)}
    per_ap: dict = {}
    for r, d in _sessions(rows):
        per_ap.setdefault(r["ap"], []).append(d)
    return {
        "wifi_events": [
            {"ts": _iso(r["ts"], "%Y-%m-%d %H:%M:%S"), "ap": r["ap"], "event": r["event"]}
            | ({"session": _dur(took[id(r)])} if id(r) in took else {})
            for r in last
        ],
        "wifi_summary": "; ".join(
            f"{len(d)} sessions on AP {ap} in {hours}h, median {_dur(statistics.median(d))}" for ap, d in per_ap.items()
        ),
    }


def _who(con, inc):
    """(mac, ip, devices) of the incident subject."""
    subject = inc["key"].split(":", 1)[1]
    mac, ip = ai._MAC_ANY.search(subject), ai._IP.search(subject)
    mac, ip = (mac.group(0).upper() if mac else None), (ip.group(0) if ip else None)  # None never matches in SQL
    devices = _rows(
        con, "SELECT mac, ip, name, first_seen, last_seen, source FROM devices WHERE mac = ? OR ip = ?", mac, ip
    )
    return mac or next((d["mac"] for d in devices), None), ip or next((d["ip"] for d in devices), None), devices


def _ap_now(cfg, ap, mac):
    """One AP asked live: is the client connected, its band, the AP client count and uptime."""
    info: dict = {}
    if ap in cfg["archer"]["hosts"]:
        clients = archer.collect(cfg, hosts=[ap]).get(ap)
    else:
        clients = cudy.collect(cfg, hosts=[ap], info=info).get(ap)
    if clients is None:
        raise ConnectionError("no data")
    me = next((c for c in clients if c["mac"] == mac), None)
    out = {"connected": bool(me), "band": me and me["band"], "clients": sum(c["band"] != "wired" for c in clients)}
    if info.get(ap, {}).get("uptime_s") is not None:
        out["uptime"] = _dur(info[ap]["uptime_s"])
    return out


def _reach(ip, ports):
    ping = probe.ping(ip)
    open_ = [p for p in ports if probe.tcp(ip, p)]
    return {"up": bool(ping or open_), "ping": ping, "ports_open": open_}


def live(con, cfg: dict, inc, budget_s: float = 15, now: float | None = None) -> dict:
    """Current state of the incident subject (ping/TCP, routers, APs), checks run concurrently under one deadline."""
    now = time.time() if now is None else now
    mac, ip, _ = _who(con, inc)
    mt, checks = cfg["mikrotik"], {}
    if ip and config.zone_of(cfg, ip) != "internet":  # never probe a stranger
        ports = [
            r[0] for r in con.execute("SELECT port FROM ports WHERE ip = ? ORDER BY last_seen DESC LIMIT 3", (ip,))
        ]
        checks["reach"] = lambda: _reach(ip, ports)
    for r in mt["routers"] if mac or ip else []:
        checks[f"router {r}"] = lambda r=r: mikrotik.host(r, mt["user"], mt["key"], mac, ip)
    aps = (
        []
        if not mac
        else [
            r[0]
            for r in con.execute(
                "SELECT ap FROM wifi_clients WHERE mac = ? AND last_seen >= ?", (mac, int(now - 86400))
            )
            if r[0] in cfg["archer"]["hosts"] + cfg["cudy"]["hosts"]
        ]
    )
    for ap in aps:
        checks[f"ap {ap}"] = lambda ap=ap: _ap_now(cfg, ap, mac)
    ex = ThreadPoolExecutor(max_workers=len(checks) or 1)
    futs = {n: ex.submit(f) for n, f in checks.items()}
    wait(futs.values(), timeout=budget_s)
    ex.shutdown(wait=False, cancel_futures=True)  # a hung check is abandoned, not joined
    out = {}
    for n, f in futs.items():
        try:
            out[n] = f.result(timeout=0)
        except Exception as e:  # incl. TimeoutError for a check still running
            out[n] = {"error": type(e).__name__}
    return {"checked_at": _iso(now, "%Y-%m-%d %H:%M:%S"), "checks": out}


def _block(con, now: float, inc) -> dict:
    """Router block/log rule state for the router that logged the incident (syslog source = router IP)."""
    r = con.execute("SELECT data FROM events WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (inc["id"],)).fetchone()
    router = json.loads(r["data"] or "{}").get("router") if r else None
    if not router:  # events from before routers were recorded: the only router with a block rule logged it
        fws = [x["ip"][3:] for x in con.execute("SELECT ip, info FROM device_info WHERE ip LIKE 'fw:%'")
               if json.loads(x["info"]).get("block", {}).get("present")]  # fmt: skip
        router = fws[0] if len(fws) == 1 else None
    row = con.execute("SELECT info FROM device_info WHERE ip = ?", (f"fw:{router}",)).fetchone()
    st = json.loads(row["info"]) if row else None
    if not st or now - st.get("ts", 0) >= 7200:
        return {"router": router, "verdict": "невідомо"}
    b, lg = st["block"], st["log"]
    ok = b["present"] and b["enabled"]
    return {
        "router": router, "block_present": b["present"], "enabled": b["enabled"], "block_packets": b["packets"],
        "log_packets": lg["packets"], "checked_at": _iso(st["ts"]),
        "verdict": "заблоковано" if ok else "НЕ заблоковано",
    }  # fmt: skip


def evidence(con, cfg: dict, inc, now: float | None = None, live: dict | None = None) -> dict:
    """Facts gathered without the model, capped at ~6000 chars of redacted JSON (oldest rows trimmed first)."""
    now = time.time() if now is None else now
    mac, ip, devices = _who(con, inc)
    events = _rows(
        con, "SELECT ts, source, kind, data FROM events WHERE incident_id = ? ORDER BY ts DESC LIMIT 50", inc["id"]
    )[::-1]
    nvr = []
    for r in con.execute("SELECT ip, info FROM device_info"):
        info = json.loads(r["info"])
        if ip and info.get("address") == ip:
            nvr.append({"key": r["ip"], **info})
    tl, times = _timeline(con, inc, now)
    pmac, pip = profile.subject(inc)
    dst = profile.dst_of(con, inc)
    ev = {
        **tl,
        **({"profile": profile.describe(con, cfg, pip, pmac)} if pmac or pip else {}),
        **({"profile_dst": profile.describe_dst(con, cfg, dst)} if dst else {}),
        **({"block": _block(con, now, inc)} if inc["rule"] == "public_to_home" else {}),
        "incident": {k: inc[k] for k in ("id", "rule", "title", "count", "status")} | {"created": _iso(inc["created"])},
        "events": events,
        "devices": devices,
        "wifi_history": _wifi_history(con, now, mac or ip or "-"),
        "radio_macs": _rows(con, "SELECT radio, mac, port, first_seen, last_seen FROM radio_macs WHERE mac = ?", mac),
        "ap_health": _ap_health(con, now, cfg["ap_journal"]["ap"]),
        **_wifi_near(con, now, mac or ip or "-", times),
        "outages_around": _outages(con, now, 30, inc["id"]),
        "nvr_channels": nvr,
        "ports": [r["port"] for r in _rows(con, "SELECT port FROM ports WHERE ip = ?", ip)],
    }
    if live:
        ev["live"] = live
    while len(ai.redact(cfg, json.dumps(ev, ensure_ascii=False, default=str))) > 6000:
        trim = next(
            (k for k in ("events", "wifi_near", "wifi_history", "outages_around", "ap_health") if len(ev[k]) > 1),
            None,
        )
        if not trim:
            if not ev.get("live", {}).get("checks"):
                break
            ev["live"]["checks"].popitem()  # live goes last
            continue
        ev[trim].pop(0)
    return ev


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
    "wifi_history": (
        "Every AP/band a client was associated with, with first/last seen, by MAC or IP.",
        {"mac_or_ip": "string"},
        _wifi_history,
    ),
    "wifi_events": (
        "Wi-Fi connect/disconnect events of a client (last 30, session lengths) and per-AP summary, hours <= 168.",
        {"mac_or_ip": "string", "hours": "integer"},
        _wifi_events,
    ),
    "ap_health": (
        "Per AP and band (all = whole AP): clients now vs previous 24 h; silent (all only) = AP quiet; stale.",
        {},
        _ap_health,
    ),
    "outages_around": (
        "Other availability incidents within +-minutes (default 30) of incident id, or of now.",
        {"minutes": "integer", "id": "string"},
        _outages,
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
            if name == "ap_health":
                args = {"journal_ap": cfg["ap_journal"]["ap"], **args}
            out = TOOLS[name][2](con, now, **args)
        except Exception as e:  # bad arguments from the model: tell it, don't crash
            out = {"error": f"{type(e).__name__}: {e}"}
    return ai.redact(cfg, json.dumps(out, ensure_ascii=False, default=str))[:4000]


def _parse(text: str) -> int | None:
    m = _RISK.search(text)
    return max(1, min(5, int(m.group(1)))) if m else None


def run(con, cfg: dict, inc_id: str, kind: str = "investigate", now=None, transport=None, notice=None) -> dict | None:
    """Investigate or challenge an incident and store the report; None when AI is off or fails at once."""
    global last_error
    if not ai.enabled(cfg):
        last_error = "вимкнено"
        return None
    now = time.time() if now is None else now
    deep = kind == "deep"  # same skill and evidence as investigate, stronger model and its own cap
    model = cfg["ai"]["models"][kind]
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    try:
        pipeline.ingest_ap_events(con, cfg, now)  # fresh host-AP journal
    except Exception:
        log.warning("ap journal ingest failed before investigation", exc_info=True)
    lv = live(con, cfg, inc) if kind in ("investigate", "deep") else None
    ev = json.dumps(evidence(con, cfg, inc, now, lv), ensure_ascii=False, default=str)
    user = ai.redact(cfg, f"{ai._context(con, cfg, inc)}\n<evidence>{ev}</evidence>")
    if kind == "challenge":
        prev = con.execute(
            "SELECT report FROM investigations WHERE incident_id = ? AND kind = 'investigate' ORDER BY id DESC",
            (inc_id,),
        ).fetchone()
        user += f"\n<investigation>{ai.redact(cfg, prev['report']) if prev else 'немає'}</investigation>"
    msgs = [
        {"role": "system", "content": ai.load_skill("investigate" if deep else kind)},
        {"role": "user", "content": user},
    ]
    cap = cfg["ai"]["budget"]["deep" if deep else "investigation"]
    fb = cfg["ai"]["models"].get("fallback")
    models = [model, *([fb] if fb and fb != model else [])]
    base = msgs
    for model in models:
        msgs, total, text = list(base), 0.0, ""
        try:
            for rnd in range(MAX_ROUNDS + 1):
                ai.check_budget(con, cfg, now)
                final = kind == "challenge" or rnd == MAX_ROUNDS or total >= cap
                if final and rnd:
                    msgs.append(
                        {"role": "user", "content": "Ліміт вичерпано. Дай остаточну відповідь без інструментів."}
                    )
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
            break
        except ai.AIError as e:
            log.warning("ai %s %s stopped (%s): %s", kind, inc_id, model, e)
            if e.notice and notice:
                notice(e.notice)
            if total:
                text = "(Розслідування перервано, звіт неповний.)"
                break
            budget = str(e) == "budget"
            if budget or model == models[-1]:  # nothing spent: only a model switch can help
                last_error = "бюджет" if budget else str(e)
                return None
    last_error = None
    risk = _parse(text)
    con.execute(
        "INSERT INTO investigations (incident_id, ts, kind, model, report, risk, cost) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (inc_id, int(now), kind, model, text, risk, total),
    )
    return {"report": text, "risk": risk, "cost": total}
