"""Read-only MCP server (stdio JSON-RPC 2.0, one message per line). stdout is the protocol: log to stderr only."""

import json
import logging
import sqlite3
import sys
import time

from . import ai, directory

log = logging.getLogger("netmon")
TS = ("ts", "created", "last_seen", "first_seen")


def _t(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _rows(cur) -> list[dict]:
    out = []
    for r in cur:
        d = dict(r)
        d.update({f"{k}_local": _t(d[k]) for k in TS if isinstance(d.get(k), int)})
        out.append(d)
    return out


def _schema(props: dict, required=()) -> dict:
    return {"type": "object", "properties": props, "required": list(required)}


TOOLS = [
    {
        "name": "list_incidents",
        "description": "List netmon incidents, newest first.",
        "inputSchema": _schema(
            {
                "status": {"type": "string", "enum": ["open", "all"], "default": "open"},
                "limit": {"type": "integer", "default": 50, "maximum": 500},
                "since_hours": {"type": "integer", "description": "only incidents seen in the last N hours"},
            }
        ),
    },
    {
        "name": "show_incident",
        "description": "One incident with its newest 50 events and investigations.",
        "inputSchema": _schema({"id": {"type": "string", "description": "e.g. NS-1205-003"}}, ["id"]),
    },
    {
        "name": "list_devices",
        "description": "Known devices with the latest Wi-Fi AP/band.",
        "inputSchema": _schema(
            {
                "query": {"type": "string", "description": "substring of MAC, IP or name"},
                "limit": {"type": "integer", "default": 200},
            }
        ),
    },
    {"name": "ai_usage", "description": "AI spend today/month, budget and recent calls.", "inputSchema": _schema({})},
]


def call(con, cfg: dict, name: str, a: dict, now: float | None = None):
    now = time.time() if now is None else now
    if name == "list_incidents":
        q, p = "SELECT * FROM incidents WHERE 1", []
        if a.get("status", "open") == "open":
            q += " AND status = 'open'"
        if a.get("since_hours") is not None:
            q, p = q + " AND last_seen >= ?", [now - int(a["since_hours"]) * 3600]
        limit = max(1, min(int(a.get("limit", 50)), 500))
        return _rows(con.execute(q + " ORDER BY created DESC LIMIT ?", (*p, limit)))
    if name == "show_incident":
        i = str(a.get("id", "")).upper()
        inc = con.execute("SELECT * FROM incidents WHERE id = ?", (i,)).fetchone()
        if not inc:
            raise ValueError(f"no incident {i}")
        return {
            "incident": _rows([inc])[0],
            "events": _rows(con.execute("SELECT * FROM events WHERE incident_id = ? ORDER BY ts DESC LIMIT 50", (i,))),
            "investigations": _rows(
                con.execute("SELECT * FROM investigations WHERE incident_id = ? ORDER BY id", (i,))
            ),
        }
    if name == "list_devices":
        like = f"%{a.get('query', '')}%"
        wifi = {
            r["mac"]: f"{r['ap']}/{r['band']}" for r in con.execute("SELECT * FROM wifi_clients ORDER BY last_seen")
        }
        rows = con.execute(
            "SELECT * FROM devices WHERE mac LIKE ? OR ip LIKE ? OR name LIKE ? ORDER BY last_seen DESC LIMIT ?",
            (like, like, like, max(1, min(int(a.get("limit", 200)), 1000))),
        )
        out = []
        for d in _rows(rows):
            d["wifi"] = wifi.get(d["mac"])
            if sub := directory.by_mac(cfg, d["mac"]) or directory.by_ip(cfg, d["ip"]):
                d["subscriber"] = directory.label(sub)
            out.append(d)
        return out
    if name == "ai_usage":
        b = cfg["ai"]["budget"]
        return {
            "today": ai.spent(con, ai.start_of(now, False)),
            "month": ai.spent(con, ai.start_of(now, True)),
            "budget": b,
            "left": max(ai.budget_left(con, cfg, now), 0),
            "recent": _rows(con.execute("SELECT * FROM ai_usage ORDER BY id DESC LIMIT 20")),
        }
    raise ValueError(f"unknown tool {name}")


def handle(con, cfg: dict, msg: dict) -> dict | None:
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:  # notification: never answered
        return None
    ok = lambda r: {"jsonrpc": "2.0", "id": mid, "result": r}  # noqa: E731
    if method == "initialize":
        v = (msg.get("params") or {}).get("protocolVersion") or "2024-11-05"
        return ok(
            {"protocolVersion": v, "capabilities": {"tools": {}}, "serverInfo": {"name": "netmon", "version": "1"}}
        )
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        p = msg.get("params") or {}
        try:
            text = json.dumps(call(con, cfg, p.get("name"), p.get("arguments") or {}), ensure_ascii=False, default=str)
            return ok({"content": [{"type": "text", "text": text}]})
        except (ValueError, TypeError, sqlite3.Error) as e:
            return ok({"content": [{"type": "text", "text": f"error: {e}"}], "isError": True})
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def open_ro(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    return con


def run(cfg: dict) -> None:
    con = open_ro(cfg["db"])
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            out = handle(con, cfg, json.loads(line))
        except json.JSONDecodeError:
            out = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        except Exception:
            log.exception("mcp request failed")
            continue
        if out:
            sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
            sys.stdout.flush()
