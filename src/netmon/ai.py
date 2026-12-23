"""AI layer: OpenRouter client, budget guard, pseudonymisation, incident triage. Never required by the core."""

import contextlib
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path

import httpx

from . import config, directory

log = logging.getLogger("netmon")
API = "https://openrouter.ai/api/v1/chat/completions"
_MAC_ANY = re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
SKILLS = Path(os.environ.get("NETMON_SKILLS") or Path(__file__).parents[2] / "skills")


class AIError(Exception):
    """Any AI failure; the core carries on without AI. `notice` is a one-off budget message for the caller."""

    notice: str | None = None


def enabled(cfg: dict) -> bool:
    return bool(cfg["ai"]["enabled"] and os.environ.get("NETMON_OPENROUTER_KEY"))


_TRANSIENT = {408, 409, 425, 429, 500, 502, 503, 504, *range(520, 530)}
_ATTEMPTS = 3


def _http_error(r: httpx.Response) -> str:
    try:
        msg = str(r.json()["error"]["message"])[:150]  # provider text only: no URL, headers or key
    except (ValueError, KeyError, TypeError):
        msg = ""
    return f"HTTP {r.status_code}: {msg}" if msg else f"HTTP {r.status_code}"


def _post(c: httpx.Client, cfg: dict, body: dict, hdr: dict) -> httpx.Response:
    """POST with retries on transient failures; raises AIError with a secret-free reason."""
    for attempt in range(1, _ATTEMPTS + 1):
        wait = cfg["ai"].get("retry_delay", 2.0) * attempt
        try:
            r = c.post(API, json=body, headers=hdr)
            if r.status_code == 400 and "reasoning is mandatory" in r.text.lower():  # some models can't turn it off
                body.update(reasoning={"effort": "low", "exclude": True}, max_tokens=body["max_tokens"] + 3000)
                r = c.post(API, json=body, headers=hdr)
        except httpx.TransportError as e:
            err = type(e).__name__
        else:
            if r.is_success:
                return r
            err = _http_error(r)
            if r.status_code not in _TRANSIENT:
                raise AIError(err)
            with contextlib.suppress(KeyError, ValueError):
                wait = min(float(r.headers["retry-after"]), 10)
        if attempt == _ATTEMPTS:
            raise AIError(err)
        time.sleep(wait)


def chat_tools(cfg: dict, model: str, messages: list, tools: list | None, max_tokens: int = 1500, transport=None):
    """One OpenAI-style completion; returns (assistant message dict, cost)."""
    key = os.environ.get("NETMON_OPENROUTER_KEY")
    if not key:
        raise AIError("no key")
    body = {
        "model": model,
        "messages": messages,
        "temperature": 0,
        "max_tokens": max_tokens,
        "reasoning": {"enabled": False},  # thinking ate the whole token budget, answers came back empty
        "provider": {"zdr": True, "data_collection": "deny"},
        "usage": {"include": True},
    }
    if tools:
        body["tools"] = tools
    try:
        with httpx.Client(transport=transport, timeout=cfg["ai"]["timeout"]) as c:
            resp = _post(c, cfg, body, {"Authorization": f"Bearer {key}", "X-Title": "netmon"}).json()
        msg = resp["choices"][0]["message"]
        cost = (resp.get("usage") or {}).get("cost")
        cost = float(cost) if cost is not None else float(cfg["ai"]["budget"]["investigation"])  # unknown: pessimistic
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as e:
        raise AIError(f"request failed: {type(e).__name__}") from None  # no URL/body: keep secrets out of logs
    return msg, cost


def chat(cfg: dict, model: str, system: str, user: str, max_tokens: int = 1500, transport=None) -> tuple[str, float]:
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    msg, cost = chat_tools(cfg, model, msgs, None, max_tokens, transport)
    return msg.get("content") or "", cost


def start_of(now: float, month: bool) -> float:
    t = time.localtime(now)
    return time.mktime((t.tm_year, t.tm_mon, 1 if month else t.tm_mday, 0, 0, 0, 0, 0, -1))


def spent(con, since_ts: float) -> float:
    return con.execute("SELECT COALESCE(SUM(cost), 0) FROM ai_usage WHERE ts >= ?", (since_ts,)).fetchone()[0]


def _left(con, cfg: dict, now: float) -> tuple[float, float]:
    b = cfg["ai"]["budget"]
    return b["month"] - spent(con, start_of(now, True)), b["day"] - spent(con, start_of(now, False))


def budget_left(con, cfg: dict, now: float) -> float:
    return min(_left(con, cfg, now))


def record_usage(con, purpose: str, incident_id: str | None, model: str, cost: float, now: float) -> None:
    con.execute(
        "INSERT INTO ai_usage (ts, purpose, incident_id, model, cost) VALUES (?, ?, ?, ?, ?)",
        (int(now), purpose, incident_id, model, cost),
    )


def check_budget(con, cfg: dict, now: float) -> None:
    month, day = _left(con, cfg, now)
    if min(month, day) > 0:
        return
    e = AIError("budget")
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    row = con.execute("SELECT value FROM ai_state WHERE key = 'budget_notice'").fetchone()
    if not row or row["value"] != today:  # one notice per day
        con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES ('budget_notice', ?)", (today,))
        until, limit = (
            ("кінця дня", cfg["ai"]["budget"]["day"]) if day <= 0 else ("кінця місяця", cfg["ai"]["budget"]["month"])
        )
        e.notice = f"AI вимкнено до {until}: вичерпано бюджет ${limit:g}. Працює лише детермінований режим."
    raise e


_NB, _DEV = "сусід-", "пристрій-"


def _secret_map(cfg: dict) -> dict[str, tuple[str, str]]:
    """lower name -> (name, prefix): "сусід-" for neighbours and ai.redact, "пристрій-" for other directory names."""
    out: dict = {}
    for e in directory.load(cfg):
        pre = _NB if e["ip"] and config.zone_of(cfg, e["ip"]) == "neighbors" else _DEV
        for k in ("name", "address"):
            v = str(e.get(k) or "").strip()
            if len(v) >= 3 and out.get(v.lower(), (0, 0))[1] != _NB:
                out[v.lower()] = (v, pre)
    out.update({n.lower(): (n, _NB) for n in cfg["ai"]["redact"]})
    return out


def _secret_names(cfg: dict) -> list[str]:
    return sorted(n for n, _ in _secret_map(cfg).values())


def pseudonym(name: str, prefix: str = _NB) -> str:
    # stable across directory changes, so stored AI text can be mapped back later
    return prefix + hashlib.sha256(name.lower().encode()).hexdigest()[:6]


def unredact(cfg: dict, text: str) -> str:
    """Pseudonyms back to real names, for the owner's own chat only (never for model input)."""
    back = {pseudonym(n, p): n for n, p in _secret_map(cfg).values()}
    return re.sub(r"(?:сусід|пристрій)-[0-9a-f]{6}\b", lambda m: back.get(m.group(0), m.group(0)), text)


def redact(cfg: dict, text: str, macs: bool = True) -> str:
    by = _secret_map(cfg)
    if by:  # one pass, longest first: a short name can't hit inside an inserted pseudonym
        rx = re.compile("|".join(map(re.escape, sorted((n for n, _ in by.values()), key=len, reverse=True))), re.I)
        text = rx.sub(lambda m: pseudonym(*by[m.group(0).lower()]), text)
    return _MAC_ANY.sub(lambda m: m.group(0)[:8] + ":xx:xx:xx", text) if macs else text


def load_skill(name: str) -> str:
    text = (SKILLS / name / "SKILL.md").read_text()
    return text.split("---", 2)[2].strip() if text.startswith("---") else text


def _json(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.S)
    try:
        d = json.loads(m.group(0) if m else text)
        return {"risk": max(1, min(5, int(d["risk"]))), "summary": str(d["summary"]), "next_step": str(d["next_step"])}
    except (ValueError, KeyError, TypeError):
        raise AIError("unparsable reply") from None


def _context(con, cfg: dict, inc) -> str:
    events = [
        r["data"]
        for r in con.execute("SELECT data FROM events WHERE incident_id = ? ORDER BY ts DESC LIMIT 5", (inc["id"],))
    ]
    subject = inc["key"].split(":", 1)[1]
    mac, ip = _MAC_ANY.search(subject), _IP.search(subject)
    dev = None
    if mac or ip:
        dev = con.execute(
            "SELECT mac, ip, name, first_seen, last_seen, source FROM devices WHERE mac = ? OR ip = ?",
            (mac.group(0).upper() if mac else "", ip.group(0) if ip else ""),
        ).fetchone()
    ip = ip.group(0) if ip else (dev["ip"] if dev else None)
    zone = config.zone_of(cfg, ip) if ip else "unknown"
    inc_d = {k: inc[k] for k in ("rule", "severity", "title", "count")}
    from . import profile  # lazy: profile imports pipeline, which imports this module

    pm, pi = profile.subject(inc)
    prof = profile.describe(con, cfg, pi, pm) if pm or pi else None
    notes = json.dumps(cfg["ai"].get("notes", []), ensure_ascii=False)
    return (
        f"<owner_notes>{notes}</owner_notes>\n"
        f"<incident>{json.dumps(inc_d, ensure_ascii=False)}</incident>\n<events>{events}</events>\n"
        f"<device zone={zone}>{json.dumps(dict(dev) if dev else None, ensure_ascii=False)}</device>\n"
        f"<profile>{json.dumps(prof, ensure_ascii=False)}</profile>"
    )


def triage(con, cfg: dict, inc_id: str, now: float | None = None, transport=None, notice=None) -> dict | None:
    """Rate an incident and store it; None on any failure. `notice(text)` gets the one-off budget message."""
    if not enabled(cfg):
        return None
    now = time.time() if now is None else now
    model = cfg["ai"]["models"]["triage"]
    try:
        check_budget(con, cfg, now)
        inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        text, cost = chat(cfg, model, load_skill("triage"), redact(cfg, _context(con, cfg, inc)), 800, transport)
        record_usage(con, "triage", inc_id, model, cost, now)  # paid even if the reply is garbage
        out = _json(text)
    except AIError as e:
        log.warning("ai triage %s skipped: %s", inc_id, e)
        if e.notice and notice:
            notice(e.notice)
        return None
    con.execute(
        "UPDATE incidents SET ai_risk = ?, ai_summary = ?, ai_next = ?, ai_cost = ? WHERE id = ?",
        (out["risk"], out["summary"], out["next_step"], cost, inc_id),
    )
    return {**out, "cost": cost}
