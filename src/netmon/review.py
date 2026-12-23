"""Weekly AI review of incidents, devices and spend; sent to the owner. Suggests only, changes nothing."""

import json
import logging
import re
import time
from collections import Counter

from . import ai, investigate, pipeline, profile

log = logging.getLogger("netmon")


def _rows(con, q, *a) -> list[dict]:
    return [dict(r) for r in con.execute(q, a)]


_CLOSE = re.compile(r"^\W*CLOSE:(.*)$", re.M)
_ID = re.compile(r"NS-\d{4}-\d{3,}")


def _facts(con, cfg: dict, inc, now: float) -> dict:
    """What is known about one open incident, gathered without the model: who, what exactly, verdicts so far."""
    ev = Counter(r[0] for r in con.execute("SELECT data FROM events WHERE incident_id = ?", (inc["id"],)))
    rep = con.execute("SELECT report FROM investigations WHERE incident_id = ? ORDER BY id DESC", (inc["id"],))
    rep = rep.fetchone()
    day = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))  # noqa: E731
    out = {k: inc[k] for k in ("id", "rule", "severity", "count", "title", "ai_risk")}
    out["title"] = pipeline.display(cfg, inc["title"], con, inc)
    out |= {"created": day(inc["created"]), "last_seen": day(inc["last_seen"])}
    out |= {"device": profile.incident_line(con, cfg, inc), "events": [f"{n}x {d[:220]}" for d, n in ev.most_common(4)]}
    if inc["rule"] == "public_to_home":
        out["block"] = investigate._block(con, now, inc)["verdict"]
    if rep:
        out["investigation"] = rep["report"][:700]
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def context(con, cfg: dict, since: float, now: float) -> str:
    inc = _rows(
        con,
        "SELECT id, rule, severity, status, resolution, count, title, ai_risk FROM incidents "
        "WHERE last_seen >= ? AND status != 'open' ORDER BY last_seen DESC LIMIT 150",
        since,
    )
    n_open = con.execute("SELECT COUNT(*) FROM incidents WHERE status = 'open'").fetchone()[0]
    opened = con.execute(
        "SELECT * FROM incidents WHERE status = 'open' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
        " WHEN 'medium' THEN 2 ELSE 3 END, last_seen DESC LIMIT 40"
    ).fetchall()
    devs = _rows(
        con,
        "SELECT mac, ip, name, first_seen FROM devices WHERE first_seen >= ? AND source != 'legacy' "
        "ORDER BY first_seen DESC",
        since,
    )
    for d in devs:
        d["first_seen"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(d["first_seen"]))
    per_rule = _rows(con, "SELECT rule, COUNT(*) AS incidents FROM incidents WHERE last_seen >= ? GROUP BY rule", since)
    data = {
        "window": {
            "from": time.strftime("%Y-%m-%d", time.localtime(since)),
            "to": time.strftime("%Y-%m-%d", time.localtime(now)),
        },
        "owner_notes": cfg["ai"]["notes"],
        "open_total": n_open,
        "open": [_facts(con, cfg, i, now) for i in opened],
        "closed_this_week": inc,
        "per_rule": per_rule,
        "new_devices": devs,
        "ai_spend": round(ai.spent(con, since), 4),
    }
    return ai.redact(cfg, json.dumps(data, ensure_ascii=False))


def _proposal(con, text: str, now: float) -> tuple[str, dict | None]:
    """Strip the machine-readable CLOSE line; one button closes what the owner agrees with (never critical ones)."""
    m = _CLOSE.search(text)
    text = _CLOSE.sub("", text).strip()
    ids = []
    for i in dict.fromkeys(_ID.findall(m.group(1)) if m else []):
        r = con.execute("SELECT severity, status FROM incidents WHERE id = ?", (i,)).fetchone()
        if r and r["status"] == "open" and r["severity"] != "critical" and i in text:  # only what the owner can read
            ids.append(i)
    if not ids:
        return text, None
    key = str(int(now))
    con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES (?, ?)", (f"review_close:{key}", json.dumps(ids)))
    btn = {"text": f"✅ Закрити запропоновані ({len(ids)})", "callback_data": f"rclose:{key}"}
    return text, {"inline_keyboard": [[btn]]}


def close_proposed(con, key: str) -> tuple[list[str], list[str]]:
    """(closed, skipped): skipped ones got new events after the review, so the owner judged stale facts."""
    row = con.execute("SELECT value FROM ai_state WHERE key = ?", (f"review_close:{key}",)).fetchone()
    done, skipped = [], []
    for i in json.loads(row[0]) if row else []:
        r = con.execute("SELECT status, last_seen FROM incidents WHERE id = ?", (i,)).fetchone()
        if not r or r["status"] != "open":
            continue
        if r["last_seen"] > int(key):
            skipped.append(i)
            continue
        con.execute("UPDATE incidents SET status = 'acked', resolution = 'review' WHERE id = ?", (i,))
        done.append(i)
    return done, skipped


def weekly(con, cfg: dict, days: int = 7, now: float | None = None, transport=None) -> str | None:
    if not ai.enabled(cfg):
        log.info("ai disabled, review skipped")
        return None
    now = time.time() if now is None else now
    try:
        ai.check_budget(con, cfg, now)
    except ai.AIError as e:
        if e.notice:
            pipeline._send(cfg, e.notice, "review")
        return None
    since = now - days * 86400
    model = cfg["ai"]["models"]["review"]
    slow = {**cfg, "ai": {**cfg["ai"], "timeout": 120}}  # a long answer; nobody waits for it
    try:
        text, cost = ai.chat(slow, model, ai.load_skill("review"), context(con, cfg, since, now), 3000, transport)
    except ai.AIError as e:
        log.warning("review failed: %s", e)
        return None
    ai.record_usage(con, "review", None, model, cost, now)
    f = lambda t: time.strftime("%d.%m", time.localtime(t))  # noqa: E731
    text, markup = _proposal(con, text, now)
    msg = f"{cfg['notify']['prefix']}🗓 Тижневий огляд netmon ({f(since)}–{f(now)})\n\n{text}\n\n💲${cost:.4f}"
    pipeline._send(cfg, msg, "review", markup)
    return text
