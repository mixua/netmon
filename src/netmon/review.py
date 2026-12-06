"""Weekly AI review of incidents, devices and spend; sent to the owner. Suggests only, changes nothing."""

import json
import logging
import time

from . import ai, pipeline

log = logging.getLogger("netmon")


def _rows(con, q, *a) -> list[dict]:
    return [dict(r) for r in con.execute(q, a)]


def context(con, cfg: dict, since: float, now: float) -> str:
    inc = _rows(
        con,
        "SELECT id, rule, severity, status, resolution, count, title, ai_risk FROM incidents "
        "WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT 200",
        since,
    )
    old = _rows(
        con,
        "SELECT id, rule, severity, title FROM incidents WHERE status = 'open' AND last_seen < ? "
        "ORDER BY last_seen LIMIT 50",
        since,
    )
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
        "incidents": inc,
        "per_rule": per_rule,
        "open_older_than_window": old,
        "new_devices": devs,
        "ai_spend": round(ai.spent(con, since), 4),
    }
    return ai.redact(cfg, json.dumps(data, ensure_ascii=False))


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
    try:
        text, cost = ai.chat(cfg, model, ai.load_skill("review"), context(con, cfg, since, now), 2000, transport)
    except ai.AIError as e:
        log.warning("review failed: %s", e)
        return None
    ai.record_usage(con, "review", None, model, cost, now)
    f = lambda t: time.strftime("%d.%m", time.localtime(t))  # noqa: E731
    msg = f"{cfg['notify']['prefix']}🗓 Тижневий огляд netmon ({f(since)}–{f(now)})\n\n{text}\n\n💲${cost:.4f}"
    pipeline._send(cfg, msg, "review")
    return text
