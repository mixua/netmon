import json

import httpx
from test_ai import CFG
from test_netmon import T0

from netmon import bot, config, db, pipeline, review

NOW = T0 + 86400


def inc(con, sev="medium", kind="new_port", subject="192.0.2.9", t=T0, data=None):
    return db.record(
        con, source="nmap", kind=kind, subject=subject, data=data or {"ports": [23]}, severity=sev,
        title=f"Тест {subject}", window=60, now=t,
    )[0]  # fmt: skip


def test_review_facts_and_close_button(monkeypatch):
    con, sent, asked = db.connect(":memory:"), [], []
    monkeypatch.setenv("NETMON_OPENROUTER_KEY", "k")
    a, b, crit = inc(con), inc(con, subject="192.0.2.10"), inc(con, "critical", subject="192.0.2.11")
    con.execute(
        "INSERT INTO investigations (incident_id, ts, kind, model, report, risk, cost)"
        " VALUES (?, 1, 'investigate', 'm', 'раніше перевірено', 1, 0)",
        (a,),
    )
    cfg = {**CFG, "ai": {**CFG["ai"], "enabled": True, "notes": ["192.0.2.9 це мій принтер"]}}

    def model(req):
        asked.append(json.loads(req.content))
        text = f"🟢 Можна закрити: {a}, {b}: принтер. {crit}: увага\nCLOSE: {a}, {b}, {crit}, NS-9999-001"
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}], "usage": {"cost": 0.01}})

    monkeypatch.setattr(pipeline, "_send", lambda cfg, text, what, markup=None, **k: sent.append((text, markup)) or 1)
    review.weekly(con, cfg, now=NOW, transport=httpx.MockTransport(model))
    user = asked[0]["messages"][-1]["content"]
    assert "раніше перевірено" in user and "принтер" in user and '\\"ports\\": [23]' in user
    text, markup = sent[0]
    assert "CLOSE:" not in text
    btn = markup["inline_keyboard"][0][0]
    assert "(2)" in btn["text"] and len(btn["callback_data"].encode()) <= 64  # critical and unknown ids are dropped

    con.execute("UPDATE incidents SET last_seen = ? WHERE id = ?", (NOW + 10, b))  # something new since the review
    monkeypatch.setattr(bot, "_call", lambda *x, **k: None)
    said = []
    monkeypatch.setattr(bot, "_say", lambda cfg, t, mid=None, markup=None: said.append(t))
    bot._callback(con, cfg, {"id": "1", "data": btn["callback_data"], "message": {"message_id": 5}})
    st = dict(con.execute("SELECT id, status FROM incidents").fetchall())
    assert st == {a: "acked", b: "open", crit: "open"}
    assert a in said[0] and "нові події" in said[0]


def test_review_without_close_line_has_no_button():
    con = db.connect(":memory:")
    assert review._proposal(con, "Усе спокійно", NOW) == ("Усе спокійно", None)
    assert config.DEFAULTS["ai"]["notes"] == []
