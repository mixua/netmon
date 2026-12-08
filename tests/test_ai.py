import json
import sqlite3

import httpx
import pytest
from test_netmon import T0

from netmon import ai, cli, config, db, investigate, pipeline

CFG = {
    **config.DEFAULTS,
    "home_net": "192.0.2.0/24",
    "zones": {"iot": ["192.0.2.20"], "infra": []},
    "ai": {**config.DEFAULTS["ai"], "enabled": True, "redact": ["Ivanov", "Iv"], "retry_delay": 0},
    "notify": {"mode": "log", "prefix": ""},
}
REPLY = {"risk": 4, "summary": "Новий пристрій.", "next_step": "Перевірити MAC."}


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("NETMON_OPENROUTER_KEY", "sk-test")


@pytest.fixture
def con():
    return db.connect(":memory:")


def mock(content, cost=0.002, seen=None, status=200):
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        usage = {"cost": cost} if cost is not None else {}
        return httpx.Response(status, json={"choices": [{"message": {"content": content}}], "usage": usage})

    return httpx.MockTransport(handler)


def incident(con, now=T0):
    return db.record(
        con,
        source="syslog",
        kind="new_device",
        subject="00:00:5E:00:53:0A",
        data={"ip": "192.0.2.50", "owner": "Ivanov"},
        severity="medium",
        title="Новий пристрій",
        window=60,
        now=now,
    )[0]


def test_chat_request_shape(caplog):
    seen = []
    text, cost = ai.chat(CFG, "m/x", "sys", "usr", transport=mock("hi", 0.5, seen))
    body = json.loads(seen[0].content)
    assert (text, cost) == ("hi", 0.5)
    assert body["model"] == "m/x" and body["temperature"] == 0
    assert body["provider"] == {"zdr": True, "data_collection": "deny"}
    assert body["usage"] == {"include": True} and body["reasoning"] == {"enabled": False}
    assert seen[0].headers["authorization"] == "Bearer sk-test"
    assert "sk-test" not in caplog.text
    assert ai.chat(CFG, "m", "s", "u", transport=mock("hi", None))[1] == 0.30  # unknown cost: pessimistic
    with pytest.raises(ai.AIError) as e:
        ai.chat(CFG, "m", "s", "u", transport=mock("x", status=500))
    assert "sk-test" not in str(e.value)


def test_budget_refusal_and_single_notice(con):
    for _ in range(2):
        ai.record_usage(con, "triage", None, "m", 0.5, T0)
    assert ai.budget_left(con, CFG, T0) == 0
    with pytest.raises(ai.AIError) as e:
        ai.check_budget(con, CFG, T0)
    assert e.value.notice and "до кінця дня" in e.value.notice and "$1" in e.value.notice
    with pytest.raises(ai.AIError) as e:
        ai.check_budget(con, CFG, T0 + 60)
    assert e.value.notice is None  # same day: no second notice
    cfg = {**CFG, "ai": {**CFG["ai"], "budget": {"month": 1.0, "day": 5.0, "investigation": 0.3}}}
    with pytest.raises(ai.AIError) as e:
        ai.check_budget(con, cfg, T0 + 86400)  # next day: month cap still hit, new notice
    assert "до кінця місяця" in e.value.notice
    assert ai.budget_left(con, CFG, T0 + 86400) == 1.0  # fresh day, fresh daily budget


def test_redact():
    out = ai.redact(CFG, "ivanov and Iv at 00:00:5E:00:53:0A, ip 192.0.2.5")
    assert out == f"{ai.pseudonym('Ivanov')} and {ai.pseudonym('Iv')} at 00:00:5E:xx:xx:xx, ip 192.0.2.5"


def test_triage_stores_and_redacts(con):
    inc = incident(con)
    seen = []
    out = ai.triage(con, CFG, inc, now=T0, transport=mock("```json\n" + json.dumps(REPLY) + "\n```", 0.01, seen))
    assert out["risk"] == 4 and out["cost"] == 0.01
    row = con.execute("SELECT * FROM incidents").fetchone()
    assert (row["ai_risk"], row["ai_summary"], row["ai_next"], row["ai_cost"]) == (
        4,
        REPLY["summary"],
        REPLY["next_step"],
        0.01,
    )
    sent = seen[0].content.decode()
    assert "Ivanov" not in sent and ai.pseudonym("Ivanov") in sent and "00:00:5E:00:53:0A" not in sent
    assert ai.spent(con, T0 - 1) == 0.01


def test_triage_failures_return_none(con):
    inc = incident(con)
    assert ai.triage(con, CFG, inc, now=T0, transport=mock("no json here")) is None
    assert ai.triage(con, CFG, inc, now=T0, transport=mock("x", status=503)) is None
    assert con.execute("SELECT ai_risk FROM incidents").fetchone()[0] is None
    assert ai.triage(con, {**CFG, "ai": {**CFG["ai"], "enabled": False}}, inc, transport=mock("{}")) is None


def test_notify_with_and_without_ai(con, monkeypatch, caplog):
    sent = []
    monkeypatch.setattr(pipeline, "_send", lambda cfg, text, what, *a, **k: sent.append(text) or True)
    real = ai.chat
    monkeypatch.setattr(ai, "chat", lambda *a, **k: real(*a[:5], **{**k, "transport": mock(json.dumps(REPLY), 0.0123)}))
    pipeline.notify(con, CFG, incident(con))
    assert sent[0].endswith("\n🤖 Ризик 4/5: Новий пристрій.\n➡️ Перевірити MAC.\n💲$0.0123")
    inc = con.execute("SELECT id FROM incidents").fetchone()[0]
    pipeline.notify(con, CFG, inc)  # escalation: no second triage
    assert con.execute("SELECT COUNT(*) FROM ai_usage").fetchone()[0] == 1

    def boom(*a, **k):
        raise ai.AIError("down")

    monkeypatch.setattr(ai, "chat", boom)
    inc2 = incident(con, T0 + 1000)
    pipeline.notify(con, CFG, inc2)
    assert "🤖" not in sent[-1] and sent[-1].startswith(inc2)
    assert con.execute("SELECT notified FROM incidents WHERE id = ?", (inc2,)).fetchone()[0] == 1


def test_budget_notice_goes_through_notify(con, monkeypatch):
    sent = []
    monkeypatch.setattr(pipeline, "_send", lambda cfg, text, what, *a, **k: sent.append(text) or True)
    ai.record_usage(con, "triage", None, "m", 5.0, T0)
    monkeypatch.setattr(ai.time, "time", lambda: T0)
    pipeline.notify(con, CFG, incident(con))
    assert sent[0].startswith("AI вимкнено") and sent[1].startswith("NS-")


def test_migration_and_cli(tmp_path, capsys):
    p = tmp_path / "old.db"
    old = sqlite3.connect(p)
    old.execute(
        "CREATE TABLE incidents (id TEXT PRIMARY KEY, rule TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL, "
        "title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', count INTEGER NOT NULL DEFAULT 1, "
        "created INTEGER NOT NULL, last_seen INTEGER NOT NULL, notified INTEGER NOT NULL DEFAULT 0)"
    )
    old.close()
    con = db.connect(p)
    assert {"ai_risk", "ai_summary", "ai_next", "ai_cost"} <= {
        r["name"] for r in con.execute("PRAGMA table_info(incidents)")
    }
    db.connect(p)  # idempotent
    inc = incident(con)
    ai.triage(con, CFG, inc, now=T0, transport=mock(json.dumps(REPLY), 0.01))
    cli.cmd_show(con, type("A", (), {"id": inc})(), CFG)
    cli.cmd_ai_usage(con, None, CFG)
    out = capsys.readouterr().out
    assert "risk 4/5" in out and "$0.0100" in out and "left" in out


def test_reasoning_fallback_when_mandatory(monkeypatch):
    import json as _json

    import httpx

    from netmon import ai, config

    monkeypatch.setenv("NETMON_OPENROUTER_KEY", "k")
    bodies = []

    def handler(req):
        b = _json.loads(req.content)
        bodies.append(b)
        if b["reasoning"] == {"enabled": False}:
            return httpx.Response(400, text='{"error":{"message":"Reasoning is mandatory for this endpoint"}}')
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}], "usage": {"cost": 0.01}})

    cfg = {**config.DEFAULTS}
    text, cost = ai.chat(cfg, "m", "s", "u", 100, transport=httpx.MockTransport(handler))
    assert (text, cost) == ("ok", 0.01)
    assert bodies[1]["reasoning"] == {"effort": "low", "exclude": True} and bodies[1]["max_tokens"] == 3100


def test_device_tool_tolerant_and_error_text(con):
    con.execute(
        "INSERT INTO radio_macs (radio, mac, first_seen, last_seen) VALUES ('10.0.0.40', '00:00:5E:00:53:49', 1, 1)"
    )
    out = json.loads(investigate.run_tool(con, CFG, "device", {"mac": "00:00:5e:00:53:49"}, T0))
    assert out["radio"][0]["radio"] == "10.0.0.40"
    err = json.loads(investigate.run_tool(con, CFG, "ports", {"bogus": 1}, T0))["error"]
    assert err.startswith("TypeError: ") and "bogus" in err
