import json

import httpx
import pytest
import test_bot
from test_ai import CFG, incident, key  # noqa: F401
from test_bot import TG, alert, call, cb, seq

from netmon import ai, bot, cli, config, investigate, pipeline

con, sent = test_bot.con, test_bot.sent  # fixtures
OK = {"choices": [{"message": {"content": "Ризик 2/5"}}], "usage": {"cost": 0.01}}
ERR503 = {"error": {"message": "Provider overloaded"}}


def scripted(plan, seen):
    """plan(model, n) -> (status, json) per request; records bodies in `seen`."""

    def h(req):
        body = json.loads(req.content)
        seen.append(body)
        status, data = plan(body["model"], len(seen))
        return httpx.Response(status, json=data)

    return httpx.MockTransport(h)


def test_transient_502_then_ok(con):
    inc, seen = incident(con), []
    tr = scripted(lambda m, n: (502, ERR503) if n == 1 else (200, OK), seen)
    out = investigate.run(con, CFG, inc, transport=tr)
    assert out["risk"] == 2 and len(seen) == 2 and investigate.last_error is None


def test_fallback_model_after_persistent_503(con):
    inc, seen = incident(con), []
    primary = CFG["ai"]["models"]["investigate"]
    tr = scripted(lambda m, n: (503, ERR503) if m == primary else (200, OK), seen)
    assert investigate.run(con, CFG, inc, transport=tr)["risk"] == 2
    assert [b["model"] for b in seen] == [primary] * 3 + [CFG["ai"]["models"]["fallback"]]
    assert con.execute("SELECT model FROM investigations").fetchone()[0] == CFG["ai"]["models"]["fallback"]


def test_persistent_failure_reports_reason(con, sent, monkeypatch):
    inc, seen = incident(con), []
    tr = scripted(lambda m, n: (503, ERR503), seen)
    assert investigate.run(con, CFG, inc, transport=tr) is None
    assert "HTTP 503" in investigate.last_error and "Provider overloaded" in investigate.last_error
    assert len(seen) == 6 and "sk-test" not in investigate.last_error
    real = ai.chat_tools
    monkeypatch.setattr(ai, "chat_tools", lambda *a, **k: real(*a[:5], **{**k, "transport": tr}))
    bot.investigate_post(con, TG, inc)
    assert "HTTP 503" in sent[-1][0]


def test_non_transient_401_not_retried(con):
    seen = []
    tr = scripted(lambda m, n: (401, {"error": {"message": "No auth"}}), seen)
    with pytest.raises(ai.AIError, match="HTTP 401: No auth"):
        ai.chat(CFG, "m", "s", "u", transport=tr)
    assert len(seen) == 1


def test_transport_error_retried_and_named():
    n = []

    def h(req):
        n.append(1)
        raise httpx.ConnectTimeout("t")

    with pytest.raises(ai.AIError, match="ConnectTimeout"):
        ai.chat(CFG, "m", "s", "u", transport=httpx.MockTransport(h))
    assert len(n) == 3


def test_multi_round_conversation_schema(con):
    inc, seen = incident(con), []
    t = [call(tools=[("ports", {"ip": "192.0.2.50"}), ("nope", {})]), call("Ризик 2/5")]
    investigate.run(con, CFG, inc, transport=seq(t, seen=seen))
    msgs = seen[1]["messages"]
    a = msgs[2]
    assert a["role"] == "assistant" and [c["id"] for c in a["tool_calls"]] == ["c0", "c1"]
    assert all(c["type"] == "function" and isinstance(c["function"]["arguments"], str) for c in a["tool_calls"])
    tools = msgs[3:]
    assert [m["tool_call_id"] for m in tools] == ["c0", "c1"]
    assert all(m["role"] == "tool" and isinstance(m["content"], str) for m in tools)


def test_tool_schemas_valid():
    assert len(investigate.SCHEMAS) == len(investigate.TOOLS)
    for s in investigate.SCHEMAS:
        f = s["function"]
        p = f["parameters"]
        assert s["type"] == "function" and f["name"] and f["description"]
        assert p["type"] == "object" and isinstance(p["properties"], dict)
        assert set(p.get("required", [])) <= set(p["properties"])


def smoke(monkeypatch, con, plan, seen):
    monkeypatch.setattr(config, "load", lambda p=None: CFG)
    monkeypatch.setattr(cli.db, "connect", lambda p: con)
    real = ai.chat_tools
    tr = scripted(plan, seen)
    monkeypatch.setattr(ai, "chat_tools", lambda *a, **k: real(*a[:5], **{**k, "transport": tr}))


def test_ai_smoke(con, monkeypatch, capsys):
    seen = []
    smoke(monkeypatch, con, lambda m, n: (200, OK), seen)
    cli.main(["ai-smoke"])
    out = capsys.readouterr().out
    models = set(CFG["ai"]["models"].values())
    assert len(seen) == len(models) and out.count("OK ") == len(models)
    assert all(b["max_tokens"] == 16 for b in seen)
    assert {b["model"] for b in seen if "tools" in b} >= {CFG["ai"]["models"]["investigate"]}
    assert con.execute("SELECT COUNT(*) FROM ai_usage WHERE purpose = 'smoke'").fetchone()[0] == len(models)


def test_ai_smoke_failure_and_disabled(con, monkeypatch, capsys):
    bad = CFG["ai"]["models"]["triage"]
    smoke(monkeypatch, con, lambda m, n: (404, {"error": {"message": "no such model"}}) if m == bad else (200, OK), [])
    with pytest.raises(SystemExit) as e:
        cli.main(["ai-smoke"])
    assert e.value.code == 1 and f"FAIL {bad} HTTP 404: no such model" in capsys.readouterr().out
    monkeypatch.setattr(config, "load", lambda p=None: {**CFG, "ai": {**CFG["ai"], "enabled": False}})
    with pytest.raises(SystemExit) as e:
        cli.main(["ai-smoke"])
    assert e.value.code == 2


def test_keyboard_ok_for_availability():
    first = lambda rule: pipeline._keyboard("NS-1", rule)["inline_keyboard"][0]  # noqa: E731
    assert (first("availability")[0]["text"], first("availability")[0]["callback_data"]) == ("✅ Ок", "ok:NS-1")
    assert first("new_device")[0]["callback_data"] == "mine:NS-1" and first(None)[0]["text"] == "✅ Мій"
    assert [b["callback_data"] for b in first("availability")[1:]] == ["guest:NS-1", "inv:NS-1"]


def test_ok_and_legacy_mine_callbacks(con, sent):
    inc = alert(con)
    bot.handle(con, TG, cb(f"ok:{inc}"))
    assert tuple(con.execute("SELECT status, resolution FROM incidents").fetchone()) == ("acked", "ok")
    assert sent[-1][0] == f"{inc}: ок, закрито."
    bot.handle(con, TG, cb(f"mine:{inc}"))
    assert con.execute("SELECT resolution FROM incidents").fetchone()[0] == "mine"
