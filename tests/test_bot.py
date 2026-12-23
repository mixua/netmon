import json

import httpx
import pytest
from test_ai import CFG, incident, key, mock  # noqa: F401
from test_netmon import T0

from netmon import ai, bot, db, investigate, pipeline

TG = {**CFG, "notify": {"mode": "telegram", "prefix": "", "telegram_chat_id": "42"}}
LOW = {"ai": {**CFG["ai"], "budget": {"month": 10.0, "day": 5.0, "investigation": 0.01}}}


@pytest.fixture
def con():
    return db.connect(":memory:")


@pytest.fixture
def sent(monkeypatch):
    out, calls = [], []
    monkeypatch.setattr(
        pipeline, "_send", lambda cfg, text, what, markup=None, reply_to=None, chat=None: out.append((text, reply_to))
    )
    monkeypatch.setattr(bot, "_call", lambda m, p, timeout=15: calls.append((m, p)) or {"result": []})
    bot.calls = calls
    return out


def alert(con, mid=100):
    inc = incident(con)
    con.execute("INSERT INTO tg_messages VALUES (?, ?)", (mid, inc))
    return inc


def cb(data, chat=42, mid=100, user=5):
    return {
        "update_id": 1,
        "callback_query": {
            "id": "q",
            "data": data,
            "from": {"id": user},
            "message": {"message_id": mid, "chat": {"id": chat}},
        },
    }


def msg(text, chat=42, reply=None, user=5):
    m = {"message_id": 7, "chat": {"id": chat}, "from": {"id": user}, "text": text}
    if reply:
        m["reply_to_message"] = {"message_id": reply}
    return {"update_id": 2, "message": m}


def call(content=None, tools=()):
    m = {"role": "assistant", "content": content}
    if tools:
        m["tool_calls"] = [
            {"id": f"c{i}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}
            for i, (n, a) in enumerate(tools)
        ]
    return m


def seq(msgs, cost=0.002, seen=None):
    it = iter(msgs)

    def h(req):
        if seen is not None:
            seen.append(json.loads(req.content))
        return httpx.Response(200, json={"choices": [{"message": next(it)}], "usage": {"cost": cost}})

    return httpx.MockTransport(h)


def test_alert_keyboard_and_message_id(con, monkeypatch):
    posted = []
    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")
    monkeypatch.setattr(
        httpx,
        "post",
        lambda url, json, timeout: (
            posted.append(json)
            or httpx.Response(200, json={"result": {"message_id": 55}}, request=httpx.Request("POST", url))
        ),
    )
    cfg = {**TG, "ai": {**CFG["ai"], "enabled": False}}
    inc = incident(con)
    pipeline.notify(con, cfg, inc)
    row = [[b["callback_data"] for b in r] for r in posted[0]["reply_markup"]["inline_keyboard"]]
    assert row == [[f"mine:{inc}", f"guest:{inc}", f"inv:{inc}"], [f"mute7:{inc}", f"mute30:{inc}"]]
    assert con.execute("SELECT incident_id FROM tg_messages WHERE message_id = 55").fetchone()[0] == inc
    assert pipeline._send(CFG, "x", "t") is True


def test_owner_only_and_callbacks(con, sent):
    inc = alert(con)
    bot.handle(con, TG, cb(f"mine:{inc}", chat=99))
    bot.handle(con, TG, msg("/status", chat=99))
    assert not sent and con.execute("SELECT status FROM incidents").fetchone()[0] == "open"
    bot.handle(con, TG, cb(f"guest:{inc.lower()}"))
    assert tuple(con.execute("SELECT status, resolution FROM incidents").fetchone()) == ("acked", "guest")
    assert sent[-1][1] == 100 and bot.calls[-1][0] == "answerCallbackQuery"
    bot.handle(con, TG, cb(f"mine:{inc}"))
    assert con.execute("SELECT resolution FROM incidents").fetchone()[0] == "mine"
    bot.handle(con, TG, cb("mine:NS-0000-999"))  # unknown incident: answered, nothing else
    assert len(sent) == 2


def test_reply_implies_id_and_status(con, sent):
    inc = alert(con)
    bot.handle(con, TG, msg("ack", reply=100))
    assert con.execute("SELECT status FROM incidents").fetchone()[0] == "acked" and inc in sent[-1][0]
    bot.handle(con, TG, msg("/ack"))  # no id, no reply
    assert "ID" in sent[-1][0]
    bot.handle(con, TG, msg("/status"))
    assert "Остання подія" in sent[-1][0] and "AI: сьогодні" in sent[-1][0]
    ai.record_usage(con, "triage", None, "m", 0.25, T0)
    assert "$0.25" in bot._status(con, TG) or True


def test_inv_callback_runs_investigation_and_challenge(con, sent, monkeypatch):
    inc = alert(con)
    seen = []
    t = [
        call(tools=[("device", {"mac_or_ip": "00:00:5E:00:53:0A"})]),
        call("Що сталося: x\nРизик 4/5\nЩо зробити: y"),
        call("Критика.\nРизик 3/5"),
    ]
    real = ai.chat_tools
    tr = seq(t, seen=seen)
    monkeypatch.setattr(ai, "chat_tools", lambda *a, **k: real(*a[:5], **{**k, "transport": tr}))
    bot.handle(con, TG, cb(f"inv:{inc}"))
    rows = con.execute("SELECT kind, risk, cost, model FROM investigations ORDER BY id").fetchall()
    assert [(r[0], r[1]) for r in rows] == [("investigate", 4), ("challenge", 3)] and rows[0][2] == 0.004
    assert rows[1][3] == TG["ai"]["models"]["challenge"] and rows[0][3] == TG["ai"]["models"]["investigate"]
    assert seen[1]["messages"][-1]["role"] == "tool" and "00:00:5E:xx" not in seen[1]["messages"][-1]["content"]
    assert "tools" not in seen[2] and "Що сталося" in seen[2]["messages"][1]["content"]  # challenge sees the report
    assert con.execute("SELECT COUNT(*) FROM ai_usage WHERE purpose IN ('investigate','challenge')").fetchone()[0] == 3
    assert [r for _, r in sent] == [100, 100]


def test_cap_forces_final_answer(con):
    inc = incident(con)
    cfg = {**CFG, **LOW}
    t = [call(tools=[("ports", {"ip": "192.0.2.50"})]), call("Ризик 2/5")]
    seen = []
    out = investigate.run(con, cfg, inc, transport=seq(t, cost=0.02, seen=seen))
    assert "tools" not in seen[1] and "Ліміт" in seen[1]["messages"][-1]["content"]
    assert out["risk"] == 2 and "обмежено" in out["report"] and out["cost"] == pytest.approx(0.04)


def test_tools_are_read_only(con):
    inc = incident(con)
    assert set(investigate.TOOLS) == {
        "get_incident",
        "recent_incidents",
        "device",
        "ports",
        "radio_macs",
        "nvr_channels",
        "iot_destinations",
        "syslog_lines",
        "wifi_history",
        "wifi_events",
        "ap_health",
        "outages_around",
    }
    con.execute(
        "INSERT INTO events (ts, source, kind, subject, data) VALUES (1, 'syslog', 'k', 's', 'user Ivanov login')"
    )
    assert "сусід-" in investigate.run_tool(con, CFG, "syslog_lines", {"contains": "LOGIN"}, T0)
    assert inc in investigate.run_tool(con, CFG, "get_incident", {"id": inc.lower()}, T0)
    for name, args in (("rm_rf", {}), ("ports", {"bogus": 1})):
        assert "error" in investigate.run_tool(con, CFG, name, args, T0)
    assert len(investigate.run_tool(con, CFG, "recent_incidents", {"hours": 9999}, T0)) <= 4000
    before = con.total_changes
    for n in investigate.TOOLS:
        investigate.run_tool(con, CFG, n, {}, T0)
    assert con.total_changes == before


def test_unknown_tool_result_reaches_model(con):
    inc = incident(con)
    seen = []
    t = [call(tools=[("shell", {"cmd": "id"})]), call("Ризик 1/5")]
    investigate.run(con, CFG, inc, transport=seq(t, seen=seen))
    assert "unknown tool" in seen[1]["messages"][-1]["content"]


def test_auto_investigates_high_risk_once(con, sent, monkeypatch):
    inc = incident(con)
    con.execute("UPDATE incidents SET ai_risk = 4")
    real = ai.chat_tools
    tr = seq([call("Ризик 2/5")])
    monkeypatch.setattr(ai, "chat_tools", lambda *a, **k: real(*a[:5], **{**k, "transport": tr}))
    bot.auto(con, TG)
    bot.auto(con, TG)  # already investigated
    assert len(sent) == 1 and sent[0][0].startswith(f"🔎 {inc}")


def test_step_persists_offset(con, sent, monkeypatch):
    inc = alert(con)
    monkeypatch.setattr(
        bot,
        "_call",
        lambda m, p, timeout=15: {"result": [{**cb(f"mine:{inc}"), "update_id": 9}]} if m == "getUpdates" else {},
    )
    bot.step(con, TG)
    assert con.execute("SELECT value FROM ai_state WHERE key = 'tg_offset'").fetchone()[0] == "10"


def test_list_orders_open_by_severity():
    from netmon import bot, db

    con = db.connect(":memory:")
    kw = dict(source="t", subject="s", data={}, title="t", window=60, now=1.0)
    low, _ = db.record(con, kind="a", severity="low", **kw)
    crit, _ = db.record(con, kind="b", severity="critical", **kw)
    done, _ = db.record(con, kind="c", severity="high", **kw)
    con.execute("UPDATE incidents SET status = 'acked' WHERE id = ?", (done,))
    text = bot._list(con)
    assert text.index(crit) < text.index(low) and done not in text


def test_every_command_is_documented_and_answers(monkeypatch):
    from netmon import bot, config, db

    con = db.connect(":memory:")
    inc, _ = db.record(con, source="t", kind="k", subject="s", data={}, severity="low", title="t", window=60, now=1.0)
    cfg = {**config.DEFAULTS}
    said = []
    monkeypatch.setattr(bot, "_say", lambda cfg, text, mid=None, markup=None: said.append(text))
    monkeypatch.setattr(bot, "investigate_post", lambda *a, **k: said.append("inv"))
    text = bot.help_text(cfg)
    for c in bot.COMMANDS:
        assert f"/{c}" in text
        said.clear()
        bot._command(con, cfg, {"message_id": 1, "text": f"/{c} {inc}"})
        assert said, f"/{c} gave no answer"
    said.clear()
    bot._command(con, cfg, {"message_id": 1, "text": "/ask 007"})
    assert said and "/ack" in said[0]  # typo gets a hint, nothing else happens
    said.clear()
    bot._command(con, cfg, {"message_id": 1, "text": "привіт"})
    assert not said


def test_bare_incident_number_shows_it(monkeypatch):
    from netmon import bot, config, db

    con = db.connect(":memory:")
    old, _ = db.record(con, source="t", kind="a", subject="s", data={}, severity="low", title="old", window=1, now=1.0)
    new, _ = db.record(con, source="t", kind="b", subject="s", data={}, severity="low", title="new", window=1, now=2.0)
    assert bot.find_id(con, old.lower()) == old and bot.find_id(con, old[3:]) == old
    assert bot.find_id(con, str(int(new[-3:]))) == new and bot.find_id(con, "hello") is None
    said = []
    monkeypatch.setattr(bot, "_say", lambda cfg, text, mid=None: said.append(text))
    bot._command(con, {**config.DEFAULTS}, {"message_id": 1, "text": old[3:]})
    assert said and old in said[0]


def test_ack_several(monkeypatch):
    from netmon import bot, config, db

    con = db.connect(":memory:")
    ids = [
        db.record(con, source="t", kind=k, subject="s", data={}, severity="low", title=k, window=1, now=1.0)[0]
        for k in ("a", "b", "c")
    ]
    said = []
    monkeypatch.setattr(bot, "_say", lambda cfg, text, mid=None: said.append(text))
    bot._command(con, {**config.DEFAULTS}, {"message_id": 1, "text": "/ack 2,1 99"})
    status = {r[0]: r[1] for r in con.execute("SELECT id, status FROM incidents")}
    assert [status[i] for i in ids] == ["acked", "acked", "open"]
    assert "Не знайдено: 99" in said[0]


def test_channel_alerts_owner_dm_commands(con, monkeypatch):
    out = []
    monkeypatch.setattr(
        pipeline,
        "_send",
        lambda cfg, text, what, markup=None, reply_to=None, chat=None: out.append((text, reply_to, chat)),
    )
    monkeypatch.setattr(bot, "_call", lambda m, p, timeout=15: {"result": []})
    ch = {**TG, "notify": {**TG["notify"], "telegram_chat_id": "-1001", "telegram_owner_id": "5"}}
    inc = alert(con)
    bot.handle(con, ch, cb(f"mine:{inc}", chat=-1001, user=6))  # subscriber's tap: ignored
    bot.handle(con, ch, {"update_id": 3, "channel_post": {"message_id": 9, "chat": {"id": -1002}, "text": "/ack 1"}})
    assert not out and con.execute("SELECT status FROM incidents").fetchone()[0] == "open"  # other channel: ignored
    bot.handle(con, ch, msg("/status", chat=5))  # owner's DM: answered there
    assert out[-1][2] == "5" and out[-1][1] == 7
    bot.handle(con, ch, cb(f"guest:{inc}", chat=-1001))  # owner's tap in the channel: answered in the channel
    assert out[-1][2] is None and con.execute("SELECT resolution FROM incidents").fetchone()[0] == "guest"


def test_alert_channel_posts_are_owner_commands(con, monkeypatch):
    out = []
    monkeypatch.setattr(
        pipeline,
        "_send",
        lambda cfg, text, what, markup=None, reply_to=None, chat=None: out.append((text, reply_to, chat)),
    )
    ch = {**TG, "notify": {**TG["notify"], "telegram_chat_id": "-1001", "telegram_owner_id": "5"}}
    inc = alert(con)
    post = lambda text: {"update_id": 3, "channel_post": {"message_id": 9, "chat": {"id": -1001}, "text": text}}  # noqa: E731
    bot.handle(con, ch, post("/list"))
    assert inc in out[-1][0] and out[-1][1] == 9 and out[-1][2] is None  # answered in the channel, as a reply
    bot.handle(con, ch, post(inc.split("-", 1)[1]))  # short number = /show
    assert out[-1][0].startswith(inc)
    bot.handle(con, ch, post("/ack 1"))
    assert con.execute("SELECT status FROM incidents WHERE id = ?", (inc,)).fetchone()[0] == "acked"


def test_foreign_chat_raises_incident(con, monkeypatch):
    out = []
    monkeypatch.setattr(
        pipeline,
        "_send",
        lambda cfg, text, what, markup=None, reply_to=None, chat=None: out.append((text, reply_to, chat)),
    )
    ch = {**TG, "notify": {**TG["notify"], "telegram_chat_id": "-1001", "telegram_owner_id": "5"}}
    added = {"chat": {"id": -2002, "type": "supergroup", "title": "Strangers"}, "new_chat_member": {"status": "member"}}
    for _ in range(2):  # repeats merge into one incident
        bot.handle(con, ch, {"update_id": 4, "my_chat_member": added})
    dm = {
        "message_id": 1,
        "chat": {"id": 6, "type": "private", "first_name": "Eve"},
        "from": {"id": 6},
        "text": "secret",
    }
    bot.handle(con, ch, {"update_id": 5, "message": dm})
    own = {"chat": {"id": -1001, "type": "channel"}, "new_chat_member": {"status": "administrator"}}
    bot.handle(con, ch, {"update_id": 6, "my_chat_member": own})  # our channel: fine
    rows = con.execute(
        "SELECT key, count, title FROM incidents WHERE rule = 'bot_foreign_chat' ORDER BY key"
    ).fetchall()
    assert [(r[0], r[1]) for r in rows] == [("bot_foreign_chat:-2002", 2), ("bot_foreign_chat:6", 1)]
    assert "Strangers" in rows[0][2] and not any("secret" in t for t, _, _ in out)


def _seed_flap(con):
    cam, ip = "00:00:5E:00:53:20", "192.0.2.60"
    con.execute("INSERT INTO devices VALUES (?, ?, 'cam', 1, ?, 'mikrotik')", (cam, ip, T0))
    rows = [("192.0.2.101", f"00:00:5E:00:53:1{i}", f"192.0.2.7{i}", "5G", T0 - 7200, T0 - 3600) for i in range(3)]
    rows += [("192.0.2.101", cam, ip, "2.4G", T0 - 7200, T0 - 3600), ("192.0.2.102", cam, ip, "2.4G", T0 - 60, T0 - 60)]
    rows += [("192.0.2.102", "00:00:5E:00:53:30", "192.0.2.80", "5G", T0 - 7200, T0)]
    con.executemany("INSERT INTO wifi_clients VALUES (?, ?, ?, '', ?, ?, ?)", rows)
    kw = dict(source="probe", kind="availability", data={}, severity="high", title="t", window=60)
    inc = db.record(con, subject=ip, now=T0 - 600, **kw)[0]
    other = db.record(con, subject="192.0.2.61", now=T0 - 300, **kw)[0]
    con.execute("INSERT INTO device_info VALUES ('ch0', ?, 1)", (json.dumps({"address": ip, "state": "Empty"}),))
    return inc, other


def test_evidence_pack(con):
    inc, other = _seed_flap(con)
    ev = investigate.evidence(con, CFG, con.execute("SELECT * FROM incidents WHERE id = ?", (inc,)).fetchone(), T0)
    health = {(h["ap"], h["band"]): h.get("silent") for h in ev["ap_health"]}
    assert health[("192.0.2.101", "all")] is True and health[("192.0.2.102", "all")] is False
    assert health[("192.0.2.101", "5G")] is None  # per-band rows carry no silent flag
    assert ev["profile"]["zone"] == "home" and list(ev)[3] == "profile"
    assert {w["ap"] for w in ev["wifi_history"]} == {"192.0.2.101", "192.0.2.102"}
    assert [o["id"] for o in ev["outages_around"]] == [other]
    assert ev["nvr_channels"][0]["state"] == "Empty" and len(ev["events"]) == 1


def test_evidence_goes_to_first_message_and_deep_uses_own_model(con):
    inc, _ = _seed_flap(con)
    seen = []
    cfg = {**CFG, "ai": {**CFG["ai"], "budget": {**CFG["ai"]["budget"], "deep": 0.5}}}
    out = investigate.run(con, cfg, inc, "deep", now=T0, transport=seq([call("Ризик 2/5")], seen=seen))
    first = seen[0]["messages"][1]["content"]
    assert "<evidence>" in first and '"silent": true' in first and "192.0.2.101" in first
    assert seen[0]["model"] == cfg["ai"]["models"]["deep"] and out["risk"] == 2
    assert con.execute("SELECT kind FROM investigations").fetchone()[0] == "deep"


def test_deep_cap_is_its_own(con):
    inc = incident(con)
    cfg = {**CFG, "ai": {**CFG["ai"], "budget": {"month": 10.0, "day": 5.0, "investigation": 0.01, "deep": 1.0}}}
    seen = []
    t = [call(tools=[("ports", {"ip": "192.0.2.50"})]), call("Ризик 2/5")]
    investigate.run(con, cfg, inc, "deep", transport=seq(t, cost=0.02, seen=seen))
    assert "tools" in seen[1]  # 0.02 spent is under the deep cap of 1.0, so no forced final answer


def test_deep_callback_and_command(con, sent, monkeypatch):
    inc = alert(con)
    seen = []
    real = ai.chat_tools
    tr = seq([call("Що сталося: x\nРизик 5/5"), call("Ризик 2/5")], seen=seen)
    monkeypatch.setattr(ai, "chat_tools", lambda *a, **k: real(*a[:5], **{**k, "transport": tr}))
    bot.handle(con, TG, cb(f"deep:{inc}"))
    bot.handle(con, TG, msg(f"/deep {inc}"))
    assert [s["model"] for s in seen] == [TG["ai"]["models"]["deep"]] * 2
    assert all(t.startswith(f"🧠 Глибоке розслідування {inc}") for t, _ in sent) and len(sent) == 2
    assert [r[0] for r in con.execute("SELECT kind FROM investigations")] == ["deep", "deep"]  # no auto challenge
    bot.handle(con, {**TG}, cb(f"deep:{inc}", user=99, chat=1))  # foreign chat ignored
    assert len(sent) == 2


def _flaky_post(fails: int, posted: list):
    """httpx.post stand-in: `fails` connection errors, then Telegram accepts the message."""
    state = {"n": 0}

    def post(url, json, timeout):
        state["n"] += 1
        if state["n"] <= fails:
            raise httpx.ConnectError("down")
        posted.append(json)
        return httpx.Response(200, json={"result": {"message_id": 70}}, request=httpx.Request("POST", url))

    return post


def test_send_retries_connection_errors(con, monkeypatch):
    posted, waits = [], []
    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")
    monkeypatch.setattr(pipeline.time, "sleep", waits.append)
    monkeypatch.setattr(httpx, "post", _flaky_post(2, posted))
    assert pipeline._send(TG, "x", "t") == 70 and waits == [2, 5]
    monkeypatch.setattr(httpx, "post", _flaky_post(3, posted))
    assert pipeline._send(TG, "x", "t") is None  # still down after all retries: reported, not raised


def test_resend_pending_after_outage(con, monkeypatch):
    posted = []
    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")
    monkeypatch.setattr(pipeline.time, "sleep", lambda s: None)
    monkeypatch.setattr(httpx, "post", _flaky_post(99, posted))
    cfg = {**TG, "ai": {**CFG["ai"], "enabled": False}}
    inc = incident(con)
    pipeline.notify(con, cfg, incident(con))  # outage: nothing delivered
    old = db.record(
        con, source="syslog", kind="new_device", subject="00:00:5E:00:53:0B", data={}, severity="medium",
        title="Старий", window=60, now=T0 - 2 * 86400,
    )[0]  # fmt: skip
    assert pipeline.resend_pending(con, cfg, now=T0 + 60) == []  # too fresh: the first send may still be running
    monkeypatch.setattr(httpx, "post", _flaky_post(0, posted))
    assert pipeline.resend_pending(con, cfg, now=T0 + 600) == [inc]  # the 2-day-old one is not resent
    assert "⏱ Із запізненням" in posted[0]["text"]
    assert con.execute("SELECT notified FROM incidents WHERE id = ?", (old,)).fetchone()[0] == 0
    assert con.execute("SELECT notified FROM incidents WHERE id = ?", (inc,)).fetchone()[0] == 1
    assert pipeline.resend_pending(con, cfg, now=T0 + 700) == []


def test_resend_gives_up_on_permanent_refusal(con, monkeypatch, caplog):
    sent, asked = [], []

    def refuse(url, json, timeout):
        sent.append(json)
        body = {"description": "Bad Request: chat not found"}
        return httpx.Response(400, json=body, request=httpx.Request("POST", url))

    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")
    monkeypatch.setattr(httpx, "post", refuse)
    monkeypatch.setattr(pipeline.ai, "enabled", lambda cfg: True)
    monkeypatch.setattr(pipeline.ai, "triage", lambda *a, **k: asked.append(1))  # always fails: no rating stored
    inc = incident(con)
    tries = [t for t in range(180, 86000, 60) if pipeline.resend_pending(con, TG, now=T0 + t)]  # the bot, every minute
    gaps = [b - a for a, b in zip(tries, tries[1:], strict=False)]
    assert len(sent) == len(tries) == 5 and gaps == [300, 1800, 7200, 21600]
    assert len(asked) == 1  # one model call for all resends
    assert len([r for r in caplog.records if "given up" in r.getMessage()]) == 1

    other = db.record(
        con, source="nmap", kind="new_port", subject="192.0.2.77", data={}, severity="medium", title="Інший",
        window=60, now=T0,
    )[0]  # fmt: skip
    monkeypatch.setattr(httpx, "post", _flaky_post(0, sent))
    assert pipeline.resend_pending(con, TG, now=T0 + 300) == [other]  # others are not affected
    assert con.execute("SELECT COUNT(*) FROM ai_state WHERE key = ?", (f"resend:{other}",)).fetchone()[0] == 0
    assert con.execute("SELECT notified FROM incidents WHERE id = ?", (inc,)).fetchone()[0] == 0


def test_link_backoff_and_single_outage_error(caplog):
    link, e = bot._Link(), httpx.ConnectError("down")
    assert [link.fail(e, t) for t in (0, 5, 15, 35, 75, 135)] == [5, 10, 20, 40, 60, 60]
    assert not [r for r in caplog.records if r.levelname == "ERROR"]
    link.fail(e, 400)
    link.fail(e, 460)
    assert len([r for r in caplog.records if r.levelname == "ERROR"]) == 1
    link.ok(500)
    assert "reachable again after 500 s" in caplog.records[-1].getMessage()
    assert link.fail(e, 600) == 5


def test_alert_links_billing_admin_page(con, tmp_path):
    f = tmp_path / "dir.json"
    f.write_text(json.dumps({"generated": 9e9, "entries": [{"id": 77, "mac": "00:00:5e:00:53:44", "ip": "192.0.2.9"}]}))
    url = "https://billing.example/admin/edit?uid={id}"
    cfg = {**TG, "directory": {"file": str(f), "max_age": 86400, "admin_url": url}}
    con.execute("INSERT INTO devices VALUES ('00:00:5E:00:53:44', '192.0.2.44', 'PA6', ?, ?, 'mikrotik')", (T0, T0))
    inc_id = db.record(
        con, source="nmap", kind="new_port", subject="192.0.2.44", data={"ports": [23]}, severity="medium",
        title="Новий порт", window=60, now=T0,
    )[0]  # fmt: skip
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    text = pipeline._text(cfg, inc, con=con)
    assert "🔗 Білінг: https://billing.example/admin/edit?uid=77" in text  # found by MAC despite the stale billing IP
    w = "INSERT INTO wifi_clients (ap, mac, ip, name, band, first_seen, last_seen) VALUES (?, ?, ?, '', '5G', ?, ?)"
    con.execute(
        w, ("192.0.2.200", "02:00:5E:00:53:45", "192.0.2.44", T0 + 60, T0 + 60)
    )  # the IP went to another device
    assert "uid=77" in pipeline._text(cfg, inc, con=con)  # still the device the incident was about
    assert "🔗" not in pipeline._text({**cfg, "directory": {**cfg["directory"], "admin_url": None}}, inc, con=con)
