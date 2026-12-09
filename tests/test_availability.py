import httpx
import pytest
from test_netmon import T0

from netmon import config, db, pipeline

IP = "192.0.2.30"
TG = {
    **config.DEFAULTS,
    "notify": {"mode": "telegram", "telegram_chat_id": "1", "prefix": ""},
    "ai": {**config.DEFAULTS["ai"]},
}


@pytest.fixture
def con():
    return db.connect(":memory:")


@pytest.fixture
def tg(monkeypatch):
    calls, n = [], [100]
    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")

    def post(url, json, timeout):
        calls.append((url.rsplit("/", 1)[1], json))
        n[0] += 1
        return httpx.Response(200, json={"result": {"message_id": n[0]}}, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", post)
    return calls


def ev(con, up, source, kind, t, ip=IP):
    return pipeline._availability(con, TG, ip, up, source, kind, {}, T0 + t)


def test_flap_one_incident_one_message(con, tg):
    ev(con, False, "probe", "device_gone", 0)
    ev(con, False, "dahua", "camera_disconnected", 60)  # already down: no new drop
    ev(con, True, "dahua", "camera_reconnected", 120)
    ev(con, True, "probe", "device_back", 180)  # already up
    ev(con, False, "probe", "device_gone", 600)
    inc = con.execute("SELECT * FROM incidents").fetchall()
    assert len(inc) == 1 and inc[0]["rule"] == "availability" and inc[0]["count"] == 2
    assert "Нестабільний зв'язок" in inc[0]["title"] and inc[0]["title"].endswith("зараз недоступний")
    assert [c[0] for c in tg] == ["sendMessage", "editMessageText", "editMessageText"]
    assert tg[1][1]["message_id"] == 101 and "Обриви:" in tg[2][1]["text"] and "reply_markup" in tg[2][1]
    assert con.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 5
    for _, p in tg:  # alert and edits all carry "Ок", not "Мій"
        assert p["reply_markup"]["inline_keyboard"][0][0]["callback_data"].startswith("ok:")


def test_up_without_down_records_nothing(con, tg):
    assert ev(con, True, "probe", "device_back", 0) is None
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0 and not tg


def test_single_drop_recovery_title(con, tg):
    ev(con, False, "probe", "device_gone", 0)
    ev(con, True, "probe", "device_back", 300)
    assert "знову доступний" in con.execute("SELECT title FROM incidents").fetchone()[0]


def test_realert_at_three_drops(con, tg):
    for i in range(3):
        ev(con, False, "probe", "device_gone", i * 600)
        if i < 2:
            ev(con, True, "probe", "device_back", i * 600 + 300)
    assert [c[0] for c in tg] == ["sendMessage", "editMessageText", "editMessageText", "editMessageText", "sendMessage"]
    assert tg[-1][1]["reply_parameters"]["message_id"] == 101 and tg[-1][1]["text"].startswith("⚠️")


def test_gap_over_24h_new_incident(con, tg):
    ev(con, False, "probe", "device_gone", 0)
    ev(con, False, "probe", "device_gone", 86400 + 1)
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 2


def test_edit_not_modified_is_success(monkeypatch):
    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")

    def post(url, json, timeout):
        r = httpx.Response(
            400, json={"description": "Bad Request: message is not modified"}, request=httpx.Request("POST", url)
        )
        return r

    monkeypatch.setattr(httpx, "post", post)
    assert pipeline._edit(TG, 5, "x") is True


def test_recovery_auto_closes_and_new_drop_reopens(con, tg):
    ev(con, False, "probe", "device_gone", 0)
    ev(con, True, "probe", "device_back", 300)
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert (inc["status"], inc["resolution"]) == ("resolved", "auto")
    assert "Закрито автоматично" in tg[-1][1]["text"]
    ev(con, True, "dahua", "camera_reconnected", 400)  # late confirmation: timeline only, no new incident
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
    assert con.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
    ev(con, False, "probe", "device_gone", 3600)  # same day: reopen, not a new ticket
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
    assert (inc["status"], inc["count"]) == ("open", 2) and "Закрито" not in tg[-1][1]["text"]
    ev(con, True, "probe", "device_back", 3900)
    assert con.execute("SELECT status FROM incidents").fetchone()[0] == "resolved"


def test_owner_ack_then_drop_opens_new_incident(con, tg):
    ev(con, False, "probe", "device_gone", 0)
    con.execute("UPDATE incidents SET status = 'acked', resolution = 'ok'")
    ev(con, False, "probe", "device_gone", 600)
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 2
