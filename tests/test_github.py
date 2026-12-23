import json

import httpx
import pytest
from test_netmon import T0

from netmon import config, db, github, pipeline

REPO = "o/r"


def hub(calls, private=True, status=200):
    def h(req):
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        if req.method == "GET":
            return httpx.Response(status, json={"private": private})
        return httpx.Response(status, json={"number": 40 + sum(c[0] == "POST" for c in calls)})

    return httpx.MockTransport(h)


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("NETMON_GITHUB_TOKEN", "tok")
    f = tmp_path / "dir.json"
    ent = [
        {"id": 1, "mac": "00:00:5E:00:53:51", "ip": "198.51.100.7", "name": "Petrenko", "dhcp_name": "PetrenkoTV"},
        {"id": 2, "mac": "00:00:5E:00:53:52", "ip": "192.0.2.8", "name": "My Mac", "active": False},
    ]
    f.write_text(json.dumps({"generated": 9e9, "entries": ent}))
    d = config.DEFAULTS
    return {
        **d,
        "home_net": "192.0.2.0/24",
        "github": {"repo": REPO},
        "directory": {**d["directory"], "file": str(f)},
        "zones": {**d["zones"], "neighbors": ["198.51.100.0/24"]},
    }


def inc(con, subject="198.51.100.7", title="Petrenko стукає @admin #1 ```"):
    return db.record(
        con, source="syslog", kind="public_to_home", subject=subject, data={"n": "PetrenkoTV"}, severity="high",
        title=title, window=60, now=T0,
    )[0]  # fmt: skip


def test_issue_lifecycle_and_masking(cfg):
    con, calls = db.connect(":memory:"), []
    i = inc(con)
    assert github.sync(con, cfg, hub(calls)) == 1
    p = calls[1][2]
    text = p["title"] + p["body"]
    assert "Petrenko" not in text and "сусід-" in p["title"] and "сусід-" in p["body"]
    assert "@admin" not in p["title"] and "```" not in p["body"].replace("````", "")  # no mention, no broken block
    assert p["labels"] == ["high"]
    assert github.sync(con, cfg, hub(calls)) == 0  # nothing changed, nothing sent
    con.execute("UPDATE incidents SET status = 'acked' WHERE id = ?", (i,))
    assert github.sync(con, cfg, hub(calls)) == 1
    assert calls[-1][0] == "PATCH" and calls[-1][1].endswith("/issues/41") and calls[-1][2]["state"] == "closed"
    assert "labels" not in calls[-1][2]
    assert github.sync(con, cfg, hub(calls)) == 0
    con.execute("UPDATE incidents SET status = 'open', count = 2 WHERE id = ?", (i,))  # reopened by a new outage
    assert github.sync(con, cfg, hub(calls)) == 1 and calls[-1][2]["state"] == "open"
    assert sum(c[0] == "POST" for c in calls) == 1


def test_closed_before_the_first_sync_gets_no_issue(cfg):
    con, calls = db.connect(":memory:"), []
    inc(con)
    con.execute("UPDATE incidents SET status = 'acked'")
    assert github.sync(con, cfg, hub(calls)) == 0


def test_public_repo_and_errors_send_nothing(cfg, monkeypatch):
    con, calls = db.connect(":memory:"), []
    inc(con)
    with pytest.raises(RuntimeError, match="not private"):
        github.sync(con, cfg, hub(calls, private=False))
    with pytest.raises(RuntimeError, match="HTTP 401"):
        github.sync(con, cfg, hub(calls, status=401))
    assert [c[0] for c in calls] == ["GET", "GET"]
    monkeypatch.delenv("NETMON_GITHUB_TOKEN")
    assert github.sync(con, cfg, hub(calls)) == 0


def test_flood_is_spread_over_runs(cfg):
    con, calls = db.connect(":memory:"), []
    for n in range(github.MAX_NEW + 3):
        inc(con, subject=f"198.51.100.{n + 20}")
    assert github.sync(con, cfg, hub(calls)) == github.MAX_NEW
    assert github.sync(con, cfg, hub(calls)) == 3


def test_old_incident_keeps_its_own_device_name(cfg):
    con, ip = db.connect(":memory:"), "192.0.2.79"
    old, new = "00:00:5E:00:53:61", "02:00:5E:00:53:62"
    con.execute("INSERT INTO devices VALUES (?, ?, 'DESKTOP-1', ?, ?, 'mikrotik')", (old, ip, T0 - 50, T0 - 10))
    a = inc(con, subject=ip, title=f"Новий порт на {ip}: 23")
    b = inc(con, subject=old, title=f"Новий пристрій у мережі: {ip}")
    con.execute("INSERT INTO dhcp_leases VALUES (?, ?, ?)", (ip, new, T0 + 500))  # the IP went to a laptop
    con.execute("INSERT INTO wifi_clients VALUES ('192.0.2.200', ?, ?, 'MacBook', '5G', 1, ?)", (new, ip, T0 + 900))
    for i in (a, b):
        row = con.execute("SELECT * FROM incidents WHERE id = ?", (i,)).fetchone()
        p = github.payload(con, cfg, row)
        assert "DESKTOP-1" in p["title"] and "MacBook" not in p["title"] + p["body"], p


def test_neighbour_word_does_not_mask_longer_names(cfg):
    assert github._mask(cfg, "Petrenko-Theater") == "Petrenko-Theater"
    assert "Petrenko" not in github._mask(cfg, "роутер Petrenko (198.51.100.7)")
    c = {**cfg, "ai": {**cfg["ai"], "redact": ["Skoro"]}}
    assert "Skoro" not in github._mask(c, "SkoroM2Loco")


def test_telegram_id_links_to_issue(cfg, tmp_path, monkeypatch):
    sent = []

    def post(url, json, timeout):
        sent.append((url.rsplit("/", 1)[1], json))
        return httpx.Response(200, json={"result": {"message_id": 7}}, request=httpx.Request("POST", url))

    monkeypatch.setenv("NETMON_TELEGRAM_TOKEN", "tok")
    monkeypatch.setattr(httpx, "post", post)
    cfg |= {"db": str(tmp_path / "n.db"), "notify": {"mode": "telegram", "telegram_chat_id": "1", "prefix": ""}}
    con = db.connect(cfg["db"])
    i = inc(con)
    pipeline.notify(con, cfg, i)
    assert sent[-1][1]["entities"] == []  # no issue yet
    github.sync(con, cfg, hub([]))
    method, body = sent[-1]
    assert (method, body["message_id"]) == ("editMessageText", 7)  # the sent alert gets its link
    assert (
        body["entities"][0] | {"type": "text_link", "url": f"https://github.com/{REPO}/issues/41"}
        == body["entities"][0]
    )
    pipeline._send(cfg, f"⚠️🔕 {i} і NS-0000-999", "t")
    (e,) = sent[-1][1]["entities"]  # unknown IDs stay plain
    raw = sent[-1][1]["text"].encode("utf-16-le")
    assert raw[e["offset"] * 2 : (e["offset"] + e["length"]) * 2].decode("utf-16-le") == i
    n = len(sent)
    github.sync(con, cfg, hub([]))
    assert len(sent) == n  # edited once only
