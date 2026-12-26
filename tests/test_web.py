import importlib.util
import json
from pathlib import Path

import pytest
from test_netmon import T0

from netmon import config, db, pipeline, profile

_spec = importlib.util.spec_from_file_location("weblog", Path(__file__).parents[1] / "deploy" / "netmon-weblog.py")
weblog = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(weblog)

HOST = "192.0.2.5"
CFG = {**config.DEFAULTS, "home_net": "192.0.2.0/24", "web": {"sources": [HOST]}}
BAN = (
    "\x1b[33m2026-12-26 11:55:04.123 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or "
    "request with invalid authentication from host.example (192.0.2.9). Requested URL: '/auth/login_flow/x'. "
)


def acc(path, status=404, agent="agent"):
    return f'2026-12-26T11:55:04+00:00 192.0.2.7 GET {path} {status} 10 "{agent}"'


@pytest.fixture
def con():
    return db.connect(":memory:")


def send(con, msg, src=HOST, i=0, cfg=CFG):
    return pipeline.handle_syslog(con, cfg, src, msg, now=T0 + i)


def test_nginx_parsing():
    err = '2026/12/26 11:55:04 [error] 29#29: *1 upstream timed out, request: "GET /"'
    skip = '2026/12/26 11:55:04 [error] 29#29: *1 open() "/x" failed (2: No such file or directory)'
    lines = [acc("/a 200 1", 502), err, skip, acc("/i.webp?v=1"), acc("/favicon.ico"), acc("/wp-login.php")]
    assert weblog.parse_nginx("site", lines) == [
        "NM-WEB error site 2 502 /a 200 1",
        "NM-WEB missing site /i.webp",
    ]
    many = [acc(f"/p{i}.js") for i in range(10)]
    assert weblog.parse_nginx("site", many) == ["NM-WEB scan site 10 /p0.js /p1.js /p2.js /p3.js /p4.js"]
    assert weblog.parse_nginx("site", many[:9])[0].startswith("NM-WEB missing site /p0.js")
    assert weblog.message("error", "site", "a\x00\n\x1b" + "b" * 400) == "NM-WEB error site a" + "b" * 299


def test_nginx_closed_folder_is_not_an_error():
    def closed(path):
        return (
            f'2026/12/26 14:35:20 [error] 7#7: *2 directory index of "/site{path}" is forbidden, '
            f'client: 192.0.2.4, server: , request: "GET {path} HTTP/1.1", host: "example.org"'
        )

    assert weblog.parse_nginx("site", [closed("/img/")]) == []
    assert weblog.parse_nginx("site", [closed("/")])  # the home page is gone
    forged = (
        '2026/12/26 14:35:20 [error] 7#7: *2 upstream timed out, request: "GET /directory index of "/x/" is forbidden"'
    )
    assert weblog.parse_nginx("site", [forged])


def test_homeassistant_parsing_ignores_forged_agent():
    forged = BAN.replace("192.0.2.9", "198.51.100.66")
    lines = [
        BAN + f"({forged})",
        "x WARNING (MainThread) [other] echo " + forged,
        BAN.replace("192.0.2.9", "2001:db8::1"),
    ]
    assert weblog.parse_homeassistant("ha", lines) == [
        "NM-WEB login ha 192.0.2.9 /auth/login_flow/x",
        "NM-WEB login ha 2001:db8::1 /auth/login_flow/x",
    ]
    assert len(weblog.parse_homeassistant("ha", [BAN] * 30)) == 20


def test_no_duplicates_or_loss_across_runs():
    logs = {"out": "", "err": ""}
    info = {"Id": "a", "State": {"Status": "running", "StartedAt": "s1", "OOMKilled": False}}

    def run(cmd, *_):
        return (0, json.dumps([info]), "") if cmd == "inspect" else (0, logs["out"], logs["err"])

    def step(old):
        return weblog.check("site", weblog.parse_nginx, old, 1_000_000_000, run)

    msgs, st = step({})
    assert msgs == []  # baseline
    logs["out"] = f"2026-12-26T11:55:04.5Z {acc('/a', 500)}\n"
    msgs, st = step(st)
    assert msgs == ["NM-WEB error site 1 500 /a"]
    logs["err"] = "2026-12-26T11:55:04.4Z 2026/12/26 11:55:04 [crit] boom\n"  # other pipe, earlier stamp
    logs["out"] += f"2026-12-26T11:55:04.500000001Z {acc('/b', 500)}\n"
    msgs, st = step(st)
    assert msgs == ["NM-WEB error site 2 2026/12/26 11:55:04 [crit] boom"]
    assert step(st)[0] == []

    info["State"] = {"Status": "exited", "StartedAt": "s2", "OOMKilled": True}
    assert step(st)[0] == ["NM-WEB down site exited", "NM-WEB restart site oom=true"]
    info["Id"], info["State"]["Status"] = "b", "running"
    assert step(st)[0] == []  # redeploy
    gone = weblog.check("site", weblog.parse_nginx, st, 1_000_000_000, lambda *_: (1, "", "Error: No such container"))
    assert gone[0] == ["NM-WEB down site missing"] and gone[1] == st


def test_unknown_source_and_junk_ignored(con):
    assert send(con, "NM-WEB down site exited", src="192.0.2.66") is None
    assert send(con, "NM-WEB error site 1 PORTSCAN login failure", src="192.0.2.66") is None
    for bad in ("NM-WEB", "NM-WEB nope site x", "NM-WEB login ha notanip /", "NM-WEB login ha fe80::1%evil /"):
        assert send(con, bad) is None
    assert con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0


def test_each_kind_and_router_rules_not_hit(con):
    for msg in (
        "down site exited",
        "restart site oom=false",
        "error site 1 500 /PORTSCAN user monitor",
        "missing site /login failure.css",
        "scan site 12 /port scan",
        "login ha 192.0.2.9 /auth",
    ):
        assert send(con, "NM-WEB " + msg), msg
    got = {r["rule"]: (r["severity"], r["key"].split(":", 1)[1]) for r in con.execute("SELECT * FROM incidents")}
    assert got == {
        "web_down": ("high", "site"),
        "web_restart": ("medium", "site"),
        "web_error": ("medium", "site"),
        "web_missing": ("low", "site"),
        "web_scan": ("medium", "site"),
        "web_login_failure": ("medium", "ha@192.0.2.9"),
    }
    send(con, "NM-WEB restart site oom=true", i=60)
    assert con.execute("SELECT severity FROM incidents WHERE rule = 'web_restart'").fetchone()[0] == "high"
    assert pipeline._keyboard("x", "web_down")["inline_keyboard"][0][0]["callback_data"] == "ok:x"


def test_login_escalation_and_subject(con, monkeypatch):
    ip6 = "2001:db8:" + ":".join(["11", "22", "33", "44", "55", "66"])  # looks like a MAC, split for gitleaks
    ids = {send(con, f"NM-WEB login ha {ip6} /auth", i=i) for i in range(5)}
    inc = con.execute("SELECT * FROM incidents").fetchone()
    assert ids == {inc["id"]} and inc["severity"] == "critical" and inc["title"].startswith("Перебір паролів (5 спроб)")
    assert profile.subject(inc) == (None, None)
    monkeypatch.setattr(config, "_is_global", lambda ip: ip == "198.51.100.9")  # tests may not use real addresses
    assert config.zone_of(CFG, "198.51.100.9") == "internet" and config.zone_of(CFG, "192.0.2.9") == "home"
    send(con, "NM-WEB login ha 198.51.100.9 /auth")
    inc = con.execute("SELECT * FROM incidents WHERE key = 'web_login_failure:ha@198.51.100.9'").fetchone()
    assert "інтернет" in profile.incident_line(con, CFG, inc)
