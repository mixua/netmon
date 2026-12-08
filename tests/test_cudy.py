import hashlib
from pathlib import Path
from urllib.parse import parse_qs

import httpx

from netmon.collectors import cudy

FX = Path(__file__).parent / "fixtures"
LOGIN = (FX / "cudy_login.html").read_text()
DEVLIST = (FX / "cudy_devlist.html").read_text()
SALT, TOKEN = "996e34dbe4b606b53f96bd0e5b9bacb8", "1bbdece8ca2bfd86047a06cfc29973ce"
CFG = {"cudy": {"hosts": ["10.0.0.21"]}}


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def fake_ap(password, seen):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        if req.url.path == "/cgi-bin/luci/" and req.method == "GET":
            return httpx.Response(200, text=LOGIN)
        if req.url.path == "/cgi-bin/luci/":
            f = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            assert f["luci_username"] == "admin" and f["salt"] == SALT and f["token"] == TOKEN
            if f["luci_password"] == sha(sha(password + SALT) + TOKEN):
                return httpx.Response(302, headers={"set-cookie": "sysauth=abc; path=/cgi-bin/luci"})
            return httpx.Response(200, text=LOGIN)
        if req.url.path.endswith("/devlist"):
            assert req.url.query == b"detail=1"
            return (
                httpx.Response(200, text=DEVLIST) if req.headers.get("cookie") == "sysauth=abc" else httpx.Response(403)
            )
        return httpx.Response(200)

    return httpx.MockTransport(handler)


def test_collect(monkeypatch):
    monkeypatch.setenv("NETMON_CUDY_PASSWORD", "s3cret")
    seen = []
    out = cudy.collect(CFG, transport=fake_ap("s3cret", seen))
    assert out == {
        "10.0.0.21": [
            {"mac": "00:00:5E:00:53:41", "ip": "10.0.0.4", "name": "", "band": "wired"},
            {"mac": "00:00:5E:00:53:43", "ip": "10.0.0.53", "name": "", "band": "5G"},
            {"mac": "00:00:5E:00:53:42", "ip": "10.0.0.52", "name": "", "band": "2.4G"},
        ]
    }
    assert seen[-1] == ("GET", "/cgi-bin/luci/admin/logout")
    assert not any("ubus" in p for _, p in seen)


def test_wrong_password_skipped(monkeypatch):
    monkeypatch.setenv("NETMON_CUDY_PASSWORD", "wrong")
    seen = []
    assert cudy.collect(CFG, transport=fake_ap("s3cret", seen)) == {}
    assert not any(p.endswith("/devlist") for _, p in seen)


def test_no_password_skipped(monkeypatch):
    monkeypatch.delenv("NETMON_CUDY_PASSWORD", raising=False)
    assert cudy.collect(CFG) == {}
