import base64
from urllib.parse import parse_qs, urlparse

import httpx
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from netmon.collectors import archer

CLIENTS = (
    "00000\r\nid 13|1,0,0\r\nip 0 192.0.2.40\r\nmac 0 00-00-5E-00-53-40\r\nname 0 phone%20a\r\ntype 0 3\r\n"
    "online 0 1\r\nip 1 192.0.2.41\r\nmac 1 00-00-5E-00-53-41\r\nname 1 tv\r\ntype 1 1\r\nonline 1 0\r\n"
)


def fake_ap(password: str):
    """Minimal C80 emulation: checks the token, decrypts the query, encrypts the reply."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pub = priv.public_key().public_numbers()
    a1, a2 = "Ab3)xY", archer.ENCODING[:64]
    good = archer.quote(archer.scramble(archer.scramble(password, archer.KEY, archer.ENCODING), a1, a2), safe="!()*")
    st = {}

    def aes(enc: bool, data: bytes) -> bytes:
        c = Cipher(algorithms.AES(st["k"]), modes.CBC(st["i"]))
        if enc:
            p = padding.PKCS7(128).padder()
            e = c.encryptor()
            return e.update(p.update(data) + p.finalize()) + e.finalize()
        u, d = padding.PKCS7(128).unpadder(), c.decryptor()
        return u.update(d.update(data) + d.finalize()) + u.finalize()

    def handler(req: httpx.Request) -> httpx.Response:
        q = {k: v[0] for k, v in parse_qs(urlparse(str(req.url)).query, keep_blank_values=True).items()}
        body = req.content.decode()
        if q["code"] == "2" and "id" not in q:
            return httpx.Response(401, text=f"00007\r\n00004\r\n00000\r\n{a1}\r\n{a2}\r\n00000")
        if q["code"] == "16" and body == "get":
            return httpx.Response(200, text=f"00000\r\n{pub.e:x}\r\n{pub.n:x}\r\n1000")
        if archer.quote(q.get("id", ""), safe="!()*%") != good and q.get("id") != good:
            return httpx.Response(200, text="00007")
        if q["code"] == "16":
            kv = parse_qs(priv.decrypt(bytes.fromhex(body.split(" ", 1)[1]), rsa_padding.PKCS1v15()).decode())
            st["k"], st["i"] = kv["k"][0].encode(), kv["i"][0].encode()
            return httpx.Response(200, text="00000")
        if q["code"] in ("7", "11"):
            return httpx.Response(200, text="00000")
        sign, data = body.split("\r\n")[0].removeprefix("sign="), body.split("data=", 1)[1]
        s = parse_qs(priv.decrypt(bytes.fromhex(sign), rsa_padding.PKCS1v15()).decode())["s"][0]
        assert int(s) == 1000 + len(data)
        assert aes(False, base64.b64decode(data)).decode() == archer.CLIENTS
        return httpx.Response(200, text=base64.b64encode(aes(True, CLIENTS.encode())).decode())

    return httpx.MockTransport(handler)


def test_collect_online_clients(monkeypatch):
    monkeypatch.setenv("NETMON_ARCHER_PASSWORD", "s3cret")
    out = archer.collect({"archer": {"hosts": ["192.0.2.30"]}}, transport=fake_ap("s3cret"))
    assert out == {"192.0.2.30": [{"mac": "00:00:5E:00:53:40", "ip": "192.0.2.40", "name": "phone a", "band": "5G"}]}


def test_wrong_password_is_skipped(monkeypatch):
    monkeypatch.setenv("NETMON_ARCHER_PASSWORD", "wrong")
    assert archer.collect({"archer": {"hosts": ["192.0.2.30"]}}, transport=fake_ap("s3cret")) == {}
