"""TP-Link Archer C80 Wi-Fi clients (read-only) via its encrypted web protocol.

Protocol as implemented by tplinkrouterc6u (MIT, TplinkC80Router): every call is POST /?code=N&asyn=M[&id=TOKEN],
bodies are AES-128-CBC (key/iv registered with the device via RSA PKCS#1 v1.5).
"""

import base64
import logging
import os
import re
import secrets
from urllib.parse import quote, unquote

import httpx
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

log = logging.getLogger("netmon")

# Fixed values from the device's own web UI JavaScript
ENCODING = (
    "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8"
    "ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70T"
    "OoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW"
)
KEY = "RDpbLfCPsJZ7fiv"  # public constant from the device web UI, not a secret  # gitleaks:allow
BANDS = {"0": "wired", "1": "2.4G", "2": "guest-2.4G", "3": "5G", "4": "guest-5G", "13": "iot-2.4G", "14": "iot-5G"}
CLIENTS = "13|1,0,0"  # connected clients block; read-only
_BLOCK = re.compile(r"id (\d+\|\d,\d,\d)\r\n(.*?)(?=\r\nid \d+\||$)", re.S)


def scramble(pwd: str, key: str, encoding: str) -> str:
    n = max(len(key), len(pwd))
    pwd, key = pwd.ljust(n, chr(187)), key.ljust(n, chr(187))
    return "".join(encoding[(ord(p) ^ ord(k)) % len(encoding)] for p, k in zip(pwd, key, strict=True))


class Session:
    def __init__(self, client: httpx.Client):
        self.c = client
        self.key, self.iv = secrets.token_hex(8).encode(), secrets.token_hex(8).encode()

    def post(self, code: int, asyn: int, data: str | None = None, token: bool = True) -> str:
        url = f"/?code={code}&asyn={asyn}" + (f"&id={self.token}" if token else "")
        r = self.c.post(url, content=data)
        if token or data:  # the first auth step answers 401 with a valid body
            r.raise_for_status()
        return r.text

    def rsa(self, s: str) -> str:
        pub = RSAPublicNumbers(self.e, self.n).public_key()
        return pub.encrypt(s.encode(), rsa_padding.PKCS1v15()).hex()

    def login(self, password: str) -> None:
        lines = self.post(2, 1, token=False).splitlines()
        self.token = quote(scramble(scramble(password, KEY, ENCODING), lines[3], lines[4]), safe="!()*")
        _, e, n, seq = self.post(16, 0, "get", token=False).splitlines()[:4]
        self.e, self.n, self.seq = int(e, 16), int(n, 16), int(seq)
        self.aes = f"k={self.key.decode()}&i={self.iv.decode()}"
        self.post(16, 0, f"set {self.rsa(self.aes)}")
        if not self.post(7, 0).startswith("00000"):
            raise PermissionError("archer login rejected")

    def query(self, request: str) -> dict[str, list[str]]:
        p = padding.PKCS7(128).padder()
        enc = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).encryptor()
        data = base64.b64encode(enc.update(p.update(request.encode()) + p.finalize()) + enc.finalize()).decode()
        sign = self.rsa(f"{self.aes}&s={self.seq + len(data)}")  # ~47 chars: one RSA block
        text = self.post(2, 1, f"sign={sign}\r\ndata={data}")
        if not text.startswith("0000"):  # plaintext markers are not encrypted
            dec = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).decryptor()
            u = padding.PKCS7(128).unpadder()
            raw = dec.update(base64.b64decode(text)) + dec.finalize()
            text = (u.update(raw) + u.finalize()).decode("utf-8", "ignore")
        return {m[0]: m[1].strip().split("\r\n") for m in _BLOCK.findall(text)}

    def logout(self) -> None:
        self.post(11, 0)


def parse_clients(lines: list[str]) -> list[dict]:
    """'field idx value' lines -> online clients [{mac, ip, name, band}]."""
    rows: dict[int, dict] = {}
    for ln in lines:
        parts = ln.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            rows.setdefault(int(parts[1]), {})[parts[0]] = parts[2] if len(parts) == 3 else ""
    return [
        {
            "mac": r["mac"].replace("-", ":").upper(),
            "ip": r.get("ip", ""),
            "name": unquote(r.get("name", "")),
            "band": BANDS.get(r.get("type", ""), r.get("type", "")),
        }
        for r in rows.values()
        if r.get("mac") and r.get("online") == "1" and r.get("ip") != "0.0.0.0"
    ]


def collect(cfg: dict, transport=None, hosts: list[str] | None = None) -> dict[str, list[dict]]:
    pw = os.environ.get("NETMON_ARCHER_PASSWORD")
    if not cfg["archer"]["hosts"] or not pw:
        log.info("archer: no hosts or password, skipped")
        return {}
    out = {}
    for ip in hosts or cfg["archer"]["hosts"]:
        with httpx.Client(base_url=f"http://{ip}", timeout=15, transport=transport) as c:
            s = Session(c)
            try:
                s.login(pw)
                out[ip] = parse_clients(s.query(CLIENTS).get(CLIENTS, []))
            except (httpx.HTTPError, PermissionError, ValueError, IndexError) as e:
                log.warning("archer %s failed: %s", ip, type(e).__name__)
            finally:
                try:
                    s.logout()
                except (httpx.HTTPError, AttributeError):
                    pass
    return out
