"""Cudy AP Wi-Fi clients (read-only) via the vendor LuCI web pages; never touches /ubus."""

import hashlib
import html
import logging
import os
import re
import time

import httpx

log = logging.getLogger("netmon")

_INPUT = re.compile(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"')
_ROW = re.compile(r'<tr id="cbi-table-(\d+)"(.*?)(?=<tr id="cbi-table-|</tbody>)', re.S)
_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _cell(row: str, name: str) -> list[str]:
    m = re.search(rf'id="cbi-table-\d+-{name}">\s*<p class="form-control-static hidden-xs">(.*?)</p>', row, re.S)
    return [html.unescape(re.sub(r"<[^>]+>", "", p)).strip() for p in re.split(r"<br\s*/?>", m.group(1))] if m else []


def parse_clients(page: str) -> list[dict]:
    """devlist HTML -> [{mac, ip, name, band}]."""
    out = []
    for _, row in _ROW.findall(page):
        iface = " ".join(_cell(row, "iface"))
        host = _cell(row, "hostnamexs")
        ipmac = _cell(row, "ipmac")
        mac = ipmac[1] if len(ipmac) > 1 else ""
        if not _MAC.fullmatch(mac):
            continue
        name = host[0] if host and host[0] != "Unknown" else ""
        out.append(
            {
                "mac": mac.replace("-", ":").upper(),
                "ip": ipmac[0],
                "name": name,
                "band": "wired" if "wifi" not in iface.lower() else iface.split()[0],
            }
        )
    return out


def login(c: httpx.Client, password: str) -> None:
    f = dict(_INPUT.findall(c.get("/cgi-bin/luci/").text))
    if "salt" not in f or "_csrf" not in f:
        raise ValueError("unexpected login page")
    pw = _sha(password + f["salt"])
    if "token" in f:
        pw = _sha(pw + f["token"])
    data = {k: f[k] for k in ("_csrf", "token", "salt") if k in f}
    data |= {
        "zonename": "UTC",
        "timeclock": str(int(time.time())),
        "luci_language": "auto",
        "luci_username": f.get("luci_username", "admin"),
        "luci_password": pw,
    }
    c.post("/cgi-bin/luci/", data=data)
    if not c.cookies.get("sysauth"):
        raise PermissionError("cudy login rejected")


def collect(cfg: dict, transport=None) -> dict[str, list[dict]]:
    pw = os.environ.get("NETMON_CUDY_PASSWORD")
    if not cfg["cudy"]["hosts"] or not pw:
        log.info("cudy: no hosts or password, skipped")
        return {}
    out = {}
    for ip in cfg["cudy"]["hosts"]:
        with httpx.Client(base_url=f"http://{ip}", timeout=15, transport=transport) as c:
            try:
                login(c, pw)
                r = c.get("/cgi-bin/luci/admin/network/devices/devlist?detail=1")
                r.raise_for_status()
                out[ip] = parse_clients(r.text)
            except (httpx.HTTPError, PermissionError, ValueError) as e:
                log.warning("cudy %s failed: %s", ip, type(e).__name__)
            finally:
                try:
                    c.get("/cgi-bin/luci/admin/logout")
                except httpx.HTTPError:
                    pass
    return out
