"""Ubiquiti airOS radio bridge MAC tables (brmacs.cgi) over a short web session."""

import json
import logging
import os
import re

import httpx

log = logging.getLogger("netmon")
_TR = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S | re.I)
_TD = re.compile(r"<td[^>]*>(.*?)</td>", re.S | re.I)


def parse_brmacs(text: str) -> list[tuple[str, str]]:
    """[(MAC, port)] from the JSON (new firmware) or HTML table (old firmware) form."""
    try:
        return [(e["hwaddr"].upper(), str(e["port"])) for e in json.loads(text)["brmacs"] if e]
    except (ValueError, KeyError, TypeError):
        pass
    rows = ([re.sub(r"<[^>]+>", "", c).strip() for c in _TD.findall(tr)] for tr in _TR.findall(text))
    return [
        (r[0].upper(), r[1]) for r in rows if len(r) >= 3 and re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", r[0])
    ]


def collect(cfg: dict, transport=None) -> dict[str, list[tuple[str, str]]]:
    user, pw = os.environ.get("NETMON_AIROS_USER"), os.environ.get("NETMON_AIROS_PASSWORD")
    if not cfg["airos"]["radios"] or not user or not pw:
        log.info("airos: no radios or credentials, skipped")
        return {}
    out = {}
    for r in cfg["airos"]["radios"]:
        with httpx.Client(base_url=f"http://{r['ip']}", timeout=10, transport=transport) as c:
            try:
                c.get("/", follow_redirects=True)
                files = {"uri": (None, "/status.cgi"), "username": (None, user), "password": (None, pw)}
                c.post("/login.cgi", files=files)  # 302 on both success and failure
                resp = c.get("/brmacs.cgi?brmacs=y")
                resp.raise_for_status()
                macs = parse_brmacs(resp.text)
                if macs:
                    out[r["ip"]] = macs
                else:  # failed login also returns 200 with a login page
                    log.warning("airos %s: no bridge table (login failed?)", r["ip"])
            except httpx.HTTPError as e:
                log.warning("airos %s failed: %s", r["ip"], type(e).__name__)
            finally:
                try:
                    c.get("/logout.cgi")
                except httpx.HTTPError:
                    pass
    return out
