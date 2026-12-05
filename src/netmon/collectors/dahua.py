"""Dahua camera/NVR identity via two read-only CGI GETs."""

import logging
import os

import httpx

log = logging.getLogger("netmon")
# only these two CGIs: some cameras reboot on other calls
PATHS = ("/cgi-bin/magicBox.cgi?action=getSystemInfo", "/cgi-bin/magicBox.cgi?action=getSoftwareVersion")


def parse(text: str) -> dict[str, str]:
    return dict(ln.strip().split("=", 1) for ln in text.splitlines() if "=" in ln)


def collect(cfg: dict, transport=None) -> dict[str, dict]:
    dc = cfg["dahua"]
    user, pw = os.environ.get("NETMON_DAHUA_USER"), os.environ.get("NETMON_DAHUA_PASSWORD")
    if not dc["hosts"] or not user or not pw:
        log.info("dahua: no hosts or credentials, skipped")
        return {}
    auth = httpx.BasicAuth(user, pw) if dc["auth"] == "basic" else httpx.DigestAuth(user, pw)
    out = {}
    with httpx.Client(auth=auth, timeout=10, transport=transport) as c:
        for ip in dc["hosts"]:
            info = {}
            try:
                for path in PATHS:
                    r = c.get(f"http://{ip}{path}")
                    if r.status_code == 401:  # accounts lock after a few failures
                        log.warning("dahua: 401 from %s, stopping all dahua probes", ip)
                        return out
                    r.raise_for_status()
                    info.update(parse(r.text))
            except httpx.HTTPError as e:
                log.warning("dahua %s failed: %s", ip, type(e).__name__)
                continue
            out[ip] = info
    return out
