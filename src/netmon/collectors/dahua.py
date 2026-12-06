"""Dahua NVR identity and camera state via its JSON-RPC web API (cameras are never contacted)."""

import hashlib
import logging
import os

import httpx

log = logging.getLogger("netmon")
_md5u = lambda s: hashlib.md5(s.encode()).hexdigest().upper()  # noqa: E731
_NO_ADDR = ("", "0.0.0.0")


class _Rpc:
    def __init__(self, client: httpx.Client):
        self.c, self.id, self.session = client, 0, None

    def call(self, path: str, method: str, params: dict | None = None) -> dict:
        self.id += 1
        body = {"method": method, "params": params or {}, "id": self.id}
        if self.session is not None:
            body["session"] = self.session
        r = self.c.post(path, json=body)
        r.raise_for_status()
        j = r.json()
        self.session = j.get("session", self.session)
        return j


def collect(cfg: dict, transport=None) -> dict:
    nvr = cfg["dahua"]["nvr"]
    user, pw = os.environ.get("NETMON_DAHUA_NVR_USER"), os.environ.get("NETMON_DAHUA_NVR_PASSWORD")
    if not nvr or not user or not pw:
        log.info("dahua: no nvr or credentials, skipped")
        return {}
    # self-signed certificate on the LAN
    with httpx.Client(base_url=f"https://{nvr}", verify=False, timeout=15, transport=transport) as c:  # noqa: S501
        rpc = _Rpc(c)
        try:
            login = {"userName": user, "password": "", "clientType": "Web3.0", "loginType": "Direct"}
            p = rpc.call("/RPC2_Login", "global.login", login).get("params") or {}
            inner = _md5u(user + ":" + p["realm"] + ":" + pw)
            h = _md5u(user + ":" + p["random"] + ":" + inner)
            r2 = rpc.call(
                "/RPC2_Login",
                "global.login",
                {**login, "password": h, "authorityType": p.get("encryption", "Default")},
            )
            if r2.get("result") is not True:  # never retry: accounts lock
                code = (r2.get("error") or {}).get("code")
                log.warning("dahua nvr login rejected (code %s)", code)
                return {}
            version = rpc.call("/RPC2", "magicBox.getSoftwareVersion")["params"]["version"]["Version"]
            cams = rpc.call("/RPC2", "LogicDeviceManager.getCameraAll")["params"]["camera"]
            states = rpc.call("/RPC2", "LogicDeviceManager.getCameraState", {"uniqueChannels": [-1]})["params"][
                "states"
            ]
            try:
                rpc.call("/RPC2", "global.logout")
            except (httpx.HTTPError, ValueError):
                pass
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            log.warning("dahua nvr failed: %s", type(e).__name__)
            return {}
    state = {s["channel"]: s.get("connectionState") for s in states}
    channels = {}
    for cam in cams:
        d = cam.get("DeviceInfo") or {}
        addr = d.get("Address")
        if not (cam.get("Enable") and d.get("Enable") and addr and addr not in _NO_ADDR):
            continue
        n = cam.get("UniqueChannel", cam["Channel"])  # "Channel" is the camera's own input
        mac = (d.get("Mac") or "").upper().replace("-", ":")
        channels[n] = {
            "address": addr,
            "serial": d.get("SerialNo"),
            "type": d.get("DeviceType"),
            "mac": mac,
            "state": state.get(n),
        }
    return {"nvr": {"version": version}, "channels": channels}
