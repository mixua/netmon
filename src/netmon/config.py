import os
from pathlib import Path

import yaml

DEFAULTS = {
    "db": "/var/lib/netmon/netmon.db",
    "home_net": None,
    "names": {},
    "mikrotik": {"user": "monitor", "key": None, "routers": [], "iot_dst_list": "IOT-DST"},
    "escalate": {"router_login_failure": 5},
    "ports": {"gnmap_file": None, "exclude": [], "nmap_args": ["-F", "--open", "-n"]},
    "syslog": {
        "listen": "0.0.0.0:5514",
        "file": None,
        "ignore": ["user monitor"],
        "service_users": ["monitor", "api_read"],
        "home_dhcp_servers": ["defconf"],
    },
    "zones": {"iot": [], "infra": []},
    "watch": {},
    "watch_misses": 2,
    "dahua": {"nvr": None},
    "airos": {"radios": []},
    "archer": {"hosts": []},
    "notify": {"mode": "log", "telegram_chat_id": None, "prefix": ""},
}


def load(path: str | None = None) -> dict:
    path = path or os.environ.get("NETMON_CONFIG", "/etc/netmon/config.yaml")
    data = yaml.safe_load(Path(path).read_text()) or {}
    cfg = {}
    for k, v in DEFAULTS.items():
        cfg[k] = {**v, **(data.get(k) or {})} if isinstance(v, dict) and k != "names" else data.get(k, v)
    return cfg


def zone_of(cfg: dict, ip: str) -> str:
    return next((z for z in ("iot", "infra") if ip in cfg["zones"][z]), "home")
