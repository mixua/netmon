import os
from pathlib import Path

import yaml

DEFAULTS = {
    "db": "/var/lib/netmon/netmon.db",
    "home_net": None,
    "names": {},
    "mikrotik": {"user": "monitor", "key": None, "routers": []},
    "ports": {"gnmap_file": None, "exclude": [], "nmap_args": ["-F", "--open", "-n"]},
    "syslog": {"listen": "0.0.0.0:5514", "file": None, "ignore": ["user monitor"]},
    "notify": {"mode": "log", "telegram_chat_id": None},
}


def load(path: str | None = None) -> dict:
    path = path or os.environ.get("NETMON_CONFIG", "/etc/netmon/config.yaml")
    data = yaml.safe_load(Path(path).read_text()) or {}
    cfg = {}
    for k, v in DEFAULTS.items():
        cfg[k] = {**v, **(data.get(k) or {})} if isinstance(v, dict) and k != "names" else data.get(k, v)
    return cfg
