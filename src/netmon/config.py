import ipaddress
import os
from pathlib import Path

import yaml

DEFAULTS = {
    "db": "/var/lib/netmon/netmon.db",
    "home_net": None,
    "names": {},
    "mikrotik": {"user": "monitor", "key": None, "routers": [], "iot_dst_list": "IOT-DST"},
    "escalate": {"router_login_failure": 5, "web_login_failure": 5},
    "ports": {"gnmap_file": None, "exclude": [], "nmap_args": ["-F", "--open", "-n"]},
    "syslog": {
        "listen": "0.0.0.0:5514",
        "file": None,
        "log_file": None,
        "ignore": ["user monitor"],
        "service_users": ["monitor", "api_read"],
        "expected": [],
        "home_dhcp_servers": ["defconf"],
    },
    "web": {"sources": []},  # hosts allowed to send NM-WEB lines
    "directory": {"file": None, "max_age": 86400, "admin_url": None},
    "inventory": {"file": None, "max_age": 86400},
    "profile": {"iot_wifi_only": False},
    "zones": {"iot": [], "infra": [], "neighbors": []},
    "watch": {},
    "watch_misses": 2,
    "dahua": {"nvr": None},
    "airos": {"radios": []},
    "archer": {"hosts": []},
    "cudy": {"hosts": []},
    "ap_journal": {"file": None, "ap": None},
    "github": {"repo": None},
    "mqtt": {"host": None, "port": 1883, "discovery_prefix": "homeassistant"},
    "ai": {
        "enabled": False,
        "models": {
            "triage": "deepseek/deepseek-v4.1-flash",
            "investigate": "anthropic/claude-sonnet-5.5",
            "challenge": "deepseek/deepseek-v4-pro",
            "review": "anthropic/claude-sonnet-5.5",
            "deep": "anthropic/claude-sonnet-5.5",
            "fallback": "deepseek/deepseek-v4-pro",
        },
        "budget": {"month": 10.0, "day": 1.0, "investigation": 0.30, "deep": 0.60},
        "timeout": 25,
        "retry_delay": 2.0,
        "redact": [],
        "notes": [],  # the owner's own facts about the network, given to every prompt
    },
    "notify": {"mode": "log", "telegram_chat_id": None, "telegram_owner_id": None, "prefix": ""},
}


def load(path: str | None = None) -> dict:
    path = path or os.environ.get("NETMON_CONFIG", "/etc/netmon/config.yaml")
    data = yaml.safe_load(Path(path).read_text()) or {}
    cfg = {}
    for k, v in DEFAULTS.items():
        cfg[k] = {**v, **(data.get(k) or {})} if isinstance(v, dict) and k != "names" else data.get(k, v)
    for k in ("models", "budget"):  # partial overrides keep the other defaults
        cfg["ai"][k] = {**DEFAULTS["ai"][k], **((data.get("ai") or {}).get(k) or {})}
    return cfg


def _in_nets(ip: str, items: list) -> bool:
    for it in items:
        try:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(str(it), strict=False):
                return True
        except ValueError:
            continue
    return False


def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def zone_of(cfg: dict, ip: str) -> str:
    in_home = _in_nets(ip, [cfg["home_net"]]) if cfg["home_net"] else False
    if not in_home and _is_global(ip) and not any(ip in cfg["zones"][z] for z in ("iot", "infra")):
        if not _in_nets(ip, cfg["zones"].get("neighbors") or []):
            return "internet"  # a stranger's address is not the owner's device
    if z := next((z for z in ("iot", "infra") if ip in cfg["zones"][z]), None):
        return z
    if nb := cfg["zones"].get("neighbors"):  # explicit list wins; the directory heuristic is only a fallback
        return "neighbors" if _in_nets(ip, nb) else "home"
    from . import directory

    e = directory.by_ip(cfg, ip) if in_home else None
    return "neighbors" if e and e.get("active", True) else "home"
