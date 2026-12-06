"""Subscriber directory: a JSON file written by a private exporter, read-only here."""

import json
import logging
import os
import time

log = logging.getLogger("netmon")
_cache: dict = {}  # path -> (mtime, entries)


def load(cfg: dict) -> list[dict]:
    path = (cfg.get("directory") or {}).get("file")
    if not path:
        return []
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        mtime = None
    if path in _cache and _cache[path][0] == mtime:
        return _cache[path][1]
    entries = []
    try:
        if mtime is None:
            raise OSError("missing")
        with open(path) as f:
            d = json.load(f)
        for e in d["entries"]:
            entries.append({**e, "mac": (e.get("mac") or "").upper(), "ip": e.get("ip") or ""})
        max_age = cfg["directory"].get("max_age", 86400)
        if time.time() - float(d.get("generated", 0)) > max_age:
            log.warning("subscriber directory %s is older than %ss", path, max_age)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        log.warning("subscriber directory %s unusable: %s", path, e)
        entries = []
    _cache[path] = (mtime, entries)  # warnings fire once per file version
    return entries


def _find(cfg: dict, key: str, value: str) -> dict | None:
    if not value:
        return None
    hits = [e for e in load(cfg) if e[key] == value]
    return next((e for e in hits if e.get("active", True)), hits[0] if hits else None)


def by_ip(cfg: dict, ip: str) -> dict | None:
    return _find(cfg, "ip", ip)


def by_mac(cfg: dict, mac: str) -> dict | None:
    return _find(cfg, "mac", (mac or "").upper())


def label(e: dict) -> str:
    return f"абонент {e.get('name', '')}" + ("" if e.get("active", True) else " (неактивний)")


def secrets(cfg: dict) -> list[str]:
    vals = {str(e.get(k) or "").strip() for e in load(cfg) for k in ("name", "address")}
    return sorted(v for v in vals if len(v) >= 3)
