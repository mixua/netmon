"""TCP reachability probe for watched devices."""

import socket


def check(cfg: dict) -> dict[str, bool]:
    out = {}
    for ip, port in cfg["watch"].items():
        try:
            socket.create_connection((ip, int(port)), timeout=3).close()
            out[ip] = True
        except OSError:
            out[ip] = False
    return out
