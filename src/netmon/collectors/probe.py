"""TCP reachability probe for watched devices."""

import socket
import subprocess


def check(cfg: dict) -> dict[str, bool]:
    out = {}
    for ip, port in cfg["watch"].items():
        try:
            socket.create_connection((ip, int(port)), timeout=3).close()
            out[ip] = True
        except OSError:
            out[ip] = False
    return out


def tcp(ip: str, port: int, timeout: float = 2) -> bool:
    try:
        socket.create_connection((ip, int(port)), timeout=timeout).close()
        return True
    except OSError:
        return False


def ping(ip: str, timeout: int = 2) -> bool | None:
    """ICMP echo via the ping binary; None when it is not installed."""
    try:
        return (
            subprocess.run(
                ["ping", "-c", "1", "-W", str(timeout), ip], capture_output=True, timeout=timeout + 2
            ).returncode
            == 0
        )
    except FileNotFoundError:
        return None
