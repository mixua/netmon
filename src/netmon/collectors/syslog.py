"""Router syslog watcher (port of legacy syslogwatch.py): UDP receiver, or tail of a file another receiver
writes ("<date> <time> <src> <message>" lines, shadow mode)."""

import os
import re
import socket
import time
from collections.abc import Iterator

# (pattern, rule, severity, title)
RULES = [
    (re.compile(r"login failure", re.I), "router_login_failure", "high", "Невдалий вхід у роутер"),
    (re.compile(r"PORTSCAN|port ?scan", re.I), "port_scan", "high", "Виявлено сканування портів"),
]


LOGIN = re.compile(r"user (\S+) logged in from (\S+) via (\S+)")
ROGUE_DHCP = re.compile(r"discovered unknown dhcp server, mac (\S+), ip (\S+)", re.I)
PUB2HOME = re.compile(r"(\d+\.\d+\.\d+\.\d+)(?::(\d+))?->(\d+\.\d+\.\d+\.\d+)(?::(\d+))?")
SRC_MAC = re.compile(r"src-mac (\S+?),")
PROTO = re.compile(r"proto (\w+)")
MAC_OK = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
ASSIGNED = re.compile(r"(\S+) assigned (\S+) to (\S+)")


def ignored(msg: str, ignore: list[str]) -> bool:
    # debug topics (first token) and configured patterns
    return "debug" in msg.split(" ", 1)[0] or any(re.search(p, msg, re.I) for p in ignore)


def match(msg: str):
    for pat, rule, sev, title in RULES:
        if pat.search(msg):
            return rule, sev, title
    return None


def listen_udp(addr: str) -> Iterator[tuple[str, str]]:
    host, port = addr.rsplit(":", 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, int(port)))
    while True:
        raw, (src, _) = s.recvfrom(4096)
        yield src, raw.decode("utf-8", "replace").strip()


def parse_file_line(line: str) -> tuple[str, str] | None:
    f = line.rstrip("\n").split(" ", 3)
    return (f[2], f[3]) if len(f) == 4 else None


def follow(path: str, poll: float = 1.0) -> Iterator[tuple[str, str]]:
    """tail -F: starts at the end, survives rotation/truncation."""
    f, ino, first, buf = None, None, True, b""
    while True:
        if f is None:
            try:
                f = open(path, "rb")  # noqa: SIM115
            except FileNotFoundError:
                time.sleep(poll)
                continue
            ino = os.fstat(f.fileno()).st_ino
            if first:
                f.seek(0, os.SEEK_END)
                first = False
        chunk = f.readline()
        if chunk:
            buf += chunk
            if buf.endswith(b"\n"):
                if (p := parse_file_line(buf.decode("utf-8", "replace"))) is not None:
                    yield p
                buf = b""
            continue
        time.sleep(poll)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        if st.st_ino != ino or st.st_size < f.tell():
            f.close()
            f = None
