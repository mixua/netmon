#!/usr/bin/env python3
"""Host-side (root): turn problems of web containers into `NM-WEB <kind> <name> <detail>` datagrams for netmon."""

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime

ASSETS = (".webp", ".css", ".js", ".woff2", ".png", ".jpg", ".svg", ".ico")
SCAN_PATHS = 10  # distinct 404 paths in one run
MAX_LOGINS = 20
TS = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d) ?(.*)")
# status is anchored to the end: the path may contain spaces, nginx escapes quotes in the agent
ACCESS = re.compile(r'\d{4}-\d\d-\d\dT[\d:]{8}[+-]\d\d:\d\d \S+ [A-Z]+ (.*) (\d{3}) \d+ "[^"]*"$')
NGINX_ERR = re.compile(r"\d{4}/\d\d/\d\d [\d:]{8} \[(?:error|crit|alert|emerg)\]")
# a visitor opened a folder without an index page; for "/" itself it is a real failure
CLOSED_DIR = re.compile(
    r'\S+ \S+ \[error\] \S+ \*\d+ directory index of "[^"]*" is forbidden, '
    r'client: \S+, server: [^,]*, request: "[A-Z]+ /[^ ?]'
)
ANSI = re.compile(r"\x1b\[[0-9;]*m")
BAN = re.compile(
    r"[^\[]*\[homeassistant\.components\.http\.ban\] Login attempt or request with invalid authentication from "
)
PAREN_IP = re.compile(r"\(([0-9A-Fa-f.:]+)\)(?:\. Requested URL: '([^']*)')?")


def clean(text: str) -> str:
    return "".join(c for c in text if c.isprintable())


def message(kind: str, name: str, detail: str) -> str:
    return f"NM-WEB {kind} {name} {clean(detail)[:300]}"


def new_lines(out: str, err: str, last: dict) -> tuple[list[str], dict]:
    """Lines newer than the last seen per stream (stdout/stderr are not merged in order), and the new marks."""
    found, marks = [], dict(last)
    for stream, text in (("out", out), ("err", err)):
        for raw in text.split("\n"):
            if not (m := TS.match(raw)):
                continue
            base, frac, zone, line = m.groups()
            sec = int(datetime.fromisoformat(base + ("+00:00" if zone == "Z" else zone)).timestamp())
            key = [sec, int((frac or "").ljust(9, "0")[:9])]
            if key > last[stream]:
                found.append((key, line.rstrip("\r")))
                marks[stream] = max(marks[stream], key)
    return [line for _, line in sorted(found, key=lambda f: f[0])], marks


def parse_nginx(name: str, lines: list[str]) -> list[str]:
    errors, not_found = [], {}
    for line in lines:
        if m := ACCESS.match(line):
            path, status = m.group(1).split("?")[0], int(m.group(2))
            if status >= 500:
                errors.append(f"{status} {path}")
            elif status == 404:
                not_found[path] = None
        elif (
            NGINX_ERR.match(line) and "No such file" not in line and "open()" not in line and not CLOSED_DIR.match(line)
        ):
            errors.append(line)
    out = [message("error", name, f"{len(errors)} {errors[0]}")] if errors else []
    if len(not_found) >= SCAN_PATHS:  # scanners ask for .js too, so nothing is "missing" then
        out.append(message("scan", name, f"{len(not_found)} {' '.join(list(not_found)[:5])}"))
    else:
        missing = [
            p
            for p in not_found
            if p.lower().endswith(ASSETS) and not p.rsplit("/", 1)[-1].startswith(("favicon.ico", "apple-touch-icon"))
        ]
        if missing:
            out.append(message("missing", name, " ".join(missing[:5])))
    return out


def parse_homeassistant(name: str, lines: list[str]) -> list[str]:
    out = []
    for line in lines:
        line = ANSI.sub("", line)
        if not (start := BAN.match(line)) or not (m := PAREN_IP.search(line, start.end())):
            continue  # everything after the first parenthesised IP is attacker controlled
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        out.append(message("login", name, f"{ip} {m.group(2) or ''}"))
    return out[:MAX_LOGINS]


PARSERS = {"nginx": parse_nginx, "homeassistant": parse_homeassistant}


def docker(*args: str) -> tuple[int, str, str]:
    r = subprocess.run(["docker", *args], capture_output=True, timeout=60)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def check(name: str, parser, old: dict, now: float, run=docker) -> tuple[list[str], dict]:
    """Messages for one container and its new state."""
    start = [int(now), 0]
    last = old.get("last") or {"out": start, "err": start}
    code, out, err = run("inspect", "--type", "container", name)
    if code:
        status = "missing" if "No such" in err else "docker-error"
        return [message("down", name, status)], {**old, "last": last}
    info = json.loads(out)[0]
    state = info["State"]
    msgs = []
    if state["Status"] != "running":
        msgs.append(message("down", name, state["Status"]))
    if old.get("id") == info["Id"] and old.get("started") != state["StartedAt"]:  # a new Id is a redeploy
        msgs.append(message("restart", name, f"oom={str(bool(state.get('OOMKilled'))).lower()}"))
    sec, ns = min(last.values())
    code, out, err = run("logs", "--timestamps", "--since", f"{sec}.{ns:09d}", "--tail", "5000", name)
    if code:
        raise RuntimeError(f"docker logs failed: {clean(err)[:200]}")
    lines, last = new_lines(out, err, last)
    return msgs + parser(name, lines), {"id": info["Id"], "started": state["StartedAt"], "last": last}


def main() -> int:
    with open(sys.argv[1] if len(sys.argv) > 1 else "/etc/netmon-weblog.json") as f:
        cfg = json.load(f)
    host, port = cfg["netmon"].rsplit(":", 1)
    path = os.path.join(os.environ.get("STATE_DIRECTORY") or "/var/lib/netmon-weblog", "state.json")
    try:
        with open(path) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    failed = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for name, kind in cfg["containers"].items():
            try:
                msgs, new = check(name, PARSERS[kind], state.get(name, {}), time.time())
                for msg in msgs:
                    sock.sendto(msg.encode(), (host, int(port)))
                state[name] = new  # only after everything was read and sent
            except Exception as e:  # one failing container must not stop the others
                print(f"{name}: {type(e).__name__}: {e}", file=sys.stderr)
                failed = 1
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)
    return failed


if __name__ == "__main__":
    sys.exit(main())
