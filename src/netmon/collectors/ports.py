"""Open-port inventory (port of legacy netmon.sh): nmap TCP connect scan, or read a gnmap file written by
another scanner (shadow mode, so fragile IoT devices are not scanned twice)."""

import os
import subprocess
import tempfile
from pathlib import Path


def parse_gnmap(text: str) -> set[tuple[str, int]]:
    out = set()
    for line in text.splitlines():
        if "Ports:" not in line:
            continue
        ip = line.split()[1]
        ports = line.split("Ports: ", 1)[1].split("\t", 1)[0]
        for p in ports.split(", "):
            f = p.split("/")
            if len(f) > 1 and f[1] == "open":
                out.add((ip, int(f[0])))
    return out


def scan(cfg: dict, static_ips: set[str]) -> set[tuple[str, int]] | None:
    pc = cfg["ports"]
    if pc["gnmap_file"]:
        p = Path(pc["gnmap_file"])
        return parse_gnmap(p.read_text()) if p.exists() else None
    exclude = sorted(set(pc["exclude"]) | static_ips)  # static leases = IoT loggers that crash on scans
    with tempfile.TemporaryDirectory() as d:
        ex, out = os.path.join(d, "exclude"), os.path.join(d, "scan.gnmap")
        Path(ex).write_text("\n".join(exclude) + "\n")
        args = ["nmap", *pc["nmap_args"], "-oG", out, cfg["home_net"]]
        if exclude:
            args[1:1] = ["--excludefile", ex]
        subprocess.run(args, capture_output=True, timeout=1800, check=True)
        return parse_gnmap(Path(out).read_text())
