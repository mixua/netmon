"""MikroTik inventory via SSH as a read-only user (port of legacy macmon.sh / build-hostmap.sh /
static-excludes.sh). One lease query + one ARP query per router."""

import ipaddress
import re
import subprocess

LEASES = (
    ":foreach l in=[/ip dhcp-server lease find] do={:local c [/ip dhcp-server lease get $l comment];"
    " :if ([:len $c]=0) do={:set c [/ip dhcp-server lease get $l host-name]};"
    ' :put ([/ip dhcp-server lease get $l mac-address] . "|" . [/ip dhcp-server lease get $l address]'
    ' . "|" . [/ip dhcp-server lease get $l dynamic] . "|" . $c)}'
)
ARP = ':foreach x in=[/ip arp find] do={:put ([/ip arp get $x mac-address] . "|" . [/ip arp get $x address])}'

MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def ssh(router: str, user: str, key: str | None, command: str) -> str:
    args = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "PubkeyAcceptedKeyTypes=+ssh-rsa",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if key:
        args += ["-i", key]
    r = subprocess.run([*args, f"{user}@{router}", command], capture_output=True, text=True, timeout=60)
    return r.stdout.replace("\r", "")


def is_randomized(mac: str) -> bool:
    # locally administered bit: phones rotate these, too noisy to alert on
    return mac[1] in "2367ABEF"


def parse(lease_out: str, arp_out: str, home_net: str) -> tuple[dict, set[str]]:
    """Returns ({mac: (ip, name)} for home_net, {static lease IPs in home_net})."""
    net = ipaddress.ip_network(home_net)
    devices: dict[str, tuple[str, str]] = {}
    static: set[str] = set()

    def in_net(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in net
        except ValueError:
            return False

    rows = [(ln.split("|") + ["", "", ""])[:4] for ln in lease_out.splitlines() if ln.strip()]
    rows += [(*(ln.split("|") + [""])[:2], "", "") for ln in arp_out.splitlines() if ln.strip()]
    for mac, ip, dynamic, name in rows:
        mac, ip, name = mac.strip().upper(), ip.strip(), name.strip()
        if not in_net(ip):
            continue
        if dynamic == "false":
            static.add(ip)
        if not MAC_RE.match(mac) or is_randomized(mac):
            continue
        cur = devices.get(mac)
        if cur is None or (cur[1] in ("", cur[0]) and name):  # prefer a real name over a bare IP
            devices[mac] = (ip, name or ip)
    return devices, static


def collect(cfg: dict) -> tuple[dict, set[str], int]:
    """Returns (devices, static_ips, routers_answered)."""
    mt = cfg["mikrotik"]
    leases, arps, ok = [], [], 0
    for router in mt["routers"]:
        lo = ssh(router, mt["user"], mt["key"], LEASES)
        ao = ssh(router, mt["user"], mt["key"], ARP)
        ok += bool(lo or ao)
        leases.append(lo)
        arps.append(ao)
    devices, static = parse("\n".join(leases), "\n".join(arps), cfg["home_net"])
    return devices, static, ok
