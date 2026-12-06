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

# dynamic|disabled|protocol|dst-port|to-addresses|to-ports (read-only)
NAT = (
    ":foreach n in=[/ip firewall nat find where chain=dstnat] do={:put ([/ip firewall nat get $n dynamic]"
    ' . "|" . [/ip firewall nat get $n disabled] . "|" . [/ip firewall nat get $n protocol]'
    ' . "|" . [/ip firewall nat get $n dst-port] . "|" . [/ip firewall nat get $n to-addresses]'
    ' . "|" . [/ip firewall nat get $n to-ports])}'
)

# addresses in the list the router fills from IoT traffic (read-only)
IOT_DST = (
    ":foreach a in=[/ip firewall address-list find where list=%s] do={:put [/ip firewall address-list get $a address]}"
)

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
    return r.stdout.replace("\r", "") if r.returncode == 0 else ""


def _in_home(addr: str, home_net: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(home_net)
    except ValueError:  # CIDR/hostname entries are kept
        return False


def is_randomized(mac: str) -> bool:
    # locally administered bit: phones rotate these, too noisy to alert on
    return mac[1] in "2367ABEF"


def parse_nat(out: str) -> set[str]:
    """Enabled dstnat rules as 'proto|dst-port|to-addr|to-port' (+ '|upnp' when dynamic)."""
    rules = set()
    for ln in out.splitlines():
        f = (ln.strip().split("|") + [""] * 6)[:6]
        if ln.strip() and f[1] == "false":
            rules.add("|".join(f[2:6]) + ("|upnp" if f[0] == "true" else ""))
    return rules


def parse(lease_out: str, arp_out: str, home_net: str) -> tuple[dict, set[str], list[tuple[str, str]]]:
    """Returns ({mac: (ip, name)} for home_net, {static lease IPs in home_net}, [(ip, mac)] ARP pairs)."""
    net = ipaddress.ip_network(home_net)
    devices: dict[str, tuple[str, str]] = {}
    static: set[str] = set()
    arp: list[tuple[str, str]] = []

    def in_net(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in net
        except ValueError:
            return False

    rows = [(ln.split("|") + ["", "", ""])[:4] for ln in lease_out.splitlines() if ln.strip()]
    arp_rows = [(*(ln.split("|") + [""])[:2], "", "") for ln in arp_out.splitlines() if ln.strip()]
    for mac, ip, _, _ in arp_rows:
        mac, ip = mac.strip().upper(), ip.strip()
        if MAC_RE.match(mac) and in_net(ip):
            arp.append((ip, mac))
    rows += arp_rows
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
    return devices, static, arp


def collect(cfg: dict) -> tuple[dict, set[str], list[tuple[str, str]], dict[str, set[str]], int, dict[str, set[str]]]:
    """Returns (devices, static_ips, arp_pairs, {router: nat_rules}, routers_answered, {router: iot_dst_addresses})."""
    mt = cfg["mikrotik"]
    leases, arps, nat, iot, ok = [], [], {}, {}, 0
    for router in mt["routers"]:
        lo = ssh(router, mt["user"], mt["key"], LEASES)
        ao = ssh(router, mt["user"], mt["key"], ARP)
        no = ssh(router, mt["user"], mt["key"], NAT + ';:put "END"')
        nat_ok = no.rstrip().endswith("END")
        no = no.rstrip().removesuffix("END")
        io = ssh(router, mt["user"], mt["key"], IOT_DST % mt["iot_dst_list"] + ';:put "END"')
        ok += bool(lo or ao)
        leases.append(lo)
        arps.append(ao)
        if (lo or ao) and nat_ok:  # empty output of a successful command = no dstnat rules
            nat[router] = parse_nat(no)
        if (lo or ao) and io.rstrip().endswith("END"):
            iot[router] = {
                a for ln in io.rstrip().removesuffix("END").split() if not _in_home(a := ln.strip(), cfg["home_net"])
            }
    devices, static, arp = parse("\n".join(leases), "\n".join(arps), cfg["home_net"])
    return devices, static, arp, nat, ok, iot
