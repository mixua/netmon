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

# block/log rules of the public -> home bridge: disabled|packets|bytes|position (read-only)
_FW_ROW = (
    ' do={:local i ""; :do {:set i [:find [/ip firewall filter find] $r]} on-error={};'
    ' :put ("%s|" . [/ip firewall filter get $r disabled] . "|" . [/ip firewall filter get $r packets]'
    ' . "|" . [/ip firewall filter get $r bytes] . "|" . $i)}'
)
FW = (
    ':foreach r in=[/ip firewall filter find where comment~"public -> home"]' + _FW_ROW % "blk"
    + ';:foreach r in=[/ip firewall filter find where log-prefix="NM-PUB2HOME"]' + _FW_ROW % "log"
    + ';:put "END"'
)  # fmt: skip

MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def ssh(router: str, user: str, key: str | None, command: str, timeout: int = 60) -> str:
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
    r = subprocess.run([*args, f"{user}@{router}", command], capture_output=True, text=True, timeout=timeout)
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


def parse_fw(out: str) -> dict:
    """{block: {present, enabled, packets, index}, log: {present, packets}} from the FW query output."""
    rows: dict[str, list] = {"blk": [], "log": []}
    for ln in out.splitlines():
        f = (ln.strip().split("|") + [""] * 5)[:5]
        if f[0] in rows:
            rows[f[0]].append(f)
    num = lambda v: int(v) if v.isdigit() else 0  # noqa: E731
    b, lg = rows["blk"], rows["log"]
    return {
        "block": {
            "present": bool(b),
            "enabled": any(r[1] == "false" for r in b),
            "packets": sum(num(r[2]) for r in b),
            "index": b[0][4] if b else "",
        },
        "log": {"present": bool(lg), "packets": sum(num(r[2]) for r in lg)},
    }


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


def collect(cfg: dict) -> tuple:
    """Returns (devices, static_ips, arp_pairs, {router: nat_rules}, routers_answered, {router: iot_dst_addresses},
    {router: fw_state})."""
    mt = cfg["mikrotik"]
    leases, arps, nat, iot, fw, ok = [], [], {}, {}, {}, 0
    for router in mt["routers"]:
        lo = ssh(router, mt["user"], mt["key"], LEASES)
        ao = ssh(router, mt["user"], mt["key"], ARP)
        no = ssh(router, mt["user"], mt["key"], NAT + ';:put "END"')
        nat_ok = no.rstrip().endswith("END")
        no = no.rstrip().removesuffix("END")
        io = ssh(router, mt["user"], mt["key"], IOT_DST % mt["iot_dst_list"] + ';:put "END"')
        fo = ssh(router, mt["user"], mt["key"], FW)
        ok += bool(lo or ao)
        leases.append(lo)
        arps.append(ao)
        if (lo or ao) and nat_ok:  # empty output of a successful command = no dstnat rules
            nat[router] = parse_nat(no)
        if (lo or ao) and io.rstrip().endswith("END"):
            iot[router] = {
                a for ln in io.rstrip().removesuffix("END").split() if not _in_home(a := ln.strip(), cfg["home_net"])
            }
        if fo.rstrip().endswith("END"):  # failed read keeps the last stored state
            fw[router] = parse_fw(fo)
    devices, static, arp = parse("\n".join(leases), "\n".join(arps), cfg["home_net"])
    return devices, static, arp, nat, ok, iot, fw


def host(router: str, user: str, key: str | None, mac: str | None, ip: str | None) -> dict:
    """Read-only view of one host: ARP entry, DHCP lease and bridge host entry (raises OSError if SSH fails)."""
    ip = str(ipaddress.ip_address(ip)) if ip else None
    if mac and not MAC_RE.match(mac := mac.upper()):
        raise ValueError("bad mac")
    cmd = ""
    if ip or mac:
        sel = f'address="{ip}"' if ip else f'mac-address="{mac}"'
        cmd += (
            f':foreach x in=[/ip arp find where {sel}] do={{:local t "";'
            " :do {:set t [/ip arp get $x status]} on-error={};"
            f' :put ("arp|" . [/ip arp get $x mac-address] . "|" . [/ip arp get $x interface] . "|" . $t)}};'
        )
    if mac:
        cmd += (
            f':foreach l in=[/ip dhcp-server lease find where mac-address="{mac}"] do={{:local h ""; :local s "";'
            " :do {:set h [/ip dhcp-server lease get $l host-name]} on-error={};"
            " :do {:set s [/ip dhcp-server lease get $l last-seen]} on-error={};"
            ' :put ("lease|" . [/ip dhcp-server lease get $l status] . "|" . $s . "|" . $h'
            ' . "|" . [/ip dhcp-server lease get $l server])};'
            f':foreach b in=[/interface bridge host find where mac-address="{mac}"] do={{'
            ':put ("host|" . [/interface bridge host get $b on-interface]'
            ' . "|" . [/interface bridge host get $b bridge])};'
        )
    out = ssh(router, user, key, cmd + ':put "END"', timeout=12)
    if not out.rstrip().endswith("END"):
        raise OSError("router unreachable")
    names = {
        "arp": ("mac", "interface", "status"),
        "lease": ("status", "last_seen", "host_name", "server"),
        "host": ("on_interface", "bridge"),
    }
    res: dict = {}
    for ln in out.splitlines():
        kind, *f = ln.strip().split("|")
        if kind in names:
            res.setdefault(kind, []).append(dict(zip(names[kind], f, strict=False)))
    return res
