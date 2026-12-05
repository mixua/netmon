# Threat model — home network

Generic model for a home network with mixed trust. It describes zones and threats, not any real network.

## Assets

- Home computers, phones, NAS, home-automation server and their credentials.
- Cameras and video recorder (video of the household, often old firmware).
- Routers and access points (whoever controls them controls all traffic).
- Internet uplink (abuse = legal and reputational risk for the owner).

## Zones

| zone | who | trust | expected behaviour |
|---|---|---|---|
| **home** | owner's computers, phones, servers | high | any new device is notable |
| **iot** | cameras, recorder, smart plugs, inverters, panels | low (vendor firmware) | fixed set of ports and destinations; changes are notable |
| **neighbors** | households sharing the uplink over radio links | untrusted | one router per household, internet only, never talks to home/iot |
| **public** | guest / shared network | untrusted, high churn | internet only; new phones are normal |

## Threats and detections

| threat | zone(s) | signal | status |
|---|---|---|---|
| Unknown device joins the LAN | home, iot | new MAC in DHCP/ARP | v0.1 |
| Device starts exposing a service (backdoor, misconfig, firmware change) | home, iot | new open port | v0.1 |
| Router credential guessing | all | syslog `login failure` | v0.1 |
| Port scanning | all | router scan detection | v0.1 |
| Router admin login from unexpected place | all | syslog successful login | planned |
| ARP / gateway spoofing (MITM) | all | gateway MAC change, duplicate IP | planned |
| Rogue DHCP server | public, neighbors | DHCP offers from unknown server | planned |
| Neighbour bridges extra devices into the LAN | neighbors | >1 MAC behind a radio link | planned |
| Neighbour/public host reaches home or iot | neighbors, public | router connection log | planned |
| Camera / recorder goes offline (tamper, failure) | iot | device gone | planned |
| IoT device phones home to a new destination | iot | new outbound destination | planned |
| UPnP opens an internet port forward | all | router NAT table | planned |
| Known-vulnerable firmware | iot | version vs CVE feed | later |

## Principles

- **Read-only.** The monitor uses read-only accounts and never changes device configuration; blocking or fixes
  are proposals for a human.
- **Gentle probing.** Some IoT devices crash or reboot on scans or config API calls; such devices are excluded from
  scans and only probed with known-safe requests.
- **Plaintext management.** Some devices (old radios, cameras) only offer HTTP logins; their read-only
  credentials can be sniffed on the LAN, so they get dedicated low-privilege accounts and are never reused.
- **No traffic content.** Only metadata (MACs, IPs, ports, log lines).
- **Data stays local.** Inventories and logs stay on the monitoring host; anything sent to an AI provider is
  minimised and pseudonymised, and only to zero-retention providers.
- **Fail quiet, not open.** If a source is unreachable the collector skips the pass and keeps its baseline
  instead of raising a flood of false incidents.
