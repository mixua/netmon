# Architecture

```
            ┌──────────── collectors ────────────┐
 routers ──>│ mikrotik (SSH, read-only user)     │
 nmap    ──>│ ports (nmap -F, or a gnmap file)   │──> events ──> rules/dedup ──> incidents ──> notifiers
 syslog  ──>│ syslog (UDP, or tail a log file)   │      (SQLite)                 NS-MMDD-NNN   log / Telegram
            └────────────────────────────────────┘
```

## Data model (SQLite, `/var/lib/netmon/netmon.db`)

| table | purpose |
|---|---|
| `devices` | MAC inventory: last IP, name, first/last seen, source (`mikrotik` / `legacy`) |
| `ports` | open-port baseline `(ip, port)` |
| `events` | every raw observation that matched a rule, JSON payload, linked to an incident |
| `incidents` | `NS-MMDD-NNN`, rule, key (`rule:subject`), severity, status (`open`/`acked`), count |

**Incident IDs** — `NS-` + local month/day + a three-digit counter. The counter keeps growing for the same
`MMDD` across years, so IDs never collide.

**Dedup** — an event whose `rule:subject` matches an *open* incident last seen within the rule's window is merged
into it (`count += 1`, no new notification). Windows: syslog rules 1 h, `new_port` 6 h, `new_device` 24 h.
Acked incidents never absorb new events.

**Baselines** — the first pass of a collector against an empty table records what it sees without alerting.
`netsec import-legacy` seeds baselines from an older monitor's text files.

## Processes

- `netsec collect` — one pass of MikroTik + port collectors, run by a timer (hourly).
- `netsec syslog` — long-running syslog watcher.

Both write to the same SQLite file (WAL mode, `BEGIN IMMEDIATE` per event).

## Shadow mode

To run next to an existing monitor without disturbing it:

- `ports.gnmap_file` — read the existing scanner's output instead of scanning again (fragile IoT devices may crash
  when scanned twice);
- `syslog.file` — tail the log the existing receiver writes instead of binding the UDP port;
- `notify.mode: log` — alerts go to the journal only, until a dedicated test chat exists.

## Roadmap

1. Skeleton, core, legacy collectors, shadow mode *(this release)*.
2. Wi-Fi AP clients, DHCP log, camera/NVR safe probes, PtP radio checks, zones, ARP/gateway spoofing, rogue DHCP,
   device-gone, brute force, UPnP port forwards.
3. AI layer (OpenRouter, hard budget, triage, investigations), Telegram bot.
4. Weekly review, MQTT/Home Assistant sensors, MCP server.
