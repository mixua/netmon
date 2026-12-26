# Architecture

```
            ┌──────────── collectors ────────────┐
 routers ──>│ mikrotik (SSH, read-only user)     │
 nmap    ──>│ ports (nmap -F, or a gnmap file)   │──> events ──> rules/dedup ──> incidents ──> notifiers
 syslog  ──>│ syslog (UDP, or tail a log file)   │      (SQLite)                 NS-MMDD-NNN   log / Telegram
  probe   ──>│ probe (TCP connect to `watch`)     │
  Dahua   ──>│ dahua (NVR JSON-RPC, read-only)   │
  airOS   ──>│ airos (web session, brmacs.cgi)    │
            └────────────────────────────────────┘
```

Web hosts run `deploy/netmon-weblog.py` (timer): `NM-WEB` datagrams to the syslog watcher, accepted only from `web.sources`, become `web_*` incidents.

## Data model (SQLite, `/var/lib/netmon/netmon.db`)

| table | purpose |
|---|---|
| `devices` | MAC inventory: last IP, name, first/last seen, source (`mikrotik` / `legacy`) |
| `ports` | ports seen per `(ip, port)`, history |
| `device_ports` | known-port baseline per device: MAC, or IP when the MAC is unknown |
| `arp_watch` | last MAC per watched IP (iot / infra / static leases) |
| `port_forwards` | enabled dstnat rules per router (baseline for `port_forward`) |
| `dhcp_leases` | last MAC the router leased each IP to, private MACs included (who holds the IP now) |
| `iot_dests` | external addresses tried by IoT-list devices, from the hourly poll and `NM-IOTNEW` lines (baseline for `iot_new_destination`) |
| `watch` | consecutive probe misses and last success per watched IP |
| `device_info` | Dahua NVR version (`nvr`) and per-channel camera identity/state (`chN`) |
| `wifi_clients` | Wi-Fi clients per AP and band (Archer); inventory only, no rule uses it yet |
| `radio_macs` | MACs seen in each airOS radio's bridge table |
| `events` | every raw observation that matched a rule, JSON payload, linked to an incident |
| `incidents` | `NS-MMDD-NNN`, rule, key (`rule:subject`), severity, status (`open`/`acked`), count; AI triage in `ai_risk`, `ai_summary`, `ai_next`, `ai_cost`, owner `resolution` (`mine` / `guest`), added by migration on older DBs |
| `ai_usage` | every model call: time, purpose, incident, model, cost (budget source) |
| `mutes` | rule + device keys muted in Telegram, until when, and the severity at that time |
| `ai_state` | tiny key/value (`budget_notice` = day the cap notice was sent, `tg_offset` = Telegram update offset) |
| `tg_messages` | Telegram alert `message_id` -> incident, so replies and buttons find the incident |
| `investigations` | AI investigation / challenge reports: incident, kind, model, report, risk, cost |

**Incident IDs** — `NS-` + local month/day + a three-digit counter. The counter keeps growing for the same
`MMDD` across years, so IDs never collide.

**Dedup** — an event whose `rule:subject` matches an *open* incident last seen within the rule's window is merged
into it (`count += 1`, no new notification). Windows: syslog rules 1 h, `new_port` 6 h, `new_device` 24 h (the syslog DHCP rule and the collector share one key), other collector rules 24 h.
Acked incidents never absorb new events.

**Baselines** — the first pass of a collector against an empty table records what it sees without alerting.
State rules (`neighbor_extra_mac`, `device_gone`, `camera_disconnected`) are the exception: they describe a current condition, so they
fire from the first pass and repeat once per window while it lasts.
`netsec import-legacy` seeds baselines from an older monitor's text files.

**IoT destinations** — netmon only reads the `mikrotik.iot_dst_list` address list; the router must have a rule
that fills it, e.g. (placeholders):

```
/ip firewall filter add chain=forward src-address-list=CAMERAS dst-address-list=!LAN-NETS connection-state=new action=add-dst-to-address-list address-list=IOT-DST address-list-timeout=1d comment=netmon place-before=<the cameras drop rule>
# names the device: logs one line per address that is not in IOT-DST yet (place both before the rule above)
/ip firewall filter add chain=forward src-address-list=CAMERAS dst-address-list=!LAN-NETS connection-state=new action=jump jump-target=nm-iot comment="netmon: iot new dst" place-before=<the rule above>
/ip firewall filter add chain=nm-iot dst-address-list=!IOT-DST action=log log-prefix=NM-IOTNEW comment="netmon: iot new dst"
/system logging add topics=firewall action=<syslog action>
```

## AI layer

`ai.py`: OpenRouter client (ZDR, usage cost), budget guard over `ai_usage`, pseudonymisation, triage. `notify`
triages a new incident first (bounded by `ai.timeout`) and falls back to the plain alert on any failure.
`investigate.py`: tool-calling loop (OpenRouter `tools`) over read-only SQL tools, max 6 rounds, capped by
`ai.budget.investigation`; a second model critiques reports with risk >= 4. `bot.py`: owner-only Telegram bot. `review.py`: weekly summary (`skills/review`). `mqtt.py`: stdlib MQTT publisher + Home Assistant discovery. `mcp.py`: read-only MCP server (own `mode=ro` connection). `directory.py`: read-only subscriber JSON (mtime-cached) for zones, alert names, AI redaction.
Prompts are `skills/<name>/SKILL.md` (`NETMON_SKILLS` overrides the folder, the Docker image sets it).

## Processes

- `netsec collect` — one pass of MikroTik (leases, ARP, NAT) + ports + Dahua + airOS collectors, run by a timer
  (hourly). Each collector is isolated: a failure is logged and the next one runs.
- `netsec probe` — TCP reachability of `watch` devices, every 5 minutes (`netsec-probe.timer`).
- `netsec syslog` — long-running syslog watcher.
- `netsec review` — weekly AI review to Telegram (`netsec-review.timer`, Mondays); `netsec ha` — HA sensors over MQTT every 5 minutes (`netsec-ha.timer`); `netsec github` — incidents to issues of a private repo (`netsec-github.timer`).
- `netsec mcp` — stdio MCP server, started on demand by the client in a throwaway read-only container (`deploy/netmon-mcp`).
- `netsec bot` — long-running Telegram bot (buttons, commands, auto-investigation of risk >= 4); the core works without it.

All of them write to the same SQLite file (WAL mode, `BEGIN IMMEDIATE` per event).

## Shadow mode

To run next to an existing monitor without disturbing it:

- `ports.gnmap_file` — read the existing scanner's output instead of scanning again (fragile IoT devices may crash
  when scanned twice);
- `syslog.log_file` — in UDP mode, also append raw datagrams in the legacy line format (cut-over);
- `syslog.file` — tail the log the existing receiver writes instead of binding the UDP port;
- `notify.mode: log` — alerts go to the journal only, until a dedicated test chat exists.

## Roadmap

1. Skeleton, core, legacy collectors, shadow mode *(done)*.
2. *(in progress)* Done: zones, syslog rules (router logins, rogue DHCP, public-to-home, DHCP leases), ARP change,
   UPnP/port forwards, device-gone probe, Dahua identity, PtP radio checks. Planned: Wi-Fi AP clients (Archer),
   gateway spoofing, brute force. Original scope: Wi-Fi AP clients, DHCP log, camera/NVR safe probes, PtP radio checks, zones, ARP/gateway spoofing, rogue DHCP,
   device-gone, brute force, UPnP port forwards.
3. AI layer (OpenRouter, hard budget, triage *(done)*, investigations), Telegram bot.
4. Weekly review, MQTT/Home Assistant sensors, MCP server *(done)*.
