# netmon

Lightweight, read-only security monitor for a home network.

```
collectors ──> events (SQLite) ──> rules + dedup ──> incidents NS-MMDD-NNN ──> notifiers
(MikroTik, nmap, syslog)                                                       (log, Telegram)
```

- **Deterministic core** — works with no AI, no cloud, stdlib + `httpx` + `pyyaml` (+ `cryptography` for the Archer protocol).
- **Read-only** — it watches, it never changes router/device config or blocks anything.
- **Code only** — this repo holds no addresses, MACs, logs or inventories. Real config and data live on the
  monitoring host (`/etc/netmon`, `/var/lib/netmon`).

Planned: zone-aware detections (home / iot / neighbours / public), an AI triage layer with a hard budget,
a Telegram bot and an MCP server. See [docs/architecture.md](docs/architecture.md) and
[docs/threat-model.md](docs/threat-model.md).

## Detections (v0.1)

| rule | source | fires when |
|---|---|---|
| `new_device` | MikroTik DHCP leases + ARP | a never-seen, globally-administered MAC appears in the home subnet |
| `new_port` | nmap `-F` (or an existing gnmap file) | a known host opens a port not seen before |
| `router_login_failure` | router syslog | `login failure`; critical after `escalate.router_login_failure` repeats |
| `port_scan` | router syslog | `PORTSCAN` / `port scan` |
| `router_login` | router syslog | a non-service user logs in to a router |
| `rogue_dhcp` | router syslog | RouterOS finds an unknown DHCP server |
| `public_to_home` | router syslog | firewall rule `NM-PUB2HOME` logs public-to-home traffic |
| `new_device` (syslog) | router syslog | a home DHCP server hands a lease to an unknown MAC (merges with the collector) |
| `arp_change` | MikroTik ARP | an IoT/infra/static-lease IP changes MAC |
| `port_forward` | MikroTik NAT | a new enabled dstnat rule (high when UPnP) |
| `iot_new_destination` | MikroTik address list | a new external address appears in the `iot_dst_list` the router fills from IoT traffic |
| `availability` | `netsec probe` + Dahua NVR | one incident per device IP and outage: a watched port stops answering (`watch_misses`) or an NVR channel disconnects; later ups/drops go to the same incident (`count` = drops, 24 h window) and edit its Telegram message, with a new reply at 3 and 10 drops |
| `device_swapped` / `camera_moved` | Dahua NVR JSON-RPC (read-only) | a channel's camera serial/MAC or address changes |
| `firmware_changed` | Dahua NVR JSON-RPC (read-only) | NVR firmware version changes |
| Wi-Fi inventory | TP-Link Archer C80, Cudy APs via LuCI, `NETMON_CUDY_PASSWORD` (read-only) | which AP/band each client uses (`netsec devices`) |
| `web_down` / `web_restart` / `web_error` / `web_missing` / `web_scan` | `netmon-weblog.py` on a web host | a container is not running, restarted (high on OOM), logs 5xx/errors, misses asset files, or is scanned |
| `web_login_failure` | `netmon-weblog.py` (Home Assistant log) | failed login; critical after `escalate.web_login_failure` repeats |
| `neighbor_extra_mac` / `neighbor_new_mac` | airOS bridge MAC table | more MACs than allowed, or a new one, behind a radio bridge |

`new_port` is high severity on `zones.iot` hosts; new ports >= 49152 (dynamic, e.g. phones) on other hosts are stored but not alerted.
Every alert and investigation shows a one-line device profile (kind from hostname/OUI/ports, Wi-Fi AP or cable, zone, first seen);
the OUI vendor comes from nmap's `/usr/share/nmap/nmap-mac-prefixes` when present.

The first run of each collector silently records a baseline. Repeats of the same rule+subject within a window
are merged into one incident (`count` goes up, one notification).

## Usage

```
netsec list [-a]          # open (or all) incidents
netsec show NS-1205-003   # incident with its events
netsec ack NS-1205-003
netsec ai-usage           # AI spend today / this month / budget left
netsec devices
netsec collect            # one collector pass (run from a timer)
netsec probe              # reachability probe of `watch` (timer, every 5 min)
netsec syslog             # syslog watcher (UDP, or tail a file in shadow mode)
netsec ha                 # publish Home Assistant sensors over MQTT (timer, every 5 min)
netsec review [--days N] [--dry-run]  # weekly AI review to Telegram (timer, Mondays)
netsec mcp                # read-only MCP server on stdin/stdout
netsec import-legacy DIR  # import known_macs.txt / known.txt baselines
```

Config: `/etc/netmon/config.yaml` (or `NETMON_CONFIG`, or `-c`), see [config.example.yaml](config.example.yaml).
Secrets come from the environment, see [.env.example](.env.example).

## Install

Docker (host networking, `NET_RAW`/`NET_ADMIN` only, non-root): see
[docker-compose.example.yml](docker-compose.example.yml).

Before restarting the containers on a new image, check that every configured AI model answers (one tiny call each,
needs `ai.enabled` and the key; exit 1 if any fails):
`docker run --rm ... netmon netsec ai-smoke`.

Without Docker: `python3 -m venv /opt/netmon && /opt/netmon/bin/pip install .` and the systemd units in
[deploy/](deploy/).

## Development

```
uv sync
uv run ruff check . && uv run ruff format --check .
uv run pytest
pre-commit install   # gitleaks + a rule that blocks private IPs and MAC addresses
```

Test fixtures use documentation ranges only: IPs from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) and MACs `xx:00:5E:00:53:xx` (RFC 7042). Anything else that looks like a private address or a
MAC is rejected by `.gitleaks.toml`.

## AI layer (stage 3)

Optional and off by default (`ai.enabled`, key in `NETMON_OPENROUTER_KEY`). A new incident is triaged by a cheap
model before it is notified: risk 1-5, a short Ukrainian summary and one next step are stored on the incident and
added to the alert. The core never depends on it: no key, no budget, a timeout or a bad reply just means the
plain alert goes out.

- OpenRouter, zero-data-retention providers only; names in `ai.redact` become `сусід-N` and full MACs are cut to
  the vendor prefix before anything is sent.
- Budget `ai.budget` (month / day / per investigation), tracked from OpenRouter `usage`; on the cap AI switches
  off and one notice is sent per day. Check with `netsec ai-usage`.
- Prompts live in [skills/](skills/) (`skills/<name>/SKILL.md`): `triage`, `investigate`, `challenge`.

### Telegram bot and investigations

With `notify.mode: telegram`, incident alerts carry buttons: ✅ Мій / 👤 Гість (ack, remembered as the incident's
`resolution`) and 🔎 Розслідувати, plus 🔕 7 / 30 days: a mute of that rule + device, closed or repeating incidents included
(events are still recorded, a higher severity than at the time of muting still alerts). `netsec bot` (`deploy/netsec-bot.service`) long-polls Telegram and answers only
the alert chat (`NETMON_TELEGRAM_CHAT_ID`). With `NETMON_TELEGRAM_OWNER_ID` set, only that user's commands and button
taps count, and they may also come from a private chat with the bot, so the alert chat can be a channel; posts in
that channel are commands too (only its admins can post). Being added to any other chat, or a stranger's DM, raises a
`bot_foreign_chat` incident (chat type and name only, never the message text). Commands: `/status`, `/list`, `/show ID`, `/ack ID`, `/mute ID [days]`, `/unmute ID`, `/investigate ID`, `/challenge ID`,
`/deep ID` (rerun with `ai.models.deep`, cap `ai.budget.deep`; also the 🧠 button under a report), `/help`; as a reply to an alert the ID can be omitted (`ack`, `розслідуй`); IDs may be short (`1206-007`, `7`), `/ack 2,1` closes several and a bare number means `/show`.

An investigation is a model loop over read-only database tools (incident, device, ports, radio MACs, NVR, IoT
destinations, syslog lines, Wi-Fi history, AP health, correlated outages) after a deterministic `<evidence>` pack is handed to the model, at most 6 rounds and `ai.budget.investigation` USD. The report (what happened,
evidence, risk N/5, what to do) is stored, shown by `netsec show ID` and posted as a reply to the alert. Open
incidents with triage risk >= 4 are investigated automatically, and a risk >= 4 report gets a second opinion from
`ai.models.challenge`. The bot and the AI can only read and propose: nothing on the network is ever changed.

Each investigation or deep run first does bounded live checks (about 15 s total, no model calls): ping/TCP to known
ports, the router's ARP/DHCP/bridge-host entry for the device and, for APs it used in the last 24 h, whether it is
connected now (plus Cudy AP uptime). The device itself is only pinged or TCP-connected, never queried over HTTP.

#### Wi-Fi events from a Linux AP

For an AP run by the monitoring host itself (wpa_supplicant/hostapd AP mode) a host-side timer copies association
events from the journal to a file the container reads (`ap_journal.file`, `ap_journal.ap` in the config):

```
install -m755 deploy/netmon-apjournal.sh /opt/netmon/bin/
install -m644 deploy/netmon-apjournal.service deploy/netmon-apjournal.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now netmon-apjournal.timer
```

The next `netsec collect` ingests it into `wifi_events` (30 days) and `wifi_clients`.

#### Web containers

On each host with web containers (docker, Python 3.11+) a root timer sends their problems to the syslog watcher:

```
install -D -m755 deploy/netmon-weblog.py /opt/netmon/bin/netmon-weblog.py
install -m644 deploy/netmon-weblog.service deploy/netmon-weblog.timer /etc/systemd/system/
echo '{"netmon": "192.0.2.5:5514", "containers": {"site": "nginx", "ha": "homeassistant"}}' >/etc/netmon-weblog.json
systemctl daemon-reload && systemctl enable --now netmon-weblog.timer
```

Add the address these datagrams come from to `web.sources` in the netmon config, otherwise they are dropped. The
nginx access log format must be `$time_iso8601 $remote_addr $request_method $request_uri $status $body_bytes_sent
"$http_user_agent"`.

### MCP server

`netsec mcp` is a read-only MCP server (stdio; the database is opened `mode=ro`) with tools `list_incidents`,
`show_incident`, `list_devices`, `ai_usage`. Arguments are validated strictly; answers are wrapped as untrusted
data, strings are cut to 2000 chars, env secrets are masked and subscriber names are redacted (`ai.redact` plus the
directory). The process drops `NETMON_*` secrets from its environment at start.

Run it in its own throwaway container with no secrets, no network and the database/config mounted read-only:
install `deploy/netmon-mcp` as `/usr/local/sbin/netmon-mcp` (root-owned) and use a dedicated SSH key that can run
nothing else. On the monitor host, in `~/.ssh/authorized_keys`:

```
restrict,command="sudo -n /usr/local/sbin/netmon-mcp" ssh-ed25519 AAAA... netmon-mcp
```

Then add it to Claude Code (placeholders):

```
claude mcp add --scope user netmon -- ssh -i ~/.ssh/netmon_mcp -o IdentitiesOnly=yes <monitor-host>
```

### Expected events

`syslog.expected` lists events that are normal for a given device, by MAC: `router_login:admin@<MAC>` (the owner's own
logins) and `rogue_dhcp:<MAC>` (e.g. an old Docker Desktop that leaks its internal DHCP). They are recorded and closed
at once without an alert or a model call. Failed logins and the same events from any other device still alert.
A MAC can be forged by a device already on the LAN, so list only what you really expect.

### GitHub issues

With `github.repo` and `NETMON_GITHUB_TOKEN` set, `netsec github` (`netsec-github.timer`, every 5 minutes) keeps one issue
per incident in that repository. It refuses a repository that is not private. Neighbours are written as `сусід-N`,
device-supplied text goes into code blocks. The incident ID in Telegram messages links to its issue (an alert
sent before the issue exists is edited once it does). The sync is one way: closing an issue does not close the incident.

### Home Assistant and weekly review

`netsec ha` publishes MQTT discovery sensors (open incidents, top severity, last incident, new devices, AI cost,
heartbeat) when `mqtt.host` is set. `netsec review` sends a weekly AI summary of the week to Telegram
(`ai.models.review`, prompt `skills/review`). It gets facts on every open incident (device, events, block verdict, last
investigation) and proposes which to close; one button closes them, except critical ones and ones with newer events.
Facts only the owner knows ("the billing server logs in as X every minute") go to `ai.notes`.

## Subscriber directory

Optional (`directory.file`): a JSON list of subscribers (billing system) that netmon only reads and re-reads when the
file changes. `zones.neighbors` (IPs and/or CIDRs, may lie outside `home_net`) lists the neighbour hosts explicitly; if it is empty,
a known active subscriber IP inside `home_net` gets zone `neighbors` instead. Every other IP is `home`.
alert titles show `абонент <name>`,
a new device with a directory MAC is `low`, and radio-bridge MAC alerts name the subscriber. Names and addresses are
pseudonymised before anything goes to AI: `сусід-N` for neighbours (and `ai.redact`), `пристрій-N` for other directory names. The exporter is site-specific and not part of this repo.

The connection part of the line comes only from what the watched APs report. A device that no watched AP lists is
shown without a connection, never guessed as "cable" (it may sit on an AP netmon does not poll). Set
`profile.iot_wifi_only: true` when no IoT device on the network has Ethernet: such devices are then shown as
`Wi-Fi (точка поза наглядом)`.

```json
{"generated": 1760000000, "entries": [
  {"mac": "00:00:5E:00:53:10", "ip": "192.0.2.50", "name": "Ivanov", "address": "Street 1", "active": true}]}
```

`mac`/`ip` may be empty; MACs are case-insensitive. A file older than `directory.max_age` logs a warning but is used.

With an `id` per entry and `directory.admin_url` set (a template with `{id}` or `{mac}`; not `{ip}`, alert text
rewrites bare IPs), every alert about a device that billing knows by MAC carries a `🔗 Білінг:` link to its admin page.
For an IP subject the MAC is the device holding that IP now. The link is shown to the owner only, never sent to AI.

## Device inventory

Optional (`inventory.file`): the owner's own device list, e.g. exported from the Home Assistant device registry
(Sonoff, ESPHome, Tuya ... entries with a MAC). netmon only reads it. When a device's MAC is listed, the profile line
in alerts and reports names it instead of guessing from the hostname/OUI: `🔌 SONOFF BASICR2 «Pump» (HA: Garage)`.
The exporter is site-specific and not part of this repo.

```json
{"generated": 1760000000, "devices": [
  {"mac": "00:00:5E:00:53:30", "name": "Pump", "manufacturer": "SONOFF", "model": "BASICR2", "area": "Garage",
   "integration": "sonoff"}]}
```

## AI review in CI

Every push/PR, after gitleaks passes, two OpenRouter reviewers read the diff
([.github/scripts/ai_review.py](.github/scripts/ai_review.py)):

| reviewer | checks | default model |
|---|---|---|
| plan + quality | change vs [docs/project-rules.md](docs/project-rules.md) roadmap and hard rules, bugs, tests, docs, commits | `deepseek/deepseek-v4.1-flash` |
| security | injection, secrets, data leaks, read-only guarantee, container/CI hardening | `anthropic/claude-haiku-5.5` |
| confirm | re-checks high/critical findings before the job fails | `anthropic/claude-sonnet-5.5` |

Zero-data-retention providers only, $0.25 hard cap per run, cost printed in the review. The job fails only on
confirmed high/critical findings; a provider outage or a missing key (fork PRs) only warns. Models and cap:
`REVIEW_MODEL_PLAN`, `REVIEW_MODEL_SECURITY`, `REVIEW_MODEL_CONFIRM`, `REVIEW_BUDGET_USD`. Setup: a dedicated
OpenRouter key with a credit limit as the `OPENROUTER_API_KEY` repository secret.

## License

MIT
