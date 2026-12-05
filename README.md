# netmon

Lightweight, read-only security monitor for a home network.

```
collectors ──> events (SQLite) ──> rules + dedup ──> incidents NS-MMDD-NNN ──> notifiers
(MikroTik, nmap, syslog)                                                       (log, Telegram)
```

- **Deterministic core** — works with no AI, no cloud, stdlib + `httpx` + `pyyaml`.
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
| `router_login_failure` | router syslog | `login failure` |
| `port_scan` | router syslog | `PORTSCAN` / `port scan` |

The first run of each collector silently records a baseline. Repeats of the same rule+subject within a window
are merged into one incident (`count` goes up, one notification).

## Usage

```
netsec list [-a]          # open (or all) incidents
netsec show NS-1205-003   # incident with its events
netsec ack NS-1205-003
netsec devices
netsec collect            # one collector pass (run from a timer)
netsec syslog             # syslog watcher (UDP, or tail a file in shadow mode)
netsec import-legacy DIR  # import known_macs.txt / known.txt baselines
```

Config: `/etc/netmon/config.yaml` (or `NETMON_CONFIG`, or `-c`), see [config.example.yaml](config.example.yaml).
Secrets come from the environment, see [.env.example](.env.example).

## Install

Docker (host networking, `NET_RAW`/`NET_ADMIN` only, non-root): see
[docker-compose.example.yml](docker-compose.example.yml).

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

## License

MIT
