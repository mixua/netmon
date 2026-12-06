# Project rules

The agreed rules and roadmap this project is reviewed against (by people and by the CI AI reviewers).
Private specifics (addresses, devices, topology) are deliberately not here and must never be.

## Hard rules

1. **Public repo, no network data.** No real IPs, MACs, hostnames, device names, domains, logs, inventories or
   secrets. Examples and fixtures use RFC 5737 IPs and RFC 7042 MACs only. Real config/data live on the monitoring
   host (`/etc/netmon`, `/var/lib/netmon`).
2. **Read-only monitoring.** Collectors only read (read-only router user, safe probes). No automatic blocking or
   config changes; anything beyond read-only is a proposal for the owner.
3. **Gentle on fragile devices.** No repeated or aggressive scans; known-fragile devices are excluded or probed
   only with known-safe requests.
4. **Deterministic core first.** Collectors -> events -> rules/dedup -> incidents `NS-MMDD-NNN` -> notifiers must
   work with AI disabled or out of budget.
5. **AI agents are boxed.** No arbitrary shell; only predefined read-only tools. New capabilities arrive as a PR and
   are applied after owner approval.
6. **Budget.** Runtime AI: $10/month, $1/day, $0.30 per investigation, tracked from OpenRouter `usage`; on cap fall
   back to deterministic-only. CI review: cheap models first, a strong model only to confirm blockers.
7. **Privacy.** OpenRouter with zero-data-retention providers only; pseudonymise third parties before sending to a
   model; never send traffic content; 30-day retention for third-party data.

## Engineering conventions

- Python 3.11; dependencies limited to stdlib + `httpx` + `pyyaml`, plus `cryptography` for encrypted device protocols
  (anything else needs a reason in the PR).
- SQLite; Docker with host networking, only `NET_RAW`/`NET_ADMIN`, non-root, must not touch host networking.
- Minimal code: no speculative abstractions; one runnable test for non-trivial logic; short one-line comments.
- Commits: owner's identity, short human one-line messages, no AI attribution trailers.
- Bot help is always current: every Telegram command lives in `bot.COMMANDS` (it drives `/help`, the Telegram menu
  and what the bot accepts); behaviour changes visible to the owner (buttons, automatic actions, budget) update
  `bot.help_text` in the same change.
- Secrets only via environment / files outside the repo; never logged.

## Roadmap

1. Skeleton, CI, docs, incident core, legacy collectors, `netsec` CLI, shadow mode next to the old scripts.
2. Collectors: Wi-Fi AP clients, router DHCP log, camera/NVR safe probes, PtP radios; zones (home / iot / neighbors
   / public); detections: new device, new port, router admin logins, ARP/gateway spoofing, rogue DHCP, device gone,
   brute force, UPnP port forwards; router connection logging (owner-approved).
3. AI layer: OpenRouter client, budget guard, triage of every incident, Telegram bot (mine / guest / investigate,
   /investigate, /challenge, /ack, /status), investigations with a second-model critique for high risk.
4. Weekly review, MQTT/Home Assistant sensors, MCP server, switch off the legacy scripts.
5. Private subscriber-directory module (kept out of this repo).
