"""netsec: query incidents/devices, run collectors."""

import argparse
import contextlib
import io
import json
import logging
import os
import sys
import time
from pathlib import Path

from . import ai, bot, config, db, github, mcp, mqtt, pipeline, review


def _t(ts: int | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def _named(fn):
    """Owner-facing output: names before IPs, pseudonyms resolved (same as Telegram)."""

    def run(con, a, cfg):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(con, a, cfg)
        sys.stdout.write(pipeline.display(cfg, buf.getvalue(), con))

    return run


@_named
def cmd_list(con, a, cfg):
    q = "SELECT * FROM incidents" + ("" if a.all else " WHERE status = 'open'")
    for r in con.execute(q + " ORDER BY created DESC LIMIT ?", (a.limit,)):
        print(f"{r['id']}  {_t(r['last_seen'])}  {r['severity']:<8} {r['status']:<6} x{r['count']:<4} {r['title']}")


@_named
def cmd_show(con, a, cfg):
    r = con.execute("SELECT * FROM incidents WHERE id = ?", (a.id.upper(),)).fetchone()
    if not r:
        sys.exit(f"no incident {a.id}")
    print(
        f"{r['id']}  {r['title']}\nrule={r['rule']} key={r['key']} severity={r['severity']} "
        f"status={r['status']} count={r['count']}\ncreated={_t(r['created'])} last_seen={_t(r['last_seen'])}"
    )
    if r["ai_risk"] is not None:
        print(f"ai: risk {r['ai_risk']}/5  {r['ai_summary']}\n    next: {r['ai_next']}  (${r['ai_cost']:.4f})")
    for i in con.execute("SELECT * FROM investigations WHERE incident_id = ? ORDER BY id", (r["id"],)):
        print(f"{i['kind']} {_t(i['ts'])} {i['model']} risk={i['risk']} ${i['cost']:.4f}\n{i['report']}")
    print("events:")
    for e in con.execute("SELECT * FROM events WHERE incident_id = ? ORDER BY ts", (r["id"],)):
        print(f"  {_t(e['ts'])}  {e['source']}/{e['kind']}  {e['subject']}  {e['data']}")


def cmd_ai_usage(con, a, cfg):
    now, b = time.time(), cfg["ai"]["budget"]
    print(
        f"today ${ai.spent(con, ai.start_of(now, False)):.4f} / ${b['day']:g}  "
        f"month ${ai.spent(con, ai.start_of(now, True)):.4f} / ${b['month']:g}  "
        f"left ${max(ai.budget_left(con, cfg, now), 0):.4f}"
    )


def cmd_ai_smoke(con, a, cfg):
    """One tiny real call per configured model (tools attached where used with tools); run before a deploy."""
    if not ai.enabled(cfg):
        sys.exit(2)
    from . import investigate

    models = cfg["ai"]["models"]
    with_tools = {models.get(k) for k in ("investigate", "deep", "fallback")}
    bad = False
    for m in dict.fromkeys(filter(None, models.values())):
        msgs = [{"role": "system", "content": "Reply with OK."}, {"role": "user", "content": "ping"}]
        try:
            _, cost = ai.chat_tools(cfg, m, msgs, investigate.SCHEMAS if m in with_tools else None, 16)
            ai.record_usage(con, "smoke", None, m, cost, time.time())
            print(f"OK {m} ${cost:.4f}")
        except ai.AIError as e:
            bad = True
            print(f"FAIL {m} {e}")
    if bad:
        sys.exit(1)


def cmd_ack(con, a, cfg):
    n = con.execute("UPDATE incidents SET status = 'acked' WHERE id = ?", (a.id.upper(),)).rowcount
    print("ok" if n else f"no incident {a.id}")


def cmd_devices(con, a, cfg):
    wifi = {
        r["mac"]: f"{r['ap']}/{r['band']}"
        for r in con.execute("SELECT * FROM wifi_clients ORDER BY last_seen")  # latest AP wins
    }
    for r in con.execute("SELECT * FROM devices ORDER BY last_seen DESC"):
        print(
            f"{r['mac']}  {r['ip'] or '-':<15} {_t(r['first_seen'])}  {_t(r['last_seen'])}  "
            f"{r['source']:<8} {wifi.get(r['mac'], '-'):<20} {r['name'] or ''}"
        )


def cmd_collect(con, a, cfg):
    print(json.dumps(pipeline.collect_once(con, cfg)))


def cmd_probe(con, a, cfg):
    print(json.dumps(pipeline.probe_once(con, cfg)))


def cmd_syslog(con, a, cfg):
    pipeline.run_syslog(con, cfg)


def cmd_bot(con, a, cfg):
    bot.run(con, cfg)


def cmd_ha(con, a, cfg):
    m = cfg["mqtt"]
    if not m["host"]:
        print("mqtt disabled")
        return
    msgs = mqtt.ha_messages(con, cfg, time.time())
    try:
        mqtt.publish(
            m["host"], m["port"], os.environ.get("NETMON_MQTT_USER"), os.environ.get("NETMON_MQTT_PASSWORD"), msgs
        )
    except (OSError, ValueError) as e:
        logging.getLogger("netmon").error("mqtt publish failed: %s", type(e).__name__)  # no details: may hold secrets
        sys.exit(1)
    print(f"published {len(msgs)} messages")


def cmd_review(con, a, cfg):
    if a.dry_run:
        now = time.time()
        print(review.context(con, cfg, now - a.days * 86400, now))
    elif review.weekly(con, cfg, a.days) is None:
        sys.exit("review skipped")


def cmd_github(con, a, cfg):
    try:
        print(github.sync(con, cfg))
    except RuntimeError as e:
        sys.exit(f"github sync failed: {e}")


def cmd_mcp(con, a, cfg):
    mcp.run(cfg)


def cmd_import_legacy(con, a, cfg):
    """Imports legacy known_macs.txt (mac<TAB>ip<TAB>name) and known.txt ("ip port") as baselines."""
    d, now, nd, np_ = Path(a.dir), int(time.time()), 0, 0
    if (f := d / "known_macs.txt").exists():
        for ln in f.read_text().splitlines():
            p = (ln.split("\t") + ["", ""])[:3]
            if p[0]:
                nd += con.execute(
                    "INSERT OR IGNORE INTO devices (mac, ip, name, first_seen, last_seen, source) "
                    "VALUES (?, ?, ?, ?, ?, 'legacy')",
                    (p[0].upper(), p[1], p[2], now, now),
                ).rowcount
    if (f := d / "known.txt").exists():
        for ln in f.read_text().splitlines():
            p = ln.split()
            if len(p) == 2 and p[1].isdigit():
                np_ += con.execute(
                    "INSERT OR IGNORE INTO ports (ip, port, first_seen, last_seen) VALUES (?, ?, ?, ?)",
                    (p[0], int(p[1]), now, now),
                ).rowcount
    print(f"imported {nd} devices, {np_} ports")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netsec")
    ap.add_argument("-c", "--config")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("list", help="incidents (open by default)")
    s.add_argument("-a", "--all", action="store_true")
    s.add_argument("-n", "--limit", type=int, default=50)
    s.set_defaults(fn=cmd_list)
    for name, fn in (("show", cmd_show), ("ack", cmd_ack)):
        s = sub.add_parser(name)
        s.add_argument("id")
        s.set_defaults(fn=fn)
    sub.add_parser("ai-usage", help="AI spend vs budget").set_defaults(fn=cmd_ai_usage)
    sub.add_parser("ai-smoke", help="one tiny call per AI model (pre-deploy check)").set_defaults(fn=cmd_ai_smoke)
    sub.add_parser("devices").set_defaults(fn=cmd_devices)
    sub.add_parser("collect", help="one collector pass (timer)").set_defaults(fn=cmd_collect)
    sub.add_parser("probe", help="reachability probe of watched devices (timer)").set_defaults(fn=cmd_probe)
    sub.add_parser("syslog", help="syslog watcher daemon").set_defaults(fn=cmd_syslog)
    sub.add_parser("bot", help="Telegram bot daemon").set_defaults(fn=cmd_bot)
    sub.add_parser("ha", help="publish Home Assistant sensors over MQTT (timer)").set_defaults(fn=cmd_ha)
    s = sub.add_parser("github", help="incidents to issues of a private GitHub repo (timer)")
    s.set_defaults(fn=cmd_github)
    s = sub.add_parser("review", help="weekly AI review (timer)")
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--dry-run", action="store_true", help="print the redacted context, no model call")
    s.set_defaults(fn=cmd_review)
    sub.add_parser("mcp", help="read-only MCP server on stdin/stdout").set_defaults(fn=cmd_mcp, nodb=True)
    s = sub.add_parser("import-legacy", help="import legacy netmon baselines")
    s.add_argument("dir")
    s.set_defaults(fn=cmd_import_legacy)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs may carry session tokens
    cfg = config.load(a.config)
    a.fn(None if getattr(a, "nodb", False) else db.connect(cfg["db"]), a, cfg)  # mcp opens the DB read-only itself


if __name__ == "__main__":
    main()
