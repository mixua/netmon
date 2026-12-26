"""Collectors -> events -> incidents -> notifications."""

import ipaddress
import json
import logging
import os
import re
import sqlite3
import time

import httpx

from . import ai, config, db, directory, profile
from .collectors import airos, archer, cudy, dahua, mikrotik, ports, probe, syslog

log = logging.getLogger("netmon")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _names(con, cfg: dict) -> dict:
    """Directory labels by IP, only if active and the device seen on that IP has the billed MAC (IPs get reused)."""
    seen = {r[0]: r[1] for r in con.execute("SELECT ip, mac FROM devices ORDER BY last_seen")}
    subs = {
        e["ip"]: directory.label(e)
        for e in directory.load(cfg)
        if e["ip"] and e.get("active", True) and (not e["mac"] or seen.get(e["ip"], e["mac"]) == e["mac"])
    }
    return {**_dhcp_names(con, cfg), **subs, **cfg["names"]}


def _dhcp_names(con, cfg: dict) -> dict:
    """ip -> name billing learned for the MAC that holds the IP now (devices with private MACs have no other name)."""
    return {
        e["ip"]: e["dhcp_name"]
        for e in directory.load(cfg)
        if e["ip"] and e.get("dhcp_name") and db.current_mac(con, e["ip"]) == e["mac"]
    }


_BARE_IP = re.compile(r"(?<![\d.(])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")  # not already "name (ip)"


def display_names(con, cfg: dict) -> dict:
    """ip -> name for people: billing name (while the billed MAC holds the IP) > DHCP name > config names."""
    seen, out = {}, dict(cfg["names"])
    if con is not None:
        for r in con.execute("SELECT ip, mac FROM devices WHERE ip != '' ORDER BY last_seen"):
            seen[r["ip"]] = r["mac"]
        for ip in seen:
            if name := db.current_name(con, ip):  # not the name of a device that has left this IP
                out[ip] = name
        out |= {ip: n for ip, n in _dhcp_names(con, cfg).items() if ip not in out}
    for e in directory.load(cfg):
        if e["ip"] and e.get("name") and (not e["mac"] or seen.get(e["ip"], e["mac"]) == e["mac"]):
            out[e["ip"]] = e["name"]
    return out


def display(cfg: dict, text: str, con=None, inc=None) -> str:
    """Owner-facing text: real names back instead of AI pseudonyms, and 'name (ip)' for every bare known IP.
    With `inc` the incident's own IP is named after its device, not after whoever got that IP later."""
    own = con is None and cfg["db"] != ":memory:" and os.path.exists(cfg["db"])
    if own:
        con = sqlite3.connect(f"file:{cfg['db']}?mode=ro", uri=True, timeout=5)
        con.row_factory = sqlite3.Row
    try:
        names = display_names(con, cfg)
        mac, sip = profile.subject(inc) if inc is not None else (None, None)
        for ip in {sip} if sip else set(_BARE_IP.findall(inc["title"])) if mac else ():
            if mac and db.current_mac(con, ip) not in (None, mac):
                names[ip] = profile.own_name(con, cfg, mac)
        names = {ip: n for ip, n in names.items() if n}
    except sqlite3.Error:
        names = dict(cfg["names"])
    finally:
        if own:
            con.close()
    text = ai.unredact(cfg, text)
    return _BARE_IP.sub(lambda m: f"{names[m.group(1)]} ({m.group(1)})" if m.group(1) in names else m.group(1), text)


TG_RETRY_DELAYS = (2, 5)  # seconds between attempts after a connection failure


def tg_post(method: str, body: dict, timeout: float = 15) -> httpx.Response:
    """POST to the Bot API; retries only failed connections (the request never left, so no duplicates)."""
    token = os.environ.get("NETMON_TELEGRAM_TOKEN")
    for delay in (*TG_RETRY_DELAYS, None):
        try:
            return httpx.post(f"https://api.telegram.org/bot{token}/{method}", json=body, timeout=timeout)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            if delay is None:
                raise
            time.sleep(delay)
    raise AssertionError("unreachable")


def _body(cfg: dict, chat, text: str, markup=None) -> dict:
    """Telegram message body; every incident ID that has a GitHub issue links to it."""
    text = text[:4000]
    body = {"chat_id": chat, "text": text, "link_preview_options": {"is_disabled": True}}
    if markup:
        body["reply_markup"] = markup
    ids = list(re.finditer(r"\bNS-\d{4}-\d{3,}\b", text))
    if ids and cfg["github"]["repo"] and os.path.exists(cfg["db"]):
        try:
            con = sqlite3.connect(f"file:{cfg['db']}?mode=ro", uri=True, timeout=5)
            try:
                num = dict(con.execute("SELECT incident_id, number FROM gh_issues").fetchall())
            finally:
                con.close()
        except sqlite3.Error:  # a link must never block an alert
            num = {}
        utf16 = lambda s: len(s.encode("utf-16-le")) // 2  # noqa: E731  (Telegram counts UTF-16 units)
        url = f"https://github.com/{cfg['github']['repo']}/issues/"
        body["entities"] = [
            {"type": "text_link", "offset": utf16(text[: m.start()]), "length": len(m[0]), "url": f"{url}{num[m[0]]}"}
            for m in ids
            if m[0] in num
        ][:100]
    return body


def _send(cfg: dict, text: str, what: str, markup=None, reply_to: int | None = None, chat: str | None = None):
    """Telegram message_id (int), True in log mode, None on failure."""
    text, mid = display(cfg, text), True
    if cfg["notify"]["mode"] == "telegram":
        chat = chat or os.environ.get("NETMON_TELEGRAM_CHAT_ID") or cfg["notify"]["telegram_chat_id"]
        body = _body(cfg, chat, text, markup)
        if reply_to:
            body["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
        try:
            r = tg_post("sendMessage", body)
            r.raise_for_status()
            mid = r.json()["result"]["message_id"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            desc = ""
            if isinstance(e, httpx.HTTPStatusError):  # Telegram's reason, e.g. missing channel rights; never the URL
                try:
                    desc = f" {e.response.status_code} {e.response.json().get('description', '')}"
                except ValueError:
                    desc = f" {e.response.status_code}"
            log.error("notify %s failed: %s%s", what, type(e).__name__, desc)  # no URL: it carries the token
            return None
    log.warning("ALERT %s", text)
    return mid


def _edit(cfg: dict, message_id: int, text: str, markup=None, chat: str | None = None):
    """Edit a sent Telegram message: True on success (or unchanged), None on failure."""
    text = display(cfg, text)
    if cfg["notify"]["mode"] != "telegram":
        log.warning("ALERT (update) %s", text)
        return True
    chat = chat or os.environ.get("NETMON_TELEGRAM_CHAT_ID") or cfg["notify"]["telegram_chat_id"]
    body = {**_body(cfg, chat, text, markup), "message_id": message_id}
    try:
        tg_post("editMessageText", body).raise_for_status()
    except (httpx.HTTPError, ValueError) as e:
        desc = ""
        if isinstance(e, httpx.HTTPStatusError):
            try:
                desc = e.response.json().get("description", "")
            except ValueError:
                pass
            if "not modified" in desc:
                return True
            desc = f" {e.response.status_code} {desc}"
        log.error("notify edit %s failed: %s%s", message_id, type(e).__name__, desc)  # no URL: it carries the token
        return None
    return True


def _keyboard(inc_id: str, rule: str | None = None) -> dict:
    btn = [
        ("✅ Ок", "ok") if rule == "availability" or (rule or "").startswith("web_") else ("✅ Мій", "mine"),
        ("👤 Гість", "guest"),
        ("🔎 Розслідувати", "inv"),
    ]
    mute = [("🔕 7 днів", "mute7"), ("🔕 30 днів", "mute30")]
    return {"inline_keyboard": [[{"text": t, "callback_data": f"{c}:{inc_id}"} for t, c in r] for r in (btn, mute)]}


def admin_link(con, cfg: dict, inc) -> str | None:
    """Billing admin page of the incident's device (directory.admin_url with {id}/{mac}), when billing knows its MAC."""
    tpl = cfg["directory"].get("admin_url")
    mac, ip = profile.subject(inc)
    if not tpl or not (mac or ip):
        return None
    mac = mac or db.current_mac(con, ip)  # whoever holds the IP now, not a previous owner of a reused IP
    e = directory.by_mac(cfg, mac) if mac else None
    return tpl.format(id=e["id"], mac=e["mac"]) if e and e.get("id") is not None else None


def _text(cfg: dict, inc, extra: str = "", con=None) -> str:
    text = f"{cfg['notify'].get('prefix', '')}{inc['id']} [{inc['severity']}] {inc['title']}"
    if con is not None and (prof := profile.incident_line(con, cfg, inc)):
        text += "\n" + prof
    if con is not None and (url := admin_link(con, cfg, inc)):
        text += "\n🔗 Білінг: " + url
    if inc["ai_risk"] is not None:
        text += f"\n🤖 Ризик {inc['ai_risk']}/5: {inc['ai_summary']}\n➡️ {inc['ai_next']}\n💲${inc['ai_cost']:.4f}"
    if con is not None and inc["rule"] == "availability":
        ev = con.execute("SELECT ts, kind FROM events WHERE incident_id = ? ORDER BY id", (inc["id"],)).fetchall()
        steps, down = _steps(ev)
        if len(steps) > 1:
            text += "\nОбриви: " + _timeline(steps)
            text += "" if down else "\n✅ Закрито автоматично: пристрій знову доступний"
    return text + extra


def relink(con, cfg: dict, inc_id: str) -> None:
    """Edit the incident's last message once its GitHub issue exists, so the ID becomes a link."""
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    mid = con.execute("SELECT MAX(message_id) FROM tg_messages WHERE incident_id = ?", (inc_id,)).fetchone()[0]
    if mid:
        _edit(cfg, mid, _text(cfg, inc, con=con), _keyboard(inc_id, inc["rule"]))


def _post(con, cfg: dict, inc, text: str, reply_to: int | None = None):
    """Send an incident message with buttons and remember its id; a muted incident is recorded but not sent."""
    if db.muted_until(con, inc):
        log.info("alert %s muted", inc["id"])
        return True
    mid = _send(cfg, text, inc["id"], _keyboard(inc["id"], inc["rule"]), reply_to=reply_to)
    if type(mid) is int:  # lets the bot map replies/buttons back to the incident
        con.execute("INSERT OR REPLACE INTO tg_messages (message_id, incident_id) VALUES (?, ?)", (mid, inc["id"]))
    return mid


def notify(con, cfg: dict, inc_id: str, extra: str = "", triage: bool = True) -> None:
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    if (
        triage and not inc["notified"] and inc["ai_risk"] is None and ai.enabled(cfg) and not db.muted_until(con, inc)
    ):  # first alert only, not escalations
        try:
            ai.triage(con, cfg, inc_id, notice=lambda t: _send(cfg, t, "ai"))
        except Exception:  # AI must never block an alert
            log.exception("ai triage %s crashed", inc_id)
        inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    if _post(con, cfg, inc, _text(cfg, inc, extra, con=con)):
        con.execute("UPDATE incidents SET notified = 1 WHERE id = ?", (inc_id,))


RESEND_WAITS = (0, 300, 1800, 7200, 21600)  # seconds since the previous resend; after the last one we give up


def resend_pending(con, cfg: dict, now: float | None = None, min_age: int = 120, max_age: int = 86400) -> list[str]:
    """Re-send open incidents whose first alert never got through (e.g. a network blip), so none is lost.
    Attempts are limited and spaced out: a permanent refusal (wrong chat, no rights) must not loop all day."""
    now = now or time.time()
    rows = con.execute(
        "SELECT id, created FROM incidents WHERE notified = 0 AND status = 'open' AND created BETWEEN ? AND ?"
        " ORDER BY created",
        (now - max_age, now - min_age),
    ).fetchall()
    tried = []
    for r in rows:
        key = f"resend:{r['id']}"
        row = con.execute("SELECT value FROM ai_state WHERE key = ?", (key,)).fetchone()
        n, last = json.loads(row[0]) if row else (0, 0)
        if n >= len(RESEND_WAITS) or now - last < RESEND_WAITS[n]:
            continue
        # stored before sending, so a crash in between counts too
        con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES (?, ?)", (key, json.dumps([n + 1, now])))
        late = time.strftime("%d.%m %H:%M", time.localtime(r["created"]))
        extra = f"\n⏱ Із запізненням: інцидент від {late}, тоді Telegram був недоступний"
        notify(con, cfg, r["id"], extra, triage=n == 0)  # the model gets one more chance, not one per attempt
        tried.append(r["id"])
        if con.execute("SELECT notified FROM incidents WHERE id = ?", (r["id"],)).fetchone()[0]:
            con.execute("DELETE FROM ai_state WHERE key = ?", (key,))
        elif n + 1 == len(RESEND_WAITS):
            log.error("alert %s given up after %d resends, see `netsec list`", r["id"], n + 1)
    return tried


def _raise(con, cfg, **kw) -> str:
    inc_id, new = db.record(con, **kw)
    if new:
        notify(con, cfg, inc_id)
    elif (n := cfg.get("escalate", {}).get(kw["kind"])) and (
        con.execute("SELECT 1 FROM incidents WHERE id = ? AND count = ?", (inc_id, n)).fetchone()
    ):  # repeats reached the threshold: bump once and notify again
        con.execute(
            "UPDATE incidents SET severity = 'critical', title = ? || title WHERE id = ?",
            (f"Перебір паролів ({n} спроб): ", inc_id),
        )
        notify(con, cfg, inc_id)
    return inc_id


def _upsert_device(con, cfg: dict, mac: str, ip: str, name: str, now: float, baseline: bool) -> str | None:
    known = con.execute("SELECT 1 FROM devices WHERE mac = ?", (mac,)).fetchone()
    con.execute(
        "INSERT INTO devices (mac, ip, name, first_seen, last_seen, source) VALUES (?, ?, ?, ?, ?, 'mikrotik')"
        " ON CONFLICT (mac) DO UPDATE SET ip = excluded.ip, last_seen = excluded.last_seen,"
        " name = CASE WHEN excluded.name != excluded.ip THEN excluded.name ELSE devices.name END",
        (mac, ip, name, int(now), int(now)),
    )
    if known or baseline:
        return None
    sub = directory.by_mac(cfg, mac)
    return _raise(
        con,
        cfg,
        source="mikrotik",
        kind="new_device",
        subject=mac,
        data={"ip": ip, "name": name, **({"subscriber": sub["name"]} if sub else {})},
        severity="low" if sub and sub.get("active", True) else "medium",
        title=f"Новий пристрій абонента: {directory.label(sub)} ({ip}) · MAC {mac}"
        if sub
        else f"Новий пристрій у мережі: {name} ({ip}) · MAC {mac}",
        window=86400,
        now=now,
    )


def update_devices(con, cfg: dict, devices: dict, now: float) -> list[str]:
    baseline = con.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
    raised = [
        i
        for mac, (ip, name) in sorted(devices.items())
        if (i := _upsert_device(con, cfg, mac, ip, name, now, baseline))
    ]
    if baseline:
        log.info("device baseline established (%d)", len(devices))
    return raised


def update_arp(con, cfg: dict, arp: list[tuple[str, str]], static: set[str], now: float) -> list[str]:
    watched = set(cfg["zones"]["iot"]) | set(cfg["zones"]["infra"]) | static
    raised = []
    for ip, mac in arp:
        if ip not in watched:
            continue
        row = con.execute("SELECT mac FROM arp_watch WHERE ip = ?", (ip,)).fetchone()
        if row and row["mac"] != mac:
            raised.append(
                _raise(
                    con,
                    cfg,
                    source="mikrotik",
                    kind="arp_change",
                    subject=ip,
                    data={"old": row["mac"], "new": mac},
                    severity="high",
                    title=f"Змінився MAC для {db.name_of(con, ip, _names(con, cfg))}: {row['mac']} → {mac}",
                    window=86400,
                    now=now,
                )
            )
        con.execute(
            "INSERT INTO arp_watch (ip, mac, last_seen) VALUES (?, ?, ?)"
            " ON CONFLICT (ip) DO UPDATE SET mac = excluded.mac, last_seen = excluded.last_seen",
            (ip, mac, int(now)),
        )
    return raised


def update_fw(con, fw: dict, now: float) -> None:
    for router, st in fw.items():
        con.execute(
            "INSERT INTO device_info (ip, info, last_seen) VALUES (?, ?, ?)"
            " ON CONFLICT (ip) DO UPDATE SET info = excluded.info, last_seen = excluded.last_seen",
            (f"fw:{router}", json.dumps({**st, "ts": int(now)}), int(now)),
        )


def fw_state(con, router: str, now: float) -> dict | None:
    """Last stored block/log rule state of a router if fresher than 2 h."""
    row = con.execute("SELECT info FROM device_info WHERE ip = ?", (f"fw:{router}",)).fetchone()
    st = json.loads(row["info"]) if row else None
    return st if st and now - st.get("ts", 0) < 7200 else None


def _refresh(con, cfg, inc_id: str, now: float) -> None:
    """Edit the incident's last Telegram message, at most once per 10 min."""
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    mid = con.execute("SELECT MAX(message_id) FROM tg_messages WHERE incident_id = ?", (inc_id,)).fetchone()[0]
    key = f"refresh:{inc_id}"
    row = con.execute("SELECT value FROM ai_state WHERE key = ?", (key,)).fetchone()
    if mid and (not row or now - float(row[0]) >= 600):
        if _edit(cfg, mid, _text(cfg, inc, con=con), _keyboard(inc_id, inc["rule"])):
            con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES (?, ?)", (key, str(now)))


def _pub2home(con, cfg, src: str, sip: str, data: dict, names: dict, now: float | None) -> str:
    """One incident per source IP per 24 h; repeats update the title and edit the first Telegram message."""
    now = time.time() if now is None else now
    st = fw_state(con, src, now)
    blocked = bool(st["block"]["present"] and st["block"]["enabled"]) if st else None
    data |= {"blocked": blocked, "router": src}
    dst, dport = data["dst"], data["dport"]
    head = {True: " (заблоковано роутером)", False: " (НЕ ЗАБЛОКОВАНО!)", None: ""}[blocked]
    title = f"Публічна мережа → домашня{head}: {sip} → {db.name_of(con, dst, names)}:{dport}"
    sev = "medium" if blocked else "high"
    prev = con.execute(
        "SELECT e.data FROM events e JOIN incidents i ON i.id = e.incident_id WHERE i.key = ? AND i.status = 'open' "
        "AND i.last_seen >= ? ORDER BY e.id DESC LIMIT 1",
        (f"public_to_home:{sip}", now - 86400),
    ).fetchone()
    was_blocked = json.loads(prev["data"]).get("blocked") if prev else None
    inc_id, new = db.record(
        con, source="syslog", kind="public_to_home", subject=sip, data=data, severity=sev, title=title,
        window=86400, now=now,
    )  # fmt: skip
    last = f"pub2home_edit:{inc_id}"
    if new:
        notify(con, cfg, inc_id)
        con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES (?, ?)", (last, str(now)))
        return inc_id
    ev = [json.loads(r[0]) for r in con.execute("SELECT data FROM events WHERE incident_id = ?", (inc_id,))]
    ports = sorted({e["dport"] for e in ev if e.get("dport")}, key=int)
    n = len(ev)
    title += f" — {n} спроб, порти {','.join(ports)}"
    switched = was_blocked and blocked is False
    con.execute("UPDATE incidents SET title = ? WHERE id = ?", (title, inc_id))
    if sev == "high":  # never downgrade
        con.execute("UPDATE incidents SET severity = 'high' WHERE id = ?", (inc_id,))
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    mids = [r[0] for r in con.execute("SELECT message_id FROM tg_messages WHERE incident_id = ? ORDER BY 1", (inc_id,))]
    if switched:
        text = _text(cfg, inc, con=con).replace(f"{inc['id']} [", f"⚠️ {inc['id']} [", 1)
        if _post(con, cfg, inc, text, mids[0] if mids else None):
            con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES (?, ?)", (last, str(now)))
    elif mids:
        row = con.execute("SELECT value FROM ai_state WHERE key = ?", (last,)).fetchone()
        if not row or now - float(row[0]) >= 600:
            if _edit(cfg, mids[-1], _text(cfg, inc, con=con), _keyboard(inc_id, inc["rule"])):
                con.execute("INSERT OR REPLACE INTO ai_state (key, value) VALUES (?, ?)", (last, str(now)))
    return inc_id


def update_forwards(con, cfg: dict, nat: dict[str, set[str]], now: float) -> list[str]:
    raised = []
    for router, rules in nat.items():
        known = {r["rule"] for r in con.execute("SELECT rule FROM port_forwards WHERE router = ?", (router,))}
        if not known:  # baseline marker, so a router with no forwards yet is still baselined
            rules = rules | {""}
        for rule in sorted(rules):
            if known and rule and rule not in known:
                upnp = rule.endswith("|upnp")
                raised.append(
                    _raise(
                        con,
                        cfg,
                        source="mikrotik",
                        kind="port_forward",
                        subject=f"{router}:{rule}",
                        data={"router": router, "rule": rule},
                        severity="high" if upnp else "medium",
                        title=f"Нове перенаправлення порту на роутері {router}: {rule}",
                        window=86400,
                        now=now,
                    )
                )
            con.execute(
                "INSERT INTO port_forwards (router, rule, first_seen, last_seen) VALUES (?, ?, ?, ?)"
                " ON CONFLICT (router, rule) DO UPDATE SET last_seen = excluded.last_seen",
                (router, rule, int(now), int(now)),
            )
    return raised


_OWNERS = {ipaddress.ip_network("17.0.0.0/8"): "Apple"}  # whole blocks of one company, no whois needed


def _external(addr: str) -> bool:
    """False for LAN, broadcast and mask-like junk (255.255.255.0): no destination on the internet."""
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


def _dest(addr: str, port: str | None = None) -> str:
    owner = next((o for n, o in _OWNERS.items() if ipaddress.ip_address(addr) in n), None)
    return addr + (f":{port}" if port else "") + (f" ({owner})" if owner else "")


def _iot_new(con, cfg, router: str, sip: str, data: dict, now: float | None) -> str | None:
    """The router logged which listed device tried a new external address: one incident per device per 24 h."""
    now = time.time() if now is None else now
    dst = data["to"]
    if not _external(dst):
        return None
    known = con.execute("SELECT 1 FROM iot_dests WHERE router = ? AND address = ?", (router, dst)).fetchone()
    con.execute(  # the hourly poll of the same list must not report it again without the device
        "INSERT INTO iot_dests (router, address, first_seen, last_seen) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (router, address) DO UPDATE SET last_seen = excluded.last_seen",
        (router, dst, int(now), int(now)),
    )
    if known:
        return None
    mac = (data.get("src_mac") or "").upper()
    who = db.name_of(con, sip, _names(con, cfg))
    if who == sip and mac and (e := directory.by_mac(cfg, mac)):
        who = f"{e.get('name') or e.get('dhcp_name') or 'без імені'} ({sip})"
    title = f"{who} зі списку IoT/камер пробує вийти на нову адресу: "
    inc_id, new = db.record(
        con, source="syslog", kind="iot_new_destination", subject=f"{sip} {mac}".strip(), data=data,
        severity="medium", title=title + _dest(dst, data.get("dport")), window=86400, now=now,
    )  # fmt: skip
    if new:
        notify(con, cfg, inc_id)
        return inc_id
    rows = con.execute("SELECT data FROM events WHERE incident_id = ? ORDER BY id", (inc_id,))
    tos = list(dict.fromkeys(_dest(e["to"], e.get("dport")) for e in map(json.loads, (r[0] for r in rows))))
    more = f" … (+{len(tos) - 5})" if len(tos) > 5 else ""
    con.execute("UPDATE incidents SET title = ? WHERE id = ?", (title + ", ".join(tos[:5]) + more, inc_id))
    _refresh(con, cfg, inc_id, now)
    return inc_id


def update_iot_dests(con, cfg: dict, dests: dict[str, set[str]], now: float) -> list[str]:
    """Fallback for routers without the NM-IOTNEW log rule: the address list has no source, so no device is named."""
    raised = []
    for router, addrs in dests.items():
        addrs = {a for a in addrs if _external(a)}
        known = {r["address"] for r in con.execute("SELECT address FROM iot_dests WHERE router = ?", (router,))}
        new = sorted(addrs - known) if "" in known else []  # first valid poll = silent baseline (syslog adds rows too)
        if new:  # one incident per router, repeats within a day just count up (cloud IPs rotate)
            shown = ", ".join(map(_dest, new[:10])) + (f" … (+{len(new) - 10})" if len(new) > 10 else "")
            raised.append(
                _raise(
                    con,
                    cfg,
                    source="mikrotik",
                    kind="iot_new_destination",
                    subject=f"router {router}",  # not a bare IP: the router is no suspect, so no profile or link
                    data={"addresses": new},
                    severity="medium",
                    title=f"Пристрій зі списку IoT/камер (який саме, роутер "
                    f"{db.name_of(con, router, _names(con, cfg))} не повідомив) пробує вийти на нові адреси: {shown}",
                    window=86400,
                    now=now,
                )
            )
        con.executemany(
            "INSERT INTO iot_dests (router, address, first_seen, last_seen) VALUES (?, ?, ?, ?)"
            " ON CONFLICT (router, address) DO UPDATE SET last_seen = excluded.last_seen",
            [(router, a, int(now), int(now)) for a in addrs | {""}],  # "" = baseline marker
        )
    return raised


def update_ports(con, cfg: dict, found: set[tuple[str, int]], now: float) -> list[str]:
    key = lambda ip: db.current_mac(con, ip) or ip  # noqa: E731  (a device keeps its ports when its IP changes)
    if not con.execute("SELECT 1 FROM device_ports LIMIT 1").fetchone():  # first run: from the per-IP history
        con.executemany(
            "INSERT OR IGNORE INTO device_ports VALUES (?, ?)",
            [(key(r["ip"]), r["port"]) for r in con.execute("SELECT ip, port FROM ports").fetchall()],
        )
    known = {(r["device"], r["port"]) for r in con.execute("SELECT device, port FROM device_ports")}
    devices = {d for d, _ in known}
    owner = {ip: key(ip) for ip in {i for i, _ in found}}
    # an IP whose MAC was just learned was stored under the bare IP: same device, not a new one
    known |= {(owner[ip], p) for ip, p in found if (ip, p) in known}
    con.executemany(
        "INSERT INTO ports (ip, port, first_seen, last_seen) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (ip, port) DO UPDATE SET last_seen = excluded.last_seen",
        [(ip, p, int(now), int(now)) for ip, p in found],
    )
    con.executemany("INSERT OR IGNORE INTO device_ports VALUES (?, ?)", [(owner[ip], p) for ip, p in found])
    if not known:
        log.info("port baseline established (%d)", len(found))
        return []
    raised = []
    # new devices are reported by MAC (new_device), only new ports on known devices alert here
    # dynamic ports (>= 49152) on non-iot/infra hosts are stored but never alert
    fresh = {
        (i, p)
        for i, p in found
        if (owner[i], p) not in known and (p < 49152 or config.zone_of(cfg, i) in ("iot", "infra"))
    }
    for ip in sorted({ip for ip, _ in fresh if owner[ip] in devices or ip in devices}):
        new = sorted(p for i, p in fresh if i == ip)
        raised.append(
            _raise(
                con,
                cfg,
                source="nmap",
                kind="new_port",
                subject=ip,
                data={"ports": new},
                severity="high" if config.zone_of(cfg, ip) == "iot" else "medium",
                title=f"Новий порт на {db.name_of(con, ip, _names(con, cfg))}: {' '.join(map(str, new))}",
                window=6 * 3600,
                now=now,
            )
        )
    return raised


_DOWN = ("device_gone", "camera_disconnected")
_REALERT = (3, 10)  # drops that earn a fresh message for a flapping device


def _hm(ts) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


def _timeline(steps) -> str:
    """'HH:MM ↓, HH:MM ↑' for (ts, is_down) steps; a date is added when they span several days."""
    day = lambda t: time.strftime("%d.%m", time.localtime(t))  # noqa: E731
    multi = len({day(t) for t, _ in steps}) > 1
    out, last = [], None
    for t, d in steps:
        out.append(f"{day(t) + ' ' if multi and day(t) != last else ''}{_hm(t)} {'↓' if d else '↑'}")
        last = day(t)
    return ", ".join(out)


def _steps(ev) -> tuple[list, bool]:
    """State changes only: ([(ts, is_down)], down now) from rows with ts and kind."""
    steps, state = [], False
    for e in ev:
        if (d := e["kind"] in _DOWN) != state:
            steps.append((e["ts"], d))
            state = d
    return steps, state


def _availability(con, cfg, ip: str, up: bool, source: str, kind: str, data: dict, now: float) -> str | None:
    """One accumulating incident per IP: drops are counted, later changes edit the first alert.
    Recovery auto-closes it (resolution 'auto'); a new drop within 24 h reopens the same incident."""
    key = f"availability:{ip}"
    row = con.execute(
        "SELECT id, count, status FROM incidents WHERE key = ? AND last_seen >= ? "
        "AND (status = 'open' OR (status = 'resolved' AND resolution = 'auto')) ORDER BY last_seen DESC LIMIT 1",
        (key, now - 86400),
    ).fetchone()
    if not row and up:
        return None
    if row and row["status"] == "resolved":
        if up:  # already back (e.g. NVR confirms after the probe): keep it in the timeline only
            con.execute(
                "INSERT INTO events (ts, source, kind, subject, data, incident_id) VALUES (?, ?, ?, ?, ?, ?)",
                (int(now), source, kind, ip, json.dumps(data, ensure_ascii=False), row["id"]),
            )
            return None
        con.execute("UPDATE incidents SET status = 'open', resolution = NULL WHERE id = ?", (row["id"],))
    was_down = (
        bool(row)
        and con.execute(
            "SELECT kind FROM events WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (row["id"],)
        ).fetchone()["kind"]
        in _DOWN
    )
    name = db.name_of(con, ip, _names(con, cfg))
    inc_id, new = db.record(
        con, source=source, kind="availability", subject=ip, data=data, severity="high",
        title=f"Пристрій недоступний: {name}", window=86400, now=now, event_kind=kind,
    )  # fmt: skip
    drops = 1 if new else row["count"] + (not up and not was_down)
    ev = con.execute("SELECT ts, kind FROM events WHERE incident_id = ? ORDER BY id", (inc_id,)).fetchall()
    steps, state = _steps(ev)
    if drops >= 2:
        title = f"Нестабільний зв'язок: {name} — {drops} обривів, зараз {'недоступний' if state else 'доступний'}"
    elif state:
        title = f"Пристрій недоступний: {name}"
    else:
        title = f"Пристрій знову доступний: {name} (був недоступний {_hm(steps[0][0])}–{_hm(steps[1][0])})"
    con.execute("UPDATE incidents SET count = ?, title = ? WHERE id = ?", (drops, title, inc_id))
    if not state:
        con.execute("UPDATE incidents SET status = 'resolved', resolution = 'auto' WHERE id = ?", (inc_id,))
    if new:
        notify(con, cfg, inc_id)
    elif state != was_down:
        inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        mids = [
            r[0] for r in con.execute("SELECT message_id FROM tg_messages WHERE incident_id = ? ORDER BY 1", (inc_id,))
        ]
        if state and drops in _REALERT and not db.muted_until(con, inc):
            text = _text(cfg, inc, con=con).replace(f"{inc['id']} [", f"⚠️ {inc['id']} [", 1)
            _post(con, cfg, inc, text, mids[0] if mids else None)
        elif not (mids and _edit(cfg, mids[-1], _text(cfg, inc, con=con), _keyboard(inc_id, inc["rule"]))):
            _post(con, cfg, inc, _text(cfg, inc, con=con))  # nothing to edit: plain message
    return inc_id


def update_watch(con, cfg: dict, up: dict[str, bool], now: float) -> list[str]:
    raised, limit = [], cfg["watch_misses"]
    for ip, ok in up.items():
        row = con.execute("SELECT misses FROM watch WHERE ip = ?", (ip,)).fetchone()
        misses = row["misses"] if row else 0
        if not ok:
            misses += 1
            if misses == limit:
                raised.append(_availability(con, cfg, ip, False, "probe", "device_gone", {}, now))
        else:
            if misses >= limit and (i := _availability(con, cfg, ip, True, "probe", "device_back", {}, now)):
                raised.append(i)
            misses = 0
        con.execute(
            "INSERT INTO watch (ip, misses, last_ok) VALUES (?, ?, ?) ON CONFLICT (ip) DO UPDATE SET"
            " misses = excluded.misses, last_ok = COALESCE(excluded.last_ok, watch.last_ok)",
            (ip, misses, int(now) if ok else None),
        )
    return raised


def probe_once(con, cfg: dict, now: float | None = None) -> list[str]:
    return update_watch(con, cfg, probe.check(cfg), time.time() if now is None else now)


def update_nvr(con, cfg: dict, data: dict, now: float) -> list[str]:
    raised = []

    def load(key):
        row = con.execute("SELECT info FROM device_info WHERE ip = ?", (key,)).fetchone()
        return json.loads(row["info"]) if row else None

    def store(key, info):
        con.execute(
            "INSERT INTO device_info (ip, info, last_seen) VALUES (?, ?, ?)"
            " ON CONFLICT (ip) DO UPDATE SET info = excluded.info, last_seen = excluded.last_seen",
            (key, json.dumps(info), int(now)),
        )

    def raise_(kind, sev, subject, title, data=None, window=86400):
        raised.append(
            _raise(con, cfg, source="dahua", kind=kind, subject=subject, data=data or {},
                   severity=sev, title=title, window=window, now=now)
        )  # fmt: skip

    if nvr := data.get("nvr"):
        old = load("nvr")
        if old and old.get("version") != nvr["version"]:
            title = f"Змінилась прошивка NVR: {old.get('version')} → {nvr['version']}"
            raise_("firmware_changed", "medium", "nvr", title, {"old": old.get("version"), "new": nvr["version"]})
        store("nvr", nvr)
    for n, ch in sorted(data.get("channels", {}).items()):
        sub, old = f"ch{n}", load(f"ch{n}")
        keys = ("serial", "mac", "type", "address")
        if old and (old.get("serial"), old.get("mac")) != (ch["serial"], ch["mac"]):
            title = f"Замінено камеру на каналі {n} ({ch['address']}): серійний {old.get('serial')}→{ch['serial']}"
            raise_("device_swapped", "high", sub, title,
                   {"old": {k: old.get(k) for k in keys}, "new": {k: ch[k] for k in keys}})  # fmt: skip
        elif old and old.get("address") != ch["address"]:
            title = f"Камера на каналі {n} змінила адресу: {old.get('address')} → {ch['address']}"
            raise_("camera_moved", "medium", sub, title, {"old": old.get("address"), "new": ch["address"]})
        if ch["state"] != "Connected":  # state rule: fires on first sighting too
            raised.append(
                _availability(
                    con,
                    cfg,
                    ch["address"],
                    False,
                    "dahua",
                    "camera_disconnected",
                    {"channel": n, "state": ch["state"]},
                    now,
                )
            )
        elif old and old.get("state") != "Connected":
            if i := _availability(con, cfg, ch["address"], True, "dahua", "camera_reconnected", {"channel": n}, now):
                raised.append(i)
        store(sub, ch)
    return raised


def _sub(cfg: dict, mac: str) -> str:
    e = directory.by_mac(cfg, mac)
    return f" ({directory.label(e)})" if e else ""


def update_radio_macs(con, cfg: dict, seen: dict[str, list[tuple[str, str]]], now: float) -> list[str]:
    raised = []
    for r in cfg["airos"]["radios"]:
        ip, name, nport, limit = r["ip"], r.get("name") or r["ip"], r.get("neighbor_port"), r.get("max_macs", 1)
        if ip not in seen:
            continue
        known = {x["mac"] for x in con.execute("SELECT mac FROM radio_macs WHERE radio = ?", (ip,))}
        on_port = sorted({m for m, p in seen[ip] if nport is not None and p == str(nport)})
        for m in on_port:
            if known and m not in known:
                raised.append(
                    _raise(
                        con,
                        cfg,
                        source="airos",
                        kind="neighbor_new_mac",
                        subject=f"{ip}:{m}",
                        data={"mac": m},
                        severity="medium",
                        title=f"Новий MAC за радіомостом {name}: {m}{_sub(cfg, m)}",
                        window=86400,
                        now=now,
                    )
                )
        if len(on_port) > limit:
            raised.append(
                _raise(
                    con,
                    cfg,
                    source="airos",
                    kind="neighbor_extra_mac",
                    subject=ip,
                    data={"macs": on_port, "unknown": [m for m in on_port if not directory.by_mac(cfg, m)]}
                    if directory.load(cfg)
                    else {"macs": on_port},
                    severity="high",
                    title=f"Більше {limit} MAC за радіомостом {name}: {len(on_port)}"
                    + "".join(f" · {m}{_sub(cfg, m)}" for m in on_port if directory.by_mac(cfg, m)),
                    window=86400,
                    now=now,
                )
            )
        con.executemany(
            "INSERT INTO radio_macs (radio, mac, port, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT (radio, mac) DO UPDATE SET port = excluded.port, last_seen = excluded.last_seen",
            [(ip, m, p, int(now), int(now)) for m, p in seen[ip]],
        )
    return raised


def update_wifi(con, seen: dict[str, list[dict]], now: float) -> None:
    # inventory only: which AP/band a client uses and since when
    con.executemany(
        "INSERT INTO wifi_clients (ap, mac, ip, name, band, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (ap, mac) DO UPDATE SET ip = excluded.ip, name = excluded.name, band = excluded.band,"
        " last_seen = excluded.last_seen",
        [(ap, c["mac"], c["ip"], c["name"], c["band"], int(now), int(now)) for ap, cs in seen.items() for c in cs],
    )


_AP_LINE = re.compile(r"^(\d+) \S+ (CONNECTED|DISCONNECTED|PRESENT) ((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})$")


def ingest_ap_events(con, cfg: dict, now: float) -> None:
    """Append new '<ts> <iface> <CONNECTED|DISCONNECTED> <mac>' lines of the host AP journal to wifi_events."""
    f, ap = cfg["ap_journal"]["file"], cfg["ap_journal"]["ap"]
    if not f or not ap or not os.path.exists(f):
        return
    row = con.execute("SELECT value FROM ai_state WHERE key = 'ap_journal_offset'").fetchone()
    off = int(row[0]) if row else 0
    if off > os.path.getsize(f):  # truncated or rewritten: start over, rows are deduplicated by the key
        off = 0
    with open(f, "rb") as fh:
        fh.seek(off)
        data = fh.read()
    data = data[: data.rfind(b"\n") + 1]  # a half-written last line waits for the next pass
    for ln in data.decode("utf-8", "replace").splitlines():
        if m := _AP_LINE.match(ln.strip()):
            ts, ev, mac = int(m[1]), m[2], m[3].upper()
            if ev != "PRESENT":  # PRESENT is a station snapshot: freshness only, not an event
                con.execute(
                    "INSERT OR IGNORE INTO wifi_events (ts, ap, mac, event) VALUES (?, ?, ?, ?)", (ts, ap, mac, ev)
                )
            if ev != "DISCONNECTED":
                con.execute(
                    "INSERT INTO wifi_clients (ap, mac, ip, name, band, first_seen, last_seen)"
                    " VALUES (?, ?, '', '', '2.4G', ?, ?)"
                    " ON CONFLICT (ap, mac) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)",
                    (ap, mac, ts, ts),
                )
    con.execute(
        "INSERT INTO ai_state (key, value) VALUES ('ap_journal_offset', ?)"
        " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (str(off + len(data)),),
    )
    con.execute("DELETE FROM wifi_events WHERE ts < ?", (int(now) - 30 * 86400,))


def collect_once(con, cfg: dict, now: float | None = None) -> list[str]:
    now = time.time() if now is None else now
    raised, static = [], set()

    def run(name, fn):
        try:
            fn()
        except Exception:
            log.exception("%s collector failed", name)

    def do_mikrotik():
        devices, st, arp, nat, ok, iot, fw = mikrotik.collect(cfg)
        update_fw(con, fw, now)
        static.update(st)
        if ok and devices:
            raised.extend(update_devices(con, cfg, devices, now))
        else:
            log.warning("no MAC data (routers unreachable?), skipped")
        raised.extend(update_arp(con, cfg, arp, static, now))
        raised.extend(update_forwards(con, cfg, nat, now))
        raised.extend(update_iot_dests(con, cfg, iot, now))

    def do_ports():
        found = ports.scan(cfg, static)
        if found is None:
            log.warning("no port scan data, skipped")
        else:
            raised.extend(update_ports(con, cfg, found, now))

    if cfg["mikrotik"]["routers"]:
        run("mikrotik", do_mikrotik)
    run("ports", do_ports)
    run("dahua", lambda: raised.extend(update_nvr(con, cfg, dahua.collect(cfg), now)))
    run("archer", lambda: update_wifi(con, archer.collect(cfg), now))
    run("cudy", lambda: update_wifi(con, cudy.collect(cfg), now))
    run("ap_journal", lambda: ingest_ap_events(con, cfg, now))
    run("airos", lambda: raised.extend(update_radio_macs(con, cfg, airos.collect(cfg), now)))
    log.info("collect done: %d incident(s) touched", len(raised))
    return raised


_WEB_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
# kind from netmon-weblog -> incident rule, severity, dedup window
_WEB = {
    "down": ("web_down", "high", 86400),
    "restart": ("web_restart", "medium", 86400),
    "error": ("web_error", "medium", 21600),
    "missing": ("web_missing", "low", 86400),
    "scan": ("web_scan", "medium", 21600),
    "login": ("web_login_failure", "medium", 3600),
}


def _web(con, cfg: dict, src: str, msg: str, names: dict, now: float | None) -> str | None:
    """`NM-WEB <kind> <container> <detail>`; detail carries paths from strangers: data only."""
    _, kind, name, detail = [*msg.split(" ", 3), "", "", ""][:4]
    if kind not in _WEB or not _WEB_NAME.fullmatch(name):
        return None
    rule, sev, window = _WEB[kind]
    detail, subject = detail[:300], name
    head, _, rest = detail.partition(" ")
    if kind == "down":
        title = f"Контейнер {name} не працює ({detail}) на {db.name_of(con, src, names)}"
    elif kind == "restart":
        oom = detail == "oom=true"
        sev = "high" if oom else sev
        title = f"Контейнер {name} перезапустився" + (" (забракло пам'яті)" if oom else "")
    elif kind == "error":
        title = f"Помилки в контейнері {name} ({head}): {rest}"
    elif kind == "missing":
        title = f"Відсутні файли на {name}: {detail}"
    elif kind == "scan":
        title = f"Сканування {name}: {head} неіснуючих адрес, напр. {rest}"
    else:
        try:
            ip = str(ipaddress.ip_address(head))
        except ValueError:
            return None
        if "%" in ip:  # an IPv6 scope id is free text
            return None
        subject, title = f"{name}@{ip}", f"Невдалий вхід у {name} з {ip}"
    inc_id = _raise(
        con,
        cfg,
        source="web",
        kind=rule,
        subject=subject,
        data={"host": src, "detail": detail},
        severity=sev,
        title=title,
        window=window,
        now=now,
    )
    if sev == "high":  # an OOM restart merged into an earlier plain one must not stay medium
        con.execute("UPDATE incidents SET severity = 'high' WHERE id = ? AND severity = 'medium'", (inc_id,))
    return inc_id


def _known(con, cfg: dict, what: str, **kw) -> str:
    """Like _raise, but an event the owner listed in syslog.expected is recorded, closed at once and not sent."""
    if what.lower() not in {x.lower() for x in cfg["syslog"]["expected"]}:
        return _raise(con, cfg, **kw)
    now = kw["now"] if kw["now"] is not None else time.time()
    # one closed incident per day collects the repeats
    con.execute(
        "UPDATE incidents SET status = 'open' WHERE key = ? AND resolution = 'expected' AND last_seen >= ?",
        (f"{kw['kind']}:{kw['subject']}", now - 86400),
    )
    inc_id, _ = db.record(con, **{**kw, "window": 86400, "severity": "low"})
    con.execute("UPDATE incidents SET status = 'acked', resolution = 'expected' WHERE id = ?", (inc_id,))
    log.info("%s expected, closed", inc_id)
    return inc_id


def handle_syslog(con, cfg: dict, src: str, msg: str, now: float | None = None) -> str | None:
    sc, names = cfg["syslog"], _names(con, cfg)
    if msg.startswith("NM-WEB "):  # first and final: untrusted text must never reach the router rules
        return _web(con, cfg, src, msg, names, now) if src in cfg["web"]["sources"] else None
    if syslog.ignored(msg, sc["ignore"]):
        return None
    router = db.name_of(con, src, names)
    kw = dict(source="syslog", window=3600, now=now)
    if m := syslog.LOGIN.search(msg):
        user, frm, via = m.groups()
        if user in sc["service_users"]:
            return None
        title = f"Вхід у роутер {router}: {user} з {db.name_of(con, frm, names)} через {via}"
        return _known(
            con,
            cfg,
            f"router_login:{user}@{db.current_mac(con, frm)}",
            kind="router_login",
            subject=f"{user}@{frm}",
            data={"line": msg},
            severity="medium",
            title=title,
            **kw,
        )
    if m := syslog.ROGUE_DHCP.search(msg):
        mac = m.group(1).rstrip(",").upper()
        title = f"Сторонній DHCP-сервер (роутер {router}): MAC {mac}, IP {m.group(2)}"
        return _known(
            con, cfg, f"rogue_dhcp:{mac}", kind="rogue_dhcp", subject=mac, data={"line": msg},
            severity="critical", title=title, **kw,
        )  # fmt: skip
    if "NM-PUB2HOME" in msg and (m := syslog.PUB2HOME.search(msg)):
        sip, _, dst, dport = m.groups()
        mac, proto = syslog.SRC_MAC.search(msg), syslog.PROTO.search(msg)
        data = {"src_mac": mac and mac.group(1), "proto": proto and proto.group(1), "dst": dst, "dport": dport}
        return _pub2home(con, cfg, src, sip, data, names, now)
    if "NM-IOTNEW" in msg and (m := syslog.PUB2HOME.search(msg)):  # same "src:port->dst:port" format
        sip, _, dst, dport = m.groups()
        mac, proto = syslog.SRC_MAC.search(msg), syslog.PROTO.search(msg)
        data = {"src_mac": mac and mac.group(1), "proto": proto and proto.group(1), "to": dst, "dport": dport}
        return _iot_new(con, cfg, src, sip, data, now)
    if (m := syslog.ASSIGNED.search(msg)) and m.group(1) in sc["home_dhcp_servers"]:
        ip, mac = m.group(2), m.group(3).upper()
        try:
            in_home = ipaddress.ip_address(ip) in ipaddress.ip_network(cfg["home_net"])
        except ValueError:
            in_home = False
        if in_home and syslog.MAC_OK.match(mac):  # who holds the IP, private MACs included
            con.execute("INSERT OR REPLACE INTO dhcp_leases VALUES (?, ?, ?)", (ip, mac, int(now or time.time())))
        if in_home and syslog.MAC_OK.match(mac) and not mikrotik.is_randomized(mac):
            empty = con.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
            return _upsert_device(con, cfg, mac, ip, ip, now or time.time(), empty)
        return None
    hit = syslog.match(msg)
    if not hit:
        return None
    rule, sev, title = hit
    detail = _IP.sub(lambda m: db.name_of(con, m.group(0), names), msg[-250:])
    return _raise(
        con,
        cfg,
        kind=rule,
        subject=src,
        data={"line": msg},
        severity=sev,
        title=f"{title}: роутер {router} · {detail}",
        **kw,
    )


def append_raw(path: str, src: str, msg: str, now: float | None = None) -> None:
    """Legacy-format raw log line ("YYYY-MM-DD HH:MM:SS <src> <message>"), what syslog.parse_file_line reads."""
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"{ts} {src} {' '.join(msg.splitlines())}\n")


def run_syslog(con, cfg: dict) -> None:
    sc = cfg["syslog"]
    raw = sc["log_file"] if not sc["file"] else None  # only when we own the UDP socket
    failed = False
    stream = syslog.follow(sc["file"]) if sc["file"] else syslog.listen_udp(sc["listen"])
    log.info("syslog watcher on %s", sc["file"] or sc["listen"])
    for src, msg in stream:
        if raw:
            try:
                append_raw(raw, src, msg)
            except OSError as e:
                if not failed:
                    log.error("syslog log_file write failed: %s", type(e).__name__)
                    failed = True
        try:
            handle_syslog(con, cfg, src, msg)
        except Exception:
            log.exception("syslog line failed")
