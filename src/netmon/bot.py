"""Telegram bot (owner only): alert buttons, commands, auto-investigation. Reads and acks; never acts on the network."""

import difflib
import logging
import os
import re
import time

import httpx

from . import ai, investigate, pipeline, profile, review

log = logging.getLogger("netmon")
# Single source for /help, the Telegram menu and what the bot accepts: a command missing here is ignored.
COMMANDS = {
    "status": "стан: відкриті інциденти за рівнем, остання подія, витрати AI",
    "list": "відкриті інциденти, від найсерйозніших, з оцінкою AI",
    "show": "ID — подробиці інциденту: події, оцінка AI, останнє розслідування",
    "ack": "ID — закрити інцидент; кілька: /ack 2,1 або /ack 2 1",
    "mute": "ID [днів] — не сповіщати про цей пристрій і правило (типово 7 днів)",
    "unmute": "ID — знову сповіщати",
    "investigate": "ID — AI-розслідування (сильна модель, лише читання бази)",
    "challenge": "ID — друга думка іншої моделі щодо розслідування",
    "deep": "ID — глибше розслідування сильнішою моделлю",
    "help": "ця довідка",
}
NEEDS_ID = {"show", "ack", "mute", "unmute", "investigate", "challenge", "deep"}
MUTE_DAYS = {"mute7": 7, "mute30": 30, "unmute": 0}  # buttons
ALIASES = {"розслідуй": "investigate", "start": "help"}


def help_text(cfg: dict) -> str:
    b = cfg["ai"]["budget"]
    cmds = "\n".join(f"/{c} {d}" if c in NEEDS_ID else f"/{c} — {d}" for c, d in COMMANDS.items())
    return (
        f"Команди:\n{cmds}\n\n"
        "Номер інциденту можна писати коротко: NS-1206-007, 1206-007 або 7 (найсвіжіший з таким номером).\n"
        "Просто номер без команди = /show.\n"
        "Команди працюють в особистому чаті з ботом і в каналі сповіщень (пишуть лише його адміни).\n"
        "Відповідь на алерт: ID можна не писати («ack», «розслідуй», «/show»).\n\n"
        "Кнопки під алертом:\n✅ Мій — це мій пристрій, закрити\n"
        "✅ Ок — доступність і контейнери сайтів: побачив, закрити\n👤 Гість — гість, закрити\n"
        "🔕 7 / 30 днів — не сповіщати про такі самі події цього пристрою, навіть якщо тікет закрито; вони далі "
        "записуються, а погіршення серйозності все одно прийде\n"
        "🔎 Розслідувати — запустити AI-розслідування\n🧠 Глибше — повторити сильнішою моделлю (під звітом)\n"
        "✅ Закрити запропоновані — під тижневим оглядом: закрити всі тікети зі списку «Можна закрити»\n\n"
        "Автоматично:\n• кожен новий інцидент отримує оцінку AI (ризик 1–5, наступний крок)\n"
        "• ризик 4–5 → розслідування і друга думка без запиту\n"
        "• події зі списку очікуваних (твої входи на роутер) записуються й закриваються без сповіщення\n"
        "• алерт, що не дійшов через збій зв'язку, бот дошле пізніше з позначкою ⏱ (до 5 спроб за 24 год)\n"
        "• щопонеділка о 9:00 — тижневий огляд: причини відкритих тікетів і що можна закрити\n"
        f"• бюджет AI: ${b['day']:g}/день, ${b['month']:g}/місяць, ${b['investigation']:g}/розслідування; "
        "на межі AI вимикається, сповіщення йдуть далі\n\n"
        "netmon лише спостерігає: нічого не блокує і не змінює в мережі."
    )


def _show(con, inc_id: str) -> str:
    r = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    t = lambda ts: time.strftime("%m-%d %H:%M", time.localtime(ts))  # noqa: E731
    out = [
        f"{r['id']} [{r['severity']}] {r['status']}" + (f" ({r['resolution']})" if r["resolution"] else ""),
        r["title"],
        f"Повторів: {r['count']}, перший {t(r['created'])}, останній {t(r['last_seen'])}",
    ]
    if r["ai_risk"]:
        out.append(f"🤖 Ризик {r['ai_risk']}/5: {r['ai_summary']}\n➡️ {r['ai_next']}")
    ev = con.execute("SELECT ts, data FROM events WHERE incident_id = ? ORDER BY ts DESC LIMIT 3", (inc_id,))
    out += [f"• {t(e['ts'])} {e['data'][:200]}" for e in ev]
    inv = con.execute(
        "SELECT kind, risk, report FROM investigations WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (inc_id,)
    ).fetchone()
    if inv:
        what = {"investigate": "розслідування", "deep": "глибоке розслідування"}.get(inv["kind"], "друга думка")
        out.append(f"Останнє {what}:\n{inv['report']}")
    return "\n".join(out)


_ignored: set = set()


def _call(method: str, payload: dict, timeout: float = 15) -> dict:
    r = pipeline.tg_post(method, payload, timeout=timeout)
    r.raise_for_status()
    return r.json()


def _owner(cfg: dict) -> str:
    return str(os.environ.get("NETMON_TELEGRAM_CHAT_ID") or cfg["notify"]["telegram_chat_id"])


def _owner_id(cfg: dict) -> str | None:
    """Owner's Telegram user id: commands only from them; needed when the alert chat is a channel or a group."""
    v = os.environ.get("NETMON_TELEGRAM_OWNER_ID") or cfg["notify"].get("telegram_owner_id")
    return str(v) if v else None


def _alert_mid(con, inc_id: str) -> int | None:
    return con.execute("SELECT MAX(message_id) FROM tg_messages WHERE incident_id = ?", (inc_id,)).fetchone()[0]


def _say(cfg: dict, text: str, mid: int | None = None, markup=None) -> None:
    pipeline._send(cfg, text, "bot", markup, reply_to=mid, chat=cfg.get("reply_chat"))


def investigate_post(con, cfg: dict, inc_id: str, kind: str = "investigate", mid=None, quiet=False) -> None:
    """Run an investigation/challenge and post it; high risk chains a challenge."""
    mid = mid or _alert_mid(con, inc_id)
    out = investigate.run(con, cfg, inc_id, kind, notice=lambda t: _say(cfg, t))
    if not out:
        if not quiet:
            err = investigate.last_error or "вимкнено або вичерпано бюджет"
            _say(cfg, f"AI недоступний: {err}. Спробуйте ще раз пізніше.", mid)
        return
    title = {"investigate": "🔎", "deep": "🧠 Глибоке розслідування"}.get(kind, "🧐 Друга думка")
    deeper = {"inline_keyboard": [[{"text": "🧠 Глибше (сильна модель)", "callback_data": f"deep:{inc_id}"}]]}
    prof = profile.incident_line(con, cfg, con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone())
    _say(
        cfg,
        f"{title} {inc_id}\n{prof + chr(10) if prof else ''}{out['report']}\n💲${out['cost']:.4f}",
        mid,
        deeper if kind == "investigate" else None,
    )
    if kind == "investigate" and (out["risk"] or 0) >= 4:
        investigate_post(con, cfg, inc_id, "challenge", mid, quiet=True)


def _status(con, cfg: dict) -> str:
    sev = ", ".join(
        f"{r[0]}: {r[1]}"
        for r in con.execute("SELECT severity, COUNT(*) FROM incidents WHERE status = 'open' GROUP BY severity")
    )
    last = con.execute("SELECT MAX(ts) FROM events").fetchone()[0]
    now, b = time.time(), cfg["ai"]["budget"]
    day, month = ai.spent(con, ai.start_of(now, False)), ai.spent(con, ai.start_of(now, True))
    return (
        f"Відкриті інциденти: {sev or 'немає'}\n"
        f"Остання подія: {time.strftime('%Y-%m-%d %H:%M', time.localtime(last)) if last else '-'}\n"
        f"AI: сьогодні ${day:.2f}/${b['day']:g}, місяць ${month:.2f}/${b['month']:g}, "
        f"залишок ${max(ai.budget_left(con, cfg, now), 0):.2f}"
        + "".join(
            f"\n🔕 до {time.strftime('%d.%m', time.localtime(r['until']))}: {r['incident_id']} {r['title'][:70]}"
            for r in con.execute(
                "SELECT m.until, m.incident_id, i.title FROM mutes m JOIN incidents i ON i.id = m.incident_id"
                " WHERE m.until > ? ORDER BY m.until",
                (now,),
            )
        )
    )


def _mute(con, cfg: dict, inc_id: str, days: int, mid: int) -> None:
    """days = 0 removes the mute. The mute is per rule + device, so it also covers later incidents."""
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    if not days:
        con.execute("DELETE FROM mutes WHERE key = ?", (inc["key"],))
        return _say(cfg, f"🔔 {inc_id}: сповіщення знову ввімкнено.", mid)
    until = int(time.time()) + days * 86400
    con.execute(
        "INSERT OR REPLACE INTO mutes (key, until, severity, incident_id) VALUES (?, ?, ?, ?)",
        (inc["key"], until, inc["severity"], inc_id),
    )
    btn = {"inline_keyboard": [[{"text": "🔔 Увімкнути", "callback_data": f"unmute:{inc_id}"}]]}
    day = time.strftime("%d.%m.%Y", time.localtime(until))
    _say(cfg, f"🔕 {inc_id}: без сповіщень до {day}. Події далі записуються.", mid, btn)


def _list(con) -> str:
    rows = con.execute(
        "SELECT id, severity, ai_risk, title FROM incidents WHERE status = 'open' ORDER BY "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, last_seen DESC"
    ).fetchall()
    lines = [
        f"{r['id']} [{r['severity']}]" + (f" 🤖{r['ai_risk']}/5" if r["ai_risk"] else "") + f" — {r['title'][:90]}"
        for r in rows[:25]
    ]
    more = f"\n… ще {len(rows) - 25}" if len(rows) > 25 else ""
    return ("Відкриті інциденти:\n" + "\n".join(lines) + more) if rows else "Відкритих інцидентів немає."


def _callback(con, cfg: dict, cb: dict) -> None:
    act, _, inc_id = (cb.get("data") or "").partition(":")
    inc_id, mid = inc_id.upper(), cb["message"]["message_id"]
    exists = con.execute("SELECT 1 FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    try:
        _call("answerCallbackQuery", {"callback_query_id": cb["id"]})
    except httpx.HTTPError as e:
        log.warning("answerCallbackQuery failed: %s", type(e).__name__)
    if act == "rclose":
        done, skipped = review.close_proposed(con, inc_id)
        text = f"Закрито {len(done)}: {', '.join(done)}" if done else "Нічого закривати: ці тікети вже закриті."
        if skipped:
            text += f"\nНе закрив, бо після огляду були нові події: {', '.join(skipped)}"
        _say(cfg, text, mid)
        return
    if not exists or act not in (*MUTE_DAYS, "mine", "ok", "guest", "inv", "deep"):
        return
    if act in MUTE_DAYS:
        return _mute(con, cfg, inc_id, MUTE_DAYS[act], mid)
    if act in ("inv", "deep"):
        investigate_post(con, cfg, inc_id, "investigate" if act == "inv" else "deep", mid=mid)
        return
    con.execute("UPDATE incidents SET status = 'acked', resolution = ? WHERE id = ?", (act, inc_id))
    who = {"mine": "мій пристрій", "ok": "ок"}.get(act, "гість")
    _say(cfg, f"{inc_id}: {who}, закрито.", mid)


def find_id(con, text: str) -> str | None:
    """'NS-1206-007', '1206-007' or '7' (latest with that number) -> existing incident ID."""
    t = text.strip().upper().removeprefix("NS-")
    if re.fullmatch(r"\d{4}-\d{1,3}", t):
        mmdd, n = t.split("-")
        row = con.execute("SELECT id FROM incidents WHERE id = ?", (f"NS-{mmdd}-{int(n):03d}",)).fetchone()
    elif re.fullmatch(r"\d{1,3}", t):
        row = con.execute(
            "SELECT id FROM incidents WHERE id LIKE ? ORDER BY created DESC LIMIT 1", (f"NS-____-{int(t):03d}",)
        ).fetchone()
    else:
        return None
    return row[0] if row else None


def _command(con, cfg: dict, m: dict) -> None:
    words = (m.get("text") or "").split()
    if not words:
        return
    if len(words) == 1 and (bare := find_id(con, words[0])):  # just an incident number = /show
        words = ["show", bare]
    cmd = words[0].lower().lstrip("/").split("@")[0]
    cmd = ALIASES.get(cmd, cmd)
    mid = m["message_id"]
    if cmd not in COMMANDS:
        if words[0].startswith("/"):  # a mistyped command deserves a hint; plain chatter is ignored
            near = difflib.get_close_matches(cmd, COMMANDS, n=1, cutoff=0.5)
            _say(cfg, f"Невідома команда /{cmd}." + (f" Можливо, /{near[0]}?" if near else "") + " Див. /help", mid)
        return
    if cmd == "status":
        return _say(cfg, _status(con, cfg), mid)
    if cmd == "list":
        return _say(cfg, _list(con), mid)
    if cmd == "help":
        return _say(cfg, help_text(cfg), mid)
    refs = [x for x in re.split(r"[,\s]+", " ".join(words[1:])) if x]
    if cmd == "ack" and len(refs) > 1:  # several at once: /ack 2,1
        ids = [(r, find_id(con, r)) for r in refs]
        for _, i in ids:
            if i:
                con.execute("UPDATE incidents SET status = 'acked' WHERE id = ?", (i,))
        done, bad = [i for _, i in ids if i], [r for r, i in ids if not i]
        return _say(
            cfg, f"Закрито: {', '.join(done) or '—'}" + (f"\nНе знайдено: {', '.join(bad)}" if bad else ""), mid
        )
    days = 7
    if cmd == "mute" and refs and (len(refs) > 1 or m.get("reply_to_message")) and refs[-1].isdigit():
        days = min(max(int(refs.pop()), 1), 365)  # "/mute 7 30", or a reply "/mute 30"
    inc_id = (find_id(con, refs[0]) or refs[0].upper()) if refs else None
    if not inc_id and (rep := (m.get("reply_to_message") or {}).get("message_id")):
        row = con.execute("SELECT incident_id FROM tg_messages WHERE message_id = ?", (rep,)).fetchone()
        inc_id = row[0] if row else None
    if not inc_id or not con.execute("SELECT 1 FROM incidents WHERE id = ?", (inc_id,)).fetchone():
        return _say(cfg, "Вкажіть ID інциденту або дайте відповідь на алерт.", mid)
    if cmd == "show":
        return _say(cfg, _show(con, inc_id), mid)
    if cmd in ("mute", "unmute"):
        return _mute(con, cfg, inc_id, days if cmd == "mute" else 0, mid)
    if cmd == "ack":
        con.execute("UPDATE incidents SET status = 'acked' WHERE id = ?", (inc_id,))
        return _say(cfg, f"{inc_id}: закрито.", mid)
    alert_mid = None if cfg.get("reply_chat") else _alert_mid(con, inc_id)  # alert ids belong to the alert chat
    investigate_post(con, cfg, inc_id, cmd, alert_mid or mid)


def _foreign(con, cfg: dict, c: dict, why: str) -> None:
    """The bot was added to, or written from, a chat that is not ours: an incident, never the message text."""
    name = c.get("title") or c.get("username") or " ".join(filter(None, (c.get("first_name"), c.get("last_name"))))
    pipeline._raise(
        con,
        cfg,
        source="telegram",
        kind="bot_foreign_chat",
        subject=str(c.get("id")),
        data={"type": c.get("type"), "name": name, "why": why},
        severity="medium",
        title=f"Бот netmon у чужому чаті ({c.get('type')}: {name or c.get('id')}): {why}",
        window=86400,
    )


def handle(con, cfg: dict, upd: dict) -> None:
    obj = upd.get("callback_query") or upd.get("message") or upd.get("channel_post") or {}
    chat = str(((obj.get("message") or obj).get("chat") or {}).get("id"))
    sender, owner = str((obj.get("from") or {}).get("id")), _owner_id(cfg)
    if mcm := upd.get("my_chat_member"):
        c = mcm.get("chat") or {}
        ours = str(c.get("id")) in (_owner(cfg), owner)
        if not ours and (mcm.get("new_chat_member") or {}).get("status") in ("member", "administrator"):
            _foreign(con, cfg, c, "бота додано")
        return
    # alert channel: only its admins can post, so a post there is the owner's; other channels are ignored
    in_channel = "channel_post" in upd and chat == _owner(cfg)
    in_alert_chat = chat == _owner(cfg) and (not owner or sender == owner)  # group: owner's messages/taps only
    dm = bool(owner) and chat == owner  # private chat id == user id
    if not (in_channel or ("channel_post" not in upd and (in_alert_chat or dm))):
        c = (obj.get("message") or obj).get("chat") or {}
        if c.get("type") == "private" and "message" in upd:
            _foreign(con, cfg, c, "чуже повідомлення в особисті")
        if chat not in _ignored:
            _ignored.add(chat)
            log.warning("bot: ignoring chat %s", chat)
        return
    if dm and chat != _owner(cfg):
        cfg = {**cfg, "reply_chat": chat}  # answer in the DM, not in the alert chat
    if "callback_query" in upd:
        _callback(con, cfg, obj)
    else:
        _command(con, cfg, obj)


def step(con, cfg: dict) -> None:
    """One long-poll round; offset is persisted so restarts don't replay updates."""
    row = con.execute("SELECT value FROM ai_state WHERE key = 'tg_offset'").fetchone()
    body = {"timeout": 50, "allowed_updates": ["message", "callback_query", "channel_post", "my_chat_member"]}
    if row:
        body["offset"] = int(row["value"])
    for upd in _call("getUpdates", body, timeout=60)["result"]:
        con.execute(
            "INSERT OR REPLACE INTO ai_state (key, value) VALUES ('tg_offset', ?)", (str(upd["update_id"] + 1),)
        )
        try:
            handle(con, cfg, upd)
        except Exception:  # one bad update must not stop the bot
            log.exception("bot update failed")


def auto(con, cfg: dict) -> None:
    """Investigate one open high-risk incident that has no investigation yet."""
    row = con.execute(
        "SELECT id FROM incidents i WHERE status = 'open' AND ai_risk >= 4 AND NOT EXISTS "
        "(SELECT 1 FROM investigations WHERE incident_id = i.id AND kind = 'investigate') ORDER BY created LIMIT 1"
    ).fetchone()
    if row and ai.enabled(cfg):
        investigate_post(con, cfg, row["id"], quiet=True)


def set_menu() -> None:
    cmds = [{"command": c, "description": d.removeprefix("ID — ")[:256]} for c, d in COMMANDS.items()]
    try:
        _call("setMyCommands", {"commands": cmds})
    except httpx.HTTPError as e:
        log.warning("setMyCommands failed: %s", type(e).__name__)


OUTAGE_ERROR_S = 300  # Telegram unreachable this long -> one ERROR line instead of a warning per retry


class _Link:
    """Telegram reachability in the bot loop: blips are warnings with backoff, a long outage is one error."""

    def __init__(self):
        self.since, self.fails, self.reported = None, 0, False

    def fail(self, e: Exception, now: float) -> float:
        """Log the failure; returns how long to wait before the next try."""
        if self.since is None:
            self.since = now
        self.fails += 1
        if self.reported:
            pass
        elif now - self.since >= OUTAGE_ERROR_S:
            self.reported = True
            log.error("bot: Telegram unreachable for %d s (%s)", now - self.since, type(e).__name__)
        else:
            log.warning("bot: %s, retrying", type(e).__name__)  # type only: URLs carry the token
        return min(5 * 2 ** (self.fails - 1), 60)

    def ok(self, now: float) -> None:
        if self.reported:
            log.warning("bot: Telegram reachable again after %d s", now - self.since)
        self.since, self.fails, self.reported = None, 0, False


def run(con, cfg: dict) -> None:
    set_menu()
    last_auto, link = 0.0, _Link()
    while True:
        try:
            step(con, cfg)
            link.ok(time.time())
            if time.time() - last_auto >= 60:
                last_auto = time.time()
                pipeline.resend_pending(con, cfg)  # Telegram answers again: deliver alerts lost in an outage
                auto(con, cfg)
        except httpx.TransportError as e:
            time.sleep(link.fail(e, time.time()))
        except (httpx.HTTPError, ValueError, KeyError) as e:
            log.error("bot: %s", type(e).__name__)  # type only: URLs carry the token
            time.sleep(5)
        except Exception:
            log.exception("bot crashed in loop")
            time.sleep(5)
