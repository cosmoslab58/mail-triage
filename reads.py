"""Read-only views of what the sorter recorded, for a front end. Served by the actions API
(actions.py) so a front end never opens triage.db itself: the tables stay private to this
service, and these answers are the contract (tests/test_reads.py).

    POST /records {"msgids": [...]}     [record], the sorter's notes on those messages (at most 500)
    GET  /records/search?q=&days=30     [record], newest first, at most 15: every word of q in the
                                        sender, name, subject or summary (or, if none has every
                                        word, any of them)
    GET  /senders?days=60               [{"account", "sender", "name", "n", "last", "unsubscribed"}]
                                        who filled Later, most mail first (phishing left out),
                                        at most 60; unsubscribed is {"ts", "method", "detail"} or null
    GET  /event-links                   [{"uid", "account", "msgid"}] each calendar event the
                                        secretary made, with the newest email behind it
    GET  /stats?since=<ISO time>        {"total", "urgent", "later", "inbox", "moved", "phishing",
                                        "unsubscribed", "top": [{"account", "sender", "name", "n"}]}
                                        counts since then; top: the 10 senders that filled Later most

A record is {"account", "msgid", "ts", "sender", "sender_name", "subject", "summary", "category",
"tier", "phishing", "bulk", "emergency", "gone_at"}. tier is what the owner last said: a move by
hand (`corrected`) wins over the classifier. Times are local ISO strings, as stored.
"""
from __future__ import annotations

import datetime as dt
import re

# set by actions.start(): the running triage module (see actions.py for why it is handed over)
triage = None

TIER = "COALESCE(corrected, tier)"
RECORD = (f"account, msgid, ts, sender, sender_name, subject, summary, category, {TIER} tier, "
          "COALESCE(phishing, 0) phishing, COALESCE(bulk, 0) bulk, COALESCE(emergency, 0) emergency, gone_at")
MAX_IDS = 500


class BadRequest(ValueError):
    pass


def _rows(sql: str, *args) -> list[dict]:
    with triage._lock:
        cur = triage._db.execute(sql, args)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def _record(r: dict) -> dict:
    return {**r, "phishing": bool(r["phishing"]), "bulk": bool(r["bulk"]), "emergency": bool(r["emergency"])}


def records(msgids) -> list[dict]:
    if not isinstance(msgids, list) or not all(isinstance(m, str) for m in msgids):
        raise BadRequest("msgids must be a list of strings")
    msgids = msgids[:MAX_IDS]
    if not msgids:
        return []
    return [_record(r) for r in _rows(f"SELECT {RECORD} FROM messages WHERE msgid IN ({','.join('?' * len(msgids))})",
                                      *msgids)]


def search(query: str, days: int) -> list[dict]:
    words = [w for w in re.findall(r"[\w@.'-]+", (query or "").lower()) if len(w) > 1][:6]
    if not words:
        return []
    start = _ago(days)
    hay = "lower(coalesce(sender,'')||' '||coalesce(sender_name,'')||' '||coalesce(subject,'')||' '||coalesce(summary,''))"
    for joiner in (" AND ", " OR "):
        where = joiner.join(f"{hay} LIKE ?" for _ in words)
        rows = _rows(f"SELECT {RECORD} FROM messages WHERE ts >= ? AND ({where}) ORDER BY ts DESC LIMIT 15",
                     start, *[f"%{w}%" for w in words])
        if rows:
            return [_record(r) for r in rows]
    return []


def senders(days: int) -> list[dict]:
    rows = _rows(f"""SELECT account, sender, COUNT(*) n, MAX(ts) last,
                            (SELECT sender_name FROM messages m2 WHERE m2.account=m.account AND m2.sender=m.sender
                             ORDER BY ts DESC LIMIT 1) name
                     FROM messages m
                     WHERE ts > ? AND {TIER}='later' AND COALESCE(phishing,0)=0 AND sender LIKE '%@%'
                     GROUP BY account, sender ORDER BY n DESC, last DESC LIMIT 60""", _ago(days))
    done = {(u["account"], u["sender"]): u for u in _rows("SELECT account, sender, ts, method, detail FROM unsubscribed")}
    for r in rows:
        u = done.get((r["account"], r["sender"]))
        r["unsubscribed"] = {"ts": u["ts"], "method": u["method"], "detail": u["detail"]} if u else None
    return rows


def event_links() -> list[dict]:
    try:
        rows = _rows("SELECT uid, account, msgid, msgids FROM dav WHERE msgid IS NOT NULL AND msgid != ''")
    except Exception:   # noqa: BLE001 (no secretary configured: no dav table, so no events)
        return []
    return [{"uid": r["uid"], "account": r["account"], "msgid": ((r["msgids"] or "").split() or [r["msgid"]])[-1]}
            for r in rows]


def stats(since: str) -> dict:
    if not since:
        raise BadRequest("need since (an ISO time)")
    row = _rows(f"""SELECT COUNT(*) total, SUM(tier='now') urgent, SUM({TIER}='later') later,
                           SUM({TIER} IN ('now','today')) inbox, SUM(corrected IS NOT NULL) moved,
                           SUM(COALESCE(phishing,0)=1) phishing
                    FROM messages WHERE ts >= ?""", since)[0]
    top = _rows(f"""SELECT account, sender, MAX(sender_name) name, COUNT(*) n FROM messages
                    WHERE ts >= ? AND {TIER}='later' AND COALESCE(phishing,0)=0
                    GROUP BY sender ORDER BY n DESC LIMIT 10""", since)
    unsub = _rows("SELECT COUNT(*) n FROM unsubscribed WHERE ts >= ?", since)[0]["n"]
    return {**{k: row[k] or 0 for k in row}, "unsubscribed": unsub, "top": top}


def _ago(days: int) -> str:
    return (triage.now() - dt.timedelta(days=days)).isoformat()
