"""Optional CalDAV output: dates in mail become calendar events. Off unless `caldav:` is set.

    caldav:
      calendar_url: https://dav.example.com/alex/calendar/   # a VEVENT collection
      contacts_url: https://dav.example.com/alex/contacts/   # a CardDAV address book (optional, read only)
      user_env: CALDAV_USER
      password_env: CALDAV_PASSWORD

The classifier also answers "is there a date to keep?": an appointment, booking or meeting in
any non-phishing email becomes a calendar event; a later email that moves or cancels it updates
or deletes that event. Any CalDAV app (DAVx5, Thunderbird, Apple Calendar) shows them.
"""
from __future__ import annotations

import base64
import datetime as dt
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import quote

triage = None   # the running triage module, handed over by setup() (see actions.py)
log = logging.getLogger("secretary")
CFG = None
FAILING = {"since": None, "error": ""}   # dead-man input: CalDAV failing since when, and why

# An event row is new -> sent; dirty -> sent when it moved; cancel -> cancelled when called off.
SCHEMA = """
CREATE TABLE IF NOT EXISTS dav (
  uid TEXT PRIMARY KEY, account TEXT, msgid TEXT, kind TEXT, title TEXT, due TEXT,
  start TEXT, end_ TEXT, location TEXT, note TEXT, link TEXT, priority INTEGER,
  state TEXT, created TEXT, updated TEXT);
CREATE INDEX IF NOT EXISTS dav_msg ON dav (account, msgid);
"""
# Added 2026-10-23: every message of the conversation, and the sender.
COLUMNS = {"msgids": "TEXT", "sender": "TEXT"}


def enabled():
    return CFG is not None


def setup(cfg, triage_module):
    """Called from triage.init(): remember the config and create the table."""
    global CFG, triage
    triage = triage_module
    CFG = cfg or None
    FAILING.update(since=None, error="")
    if CFG:
        with triage._lock:
            triage._db.executescript(SCHEMA)
            have = {r[1] for r in triage._db.execute("PRAGMA table_info(dav)")}
            for name, kind in COLUMNS.items():
                if name not in have:
                    triage._db.execute(f"ALTER TABLE dav ADD COLUMN {name} {kind}")
            triage._db.execute("UPDATE dav SET msgids=msgid WHERE msgids IS NULL")


# ---------------------------------------------------------------- classifier fields

def schema_fields(owner):
    return {
        "events": {"type": "array", "description":
                   f"Appointments, reservations, flights, meetings, school or club events {owner} is booked "
                   "for or clearly expected at, with a date in the email. Not sales or marketing events, "
                   "not deadlines. Usually empty.",
                   "items": {"type": "object", "additionalProperties": False,
                             "required": ["change", "title", "start", "end", "location"],
                             "properties": {
                                 "change": {"type": "string", "enum": ["new", "update", "cancel"],
                                            "description": "new booking; update = an existing one moved or "
                                                           "changed (give the NEW details); cancel = called off"},
                                 "title": {"type": "string", "description": "under 60 characters"},
                                 "start": {"type": "string", "description":
                                           "local time YYYY-MM-DDTHH:MM, or YYYY-MM-DD if all day"},
                                 "end": {"type": "string", "description": "same format, or empty"},
                                 "location": {"type": "string", "description": "address or place, or empty"}}}},
    }


INSTRUCTIONS = """
Separately, note any dates {owner} must KEEP (events).
Resolve relative dates ("next Tuesday") against the email's Date header. A newsletter or sale is
never an event."""


# ---------------------------------------------------------------- recording

def link_for(spec, msgid):
    """A link that opens the message, where the webmail can search by Message-ID."""
    if spec.get("host") == "imap.gmail.com" and msgid:
        return (f"https://mail.google.com/mail/u/{spec['user']}/#search/"
                + quote("rfc822msgid:" + msgid.strip("<>"), safe=""))
    return ""


def record(spec, m, out):
    """Queue the events this email produced. Never talks to the network."""
    if not enabled() or out.get("phishing") or not CFG.get("calendar_url"):
        return
    account = spec["user"]
    refs = set(m.get("refs") or [])
    note = f"{m['sender_name']}: {m['subject']}\n{out.get('summary', '')}\n({account})"
    link = link_for(spec, m["msgid"])
    for ev in out.get("events") or []:
        record_event(account, m, refs, ev, note, link)


def same_sender(row, sender):
    return bool(sender) and (row["sender"] or "").lower() == sender.lower()


def record_event(account, m, refs, ev, note, link):
    start, end = _when(ev.get("start")), _when(ev.get("end"))
    if start.endswith("T00:00"):
        # the model writes T00:00 when the mail gives a day but no time: that is an all-day
        # event, not one at midnight ("12 am to 1 am" in the calendar, UI rescore 6)
        start, end = start[:10], ""
    title = (ev.get("title") or "").strip()[:120]
    change = ev.get("change") or "new"
    if change in ("update", "cancel"):
        # a change, like a cancel, must come from the same conversation or sender: otherwise any
        # email could move a similarly titled event (backend review M6, 2026-12-03)
        target = find_event(account, m["sender"], refs, title, anyone=False)
        if target and change == "cancel":
            set_state(target["uid"], "cancel" if target["state"] in ("sent", "dirty") else "cancelled")
            log.info("cancelling event: %s", target["title"])
            return
        if target and start and not _past(start):
            update(target, {"title": title or target["title"], "start": start, "end_": end or "",
                            "location": (ev.get("location") or target["location"])[:200], "note": note,
                            "link": link, "msgid": m["msgid"], "msgids": f"{target['msgids']} {m['msgid']}"})
            log.info("moved event: %s -> %s", target["title"], start)
            return
        if change == "cancel":
            return
    if not start or not title or _past(start) or duplicate_event(title, start):
        return
    insert("event", account, m, {"title": title, "note": note, "link": link, "msgid": m["msgid"]},
           start=start, end_=end or "", location=(ev.get("location") or "")[:200])


def insert(kind, account, m, fields, **more):
    row = {"uid": f"{uuid.uuid4()}@mail-triage", "account": account, "kind": kind, "start": "",
           "end_": "", "location": "", "msgids": m["msgid"], "sender": m["sender"],
           "state": "new", "created": triage.now().isoformat(),
           "updated": triage.now().isoformat(), **fields, **more}
    triage.q(f"INSERT INTO dav ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", *row.values())
    log.info("queued %s for %s: %s", kind, account, row["title"])


def update(row, fields):
    """Change a queued or sent item; it is re-sent whole on the next round."""
    state = "new" if row["state"] == "new" else "dirty"
    sets = ", ".join(f"{k}=?" for k in fields)
    triage.q(f"UPDATE dav SET {sets}, state=?, updated=? WHERE uid=?",
             *fields.values(), state, triage.now().isoformat(), row["uid"])


def _words(s):
    return {w for w in s.lower().replace(":", " ").split() if len(w) > 2}


def find_event(account, sender, refs, title, anyone=True):
    """The event a change notice is about: same conversation, else same sender with a similar title,
    else (unless anyone=False) any upcoming event with a clearly similar title."""
    live = [r for r in rows("kind='event' AND state IN ('new','sent','dirty') AND start>=?",
                            triage.now().date().isoformat())]
    by_thread = [r for r in live if r["account"] == account and refs & set((r["msgids"] or "").split())]
    if by_thread:
        return by_thread[-1]
    words = _words(title)

    def similar(r, share):
        theirs = _words(r["title"])
        return bool(words & theirs) and len(words & theirs) >= share * min(len(words), len(theirs))
    return next((r for r in reversed(live) if same_sender(r, sender) and similar(r, 0.34)), None) \
        or (next((r for r in reversed(live) if similar(r, 0.6)), None) if anyone else None)


def _when(s):
    """'YYYY-MM-DD' or 'YYYY-MM-DDTHH:MM' (local), normalised; '' if unusable."""
    s = (s or "").strip()
    try:
        if len(s) == 10:
            return dt.date.fromisoformat(s).isoformat()
        return dt.datetime.fromisoformat(s[:16]).strftime("%Y-%m-%dT%H:%M")
    except ValueError:
        return ""


def _past(start):
    return start[:10] < triage.now().date().isoformat()


def duplicate_event(title, start):
    """The same booking tends to arrive three times: confirmation, reminder, change notice."""
    words = set(title.lower().split())
    for (other,) in triage.q("SELECT title FROM dav WHERE kind='event' AND start=? AND state!='cancelled'", start):
        theirs = set(other.lower().split())
        if words & theirs and len(words & theirs) * 2 >= min(len(words), len(theirs)):
            return True
    return False


# ---------------------------------------------------------------- iCalendar

def _esc(s):
    return (s or "").replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def _fold(line):
    out, b = [], line.encode()
    while len(b) > 75:
        cut = 75
        while cut and (b[cut] & 0xC0) == 0x80:   # never split a UTF-8 character
            cut -= 1
        out.append(b[:cut].decode())
        b = b" " + b[cut:]
    out.append(b.decode())
    return "\r\n".join(out)


def _utc(t=None):
    return (t or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _stamp(local):
    """iCalendar property suffix for a local date or datetime: ';VALUE=DATE:20261025' or ':...Z'."""
    if len(local) == 10:
        return ";VALUE=DATE:" + local.replace("-", "")
    return ":" + _utc(dt.datetime.fromisoformat(local).replace(tzinfo=triage.TZ))


def ics(row):
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//mail-triage//EN", "BEGIN:VEVENT",
             f"UID:{row['uid']}", f"DTSTAMP:{_utc()}", f"SUMMARY:{_esc(row['title'])}",
             f"DESCRIPTION:{_esc(row['note'])}"]
    if row["link"]:
        lines.append(f"URL:{row['link']}")
    start = row["start"]
    if len(start) == 10:
        end = row["end_"] if len(row["end_"] or "") == 10 and row["end_"] > start else None
        end = end or (dt.date.fromisoformat(start) + dt.timedelta(days=1)).isoformat()
    else:
        end = row["end_"] if len(row["end_"] or "") == 16 and row["end_"] > start else None
        end = end or (dt.datetime.fromisoformat(start) + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M")
    lines += [f"DTSTART{_stamp(start)}", f"DTEND{_stamp(end)}"]
    if row["location"]:
        lines.append(f"LOCATION:{_esc(row['location'])}")
    lines += ["END:VEVENT", "END:VCALENDAR"]
    return "\r\n".join(_fold(x) for x in lines) + "\r\n"


# ---------------------------------------------------------------- CalDAV

def _http(method, url, body=None, headers=None):
    """(status, text, etag). 404 and 412 come back as statuses, everything else raises."""
    user = os.environ.get(CFG.get("user_env", "CALDAV_USER"), "")
    pw = os.environ.get(CFG.get("password_env", "CALDAV_PASSWORD"), "")
    auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
    h = {"Authorization": f"Basic {auth}", **(headers or {})}
    if body is not None:
        h["Content-Type"] = "text/calendar; charset=utf-8"
    req = urllib.request.Request(url, body.encode() if body is not None else None, h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode(errors="replace"), r.headers.get("ETag")
    except urllib.error.HTTPError as e:
        if e.code in (404, 410, 412):
            return e.code, "", None
        raise


def contact_emails():
    """Email addresses in the address book at `contacts_url` (optional), lowercased. The sorter
    counts them as known people, the same as addresses the owner has written to."""
    url = (CFG or {}).get("contacts_url")
    if not url:
        return set()
    status, text, _ = _http("GET", url)
    if status != 200:
        raise RuntimeError(f"address book {url}: HTTP {status}")
    text = re.sub(r"\r?\n[ \t]", "", text)   # unfold
    found = re.findall(r"^(?:[\w-]+\.)?EMAIL[^:\n]*:(.+?)\r?$", text, re.M | re.I)
    return {e.strip().lower() for e in found if "@" in e}


def href(row):
    return CFG["calendar_url"].rstrip("/") + "/" + quote(row["uid"].split("@")[0], safe="") + ".ics"


COLS = ("uid", "account", "msgid", "kind", "title", "start", "end_", "location", "note", "link",
        "state", "msgids", "sender", "created", "updated")


def rows(where, *args):
    return [dict(zip(COLS, r, strict=True))
            for r in triage.q(f"SELECT {', '.join(COLS)} FROM dav WHERE {where} ORDER BY created", *args)]


def set_state(uid, state, seen=None):
    """With `seen` (the row's `updated` when it was read), only if nothing changed it since:
    an email can update the row on its account's thread while a sync is mid-request."""
    if seen is None:
        triage.q("UPDATE dav SET state=?, updated=? WHERE uid=?", state, triage.now().isoformat(), uid)
    else:
        triage.q("UPDATE dav SET state=?, updated=? WHERE uid=? AND updated=?",
                 state, triage.now().isoformat(), uid, seen)


def _ok(status, what):
    if status not in (200, 201, 204):
        raise RuntimeError(f"{what}: HTTP {status}")


def push():
    """Send what changed. One bad row is logged and retried next round; it never holds up the
    others. Returns the last error, or '' when everything went through."""
    error = ""
    for row in rows("kind='event' AND state IN ('new','dirty','cancel')"):
        try:
            if row["state"] == "new":
                # 412 = already there (sent just before a restart): that's fine too
                status, _, _ = _http("PUT", href(row), ics(row), {"If-None-Match": "*"})
                if status != 412:
                    _ok(status, "PUT")
                set_state(row["uid"], "sent", row["updated"])
            elif row["state"] == "dirty":
                # Look first, so an edit made in a calendar app meanwhile is not overwritten blind.
                status, _, etag = _http("GET", href(row))
                headers = {"If-Match": etag} if status == 200 and etag else {}
                status, _, _ = _http("PUT", href(row), ics(row), headers)
                if status == 412:
                    continue   # changed in the app between our GET and PUT: next round
                _ok(status, "PUT")
                set_state(row["uid"], "sent", row["updated"])
            else:
                status, _, _ = _http("DELETE", href(row))
                if status not in (404, 410):
                    _ok(status, "DELETE")
                set_state(row["uid"], "cancelled", row["updated"])
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
            log.error("caldav event %r failed: %s", row["title"], error)
    return error


def sync_once():
    """One round: push. Updates FAILING."""
    try:
        error = push()
    except Exception as e:
        error = f"{type(e).__name__}: {e}"
        log.error("caldav sync failed: %s", error)
    if error:
        FAILING["since"] = FAILING["since"] or time.time()
        FAILING["error"] = error[:120]
    else:
        FAILING.update(since=None, error="")


def loop():
    while True:
        sync_once()
        time.sleep(60)


def health():
    """'' when fine, else why the calendar has been out of sync for over an hour."""
    if FAILING["since"] and time.time() - FAILING["since"] > 3600:
        return f"caldav failing {int((time.time() - FAILING['since']) // 60)} min: {FAILING['error']}"
    return ""


def start():
    if not enabled():
        return
    threading.Thread(target=loop, name="caldav", daemon=True).start()
    log.info("caldav: events -> %s", CFG.get("calendar_url") or "-")
