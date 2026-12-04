"""Moves go through IMAP and are recorded as corrections; the API refuses without its token."""
import datetime as dt
import json
import urllib.error
import urllib.request

import pytest

import actions

HDR = actions.HEADERS


class FakeIMAP:
    """Folders of {uid: raw headers}; just enough of IMAPClient for actions.py."""

    def __init__(self, folders, junk="[Gmail]/Spam"):
        self.folders, self.junk, self.sel, self.moves = folders, junk, None, []
        self.seen, self.readonly = set(), {}   # (folder, uid) that are read; folder -> last select mode

    def find_special_folder(self, flag):
        return self.junk if self.junk in self.folders else None

    def folder_exists(self, f):
        return f in self.folders

    def select_folder(self, f, readonly=False):
        self.sel = f
        self.readonly[f] = readonly

    def has_capability(self, cap):
        return False

    def search(self, crit, charset=None):
        if crit[0] == "UID":
            have = sorted(self.folders[self.sel])
            if crit[1] == "*":
                return have[-1:]
            lo, hi = map(int, crit[1].split(":"))
            return [u for u in have if lo <= u <= hi]
        if crit[0] == "HEADER":
            return [u for u, raw in self.folders[self.sel].items() if crit[2].encode() in raw]
        words = [crit[i + 1] for i, c in enumerate(crit) if c == "TEXT"]
        return [u for u, raw in self.folders[self.sel].items() if all(w.lower().encode() in raw.lower() for w in words)]

    def fetch(self, uids, parts):
        return {u: {HDR: self.folders[self.sel][u], actions.HEADERS_TO: self.folders[self.sel][u],
                    b"BODY[]": self.folders[self.sel][u],
                    b"FLAGS": (actions.SEEN,) if (self.sel, u) in self.seen else ()}
                for u in uids if u in self.folders[self.sel]}   # a moved-away UID: nothing, like a server

    def add_flags(self, uids, flags):
        assert not self.readonly[self.sel]
        self.seen.update((self.sel, u) for u in uids)

    def remove_flags(self, uids, flags):
        assert not self.readonly[self.sel]
        self.seen.difference_update((self.sel, u) for u in uids)

    def move(self, uids, dest):
        for u in uids:
            self.folders[dest][u + 100] = self.folders[self.sel].pop(u)
        self.moves.append((self.sel, dest))

    def logout(self):
        pass


def raw(msgid, subj="Hello", frm="Jo <jo@example.com>"):
    return f"From: {frm}\r\nSubject: {subj}\r\nDate: Fri, 09 Oct 2026 10:00:00 -0400\r\nMessage-ID: {msgid}\r\n\r\n".encode()


@pytest.fixture
def ax(env):
    triage, _, _ = env
    actions.triage = triage
    triage.CFG["accounts"].append({"user": "ro@x.com", "host": "h", "password_env": "P", "move": False})
    return triage


def box():
    return FakeIMAP({"INBOX": {1: raw("<a@1>")}, "Later": {}, "[Gmail]/Spam": {7: raw("<s@1>", "You won")}})


def test_inbox_to_later_records_the_correction(ax):
    ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
         "a@x.com", "<a@1>", "2026-10-09", "jo@example.com", "Hello", "today")
    imap = box()
    out = actions.move("a@x.com", "<a@1>", "later", connect=lambda: imap)
    assert out["moved_from"] == "INBOX" and imap.moves == [("INBOX", "Later")]
    assert ax.q("SELECT corrected FROM messages WHERE msgid='<a@1>'") == [("later",)]


def test_moving_back_to_its_own_tier_clears_the_correction(ax):
    ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier,corrected) VALUES (?,?,?,?,?,?,?)",
         "a@x.com", "<a@1>", "2026-10-09", "jo@example.com", "Hello", "later", "today")
    imap = FakeIMAP({"INBOX": {1: raw("<a@1>")}, "Later": {}, "[Gmail]/Spam": {}})
    actions.move("a@x.com", "<a@1>", "later", connect=lambda: imap)
    assert ax.q("SELECT corrected FROM messages WHERE msgid='<a@1>'") == [(None,)]


def test_rescue_from_spam_is_recorded_before_it_reaches_the_inbox(ax):
    imap = box()
    actions.move("a@x.com", "<s@1>", "inbox", connect=lambda: imap)
    assert imap.moves == [("[Gmail]/Spam", "INBOX")]
    row = ax.q("SELECT tier, corrected, subject, digested FROM messages WHERE msgid='<s@1>'")
    assert row == [("spam", "today", "You won", 1)]   # the watcher skips known msgids


def test_shared_box_can_be_moved_by_hand(ax):
    assert actions.move("ro@x.com", "<a@1>", "later", connect=box)["moved_to"] == "Later"
    assert actions.move("ro@x.com", "<a@1>", "spam", connect=box)["moved_to"] == "[Gmail]/Spam"


def test_missing_message_is_410_and_marked_gone(ax):
    ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
         "a@x.com", "<nope@1>", "2026-10-09", "jo@example.com", "deleted", "today")
    with pytest.raises(actions.ActionError) as e:
        actions.move("a@x.com", "<nope@1>", "later", connect=box)
    assert e.value.status == 410
    assert ax.q("SELECT gone_at IS NOT NULL FROM messages WHERE msgid='<nope@1>'") == [(1,)]


def test_already_in_place_is_ok(ax):
    assert actions.move("a@x.com", "<a@1>", "inbox", connect=box)["moved_from"] is None


def test_spam_listing(ax):
    items = actions.spam_for({"user": "a@x.com"}, 30, connect=box)
    assert [(m["msgid"], m["subject"], m["sender"]) for m in items] == [("<s@1>", "You won", "jo@example.com")]


def test_api_needs_the_token(ax, monkeypatch):
    monkeypatch.setenv("T", "secret")
    server = actions.start({"listen": "127.0.0.1:0", "token_env": "T"}, ax)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"{url}/accounts")
        assert e.value.code == 401
        req = urllib.request.Request(f"{url}/accounts", headers={"Authorization": "Bearer secret"})
        users = json.load(urllib.request.urlopen(req))
        assert {"user": "ro@x.com", "move": False} in users
    finally:
        server.shutdown()


def test_api_off_without_token(ax, monkeypatch):
    monkeypatch.delenv("T", raising=False)
    assert actions.start({"listen": "127.0.0.1:0", "token_env": "T"}, ax) is None
    assert actions.start(None, ax) is None


def test_message_is_readable_text(ax):
    html_mail = (b"From: Jo <jo@example.com>\r\nSubject: Lunch\r\nMessage-ID: <h@1>\r\n"
                 b"Content-Type: text/html\r\n\r\n<style>p{}</style><p>Hi&nbsp;there</p><p>Lunch<br>Friday?</p>")
    imap = FakeIMAP({"INBOX": {}, "Later": {3: html_mail}, "[Gmail]/Spam": {}})
    out = actions.message("a@x.com", "<h@1>", connect=lambda: imap)
    assert out["folder"] == "Later" and out["subject"] == "Lunch"
    assert out["text"] == "Hi there\nLunch\nFriday?"


def test_message_gone_is_410(ax):
    with pytest.raises(actions.ActionError) as e:
        actions.message("a@x.com", "<nope@1>", connect=box)
    assert e.value.status == 410


def test_folder_listing_shows_read_state_without_changing_it(ax):
    imap = FakeIMAP({"INBOX": {1: raw("<a@1>"), 2: raw("<b@1>", "Two")}, "Later": {}, "[Gmail]/Spam": {}})
    imap.seen.add(("INBOX", 1))
    items = actions.listing({"user": "a@x.com"}, "inbox", 14, connect=lambda: imap)
    assert {m["msgid"]: m["seen"] for m in items} == {"<a@1>": True, "<b@1>": False}
    assert imap.readonly["INBOX"] is True


def test_mark_read_and_unread(ax):
    imap = FakeIMAP({"INBOX": {1: raw("<a@1>")}, "Later": {5: raw("<l@1>")}, "[Gmail]/Spam": {}})
    out = actions.set_seen("a@x.com", ["<a@1>", "<l@1>"], True, connect=lambda: imap)
    assert out["changed"] == 2 and imap.seen == {("INBOX", 1), ("Later", 5)}
    actions.set_seen("a@x.com", ["<l@1>"], False, connect=lambda: imap)
    assert imap.seen == {("INBOX", 1)}


def test_shared_box_can_be_marked_read(ax):
    imap = box()
    assert actions.set_seen("ro@x.com", ["<a@1>"], True, connect=lambda: imap)["changed"] == 1


def test_opening_with_read_marks_it_read(ax):
    imap = FakeIMAP({"INBOX": {1: raw("<a@1>")}, "Later": {}, "[Gmail]/Spam": {}})
    assert actions.message("a@x.com", "<a@1>", connect=lambda: imap)["seen"] is False
    assert imap.seen == set()                                   # peeked
    assert actions.message("a@x.com", "<a@1>", read=True, connect=lambda: imap)["seen"] is True
    assert imap.seen == {("INBOX", 1)}


@pytest.mark.parametrize("bad", ["", "<a>\r\nX1 UID MOVE 1:* Trash", "no-brackets", "<a b>", "<é@x>", None])
def test_only_real_message_ids_reach_imap(ax, bad):
    called = []
    for fn in (lambda: actions.message("a@x.com", bad, connect=lambda: called.append(1)),
               lambda: actions.move("a@x.com", bad, "later", connect=lambda: called.append(1)),
               lambda: actions.set_seen("a@x.com", [bad], True, connect=lambda: called.append(1))):
        with pytest.raises(actions.ActionError) as e:
            fn()
        assert e.value.status == 400
    assert not called


def test_bad_days_is_a_400(ax, monkeypatch):
    monkeypatch.setenv("T", "secret")
    server = actions.start({"listen": "127.0.0.1:0", "token_env": "T"}, ax)
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/spam?days=abc",
                                     headers={"Authorization": "Bearer secret"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 400
    finally:
        server.shutdown()


def test_forwarded_message_does_not_replace_the_body(ax):
    from email import message_from_bytes, policy
    raw = (b"From: a@x\r\nMessage-ID: <f@1>\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/html\r\n\r\n<p>See below</p>\r\n"
           b"--B\r\nContent-Type: message/rfc822\r\n\r\nFrom: b@y\r\nContent-Type: text/plain\r\n\r\nOld mail\r\n--B--\r\n")
    assert actions.readable(message_from_bytes(raw, policy=policy.default)) == "See below"


def test_mark_read_looks_where_told_and_stops_when_found(ax):
    imap = FakeIMAP({"INBOX": {1: raw("<a@1>")}, "Later": {5: raw("<l@1>")}, "[Gmail]/Spam": {}})
    selected = []
    real = imap.select_folder
    imap.select_folder = lambda f, readonly=False: selected.append(f) or real(f, readonly)
    actions.set_seen("a@x.com", ["<l@1>"], True, where="later", connect=lambda: imap)
    assert selected == ["Later"] and imap.seen == {("Later", 5)}


def test_logins_are_reused_and_dropped_when_broken(ax, monkeypatch):
    made = []

    class Conn(FakeIMAP):
        alive = True
        def noop(self):
            if not self.alive:
                raise OSError("gone")
    def connect(self):
        c = Conn({"INBOX": {1: raw("<a@1>")}, "Later": {}, "[Gmail]/Spam": {}})
        made.append(c)
        return c
    monkeypatch.setattr(ax.Account, "connect", connect)
    actions._pool.clear()
    actions.set_seen("a@x.com", ["<a@1>"], True)
    actions.set_seen("a@x.com", ["<a@1>"], False)
    assert len(made) == 1                       # second call reused the login
    made[0].alive = False
    actions.set_seen("a@x.com", ["<a@1>"], True)
    assert len(made) == 2                       # a dead one is replaced
    actions._pool.clear()


def test_search_finds_mail_in_every_folder_once_and_refuses_junk_queries():
    imap = FakeIMAP({"INBOX": {1: raw("<a@1>", "Your LL Bean order shipped")},
                     "Later": {2: raw("<b@2>", "LL Bean sale"), 3: raw("<c@3>", "Other")}}, junk="none")
    since = dt.date(2026, 1, 1)
    out = actions.search({"user": "a@x.com"}, ["bean"], since, connect=lambda: imap)
    assert {m["msgid"] for m in out} == {"<a@1>", "<b@2>"}
    assert all(imap.readonly[f] for f in imap.readonly)   # searching never marks anything
    assert actions.search({"user": "a@x.com"}, ["bean", "shipped"], since, connect=lambda: imap)[0]["folder"] == "INBOX"
    assert actions.search_terms('x "bean"\r\nA1 LOGOUT') == ["bean", "A1", "LOGOUT"]
    with pytest.raises(actions.ActionError):
        actions.search_terms("  ")


def test_important_is_now_today_mail_still_in_the_inbox(ax):
    now = ax.now().isoformat()
    rows = [("<a@1>", "now", None, 0), ("<b@1>", "today", None, 0), ("<c@1>", "later", None, 0),
            ("<d@1>", "today", "later", 0), ("<e@1>", "now", None, 1), ("<f@1>", "today", None, 0)]
    for msgid, tier, corrected, phishing in rows:
        ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier,summary,corrected,phishing) VALUES (?,?,?,?,?,?,?,?,?)",
             "a@x.com", msgid, now, "jo@example.com", "S " + msgid, tier, "sum", corrected, phishing)
    inbox = {"items": [{"account": "a@x.com", "msgid": m, "seen": m == "<a@1>"} for m in ("<a@1>", "<b@1>", "<e@1>")],
             "errors": {}}
    out = actions.important(24, folder_fn=lambda name, days: inbox)
    # c is later, d was moved to Later, e is phishing, f left the inbox
    assert sorted((m["msgid"], m["seen"]) for m in out["items"]) == [("<a@1>", True), ("<b@1>", False)]


class MissingIndex(FakeIMAP):
    """A server whose HEADER search misses messages (Purelymail did, for one in Later)."""

    def search(self, crit, charset=None):
        return [] if crit[0] == "HEADER" else super().search(crit, charset)


def test_mark_read_finds_a_message_the_server_search_misses(ax):
    c = MissingIndex({"INBOX": {}, "Later": {5: raw("<w@1>", "Watchtower"), 6: raw("<other@1>")}, "[Gmail]/Spam": {}})
    out = actions.set_seen("a@x.com", ["<w@1>"], True, where="later", connect=lambda: c)
    assert out == {"ok": True, "changed": 1} and ("Later", 5) in c.seen and ("Later", 6) not in c.seen


def test_the_fallback_reads_only_the_newest_messages_and_never_searches_all(ax, monkeypatch):
    """SEARCH ALL in Gmail's All Mail answered past imaplib's 1 MB limit (2026-10-28)."""
    monkeypatch.setattr(actions.triage, "SCAN", 2)
    c = MissingIndex({"INBOX": {1: raw("<old@1>"), 7: raw("<x@1>"), 8: raw("<w@1>")}})
    c.select_folder("INBOX")
    asked = []
    real = c.search
    c.search = lambda crit, charset=None: asked.append(crit) or real(crit, charset)
    assert actions.search_msgids(c, ["<w@1>", "<old@1>"]) == {"<w@1>": [8]}
    assert ["ALL"] not in asked


def test_gmail_trusts_its_own_search(ax):
    c = MissingIndex({"INBOX": {8: raw("<w@1>")}})
    c.has_capability = lambda cap: cap == "X-GM-EXT-1"
    c.select_folder("INBOX")
    assert actions.search_msgids(c, ["<w@1>"]) == {}


def test_a_busy_account_connection_is_not_waited_on(ax, monkeypatch):
    """One slow request held an account's kept connection and the Mail page queued behind it."""
    monkeypatch.setattr(actions, "LOCK_WAIT_S", 0.1)
    fresh = []
    monkeypatch.setattr(actions.triage, "Account", lambda spec: type("A", (), {"connect": lambda self: fresh.append(1) or box()})())
    lock = actions._lock("a@x.com")
    lock.acquire()
    try:
        with actions.imap({"user": "a@x.com"}) as c:
            assert isinstance(c, FakeIMAP)
    finally:
        lock.release()
    assert fresh == [1] and "a@x.com" not in actions._pool   # its own connection, not kept


def test_the_header_fallback_reads_each_folder_once(ax):
    reads = []

    class Counting(MissingIndex):
        def fetch(self, uids, parts):
            reads.append(len(uids))
            return super().fetch(uids, parts)
    c = Counting({"INBOX": {}, "Later": {i: raw(f"<m{i}@1>") for i in range(1, 6)}, "[Gmail]/Spam": {}})
    out = actions.set_seen("a@x.com", [f"<m{i}@1>" for i in range(1, 6)], True, where="later", connect=lambda: c)
    assert out["changed"] == 5 and reads == [5]   # one pass over Later for all five


def test_a_ghost_search_hit_is_ignored(ax):
    """Purelymail's search lags a move: it can still return a UID that has left the folder, or
    one now holding another message. Only a hit whose own Message-ID matches counts."""
    c = FakeIMAP({"INBOX": {1: raw("<other@x>")}, "Later": {}})
    c.select_folder("INBOX")
    c.search = lambda crit, charset=None: [1, 7] if crit[0] == "HEADER" else [1]
    assert actions.search_msgids(c, ["<gone@x>"]) == {}


def test_a_move_the_server_ignores_is_retried_then_reported(ax, monkeypatch):
    monkeypatch.setattr(actions.triage.time, "sleep", lambda s: None)
    sent = []
    monkeypatch.setattr(actions.triage, "OPS", type("O", (), {"send": lambda self, t, m: sent.append(t)})())
    c = FakeIMAP({"INBOX": {1: raw("<a@x>")}, "Later": {}})
    c.select_folder("INBOX")
    real, calls = c.move, []
    c.move = lambda uids, dest: calls.append(list(uids)) or (real(uids, dest) if len(calls) == 2 else None)
    assert actions.triage.move_checked(c, [1], "Later", "a@x.com") == [] and calls == [[1], [1]] and not sent
    c.folders["INBOX"][2] = raw("<b@x>")
    c.move = lambda uids, dest: None   # never moves
    assert actions.triage.move_checked(c, [2], "Later", "a@x.com", "<b@x>") == [2] and sent == ["mail-triage: move failed"]
    c.folders["INBOX"][3] = raw("<c@x>")
    assert actions.triage.move_checked(c, [3], "Later", "a@x.com", "<c@x>") == [3]
    assert sent == ["mail-triage: move failed"]   # one alert an hour per account


def test_a_reused_uid_is_never_moved_again(ax, monkeypatch):
    monkeypatch.setattr(actions.triage.time, "sleep", lambda s: None)
    c = FakeIMAP({"INBOX": {1: raw("<a@x>")}, "Later": {}})
    c.select_folder("INBOX")
    moves = []
    def move(uids, dest):   # moves it, but the UID now holds another message
        moves.append(list(uids))
        c.folders["INBOX"][1] = raw("<someone-else@x>")
    c.move = move
    assert actions.triage.move_checked(c, [1], "Later", "a@x.com", "<a@x>") == [] and moves == [[1]]


def test_a_retry_that_errors_is_judged_by_what_is_there(ax, monkeypatch):
    monkeypatch.setattr(actions.triage.time, "sleep", lambda s: None)
    c = FakeIMAP({"INBOX": {1: raw("<a@x>")}, "Later": {}})
    c.select_folder("INBOX")
    calls = []
    def move(uids, dest):
        calls.append(1)
        if len(calls) == 2:
            c.folders["INBOX"].pop(1)
            raise RuntimeError("NO no such message")
    c.move = move
    assert actions.triage.move_checked(c, [1], "Later", "a@x.com", "<a@x>") == []


def test_a_failed_manual_move_leaves_no_correction(ax, monkeypatch):
    monkeypatch.setattr(actions.triage.time, "sleep", lambda s: None)
    monkeypatch.setattr(actions.triage, "OPS", type("O", (), {"send": lambda self, t, m: None})())
    triage = actions.triage
    triage.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
             "a@x.com", "<a@x>", triage.now().isoformat(), "s@x", "s", "today")
    c = FakeIMAP({"INBOX": {1: raw("<a@x>")}, "Later": {}})
    c.move = lambda uids, dest: None
    with pytest.raises(actions.ActionError) as e:
        actions.move("a@x.com", "<a@x>", "later", connect=lambda: c)
    assert e.value.status == 502
    assert triage.q("SELECT corrected FROM messages WHERE msgid='<a@x>'") == [(None,)]


def test_a_move_imap_refuses_records_nothing_and_reports_the_error(ax):
    """Fleet review C6: IMAP raising mid-move left a correction that never happened."""
    ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier,corrected) VALUES (?,?,?,?,?,?,?)",
         "a@x.com", "<a@1>", ax.now().isoformat(), "jo@example.com", "Hello", "today", "now")
    imap = box()

    def broken(uids, dest):
        raise ConnectionError("socket closed")
    imap.move = broken
    with pytest.raises(ConnectionError):
        actions.move("a@x.com", "<a@1>", "later", connect=lambda: imap)
    assert ax.q("SELECT corrected FROM messages WHERE msgid='<a@1>'") == [("now",)]   # as it was
    assert "LATER" not in ax.corrections_block()


def test_a_failed_spam_rescue_leaves_no_row(ax):
    imap = box()
    imap.move = lambda uids, dest: (_ for _ in ()).throw(TimeoutError("timed out"))
    with pytest.raises(TimeoutError):
        actions.move("a@x.com", "<s@1>", "inbox", connect=lambda: imap)
    assert ax.q("SELECT * FROM messages WHERE msgid='<s@1>'") == []


def test_the_correction_is_written_only_after_the_move(ax):
    ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
         "a@x.com", "<a@1>", ax.now().isoformat(), "jo@example.com", "Hello", "today")
    imap = box()
    real, seen = imap.move, []

    def watched(uids, dest):
        seen.append(ax.q("SELECT corrected FROM messages WHERE msgid='<a@1>'"))
        real(uids, dest)
    imap.move = watched
    actions.move("a@x.com", "<a@1>", "later", connect=lambda: imap)
    assert seen == [[(None,)]]   # nothing recorded while the move was in flight
    assert ax.q("SELECT corrected FROM messages WHERE msgid='<a@1>'") == [("later",)]


def test_crm_box_later_mail_shows_under_later_not_inbox(ax, monkeypatch):
    """info@ boxes keep everything in INBOX for the CRM; the views follow the sorter (2026-11-15)."""
    for msgid, tier in (("<ig@1>", "later"), ("<lead@1>", "today"), ("<own@1>", "later")):
        ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
             "own@x.com" if msgid == "<own@1>" else "ro@x.com", msgid, ax.now().isoformat(), "s@x", "s", tier)
    ax.CFG["accounts"][:] = [{"user": "ro@x.com", "move": False}, {"user": "own@x.com"}]

    def fake(spec, folder, days, connect=None):
        box = {("ro@x.com", "inbox"): ["<ig@1>", "<lead@1>"], ("own@x.com", "inbox"): ["<own@1>"]}
        return [{"account": spec["user"], "msgid": m, "date": "2026-11-15"} for m in box.get((spec["user"], folder), [])]
    monkeypatch.setattr(actions, "listing", fake)
    inbox = {m["msgid"] for m in actions.list_folder("inbox", 14)["items"]}
    later = {m["msgid"] for m in actions.list_folder("later", 14)["items"]}
    assert inbox == {"<lead@1>", "<own@1>"}   # an ordinary box's own INBOX is shown as is
    assert later == {"<ig@1>"}


def test_requests_to_one_mail_server_take_turns(ax, monkeypatch):
    """2026-11-27: a search of every account opened 8 connections at once to one mail server
    and it reset them all. No more than HOST_SLOTS requests talk to one server at a time."""
    import threading
    import time as _time
    monkeypatch.setattr(actions, "HOST_SLOTS", 2)
    monkeypatch.setattr(actions, "_hosts", {})
    monkeypatch.setattr(actions.triage, "Account", lambda spec: type("A", (), {"connect": lambda self: box()})())
    busy, peak, guard = [0], [0], threading.Lock()

    def use(n):
        with actions.imap({"user": f"u{n}@x.com", "host": "imap.same.example"}):
            with guard:
                busy[0] += 1
                peak[0] = max(peak[0], busy[0])
            _time.sleep(0.05)
            with guard:
                busy[0] -= 1

    threads = [threading.Thread(target=use, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak[0] == 2
    for n in range(6):
        actions._pool.pop(f"u{n}@x.com", None)


def test_a_full_mail_server_answers_busy_instead_of_hanging(ax, monkeypatch):
    monkeypatch.setattr(actions, "HOST_SLOTS", 1)
    monkeypatch.setattr(actions, "HOST_WAIT_S", 0.1)
    monkeypatch.setattr(actions, "_hosts", {})
    slot = actions._host_slot("imap.full.example")
    slot.acquire()
    try:
        with pytest.raises(actions.ActionError) as e, actions.imap({"user": "b@x.com", "host": "imap.full.example"}):
            pass
        assert e.value.status == 503
    finally:
        slot.release()


def test_inbox_with_topics_adds_now_and_today_mail_from_topic_folders(ax, monkeypatch):
    """2026-12-02 (the Mail app): mail the sorter filed into a topic folder (DRSCCA) still needs the
    owner when it is now/today, so the inbox view with topics=1 lists it, naming its topic. Later and
    spam never include topic folders; later-rated topic mail stays out."""
    ax.CFG["folders"] = {"DRSCCA": {"domains": ["drscca.org"]}}
    ax.CFG["accounts"][:] = [{"user": "a@x.com"}, {"user": "ro@x.com", "move": False}]
    for msgid, tier in (("<club@1>", "today"), ("<digest@1>", "later"), ("<in@1>", "today")):
        ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
             "a@x.com", msgid, ax.now().isoformat(), "s@drscca.org", "s", tier)
    boxes = {}

    def connect_for(user):
        return boxes.setdefault(user, FakeIMAP({"INBOX": {1: raw("<in@1>")}, "Later": {},
                                                "DRSCCA": {3: raw("<club@1>"), 4: raw("<digest@1>")}}
                                               if user == "a@x.com" else {"INBOX": {}, "Later": {}}))
    real = actions.listing
    monkeypatch.setattr(actions, "listing", lambda spec, folder, days, connect=None:
                        real(spec, folder, days, connect=lambda: connect_for(spec["user"])))
    out = actions.list_folder("inbox", 14, topics=True)
    assert {m["msgid"]: m.get("topic") for m in out["items"]} == {"<in@1>": None, "<club@1>": "DRSCCA"}
    assert out["topics"] == ["DRSCCA"] and not out["errors"]
    assert {m["msgid"] for m in actions.list_folder("inbox", 14)["items"]} == {"<in@1>"}
    assert {m["msgid"] for m in actions.list_folder("later", 14)["items"]} == set()


def test_a_message_in_a_topic_folder_can_be_read_and_moved(ax):
    ax.CFG["folders"] = {"DRSCCA": {}}
    ax.q("INSERT INTO messages (account,msgid,ts,sender,subject,tier) VALUES (?,?,?,?,?,?)",
         "a@x.com", "<club@1>", "2026-12-02", "s@drscca.org", "s", "today")
    imap = FakeIMAP({"INBOX": {}, "Later": {}, "DRSCCA": {3: raw("<club@1>")}, "[Gmail]/Spam": {}})
    assert actions.set_seen("a@x.com", ["<club@1>"], True, where="inbox", connect=lambda: imap)["changed"] == 1
    assert imap.seen == {("DRSCCA", 3)}
    out = actions.move("a@x.com", "<club@1>", "later", connect=lambda: imap)
    assert out["moved_from"] == "DRSCCA" and imap.moves == [("DRSCCA", "Later")]
    with pytest.raises(actions.ActionError):
        actions.move("a@x.com", "<club@1>", "DRSCCA", connect=lambda: imap)   # never a move target


def test_opening_a_message_searches_the_sorters_folder_first(ax, monkeypatch):
    """UI rescore 6: a Later message was looked for in INBOX first (a header scan on a miss), 7-9 s."""
    folders = ["INBOX", "Later", "Topic", "Junk", None, "Sent"]
    rows = {"later": [("later", 0)], "phish": [("today", 1)], "today": [("today", 0)], "unknown": []}
    for key, want in (("later", "Later"), ("phish", "Junk"), ("today", "INBOX"), ("unknown", "INBOX")):
        monkeypatch.setattr(actions.triage, "q", lambda *a, key=key: rows[key])
        got = actions.likely_first("a@x", "<m@x>", folders)
        assert got[0] == want and sorted(map(str, got)) == sorted(map(str, folders))


def test_html_links_keep_their_address_for_the_mail_app():
    """UI rescore 6: "TRACK THIS PACKAGE" reached the Mail app as plain text."""
    from email.message import EmailMessage
    m = EmailMessage()
    m.set_content('<p>Hi <a href="https://t.co/abc?x=1&amp;y=2"><b>TRACK THIS PACKAGE</b></a> and '
                  '<a href="https://x.com"><img src="a"></a></p>', subtype="html")
    assert actions.readable(m, links=True) == "Hi [TRACK THIS PACKAGE](https://t.co/abc?x=1&y=2) and"
    assert "https://" not in actions.readable(m)   # the sorter's copy stays short


def test_keepalive_drops_dead_and_old_connections(monkeypatch):
    """UI rescore 8: kept connections now live 30 min, kept alive by a NOOP off the request path."""
    class C:
        def __init__(self, ok): self.ok, self.closed = ok, False
        def noop(self):
            if not self.ok:
                raise OSError("gone")
        def logout(self): self.closed = True
    now = actions.time.monotonic()
    good, dead, old = C(True), C(False), C(True)
    monkeypatch.setattr(actions, "_pool", {"a": (good, now), "b": (dead, now), "c": (old, now - actions.KEEP_S - 1)})
    actions._keepalive_once()
    assert list(actions._pool) == ["a"]


def test_a_message_is_looked_for_first_where_it_was_found_last(ax, monkeypatch):
    """Rescore 12: a message in a topic folder was searched for in INBOX and Later first on every open."""
    monkeypatch.setattr(actions.triage, "q", lambda *a: [("today", 0)])
    monkeypatch.setattr(actions, "_found", {})
    folders = ["INBOX", "Later", "DRSCCA", "Junk", None, "Sent"]
    assert actions.likely_first("a@x", "<m@x>", folders)[0] == "INBOX"
    actions.remember("a@x", "<m@x>", "DRSCCA")
    assert actions.likely_first("a@x", "<m@x>", folders)[0] == "DRSCCA"
