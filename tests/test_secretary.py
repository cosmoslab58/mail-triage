import time

import pytest

import secretary

RAW = (b"From: Dr Lee's office <frontdesk@clinic.example>\r\nTo: a@x.com\r\nSubject: Appointment confirmed\r\n"
       b"Message-ID: <appt@clinic.example>\r\nDate: Mon, 19 Oct 2026 09:00:00 +0000\r\n\r\nSee you Tuesday.")
SPEC = {"user": "a@x.com", "host": "imap.gmail.com", "password_env": "P"}


class FakeDAV:
    """A dict of href -> ics text, speaking just enough of CalDAV for secretary._http."""

    def __init__(self):
        self.store = {}

    def __call__(self, method, url, body=None, headers=None):
        if method == "PUT":
            if (headers or {}).get("If-None-Match") == "*" and url in self.store:
                return 412, "", None
            self.store[url] = body
            return 201, "", '"e"'
        if method == "GET":
            return (200, self.store[url], '"e"') if url in self.store else (404, "", None)
        if method == "DELETE":
            return (200, "", None) if self.store.pop(url, None) else (404, "", None)
        raise AssertionError(method)


@pytest.fixture
def sec(env, monkeypatch):
    triage, llm, notify = env
    secretary.setup({"calendar_url": "https://dav/x/calendar/"}, triage)
    dav = FakeDAV()
    monkeypatch.setattr(secretary, "_http", dav)
    llm.reply.update(events=[])
    yield triage, llm, notify, dav
    secretary.setup(None, triage)


def classify_and_record(triage, llm, tier, raw=RAW, **reply):
    llm.reply.update(tier=tier, **reply)
    m = triage.describe(raw)
    out = triage.classify("a@x.com", m, known=False, reply_to_me=False)
    triage.q("""INSERT OR IGNORE INTO messages (account,msgid,ts,sender,sender_name,subject,tier,summary)
                VALUES (?,?,?,?,?,?,?,?)""", "a@x.com", m["msgid"], triage.now().isoformat(), m["sender"],
             m["sender_name"], m["subject"], tier, out["summary"])
    secretary.record(SPEC, m, out)
    return m


def events(dav):
    return [v for k, v in dav.store.items() if "/calendar/" in k]


DENTIST = [{"change": "new", "title": "Dentist with Dr Lee", "start": "2099-03-04T14:30", "end": "", "location": ""}]


def test_schema_only_grows_when_caldav_is_configured(env):
    triage, _, _ = env
    secretary.setup(None, triage)
    assert "events" not in triage.schema()["properties"]
    secretary.setup({"calendar_url": "u"}, triage)
    try:
        s = triage.schema()
        assert "events" in s["required"] and "KEEP" in triage.instructions()
        assert not {"todo", "due", "reply_closes", "resolves", "same_todo"} & set(s["properties"])
    finally:
        secretary.setup(None, triage)


def test_phishing_produces_nothing(sec):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "now", phishing=True,
                        events=[{"title": "x", "start": "2099-01-01", "end": "", "location": ""}])
    secretary.push()
    assert not dav.store


def test_long_lines_fold_without_splitting_characters():
    folded = secretary._fold("SUMMARY:" + "é" * 80)
    assert all(len(x.encode()) <= 75 for x in folded.split("\r\n"))
    assert folded.replace("\r\n ", "") == "SUMMARY:" + "é" * 80


def test_deadman_goes_down_after_an_hour_of_caldav_failures(sec, monkeypatch):
    triage, llm, _, _ = sec
    def boom(*a, **k):
        raise OSError("connection refused")
    monkeypatch.setattr(secretary, "_http", boom)
    monkeypatch.setattr(triage, "STARTED", time.time() - 7200)
    monkeypatch.setitem(triage.LAST_OK, "a@x.com", time.time())
    classify_and_record(triage, llm, "today", events=DENTIST)
    secretary.sync_once()
    assert triage.deadman_status()[0] == "up"            # failing, but not for an hour yet
    secretary.FAILING["since"] -= 3601
    status, msg = triage.deadman_status()
    assert status == "down" and "caldav" in msg and "refused" in msg
    monkeypatch.setattr(secretary, "_http", FakeDAV())
    secretary.sync_once()
    assert triage.deadman_status()[0] == "up"


def test_urgent_push_opens_the_message(sec, monkeypatch):
    triage, _, notify, _ = sec
    monkeypatch.setitem(triage.CFG, "accounts", [SPEC, {"user": "b@x.com", "host": "imap.other"}])
    monkeypatch.setitem(triage.CFG, "notify", {"click_url": "https://dash.example"})
    triage.push_now("a@x.com", {"sender_name": "Jo", "subject": "s", "msgid": "<m1@ex>"}, {"summary": "x", "reason": "r"})
    triage.push_now("b@x.com", {"sender_name": "Jo", "subject": "s", "msgid": "<m1@ex>"}, {"summary": "x", "reason": "r"})
    assert "rfc822msgid" in notify.urls[0] and notify.urls[1] == "https://dash.example"
    monkeypatch.setitem(triage.CFG, "notify", {"open_url": "https://app.example/m?a={account}&id={msgid}"})
    triage.push_now("b@x.com", {"sender_name": "Jo", "subject": "s", "msgid": "<m1@ex>"}, {"summary": "x", "reason": "r"})
    assert notify.urls[2] == "https://app.example/m?a=b%40x.com&id=%3Cm1%40ex%3E"


def test_a_failed_put_is_retried_not_marked_sent(sec, monkeypatch):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "today", events=DENTIST)
    monkeypatch.setattr(secretary, "_http", lambda *a, **k: (404, "", None))
    assert "404" in secretary.push()
    assert triage.q("SELECT state FROM dav")[0][0] == "new"


def test_a_row_changed_mid_sync_keeps_its_change(sec, monkeypatch):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "today", events=DENTIST)
    real = dav

    def put_then_email_arrives(method, url, body=None, headers=None):
        out = real(method, url, body, headers)
        if method == "PUT":
            triage.q("UPDATE dav SET title='Dentist moved', state='dirty', updated='later' WHERE 1")
        return out
    monkeypatch.setattr(secretary, "_http", put_then_email_arrives)
    secretary.push()
    assert triage.q("SELECT state FROM dav")[0][0] == "dirty"   # not overwritten to sent


def test_events_are_created_once_and_never_in_the_past(sec):
    triage, llm, _, dav = sec
    ev = {"title": "Dentist with Dr Lee", "start": "2099-03-04T14:30", "end": "", "location": "12 Main St"}
    old = {"title": "Old thing", "start": "2001-01-01", "end": "", "location": ""}
    classify_and_record(triage, llm, "later", events=[ev, old])
    classify_and_record(triage, llm, "today", events=[{**ev, "title": "Reminder: Dr Lee dentist"}])
    secretary.push()
    events = [v for k, v in dav.store.items() if "/calendar/" in k]
    assert len(events) == 1
    assert "DTSTART:20990304T143000Z" in events[0] and "DTEND:20990304T153000Z" in events[0]
    assert "LOCATION:12 Main St" in events[0]


def mail(n, subject="Hey", in_reply_to="", sender="Mike <mike@example.com>"):
    irt = f"In-Reply-To: {in_reply_to}\r\nReferences: {in_reply_to}\r\n" if in_reply_to else ""
    return (f"From: {sender}\r\nTo: a@x.com\r\nSubject: {subject}\r\nMessage-ID: <m{n}@ex>\r\n{irt}"
            "\r\nhello").encode()


def ev(change, title, start, location=""):
    return [{"change": change, "title": title, "start": start, "end": "", "location": location}]


def test_a_moved_appointment_moves_the_event(sec):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "today", mail(1, "Booked"), events=ev("new", "Dentist with Dr Lee", "2099-03-04T14:30"))
    secretary.push()
    classify_and_record(triage, llm, "today", mail(2, "Rescheduled"),
                        events=ev("update", "Dentist with Dr Lee", "2099-03-05T09:00"))
    secretary.push()
    (ics,) = [v for k, v in dav.store.items() if "/calendar/" in k]
    assert "DTSTART:20990305T090000Z" in ics and "LOCATION" not in ics


def test_a_cancelled_appointment_is_deleted(sec):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "today", mail(1, "Booked"), events=ev("new", "Dentist with Dr Lee", "2099-03-04T14:30"))
    secretary.push()
    classify_and_record(triage, llm, "today", mail(2, "Re: Booked", "<m1@ex>"),
                        events=ev("cancel", "Dentist appointment", "2099-03-04T14:30"))
    secretary.push()
    assert not [k for k in dav.store if "/calendar/" in k]
    assert triage.q("SELECT state FROM dav")[0][0] == "cancelled"


def test_an_unknown_change_notice_becomes_a_new_event_and_a_stray_cancel_does_nothing(sec):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "today", mail(1, "Moved"), events=ev("update", "Soccer practice", "2099-04-01T17:00"))
    classify_and_record(triage, llm, "today", mail(2, "Off"), events=ev("cancel", "Piano lesson", "2099-04-02T17:00"))
    secretary.push()
    assert len([k for k in dav.store if "/calendar/" in k]) == 1


def test_address_book_emails_count_as_known(sec, monkeypatch):
    triage, llm, notify, dav = sec
    secretary.CFG["contacts_url"] = "https://dav/x/contacts/"
    dav.store["https://dav/x/contacts/"] = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Pat\r\nitem1.EMAIL;TYPE=INTERNET:Pat@Example.com\r\n"
                                           "EMAIL;TYPE=WORK:pat.work@exam\r\n ple.org\r\nTEL:555\r\nEND:VCARD\r\n"
                                           "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:No mail\r\nEND:VCARD\r\n")
    assert secretary.contact_emails() == {"pat@example.com", "pat.work@example.org"}
    dav.store.clear()   # a missing book raises, so the refresh logs it and keeps the Sent addresses
    with pytest.raises(RuntimeError):
        secretary.contact_emails()


def test_a_midnight_start_is_an_all_day_event(sec):
    """UI rescore 6: a webinar with no time in the mail showed at 12 am to 1 am."""
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "later", events=[{"title": "Backblaze webinar", "start": "2099-12-03T00:00",
                                                       "end": "2099-12-03T01:00", "location": ""}])
    secretary.push()
    events = [v for k, v in dav.store.items() if "/calendar/" in k]
    assert len(events) == 1 and "DTSTART;VALUE=DATE:20991203" in events[0] and "T050000Z" not in events[0]


def live(triage):
    return sorted(triage.q("SELECT title, start FROM dav WHERE state NOT IN ('cancel','cancelled')"))


def test_a_cancel_never_takes_out_someone_elses_appointment(sec):
    triage, llm, _, _ = sec
    for n, who, day in ((1, "Anna", "2099-01-10"), (2, "Ben", "2099-03-03")):
        classify_and_record(triage, llm, "today", mail(n), events=ev("new", f"{who} dentist appointment", f"{day}T09:00"))
    classify_and_record(triage, llm, "today", mail(3), events=ev("cancel", "Dentist appointment", ""))   # which one?
    classify_and_record(triage, llm, "today", mail(4), events=ev("cancel", "Emma dentist appointment", "2099-05-01T09:00"))
    assert len(live(triage)) == 2
    classify_and_record(triage, llm, "today", mail(5), events=ev("cancel", "Anna dentist appointment", ""))
    assert live(triage) == [("Ben dentist appointment", "2099-03-03T09:00")]
    classify_and_record(triage, llm, "today", mail(6), events=ev("cancel", "Dentist visit", "2099-03-03T09:00"))   # its date says so
    assert live(triage) == []


def test_a_changed_flight_moves_the_right_leg_of_the_same_booking(sec):
    triage, llm, _, _ = sec
    classify_and_record(triage, llm, "today", mail(1), events=ev("new", "Flight Detroit to Denver", "2099-06-01T08:00")
                        + ev("new", "Flight Denver to Detroit", "2099-06-08T18:00"))
    change = ev("update", "Flight Detroit to Denver", "2099-06-01T10:30")
    change[0]["old_start"] = "2099-06-01T08:00"
    classify_and_record(triage, llm, "today", mail(2, "Schedule change", "<m1@ex>"), events=change)
    assert live(triage) == [("Flight Denver to Detroit", "2099-06-08T18:00"), ("Flight Detroit to Denver", "2099-06-01T10:30")]


def test_two_things_on_one_day_are_both_kept_but_a_reminder_is_not_a_second_event(sec):
    triage, llm, _, _ = sec
    for n, title in enumerate(("School concert", "School picture day", "Picture day at school", "School concert")):
        classify_and_record(triage, llm, "today", mail(n), events=ev("new", title, "2099-05-01"))
    assert [t for t, _ in live(triage)] == ["School concert", "School picture day"]


def test_control_characters_and_absurd_dates_never_reach_the_calendar(sec):
    triage, llm, _, dav = sec
    classify_and_record(triage, llm, "today", mail(1), events=ev("new", "Lunch\rATTENDEE:x\r\nBEGIN:VALARM", "2099-05-01T12:00")
                        + ev("new", "Forever", "9999-12-31T23:59"))
    assert secretary.push() == ""
    (ics,) = events(dav)
    assert "\r" not in ics.replace("\r\n", "") and "\nATTENDEE" not in ics and "\nBEGIN:VALARM" not in ics


def test_an_event_the_server_refuses_is_given_up_and_the_deadman_stays_up(sec, monkeypatch):
    triage, llm, _, _ = sec

    class Bad(Exception):
        code = 400

    def refuse(*a, **k):
        raise Bad("malformed")
    classify_and_record(triage, llm, "today", mail(1), events=ev("new", "Lunch", "2099-05-01T12:00"))
    monkeypatch.setattr(secretary, "_http", refuse)
    for _ in range(30):
        last = secretary.push()
    assert last == "" and triage.q("SELECT state FROM dav") == [("failed",)]
