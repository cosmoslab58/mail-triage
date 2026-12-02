"""The read views' contract with cosmoslab apps, as data: tests/contract/reads.json holds rows and
the exact answers reads.py gives for them. This test checks the real views against it; the apps
repo checks its test double (cosmoslab_web.testing.FakeMailTriage) against the same file, so the
two can never drift apart unnoticed. Changing an answer here means changing the apps too.

Regenerate after a deliberate change: UPDATE_CONTRACT=1 pytest tests/test_contract.py"""
import json
import os
from pathlib import Path

import actions
import reads

FILE = Path(__file__).parent / "contract" / "reads.json"
FUTURE, PAST = "2099-01-0{}T12:00:00+00:00", "2000-01-01T12:00:00+00:00"   # always inside / outside any window

ROWS = [
    # account, msgid, ts, sender, sender_name, subject, summary, category, tier, corrected, phishing, bulk, emergency
    ["a@x.com", "<1@x>", FUTURE.format(1), "shop@deals.com", "Deals", "Big sale", "50% off boots", "shopping", "later", None, 0, 1, 0],
    ["a@x.com", "<2@x>", FUTURE.format(2), "shop@deals.com", "Deals Inc", "Another sale", "boots again", "shopping", "later", None, 0, 1, 0],
    ["a@x.com", "<3@x>", FUTURE.format(3), "bank@bank.com", "Bank", "Statement", "your statement is ready", "money", "now", None, 0, 0, 1],
    ["b@y.com", "<4@x>", FUTURE.format(4), "jo@x.com", "Jo", "Lunch", "lunch friday", "people", "later", "today", 0, 0, 0],
    ["a@x.com", "<5@x>", FUTURE.format(5), "evil@phish.com", "Phish", "Win", "claim prize", "spam", "later", None, 1, 1, 0],
    ["a@x.com", "<6@x>", PAST, "shop@deals.com", "Deals", "Old sale", "boots", "shopping", "later", None, 0, 1, 0],
    ["b@y.com", "<7@x>", FUTURE.format(6), "news@paper.com", "Paper", "Daily", "the news", "news", "later", None, 0, 1, 0],
]
UNSUBSCRIBED = [["a@x.com", "shop@deals.com", FUTURE.format(7), "link", "https://u"]]
DAV = [["e1@mail-triage", "a@x.com", "<1@x>", "<1@x> <2@x>"], ["e2@mail-triage", "b@y.com", "<4@x>", ""]]
CALLS = [
    ["POST", "/records", {"msgids": ["<3@x>", "<4@x>", "<nope>"]}],
    ["GET", "/records/search?q=boots+sale&days=30", None],
    ["GET", "/records/search?q=statement+nothingmatches&days=30", None],
    ["GET", "/records/search?q=x&days=30", None],
    ["GET", "/senders?days=60", None],
    ["GET", "/event-links", None],
    ["GET", "/stats?since=2099-01-01T00:00:00%2B00:00", None],
]


def answers(triage) -> list:
    reads.triage = actions.triage = triage
    for r in ROWS:
        triage.q("INSERT INTO messages (account, msgid, ts, sender, sender_name, subject, summary, category, tier, corrected,"
                 " phishing, bulk, emergency) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", *r)
    for u in UNSUBSCRIBED:
        triage.q("INSERT INTO unsubscribed VALUES (?,?,?,?,?)", *u)
    triage.q("CREATE TABLE IF NOT EXISTS dav (uid TEXT PRIMARY KEY, account TEXT, msgid TEXT, msgids TEXT)")
    for d in DAV:
        triage.q("INSERT INTO dav (uid, account, msgid, msgids) VALUES (?,?,?,?)", *d)
    out = []
    for _method, path, body in CALLS:
        from urllib.parse import parse_qs, urlparse
        u = urlparse(path)
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/records":
            got = reads.records(body["msgids"])
        elif u.path == "/records/search":
            got = reads.search(qs["q"], int(qs["days"]))
        elif u.path == "/senders":
            got = reads.senders(int(qs["days"]))
        elif u.path == "/event-links":
            got = reads.event_links()
        else:
            got = reads.stats(qs["since"])
        out.append(got)
    return out


def test_the_real_views_answer_as_the_contract_says(env):
    triage, _, _ = env
    got = answers(triage)
    doc = {"rows": ROWS, "unsubscribed": UNSUBSCRIBED, "dav": DAV,
           "calls": [{"method": m, "path": p, "body": b, "answer": a} for (m, p, b), a in zip(CALLS, got, strict=True)]}
    if os.environ.get("UPDATE_CONTRACT"):
        FILE.write_text(json.dumps(doc, indent=1) + "\n")
    assert json.loads(FILE.read_text()) == json.loads(json.dumps(doc))
