"""The read views a front end uses instead of opening triage.db (reads.py). These answers are the
contract with cosmoslab apps (Mail, Assistant): change a field only with them."""
import json
import urllib.request

import pytest

import actions
import reads


@pytest.fixture
def db(env):
    triage, _, _ = env
    reads.triage = actions.triage = triage
    now = triage.now()
    old = (now.replace(year=now.year - 1)).isoformat()
    rows = [
        ("a@x.com", "<1@x>", now.isoformat(), "shop@deals.com", "Deals", "Big sale", "50% off boots", "shopping", "later", None, 0, 1, 0),
        ("a@x.com", "<2@x>", now.isoformat(), "shop@deals.com", "Deals Inc", "Another sale", "boots again", "shopping", "later", None, 0, 1, 0),
        ("a@x.com", "<3@x>", now.isoformat(), "bank@bank.com", "Bank", "Statement", "your statement is ready", "money", "now", None, 0, 0, 1),
        ("a@x.com", "<4@x>", now.isoformat(), "jo@x.com", "Jo", "Lunch", "lunch friday", "people", "later", "today", 0, 0, 0),
        ("a@x.com", "<5@x>", now.isoformat(), "evil@phish.com", "Phish", "Win", "claim prize", "spam", "later", None, 1, 1, 0),
        ("a@x.com", "<6@x>", old, "shop@deals.com", "Deals", "Old sale", "boots", "shopping", "later", None, 0, 1, 0),
    ]
    for r in rows:
        triage.q("INSERT INTO messages (account, msgid, ts, sender, sender_name, subject, summary, category, tier, corrected,"
                 " phishing, bulk, emergency) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", *r)
    triage.q("INSERT INTO unsubscribed VALUES (?,?,?,?,?)", "a@x.com", "shop@deals.com", now.isoformat(), "link", "https://u")
    return triage


def test_records_carry_the_owners_tier_and_flags(db):
    got = {r["msgid"]: r for r in reads.records(["<3@x>", "<4@x>", "<nope>"])}
    assert set(got) == {"<3@x>", "<4@x>"}
    assert got["<4@x>"]["tier"] == "today"            # the move by hand wins
    assert got["<3@x>"]["emergency"] is True and got["<3@x>"]["bulk"] is False
    assert set(got["<3@x>"]) == {"account", "msgid", "ts", "sender", "sender_name", "subject", "summary", "category",
                                 "tier", "phishing", "bulk", "emergency", "gone_at"}
    with pytest.raises(reads.BadRequest):
        reads.records("<1@x>")


def test_search_every_word_then_any_newest_first(db):
    assert {r["msgid"] for r in reads.search("boots sale", 30)} == {"<1@x>", "<2@x>"}
    assert {r["msgid"] for r in reads.search("statement nothingmatches", 30)} == {"<3@x>"}   # any word
    assert reads.search("x", 30) == []
    assert "<6@x>" in {r["msgid"] for r in reads.search("boots", 400)}


def test_senders_fill_later_without_phishing(db):
    s = reads.senders(60)
    assert [(r["sender"], r["n"]) for r in s] == [("shop@deals.com", 2)]
    assert s[0]["name"] in ("Deals", "Deals Inc") and s[0]["unsubscribed"]["method"] == "link"


def test_stats_and_event_links(db):
    since = db.now().replace(hour=0, minute=0, second=0, microsecond=0).isoformat()
    st = reads.stats(since)
    assert (st["total"], st["urgent"], st["later"], st["moved"], st["phishing"], st["unsubscribed"]) == (5, 1, 3, 1, 1, 1)
    assert st["top"][0]["sender"] == "shop@deals.com"
    assert reads.event_links() == []
    with pytest.raises(reads.BadRequest):
        reads.stats("")


def test_over_http_with_the_token(db, monkeypatch):
    monkeypatch.setenv("T", "secret")
    server = actions.start({"listen": "127.0.0.1:0", "token_env": "T"}, db)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    auth = {"Authorization": "Bearer secret", "Content-Type": "application/json"}
    try:
        req = urllib.request.Request(f"{url}/records", data=json.dumps({"msgids": ["<1@x>"]}).encode(), headers=auth)
        assert json.load(urllib.request.urlopen(req))[0]["summary"] == "50% off boots"
        req = urllib.request.Request(f"{url}/senders?days=60", headers=auth)
        assert json.load(urllib.request.urlopen(req))[0]["n"] == 2
        req = urllib.request.Request(f"{url}/records", data=b'{"msgids": 5}', headers=auth)
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 400
    finally:
        server.shutdown()
