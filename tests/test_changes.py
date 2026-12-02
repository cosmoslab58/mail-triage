"""The change token a front end waits on (changes.py, GET /changes)."""
import json
import threading
import time
import urllib.request

import actions
import changes


def test_wait_returns_at_once_on_news_and_holds_otherwise():
    t = changes.token()
    assert changes.wait("an older start", 5) == t           # differs: at once
    t0 = time.monotonic()
    assert changes.wait(t, 0.2) == t and time.monotonic() - t0 >= 0.15   # nothing new: held, then the same
    threading.Timer(0.1, changes.bump).start()
    t0 = time.monotonic()
    new = changes.wait(t, 5)
    assert new != t and time.monotonic() - t0 < 2              # woken by the bump, not the timeout


def test_changes_over_http_and_actions_move_the_token(env, monkeypatch):
    triage, _, _ = env
    monkeypatch.setenv("T", "secret")
    server = actions.start({"listen": "127.0.0.1:0", "token_env": "T"}, triage)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    auth = {"Authorization": "Bearer secret", "Content-Type": "application/json"}
    try:
        t = json.load(urllib.request.urlopen(urllib.request.Request(f"{url}/changes?since=&wait=0", headers=auth)))["token"]
        req = urllib.request.Request(f"{url}/move", data=b"{}", headers=auth)   # refused (400), still a bump
        try:
            urllib.request.urlopen(req)
        except urllib.error.HTTPError:
            pass
        got = json.load(urllib.request.urlopen(urllib.request.Request(f"{url}/changes?since={t}&wait=5", headers=auth)))
        assert got["token"] != t
    finally:
        server.shutdown()


def test_changes_name_the_accounts_since_a_token_of_this_start():
    t = changes.token()
    changes.bump("a@x.com")
    changes.bump("b@x.com")
    changes.bump("a@x.com")
    got = changes.changes(t, 0)
    assert got["accounts"] == ["a@x.com", "b@x.com"]
    assert changes.changes("an older start-3", 0)["accounts"] is None     # unknown: every account
    t = changes.token()
    changes.bump()                                                         # an action with no account
    assert changes.changes(t, 0)["accounts"] is None
