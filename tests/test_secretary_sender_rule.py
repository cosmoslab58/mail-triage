"""A change notice moves an event only from the same conversation or sender (review M6, 2026-12-03)."""
import secretary


def _row(sender, title):
    return {"account": "a", "msgids": "", "sender": sender, "title": title, "state": "sent", "uid": "u"}


def test_an_update_from_another_sender_does_not_match(monkeypatch):
    monkeypatch.setattr(secretary, "rows", lambda *a, **k: [_row("school@example.org", "Parent teacher conference")])
    assert secretary.find_event("a", "stranger@example.com", set(), "Parent teacher conference moved", anyone=False) is None
    assert secretary.find_event("a", "school@example.org", set(), "Parent teacher conference moved", anyone=False)
