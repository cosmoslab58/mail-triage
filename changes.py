"""A change token, so a front end waits for news instead of re-listing every mailbox.

    GET /changes?since=<token>&wait=50   {"token": "<token>"}

Answers at once when the token differs from `since`, else holds the request until something
changes or `wait` seconds pass (at most 55). The token moves after the sorter handled news from
an inbox (IDLE woke: new mail, a flag, a message removed elsewhere) and after every action through
the API (move, seen, unsubscribe). It starts afresh at each start (a new start always differs), so a
front end compares tokens for equality, never order. It says only that something changed: the
front end fetches what it needs through the API (no mail content travels in a change).
"""
from __future__ import annotations

import threading
import time

MAX_WAIT_S = 55

_cond = threading.Condition()
_start = f"{int(time.time() * 1000):x}"
_seq = 0


def token() -> str:
    return f"{_start}-{_seq}"


def bump() -> None:
    global _seq
    with _cond:
        _seq += 1
        _cond.notify_all()


def wait(since: str, wait_s: float) -> str:
    deadline = time.monotonic() + max(0.0, min(wait_s, MAX_WAIT_S))
    with _cond:
        while token() == since:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            _cond.wait(left)
        return token()
