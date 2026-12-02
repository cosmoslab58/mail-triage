"""A change token, so a front end waits for news instead of re-listing every mailbox.

    GET /changes?since=<token>&wait=50   {"token": "<token>", "accounts": [...] or null}

Answers at once when the token differs from `since`, else holds the request until something
changes or `wait` seconds pass (at most 55). The token moves after the sorter handled news from
an inbox (IDLE woke: new mail, a flag, a message removed elsewhere) and after every action through
the API (move, seen, unsubscribe). `accounts` names the accounts that changed since `since` when
`since` is a token of this same start (null: unknown, so treat every account as changed). It
starts afresh at each start (a new start always differs), so a front end compares tokens for
equality, never order. It says only that something changed: the front end fetches what it needs
through the API (no mail content travels in a change).
"""
from __future__ import annotations

import threading
import time

MAX_WAIT_S = 55
KEEP = 1000   # the accounts of this many recent changes are remembered

_cond = threading.Condition()
_start = f"{int(time.time() * 1000):x}"
_seq = 0
_log: list[tuple[int, str | None]] = []   # (seq, account) of recent bumps


def token() -> str:
    return f"{_start}-{_seq}"


def bump(account: str | None = None) -> None:
    global _seq
    with _cond:
        _seq += 1
        _log.append((_seq, account))
        del _log[:-KEEP]
        _cond.notify_all()


def _accounts_since(since: str) -> list[str] | None:
    start, _, n = since.rpartition("-")
    if start != _start or not n.isdigit():
        return None
    after = int(n)
    if _log and _log[0][0] > after + 1:
        return None   # older than what is remembered
    got = [a for s, a in _log if s > after]
    if any(a is None for a in got):
        return None
    return sorted(set(got))


def wait(since: str, wait_s: float) -> str:
    return changes(since, wait_s)["token"]


def changes(since: str, wait_s: float) -> dict:
    deadline = time.monotonic() + max(0.0, min(wait_s, MAX_WAIT_S))
    with _cond:
        while token() == since:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            _cond.wait(left)
        return {"token": token(), "accounts": _accounts_since(since)}
