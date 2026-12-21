"""HTML mail to plain text in one pass.

The regexes this replaced took minutes on a crafted message (72 s for 300 KB of "<style "), and
Python holds its lock while a regex runs, so one email stopped every mailbox, push retry and the
dead-man. Here every search either moves forward or is never repeated, so the time grows with the
size of the message and no faster.
"""
import html
import re

_NAME = re.compile(r"</?([a-zA-Z][a-zA-Z0-9]*)")
_HREF = re.compile(r"\shref\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.I)
_DROP = {n: re.compile(rf"</{n}\s*>", re.I) for n in ("script", "style", "head")}
_BREAK = {"p", "div", "tr", "li", "table", "h1", "h2", "h3", "h4", "h5", "h6"}


def flatten(text, breaks=False, links=False):
    """The visible text; every tag becomes a space. `breaks` keeps line ends (<br>, </p>, ...);
    `links` writes a web link as [label](url)."""
    out, pos, n = [], 0, len(text)
    unclosed = set()
    link = None   # (url, index in `out` where its label starts)
    while pos < n:
        lt = text.find("<", pos)
        if lt < 0:
            out.append(html.unescape(text[pos:]))
            break
        out.append(html.unescape(text[pos:lt]))
        if text.startswith("<!--", lt):
            end = text.find("-->", lt)
            if end < 0:
                break
            pos = end + 3
            continue
        gt = text.find(">", lt)
        if gt < 0:   # no tag ends after this point: the rest is text
            out.append(html.unescape(text[lt:]))
            break
        pos = gt + 1
        m = _NAME.match(text, lt, gt)
        name, closing = (m.group(1).lower() if m else ""), text[lt + 1] == "/"
        if name in _DROP and not closing:
            end = None if name in unclosed else _DROP[name].search(text, pos)
            if end:
                pos = end.end()
            elif name == "head":   # never closed: keep reading, and never search for its end again
                unclosed.add(name)
            else:                  # an unclosed script or style: a browser shows nothing after it either
                break
            out.append(" ")
            continue
        if links and name == "a":
            if link is not None and closing:
                url, start = link
                label = re.sub(r"\s+", " ", "".join(out[start:])).strip()
                del out[start:]
                out.append(f" [{label.replace(']', ')')}]({url}) " if label else " ")
                link = None
                continue
            if not closing:
                href = _HREF.search(text, lt, gt)
                out.append(" ")
                link = (html.unescape(href.group(1)), len(out)) if href else None
                continue
        out.append("\n" if breaks and (name == "br" or (closing and name in _BREAK)) else " ")
    return "".join(out)
