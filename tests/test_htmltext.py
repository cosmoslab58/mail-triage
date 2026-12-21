import time

from htmltext import flatten


def words(s, **kw):
    return " ".join(flatten(s, **kw).split())


def test_tags_scripts_styles_and_comments_go_text_stays():
    assert words("<head><title>t</title></head><p>Please&nbsp;pay</p><script>evil('<p>')</script ><STYLE>x{}</STYLE>now<!-- a > b --> 3 &lt; 4") \
        == "Please pay now 3 < 4"
    assert words("no tags, 2 < 3 and done") == "no tags, 2 < 3 and done"
    assert words("<head>never closed<p>body</p>") == "never closed body"
    assert words("before<style>x{} never closed") == "before"


def test_breaks_and_links():
    assert flatten("a<br>b</p>c", breaks=True) == "a\nb\nc"
    assert words('<a class="x" href="https://e.x/a?b=1&amp;c=2"><b>Track</b> it</a> or <a href="/local">here</a>', links=True) \
        == "[Track it](https://e.x/a?b=1&c=2) or here"
    assert "[" not in words('<a href="https://e.x"><img></a>', links=True)


def test_crafted_mail_takes_no_longer_than_its_size():
    for bad in ("<style ", "<style>", "<", "<head>", "<!--", "<a href=", "<a href=\"https://x\">", "</"):
        t = time.perf_counter()
        flatten(bad * (2_000_000 // len(bad)), breaks=True, links=True)
        assert time.perf_counter() - t < 5, bad
