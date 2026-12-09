#!/usr/bin/env python3
"""Tests of the guide renderer (build/markdown.py) and of how the guides' links are rewritten (build/guides.py).
Prints one "ok" line per check, like the PHP tests; exits 1 on the first failure. Run by tests/run.sh."""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build"))
import markdown

N = 0


def ok(cond, what):
    global N
    if not cond:
        print(f"FAIL {what}"); sys.exit(1)
    N += 1; print(f"ok {N} {what}")


def render(text, title=True):
    r = markdown.Renderer(lambda t, x: f'<a href="{t}">{x if x is not None else t}</a>', lambda n, a: f"[site:{n}:{a}]",
                          lambda lang, label, body: f"[code:{lang}:{label}:{body}]", "test")
    return r.render(("# T\n\n" if title else "") + text), r


def refused(text, why, title=True):
    try:
        render(text, title)
    except markdown.MarkdownError as e:
        ok(why in str(e), f"refused: {why}")
        return
    ok(False, f"should have been refused ({why}): {text!r}")


# ── What it does not support must stop the build, never render wrongly ──
refused("<div>raw</div>", "raw HTML")
refused("text with <b>bold</b> html", "raw HTML")
refused("a <placeholder> outside a code span", "raw HTML")
refused("<!-- an ordinary comment -->", "HTML comment")
refused("![alt](x.png)", "images")
refused("[text][ref]", "square bracket")
refused("[ref]: https://example.com", "square bracket")
refused("a footnote[^1]", "square bracket")
refused("Title\n=====", "underlined headings")
refused("para\n\n---\n\nmore", "rules")
refused("    indented code", "indented")
refused("some _emphasis_ here", "underscore emphasis")
refused("AT&amp;T", "character reference")
refused("```\nno language\n```", "language")
refused("```python\nprint()\n```", "language")
refused("```bash\nnever closed", "not closed")
refused("##### too deep", "below ####")
refused("~~~bash\necho hi\n~~~", "~~~ fences")
refused("1) one\n2) two", "written 1)")
refused("- item\n\n  1) nested", "written 1)")
refused("#NoSpace", "space after")
refused("| a | b |\n|---|---|\n| 1 | 2 | 3 |", "cells")
refused("| a | b |\n| 1 | 2 |", "header row")
refused("a `code span never closed", "code span")
refused("**bold never closed", "not closed")
refused("2 * 3 = 6", "asterisk")
refused("1. one\n3. three", "out of order")
refused("- a\n* b", "mixes bullet")
refused("col1\tcol2", "tab")
refused("> [!DANGER]\n> x", "alert")
refused("## Heading first", "must start with its # title", title=False)
refused("# One\n\n# Two", "first heading", title=False)
refused("- item\n\n  ## heading in a list", "heading inside")

# ── Everything is escaped ──
out, _ = render('5 < 6 & "quotes" > 4')
ok("5 &lt; 6 &amp; &quot;quotes&quot; &gt; 4" in out, "text is escaped")
out, _ = render("`<script>alert(1)</script>` and `a & b`")
ok("<code>&lt;script&gt;alert(1)&lt;/script&gt;</code>" in out and "<code>a &amp; b</code>" in out and "<script" not in out, "code spans are escaped")
out, _ = render("```bash On the <server>\necho \"<b>\" && true\n```")
ok(out == '[code:bash:On the <server>:echo "<b>" && true]', "a fence hands its raw text to the code component (which escapes it)")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build"))
import pages
html_ = pages.guide_code("bash", "On the <server>", 'echo "<b>" && true')
ok("&lt;b&gt;" in html_ and "On the &lt;server&gt;" in html_ and "<b>" not in html_ and 'class="copy-btn"' in html_, "the code component escapes label and body and has a copy button")
html_ = pages.guide_code("console", "What you see", "<x>")
ok('class="term"' in html_ and "copy-btn" not in html_ and "&lt;x&gt;" in html_, "console output is a terminal window with no copy button")
out, _ = render("## A < b & `c`")
ok('<h2 id="a--b--c">A &lt; b &amp; <code>c</code></h2>' in out, "headings are escaped")
out, _ = render("| a | b |\n|---|---|\n| `x|y` | 1 \\| 2 |")
ok("<td><code>x|y</code></td><td>1 | 2</td>" in out and 'class="table-wrap"' in out, "tables: a pipe in code or escaped stays in its cell, and the table sits in a scrolling wrapper")

# ── The supported subset ──
out, r = render("para one\nstill one\n\n1. first\n2. second\n   - nested **bold** and *italic*\n\n   ```bash\n   run me\n   ```\n3. third\n\n> quoted\n\n> [!WARNING]\n> **Careful.** text\n\n<!-- site:shot g-connect -->\n\n<https://example.com/x>")
ok("<p>para one still one</p>" in out, "paragraph lines are joined")
ok("<ol>" in out and "<li><p>third</p></li>" in out and "<ul>\n<li>nested <strong>bold</strong> and <em>italic</em></li>" in out, "ordered and nested lists")
ok("[code:bash::run me]" in out, "a fence inside a list item loses the item's indent")
ok("<blockquote><p>quoted</p></blockquote>" in out, "block quote")
ok("[site:alert-warning:<p><strong>Careful.</strong> text</p>]" in out, "a GitHub alert goes to the site's callout")
ok("[site:shot:g-connect]" in out, "the site comment places a picture")
ok('<a href="https://example.com/x">https://example.com/x</a>' in out, "autolink")
out, _ = render("4. fourth\n5. fifth")
ok('<ol start="4">' in out, "a list that continues a number keeps it")
out, _ = render("- one\n  still one\nlazy line\n- two")
ok("<li>one still one lazy line</li>" in out, "a paragraph line without indent stays in its list item, as on GitHub")
out, _ = render("a ``code with ` tick`` b \\*not italic\\*")
ok("<code>code with ` tick</code>" in out and "*not italic*" in out, "double-backtick code and backslash escapes")

# ── Heading ids are GitHub's (the anchors the docs and other pages already link to) ──
GITHUB = {
    "Upgrading from 5.59.0 or 5.59.1": "upgrading-from-5590-or-5591",
    "Without internet access (offline)": "without-internet-access-offline",
    "Older servers that still run from a home directory": "older-servers-that-still-run-from-a-home-directory",
    "Check `get-ocw.sh` before running it": "check-get-ocwsh-before-running-it",
    "Rollback is code only; restoring data is a separate, typed decision": "rollback-is-code-only-restoring-data-is-a-separate-typed-decision",
    "The `ocw-updater` command": "the-ocw-updater-command",
    "Watching the server's own health (5.58.2)": "watching-the-servers-own-health-5582",
    "Serving a second Okta org (optional, 5.38.0)": "serving-a-second-okta-org-optional-5380",
    "Step 1. Prepare Okta": "step-1-prepare-okta",
    "Who can sign in, who is admin": "who-can-sign-in-who-is-admin",
    "Redeploying with deploy.sh (older servers)": "redeploying-with-deploysh-older-servers",
    "1. Sign in to the server": "1-sign-in-to-the-server",
    "If the signing key is compromised": "if-the-signing-key-is-compromised",
    "A  double  space_and_underscore": "a--double--space_and_underscore",
}
for text, slug in GITHUB.items():
    _, r = render("## " + text)
    ok(r.headings == [(2, slug, r.headings[0][2])], f"anchor of {text!r}")
out, r = render("## C#\n\n## F# and C# ##\n\n## Trailing #")
ok([h[1] for h in r.headings] == ["c", "f-and-c", "trailing"] and "<h2 id=\"c\">C#</h2>" in out and ">F# and C#</h2>" in out and ">Trailing</h2>" in out, "a # that belongs to the heading's text is kept; only a closing run after a space is dropped")
_, r = render("## Same\n\n### Same\n\n## Same")
ok([h[1] for h in r.headings] == ["same", "same-1", "same-2"], "repeated headings get -1, -2 as on GitHub")

# ── Links: between rendered guides they go to the site, other files to GitHub at docs_ref, other hosts are not links ──
import guides
from config import REPO
g = object.__new__(guides.Guide); g.problems = []
ok(g.link("install-server.md#step-1-prepare-okta", "x") == '<a href="/install/server/#step-1-prepare-okta">x</a>', "a guide link goes to the site page, with its anchor")
ok(g.link("upgrading.md", "x") == '<a href="/install/upgrade/">x</a>', "a guide link without an anchor")
ok(g.link("#here", "x") == '<a href="#here">x</a>', "a link inside the page")
ok(g.link("hosting.md#backups-and-restore", "x") == f'<a href="{REPO}/blob/{guides.LINK_REF}/docs/hosting.md#backups-and-restore">x</a>' and not g.problems, "another doc goes to GitHub at docs_ref")
ok(g.link("../SECURITY.md", "x") == f'<a href="{REPO}/blob/{guides.LINK_REF}/SECURITY.md">x</a>' and not g.problems, "a file above docs/ goes to GitHub at docs_ref")
ok(g.link(REPO + "/issues", None).startswith(f'<a href="{REPO}/issues">'), "a link to the repository stays a link")
out = g.link("https://www.python.org/downloads/", None)
ok("<a " not in out and "https://www.python.org/downloads/" in out and not g.problems, "an address on another host is shown as text, never as a link")
out = g.link("https://example.org/a?b=1&c=2", "words")
ok("<a " not in out and "words (" in out and "b=1&amp;c=2" in out, "a named link to another host keeps its words and shows the escaped address")
g.link("hosting.md#no-such-heading", "x"); ok(len(g.problems) == 1 and "does not exist in docs/hosting.md" in g.problems[0], "a dead anchor in a GitHub doc is a build problem")
g.problems = []; g.link("no-such-file.md", "x"); ok(len(g.problems) == 1 and "does not exist at" in g.problems[0], "a link to a missing file is a build problem")
g.problems = []; g.link("../../etc/passwd", "x"); ok(len(g.problems) == 1 and "leaves the repository" in g.problems[0], "a link out of the repository is a build problem")
g.problems = []; out = g.link("javascript:alert(1)", "x"); ok("<a " not in out and len(g.problems) == 1, "a script address is never a link and is a build problem")

# ── The real guides: every one renders, and none has a problem ──
for gd in pages.GUIDES:
    ok(not gd.problems and gd.title and gd.headings, f"docs/{gd.file} renders with no problem ({len(gd.headings)} headings, {gd.shots} pictures, {gd.terms} terminal windows)")
ids = {gd.path: {h[1] for h in gd.headings} for gd in pages.GUIDES}
import re
for gd in pages.GUIDES:
    for path, frag in re.findall(r'href="(/install/[a-z-]+/)#([^"]+)"', gd.body):
        if frag not in ids[path]: ok(False, f"docs/{gd.file} links to {path}#{frag}, which does not exist")
ok(True, "every link between guides lands on a heading that exists")
ok("X.Y.Z" not in "".join(gd.body for gd in pages.GUIDES), "the version placeholder is filled in everywhere")
print(f"{N} checks, 0 failed")
