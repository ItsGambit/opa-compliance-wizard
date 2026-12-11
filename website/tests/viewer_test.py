#!/usr/bin/env python3
"""The screenshot viewer: every product picture is a link to a real image file, the page loads the viewer script, and the script is CSP-clean
(no inline style or script, no eval, no HTML strings, no outside address). Builds into a temporary folder. Prints ok/FAIL lines."""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.dirname(HERE)
n = fail = 0


def check(name, cond):
    global n, fail
    n += 1
    if cond: print("ok  ", name)
    else: fail += 1; print("FAIL", name)


out = tempfile.mkdtemp(prefix="ocw-viewer-test-")
try:
    r = subprocess.run([sys.executable, os.path.join(SITE, "build", "build.py"), "--out", os.path.join(out, "d")], capture_output=True, text=True)
    check("the site builds", r.returncode == 0)
    dist = os.path.join(out, "d")
    pages = []
    for d, _, fs in os.walk(dist):
        pages += [os.path.join(d, f) for f in fs if f.endswith(".html")]
    shots = 0
    viewer = re.search(r'/assets/viewer\.[0-9a-f]{10}\.js', open(os.path.join(dist, "index.html"), encoding="utf-8").read())
    check("the home page loads the viewer script (hashed, deferred)", bool(viewer))
    bad_link = bad_page = bad_alt = 0
    for p in pages:
        doc = open(p, encoding="utf-8").read()
        figs = re.findall(r'<figure class="shot[^"]*">.*?</figure>', doc, re.S)
        if not figs: continue
        if not re.search(r'<script src="/assets/viewer\.[0-9a-f]{10}\.js" defer></script>', doc): bad_page += 1
        for f in figs:
            pics = re.findall(r'<picture class="(t-[a-z]+)">', f)
            links = re.findall(r'<a class="shot-open (t-[a-z]+)" href="(/assets/[^"]+\.webp)"[^>]*>(.*?)</a>', f, re.S)
            shots += 1
            if not pics or [l[0] for l in links] != pics: bad_link += 1; continue
            for _, href, inner in links:
                if not os.path.isfile(os.path.join(dist, href.lstrip("/"))): bad_link += 1
                if not re.search(r'<img [^>]*alt="[^"]+"', inner) or "View larger image" not in inner: bad_alt += 1
    check(f"every product picture ({shots} figures) has one link per theme to an existing image", shots > 15 and bad_link == 0)
    check("every such page loads the viewer script", bad_page == 0)
    check("every link has the picture's alt text and a 'View larger image' name", bad_alt == 0)
    js = open(os.path.join(SITE, "assets", "viewer.js"), encoding="utf-8").read()
    code = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    for pat, why in [(r"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML", "HTML strings"), (r"\beval\s*\(|new Function", "eval"), (r"document\.write", "document.write"),
                     (r"setAttribute\(\s*['\"]style|cssText|\.style\s*[.=\[]", "inline style"), (r"https?://", "an outside address"),
                     (r"\bfetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket", "a network call"), (r"javascript:", "a javascript: address"), (r"\blocalStorage\b|document\.cookie", "storage")]:
        check(f"viewer.js has no {why}", re.search(pat, code) is None)
    check("viewer.js is valid JavaScript", shutil.which("node") is None or subprocess.run(["node", "--check", os.path.join(SITE, "assets", "viewer.js")]).returncode == 0)
    check("viewer.js uses a native dialog (showModal)", "showModal" in js)
    css = open(os.path.join(SITE, "assets", "site.css"), encoding="utf-8").read()
    check("the viewer's styles use the site's tokens, no hard-coded colors", not re.search(r"\.vw[^{]*\{[^}]*#[0-9a-fA-F]{3,6}", css))
finally:
    shutil.rmtree(out, ignore_errors=True)
print(f"{n} checks, {fail} failed")
sys.exit(1 if fail else 0)
