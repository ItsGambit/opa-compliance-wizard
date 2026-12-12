#!/usr/bin/env python3
"""Builds the website into website/dist/: exactly the files that are uploaded. Python 3 standard library only.

    python3 website/build/build.py [--out DIR]

Pages come from pages.py, the install guides from docs/*.md at the git ref named in release.json (guides.py renders them),
the release from release.json, the site address from site.json, the signing key from docs/verifying-releases.md.
Assets are copied under content-hashed names. The build stops if a page breaks one of the site's rules (see check())."""
import argparse, datetime, os, re, shutil, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import assets, contrast
from config import ADVISORY, BASE_URL, PUBLIC_KEY, REPO, REPO_ROOT, VERSION, WEBSITE, DOWNLOAD_URL, WORKTREE
import addon_wording, guides, pages

PUBLIC = os.path.join(WEBSITE, "public")
# Words the site never uses about the product (owner rule), and characters body copy never contains.
# 5.66.1: widened to claim verbs and phrases ("meets", "ensures", "compliance score", "pass the audit"); word boundaries keep "password" and "passes" (as in "a request passes through") clear.
BANNED = re.compile(
    r"audit[- ]ready|\bcompliant\b|\bcertified\b|\bmeets\b|\bsatisf(?:y|ies|ied)\b|\bensur(?:es?|ing)\b|\bachiev(?:es?|ed|ing)\b|\bguarantee(?:s|d|ing)?\b"
    r"|\bprov(?:es?|en)\b|\b(?:is|as|the|a|of)\s+proof\b|compliance score|\bpass(?:es|ed)?\s+(?:an?\s+|the\s+|your\s+)?(?:audit|SOC|control|review)", re.I)
# The only outside addresses a page may link to: the project's repository. Nothing is ever loaded from another host.
ALLOWED_LINK = re.compile(r"^(/(?!/)|#|" + re.escape(BASE_URL) + r"/|" + re.escape(REPO) + r"(/|$))")
# Example addresses inside commands and prose, which are not links.
EXAMPLE_HOSTS = ("opa.example.com", "yourorg.okta.com", "yourorg.pam.okta.com", "127.0.0.1:8766")


def write(dist, rel, text):
    out = os.path.join(dist, rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def check(rel, doc, soon=False):
    """The rules every built page must meet. Returns a list of problems."""
    bad = []
    if re.search(r"\sstyle\s*=", doc) or "<style" in doc: bad.append("inline style (the Content-Security-Policy forbids it)")
    if re.search(r"<script(?![^>]*\ssrc=)", doc): bad.append("inline script")
    if re.search(r"\son[a-z]+\s*=\s*[\"']", doc): bad.append("inline event handler")
    m = BANNED.search(doc)
    if m: bad.append(f"banned wording: {m.group(0)!r}")
    if "—" in doc or "&mdash;" in doc: bad.append("em dash")
    for attr, target in re.findall(r'\s(href|src|srcset|action)="([^"]*)"', doc):
        if attr == "href" and ALLOWED_LINK.match(target): continue
        if attr != "href" and target.startswith("/") and not target.startswith("//"): continue
        bad.append(f"{attr} points outside the site and the repository: {target}")
    for url in re.findall(r'content="(https?://[^"]+)"', doc):
        if not url.startswith(BASE_URL + "/"): bad.append(f"meta tag names another host: {url}")
    for target in re.findall(r'\s(?:href|src|srcset)="(/[^"#]*)', doc):
        if target.startswith("/assets/") and not os.path.exists(os.path.join(DIST, target.lstrip("/"))): bad.append(f"missing asset: {target}")
    if len(re.findall(r"<h1[\s>]", doc)) != 1: bad.append("a page needs exactly one h1")
    if doc.count(pages.DISCLAIMER) != 1 or (not soon and doc.count(pages.PRIVACY) != 1): bad.append("the trademark disclaimer and the privacy line must be in the footer")
    ids = re.findall(r'\sid="([^"]+)"', doc)
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup: bad.append(f"duplicate ids: {dup}")
    for frag in re.findall(r'href="#([^"]+)"', doc):
        if frag not in ids: bad.append(f"link to a missing anchor: #{frag}")
    return [f"{rel}: {b}" for b in bad]


def check_anchors(docs):
    """Every /page/#anchor link points at an id that exists on that page."""
    ids = {path: set(re.findall(r'\sid="([^"]+)"', doc)) for path, doc in docs.items()}
    bad = []
    for path, doc in docs.items():
        for target, frag in re.findall(r'href="(/[^"#]*)#([^"]+)"', doc):
            if target not in ids: bad.append(f"{path}: link to an unknown page {target}")
            elif frag not in ids[target]: bad.append(f"{path}: link to a missing anchor {target}#{frag}")
        for target in re.findall(r'href="(/[^"#]*)"', doc):
            if target not in ids and not os.path.exists(os.path.join(DIST, target.lstrip("/"))): bad.append(f"{path}: link to an unknown page {target}")
    return bad


def main():
    global DIST
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(WEBSITE, "dist"))
    DIST = os.path.abspath(ap.parse_args().out)
    if os.environ.get("OCW_SITE_JSON") and DIST == os.path.join(WEBSITE, "dist"):
        raise SystemExit("OCW_SITE_JSON is for previews: give --out another folder, so dist/ is always built from site.json.")
    if WORKTREE and DIST == os.path.join(WEBSITE, "dist"):
        raise SystemExit("OCW_DOCS_WORKTREE is for previews: give --out another folder, so dist/ always holds the guides of release.json's docs_ref.")
    if os.path.exists(DIST) and os.listdir(DIST):
        # Only an earlier build of this site is ever deleted: it is recognised by the first line of its .htaccess.
        mark = os.path.join(DIST, ".htaccess")
        with open(os.path.join(PUBLIC, ".htaccess"), encoding="utf-8") as f:
            ours = f.readline()
        if not os.path.isfile(mark) or open(mark, encoding="utf-8").readline() != ours or os.path.exists(os.path.join(DIST, ".git")):
            raise SystemExit(f"{DIST} exists and is not an earlier build of this site; not deleting it. Choose an empty or new folder.")
    if os.path.exists(DIST):
        shutil.rmtree(DIST)
    shutil.copytree(PUBLIC, DIST, ignore=shutil.ignore_patterns(".DS_Store"))
    n_assets = assets.write(DIST, skip=() if pages.FEEDBACK_LIVE else ("feedback.js",))   # the form's script ships only with the form
    if not os.path.exists(os.path.join(DIST, "og.png")): raise SystemExit("public/og.png is missing (the link-preview image; see README)")

    problems = [f"contrast under the minimum: {label} {vals}" for label, _, vals in contrast.failures()]
    docs = {}
    swapped = set()
    for rel, path, title, desc, body, scripts, noindex in pages.PAGES:
        doc = pages.page(path, title, desc, body, scripts, noindex)
        doc = addon_wording.apply(doc, VERSION, swapped)      # before 5.62.0 the site must not claim the download holds no write code
        problems += addon_wording.problems(rel, doc, VERSION)
        write(DIST, rel, doc)
        problems += check(rel, doc)
        if path: docs[path] = doc
        if not (20 <= len(title) <= 100 and 50 <= len(desc) <= 200) and not noindex: problems.append(f"{rel}: title or description length")
    soon_doc = pages.soon_page()      # the preview gate's page: not in the sitemap, not part of the navigation, no link into the site
    write(DIST, "soon.html", soon_doc)
    problems += check("soon.html", soon_doc, soon=True)
    if [h for h in re.findall(r'<a\s[^>]*href="([^"]*)"', soon_doc) if h != "#main"] or "github.com" in soon_doc: problems.append("soon.html must link nowhere (no site pages, no GitHub)")
    write(DIST, "robots-preview.txt", "User-agent: *\nDisallow: /\n")
    problems += addon_wording.unmatched(VERSION, swapped)
    problems += check_anchors(docs)
    for g in pages.GUIDES:
        problems += [f"docs/{g.file}: {p}" for p in g.problems]
    # The quick path on /install/ repeats commands from the guides: each must be in a guide word for word, so the two cannot drift.
    guide_text = "\n".join(g.text for g in pages.GUIDES)
    problems += [f"install: the quick path has a command that is in no guide: {c}" for c in pages.QUICK_COMMANDS if c not in guide_text]

    # The download button, the commands and the key are what a visitor acts on: assert them explicitly.
    home, install = docs["/"], docs["/install/"]
    if home.count(f'href="{DOWNLOAD_URL}"') < 2: problems.append("Home must link the release file from the hero and the closing section")
    if f"Download OCW {VERSION}" not in install or PUBLIC_KEY not in install: problems.append("Install must carry the download and the public key line")
    with open(os.path.join(DIST, ".htaccess"), encoding="utf-8") as f:
        if BASE_URL.split("//")[1] not in f.read(): problems.append(".htaccess does not name the site's host (site.json base_url)")

    today = datetime.datetime.now(datetime.timezone.utc).date()
    write(DIST, "robots.txt", f"User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: {BASE_URL}/sitemap.xml\n")
    urls = "".join(f"  <url><loc>{BASE_URL}{path}</loc></url>\n" for _, path, *_rest, noindex in pages.PAGES if path and not noindex)
    write(DIST, "sitemap.xml", f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n')
    expires = (today + datetime.timedelta(days=180)).strftime("%Y-%m-%dT00:00:00Z")
    write(DIST, ".well-known/security.txt",
          f"# Report a vulnerability privately. Never put a secret or customer data in a report.\nContact: {ADVISORY}\nExpires: {expires}\n"
          f"Preferred-Languages: en\nCanonical: {BASE_URL}/.well-known/security.txt\nPolicy: {REPO}/blob/main/SECURITY.md\n")

    if problems:
        print("\n".join(problems), file=sys.stderr)
        raise SystemExit(f"BUILD FAILED: {len(problems)} problem(s). {DIST} is not fit to upload.")
    files = sum(len(fs) for _, _, fs in os.walk(DIST))
    size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(DIST) for f in fs)
    print(f"built {len(pages.PAGES)} pages, {n_assets} assets, {files} files, {size // 1024} KB -> {DIST}")
    print(guides.ref_note())
    print(f"release {VERSION}; feedback form {'ON' if pages.FEEDBACK_LIVE else 'off (closed note)'}; security.txt expires {expires[:10]}")


if __name__ == "__main__":
    main()
