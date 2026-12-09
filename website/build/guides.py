"""The install guides: pages rendered at build time from the repository's own docs/*.md, so the site and GitHub cannot drift.

The text is read with `git show <docs_ref>:docs/<file>`, where docs_ref (release.json) is the tag of the release the site offers,
or a later commit whose only changes to the guides are corrections. The guides therefore describe the downloadable release, never
unreleased work. Rendering is markdown.py: it refuses any construct it does not know, and so the build fails rather than mis-render."""
import html, posixpath, re

import markdown
from config import DOCS_REF, LINK_REF, REF_COMMIT, REPO, TAG, VERSION, WORKTREE, git, source

# slug, file in docs/, name in lists and the pager, one line for the index on /install/, description for search engines
GUIDES = [
    ("what-you-need", "what-you-need.md", "What to get first", "The five values to ask your OPA and Okta administrators for, with two messages you can copy and send.",
     "The five values OPA Compliance Wizard needs from your OPA and Okta administrators, who to ask, and two messages you can copy."),
    ("computer", "install-computer.md", "Install on your computer", "Step by step, for one person on Windows, Mac or Linux. No technical knowledge needed.",
     "Install OPA Compliance Wizard on your own Windows, Mac or Linux computer, step by step: download, start, connect OPA and Okta, fill the archive."),
    ("server", "install-server.md", "Install on a server", "For a team. Usually done by an IT person or server administrator: hand them this guide.",
     "Install OPA Compliance Wizard on a Debian or Ubuntu server with Okta sign-in, step by step, with every command and what you should see."),
    ("server-manual", "install-server-manual.md", "Install on a server by hand", "For experienced Linux administrators on a system the installer does not support.",
     "For Linux system administrators: what the OPA Compliance Wizard installer does, and how to do the same by hand on another system."),
    ("verify", "verifying-releases.md", "Check a download", "Check a download against the release signing key, and what to do about a key problem.",
     "Check an OPA Compliance Wizard download against the release signing key with minisign, what a signature proves, and what to do if a key is compromised."),
    ("upgrade", "upgrading.md", "Upgrade", "Upgrade a computer or a server, roll back, restore, and install without internet.",
     "Upgrade OPA Compliance Wizard on a computer or a server, read the upgrade report, roll back, restore a backup, and upgrade without internet access."),
    ("troubleshooting", "troubleshooting.md", "Troubleshooting", "Find out what went wrong on a server, restore a backup by hand, and what to send when you ask for help.",
     "Troubleshoot an OPA Compliance Wizard server: start from an error reference, read an upgrade report, restore a backup by hand, and what to send."),
    ("glossary", "glossary.md", "Words used in the guides", "Plain explanations of every term, from archive and environment to sudo and SSH.",
     "Plain-language explanations of the words used in the OPA Compliance Wizard guides: archive, environment, service user, terminal, sudo, SSH and more."),
]
SLUG = {g[1]: g[0] for g in GUIDES}
NAME = {g[0]: g[2] for g in GUIDES}
ALLOWED = re.compile(r"^" + re.escape(REPO) + r"(/|$)")
# Product pictures a guide may place with <!-- site:shot name -->: alt text and caption. All come from a lab with synthetic data.
SHOTS = {
    "g-connect": ("The first page of the tool, titled Set up OPA Compliance Wizard. Under Connect an environment is a form with the fields Label, Base Domain, Team Name, Key ID, Key Secret, Okta URL and Okta API Token, a choice of who can build evidence packages, and a Save and Connect button.",
                  "The first page: the form you fill in from the five values."),
    "g-finish-setup": ("A card titled Finish setting up, showing 1 of 3 done. Connect an environment is ticked. Run the first refresh has a Refresh now button. Set the refresh schedule has an Open sync settings button.",
                       "The card on the Overview after you connect. Open sync settings is on its third line."),
    "g-sync-settings": ("The Settings page, Environments section, showing Compliance sync for the environment named prod. At the top is an unticked box labeled Enable scheduled refresh, followed by choices for what to ingest, how often to refresh and how long to keep events.",
                        "Sync settings. The box to tick is at the top."),
    "g-first-choice": ("A panel that says Okta only retains 90 days of System Log history and offers three choices: Backfill last 90 days (live), which is selected, Import from a CSV export, and Start fresh. Below are Back and Continue buttons.",
                       "The choice you see the first time you save. Choose the backfill, then Continue."),
    "g-footer": ("The line at the bottom of every page of the tool: the version, then Last refresh with a date and time and the word completed, then a Sync now button, then links to the README and the changelog.",
                 "The line at the bottom of the page, after the backfill. Sync now is in the middle."),
    "reports": ("The Compliance Reports list: 18 reports with their proposed SOC 2 criteria, what each covers, the number of archived events and CSV export buttons.",
                "Compliance Reports after a sync: each card shows how many events it holds."),
    "g-updates": ("The Updates page of a computer install. It shows the installed version, says that upgrading from this page is for hosted installs, and gives two commands to run in a terminal in the install folder: python launch.py upgrade, and python launch.py upgrade with restore-previous.",
                  "The Updates page on a computer install names the commands to run."),
    "g-updates-unlock": ("The Updates page on a server before it is unlocked. A panel titled Unlock Updates with MFA says you will be sent to Okta and back, that the unlock lasts 10 minutes and that every save still asks again, with the buttons Not now and Continue with Okta.",
                         "On a server the Updates page first asks for a fresh sign-in with a second factor."),
}
LAB = " Screenshot from a lab with synthetic data."


def ref_note():
    """What a reviewer should see when the guides are not exactly the release's: which files differ from the tag."""
    if WORKTREE: return "guides: read from the working tree (preview only)"
    if DOCS_REF == TAG: return f"guides: docs at {TAG}"
    stat = git("diff", "--stat", TAG, REF_COMMIT, "--", "docs").stdout.rstrip()
    other = [l for l in git("diff", "--name-only", TAG, REF_COMMIT).stdout.split() if not l.startswith(("docs/", "website/")) and l != "CHANGELOG.md"]
    note = f"guides: docs at {REF_COMMIT[:12]}, which differs from {TAG} in docs/ as follows:\n{stat or '  (no difference in docs/)'}"
    if other: note += "\n  note: that commit also differs from the tag outside docs/, website/ and CHANGELOG.md (not shown on the site): " + ", ".join(other[:8])
    return note


_anchor_cache = {}


def anchors_of(path):
    """The heading anchors of another Markdown file at docs_ref, for checking links that go to GitHub."""
    if path not in _anchor_cache:
        text, out, seen, fenced = source(path), set(), {}, False
        r = markdown.Renderer(lambda t, x: x or "", lambda n, a: "", lambda *a: "", path)
        for line in (text or "").split("\n"):
            if line.startswith("```"): fenced = not fenced
            m = None if fenced else re.match(r"^#{1,6}\s+(.*?)(?:\s+#+)?\s*$", line)
            if not m: continue
            try: slug = markdown.slugify(r.plain(m.group(1)))
            except markdown.MarkdownError: slug = markdown.slugify(re.sub(r"[`*\[\]]|\([^)]*\)", "", m.group(1)))
            k = seen.get(slug, 0); seen[slug] = k + 1
            out.add(slug if k == 0 else f"{slug}-{k}")
        _anchor_cache[path] = out if text is not None else None
    return _anchor_cache[path]


class Guide:
    def __init__(self, slug, file, name, blurb, desc, code, shot, download, alert):
        self.slug, self.file, self.name, self.blurb, self.desc = slug, file, name, blurb, desc
        self.path = f"/install/{slug}/"
        self.problems, self.shots, self.terms = [], 0, 0
        self._code, self._shot, self._download, self._alert = code, shot, download, alert
        text = source("docs/" + file)
        if text is None: raise SystemExit(f"docs/{file} does not exist at {DOCS_REF}")
        # The guides write X.Y.Z where a reader must use their own version; the site fills in the version it offers.
        self.text = text.replace("X.Y.Z", VERSION)
        r = markdown.Renderer(self.link, self.site, self.code, "docs/" + file)
        try:
            self.body = r.render(self.text)
        except markdown.MarkdownError as e:
            raise SystemExit(f"BUILD FAILED: {e}\nFix the guide, or teach website/build/markdown.py the construct with a test. Nothing was built.")
        self.title, self.headings = r.title, r.headings

    def link(self, target, text):
        shown = text if text is not None else f'<span class="addr">{html.escape(target)}</span>'
        if target.startswith("#"):
            return f'<a href="{html.escape(target)}">{shown}</a>'
        if re.match(r"[a-z][a-z0-9+.-]*:", target):
            if ALLOWED.match(target): return f'<a href="{html.escape(target)}">{shown}</a>'
            if not re.match(r"https?://", target): self.problems.append(f"a link with a scheme the site does not allow: {target}")
            # Another host: the site links only to itself and the repository, so the address is shown as text to copy.
            addr = f'<code class="addr">{html.escape(target)}</code>'
            return addr if text is None else f"{text} ({addr})"
        rel, _, frag = target.partition("#")
        path = posixpath.normpath(posixpath.join("docs", rel))
        if path.startswith("../"): self.problems.append(f"a link that leaves the repository: {target}"); return shown
        if path.startswith("docs/") and path[5:] in SLUG:
            return f'<a href="/install/{SLUG[path[5:]]}/{"#" + html.escape(frag) if frag else ""}">{shown}</a>'   # the build's anchor check covers these
        known = anchors_of(path)
        if known is None: self.problems.append(f"a link to a file that does not exist at {DOCS_REF}: {target}")
        elif frag and frag not in known: self.problems.append(f"a link to a heading that does not exist in {path} at {DOCS_REF}: {target}")
        return f'<a href="{REPO}/blob/{LINK_REF}/{html.escape(path)}{"#" + html.escape(frag) if frag else ""}">{shown}</a>'

    def code(self, lang, label, body):
        if lang == "console": self.terms += 1
        return self._code(lang, label, body)

    def site(self, name, arg):
        if name.startswith("alert-"):
            return self._alert(name[6:], arg)
        if name == "shot":
            if arg not in SHOTS: self.problems.append(f"<!-- site:shot {arg} --> names a picture the site does not have (guides.SHOTS)"); return ""
            self.shots += 1
            alt, cap = SHOTS[arg]
            return self._shot(arg, alt, cap + LAB)
        if name == "download":
            return self._download()
        self.problems.append(f"<!-- site:{name} --> is not something the site knows")
        return ""
