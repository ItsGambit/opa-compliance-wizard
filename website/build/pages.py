"""The pages: every word a visitor reads. Layout and shared blocks first, then one section per page, then PAGES.
Claims follow the project's README, SECURITY.md and docs/; change the docs and this file together.
Rules for the text: US spelling, no em dashes, and never "audit-ready", "compliant" or "certified" (build.py refuses them)."""
import html, os, re

import assets
from config import (ADVISORY, ASSET, BASE_URL, DOCS, DOWNLOAD_URL, FEEDBACK_LIVE, FEEDBACK_RETENTION, HERE, ISSUES, KEY_ID, PUBLIC_KEY,
                    RELEASE_DATE, RELEASE_NOTES, REPO, VERSION)

H1 = "Audit evidence and compliance reporting for Okta Privileged Access."
SUB = "Keep your Okta and OPA activity past Okta's 90 days. Get reports grouped under proposed SOC 2, ISO/IEC 27001:2022 and SOX ITGC mappings, and an evidence package your auditor can check for changes."
# The honest line that travels with the headline wherever SOC 2 and checking a package are said prominently.
HONEST = ("The SOC 2, ISO/IEC 27001:2022 and SOX ITGC groupings are proposed mappings, not reviewed by an auditor. "
          "Checking a package shows whether its files changed since it was built, not that a control is met.")
DISCLAIMER = "This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO. Okta and Okta Privileged Access are trademarks of Okta, Inc."
PRIVACY = "This site sets no cookies and uses no trackers or analytics. Your theme choice is stored only in your browser. As with any website, the web host keeps standard access logs."
OG_ALT = "OPA Compliance Wizard: audit evidence and compliance reporting for Okta Privileged Access."


def download_meta(guide=True):
    """The facts under a Download button: version, date, file name, and the links a careful reader wants next."""
    how = '<li><a href="/install/#computer">How to install it</a></li>' if guide else ""
    return (f'<p class="dl-meta">Version {VERSION}, released {RELEASE_DATE}. The release file <code class="fname">{ASSET}</code>.</p>'
            f'<ul class="dl-links">{how}<li><a href="/install/#verify">Check the download</a></li><li><a href="{RELEASE_NOTES}">Release notes</a></li>'
            f'<li><a href="{REPO}/releases">All releases on GitHub</a></li></ul>')


MARK = ('<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false"><path class="s" d="M16 2.5 27 6.5V15c0 7.2-4.6 12-11 14.5C9.6 27 5 22.2 5 15V6.5Z" fill="none" stroke-width="2.4" stroke-linejoin="round"/>'
        '<path class="s" d="M11 11h10M11 15.5h10" fill="none" stroke-width="2.4" stroke-linecap="round"/>'
        '<path class="t" d="m11.5 20.5 3 3 6-6.5" fill="none" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/></svg>')
I_SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
I_MENU = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16"/></svg>'
I_WARN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 3.5 22 20H2Z"/><path d="M12 10v4.5M12 17.2v.3"/></svg>'
I_ERR = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.2v.3"/></svg>'
I_OK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.8 2.8L16 9.5"/></svg>'

with open(os.path.join(HERE, "verify-output.txt"), encoding="utf-8") as _f:
    VERIFY_OUT = _f.read().rstrip()   # a shortened copy of a real lab run of tools/verify_evidence_package.py

NAV = [("/", "Home"), ("/features/", "Features"), ("/install/", "Install"), ("/security/", "Security"), ("/feedback/", "Feedback")]


def shot(name, alt, caption=None, cls=""):
    """A product screenshot from the lab (synthetic data), as a framed card: one <picture> per theme, and CSS shows the active theme's.
    Each has a WebP for phones (the 390 px lab capture, or the wide one scaled down), a wide WebP, and a PNG for browsers without WebP.
    Every image is lazy, so the pictures of the other themes are never fetched."""
    themed = assets.exists(f"product/{name}-light-w.webp")
    out = []
    for theme in (("light", "dark", "bold") if themed else ("all",)):
        stem = f"product/{name}-{theme}" if themed else f"product/{name}"
        sources = []
        if assets.exists(stem + "-p.webp"):
            pw, ph = assets.webp_size(stem + "-p.webp")
            sources.append(f'<source media="(max-width: 700px)" type="image/webp" srcset="{assets.url(stem + "-p.webp")}" width="{pw}" height="{ph}">')
        w, h = assets.png_size(stem + "-w.png")
        sources.append(f'<source type="image/webp" srcset="{assets.url(stem + "-w.webp")}" width="{w}" height="{h}">')
        # The picture is a link to the big image: without JavaScript it opens that file; with it, assets/viewer.js opens a viewer.
        # The big file is the full-resolution -x.webp when prep_images.py made one (a 2x capture), else the wide WebP at its own size.
        big = assets.url(stem + "-x.webp") if assets.exists(stem + "-x.webp") else assets.url(stem + "-w.webp")
        out.append(f'<a class="shot-open t-{theme}" href="{big}" data-w="{w}" data-h="{h}"><picture class="t-{theme}">{"".join(sources)}<img src="{assets.url(stem + "-w.png")}" width="{w}" height="{h}" alt="{html.escape(alt)}" loading="lazy" decoding="async"></picture><span class="shot-badge">Enlarge</span></a>')
    cap = f"<figcaption>{caption}</figcaption>" if caption else ""
    return f'<figure class="{("shot " + cls).strip()}">{"".join(out)}{cap}</figure>'


LAB = "Screenshot from a lab with synthetic data."


def code(label, body, out=False):
    cls = "code out" if out else "code"
    btn = "" if out else '<button type="button" class="copy-btn">Copy</button>'
    return (f'<div class="{cls}"><div class="code-head"><span>{label}</span>{btn}</div>'
            f'<pre><code>{html.escape(body)}</code></pre></div>')


def term(label, body):
    """What a terminal shows, drawn as a terminal window. It is real text: a screen reader reads it and anyone can select it."""
    return (f'<figure class="term"><figcaption>{html.escape(label)}</figcaption><div class="term-win"><div class="term-bar" aria-hidden="true"><i></i><i></i><i></i></div>'
            f'<pre tabindex="0" role="group" aria-label="{html.escape(label)}"><code>{html.escape(body)}</code></pre></div></figure>')


def guide_code(lang, label, body):
    """A fenced block of a guide: a command or text with a copy button, or (console) a terminal window without one."""
    import markdown
    if lang == "console": return term(label or "What you should see", body)
    label = label or markdown.COMMANDS.get(lang) or markdown.TEXTS[lang]
    return (f'<div class="code"><div class="code-head"><span>{html.escape(label)}</span><button type="button" class="copy-btn">Copy</button></div>'
            f'<pre tabindex="0" role="group" aria-label="{html.escape(label)}"><code>{html.escape(body)}</code></pre></div>')


ALERTS = {"note": ("", "Note", I_ERR), "tip": (" ok", "Tip", I_OK), "important": (" key", "Important", I_ERR), "warning": (" warn", "Warning", I_WARN),
          "caution": (" error", "Caution", I_ERR)}


def guide_alert(kind, inner):
    cls, word, icon = ALERTS[kind]
    return f'<div class="callout{cls}" role="note">{icon}<div class="callout-body"><span class="vh">{word}: </span>{inner}</div></div>'


def guide_download():
    return (f'<div class="guide-dl"><p>Or download the same file with this button:</p><p><a class="btn btn-primary" href="{DOWNLOAD_URL}">Download OCW {VERSION}</a></p>'
            f'<div class="dl">{download_meta(guide=False)}</div></div>')


def page(path, title, desc, body, scripts=(), noindex=False):
    """One whole document. path is the public address ("/", "/features/"); the 404 page has none and is not indexed."""
    cur = ' aria-current="page"'
    # A guide page sits under Install: the nav item is marked as the current section, not the current page.
    here = lambda h: cur if h == path else ' aria-current="true"' if h == "/install/" and path.startswith("/install/") else ""
    nav = "".join(f'<a href="{h}"{here(h)}>{t}</a>' for h, t in NAV)
    canonical = BASE_URL + (path or "/")
    seo = ('<meta name="robots" content="noindex">' if noindex else
           f'<link rel="canonical" href="{canonical}">\n'
           f'<meta property="og:type" content="website">\n<meta property="og:site_name" content="OPA Compliance Wizard">\n'
           f'<meta property="og:title" content="{html.escape(title)}">\n<meta property="og:description" content="{html.escape(desc)}">\n'
           f'<meta property="og:url" content="{canonical}">\n<meta property="og:image" content="{BASE_URL}/og.png">\n'
           f'<meta property="og:image:width" content="1200">\n<meta property="og:image:height" content="630">\n<meta property="og:image:alt" content="{html.escape(OG_ALT)}">\n'
           f'<meta name="twitter:card" content="summary_large_image">')
    if 'class="shot-open' in body and "viewer.js" not in scripts: scripts = (*scripts, "viewer.js")   # the image viewer, only on pages with pictures
    extra = "".join(f'\n<script src="{assets.url(s)}" defer></script>' for s in scripts)
    return f"""<!DOCTYPE html>
<html lang="en" class="no-js" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}">
{seo}
<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="preload" href="{assets.url("fonts/inter-latin-wght-normal.woff2")}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{assets.url("site.css")}">
<script src="{assets.url("theme.js")}"></script>
<script src="{assets.url("site.js")}" defer></script>{extra}
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
<header class="site-head">
  <div class="wrap">
    <a class="brand" href="/" aria-label="OPA Compliance Wizard, home">{MARK}<span class="long">OPA Compliance Wizard</span><span class="short" aria-hidden="true">OCW</span></a>
    <nav class="nav" id="nav" aria-label="Main">{nav}<a class="btn btn-ghost btn-sm" href="{REPO}">View on GitHub</a></nav>
    <label class="theme-pick"><span class="vh">Theme</span>{I_SUN}<select id="theme-select" autocomplete="off"><option value="system">System</option><option value="light" selected>Light</option><option value="dark">Dark</option><option value="bold">Bold</option></select></label>
    <button type="button" class="icon-btn menu-btn" aria-expanded="false" aria-controls="nav">{I_MENU}<span>Menu</span></button>
  </div>
</header>
<main id="main" tabindex="-1">
{body}
</main>
<p class="vh" id="copy-status" role="status" aria-live="polite"></p>
<footer class="site-foot">
  <div class="wrap">
    <div class="foot-grid">
      <div>
        <a class="brand" href="/">{MARK}<span>OPA Compliance Wizard</span></a>
        <p>Evidence for OPA audits. A community project under the MIT license, provided as is, with no warranty and no support commitment.</p>
      </div>
      <nav aria-label="Site">
        <h2>This site</h2>
        <ul><li><a href="/features/">Features</a></li><li><a href="/install/">Install</a></li><li><a href="/install/supported-platforms/">Supported platforms</a></li><li><a href="/security/">Security</a></li><li><a href="/feedback/">Send feedback</a></li></ul>
      </nav>
      <nav aria-label="Project">
        <h2>The project</h2>
        <ul><li><a href="{REPO}">Source code on GitHub</a></li><li><a href="{REPO}/releases/latest">Latest release</a></li><li><a href="{REPO}/blob/main/CHANGELOG.md">Changelog</a></li><li><a href="{REPO}/blob/main/SECURITY.md">Security policy</a></li><li><a href="{REPO}/blob/main/LICENSE">MIT license</a></li></ul>
      </nav>
    </div>
    <p class="disclaimer">{DISCLAIMER}</p>
    <p class="privacy">{PRIVACY}</p>
  </div>
</footer>
</body>
</html>
"""


# ───────────────────────────────────────────────────────────────── the coming-soon page (the preview gate, see public/.htaccess)

SOON_TITLE = "OPA Compliance Wizard: coming soon"
SOON_DESC = "OPA Compliance Wizard is not open to the public yet."
SOON_LEDE = "An open-source tool for keeping and reporting on Okta Privileged Access activity. This site is being prepared and is not open yet."
# Each message is shown by the browser itself when the login sends the visitor back to /#<id> (no script needed); soon.js also moves focus.
SOON_ERRORS = (
    ("preview-denied", "That password was not accepted. Check it and try again."),
    ("preview-wait", "Too many attempts today. Try again tomorrow."),
    ("preview-error", "Preview access is not available right now. Try again in a little while."),
)


def soon_page():
    """The one page every visitor sees while the gate is on. Own head (no navigation, no links into the site, noindex), the site's tokens."""
    errs = "".join(f'<p class="soon-err" id="{i}" role="alert">{I_ERR}<span>{html.escape(t)}</span></p>' for i, t in SOON_ERRORS)
    return f"""<!DOCTYPE html>
<html lang="en" class="no-js" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(SOON_TITLE)}</title>
<meta name="description" content="{html.escape(SOON_DESC)}">
<meta name="robots" content="noindex, nofollow">
<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="preload" href="{assets.url("fonts/inter-latin-wght-normal.woff2")}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{assets.url("site.css")}">
<script src="{assets.url("soon.js")}"></script>
</head>
<body class="soon">
<a class="skip" href="#main">Skip to the content</a>
<header class="site-head">
  <div class="wrap">
    <span class="brand">{MARK}<span>OPA Compliance Wizard</span></span>
  </div>
</header>
<main id="main" tabindex="-1">
  <div class="wrap soon-main">
    <h1>Coming soon.</h1>
    <p class="lede">{html.escape(SOON_LEDE)}</p>
    <section class="soon-access" aria-labelledby="preview-h">
      <h2 id="preview-h">Preview access</h2>
      <form method="post" action="/api/preview-login.php" autocomplete="on">
        <label for="preview-pw">Preview password</label>
        <div class="soon-row">
          <input id="preview-pw" name="password" type="password" autocomplete="current-password" required maxlength="256">
          <button class="btn btn-primary" type="submit">Open preview</button>
        </div>
        {errs}
      </form>
    </section>
  </div>
</main>
<footer class="site-foot">
  <div class="wrap">
    <p class="disclaimer">{DISCLAIMER}</p>
  </div>
</footer>
</body>
</html>
"""


# ───────────────────────────────────────────────────────────────── shared blocks

WINDOW = f"""<figure class="window" aria-labelledby="win-t">
  <h2 id="win-t">Okta keeps 90 days. Many audits look back 12 months.</h2>
  <p class="vh">A timeline of fifteen months: the three months before you start, and the twelve months after. Okta's System Log holds only the last three months. The archive holds all fifteen: the three months it backfilled on the first day and every month since.</p>
  <div class="row" aria-hidden="true">
    <div class="row-label"><span>One year on, what Okta's System Log still holds</span><span>3 months</span></div>
    <div class="cells">{'<i></i>' * 12}{'<i class="okta"></i>' * 3}</div>
  </div>
  <div class="row" aria-hidden="true">
    <div class="row-label"><span>What your archive holds</span><span>15 months</span></div>
    <div class="cells">{'<i class="back"></i>' * 3}{'<i class="kept"></i>' * 12}</div>
    <div class="axis"><span>Backfill</span><span><span>The day you start</span><span>12 months later</span></span></div>
  </div>
  <ul class="legend" aria-hidden="true">
    <li><b class="k-okta"></b>Still in Okta</li><li><b class="k-back"></b>Backfilled on day one</li><li><b class="k-kept"></b>Kept by the archive</li><li><b class="k-gone"></b>No longer in Okta</li>
  </ul>
  <figcaption>The first sync can pull the 90 days Okta still holds. After that the archive grows every day it runs. It cannot recover anything from before that first backfill, and a day that Okta drops before the tool reads it is a gap.</figcaption>
</figure>"""

FACTS = """<dl class="facts">
    <div><dt>90 days</dt><dd>is how long Okta keeps its System Log.</dd></div>
    <div><dt>12 months</dt><dd>is a common audit period.</dd></div>
    <div><dt>18 reports</dt><dd>ready to open, grouped under proposed SOC 2, ISO/IEC 27001:2022 and SOX ITGC mappings.</dd></div>
    <div><dt>1 zip</dt><dd>for the auditor, with a program to check its integrity offline.</dd></div>
  </dl>"""

LIMITS = f"""<dl class="limits">
  <div><dt>It does not write your audit report</dt><dd>It supplies the underlying evidence. It does not produce a finished SOC 2, SOX or ISO/IEC 27001 report, and it does not show that a control operated effectively.</dd></div>
  <div><dt>The groupings are proposed</dt><dd>Reports are grouped under SOC 2 criteria, ten ISO/IEC 27001:2022 Annex A numbers and SOX IT general controls objectives as this project's suggestion. No auditor has reviewed any mapping.</dd></div>
  <div><dt>It cannot recover what Okta has already dropped</dt><dd>Days from before the first backfill cannot be recovered. If the tool stops running for longer than Okta's 90 days, the days Okta has since dropped are gaps.</dd></div>
  <div><dt>The archive and evidence packages are not encrypted</dt><dd>They hold names, email addresses and activity. Keep the data folder on an encrypted disk. A package is also not signed, so send it over a channel you trust.</dd></div>
  <div><dt>No third-party security audit</dt><dd>The code has had internal review and several AI-assisted security passes. No independent third-party audit has been performed. Start with a preview or disposable org.</dd></div>
  <div><dt>Community project, no support commitment</dt><dd>It is not an Okta product. It is provided as is under the MIT license, by one maintainer, with no promised response time.</dd></div>
</dl>"""

WAYS = f"""<div class="ways">
  <section class="way" aria-labelledby="way-c">
    <h3 id="way-c">On your computer</h3>
    <p>For one person who wants to try it, build reports, or prepare evidence for an audit.</p>
    <dl>
      <div><dt>You need</dt><dd>Windows, macOS or Linux, Python 3.10 or newer, a browser, and five values from your OPA and Okta administrators.</dd></div>
      <div><dt>Daily sync</dt><dd>Runs only while the tool is open and the computer is awake. It catches up the next time you open it.</dd></div>
      <div><dt>Sign-in</dt><dd>None. It listens on your computer only.</dd></div>
      <div><dt>Time</dt><dd>About 15 minutes of your work, plus the first sync.</dd></div>
    </dl>
    <a class="btn btn-primary" href="/install/#computer">Install on your computer</a>
  </section>
  <section class="way" aria-labelledby="way-s">
    <h3 id="way-s">On a server</h3>
    <p>For a team that shares the archive, signs in with Okta, and wants it to fill every day without anyone present.</p>
    <dl>
      <div><dt>You need</dt><dd>A Debian 12+ or Ubuntu 22.04+ server with root access and a DNS name, an Okta Identity Engine org where you can create an app and a group, and the same five values.</dd></div>
      <div><dt>Daily sync</dt><dd>Always.</dd></div>
      <div><dt>Sign-in</dt><dd>Okta. Settings changes, upgrades and evidence package builds ask for a fresh second factor.</dd></div>
      <div><dt>Time</dt><dd>About 30 minutes, plus the first sync.</dd></div>
    </dl>
    <a class="btn btn-ghost" href="/install/#server">Install on a server</a>
  </section>
</div>"""

CTA = f"""<section class="sec" aria-labelledby="cta-h">
  <div class="wrap cta">
    <div><h2 id="cta-h">Start the archive before you need it</h2>
    <p>Okta drops events after 90 days. The sooner the first sync runs, the more history you hold when the audit starts.</p></div>
    <div><div class="btn-row"><a class="btn btn-primary" href="{DOWNLOAD_URL}">Download OCW {VERSION}</a><a class="btn btn-ghost" href="/install/">Read the install guide</a></div>
    <div class="dl"><ul class="dl-links"><li><a href="{REPO}/releases">All releases on GitHub</a></li></ul></div></div>
  </div>
</section>"""


# ───────────────────────────────────────────────────────────────── Home A

def what_you_get():
    return f"""
    <div class="feature">
      <div class="copy">
        <h3>A long-term archive of Okta and OPA activity</h3>
        <p>The tool reads the Okta System Log, and what Okta Privileged Access holds, on a schedule and keeps it for as long as you choose. The first run can backfill the 90 days Okta still has. After that each run asks only for System Log events published since the last successful sync. The OPA and Okta scans are read again each time.</p>
        <p class="note"><b>Reads only.</b> OPA Compliance Wizard reads from OPA and Okta and keeps what it read. Ask for an Okta API token created by a dedicated Read-only Administrator account. OPA has no read-only role today, so its service user holds a role that can write, and the tool never uses it to write. The download contains no code that creates, changes or deletes anything in either. Folder Builder, which does write, is a separate add-on that you install only if you want it: see <a href="/security/#tenant">what it can change</a>.</p>
        <a class="more" href="/features/#archive">How the archive works</a>
      </div>
      {shot("overview-sources", "The Overview's source table: OPA access model, evidence chain, Okta configuration, System Log archive and scheduled refresh, each with the time it was last read and a status such as Current or Intact.", "Every figure says when it was read and from which source. " + LAB)}
    </div>
    <div class="feature flip">
      <div class="copy">
        <h3>18 ready-made reports, under three proposed groupings</h3>
        <p>MFA enforcement, provisioning, admin privilege grants, PAM sessions, policy changes and more. Each report is a table of user, action, timestamp and affected resource, with the outcome, and exports to CSV.</p>
        <p>Each report relates to items of SOC 2, ISO/IEC 27001:2022 and SOX IT general controls, with a word for how closely (never a score) and what the mapping cannot show. Every listing carries a sheet that says how it was produced.</p>
        <p class="note"><b>The groupings are proposed mappings, not reviewed by an auditor.</b> OCW collects and organizes records from Okta and Okta Privileged Access. It does not assess whether your organization conforms to any standard, law or framework, and it does not test whether a control is designed well or working. This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO.</p>
        <a class="more" href="/features/#reports">See the reports</a>
      </div>
      {shot("reports", "The Compliance Reports list: 18 reports with their proposed SOC 2 criteria, what each covers, the number of archived events and CSV export buttons.", "Reports with their proposed criteria and event counts. " + LAB)}
    </div>
    <div class="feature">
      <div class="copy">
        <h3>An evidence package your auditor can check offline</h3>
        <p>One zip for the audit period: the events, the report files, the archive's hash chain and a checking program the auditor runs without a network. Before it builds, a coverage check counts every day of the period and names the gaps in plain text.</p>
        <p class="note"><b>An integrity check, nothing more.</b> It shows whether the files changed since the package was built. It cannot show who produced the events or that a control is met. A package holds names and activity, and is not encrypted or signed.</p>
        <a class="more" href="/features/#evidence">What is in a package</a>
      </div>
      {shot("evidence-result", "The last step of the evidence package page: the package is ready, with its event count, size, sha256, chain head, build time and coverage of the period.", "The result page gives the package's sha256 and chain head to send by a second route. " + LAB)}
    </div>"""


ALSO = f"""<div class="grid3">
  <div class="item"><h3>Who can reach what, and how</h3><p>The Access map in Access Explorer shows the configured paths from a person, an Okta group, an OPA group, a policy, a server, a resource group or a project, built from stored snapshots. It shows how access is set up, not whether a sign-in would work.</p></div>
  <div class="item"><h3>Okta admins and cross-checks</h3><p>Who holds an Okta admin role as of any snapshot, who also holds an OPA admin role, and who left Okta but is still an OPA principal. Candidates for review, not findings.</p></div>
  <div class="item"><h3>Secrets and service accounts</h3><p>Who created, updated, retrieved or deleted each secret, and the rotation history of each service account, including ones since deleted.</p></div>
  <div class="item"><h3>Find anything fast</h3><p>A command menu (Ctrl+K, or Cmd+K on a Mac) finds pages, reports and environments, and what you type stays in your browser. Saved views keep your report filters.</p></div>
  <div class="item"><h3>System health and alerts</h3><p>On a server, a health page with warnings before a limit is reached, the server's own redacted log, and alerts to a chat webhook or an email address.</p></div>
  <div class="item"><h3>Signed upgrades with rollback</h3><p>Releases are signed. The server installer and every upgrade verify the signature before anything changes. A rollback puts the previous code back and never touches your data.</p></div>
</div>"""

home_a = f"""
<section class="hero hero-a" aria-labelledby="h1">
  <div class="wrap">
    <div class="grid">
      <div>
        <h1 id="h1">{H1}</h1>
        <p class="lede">{SUB}</p>
        <div class="btn-row"><a class="btn btn-primary" href="{DOWNLOAD_URL}">Download OCW {VERSION}</a><a class="btn btn-ghost" href="/install/#server">Install on a server</a></div>
        <div class="dl">{download_meta()}</div>
        <p class="fine">{HONEST}</p>
      </div>
      {WINDOW}
    </div>
    <div class="facts-inline">{FACTS}</div>
    {shot("overview", "The Overview page of OPA Compliance Wizard: counts of people with Okta admin roles, people with privileged OPA roles, people who hold both, people who left Okta but are still in OPA, service accounts, and 90 days held in the evidence archive, above a written summary of privileged access.", "The Overview: who holds privileged access in Okta and OPA, and whether the evidence behind it is complete. " + LAB, cls="hero-shot")}
  </div>
</section>

<section class="sec sec-alt" aria-labelledby="get-h">
  <div class="wrap">
    <div class="sec-head"><h2 id="get-h">What you get</h2><p>OPA Compliance Wizard keeps a long-term archive of your Okta and Okta Privileged Access activity and turns it into reports and an evidence package for your auditor.</p></div>
    {what_you_get().strip()}
  </div>
</section>

<section class="sec" aria-labelledby="lim-h">
  <div class="wrap">
    <div class="sec-head"><h2 id="lim-h">What it does not do</h2><p>Read this before you plan an audit around it.</p></div>
    {LIMITS}
  </div>
</section>

<section class="sec sec-alt" aria-labelledby="ways-h">
  <div class="wrap">
    <div class="sec-head"><h2 id="ways-h">Two ways to run it</h2><p>Both need the same five values from your OPA and Okta administrators. Ask for them first: it is the slowest part of the install.</p></div>
    {WAYS}
  </div>
</section>

<section class="sec" aria-labelledby="also-h">
  <div class="wrap">
    <div class="sec-head"><h2 id="also-h">Also included</h2></div>
    {ALSO}
    <p class="mt-32"><a href="/features/"><strong>All features</strong></a></p>
  </div>
</section>

<section class="sec sec-alt" aria-labelledby="sec-h">
  <div class="wrap grid2">
    <div>
      <h2 id="sec-h">Where your credentials and data live</h2>
      <p class="dim mt-14">The OPA key secret and the Okta API token are kept in the operating system's credential store or, on a server, the application's own encrypted keyring. The update check and alerts are off until you turn them on.</p>
      <p class="mt-18"><a href="/security/"><strong>Read the security page</strong></a></p>
    </div>
    <div class="callout warn">{I_WARN}<div><h3>The archive itself is not encrypted</h3><p>It holds people's names, email addresses and activity. Keep the data folder on an encrypted disk, such as FileVault, BitLocker or LUKS, and back it up: it is the only copy of events older than Okta's 90 days.</p></div></div>
  </div>
</section>
{CTA}
"""

# ───────────────────────────────────────────────────────────────── Features

features = f"""
<section class="page-head">
  <div class="wrap">
    <h1>What each part does</h1>
    <p class="lede">The pages of the dashboard, in the order most people meet them. Every screenshot comes from a lab with synthetic data.</p>
    <ul class="toc" aria-label="On this page">
      <li><a href="#archive">Archive</a></li><li><a href="#reports">Reports</a></li><li><a href="#evidence">Evidence package</a></li><li><a href="#overview">Overview</a></li><li><a href="#history">Change history</a></li><li><a href="#access">Access and admins</a></li><li><a href="#server">On a server</a></li>
    </ul>
  </div>
</section>

<section class="sec" id="archive" aria-labelledby="f-archive">
  <div class="wrap">
    <div class="feature top">
      <div class="copy">
        <h2 id="f-archive">The archive</h2>
        <p>Okta's System Log keeps 90 days of history. The archive is a local database that keeps what the tool reads for as long as you choose.</p>
        <ul>
          <li><strong>Three ways to start:</strong> backfill the last 90 days from the live Okta API, import a System Log CSV you exported, or start fresh from today.</li>
          <li><strong>One refresh, three parts:</strong> the OPA scan, the Okta scan and the System Log sync, each reported on its own. The daily run does the same job.</li>
          <li><strong>Scope:</strong> store only the event types the reports use, or every event type.</li>
          <li><strong>Retention:</strong> a time window, a size cap, or both. Events the reports use are never pruned automatically.</li>
        </ul>
        <p class="note"><b>Good to know.</b> On a computer the daily sync runs only while the tool is open. On a server it runs every day by itself.</p>
        <a class="more" href="{DOCS}features.md">Sync settings in the docs</a>
      </div>
      {shot("sync-settings", "The sync settings page of an environment: scheduled refresh turned on and set to every 6 hours, the choice between curated events only and everything, and the retention fields.", "Sync settings for one environment: schedule, scope and retention. " + LAB)}
    </div>
  </div>
</section>

<section class="sec sec-alt" id="reports" aria-labelledby="f-reports">
  <div class="wrap">
    <div class="sec-head"><h2 id="f-reports">Compliance reports</h2><p>18 reports over the archive, each tied to a set of real Okta and OPA event types. You do not need to know event-type names or write a query.</p></div>
    <div class="catalog">
      <div class="cat wide"><h3>CC6, access controls <small>12 reports, 13 in the app</small> <span class="tag">Proposed mapping</span></h3>
        <ul><li>MFA Enforcement</li><li>Provisioning and De-provisioning</li><li>Role/Group Changes</li><li>Admin Privilege Grants</li><li>JIT Access Requests</li><li>API Token Lifecycle</li><li>PAM Secrets</li><li>PAM JIT Access (Checkout/Checkin)</li><li>PAM Credential Reveals</li><li>Client Enrollment</li><li>Device Management</li><li>Credential Rotation</li></ul></div>
      <div class="cat"><h3>CC7, system operations <small>4 reports</small> <span class="tag">Proposed mapping</span></h3>
        <ul><li>Session Activity</li><li>Threat Detection</li><li>PAM Sessions</li><li>Active Directory Sync Activity</li></ul></div>
      <div class="cat"><h3>CC8, change management <small>2 reports</small> <span class="tag">Proposed mapping</span></h3>
        <ul><li>Policy Modifications</li><li>PAM Policy Modifications</li></ul></div>
    </div>
    <p class="small dim mt-16 measure-wide">Each report is grouped here by the first criterion it lists. The app's CC6 tab shows 13, because Threat Detection also maps to CC6.6. The mapping ships as a versioned data file with every release, with a methodology note and the known limits of each report. The ISO/IEC 27001:2022 and SOX ITGC groupings are described on the <a href="{REPO}/blob/main/docs/frameworks.md">frameworks page</a>; they are proposed too.</p>
    <div class="feature top mt-fluid">
      <div class="copy">
        <h3>One report, in the shape audit requests use</h3>
        <p>Open a report to get a date range and a table of user, action, timestamp and affected resource, with the outcome as a word. Export the whole range as CSV.</p>
        <p>Each report says which criteria it is proposed for, how its rows are chosen, and what it cannot show.</p>
      </div>
      {shot("report", "The MFA Enforcement report: its proposed mapping to SOC 2 CC6.1, its known limits, a date range, and a table of user, action, timestamp, affected resource and outcome.", "The MFA Enforcement report with its known limits above the table. " + LAB)}
    </div>
  </div>
</section>

<section class="sec" id="evidence" aria-labelledby="f-evidence">
  <div class="wrap">
    <div class="sec-head"><h2 id="f-evidence">The evidence package</h2><p>One zip file for an audit period, built in six steps: framework, period, coverage check, control matrix, build, result.</p></div>
    <div class="feature top">
      <div class="copy">
        <h3>A coverage check before anything is built</h3>
        <p>The tool counts each day of the period: covered with events, covered with zero events, pruned by retention, not covered, before the archive began, or after the last successful sync. Gap days need an explicit confirmation, and the package lists them as gaps.</p>
        <p>The wording of every state is text, not color.</p>
      </div>
      {shot("evidence-coverage", "Step 3 of the evidence package page: the coverage check for the chosen period, with the number of days covered with events, with zero events, pruned and not covered.", "Step 3, the coverage check. " + LAB)}
    </div>
    <div class="feature flip top">
      <div class="copy">
        <h3>What the package holds</h3>
        <p>Pick SOC 2, ISO/IEC 27001:2022 or SOX ITGC, one per package. The page lists what each item of that framework will hold: its reports, how closely they relate and the number of rows. A report that relates to two items appears under both, and items OCW has no report for, the archive and Change history are listed too. Every mapping is labelled proposed.</p>
      </div>
      {shot("evidence-matrix", "Step 4 of the evidence package page: the items of the chosen framework with the reports and row counts each will hold, labelled as a proposed mapping.", "Step 4, what the package holds. " + LAB)}
    </div>
    <div class="feature top">
      <div class="copy">
        <h3>An integrity check the auditor runs offline</h3>
        <p>The package includes a checking program: one file that uses only the Python standard library. It detects accidental or partial change and checks the exported events against the archive's hash chain as it stood when the package was built.</p>
        <p class="note"><b>What the check cannot show.</b> That a control is met, who produced the events, or that the file holds every event of the period. The package is not signed and its hashes are unkeyed. Compare the zip's sha256 and the chain head with the server's build log.</p>
        <a class="more" href="{DOCS}evidence-package.md">The administrator's guide to evidence packages</a>
      </div>
      <div>{code("What the auditor runs (output from the lab package)", VERIFY_OUT, out=True)}
      <p class="small dim mt-12">Why some events are "not verified" here: the lab archive stores every event type, and the archive seals only the event types the reports use. Events outside that set are exported but have no seal, so the verifier lists them and never counts them as verified.</p></div>
    </div>
  </div>
</section>

<section class="sec sec-alt" id="overview" aria-labelledby="f-overview">
  <div class="wrap">
    <div class="feature top">
      <div class="copy">
        <h2 id="f-overview">The Overview</h2>
        <p>Okta and OPA privileged access in one place: who can change the gate, who can open the vault, who holds both, and whether the evidence behind it is complete.</p>
        <ul>
          <li>Counts of Okta admin role holders, privileged OPA users and people who hold both.</li>
          <li>People who left Okta but are still OPA principals.</li>
          <li>Archive coverage for the last 90 days and the state of the evidence chain.</li>
          <li>A written paragraph of the same figures to copy, and a one-page PDF.</li>
        </ul>
        <p class="note"><b>Counts first.</b> Everything is read from stored snapshots and the archive and stamped with its time. Lists of people are behind a click, for administrators only, and every read is audited.</p>
      </div>
      {shot("overview-charts", "Three charts on the Overview: admin role holders per snapshot, Okta admin privilege grants and revokes per week, and OPA access requests per week, above the audit period coverage ring showing 90 of 90 days.", "Weekly charts from the archive, and coverage of the last 90 days. " + LAB)}
    </div>
  </div>
</section>

<section class="sec" id="history" aria-labelledby="f-history">
  <div class="wrap">
    <div class="sec-head"><h2 id="f-history">Change history</h2><p>What each Okta policy and app looked like before, what changed, and when.</p></div>
    <div class="feature top">
      <div class="copy">
        <h3>A feed of changes</h3>
        <p>OCW compares its sealed daily reads of Okta policies (with their rules), device assurance policies, and apps (with their group and direct-user assignments). The feed lists each change, newest first, with the two reads it was seen between and, when the archive holds them, the System Log events for that object in that window.</p>
        <ul>
          <li>Filter by name, by policy or app, by added, changed or removed, and by the last 24 hours, 7, 30 or 90 days, or a range you pick.</li>
          <li>Each row says what changed in words and counts, such as "Rules: 1 changed". Old and new values appear only when you open the change.</li>
        </ul>
        <p class="note"><b>Between two reads, not a moment.</b> A change made and undone between two reads is not seen. The page lists the System Log events for the object in the window; it does not say which event changed which field. It needs the Okta apps, policies and groups capture (on by default) and at least two reads to compare.</p>
      </div>
      {shot("change-history-feed", "The Change history page: a summary bar with 2 changes in range, filters for a name search, object type, kind of change and 24 hours, 7, 30, 90 days or Custom, and a table of two changes to the Okta policy Sign-on policy: Contractors. Each row is marked Changed with the text Rules: 1 changed, the two reads it was seen between, one System Log event and a View changes link.", "The feed: each change, the two reads it was seen between, and the System Log events found for it. " + LAB)}
    </div>
    <div class="feature flip top">
      <div class="copy">
        <h3>Before and after, with the evidence</h3>
        <p>View changes opens one object: its versions (5 kept by default, 2 to 100), a before and after you can read side by side or inline, the System Log events for the window and the evidence behind the version. Each changed rule or item is marked with a word and a glyph, and old values are struck through, so color is never the only cue.</p>
        <ul>
          <li>Each comparison is worked out when you open it, from two sealed snapshot items. Each is checked against its sealed hash first; if it does not match, the page says so and shows no values.</li>
          <li>Each version names its sealed snapshot, item and hashes, with Copy buttons. A JSON file of one object and a CSV of the list can be exported.</li>
        </ul>
        <p class="note"><b>Evidence, not a verdict.</b> OCW shows what the sealed reads contain. Whether a change was approved or acceptable is your call.</p>
      </div>
      <div class="stack">{shot("change-history-side", "The What changed card of one object's history, side by side, comparing v2 and v3 of the policy Sign-on policy: Contractors. For the rule Contractor MFA rule, the before column shows a knowledge constraint on password and factor mode 1FA struck through, and the after column shows a possession constraint that is required with user verification REQUIRED, and factor mode 2FA. On wider screens the picture also shows the Versions list (v3 current, v2, v1 first recorded), a System Log events card with one Rule updated event, and an Evidence for v3 card with the sealed snapshot, item and hashes.", "One object, side by side: the rule's constraints and factor mode before and after. " + LAB)}
      {shot("change-history-inline", "The What changed card in the inline view, comparing v1 and v2 of the policy Sign-on policy: Contractors. For the rule Contractor MFA rule, Status ACTIVE is struck through and Status INACTIVE follows, with a note that no other tracked setting changed.", "Inline view: the rule's status went from ACTIVE to INACTIVE. " + LAB)}</div>
    </div>
  </div>
</section>

<section class="sec sec-alt" id="access" aria-labelledby="f-access">
  <div class="wrap">
    <div class="sec-head"><h2 id="f-access">Access and admins</h2><p>Questions that need both Okta and OPA to answer.</p></div>
    <div class="feature top" id="access-map">
      <div class="copy">
        <h3>Access map</h3>
        <p>The first tab of Access Explorer. Pick a person, an Okta group, an OPA group or a policy, and it draws every configured path from there, one lane for each kind: Person, Okta groups, OPA groups, Policies, Resources, with an "In Okta" and an "In OPA" band over the lanes. Each item is a card with its name in full (wrapped to up to four lines). Start from a server to see who can reach it. A List view shows the same paths as a table, and Export gives a PNG, a PDF or a CSV; the PNG and PDF draw the same lanes with every name in full.</p>
        <p>One bar above the map answers in a sentence, for example "alex.soto has configured paths to 14 resources, through 2 policies, 2 OPA groups and 2 Okta groups. Each counted once." Below it, a line says what is "Not counted": an inactive policy grants nothing, so it is drawn with a grey dashed outline and left out of the sentence. An Okta group and the OPA group of the same name, joined by a push, are one card across the Okta and OPA line, with the member count of each side. Resources that share a link are one list, with "Show more" and a search inside it.</p>
        <p>Access comes only from OPA group membership in the stored OPA scan. Someone in a pushed Okta group but not in the OPA group is marked "Not in the OPA group", and their path ends there. Opening the map makes no call to OPA or Okta: it is built in the background from stored snapshots, and the page says when it is still building.</p>
        <p>An inactive policy, and a person who is disabled in OPA or suspended or deprovisioned in Okta, are shown and listed to review, but not counted as access.</p>
        <p>Select an item for its details, with a Copy button for ids. Full names show on hover and keyboard focus, and search finds names with underscores, dashes or dots. One card above the map holds any notes about it. On a phone the same paths are an indented outline with full names, and from 320 px up the page never scrolls sideways, at any browser zoom.</p>
        <p class="note"><b>Configured paths, not a test of access.</b> Approvals and conditions are shown, not evaluated. Okta groups appear only when the Okta apps, policies and groups capture is on, and only groups pushed to OPA. A Read-only Administrator token cannot read group push; the map then says so and shows no Okta groups. Exports hold names and email addresses.</p>
      </div>
      {shot("access-map", "The Access map for one person, drawn in lanes: Person, Okta groups, OPA groups, Policies and Resources, under an In Okta and an In OPA band. A bar above the map says that the person has configured paths to 14 resources, through 2 policies, 2 OPA groups and 2 Okta groups, with a to-review chip, and a line below says that 2 inactive policies are not counted. One Okta group and the OPA group of the same name are a single card across the Okta and OPA line, 11 members on each side. Another OPA group is marked Not in the OPA group, and an inactive policy has a grey dashed outline. On a phone, the same paths are an indented outline.", "One person's configured paths, in lanes from Okta groups through OPA groups and policies to resources, with the answer as one sentence. Inactive policies are flagged and not counted. " + LAB)}
    </div>
    <div class="feature flip top" id="access-map-container">
      <div class="copy">
        <h3>Start from a resource group or a project</h3>
        <p>Choose Resource group or Project, then What it can reach. The map draws the resource group's projects, and each project's servers and the other items that policies and assignments name, in lanes from left to right. A small project opens with its items; a larger one opens closed and says how many items it holds.</p>
        <p>Choose Who can reach it to go the other way: every policy, group and person that reaches the resource group, the project or anything inside it, with each person counted once.</p>
        <p>The first scan after an upgrade from an older release saves a new snapshot at once, so resource names and resource groups show the same day instead of after the next daily snapshot.</p>
        <p class="note"><b>Not everything is listed.</b> A resource group or project lists its servers and the items that policies and assignments name. Secret folders and accounts that no policy names are not listed.</p>
      </div>
      {shot("access-map-container", "The Access map started from the resource group Production Infrastructure, set to What it can reach, in three lanes: Resource group, Projects and Resources. The project gateways is open to a single list of eight servers, gw-us-east-01 to gw-us-east-08; the next project, prod-linux-fleet, is closed and shows 136 items. On a phone, the same kind of map for one project is an indented outline.", "A resource group, its projects and their resources, in lanes. " + LAB)}
    </div>
    <div class="feature top">
      <div class="copy">
        <h3>Access Explorer</h3>
        <p>Who can reach what in OPA: resource groups, projects, resources, policies, users and groups. It opens from a stored scan that resolves each policy rule down to the resources it grants.</p>
        <h3 class="mt-28">Secrets access and service accounts</h3>
        <p>For a project, every secret and folder with who created, updated, retrieved and deleted it. For the tenant, every SaaS and Okta service account with its reveals, checkouts and rotation history. Both include items that no longer exist.</p>
      </div>
      {shot("access", "Access Explorer with one user selected: the policies that grant them access, through which group, and the servers they can reach with the date each was last used.", "One person's access, resolved through groups and policies. " + LAB)}
    </div>
    <div class="feature flip top">
      <div class="copy">
        <h3>Okta admins and cross-checks</h3>
        <p>Who holds an administrator role in Okta, as of any date there is a snapshot for, with the role's scope and whether access is standing or time-bound. A second table lists the Okta admins who also hold an OPA admin role.</p>
        <p>The cross-check lists people who are still OPA principals although their Okta user is deprovisioned, suspended or gone.</p>
        <p class="note"><b>Candidates for review, not findings.</b> Whether a combination is acceptable is your call. The Okta Admins report needs a token whose admin can view role assignments.</p>
      </div>
      {shot("okta-admins", "The Okta Admins report: tiles for 14 admins and 16 assignments, a table of Okta admins who also hold an OPA admin role, and a table of each admin with role, scope, access type and evidence in the archive.", "Okta admin role holders from a stored snapshot. " + LAB)}
    </div>
  </div>
</section>

<section class="sec" id="server" aria-labelledby="f-server">
  <div class="wrap">
    <div class="sec-head"><h2 id="f-server">On a server</h2><p>What a team install adds to the dashboard.</p></div>
    <div class="feature top">
      <div class="copy">
        <h3>System health, logs and alerts</h3>
        <p>A health page shows the server's process, archive database, disk, background jobs, Okta and OPA connections, updater and clock, each as OK, Warning, Critical, Unknown or Off, with the reading and what to do.</p>
        <p>Alerts go to a chat webhook or an email address, and are off until you set one.</p>
        <p class="note"><b>A stopped server cannot alert.</b> Add an outside check on <code>/healthz</code> as well.</p>
        <h3 class="mt-28">Encrypted backups</h3>
        <p>From 5.72.0 the server can make its own backups on a schedule, each one encrypted to post-quantum backup keys. The keys are added on the server's command line, and the private halves are kept off the server. A key counts only after its holder has opened a check file. Each backup sends a notice with its file name and sha256 to your alert channels, so you have a record of it outside the server.</p>
        <p>The server also stages a backup for a restore and checks it before anything live is touched. Backups are tested on x86_64 Linux servers.</p>
      </div>
      {shot("health", "The System health page: an overall OK line, then Process, Archive database, Disk, Background jobs, Okta and OPA connections, Updater, Time, Runtime, Alerting and Last restart, each marked OK.", "System health, group by group. " + LAB)}
    </div>
    <div class="feature flip top">
      <div class="copy">
        <h3>Sign-in, roles and the audit log</h3>
        <p>People sign in with Okta. Each environment is private to the person who created it unless they share it, and an Okta group decides who is an administrator. The owner decides whether to share an environment. Administrators choose what the people it is shared with may do, under Shared permissions: for example, view archived reports or run live read queries, which read from OPA and Okta with the owner's credentials. Without the Folder Builder add-on, the tool never writes to OPA or Okta. Changes in Settings and upgrades ask for a fresh second factor.</p>
        <p>The Audit Log lists every change made in the app, newest first.</p>
        <h3 class="mt-28">Updates</h3>
        <p>The Updates page shows the installed version and the latest release, upgrades now or on a schedule after an MFA approval, and keeps the history. The update check is off until an administrator turns it on.</p>
      </div>
      <div class="stack">{shot("mfa-gate", "The Updates page on a server before it is unlocked: a card titled Unlock Updates with MFA explains that you will be sent to Okta and back, that the unlock lasts 10 minutes, and that every save still asks again.", "Updates and protected Settings sections open only after a fresh second factor. " + LAB)}
      {shot("activity", "The Activity page: a timeline in plain sentences of what the server did, such as starts and stops, evidence packages built and scheduled refreshes, each with a reference that links to the logs and the audit log.", "Activity: what the server did and when, in plain sentences. " + LAB)}</div>
    </div>
  </div>
</section>
{CTA}
"""

# ───────────────────────────────────────────────────────────────── Guides (rendered from docs/*.md at docs_ref)

import guides as _guides

GUIDES = [_guides.Guide(*g, code=guide_code, shot=lambda n, a, c: shot(n, a, c, cls="guide-shot"), download=guide_download, alert=guide_alert) for g in _guides.GUIDES]
GUIDE_INDEX = ('<ol class="guide-index">' + "".join(
    f'<li><a href="{g.path}">{html.escape(g.name)}</a><span>{html.escape(g.blurb)}</span></li>' for g in GUIDES) + "</ol>")


def guide_body(g, prev, nxt):
    body = g.body
    # A heading "Step 3. Fill in the Okta settings" shows its number as a badge; the words "Step 3." stay for screen readers.
    body = re.sub(r'<h2 id="([^"]+)">Step (\d+)\. (.*?)</h2>',
                  r'<h2 id="\1" class="step-h"><span class="step-n" aria-hidden="true">\2</span><span><span class="vh">Step \2. </span>\3</span></h2>', body)
    toc, open_sub = [], False
    for level, hid, text in g.headings:
        if level == 2:
            toc.append(("</ol></li>" if open_sub else "</li>" if toc else "") + f'<li><a href="#{html.escape(hid)}">{html.escape(text)}</a>'); open_sub = False
        elif level == 3 and toc:
            toc.append(("" if open_sub else '<ol class="toc-sub">') + f'<li><a href="#{html.escape(hid)}">{html.escape(text)}</a></li>'); open_sub = True
    toc_html = "".join(toc) + ("</ol></li>" if open_sub else "</li>" if toc else "")
    gh = f"{REPO}/blob/{_guides.LINK_REF}/docs/{g.file}"
    pager = "".join(f'<a class="pager-{cls}" href="{o.path}"><span>{label}</span><strong>{html.escape(o.name)}</strong></a>' if o else "<span></span>"
                    for o, cls, label in ((prev, "prev", "Previous guide"), (nxt, "next", "Next guide")))
    return f"""
<section class="page-head guide-head">
  <div class="wrap">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="/install/">Install</a><span aria-hidden="true">/</span><span aria-current="page">{html.escape(g.name)}</span></nav>
    <h1>{html.escape(g.title)}</h1>
    <p class="guide-meta">This guide describes version {VERSION}, released {RELEASE_DATE}. <a href="{gh}">The same guide on GitHub</a></p>
  </div>
</section>
<div class="wrap guide">
  <nav class="guide-toc" aria-label="On this page"><details open><summary>On this page</summary><ol>{toc_html}</ol><p><a href="/install/#guides">All guides</a></p></details></nav>
  <article class="md">
{body}
  </article>
</div>
<nav class="guide-pager" aria-label="More guides"><div class="wrap">{pager}</div></nav>
"""


# ───────────────────────────────────────────────────────────────── Supported platforms (not a guide: written here, so it does not wait for a release's docs)

def _plat_rows():
    rows = [
        ("Python 3.9", "31 October 2025", "The Python project's security fixes ended.", "OCW has not supported Python 3.9 since OCW 5.69.0: the upgrade declines on it. If <code>python3 --version</code> shows 3.9, you are affected: that is the Mac's built-in Python, Debian 11 servers, Red Hat family 9 hand installs and older python.org installs. Install Python 3.11 or newer; for a server, move to Debian 12 or newer or Ubuntu 24.04."),
        ("Debian 11", "31 August 2026", "End of Debian LTS.", 'Not supported. Move to Debian 12 or newer. Debian 11 also cannot run OCW 5.68.0 or later for another reason: its SQLite is 3.34 and OCW needs 3.35, so both refuse it.'),
        ("Python 3.10, on Ubuntu 22.04 only", "May 2027", "Standard support ends.", "Python 3.10 anywhere else, such as a python.org install, is not supported: the Python project's security fixes ended on 1 October 2026. Install Python 3.11 or newer. On Ubuntu 22.04 the warning starts in March 2027. Support is removed in the first release after that. From then on the minimums are Python 3.11, Ubuntu 24.04 and Debian 12."),
        ("Debian 12", "30 June 2028", "End of Debian LTS.", ""),
        ("Ubuntu 24.04", "May 2029", "Standard support ends.", ""),
        ("Debian 13", "30 June 2030", "End of Debian LTS.", ""),
        ("Ubuntu 26.04", "May 2031", "Standard support ends.", ""),
        ("Windows 10", "14 October 2025", "Microsoft's free support ended.", "Not supported. Paid Extended Security Updates don't count. Move to Windows 11."),
        ("Windows 11", "In support", "Microsoft Lifecycle.", "Use a version Microsoft still patches."),
        ("macOS", "Releases Apple still patches", "Intel Macs included.", "Apple publishes no end dates, so we count a release while Apple's security releases page shows fixes for it. On 9 November 2026 that was macOS 27, 26 and 15; macOS 14 and older are not supported. Intel Macs stay supported while Apple patches a release they can run."),
        ("Desktop Linux", "Same rule as servers", "Your distribution's vendor.", "Your distribution must be in its vendor's security support that needs no subscription, and the Python minimum applies."),
    ]
    return "".join(f'<tr><th scope="row">{a}</th><td data-l="Vendor support ends"><strong>{b}</strong><br>{c}</td><td data-l="What to know">{d or "No action needed."}</td></tr>' for a, b, c, d in rows)


C_CHECK_OS = "cat /etc/os-release\npython3 --version"
SUPPORT_RULE = "We count support that every user gets without a subscription. That is Debian's security support followed by Debian LTS, and Ubuntu's standard support. Ubuntu's paid Expanded Security Maintenance doesn't count."
SUPPORT_POLICY = 'OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. From the next release, the app warns about 3 months before a cutoff, and at a cutoff the upgrade declines before it changes anything; existing servers keep running.'
SUPPORT_INSTALLS = "Server installs need Debian 12 or newer, or Ubuntu 22.04 or newer. The installer refuses other distributions. You can still install by hand on another Linux distribution, but that is not tested, and the same rule applies to it: its distribution must be in its vendor's security support that needs no subscription, and the Python minimum applies. Desktop installs run on Windows 11, macOS and Linux."
SUPPORT_CUT = 'From the next release, OCW warns in the app about 3 months before a cutoff and the upgrade declines with a clear message naming the release. Until then, check this page.'
SUPPORT_MOVE_WHY = "Do not upgrade the operating system in place: the app's Python environment is tied to the system Python, and a release upgrade replaces that Python, so the app can fail to start."
SUPPORT_FIX = 'On Debian, <code>check-support-status</code> (from the debian-security-support package) lists installed packages that security support does not cover.'
SUPPORT_EVENTS = "Events written to the old server after the backup are not copied. The new server's first sync fetches them again from Okta (up to 90 days back). Stop the old server's sync, or take the backup last, if you need them exactly."
HOSTING_BACKUP = f"{REPO}/blob/{_guides.LINK_REF}/docs/hosting.md#backups-and-restore"


def supported_platforms():
    return f"""
<section class="page-head guide-head">
  <div class="wrap">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="/install/">Install</a><span aria-hidden="true">/</span><span aria-current="page">Supported platforms</span></nav>
    <h1>Supported platforms</h1>
    <p class="lede">{SUPPORT_POLICY}</p>
  </div>
</section>

<section class="sec" aria-labelledby="sp-what">
  <div class="wrap">
    <div class="sec-head"><h2 id="sp-what">What is supported</h2><p>{SUPPORT_INSTALLS}</p></div>
    <div class="callout mb-20 narrow">{I_OK}<div><h3>Which support counts</h3><p>{SUPPORT_RULE}</p></div></div>
    <div class="table-wrap"><table class="table-stack">
      <caption class="vh">Operating systems and Python versions, and when the vendor's support ends</caption>
      <thead><tr><th scope="col">Platform</th><th scope="col">Vendor support ends</th><th scope="col">What to know</th></tr></thead>
      <tbody>{_plat_rows()}</tbody>
    </table></div>
    <p class="dim narrow mt-20">The dates are the vendors' own. Python 3.10 stays supported only on Ubuntu 22.04, which keeps fixing its own copy until then. Last checked against the vendors on 10 December 2026:</p>
    <ul class="dim narrow list-tight">
      <li>Python: <code class="addr">devguide.python.org/versions</code></li>
      <li>Ubuntu: <code class="addr">ubuntu.com/about/release-cycle</code></li>
      <li>Debian: <code class="addr">wiki.debian.org/LTS</code></li>
    </ul>
  </div>
</section>

<section class="sec sec-alt" aria-labelledby="sp-cutoff">
  <div class="wrap">
    <div class="sec-head"><h2 id="sp-cutoff">What happens at a cutoff</h2><p>{SUPPORT_CUT}</p></div>
    <ul class="narrow list-tight">
      <li><strong>Existing servers keep running.</strong> Nothing is switched off and no data is touched.</li>
      <li><strong>Security fixes go only to supported platforms.</strong> A server on an unsupported release stays on the version it has until it is moved.</li>
    </ul>
  </div>
</section>

<section class="sec" aria-labelledby="sp-move">
  <div class="wrap">
    <div class="sec-head"><h2 id="sp-move">Move a server to a supported release</h2><p>Move to a new server. Keep the old one until the new one works.</p></div>
    <ol class="narrow">
      <li>Take the full backup set, as <a href="{HOSTING_BACKUP}">Backups and restore</a> describes. It is more than the data folder: the archive, the audit log, the stored credentials, and the settings file <code>/etc/opa-compliance-wizard.env</code>, which holds the password that opens them, plus the session key, the nginx site, the certificate and any additional login gates.</li>
      <li>Prepare a new server on a supported release, for example Ubuntu 24.04 or Debian 12 or 13.</li>
      <li>Install OCW on it with <a href="/install/server/">the server guide</a>, using the same <code>--server-name</code>.</li>
      <li>Restore the backup onto it with the restore drill in <a href="{HOSTING_BACKUP}">Backups and restore</a>.</li>
      <li>Test the new server before you switch, for example with <code>curl --resolve opa.example.com:443:203.0.113.10 https://opa.example.com/healthz</code>, using your own server name and the new server's address.</li>
      <li>Point the DNS name at the new server, and use the same certificate: Okta's redirect addresses and the certificate are tied to that name.</li>
      <li>Keep the old server until the new one passes the restore checks. Then retire it.</li>
    </ol>
    <p class="narrow mt-20">{SUPPORT_EVENTS}</p>
    <p class="narrow mt-12">{SUPPORT_MOVE_WHY}</p>
  </div>
</section>

<section class="sec sec-alt" aria-labelledby="sp-check">
  <div class="wrap">
    <div class="sec-head"><h2 id="sp-check">Check your versions</h2><p>On a server, run these two commands. The first shows <code>PRETTY_NAME</code>, for example <code>Ubuntu 24.04 LTS</code>. {SUPPORT_FIX}</p></div>
    {code("On the server", C_CHECK_OS)}
    <p class="narrow mt-20">On a computer, run <code>python3 --version</code> in a terminal (on Windows, <code>py -3 --version</code>). <a href="/install/computer/#check-that-you-have-python">Install on your computer</a> shows what to do if the command is not found.</p>
  </div>
</section>
"""

# ───────────────────────────────────────────────────────────────── Install

# The docs write ocw-X.Y.Z.tar.gz and tell the reader to use the real file name; the site fills in the version it links to.
C_UNPACK = f"mkdir ~/opa-wizard && tar -xzf ~/Downloads/{ASSET} -C ~/opa-wizard && cd ~/opa-wizard"
C_UNPACK_WIN = (r'$f = "$HOME\Downloads\ASSET"; $d = "$HOME\opa-wizard"; if (-not (Test-Path $f)) { "Stopped: $f was not found. Nothing was changed." } '
                r'elseif (Test-Path $d) { "Stopped: the folder $d already exists. Nothing was changed." } else { mkdir $d | Out-Null; tar -xzf $f -C $d; cd $d }').replace("ASSET", ASSET)
C_START = "python3 launch.py"
C_START_OUT = "Frontend build is up to date.\nStarting OPA Compliance Wizard server...\n...\nPress Ctrl+C to stop."
C_SERVER = f"curl -fsSLO {REPO}/releases/latest/download/get-ocw.sh && sudo bash get-ocw.sh"
C_SERVER_OUT = "the backend is active and answers /api/version as X.Y.Z\n\nDone. OPA Compliance Wizard X.Y.Z is installed and the backend is running."
C_REDIRECT = "https://opa.example.com/authorization-code/callback\nhttps://opa.example.com/login"
C_ENV = "EDITOR=nano sudoedit /etc/opa-compliance-wizard.env"
C_GATE = "sudo systemctl enable --now opa-auth-gate"
# As in docs/verifying-releases.md: the check and the run are separate blocks, and the check is chained with &&, so a paste cannot
# run the installer after a failed check. build.py refuses to finish if a command here is not, word for word, in the guides.
C_VERIFY = f"""curl -fsSLO {REPO}/releases/latest/download/get-ocw.sh
curl -fsSLO {REPO}/releases/latest/download/get-ocw.sh.minisig
minisign -Vm get-ocw.sh -P {PUBLIC_KEY} -H && less get-ocw.sh"""
C_VERIFY_RUN = "sudo bash get-ocw.sh"
C_VERIFY_TAR = f"minisign -Vm {ASSET} -P {PUBLIC_KEY} -H"
C_UP_SERVER = "sudo ocw-updater stage <version>\nsudo ocw-updater apply <version>"
C_UP_PC = "python3 opa-wizard/launch.py upgrade --check\npython3 opa-wizard/launch.py upgrade"
# Every command line of the quick path, for build.py's check against the guides (C_UP_SERVER names a placeholder version, so it is not in it).
QUICK_COMMANDS = [C_UNPACK, C_UNPACK_WIN, C_START, C_SERVER, C_ENV, C_GATE, *C_VERIFY.split("\n"), C_VERIFY_RUN, C_VERIFY_TAR, *C_UP_PC.split("\n")]

install = f"""
<section class="page-head">
  <div class="wrap">
    <h1>Install OPA Compliance Wizard</h1>
    <p class="lede">Run it on your own computer to try it, or on a server for a team. This page is the short version. Each part links to a full guide on this site that explains every step, what you should see, and what to do if you see something else.</p>
    <ul class="toc" aria-label="On this page">
      <li><a href="#choose">Which install?</a></li><li><a href="#guides">All guides</a></li><li><a href="#need">What to get first</a></li><li><a href="#computer">On your computer</a></li><li><a href="#server">On a server</a></li><li><a href="#verify">Check a download</a></li><li><a href="#upgrade">Upgrade</a></li>
    </ul>
  </div>
</section>

<section class="sec" id="choose" aria-labelledby="i-choose">
  <div class="wrap">
    <div class="sec-head"><h2 id="i-choose">Which install is right for me?</h2><p>There are two. If you are not sure, start on your own computer. The steps in that guide only read from Okta and OPA (create the Okta token from a Read-only Administrator account), and the download contains no code that changes anything there. Folder Builder, the add-on that does, is not installed.</p></div>
    <div class="ways">
      <section class="way" aria-labelledby="ch-c">
        <h3 id="ch-c">I want to try it myself</h3>
        <p>Install it on your own Windows, Mac or Linux computer. The guide assumes no technical knowledge: it shows where to click, what to paste and what you should see.</p>
        <dl>
          <div><dt>Who does it</dt><dd>You.</dd></div>
          <div><dt>Who must help</dt><dd>Your OPA and Okta administrators, who give you five values: two addresses, a team name, a key and a token.</dd></div>
          <div><dt>Time</dt><dd>About 15 minutes of your work, plus the first sync.</dd></div>
          <div><dt>Know first</dt><dd>It syncs only while the tool is open and the computer is awake.</dd></div>
          <div><dt>Your data</dt><dd>The archive it builds on your computer holds people's names and email addresses. Keep that computer safe, with its disk encrypted.</dd></div>
        </dl>
        <a class="btn btn-primary" href="/install/computer/">Install on your computer</a>
      </section>
      <section class="way" aria-labelledby="ch-s">
        <h3 id="ch-s">My team needs it running every day</h3>
        <p>Install it on a Linux server that the team signs in to with Okta. This is usually done by an IT person or a server administrator: send them the guide.</p>
        <dl>
          <div><dt>Who does it</dt><dd>Someone who looks after your servers.</dd></div>
          <div><dt>Who must help</dt><dd>An Okta administrator, to create an app and a group, and your OPA administrator.</dd></div>
          <div><dt>Time</dt><dd>About 30 minutes, plus the first sync.</dd></div>
          <div><dt>Know first</dt><dd>The installer runs with full control of the server and has had no independent audit.</dd></div>
          <div><dt>Your data</dt><dd>The archive on the server holds people's names and email addresses, and the tool does not encrypt it.</dd></div>
        </dl>
        <a class="btn btn-ghost" href="/install/server/">Install on a server</a>
      </section>
    </div>
  </div>
</section>

<section class="sec sec-alt" id="guides" aria-labelledby="i-guides">
  <div class="wrap">
    <div class="sec-head"><h2 id="i-guides">The guides</h2><p>Everything you need to install, check and upgrade is on this site. The guides describe version {VERSION}, the one the Download button gives you.</p></div>
    {GUIDE_INDEX}
  </div>
</section>

<section class="sec" id="need" aria-labelledby="i-need">
  <div class="wrap">
    <div class="sec-head"><h2 id="i-need">What to get before you start</h2><p>Both installs ask for the same five things. Administrators own them, so ask first: it is the slowest part of the whole install.</p></div>
    <div class="table-wrap"><table class="table-stack">
      <thead><tr><th scope="col">Get this</th><th scope="col">From</th><th scope="col">Looks like</th></tr></thead>
      <tbody>
        <tr><th scope="row">OPA base domain</th><td data-l="From">OPA administrator</td><td data-l="Looks like"><code>yourorg.pam.okta.com</code>, without <code>https://</code></td></tr>
        <tr><th scope="row">OPA team name</th><td data-l="From">OPA administrator</td><td data-l="Looks like"><code>yourteam-pam</code></td></tr>
        <tr><th scope="row">OPA service-user key ID and key secret</th><td data-l="From">OPA administrator</td><td data-l="Looks like">Two long strings. The secret is shown once.</td></tr>
        <tr><th scope="row">Okta URL</th><td data-l="From">Okta administrator</td><td data-l="Looks like"><code>https://yourorg.okta.com</code>, not the <code>-admin</code> address</td></tr>
        <tr><th scope="row">Okta API token</th><td data-l="From">Okta administrator</td><td data-l="Looks like">One long string, shown once</td></tr>
      </tbody>
    </table></div>
    <div class="grid2 mt-28">
      <div class="callout">{I_OK}<div><h3>What the tool does with them</h3><p>The tool only reads, and the download contains no code that creates, changes or deletes anything in OPA or Okta. For Okta, ask for an API token created by a dedicated account with the Read-only Administrator role. For OPA, which has no read-only role today, ask for the role the tool was tested with (<code>pam_admin</code>); the tool never uses it to write. Folder Builder is a separate add-on with a credential of its own, and you do not need it for a first report.</p></div></div>
      <div class="callout warn">{I_WARN}<div><h3>Create the Okta token from a read-only admin</h3><p>An Okta API token cannot be limited by itself: it has the permissions of the admin who creates it. Create it from a dedicated admin account that holds the Read-only Administrator role. The token stops working if it is unused for 30 days or if that admin is deactivated.</p></div></div>
    </div>
    <p class="mt-20"><a href="/install/what-you-need/"><strong>Who to ask, and two messages you can copy</strong></a></p>
    <p class="mt-12">Also check your system: <a href="/install/supported-platforms/">which operating systems and Python versions are supported, and until when</a>.</p>
  </div>
</section>

<section class="sec sec-alt" id="computer" aria-labelledby="i-computer">
  <div class="wrap">
    <div class="split-head"><h2 id="i-computer">On your computer</h2><p>About 15 minutes of your work, plus the first sync.</p></div>
    <p class="dim narrow mb-36">You need Windows 11, macOS or Linux, Python 3.10 or newer, and a browser. Node.js is not needed. On Windows, use <code>py -3</code> in place of <code>python3</code>.</p>
    <ol class="steps narrow measure-wide">
      <li><h3>Download the release file and unpack it</h3>
        <p>Download the release file. Do not use GitHub's green Code button or the "Source code" files: they have no finished web pages and would need Node.js to build them.</p>
        <p class="mt-16"><a class="btn btn-primary" href="{DOWNLOAD_URL}">Download OCW {VERSION}</a></p>
        <div class="dl">{download_meta(guide=False)}</div>
        <p class="mt-16">Unpack it into a new, empty folder.</p>
        {code("Mac or Linux (Terminal)", C_UNPACK)}
        {code("Windows (PowerShell)", C_UNPACK_WIN)}
      </li>
      <li><h3>Start it</h3>
        <p>On Windows you can double-click <code>Start OPA Compliance Wizard.bat</code> instead. If the first start asks about installing Node.js, answer <code>n</code> (it can ask twice). If it tells you to install Node.js by hand, ignore that and wait. Answer <code>y</code> to creating the Python environment.</p>
        {code("Mac or Linux, in that folder", C_START)}
        {code("What you should see at the end", C_START_OUT, out=True)}
        <p>Your browser opens at <code>http://127.0.0.1:8766/</code>. Leave the terminal window open: closing it stops the tool.</p>
      </li>
      <li><h3>Connect OPA and Okta</h3>
        <p>Fill in the form from the five values and choose <strong>Save &amp; Connect</strong>. Fill in the Okta URL and the Okta API token even though the form calls them optional: the archive and every Okta report need them. The tool tests the connection straight away. The key secret and token go into your computer's encrypted credential store, not into a file.</p>
      </li>
      <li><h3>Fill the archive</h3>
        <p>Under <strong>Settings</strong>, <strong>Environments</strong>, open the sync settings, turn on <strong>Enable scheduled refresh</strong> and choose <strong>Backfill last 90 days (live)</strong>. When it finishes, choose <strong>Sync now</strong> once. A very busy org can take well over an hour for the log.</p>
      </li>
    </ol>
    <div class="callout mt-36 measure-wide">{I_ERR}<div><h3>One limit to know first</h3><p>On a computer the daily sync runs only while the tool is open and the computer is awake. The next time it is open it fetches everything Okta published since the last sync, so nothing is lost as long as you open it within Okta's 90 days.</p></div></div>
    <p class="mt-20"><a href="/install/computer/"><strong>The full guide, step by step: Install on your computer</strong></a></p>
  </div>
</section>

<section class="sec" id="server" aria-labelledby="i-server">
  <div class="wrap">
    <div class="split-head"><h2 id="i-server">On a server</h2><p>About 30 minutes, plus the first sync.</p></div>
    <p class="dim narrow mb-14">You need a Debian 12 or newer, or Ubuntu 22.04 or newer, server with root access, 2 GB of free disk, outbound HTTPS, and a DNS name decided in advance. You also need an Okta Identity Engine org where you can create an app and a group.</p>
    <ul class="dim narrow list-tight">
      <li>x86-64 or ARM with systemd, and <code>curl</code> and <code>python3</code> already installed.</li>
      <li>Ports 80 and 443 reachable by the people who sign in, and outbound HTTPS to GitHub, PyPI, your distribution's mirrors and your Okta org.</li>
      <li>Containers, WSL1, Alpine and Red Hat family systems are refused by the installer; the manual guide covers those.</li>
    </ul>
    <p class="narrow mt-12 mb-14"><a href="/install/server/#what-to-have-ready">The full list, and how to check your server</a></p>
    {code("How it fits together", "browser  ->  nginx (HTTPS, port 443)  ->  login gate (checks you with Okta)  ->  backend (the app, 127.0.0.1:8766)", out=True)}
    <ol class="steps measure-wide mt-40">
      <li><h3>Prepare Okta</h3>
        <p>Create an admin group and an OIDC web application with these two redirect addresses, require a second factor in its authentication policy, and create an API token. <code>opa.example.com</code> stands for your server's name.</p>
        <ul>
          <li><strong>Assignments:</strong> include the admin group and yourself, or your first sign-in is refused.</li>
          <li><strong>Authorization server:</strong> the tool signs people in through the one named <code>default</code>. If your org has none, add <code>OKTA_AUTH_SERVER=org</code> to the settings file in step 3, or sign-in ends in <code>access_denied</code>.</li>
        </ul>
        {code("Sign-in and sign-out redirect URIs", C_REDIRECT, out=True)}
      </li>
      <li><h3>Run the installer</h3>
        <p>This downloads a short script and then runs it. It does not pipe anything into a shell, so you can read <code>get-ocw.sh</code> first. It checks the release's signature before installing anything, and shows you a plan to accept.</p>
        {code("On the server", C_SERVER)}
        <p><a href="#verify">Check the script first</a>, if you want to verify its signature by hand before you run it.</p>
        {code("What you should see at the end", C_SERVER_OUT, out=True)}
      </li>
      <li><h3>Fill in the Okta settings</h3>
        <p>Set your Okta org URL, the app's client ID and the admin group ID in the settings file. Leave the generated secrets alone.</p>
        {code("As root", C_ENV)}
      </li>
      <li><h3>Store the two Okta secrets</h3>
        <p>The client secret and the API token go into the application's own encrypted keyring, not into the settings file. <a href="/install/server/#step-4-store-the-two-okta-secrets">The guide has the two commands</a>; each asks for the secret with hidden typing.</p>
      </li>
      <li><h3>Start the login gate</h3>
        {code("On the server", C_GATE)}
      </li>
      <li><h3>Sign in and add your first environment</h3>
        <p>Open <code>https://opa.example.com</code>, sign in through Okta, and add your OPA and Okta connection. After the first sync the server syncs every day by itself.</p>
      </li>
    </ol>
    <div class="callout warn mt-36 measure-wide">{I_WARN}<div><h3>The installer runs as root and has had no independent audit</h3><p>Read its plan before you accept it. It has been tested end to end on a real Debian 13 x86-64 server; Ubuntu and ARM are covered by automated tests, not yet by a real-machine install.</p></div></div>
    <p class="mt-20"><a href="/install/server/"><strong>The full guide, step by step: Install on a server</strong></a></p>
  </div>
</section>

<section class="sec sec-alt" id="verify" aria-labelledby="i-verify">
  <div class="wrap">
    <div class="sec-head"><h2 id="i-verify">Check a download</h2><p>The server installer and every upgrade check signatures for you. What you can check only by hand is a first download: the installer script on a server, or the release file on a computer.</p></div>
    <div class="measure-wide">
      <h3>The release signing key</h3>
      <p class="dim mt-8">Every release file and the installer script are signed with one key. This is its public key line, in the form <code>minisign</code> takes after <code>-P</code>. The key's id is <code>{KEY_ID}</code>.</p>
      {code("Release signing public key", PUBLIC_KEY)}
      <h3 class="mt-36">The server installer script</h3>
      <p class="dim mt-8">You need <code>minisign</code> (<code>sudo apt-get install minisign</code> on recent Debian and Ubuntu). Download the script and its signature, check it, and read it.</p>
      {code("1. Check get-ocw.sh and read it", C_VERIFY)}
      <p class="dim mt-16">minisign should print <code>Signature and comment signature verified</code>. If it prints anything else, stop: do not run the script, and report it privately.</p>
      {code("2. Run it only if the check passed", C_VERIFY_RUN)}
      <h3 class="mt-36">The release file on a computer</h3>
      <p class="dim mt-8">Download <a href="{DOWNLOAD_URL}.minisig">the signature file</a> (<code>{ASSET}.minisig</code>) into the same folder as the release file, then run this there.</p>
      {code("With minisign", C_VERIFY_TAR)}
      <div class="callout mt-28">{I_OK}<div><h3>Check the key itself</h3><p>The key line on this page comes from the same repository as the script, so by itself it only shows the file matches what GitHub holds. Compare the key id, <code>{KEY_ID}</code>, with the one on the project's signing-key page, and reach that page by a route that does not start in the repository or on this site, such as your own notes.</p></div></div>
      <p class="mt-18"><a href="/install/verify/"><strong>The full guide: Check a download</strong></a></p>
    </div>
  </div>
</section>

<section class="sec" id="upgrade" aria-labelledby="i-upgrade">
  <div class="wrap">
    <div class="sec-head"><h2 id="i-upgrade">Upgrade</h2><p>Nothing changes by itself: the update check is off until you turn it on, and nothing is installed until you approve it.</p></div>
    <div class="callout error mb-28 measure-wide">{I_ERR}<div><h3>Running 5.59.0 or 5.59.1 on a server?</h3><p>Do not use the Updates page, and do not restart the service. Those two versions have a fault that can damage the archive when an upgrade or a restart follows. Follow <a href="/install/upgrade/#upgrading-from-5590-or-5591">Upgrading from 5.59.0 or 5.59.1</a> first; there is no other supported route.</p></div></div>
    <div class="grid2">
      <div><h3>A server</h3><p class="dim mt-8">Use the <strong>Updates</strong> page in the app, or the updater from a shell.</p>{code("On the server", C_UP_SERVER)}</div>
      <div><h3>A computer</h3><p class="dim mt-8">Stop the tool, check for a newer release, then upgrade. Run these from the folder that holds <code>opa-wizard</code>, not from inside it. On Windows use <code>py -3 opa-wizard\launch.py</code>.</p>{code("In your home folder", C_UP_PC)}</div>
    </div>
    <p class="note measure-wide mt-28"><b>Rollback is code only.</b> A rollback puts the previous code back and never touches your data. Restoring data is a separate, typed decision, and it loses everything archived since the upgrade. The one exception, from 5.60.0: if the archive is found damaged right after the old version stops, the updater may put back the copy it took minutes earlier, and only when it can show nothing was written in between.</p>
    <p class="mt-20"><a href="/install/upgrade/"><strong>The full guide: upgrading, rolling back and installing without internet</strong></a></p>
  </div>
</section>
"""

# ───────────────────────────────────────────────────────────────── Security

security = f"""
<section class="page-head">
  <div class="wrap">
    <h1>Security, stated plainly</h1>
    <p class="lede">What the tool reads and writes, where it keeps credentials and data, how releases are signed, and what has not been reviewed.</p>
    <ul class="toc" aria-label="On this page">
      <li><a href="#status">Review status</a></li><li><a href="#tenant">Your tenant</a></li><li><a href="#stored">Credentials and data</a></li><li><a href="#server">A server install</a></li><li><a href="#releases">Signed releases</a></li><li><a href="#packages">Evidence packages</a></li><li><a href="#report">Report a vulnerability</a></li>
    </ul>
  </div>
</section>

<section class="sec" id="status" aria-labelledby="s-status">
  <div class="wrap grid2">
    <div>
      <h2 id="s-status">Review status</h2>
      <div class="prose mt-16">
        <p>The security-sensitive code has had internal review and several AI-assisted security passes, with findings checked against the code and fixed. The changelog lists the fixes.</p>
        <p>This is a community project with one maintainer. Only the latest released version receives fixes.</p>
      </div>
    </div>
    <div class="callout warn">{I_WARN}<div><h3>No independent third-party security audit has been performed</h3><p>If you evaluate this for a production tenant, start with a disposable or preview org, read the code yourself, and report anything worrying privately. Two parts deserve the most caution because they run as root: the installer and the updater.</p></div></div>
  </div>
</section>

<section class="sec sec-alt" id="tenant" aria-labelledby="s-tenant">
  <div class="wrap">
    <div class="sec-head"><h2 id="s-tenant">What it does in your tenant</h2></div>
    <div class="grid3">
      <div class="item"><h3>Reports and the archive only read</h3><p>The sync, the scans and every report read from Okta and OPA with the credentials you give an environment. Nothing is written to either.</p></div>
      <div class="item"><h3>What it can change</h3><p>Nothing, as installed. The tool's connections to OPA and Okta refuse any request that is not a read. The only two requests that are not reads create nothing: the OPA step that trades the service key for a token, and, on a server, the sign-in gate's code exchange with Okta. A check in every release checks that the download holds no write calls. If you install the Folder Builder add-on, that add-on can create and delete real objects: OPA vault folders, resource groups, projects and access policies, an existing policy (adding a group to one widens everything that policy grants), and an Okta group pushed to OPA. It does so with its own credential (an environment that used Folder Builder before 5.62.0 keeps writing with its reporting credential until you enter one), only after a second factor from the last 10 minutes on a server, and it is signed with the same key as the main download. It runs inside the same server process, so this is separation by design and by review, not a sandbox. Preview first.</p></div>
      <div class="item"><h3>What it can see is up to you</h3><p>The OPA service user and the Okta admin behind the token limit what the tool can read. Use a dedicated Okta admin account with the Read-only Administrator role for the token. OPA has no read-only role today, so the service user holds a role that can write. The tool never uses it to write. Treat its key as a write credential: limit who can reach the tool's computer or server, and rotate the key if it is exposed. Each screen says what it could not read.</p></div>
    </div>
    <p class="small dim mt-28 measure-wide">OPA has no read-only role, and the project has not documented a minimum OPA role. Reports were tested with an OPA service user in a group holding <code>pam_admin</code>, which can write; the tool only reads with it, so keep its key in the tool's encrypted store. An Okta API token cannot be limited by itself: it has the permissions of the admin who creates it. The project has not documented a minimum built-in Okta role; Read-only Administrator is the place to start. The Okta Admins report needs a Super Administrator token (a smaller custom role that can read admin roles has not been confirmed). The Access map also reads Okta group rules and the OPA app's group push mappings when the Okta apps, policies and groups capture is on. A Read-only Administrator token cannot read group push, and the smallest role that can has not been tested.</p>
  </div>
</section>

<section class="sec" id="stored" aria-labelledby="s-stored">
  <div class="wrap">
    <div class="sec-head"><h2 id="s-stored">Where credentials and data are stored</h2></div>
    <div class="table-wrap"><table class="table-stack">
      <thead><tr><th scope="col">What</th><th scope="col">Where it is kept</th><th scope="col">What to know</th></tr></thead>
      <tbody>
        <tr><th scope="row">OPA key secret and Okta API token</th><td data-l="Where">The operating system's encrypted credential store: Windows Credential Locker, macOS Keychain or the Linux Secret Service. On a server, the application's own keyring.</td><td data-l="Know">Never written to disk in plain text. Server backups hold them too, encrypted: anyone with a backup key can read them. This protects secrets at rest only: on an unlocked computer, any process running as you can read what your keychain holds.</td></tr>
        <tr><th scope="row">The archive</th><td data-l="Where">A local database in the data folder, on your computer or server.</td><td data-l="Know">Not encrypted by the tool. It holds names, email addresses and activity. Keep it on an encrypted disk. On a server, backups the server makes itself are encrypted to the backup keys you add.</td></tr>
        <tr><th scope="row">The audit log</th><td data-l="Where">A plain file in the data folder.</td><td data-l="Know">Every write action taken in the app. It has no integrity protection of its own; keep it in your backups.</td></tr>
        <tr><th scope="row">Server settings file</th><td data-l="Where">One file readable by its owner only (mode 0600).</td><td data-l="Know">It holds three generated secrets. Protect it and back it up like a password.</td></tr>
      </tbody>
    </table></div>
  </div>
</section>

<section class="sec sec-alt" id="server" aria-labelledby="s-server">
  <div class="wrap">
    <div class="sec-head"><h2 id="s-server">On a server</h2><p>A computer install listens on <code>127.0.0.1</code> only and has no sign-in. A server install adds the following.</p></div>
    <div class="grid3">
      <div class="item"><h3>Okta sign-in in front of everything</h3><p>nginx is the only part the network can reach. It asks the login gate whether the visitor is signed in through Okta before a request reaches the app.</p></div>
      <div class="item"><h3>A second factor for changes</h3><p>Settings changes, upgrades and evidence package builds ask for a fresh MFA approval through Okta's step-up.</p></div>
      <div class="item"><h3>Private by default</h3><p>Each environment is private to the person who created it unless they share it. With the Folder Builder add-on installed, people it is shared with can by default not write to OPA and Okta; administrators can allow it under Shared permissions, and the add-on then writes with the credential entered for writing (an environment that used Folder Builder before 5.62.0 keeps using its reporting credential until a write credential is entered there).</p></div>
      <div class="item"><h3>A log that leaves people out</h3><p>By design the server's own log never holds passwords, tokens, keys, request bodies, cookies, names, email addresses, client IP addresses or archived events. Redaction by pattern can miss a name printed without quotes, and the host's own journal keeps its own copy of warnings.</p></div>
      <div class="item"><h3>Off until you turn it on</h3><p>The update check and alerts are off until an administrator turns them on. A support bundle for a failed upgrade is redacted, and it is never sent automatically.</p></div>
      <div class="item"><h3>The app cannot rewrite itself</h3><p>A small root-run updater stages a signed release, switches versions, health-checks and rolls back. The web application asks it through an inbox.</p></div>
    </div>
    <p class="note measure-wide mt-32"><b>On an older Classic Engine org</b> the step-up may not prompt, so a change or upgrade may go through without a second-factor check. The server install is written for Okta Identity Engine.</p>
  </div>
</section>

<section class="sec" id="releases" aria-labelledby="s-releases">
  <div class="wrap grid2">
    <div>
      <h2 id="s-releases">Signed releases</h2>
      <div class="prose mt-16">
        <p>Every release is a tarball with a signature, and a manifest inside it lists the checksum of every file. The server installer verifies the signature before it unpacks anything, and every upgrade is verified before anything changes.</p>
        <p>The signing key is held in a cloud key service, and no GitHub credential can use it. A second key, held at a different cloud provider, can only sign a revocation: a notice that the main key must no longer be trusted.</p>
        <p>Python packages are installed with <code>pip --require-hashes</code> from the hash-pinned list inside the signed release. They are not checked again against the signed manifest after install; that re-check is planned.</p>
        <p><a href="/install/#verify"><strong>Check a download by hand</strong></a></p>
      </div>
    </div>
    <div class="stack">
      {shot("maintenance", "The maintenance page shown while an upgrade switches versions: it says the service is being upgraded, when it started and which step it is on.", "What people see while an upgrade switches versions. Rendered in the lab.")}
    </div>
  </div>
</section>

<section class="sec sec-alt" id="packages" aria-labelledby="s-packages">
  <div class="wrap">
    <div class="sec-head"><h2 id="s-packages">Evidence packages</h2><p>What a package is, and what it is not.</p></div>
    <dl class="limits">
      <div><dt>It holds personal data and is not encrypted</dt><dd>Names, email addresses, IP addresses, places and what people did. Whoever has the file has the data. There is no redaction: for someone who should see less, build a shorter period.</dd></div>
      <div><dt>It is not signed, and the hashes are unkeyed</dt><dd>Someone who can rewrite the whole package and recompute every hash can produce one that passes the check. The server's build log is the only independent record.</dd></div>
      <div><dt>A build needs permission, and MFA on a server</dt><dd>The environment's owner can always build. Other people need two permissions, and the second is off by default.</dd></div>
      <div><dt>It stays on the server for 15 minutes</dt><dd>A finished package is available only to the person who built it, then the file is deleted. A downloaded package is outside the server's control.</dd></div>
    </dl>
  </div>
</section>

<section class="sec" id="report" aria-labelledby="s-report">
  <div class="wrap grid2">
    <div>
      <h2 id="s-report">Report a vulnerability</h2>
      <div class="prose mt-16">
        <p>Do not open a public issue, and do not use the feedback form on this site. Report it privately through GitHub Security Advisories for the repository.</p>
        <p>A genuine effort will be made to acknowledge a report promptly and fix a confirmed issue, but there is no promised response time.</p>
      </div>
      <div class="btn-row mt-22"><a class="btn btn-primary" href="{ADVISORY}">Open a private advisory on GitHub</a><a class="btn btn-ghost" href="{REPO}/blob/main/SECURITY.md">Read the security policy</a></div>
    </div>
    <div class="callout error">{I_ERR}<div><h3>Never put a secret in a report</h3><p>No token, key or customer data. If a failed upgrade is part of the report, attach the redacted support bundle the updater builds, not raw logs or files from the server, and read the bundle before you attach it.</p></div></div>
  </div>
</section>
"""

# ───────────────────────────────────────────────────────────────── Feedback

def err(id_):
    return f'<p class="err" id="{id_}" hidden>{I_ERR}<span></span></p>'


FEEDBACK_HEAD = """
<section class="page-head">
  <div class="wrap">
    <h1>Send feedback</h1>
    <p class="lede">Tell the maintainer what broke, what is missing, or what worked. This is not a support desk, and there is no promised response time.</p>
  </div>
</section>
"""

FEEDBACK_ASIDE_SECURITY = f"""<h2>Found a security problem?</h2>
        <p>{"Do not send it through this form or a public issue." if FEEDBACK_LIVE else "Do not put it in a public issue."} Report it privately so it can be fixed before it is public.</p>
        <p class="mt-12"><a href="{ADVISORY}"><strong>Open a private advisory on GitHub</strong></a></p>"""

PUBLIC_ISSUE_CARE = f"""<div class="callout warn mt-28">{I_WARN}<div>
          <h2>Issues are public. Leave out secrets and customer data</h2>
          <p>Describe the problem in your own words, and leave out all of these.</p>
          <ul><li>API tokens, keys and passwords</li><li>Tenant, org and team names, and host names</li><li>Names, email addresses or other data about your users</li><li>Log lines, System Log events and report rows</li></ul>
        </div></div>"""

# What the site shows until the form is switched on (site.json: feedback_live). No form, no script, no request to the endpoint.
feedback_closed = FEEDBACK_HEAD + f"""
<section class="sec">
  <div class="wrap">
    <div class="form-grid">
      <div>
        <div class="callout closed">{I_ERR}<div>
          <h2>Feedback form opens soon</h2>
          <p>The form for this page is not switched on yet. Meanwhile, open an issue on GitHub for a bug, an idea or a question.</p>
        </div></div>
        <div class="btn-row mt-22"><a class="btn btn-primary" href="{ISSUES}">Open an issue on GitHub</a></div>
        {PUBLIC_ISSUE_CARE}
      </div>
      <aside class="aside" aria-label="Security reports">
        {FEEDBACK_ASIDE_SECURITY}
      </aside>
    </div>
  </div>
</section>
"""

# The form itself. Sending needs the script (it fetches a signed time token first), so without JavaScript the page points to GitHub.
feedback_live = FEEDBACK_HEAD + f"""
<section class="sec">
  <div class="wrap">
    <div class="form-grid">
      <div>
        <div class="callout no-js-only">{I_ERR}<div>
          <h2>The form needs JavaScript</h2>
          <p>Without it, <a href="{ISSUES}">open an issue on GitHub</a> for a bug, an idea or a question. Issues are public, so leave out secrets and customer data.</p>
        </div></div>

        <div class="callout closed" id="fb-closed" tabindex="-1" hidden>{I_ERR}<div>
          <h2>The feedback form is not available right now</h2>
          <p>Try again later, or <a href="{ISSUES}">open an issue on GitHub</a>. Issues are public, so leave out secrets and customer data.</p>
        </div></div>

        <div class="callout ok" id="fb-success" tabindex="-1" hidden>{I_OK}<div>
          <h2>Feedback sent</h2>
          <p>Thank you. Your message is stored for the maintainer to read. If you left an email address, a reply may come to it; there is no promised response time.</p>
          <p class="mt-14"><button type="button" class="btn btn-ghost btn-sm" id="fb-again">Send another message</button></p>
        </div></div>

        <div class="callout error mb-20" id="fb-summary" tabindex="-1" hidden>{I_ERR}<div><h2>Not sent yet.</h2><ul></ul></div></div>
        <div class="callout error mb-20" id="fb-failed" tabindex="-1" hidden>{I_ERR}<div><h2>The feedback could not be sent</h2>
          <p data-why="send">The message did not go through. It is still in the form below. Try again in a few minutes, or <a href="{ISSUES}">open an issue on GitHub</a>.</p>
          <p data-why="rate" hidden>Too many messages came from your network today, so this one was not stored. It is still in the form below. Try again tomorrow, or <a href="{ISSUES}">open an issue on GitHub</a>.</p>
          <p data-why="secret" hidden>The message was not stored because it looks like it contains a token or a key. Remove it, then send again.</p>
        </div></div>

        <div class="js-only" id="fb-live">
        <div class="callout warn mb-28" id="fb-intro">{I_WARN}<div>
          <h2>Do not paste secrets or customer data</h2>
          <p>Leave out all of these. Describe the problem in your own words instead.</p>
          <ul><li>API tokens, keys and passwords</li><li>Tenant, org and team names, and host names</li><li>Names, email addresses or other data about your users</li><li>Log lines, System Log events and report rows</li></ul>
        </div></div>

        <form class="form" id="fb-form" method="post" action="/api/feedback.php" novalidate>
          <fieldset class="field">
            <legend>What kind of feedback is it?</legend>
            <div class="choices">
              <label class="choice"><input type="radio" name="type" value="bug" id="fb-type-bug" required aria-describedby="fb-type-err"><span>Bug<small>Something is wrong</small></span></label>
              <label class="choice"><input type="radio" name="type" value="idea" id="fb-type-idea"><span>Idea<small>Something is missing</small></span></label>
              <label class="choice"><input type="radio" name="type" value="question" id="fb-type-question"><span>Question<small>Something is unclear</small></span></label>
              <label class="choice"><input type="radio" name="type" value="praise" id="fb-type-praise"><span>Praise<small>Something worked</small></span></label>
            </div>
            {err("fb-type-err")}
          </fieldset>

          <div class="field">
            <label for="fb-message">Your message <span class="opt">(required)</span></label>
            <p class="hint" id="fb-message-hint">What you did, what you expected and what happened. No secrets, names or log lines.</p>
            <textarea id="fb-message" name="message" required aria-describedby="fb-message-hint fb-message-err fb-count"></textarea>
            <div class="under"><span id="fb-count">0 of 4,000 characters</span></div>
            {err("fb-message-err")}
          </div>

          <div class="field">
            <label for="fb-email">Email address for a reply <span class="opt">(optional)</span></label>
            <p class="hint" id="fb-email-hint">Leave this empty to send the message without one. It is used only to answer this message. Example: name@example.com</p>
            <input type="email" id="fb-email" name="email" autocomplete="email" inputmode="email" maxlength="254" aria-describedby="fb-email-hint fb-email-err">
            {err("fb-email-err")}
          </div>

          <div class="field">
            <label for="fb-version">OCW version <span class="opt">(optional)</span></label>
            <p class="hint" id="fb-version-hint">For example {VERSION}. It is at the bottom of the sidebar and under Settings, About.</p>
            <input class="w-short" type="text" id="fb-version" name="version" autocomplete="off" maxlength="20" aria-describedby="fb-version-hint fb-version-err">
            {err("fb-version-err")}
          </div>

          <div class="hp" aria-hidden="true">
            <label for="fb-website">Leave this field empty</label>
            <input type="text" id="fb-website" name="website" tabindex="-1" autocomplete="off">
          </div>

          <div class="field">
            <div class="check">
              <input type="checkbox" id="fb-consent" name="consent" required aria-describedby="fb-consent-err">
              <label for="fb-consent">I agree that this message, and my email address if I gave one, is stored so the maintainer can read it and reply.</label>
            </div>
            {err("fb-consent-err")}
          </div>

          <div class="form-foot">
            <button type="submit" class="btn btn-primary" id="fb-send">Send feedback</button>
            <span class="fine">Nothing is sent until you choose Send feedback.</span>
          </div>
        </form>
        </div>
      </div>

      <aside class="aside" aria-label="Other ways to reach the project, and what happens to a message">
        {FEEDBACK_ASIDE_SECURITY}
        <hr>
        <h2>Want a public thread?</h2>
        <p>Bugs and ideas can also go to the project's issue tracker, where other people can see and add to them.</p>
        <p class="mt-12"><a href="{ISSUES}"><strong>Issues on GitHub</strong></a></p>
        <hr>
        <h2>What happens to a message</h2>
        <ul><li>It is stored on this site's server for the maintainer to read. It is not shown on this site.</li><li>An email address, if you give one, is used to answer this message and for nothing else.</li><li>To limit spam, the server counts messages against a scrambled form of your network address for one day. It does not store the address itself.</li><li>{html.escape(FEEDBACK_RETENTION)}</li></ul>
      </aside>
    </div>
  </div>
</section>
"""

# ───────────────────────────────────────────────────────────────── Not found

not_found = """
<section class="page-head">
  <div class="wrap">
    <h1>Page not found</h1>
    <p class="lede">There is no page at this address. The link may be old or mistyped. These are the pages of this site.</p>
    <ul class="toc" aria-label="Pages of this site">
      <li><a href="/">Home</a></li><li><a href="/features/">Features</a></li><li><a href="/install/">Install</a></li><li><a href="/security/">Security</a></li><li><a href="/feedback/">Feedback</a></li>
    </ul>
  </div>
</section>
"""

HOME_TITLE = "OPA Compliance Wizard: audit evidence and compliance reporting for Okta Privileged Access"
HOME_DESC = ("Keep Okta and Okta Privileged Access activity past Okta's 90 days, with reports under proposed SOC 2, ISO/IEC 27001 and SOX ITGC groupings "
             "and an evidence package your auditor can check. Open source.")

# (output file, public path, title, meta description, body, extra scripts, noindex)
PAGES = [
    ("index.html", "/", HOME_TITLE, HOME_DESC, home_a, (), False),
    ("features/index.html", "/features/", "Features: OPA Compliance Wizard", "What each page of OPA Compliance Wizard does: the archive, compliance reports, the evidence package, the Overview, access views and server operations.", features, (), False),
    ("install/index.html", "/install/", "Install: OPA Compliance Wizard", "Install OPA Compliance Wizard on your computer or on a server, check a download against the release signing key, and upgrade.", install, (), False),
    *[(f"install/{g.slug}/index.html", g.path, f"{g.name}: OPA Compliance Wizard", g.desc,
       guide_body(g, GUIDES[i - 1] if i else None, GUIDES[i + 1] if i + 1 < len(GUIDES) else None), (), False) for i, g in enumerate(GUIDES)],
    ("install/supported-platforms/index.html", "/install/supported-platforms/", "Supported platforms: OPA Compliance Wizard", "Which operating systems and Python versions OPA Compliance Wizard supports, until when, and what happens at a cutoff.", supported_platforms(), (), False),
    ("security/index.html", "/security/", "Security: OPA Compliance Wizard", "What OPA Compliance Wizard reads and writes, where credentials and data are stored, how releases are signed and how to report a vulnerability.", security, (), False),
    ("feedback/index.html", "/feedback/", "Send feedback: OPA Compliance Wizard", "Send a bug, an idea, a question or praise to the maintainer of OPA Compliance Wizard.",
     feedback_live if FEEDBACK_LIVE else feedback_closed, ("feedback.js",) if FEEDBACK_LIVE else (), False),
    ("404.html", "", "Page not found: OPA Compliance Wizard", "There is no page at this address.", not_found, (), True),
]
