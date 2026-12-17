# The project website

Source of the public site for OPA Compliance Wizard, served at <https://ocw.ruchir.pw>. Static HTML, one stylesheet, three small
scripts, one bundled font, and two small PHP files for a feedback form that is switched off for now, and a preview gate (a coming-soon page with a password) that is on until the owner opens the site.

```
website/
  release.json            the ONE place the current release is named (version, tag, file name, publish time), and docs_ref:
                          the git ref the install guides are read from
  site.json               site address, repository address, and the feedback form's two switches
  build/                  the build (Python 3, standard library only)
    build.py              renders the pages, hashes the assets, writes dist/, and refuses to finish if a page breaks a rule
    pages.py              every word a visitor reads, except the install guides
    guides.py             the install guides: which docs/*.md become which page, their links, their pictures
    markdown.py           the Markdown renderer for the guides: a fixed subset, and a refusal of everything else
    config.py             loads release.json and site.json; reads the signing key from docs/verifying-releases.md at docs_ref
    assets.py             content-hashed file names
    contrast.py           WCAG contrast of every color pair in every theme
    set_release.py        writes release.json from a GitHub release
    prep_images.py        one-time image preparation (needs Pillow; not part of the build)
  assets/                 stylesheet, scripts, font (with its license), product screenshots (WebP, with PNG fallbacks)
  public/                 copied to the web root as is: icons, link-preview image, api/ (the endpoint files, .user.ini). .htaccess is the
                          exception: see "The preview gate"
  bin/                    set-preview-password and preview-gate: the owner's two commands for the coming-soon page
  app/                    the feedback endpoint's PHP code; on the server it lives OUTSIDE the web root
    bin/prune.php         deletes stored feedback past its retention period, by hand
    config.example.php    the settings file, with placeholders
  tests/                  PHP tests, deploy-guard tests, a local Apache setup, and browser checks
  deploy.sh               build, test, upload, then check the live site
  remote/                 the steps that run on the server, each behind guard.sh
  dist/                   the build output: exactly what is uploaded (not committed)
```

## Build

```bash
python3 website/build/build.py
```

The build stops with a list of problems if any page has an inline style or script, links to a host other than this site and the
project's repository, uses a banned word ("audit-ready", "compliant", "certified"), has an em dash, a duplicate id, a dead anchor,
or a color pair under the WCAG AA minimum. The same rules apply to the guides: if a guide trips one, fix the guide.

The list of banned words is shared with the application's tests: the build reads `tests/claims_patterns.py` from the repository root, so the site cannot be built from a copy of `website/` alone.

## The install guides

The pages under `/install/<name>/` are not written in `pages.py`. The build renders them from the repository's own
`docs/*.md` (the list is `GUIDES` in `build/guides.py`), so the site and GitHub cannot drift apart.

- **Which text.** The build reads each file with `git show <docs_ref>:docs/<file>`, never from the working tree. `docs_ref` in
  `release.json` is the release's tag, so the guides describe the release the Download button gives. `set_release.py` sets it.
  To publish a correction to a guide between releases, commit the correction and set `docs_ref` to that commit's full id; the
  build then prints how that commit's `docs/` differs from the tag's, for the reviewer. That commit must be on `main` on GitHub before
  the site is deployed, because links to guides that stay on GitHub name it. `deploy.sh` fetches and refuses to deploy until it is.
- **What the renderer accepts.** Headings to `####`, paragraphs, lists, tables, block quotes, GitHub alerts (`> [!WARNING]`),
  fenced code with a language, inline code, bold, italic and links. Anything else (raw HTML, an image, a fence without a
  language, a `~~~` fence, a `1)` list, a reference link) stops the build with the file and the line. Teach `markdown.py` a new construct only with a test.
- **Fences.** The first word is the language and the rest of the line is the block's label: ```` ```bash On the server ````.
  `bash`, `sh`, `powershell`, `text`, `json` and `ini` get a Copy button. `console` is what a terminal shows: it is drawn as a
  terminal window, as real text, with no Copy button.
- **Pictures and the download button.** A guide places them with a comment that GitHub does not show:
  `<!-- site:shot g-connect -->` (the names, alt texts and captions are `SHOTS` in `guides.py`; the files are in
  `assets/product/`) and `<!-- site:download -->`. The pictures are lab captures with synthetic data, prepared by
  `prep_images.py` like the other product pictures. They are not in `docs/`, so they add nothing to a release file.
- **Links.** A link to another rendered guide becomes a link to its page on the site, and the build checks its anchor. A link
  to any other file of the repository goes to GitHub at `docs_ref`, and the build checks that the file and the heading exist
  there. An address on any other host is shown as text to copy, not as a link, because pages link only to this site and the
  repository.
- **The version.** Where a guide writes `X.Y.Z`, the site shows the version in `release.json`.
- **The quick path on `/install/`** repeats a few commands from the guides. The build fails if one of them is not, word for
  word, in a guide.
- **A preview of uncommitted guide text:** `OCW_DOCS_WORKTREE=1 python3 website/build/build.py --out /path/to/preview` reads
  `docs/` from disk. It refuses to write to `dist/`.

## Test

```bash
website/tests/run.sh                      # PHP tests, deploy guards, the guide renderer, lint, contrast (needs php 8.2 or newer)
```

In a real browser, against a local Apache that uses the site's real `.htaccess` (`tests/serve.sh` removes the preview gate from its copy, so the whole site is served; `OCW_SERVE_GATE=keep` keeps it) (macOS ships Apache; Playwright is needed):

```bash
cp -R website/dist /tmp/ocw-web
website/tests/serve.sh start /tmp/ocw-web
node website/tests/browser/check.mjs https://127.0.0.1:8443      # set PLAYWRIGHT_DIR if Playwright is installed elsewhere
website/tests/serve.sh stop
```

The browser checks load every page at 320, 390, 768 and 1440 px in every theme and fail on any policy violation, request to
another host, sideways scrolling or image of another theme being fetched. They also check links, the 404 page, the theme default
and its persistence, the page without JavaScript, every copy button, keyboard focus, and the guides: the contents list, that
commands have a Copy button and terminal output has none, and that wide code and tables scroll inside themselves at 320 px.

## The preview gate (coming-soon page with a password)

While `PREVIEW_GATE=on` in `deploy.conf`, every visitor without the preview cookie sees one page, "Coming soon.", with a small
"Preview access" box. Everything else (pages, guides, screenshots, the sitemap, the feedback endpoints, even a 404) answers with a
redirect to `/`. What stays public: `/.well-known/` (security.txt), the icons, the coming-soon page's own stylesheet, script and font,
`robots.txt` (which says `Disallow: /` while gated) and the login endpoint. Every response carries `X-Robots-Tag: noindex, nofollow` and
`Cache-Control: private, no-store` and `Vary: Cookie` (pages, images and scripts alike; only the three endpoint files keep their own `no-store`). The owner types the password; the browser then holds a 30-day cookie and sees the site exactly as
it is. This sets a cookie for the owner only: visitors never get one.

**Set or change the password (the owner runs this, in a terminal, never an assistant):**

```bash
website/bin/set-preview-password
```

It asks twice, with nothing shown (at least 14 and at most 72 characters; a password manager's generated one is best), hashes the
password on this machine, and sends only the hash (inside the text sent over ssh, not in a command line) to the server's
`<APP_DIR>/config/`. The server makes a new random cookie value, so **a new password signs everyone out**. Run it once before the
first gated deploy; `deploy.sh` stops if the gate is on and no password is set.

**Open the site later (one command):**

```bash
website/bin/preview-gate off      # opens the site now, and writes PREVIEW_GATE=off to deploy.conf so deploys keep it open
website/bin/preview-gate on       # closes it again (needs a password to be set)
website/bin/preview-gate status
```

The same effect from a deploy: set `PREVIEW_GATE=off` in `deploy.conf` and run `website/deploy.sh`. After opening, check
`https://ocw.ruchir.pw/` in a private window. The coming-soon page and the password stay on the server, unused, and are cheap to turn on again.

How it works, and why the secret is not in git:

- `.htaccess` cannot check a signature, so the cookie is a long random value (256 bits) and `.htaccess` compares the cookie with it.
  That value lives only on the server, in `<APP_DIR>/config/preview-token` (mode 600) next to `preview.php` (the password hash).
- `public/.htaccess` in git holds the gate as a template: the cookie conditions contain `PREVIEW_TOKEN_NONE(?!)`, a pattern that never
  matches, so the template as it stands lets nobody in. `deploy.sh` does **not** upload `.htaccess` to the web root. It uploads it to
  `<APP_DIR>/htaccess.template`, then a server step (`remote/preview-apply.sh`, the function `ocw_preview_render` in
  `remote/guard.sh`) writes the web root's `.htaccess` from it: the token in place of the placeholder, or the two gate blocks removed.
  The rendered file is written to a private temp file and renamed into place, and the gate is in place before the new pages go live.
- The login (`api/preview-login.php`, `app/src/Preview.php`) accepts a POST from the page itself only (`Sec-Fetch-Site: same-origin`,
  or the site's own `Origin`), checks the password with `password_verify`, and allows 10 tries a day per visitor (the same daily
  keyed-hash counter as the feedback form, no address stored). It answers every failure with the same redirect (`/#preview-denied`).
  The messages on the page are shown by the browser from that `#` address, so they work without JavaScript.
- Live checks while gated: `/` is the coming-soon page, the real pages, the sitemap and the endpoints answer 302 without the cookie, a
  wrong or placeholder cookie opens nothing, security.txt and robots.txt behave, and then every normal check runs again with the
  real cookie (the deploy reads it over ssh and sends it to the site only). While open: no `X-Robots-Tag`.
- Tests: `tests/preview_test.php` (the login), `tests/setter_test.sh` (the password is in no command line or file), the gate steps in
  `tests/remote_guard_test.sh`, and `tests/gate_test.sh`, which runs the real `.htaccess` in the local Apache.
- Rolling back: roll back only to 0.5.0 or later. A 0.4.x tag's own `deploy.sh` uploads an `.htaccess` with no gate (the site opens), and
  its `--delete-after` removes `soon.html` and `robots-preview.txt`, so a gate switched on afterwards would redirect in a loop. To get
  older pages, check out the old tag's files but run the 0.5 `deploy.sh` and `build/`.
- Recovery when the daily allowance of 1000 tries is used up (the password box says "Too many attempts today"): the owner's existing
  cookie keeps working; to clear the counters at once, `ssh <host> 'rm -f <APP_DIR>/data/preview-rate/rate-*.json'`.
- Accepted risk: the cookie value sits in the web root's `.htaccess` (mode 644, which the web server needs to read it). It is refused over
  HTTP, but anyone with file access to the hosting account (file manager, backups, host support) can read it. Changing the password replaces it.
- Check once on the host that `REMOTE_ADDR` is the visitor's own address (as for the feedback form) and that no host CDN or cache is on for
  this site; the headers above only help against caches that obey them.
- Known limits: a visitor's 10 tries a day are counted per network address (the host's `REMOTE_ADDR`); anyone who can exhaust
  the daily allowance for everyone (1000 tries) only locks the password box until the next UTC day, not the site's owner's cookie. The cookie is
  not bound to a device: whoever copies it from the owner's browser is in until the password is changed. 

## Update the site for a new release

```bash
git fetch --tags
python3 website/build/set_release.py v5.61.0     # writes release.json from the GitHub release (needs gh); docs_ref becomes the tag
git commit -am "Website: point to 5.61.0"
website/deploy.sh --dry-run
website/deploy.sh
```

The Download button, the release date, the file name, the commands and the guides all follow `release.json`. A guide that
uses something the renderer does not know stops the build: read the message, and fix the guide or the renderer. The link-preview image
(`public/og.png`) is a picture of the Home hero without the version number, so it needs a new render only when the headline or
the hero changes: `node website/tests/browser/og.mjs https://127.0.0.1:8443 website/public/og.png` against the local server.

## Deploy

`deploy.sh` needs `website/deploy.conf` (copy `deploy.conf.example`), which names an SSH alias for the hosting account. It refuses
to run with uncommitted changes, builds, runs the tests, uploads, sets permissions, lints the PHP on the server, and then checks
the live site.

```bash
website/deploy.sh --init --dry-run   # first time: checks that the site is fresh and shows what the first upload would do
website/deploy.sh --init             # first time: creates the site's own folder and its marker, then uploads and checks
website/deploy.sh --dry-run          # later: what would change
website/deploy.sh                    # later: upload and check
git tag site-YYYYMMDD-HHMM           # after a deploy whose checks all passed, so there is something to roll back to
```

Before the first deploy, in the host's panel: create the site, wait for its certificate, set its PHP to 8.2 or 8.3 (not older
than 8.1), and switch OFF the panel's own "force HTTPS", security-header and cache or CDN options for this site. The `.htaccess`
does all of that, and a second Content-Security-Policy from the panel fails the checks.

What the script will and will not touch:

- `--init` refuses unless the web root holds only the host's default page (and, if present, the host's `.well-known` folder) and
  the site's own folder does not exist yet. If the host put anything else in the web root, move it away by hand first.
- Without the marker that `--init` writes (`<APP_DIR>/.ocw-site`), a normal run refuses to copy anything.
- Never uploaded or deleted: `<APP_DIR>/config`, `<APP_DIR>/data`, and anything under `.well-known/` in the web root except this
  site's `security.txt`.
- An upload goes in three steps so that no visitor gets a page without its stylesheet: assets first (adding only); then the pages,
  swapped in together, with deletions last; then the assets of releases older than the previous one are removed. One deploy may
  delete at most `MAX_DELETE` files from the web root (default 25). If a deploy wants to delete more, it stops AFTER the new
  pages are live and before the deletions, the permissions, the asset tidy and the live checks. The script says so. Look at what
  it wanted to delete (`website/deploy.sh --dry-run`); if that is right, raise `MAX_DELETE` in `deploy.conf` for one run and
  deploy again, which finishes the job and runs the checks. If it is not right, roll back.
- Every step that runs on the server is a file in `remote/`, sent behind `remote/guard.sh`. The guard checks the two paths again
  on the server (the web root must be exactly `domains/<site>/public_html`, the site folder one plain name, neither a link, neither
  inside the other, the marker present) before anything is written or deleted. `tests/remote_guard_test.sh` runs every step
  against a fake home folder with empty and hostile values and proves nothing changes.

The live checks compare every page, `robots.txt`, `sitemap.xml`, `security.txt`, the 404 page and the stylesheet with the files in
`dist/` byte for byte, request every asset any page names (status, type, one-year cache), and check the headers, the https
redirect, that source-like paths are refused, that no cookie is set, the download link, and the feedback endpoint.

### When the live checks fail

The upload is already live when the checks run. Read the FAIL lines, then:

| What failed | What it means | What to do |
|---|---|---|
| A page "is not the bytes of dist" | A cache or proxy in front of the site is serving an old or rewritten page | Switch off the panel's cache or CDN for the site, wait five minutes, run `website/deploy.sh` again |
| Content-Security-Policy missing, different or sent twice | The host ignores the header rules, or the panel adds its own | Switch off the panel's header and HTTPS options; if the policy is missing altogether, **roll back or take down** (the pages rely on it) |
| A page, an asset or the 404 page is not 200/404 as expected | Incomplete upload, or the host refuses a rule in `.htaccess` (often a 500 on every address) | Run the deploy again once; if it repeats, **roll back**; if every address is 500, **take down** |
| A refused path answers 200 | A file that must stay private is being served | **Take down**, then fix the rule |
| The endpoint is not 503 while it should be off, or Cache-Control is not a single `no-store` | The settings file exists, or a header rule differs on this host | Check `<APP_DIR>/config`; the site itself is fine, fix and deploy again |
| http does not redirect to https, HSTS, other headers | The host handles that rule differently | The site works; fix the rule and deploy again |
| A page sets a cookie | The host's cache or CDN adds one; the footer promises none | Switch that option off in the panel and deploy again |
| The download link | GitHub is unreachable, or `release.json` names a release that is not published | Check the release; fix `release.json` and deploy again |

### Roll back

Every good deploy is tagged (see above). To go back to one, deploy that tag from a clean, separate checkout, so the branch you
are working on is not disturbed:

```bash
git worktree add /tmp/ocw-site-rollback site-YYYYMMDD-HHMM
cp website/deploy.conf /tmp/ocw-site-rollback/website/
/tmp/ocw-site-rollback/website/deploy.sh
git worktree remove --force /tmp/ocw-site-rollback
```

The previous release's assets are still on the server, so pages already open keep working during the switch.

### Take the site down

```bash
website/deploy.sh --take-down
```

It asks you to type the site's name, then removes every file of the site from the web root and puts back the host's default page
that `--init` saved. The site's own folder (settings, stored feedback, marker) is kept, and so are the host's entries under
`.well-known/`. A normal `website/deploy.sh` brings the site back. Browsers that visited the site remember "https only" for a year
(HSTS), so keep the certificate valid while the name exists.

Notes for this host:

- The host runs LiteSpeed, which reads `.htaccess` as Apache does. The file is tested locally against Apache 2.4; the live checks
  after each deploy are what prove the host honors it.
- `favicon.svg` is served with its own, narrower policy that allows its inline style block (it adapts to a dark tab bar).
  Nothing else on the site is allowed inline style.
- `api/.user.ini` tells PHP not to parse posted forms for the two endpoint files. If the host's PHP does not read `.user.ini`
  files, nothing breaks: the endpoint still never opens the body while the form is off, but PHP may have buffered it first.
- Set `REMOTE_PHP` in `deploy.conf` to the PHP command that matches the version the site runs, so the lint after upload uses it.

## The feedback form

The form is off in two places, and both must change to open it:

1. **The page** (`site.json`). `"feedback_live": false` builds a page that says the form opens soon and points to GitHub. To build
   the real form, set it to `true` and write one sentence in `"feedback_retention"` saying how long messages are kept; the build
   refuses `true` with an empty sentence.
2. **The server** (`<APP_DIR>/config/feedback.php`, never in the repository). While the file is absent the two endpoints answer
   503 and the code never opens the request body. To switch them on, copy `app/config.example.php` there, generate the two secrets with the
   command inside it, set `origin` to the site address and `enabled` to `true`, and set the file's mode to 600. Then set
   `FEEDBACK_EXPECT=enabled` in `deploy.conf` so the live checks expect it.

To see and test the form before it opens, build a preview from a copy of `site.json` with both values set, into another folder
(`OCW_SITE_JSON=/path/to/copy.json python3 website/build/build.py --out /path/to/preview`), serve it with
`tests/serve.sh start <preview> <app-dir>` and run `node website/tests/browser/feedback.mjs https://127.0.0.1:8443 <app-dir>`.

Any mistake in the settings file (weak or placeholder secret, a data folder inside the web root, a wrong origin) leaves the form
off, and one fixed word about it goes to the PHP error log.

What the endpoint does with a message: `POST` only; same origin only; JSON only; at most 32 KB; type is one of bug, idea, question,
praise; message of 1 to 4,000 characters; optional reply address and version, both checked; consent required; a hidden trap field;
a signed time token (at least 3 seconds, at most 1 hour old); a per-sender daily limit keyed by a salted hash that changes every
day (the address itself is never stored); text that looks like a token or key is refused. Accepted messages are appended, under a
lock, to `<APP_DIR>/data/feedback-YYYY-MM.jsonl`, up to a total size cap. Errors are fixed words; nothing typed is echoed or logged.

Retention: a message is deleted once it is older than `retention_days` (default 90). That happens before every write, at most
once a day when someone opens the form, and whenever you run `php <APP_DIR>/app/bin/prune.php <APP_DIR> <web-root>` on the server.
No scheduler is needed. The sentence in `feedback_retention` must state the same number of days; with nobody opening the form, a
message can outlive the period until the next visit or the next run of that command, so say "about" or run the command.

Limits to know: a time token can be used more than once within its hour, so the daily limits are what bound a sender, and a
sender with many addresses can use up the day's allowance for everyone (the form then refuses messages until the next day).
Neither can write outside the data folder or past its size cap.

Stored messages stay on the server. Passing them on is a `Deliverer` (`app/src/Deliverer.php`); the default does nothing. If a
proxy or CDN is ever put in front of the site, set `client_ip_header` in the settings file, or every visitor shares one daily limit.

## Rules for the text

Every claim follows the README, `SECURITY.md` and `docs/`. State limits as plainly as features. US spelling, no em dashes. Never
"audit-ready", "compliant" or "certified". Screenshots come only from a lab with synthetic data. No names of people, no real
tenant, org or host names, no addresses, no tokens.
