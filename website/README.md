# The project website

Source of the public site for OPA Compliance Wizard, served at <https://ocw.ruchir.pw>. Static HTML, one stylesheet, three small
scripts, one bundled font, and two small PHP files for a feedback form that is switched off for now.

```
website/
  release.json            the ONE place the current release is named (version, tag, file name, publish time)
  site.json               site address, repository address, and the feedback form's two switches
  build/                  the build (Python 3, standard library only)
    build.py              renders the pages, hashes the assets, writes dist/, and refuses to finish if a page breaks a rule
    pages.py              every word a visitor reads
    config.py             loads release.json and site.json; reads the signing key from docs/verifying-releases.md
    assets.py             content-hashed file names
    contrast.py           WCAG contrast of every color pair in every theme
    set_release.py        writes release.json from a GitHub release
    prep_images.py        one-time image preparation (needs Pillow; not part of the build)
  assets/                 stylesheet, scripts, font (with its license), product screenshots (WebP, with PNG fallbacks)
  public/                 copied to the web root as is: .htaccess, icons, link-preview image, api/ (the two endpoint files)
  app/                    the feedback endpoint's PHP code; on the server it lives OUTSIDE the web root
    config.example.php    the settings file, with placeholders
  tests/                  PHP tests, deploy-guard tests, a local Apache setup, and browser checks
  deploy.sh               build, test, upload, then check the live site
  dist/                   the build output: exactly what is uploaded (not committed)
```

## Build

```bash
python3 website/build/build.py
```

The build stops with a list of problems if any page has an inline style or script, links to a host other than this site and the
project's repository, uses a banned word ("audit-ready", "compliant", "certified"), has an em dash, a duplicate id, a dead anchor,
or a color pair under the WCAG AA minimum.

## Test

```bash
website/tests/run.sh                      # PHP tests, deploy guards, lint, contrast (needs php 8.2 or newer)
```

In a real browser, against a local Apache that uses the site's real `.htaccess` (macOS ships Apache; Playwright is needed):

```bash
cp -R website/dist /tmp/ocw-web
website/tests/serve.sh start /tmp/ocw-web
node website/tests/browser/check.mjs https://127.0.0.1:8443      # set PLAYWRIGHT_DIR if Playwright is installed elsewhere
website/tests/serve.sh stop
```

The browser checks load every page at 320, 390, 768 and 1440 px in every theme and fail on any policy violation, request to
another host, sideways scrolling or image of another theme being fetched. They also check links, the 404 page, the theme default
and its persistence, the page without JavaScript, every copy button, and keyboard focus.

## Update the site for a new release

```bash
python3 website/build/set_release.py v5.61.0     # writes release.json from the GitHub release (needs gh)
git commit -am "Website: point to 5.61.0"
website/deploy.sh --dry-run
website/deploy.sh
```

The Download button, the release date, the file name and the commands all follow `release.json`. The link-preview image
(`public/og.png`) is a picture of the Home hero and shows the version on the button: render it again with
`node website/tests/browser/og.mjs https://127.0.0.1:8443 website/public/og.png` against the local server, then commit it. Two things do not, and need a
person: warnings about specific old versions on the Install page (`pages.py`, "Upgrade"), and new screenshots if the app changed.
If the signing key ever changes, change `docs/verifying-releases.md`; the site reads the key from there.

## Deploy

`deploy.sh` needs `website/deploy.conf` (copy `deploy.conf.example`), which names an SSH alias for the hosting account. It refuses to run with
uncommitted changes, builds, runs the tests, uploads `dist/` to the site's web root with `rsync --delete`, uploads `app/` to the
site's own folder outside the web root, sets permissions, lints the PHP with the server's PHP, and then checks the live site.

```bash
website/deploy.sh --init       # once, on a brand-new site: refuses unless the web root holds only the host's default.php
website/deploy.sh --dry-run    # what would change
website/deploy.sh              # upload and check
```

Without the marker file that `--init` writes (`<APP_DIR>/.ocw-site`), a normal run refuses to copy anything. The script never
uploads or deletes `<APP_DIR>/config`, `<APP_DIR>/data`, or `.well-known/acme-challenge` in the web root.

Notes for this host:

- The host runs LiteSpeed, which reads `.htaccess` as Apache does. The file is tested locally against Apache 2.4; the live checks
  after each deploy are what prove the host honors it.
- The host's panel can add its own headers (for example when "Force HTTPS" is switched on there). The live check fails if the
  Content-Security-Policy is missing, different, or sent twice.
- `favicon.svg` is served with its own, narrower policy that allows its inline style block (it adapts to a dark tab bar).
  Nothing else on the site is allowed inline style.

## The feedback form

The form is off in two places, and both must change to open it:

1. **The page** (`site.json`). `"feedback_live": false` builds a page that says the form opens soon and points to GitHub. To build
   the real form, set it to `true` and write one sentence in `"feedback_retention"` saying how long messages are kept; the build
   refuses `true` with an empty sentence.
2. **The server** (`<APP_DIR>/config/feedback.php`, never in the repository). While the file is absent the two endpoints answer
   503 without reading the request. To switch them on, copy `app/config.example.php` there, generate the two secrets with the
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

Limits to know: a time token can be used more than once within its hour, so the daily limits are what bound a sender, and a
sender with many addresses can use up the day's allowance for everyone (the form then refuses messages until the next day).
Neither can write outside the data folder or past its size cap.

Stored messages stay on the server. Passing them on is a `Deliverer` (`app/src/Deliverer.php`); the default does nothing. If a
proxy or CDN is ever put in front of the site, set `client_ip_header` in the settings file, or every visitor shares one daily limit.

## Rules for the text

Every claim follows the README, `SECURITY.md` and `docs/`. State limits as plainly as features. US spelling, no em dashes. Never
"audit-ready", "compliant" or "certified". Screenshots come only from a lab with synthetic data. No names of people, no real
tenant, org or host names, no addresses, no tokens.
