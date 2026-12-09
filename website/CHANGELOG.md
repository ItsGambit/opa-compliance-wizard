# Website changelog

Changes to the project website (the `website/` folder). The application's own changes are in the repository's main `CHANGELOG.md`.
Versions are 0.MINOR.PATCH until the site's official launch.

## 0.1.0 (2026-12-08)

First build of the public website for OPA Compliance Wizard.

### Added

- Five pages: Home, Features, Install, Security and Send feedback, plus a "Page not found" page.
- A Download button for the current release on Home and Install. The version, date, file name and commands all come from one file
  (`release.json`), so a new release is a one-file change.
- The release signing public key line and its key id on the Install page. The build reads both from `docs/verifying-releases.md`,
  so the site cannot show a different key from the docs.
- Four themes: System, Light, Dark and Bold. A first visit is Light. The choice is remembered in the browser and applied before the
  page is drawn. Without JavaScript the site is Light.
- Product screenshots from a lab with synthetic data, in every theme. A phone gets a phone-sized picture, and only the pictures of
  the theme in use are downloaded.
- Copy buttons on every command, with "Copied" announced to screen readers.
- `robots.txt`, `sitemap.xml`, `security.txt`, a link-preview image, and a title, description and canonical address for every page.
- A feedback form and its server endpoint, built but switched off (see Known limitations).
- A build script (Python 3, standard library only), tests, and a deploy script with a dry run and live checks.

- A privacy line in the footer of every page: no cookies, no trackers, no analytics; the theme choice stays in the browser.
- Deploy tooling: assets are uploaded before pages and the previous release's assets are kept, so a page never loses its
  stylesheet mid-deploy; a limit on deletions; a preview of the first upload; a take-down command that restores the host's
  default page; live checks that compare the served pages with the build byte for byte and request every asset.
- A runbook in the README: what each failed live check means, how to roll back, how to take the site down.

### Security and privacy

- A strict Content-Security-Policy: scripts, styles, images and fonts only from the site itself; no inline script or style; no
  requests to any other host; no framing. The font is bundled.
- HTTPS only, with HSTS for one year (no preload), `nosniff`, no referrer sent, browser features switched off.
- No cookies, no analytics, no tracking, no third-party content.
- The feedback endpoint answers 503 without reading the request while it is switched off. When on, it accepts only same-origin
  JSON posts, caps their size, checks every field, refuses text that looks like a token or key, uses a hidden trap field and a signed
  time token, and limits messages per sender per day using a keyed hash that changes daily. It never stores a network address.
  Messages are stored outside the web root. Error logs hold fixed words only, never message text.
- Stored feedback is deleted after a set number of days (default 90): before every write, at most once a day when the form is
  opened, and by a command the maintainer can run. No scheduler is needed.
- PHP is told not to parse posted forms for the endpoint files, so a request to the switched-off endpoint is not processed.
- `security.txt` expires about 180 days after each build, and every deploy renews it.
- Dotfiles, the deploy pointer file and source-like files are refused by the web server.

### Known limitations

- The feedback form is not open. The page says so and points to GitHub issues, and to a private security advisory for security
  reports. Before it opens, the maintainer must write the retention sentence in `site.json` to match the server's setting.
- Messages, when the form opens, are stored on the server only. Passing them on (for example to a mailbox) is not built.
- The guides themselves stay on GitHub; the site links to them.
- The site has not been deployed yet: the host's handling of the `.htaccess` rules is proven only by the live checks of the first
  deploy. Locally the rules are tested against Apache 2.4.
- The site has not been checked with a real screen reader by a person. Automated checks cover structure, contrast, focus and
  keyboard use.
