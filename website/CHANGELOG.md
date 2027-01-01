# Website changelog

Changes to the project website (the `website/` folder). The application's own changes are in the repository's main `CHANGELOG.md`.
Versions are 0.MINOR.PATCH until the site's official launch.

## 0.12.0 (2027-01-01)

### Changed

- The Download button and the install and upgrade guides now give release 5.72.0 (the guides are read from its tag).
- The security page's table of where credentials are stored now says that server backups hold the OPA key secret and Okta token too, encrypted, and that anyone with a backup key can read them.

## 0.11.0 (2026-12-17)

### Changed

- The Download button and the install and upgrade guides now give release 5.71.0 (the guides are read from its tag).
- The home and features pages say reports are grouped under proposed SOC 2, ISO/IEC 27001:2022 and SOX ITGC mappings (ISO and SOX were "planned"), each marked as not reviewed by an auditor. The footer's non-affiliation line now also names ISO, IEC, the AICPA, the SEC, the PCAOB and COSO. The site's banned-claim check uses the same word list as the app.

## 0.10.0 (2026-12-16)

### Changed

- The Download button and the install and upgrade guides now give release 5.70.0 (the guides are read from its tag).

## 0.9.0 (2026-12-16)

### Changed

- The Download button and the install and upgrade guides now give release 5.69.0 (the guides are read from its tag).
- The home and download pages ask for Python 3.10 or newer (was 3.9.2). The supported-platforms table says Python 3.9 is no longer supported since 5.69.0, and that Debian 11 cannot run 5.68.0 or later because its SQLite is too old.

## 0.8.2 (2026-12-13)

### Changed

- The Download button and the install and upgrade guides now give release 5.68.0 (the guides are read from its tag).

## 0.8.1 (2026-12-12)

### Changed

- The Download button and the install and upgrade guides now give release 5.67.0 (the guides are read from its tag).

## 0.8.0 (2026-12-11)

### Added

- A **Change history** section on the Features page, between the Overview and Access and admins, with a link in the page's own contents list. It describes the feed of changes to Okta policies and apps (what each row says, the filters, the System Log events listed for the window) and one object's page (versions, before and after side by side or inline, the evidence behind each version, the exports), and states the limits: a change made and undone between two reads is not seen, the page does not say which event changed which field, and it needs the Okta apps, policies and groups capture (on by default) and at least two reads to compare.
- Three product pictures of it in all three looks, each with a phone crop and a full-size version for the viewer: the feed, one object side by side (a rule's constraints and factor mode before and after, with the versions, the events and the evidence) and the "What changed" card inline (a rule's status from ACTIVE to INACTIVE). Each has alt text that says what is on screen and a caption that says it is a lab capture with synthetic data.

### Privacy

- The pictures use only made-up data (a policy called "Sign-on policy: Contractors", an example.com person and made-up ids) taken from a lab that makes no outbound calls; no real policy name, id, hash, host or person is in them.

### Known limitations

- In the side by side picture the long field name over the "after" column runs up to the card's right edge. That is how release 5.66.1 draws it; the picture shows the shipped screen.

## 0.7.4 (2026-12-11)

### Changed

- The site points at release 5.66.1: the Download button, the version shown and the guides (read at the `v5.66.1` tag).

## 0.7.3 (2026-12-11)

### Changed

- The site points at release 5.66.0: the Download button, the version shown and the guides (read at the `v5.66.0` tag).

## 0.7.2 (2026-12-11)

### Changed

- The site points at release 5.65.1: the Download button, the version shown and the guides (read at the `v5.65.1` tag).
- "What you need" says Python 3.9.2 or newer (5.65.1 no longer accepts 3.9.0 and 3.9.1).

## 0.7.1 (2026-12-11)

### Changed

- The site points at release 5.65.0: the Download button, the version shown and the guides (read at the `v5.65.0` tag).

## 0.7.0 (2026-12-10)

### Added

- A **Supported platforms** page at `/install/supported-platforms/`: the policy in plain words, a table of Python, Ubuntu and Debian versions with the vendor's own end dates (Debian 11 and Python 3.9 are marked as no longer supported), which support counts (what every user gets without a subscription, not Ubuntu's paid extended security), what happens at a cutoff, how to move a server and how to check your versions. It is linked from "What to get before you start" on the Install page and from the footer, and has its own breadcrumb under Install. The page is written in `pages.py` (not read from `docs/`), so it does not wait for a release's guides.
- Moving a server is described as a move to a new server with a full backup and restore (linking the hosting guide's backup set and restore drill), keeping the old server until the new one works. Upgrading the operating system in place is not recommended, and the page says why.
- The table covers desktops: Windows 10 (not supported) and Windows 11, macOS releases Apple still patches (Intel Macs included), and desktop Linux under the same rule as servers. The Install page now says Windows 11.
- Moving a server includes testing the new server with `curl --resolve`, pointing the DNS name at it, and the note that events since the backup are fetched again by the first sync.
- The page says plainly that the in-app warning and the declining upgrade arrive in the next release, and that until then this page is the place to check.
- The browser check covers the new page at every width and theme.

### Fixed

- Install guide screenshots no longer collapse to nothing before they load. A screenshot's size came from a width rule that gave an image that had not loaded yet no size, so its Enlarge link measured 0 by 0: keyboard focus landed on something invisible, and the link failed the 24 px target check. The size now comes from the picture's own width, so the Enlarge link is full size before the image arrives and the page no longer jumps when it does. This appeared in site 0.6.0 and affected the computer, server and upgrade guides.

### Security and privacy

- No change. The page sets no cookies and loads nothing from another host; the vendor sources are shown as text, not links.

### Known limitations

- The vendor dates were checked on 10 December 2026. The Python 3.11 and 3.12 end dates are scheduled and can move; they are not on the page.
- The in-app warning and the declining upgrade are not built yet; the page says so.

## 0.6.1 (2026-12-10)

### Changed

- The site points at release 5.64.0: the Download button, the version shown and the guides (read at the `v5.64.0` tag).

## 0.6.0 (2026-12-10)

### Added

- Every product screenshot is now a link to a larger image. With JavaScript it opens a viewer. On a wide screen the image opens at its own
  size (100%), or at the window's width if that is narrower, and a tall screenshot scrolls down: it is never shrunk to fit the height. **Actual size**
  (the `+` key, or a click on the image) and **Fit to window** (the `-` key) are toggle buttons, and dragging moves around. Left and Right
  (or Previous and Next) move through the screenshots on the page; the screen reader hears "Image 2 of 12" and the first sentence of the caption; a
  loading note shows while the next image arrives. Escape or Close returns to the picture you opened, and "New tab" opens the image on its
  own (to pinch and zoom on a phone). The viewer follows the active theme and shows only the caption. A phone opens at actual size.
  Without JavaScript the picture simply opens the image file.
- The viewer is one small script (`viewer.js`, about 8 KB) loaded only on pages with screenshots. The large image is fetched only when
  a picture is opened. The strict Content-Security-Policy is unchanged (no inline script or style).
- `prep_images.py` writes a full-resolution `-x.webp` for each screenshot captured at twice the size (`<name>-<theme>-2x.png`); the viewer uses it.
- A test that every screenshot has a working link per theme and that the viewer script is free of inline style, HTML strings, eval and network calls.

### Changed

- The two Access map screenshots are new, from release 5.63.0 (lanes, the answer sentence, "Not counted", one card for a pushed group) in light,
  dark and bold, with 2x versions for the viewer (160 to 210 KB each, about 1.1 MB in all, loaded only when opened). The phone pictures show the answer bar and the outline. The Features text
  describes the lanes, the answer sentence, "Not counted", the pushed-group card, stacks, the phone outline and the PNG and PDF export.
  All data in the pictures is fictional.

### Known limitations

- The other screenshots are still 1x captures (1440 px wide at most), so 100% shows their real pixels, not more detail. They can be recaptured
  the same way as the Access map.

## 0.5.1 (2026-12-10)

### Changed

- The site points at release 5.63.0: the Download button, the version shown and the guides (read at the `v5.63.0` tag).

## 0.5.0 (2026-12-10)

### Added

- A "Coming soon" page with a password. While the gate is on, every visitor sees one calm page (the product name, "Coming soon.", a
  neutral sentence, the Okta disclaimer and a small "Preview access" password box) in the site's own look, in light or dark to match the
  visitor's system. Nothing else on the site can be reached: the pages, guides, screenshots, sitemap and feedback endpoints send visitors
  back to that page. The owner types the password once and sees the full site as it is, for 30 days on that browser.
- `website/bin/set-preview-password` (the owner sets or changes the password; it is asked for twice, hashed on the owner's computer, and
  never sent or stored in clear) and `website/bin/preview-gate on|off|status` (opens or closes the site with one command).
- A required `PREVIEW_GATE=on|off` setting in `deploy.conf`; the deploy refuses to run without it, and refuses to close the site when no
  password is set. The live checks now verify the gate in both directions (what a visitor gets, what the owner's cookie gets) and still run
  every earlier check.
- New tests: the login (right and wrong password, rate limit, method, origin, bad settings), the setter (the password is in no command line
  or file), the server steps, and the real `.htaccess` running in a local Apache.

### Changed

- `.htaccess` is no longer copied straight into the web root. The deploy keeps the template on the server and writes the real file from
  it, so the cookie secret is never in git, in the build or in an upload.
- While the gate is on, `robots.txt` disallows everything and every response says `noindex`.

### Security and privacy

- While gated, every file is `private, no-store` with `Vary: Cookie`, so no shared cache keeps the real pages or screenshots.
- Changing the password makes a new random cookie value and signs everyone out. The password check allows 10 tries a day per visitor, with
  the same address-free daily counter as the feedback form, and every failure looks the same.
- The cookie is Secure, HttpOnly and SameSite=Lax. Visitors never receive one; only the owner does, after the password.

### Known limitations

- The site is closed to search engines and the public until `PREVIEW_GATE=off`; link previews show the coming-soon page.
- Whoever copies the cookie from the owner's browser stays in until the password is changed.
- Roll back only to 0.5.0 or later: an older tag's deploy opens the site (see the README).
- Cookie value in the web root's `.htaccess` (readable by anyone with file access to the hosting account); changing the password replaces it.

## 0.4.1 (2026-12-10)

### Changed

- The install guides (read from the repository) now come from the docs commit that leads with read-only access (`docs_ref` is that commit), so the guide and the install page say the same thing.
- The home page, the install pages and the Security page now say first that the tool only reads. For Okta, ask for an API token created by a
  dedicated account with the Read-only Administrator role (a token cannot be limited by itself). For OPA, which has no read-only role today,
  ask for the role the tool was tested with; the tool never uses it to write, and its key should be treated as a write credential.
- The Okta Admins report is described as needing a Super Administrator token; a smaller custom role has not been confirmed.

### Fixed

- The Features page said people an environment is shared with can write to OPA and Okta by default. It now says the owner decides whether to
  share, administrators choose what shared people may do (such as view archived reports or run live read queries, with the owner's
  credentials), and that without the Folder Builder add-on the tool never writes. The Audit Log line says "every change made in the app".

## 0.4.0 (2026-12-10)

### Added

- The Features page's Access map section now covers release 5.62.2: starting from a resource group or a project (what it can reach, and who can
  reach it), with a second themed screenshot (light, dark, bold; wide and phone) of a resource group drawn as Resource group, Projects and
  Resources columns. The section also says that a new snapshot is saved on the first scan after an upgrade, so names and resource groups show
  the same day, and that secret folders and accounts that no policy names are not listed under a resource group or project.

### Changed

- The Access map screenshot is new (release 5.62.2): inactive policies and a group that exists only in OPA are flagged to review, the notes sit
  in one card above the map, and the columns use the width of the window.
- The Access map text says that an inactive policy, and a person who is disabled in OPA or suspended or deprovisioned in Okta, are shown and
  listed to review but are not counted as access; that details have a Copy button for ids, full names show on hover and keyboard focus, and
  search finds names written with underscores, dashes or dots.
- The home page's "Also included" sentence names resource groups and projects as starting points.
- The order of the pictures in the "Access and admins" section alternates again after the new second picture.
- The image preparation tool lists the new `access-map-container` picture.

### Security and privacy

- The new screenshots use only the lab's synthetic data. The Security page needed no change: the Access map still reads the same stored data.

## 0.3.2 (2026-12-10)

### Changed

- The site points at release 5.62.2: the Download button, the version shown and the guides (read at the `v5.62.2` tag).

## 0.3.1 (2026-12-09)

### Changed

- The site points at release 5.62.1: the Download button, the version shown and the guides (read at the `v5.62.1` tag).

## 0.3.0 (2026-12-10)

### Added

- The Access map, new in release 5.62.0, is on the Features page under "Access and admins": what it draws (person, Okta group, OPA group,
  policy, resource, or the other way round from a server), that access comes only from OPA group membership in the stored scan, that it
  is built in the background from stored snapshots, and the limits: configured paths and not a test of access, and the Okta groups need
  the Okta group push, which a Read-only Administrator token cannot read. A themed screenshot (light, dark, bold; wide and phone) comes with it.
- The home page's "Also included" list names the Access map.
- The Security page's "what it can see" note says the Access map also reads Okta group rules and group push mappings, and that a
  Read-only Administrator token cannot read group push.

### Changed

- The first "Also included" item, "Who has access to what", became "Who can reach what, and how", so the list stays at six items; the Features page has the full description.
- The "Access and admins" section's pictures alternate sides again after the new block.
- `prep_images.py` knows the new picture.

### Notes

- The screenshots are captures of the 5.62.0 application in a disposable lab with fictional data only (example.com addresses, made-up
  names and servers). No real tenant, host or person appears.

## 0.2.2 (2026-12-09)

### Changed

- The site points at release 5.62.0: the Download button, the version shown and the guides (read at the `v5.62.0` tag).
- The add-on wording is switched on: Folder Builder is described as a separate, signed add-on that the main download does not contain.

## 0.2.1 (2026-12-09)

### Changed

- The site points at release 5.61.0: the Download button, the version shown and the guides (read at the `v5.61.0` tag).

## 0.2.0 (2026-12-09)

The full install guides are on the site. Nobody has to go to GitHub to install, check a download or upgrade.

### Added

- Eight guide pages under Install: What to get first, Install on your computer, Install on a server, Install on a server by
  hand, Check a download, Upgrade, Troubleshooting and Words used in the guides. Troubleshooting is included because the upgrade
  guide sends readers to its "Restore a backup by hand" steps; the glossary because the guides lean on it for every term.
- The guide pages are built from the repository's own `docs/` files, so the site and GitHub show the same text. They are read at
  the git ref named in `release.json` (`docs_ref`), so they describe the release the Download button gives, not unreleased work.
  Each page says which version it describes and links the same text on GitHub.
- "Which install is right for me?" at the top of Install: trying it on your own computer, or a server for a team, with who does
  it, who must help, how long it takes and what to know first.
- A list of all the guides on Install, in reading order, and "Previous guide" and "Next guide" links on every guide.
- An "On this page" list on every guide. On a wide screen it stays beside the text and marks the section being read. On a phone it
  is closed until asked for.
- What a terminal prints is shown as a terminal window: real text that a screen reader reads and anyone can select, with no Copy
  button, so it is never mistaken for a command. Commands keep their Copy button.
- Screenshots of the tool in the guides (the first-run form, the setup card, sync settings, the backfill choice, the status line,
  the reports, the Updates page), in each theme, from a lab with synthetic data.
- A small Markdown renderer in the build (Python standard library only). It supports the constructs the guides use and stops the
  build on anything else, so a guide can never be shown wrongly without anyone noticing.
- Tests of the renderer and of the link rewriting, and browser checks of every guide page.
- The deploy script refuses to deploy until the commit the guides are read from is on `main` on GitHub, because guide pages link
  to GitHub at that commit. A test covers the guard.
- A soft edge on the right of a command or terminal block whose line runs past it, until it is scrolled to its end.
- Each Copy button's name for screen readers carries its block's label and the section it is in.
- The chooser states, for both installs, that the archive holds people's names and email addresses.

### Changed

- Install is now the short version: each part links to its full guide on this site, not to GitHub.
- The quick path's commands follow the corrected guides: the Windows unpack command names one file and never touches an existing
  folder, the settings file opens in nano, and the first start is said to ask the Node.js question twice. The build fails if a
  command on Install is not, word for word, in a guide.
- "On your computer" is now quoted as about 15 minutes of your work, as in the guide.
- The computer upgrade commands on Install run from the folder that holds the install, as in the corrected guide.
- The release signing key shown on Install is read from the guides at `docs_ref`, like the guides themselves.

### Security and privacy

- The guides are held to the site's rules: no inline style or script, no banned wording, no link to any host but this site and
  the project's repository. An address on another host in a guide (for example where to get Python) is shown as text to copy,
  not as a link. Links to files that stay on GitHub name a fixed tag or commit, never a moving branch.
- Raw HTML in a guide is refused by the build, and everything a guide contains is escaped.
- The new screenshots show only synthetic data and placeholder names.

### Known limitations

- The Windows commands in the guides were checked with PowerShell 7 on a Mac, with the path separator changed for
  the test. They have not been run on a Windows computer.
- The computer upgrade run from the parent folder was done for real on Linux (5.58.2 to 5.60.0). It has not been run on Windows.
- The server guide's sample output is from a real install on a Debian 13 virtual machine. Signing in through Okta, and the pages
  after it, were not captured: the lab has no real Okta org, and the site shows no picture of Okta's own pages.
- There are no pictures of Windows or macOS screens (the Downloads folder, opening a terminal); those steps are described in words.
- Hosting reference, Features, Monitoring and Evidence packages stay on GitHub; the guides link to them there.
- "On this page" marks the current section only with JavaScript on.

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
