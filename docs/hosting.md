# Hosting and the CLI

Reference for people who run the tool on a server, plus the standalone command-line tool. To **install**, start with
[Install on a server](install-server.md) (or [Install on your computer](install-computer.md)); to **upgrade**, see
[Upgrading](upgrading.md). This page explains how a hosted install works and how to operate it: the settings file, who may sign in,
backups, the archive's integrity check, evidence packages, additional login gates and the CLI. What the dashboard itself does is in
[features.md](features.md).

## Hosting on a server (optional)

The dashboard can also run as a persistent, centrally-reachable service
instead of only on someone's own machine, for a small team sharing access
to the same OPA/Okta tenants. This is deliberately optional -- the default
experience (`launch.py`, see [Install on your computer](install-computer.md)) needs none of this.

**Architecture:** `server/serve.py` still only ever binds `127.0.0.1` --
it is never directly reachable from the network, hosted or not. A
reverse proxy (nginx, see `server/nginx-opa-secrets-wizard.conf` as a
starting template) terminates TLS and gates access with real **Okta OIDC
login** (`server/auth_gate.py`) before anything reaches the app. Plain
HTTP Basic Auth was tried first and abandoned -- some managed
Edge/Chromium browser policies restrict `AuthSchemes` to
`ntlm`/`negotiate`, which silently swallows Basic Auth's login popup
entirely (the server sends a correct 401 challenge; the browser just never
shows it). OIDC's own hosted login page sidesteps that failure mode
completely.

**What the nginx template enforces (5.40.5+):** `nosniff`, `X-Frame-Options:
DENY` / `frame-ancestors 'none'` and `Referrer-Policy: same-origin` on every
response (declared once at server level -- a `location` that adds its own
`add_header` stops inheriting them, so don't); `server_tokens off`; TLS 1.2+;
an exact-match `/healthz` that drops client identity headers; and a
per-address rate limit (30/min, burst 60, `429`) on `/step-up` and
`/authorization-code/callback`, the routes that make the gate call Okta.
HSTS is left commented out: browsers ignore it for an IP address, and on a
hostname with a self-signed certificate it removes the option to click
through the warning -- enable it once the site has a trusted certificate.
`tests/test_nginx_template.py` runs the real nginx against the template.

**Why hosting matters for Compliance Reports specifically:** the daily
sync job that keeps the audit archive current (see
[Compliance Reports Dashboard](features.md#compliance-reports-dashboard)) runs as a
background thread inside `server/serve.py` — it only fires while that
process is running. On the desktop/standalone path (`launch.py`), that
means sync only happens while the app is open on someone's machine.
Hosting this on a server that stays up around the clock is what makes
"scheduled daily sync, unattended" actually mean unattended. The
scheduler is also restart-safe by design: it re-checks each
environment's persisted sync state on every poll rather than keeping an
in-memory countdown, so a `systemctl restart` (from a deploy, a crash
recovery, or a manual restart) never causes a missed or duplicate sync.

**The daily job is a refresh (5.51.0).** The scheduled run is the same job as the Overview's **Refresh** button: one job per environment with three
parts that are reported separately, the OPA scan, the Okta scan (admin roles, lifecycle status, inventory counts, sign-in figures) and the System
Log sync. The OPA scan and the log sync run side by side; the Okta scan follows the log so the two do not share Okta's rate budget. One part
failing, being refused or timing out never hides the others, and a failed OPA part alone does not delay tomorrow's run: the retry back-off (one
hour after a failed attempt) follows the log part, as before. Each part has its own deadline (OPA scan 45 minutes, System Log 90, Okta scan 30);
a part that runs out is stopped at its next checkpoint and its previous data is kept. The OPA scan is stored in the archive database (one
replaceable row per environment), so a restart no longer loses it, and a sealed record of the day's OPA access state joins the evidence chain
(once a day, from the scan just read). `ocw-updater` waits up to 10 minutes for a running refresh, OPA scan included, before it refuses with
`sync_in_progress`. Where the data folder is matters for the stored scan: keep the data directory (`OPA_DATA_DIR`) on an encrypted disk, and on Windows
outside folders other users of the computer can read (the app warns at start if it is in one).

**Why SQLite, not a "real" database server, for the audit archive:**
this came up explicitly during design — wouldn't MySQL or Postgres
scale better for a growing, multi-year archive? For this tool's actual
usage pattern, no: SQLite's write path is single-writer by design,
which is exactly what one background sync thread per server process
needs, and its read performance on an indexed, mostly-append table
(this archive's actual shape) is not meaningfully different from a
client-server database at the row counts a single tenant's audit trail
realistically reaches. Standing up and operating MySQL/Postgres would
add a second service to install, patch, back up, and secure, for a
workload that doesn't need it — the honest tradeoff isn't "SQLite vs.
a faster database," it's "one file vs. a whole extra service," and for
this tool's single-server-process design, the file wins.

### Settings file reference

The settings file is `/etc/opa-compliance-wizard.env` on a server made by the installer. The backend (`server/serve.py`) and the
login gate (`server/auth_gate.py`) both read it. It holds generated secrets, so keep it mode 0600 and owned by the application account.

**The Okta app.** A **Web Application** OIDC integration, grant type Authorization Code only; sign-in redirect URI
`https://<your-dashboard-origin>/authorization-code/callback`; sign-out redirect URI `https://<your-dashboard-origin>/login`
([the Okta setup steps](install-server.md#step-1-prepare-okta)).

**Which authorization server.** By default the gate uses the org's authorization server named `default`
(`https://<org>/oauth2/default`). `OKTA_AUTH_SERVER` changes that: `org` for the org authorization server, or the ID of a custom
one. A custom authorization server needs an access policy and a rule that grant this app's client access: a brand-new one can have
zero policies, which silently denies every token request (`access_denied -- Policy evaluation failed`) and looks like an MFA or
access problem. Changing a gate's `OKTA_AUTH_SERVER` changes its issuer, so per-user exceptions set for it stop matching.

**Where the two Okta secrets are kept.** The client secret and the admin-check token are stored in the OS keyring under the service
name `opa-compliance-wizard:<OKTA_ENV_NAME>` (entries `okta_client_secret` and `okta_admin_check_token`), set with
`keyring.set_password(...)` as the application user **while the backend is running**: its session keeps the keyring unlocked and the
command reaches it through that session. An install from before the 5.20.0 rename may keep credentials under the old
`opa-secrets-wizard:<name>` prefix; they are still read through a fallback and need no migration.

**Settings.** The gate refuses to start without the first four, rather than silently pointing at the wrong org:

- `OKTA_ORG_URL` — e.g. `https://your-org.oktapreview.com`
- `OKTA_OIDC_CLIENT_ID` — the Client ID of the Okta app (not secret, but
  still specific to your deployment)
- `DASHBOARD_ORIGIN` — the public origin this dashboard is reachable
  at, e.g. `https://192.168.1.10` or `https://opa.example.com`
- `OKTA_ADMIN_GROUP_ID` — see [Admin access](#admin-access) below.
- `OKTA_ENV_NAME` (optional, defaults to `"default"`)
- `KEYRING_UNLOCK_PASSWORD` — required by `server/start-headless.sh`
  (the backend's start script): it unlocks the app user's login keyring,
  where the Okta client secret and the tenants' API credentials live.
  Pick a long random value; it is only ever read from this file.
- `INTERNAL_API_SHARED_SECRET` (optional) — a random string, set
  identically in the SAME `EnvironmentFile` used by both
  `server/serve.py` and `server/auth_gate.py` (they already share one,
  `/etc/opa-compliance-wizard.env`). Enables the Audit Log page's
  Refresh button to backfill Okta MFA System Log corroboration for
  `access_control.update` entries that missed it at save time (Okta
  indexing lag) — without it, `POST /api/audit_log/backfill_mfa`
  silently no-ops (0 updated) rather than erroring, so this is safe to
  leave unset. Generate one with e.g. `openssl rand -hex 32`.
- `NGINX_PROXY_SECRET` — **required** (not optional) for `server/serve.py`
  specifically, same `EnvironmentFile`. This is a completely different
  secret from `INTERNAL_API_SHARED_SECRET` above (that one authenticates
  serve.py calling INTO auth_gate.py; this one authenticates nginx
  calling INTO serve.py — don't reuse the same value for both). Without
  this set and matched in `nginx-opa-secrets-wizard.conf`'s
  `$nginx_proxy_secret` (see that file's own setup comment), `serve.py`
  trusts `X-Auth-Is-Admin`/`X-Auth-Sub` from ANY request that can reach
  its loopback port directly — bypassing nginx, `auth_gate.py`'s login,
  and step-up MFA entirely (confirmed exploitable by multiple
  independent security reviews, 2026-09-30). Generate one with
  `openssl rand -hex 32` and set the SAME value as `nginx-opa-secrets-
  wizard.conf`'s `set $nginx_proxy_secret "...";` line. If you only ever
  run this app standalone/locally with no nginx in front at all (this
  app's other explicitly supported mode), leave this unset — nothing
  is weakened in that mode, since there's no proxy boundary to spoof.
- `DEPLOYMENT_MODE` (optional, defaults to `local`) — set to `hosted`
  for any real nginx-fronted deployment. In `hosted` mode, `serve.py`
  refuses to start at all unless `NGINX_PROXY_SECRET` (above) is also
  set — turning "forgot to set `NGINX_PROXY_SECRET`" from a silent,
  easy-to-never-notice trust downgrade into a loud startup failure.
  Leave unset (or `local`) for standalone/local-only runs — behavior is
  unchanged either way.
- `EXTRA_ALLOWED_ORIGINS` (comma-separated) — set it to the public origin when the backend is reached through a hostname or
  address other than `127.0.0.1`/`localhost` (true for any reverse-proxied deployment). Otherwise every write request is rejected
  with `403 Origin '...' is not allowed to call this API` once real browser traffic arrives from that origin. The installer sets it.
- `OKTA_AUTH_SERVER` (optional, defaults to `default`) — see above.

### A sample settings file

After the install and step 3 of [Install on a server](install-server.md#step-3-fill-in-the-okta-settings), the file looks like this
(secrets masked here; yours hold random values the installer never prints). One `NAME=value` per line, **no quotes and no spaces
around `=`**; lines starting with `#` are comments.

```text
OPA_DATA_DIR=/var/lib/opa-compliance-wizard
DEPLOYMENT_MODE=hosted
NGINX_PROXY_SECRET=<generated>
KEYRING_UNLOCK_PASSWORD=<generated>
INTERNAL_API_SHARED_SECRET=<generated>
EXTRA_ALLOWED_ORIGINS=https://opa.example.com
DASHBOARD_ORIGIN=https://opa.example.com
OKTA_ORG_URL=https://your-org.okta.com
OKTA_OIDC_CLIENT_ID=0oa1b2c3d4e5f6g7h8i9
OKTA_ADMIN_GROUP_ID=00g1a2b3c4d5e6f7g8h9
# OKTA_ENV_NAME=default
```

### Which edit needs which restart

| You changed | Run |
|---|---|
| `OKTA_*`, `DASHBOARD_ORIGIN`, `OKTA_AUTH_SERVER` | `sudo systemctl restart opa-auth-gate` |
| `NGINX_PROXY_SECRET` (also in the nginx site), `EXTRA_ALLOWED_ORIGINS`, `KEYRING_UNLOCK_PASSWORD`, `DEPLOYMENT_MODE` | `sudo systemctl restart opa-compliance-wizard opa-auth-gate` (and `sudo nginx -t && sudo systemctl reload nginx` for the site) |
| A keyring secret (client secret, token) | `sudo systemctl restart opa-auth-gate` |
| The nginx site or certificate | `sudo nginx -t && sudo systemctl reload nginx` |

### DNS and TLS for a server

- **DNS.** Make an `A` record (and an `AAAA` record if the server has IPv6) for the name you chose. The name can be public, or
  internal-only if everyone who signs in can resolve it (Okta only redirects the browser, so the server need not be reachable from
  the internet). Behind a tunnel or another proxy that ends TLS, use `--no-nginx` ([the installer's choice 3](install-server.md#step-2-run-the-installer)).
  Check from your laptop: `nslookup opa.example.com` (or `dig opa.example.com`) must show the server's address.
- **Ports.** 443 serves the site. 80 only redirects to 443.
- **Your own certificate.** The installer asks for two PEM files: the certificate **with its chain** (what certbot calls
  `fullchain.pem`) and the private key (`privkey.pem`). It copies them to `/etc/nginx/ssl/` (key mode 0600), and the nginx site
  names them. Get one with your usual tool, for example certbot; the installer does not renew it for you.
- **Replace the temporary certificate later.** Put the new files on the server, point the `ssl_certificate` and `ssl_certificate_key`
  lines of `/etc/nginx/sites-available/opa-secrets-wizard` at them (or overwrite the two files in `/etc/nginx/ssl/`), then
  `sudo nginx -t && sudo systemctl reload nginx`.

### Who can sign in, who is admin

| Question | Answer |
|---|---|
| Who can sign in? | Everyone assigned to the Okta app. (If you turn on **Restrict login to these groups** in **Access control**, only members of the admin or user group.) |
| Who is admin? | Members of the Okta group whose ID is `OKTA_ADMIN_GROUP_ID` (later: the admin group saved in **Access control**). |
| What do admins get? | Every environment, **Access control**, **Audit Log**, **Updates**, **Shared permissions**. Everyone else sees only their own and shared environments. |
| Where is it changed? | **Access control** page (admins only); a change needs a fresh MFA check. |

### Installer options: proxy and mirror

Behind a proxy, pass the variable through `sudo` (which clears the environment): `sudo https_proxy=https://proxy.example.com:3128 bash
get-ocw.sh`. `OCW_RELEASE_BASE_URL` is an https address that mirrors GitHub's `.../releases/download/` (then you must also pass
`--version X.Y.Z`, because a mirror cannot choose what gets installed). `OCW_REVOCATION_URL` is an https page you control that lists
withdrawn signing keys: set it whenever you use a mirror, because the mirror otherwise answers for those files too
([Verifying releases](verifying-releases.md)).

### How the installed layout works

`server/install.sh` (run for you by the one-line installer) installs the layout below: code in `/opt/opa-compliance-wizard/releases/<version>`,
owned by root; data in `/var/lib/opa-compliance-wizard`, the only place the application writes; the root-run updater and its units; the
`ocw-updater` command. On a server that already runs from a home directory it migrates it, with a rollback if the result is not
healthy ([Upgrading](upgrading.md#older-servers-that-still-run-from-a-home-directory)). With this layout:


* **no sudoers rules for deploys are needed** and the web application's account can no longer restart services or write
  the nginx site (`install.sh --remove-legacy-sudoers` removes an old deploy rule);
* the unit templates in `server/` use `__APP_DIR__` = `/opt/opa-compliance-wizard/current` and `__DATA_DIR__` =
  `/var/lib/opa-compliance-wizard`; the backend unit also has `ProtectSystem=strict` (the gate unit does not: it creates its
  session key under `/etc` on first start);
* the app's archive path (`OPA_AUDIT_DB_PATH`, below) and every other data file follow `OPA_DATA_DIR`;
* a second gate's site generated before 5.50.0 also lacks the `/api/overview` deny block (the admin-only Overview, with its people lists); regenerate as below (the installer's note now names every denied route);
* the per-environment routes of 5.50.0 (Okta Admins, cross-checks, snapshots, capture) are shared-environment routes like the reports: through an
  additional gate they answer only for a verified-issuer per-user exception that holds the capability they check (`view_archive` plus `live_read`);
* a second gate's site generated before 5.47.0 lacks the `/api/upgrade` deny block. `setup-second-gate.sh` never rewrites an existing
  site, and neither `install.sh` nor the updater changes one by itself: `install.sh` lists every `opa-auth-gate-*` unit with the status of
  its site, and `sudo server/install.sh --regenerate-second-sites` rebuilds them from the live main site (add `--apply-nginx` to apply the
  main site's maintenance page first; `nginx -t` runs before the reload and the old site is put back if it fails). The sites are looked for in
  `/etc/nginx/sites-available/opa-<name>` (`OCW_NGINX_SITES_DIR` if they live elsewhere);
* the unit files may be indented (systemd allows it): `install.sh` edits them either way and stops before changing anything if
  `WorkingDirectory=` (or, for the backend unit, `ProtectSystem=` / `ProtectHome=`) is missing;
* after a release that changes the units or `install.sh`, the updater asks for `sudo server/install.sh --refresh-updater` (or `sudo bash get-ocw.sh --refresh-updater --version X.Y.Z` on a server installed with get-ocw.sh) ([Upgrading](upgrading.md));
* the units `ocw-stage@.service` (unprivileged staging; optional proxy settings in `/etc/ocw-updater.env`), `ocw-upgrade.path` and
  `ocw-upgrade.service` (root: activate, roll back, resume at boot) are described in [Upgrading](upgrading.md).

### Watching the server's own health (5.58.2)

The server writes one `[health]` line to its log every minute: open files (by kind) against the limit, database connections, threads and
memory. When one of them keeps rising for five minutes it logs a warning with the rate and, for open files, how long until the server would
stop answering, and administrators see a banner, a bell item and the Server health card on the Updates page. At start it logs the open-file
limit and warns when it is below 4096. The shipped service sets `LimitNOFILE=8192` as defence in depth (a slow leak then has far longer to be
noticed); it is not a fix for a leak. To read the lines: `journalctl -u opa-compliance-wizard | grep '\[health\]'`. Administrators can also
download a redacted diagnostics file (Updates page, or the red banner) to send to support. From 5.59.0 the same information is on the
System health page, with trends and warnings before a limit is reached ([Monitoring OCW](monitoring.md)). When the server will not start,
`sudo -u <service account> python3 /opt/opa-compliance-wizard/current/server/diagnostics_offline.py --data-dir /var/lib/opa-compliance-wizard --out /var/lib/opa-compliance-wizard/ocw-diagnostics.tar.gz` (one line; the start-up failure message prints it with this server's own paths; run it as the service account, with the service stopped) builds the same
kind of file from the data folder; the start-up failure message prints the command ([When the server will not start](monitoring.md#when-the-server-will-not-start)).

### The application log, System health and alerts (5.59.0)

**Where the log is.** The server writes its own log to `logs/app.jsonl` in the data folder (`/var/lib/opa-compliance-wizard/logs/` on a
server made by the installer; the folder is mode 0700 and the file 0600, owned by the application account). It is one JSON line per
event, with the fields listed in [Monitoring OCW](monitoring.md#the-log). The sign-in gate, a separate process, writes
`logs/gate.jsonl` the same way (a second sign-in gate writes `logs/gate-<port>.jsonl`, so two gates never rotate one file). Nothing in the unit file changes for this: the data folder is already writable under the service's
sandbox.

**The file or the journal.** The file is the record. The journal (or the console, on a computer install) gets the same line for
warnings and above and for start, stop and job start and finish, and nothing else: routine request lines and Debug go to the file only.
The reason is that the journal is the host's shared log, the host drops messages past its own rate limit and its retention is not the
app's to set. Read the journal with `journalctl -u opa-compliance-wizard`, and ship `logs/app.jsonl*` if you want the full record.
Anything that parses the journal must read the new fields; the level `SUCCESS` is now `INFO` with `outcome: "ok"`.

**Retention and disk use.** The file is closed and compressed at 10 MB. Everything together is kept for at most 100 MB and 30 days,
whichever limit is reached first deletes the oldest file. Under 1 GB free on the data volume the writer stops writing Info lines and keeps
warnings and errors. At the defaults the logs folder stays under 150 MB. Rotate size (1 to 100 MB), total size (20 MB to 2 GB), days
(1 to 365), level and "all requests or failed and slow only" are set in **Settings > Logging** (behind the Settings unlock, MFA-approved
on a server, written to the Audit Log) and kept in `observability.json` in the data folder; do not edit that file by hand while the
server runs.

| File in `logs/` | Kept |
|---|---|
| `app.jsonl` and `app-<time>.jsonl.gz` | 100 MB, 30 days (settings) |
| `gate.jsonl` (and `gate-<port>.jsonl` for a second gate) | 20 MB each, 30 days |
| `crash.log` | 1 MB, the last 5 |
| `alerts-outbox.jsonl` | up to 200 waiting messages and the last 100 sent; entries older than a day are dropped |

The Activity timeline's own file (`logs/activity.jsonl`) is kept for 400 days or 20 MB, whichever comes first (both are settings, 1 to
200 MB); it is not in the table above because it has its own limits.

**Backups.** The logs folder is not part of the backup set and is not copied before an upgrade (the pre-upgrade copy is the archive
database only); it is not needed to restore. It is deleted with the data folder when you uninstall, and none of it is in an evidence
package.

**The open-file limit.** The service sets `LimitNOFILE=8192`; see "Watching the server's own health" above. After a unit change run
`sudo systemctl daemon-reload` and restart the service. From 5.59.0 `install.sh` (a fresh install or `--refresh-updater`) writes `LimitNOFILE=8192` and `Environment=PYTHONUNBUFFERED=1` into a drop-in on the installed unit, `/etc/systemd/system/<service>.service.d/50-ocw-managed.conf`, and `--uninstall` removes it. An existing server gets the file when you run `sudo ./install.sh --refresh-updater` from the 5.59.0 release once, at a convenient time; the upgrade to 5.59.0 works without it, and System health tells you if it is needed. The updater is allowed to keep the file current by itself only from a later release that refreshes its units; `ocw-updater status` shows the limit the running service has. A server installed by hand without the updater adds the lines itself.

**System health and alerts.** System health needs nothing configured. Alerts are off until an administrator saves a destination in
Settings > Alerting; the webhook address and the mail password go to the credential store, the rest to `alerts.json` in the data folder.
Enter your server's public address as the **site address** there if you want a link to System health in each message. Add an outside
check on `/healthz` too: a server that is not running cannot alert. Details and the full item list are in [Monitoring OCW](monitoring.md);
what to do when something is wrong is in [Troubleshooting](troubleshooting.md).

### Session key and emergency sign-out

`auth_gate.py` signs its cookies with the key at `OPA_SESSION_KEY_PATH` (default `/etc/opa-secrets-wizard-session.key`). The installer
creates it. The gate refuses to start if that file holds fewer than 32 bytes. To make one by hand:

```bash
sudo sh -c 'umask 027; head -c 32 /dev/urandom > /etc/opa-secrets-wizard-session.key'
sudo chown root:<app-user> /etc/opa-secrets-wizard-session.key
sudo chmod 0640 /etc/opa-secrets-wizard-session.key
```

**Emergency sign-out of everyone:** sessions are signed cookies with no server-side store, so replacing this key (same commands, then
`sudo systemctl restart opa-auth-gate`) ends every session at once, for example after offboarding an administrator (a session keeps the
admin flag it was issued with until it expires, 12 hours). Each additional gate has its own key (`/etc/opa-auth-gate-<name>/session.key`)
and unit (`opa-auth-gate-<name>`).

### Redeploying with deploy.sh (older servers)

This applies to a server that still runs from a home directory (not the managed layout). Run `server/deploy.sh` on the server as the app user.
For production use a signed release: `<install dir>/server/deploy.sh
--release <version>` ([Upgrading](upgrading.md): it checks the download against the
project's pinned signing key, refuses anything unsigned, altered or older than
what is installed, and needs no Node.js on the server; `--from-dir <dir>`
installs from files you carried in, for a server without internet access;
`--reinstall` allows the same version again). A bare run, or `--ref`, installs
**unsigned** source straight from the repository, prints a warning, and is
meant for maintainers and test servers. Everything below applies to both. It works out the install directory from
its own location (5.41.0; nothing to edit), takes a lock so two deploys
can't overlap, checks the sudo grants and that it can read the live nginx
site, and only then clones, syncs, rebuilds, restarts and applies the
nginx site (with `nginx -t` and rollback). The grant check requires each
command to be allowed; where sudo can show it (classic sudo 1.9.15+), also
without a password -- sudo-rs, Ubuntu's default since 25.10, can't, and a
rule that prompts then stops the deploy at the step that uses it. The live
site is checked against the new template's layout
before anything changes. Each restarted service must
stay up: the backend must answer `/api/version` with the new version from
a new process, each gate must answer its `/verify` with `401`, and none
may be restarted by systemd on its own afterwards (checked again a few
seconds after the last restart). Every run that gets
past the clone writes one `deploy.started` and one `deploy.completed` or
`deploy.failed` (with the stage that failed) to the Audit Log.
Optional settings, from the environment or from `<install dir>/.deploy.conf`
(`KEY=VALUE` lines; read, never executed; kept across deploys):
- `OPA_REPO_URL` — deploy from your fork instead of upstream (unsigned
  `--ref` installs only).
- `OPA_RELEASE_BASE_URL` / `OPA_REVOCATION_URL_BASE` — where `--release`
  downloads from, e.g. a mirror inside your network (https only). A mirror
  can delay an upgrade but cannot alter one: the signature is still checked.
- `OPA_REVOCATION_URL` — an owner-controlled https URL that serves the current `revocation.json`
  (checked in addition to the project's GitHub releases). Set it on every install: it is the
  one channel for a second revocation that does not depend on GitHub's release tags.
- `OPA_DEPLOY_REF` (or `--ref <x>`) — a branch, tag or full commit to
  deploy instead of the default branch's tip (unsigned). `--ref <previous
  commit>` is also the quickest way back after a bad deploy (a signed
  `--release` refuses to install an older version), to 5.41.0 or later: an
  older release's `deploy.sh` only works in its own hardcoded directory, so
  it is refused anywhere else.
- `OPA_BACKEND_PORT` — if `serve.py` doesn't listen on 8766.
- `OPA_NGINX_SITE` — the live site file, if not
  `/etc/nginx/sites-available/opa-secrets-wizard`.
- Create `.deploy.conf` only after your first deploy of 5.41.0 or later:
  that first run still syncs with the previous release's exclude list,
  which doesn't keep the file. For that one run, pass settings as
  environment variables instead.
- `OPA_DEPLOY_BACKUP_DIR` — take an online copy of the archive and the
  audit log (owner-only) into this directory, outside the install, before
  the services restart. Nothing there is ever deleted by `deploy.sh`;
  prune old copies yourself.

What it may print, and why:
- *"The unit file ... changed on disk. Run 'systemctl daemon-reload'"* after
  a restart, with a NOTE that this is pending for every unit: some other
  tool (snapd refreshing a snap, a package install) enabled or disabled a
  unit without reloading systemd, which marks every unit until the next
  `daemon-reload`. Harmless for the deploy; `sudo systemctl daemon-reload`
  clears it. If instead the WARNING names an OPA unit, that unit's file
  changed since systemd loaded it and the restart used the old definition:
  run `sudo systemctl daemon-reload` and deploy again.
- A WARNING that the nginx site is readable by every local account, or
  that it or a unit file can be changed by a non-root account, with the
  one-time `chown`/`chmod` that fixes it; and one about
  `sites-available/opa-secrets-wizard.deploy-backup`, a rollback copy left
  by `deploy.sh` before 5.36.0 (it holds an old copy of the proxy secret;
  remove it).

### Evidence packages on the server (5.53.0)

An evidence package is built from the archive by a background job and written to `packages/` in the data directory
(`/var/lib/opa-compliance-wizard/packages` on the installer's layout): the folder is `0700`, each package sits in its own
folder as a `0600` file, and the whole thing belongs to the application account.

| | |
|---|---|
| Lifetime | A package is kept for **15 minutes** after it is finished (the download window), then its folder is deleted. Everything under `packages/` is also deleted when the application starts, so a restart or an upgrade never leaves one behind. A failed build deletes its half-written file at once. |
| Disk | Allow **free space on the data volume** of about half of the estimated uncompressed size of the period's events, plus 256 MB; the build checks this first and refuses with the numbers if there is not enough. The estimate covers the events only: the report files add more (they compress well, so the rule leaves room). A sync running at the same time can still use space; a disk that fills mid-build fails the build with a plain message and removes the file. A full year of 1,000,000 events produced a package of about 115 MB (built in about 40 seconds, using under 70 MB of memory; the auditor's check of it used about 650 MB). A hard limit of 2 GiB applies to the finished zip (`OPA_EVIDENCE_MAX_BYTES` changes it); a build that would exceed it fails and the person is told to choose a shorter period. |
| Concurrency | One build at a time on the whole server (a second asks to try again in a few minutes). |
| Upgrades | The upgrade preflight refuses while a build runs, **and while a finished package is still inside its 15 minutes** ("a package is waiting to be downloaded (until HH:MM UTC)"), because the restart an upgrade needs deletes finished packages. A scheduled upgrade waits for a running build only as long as it waits for a sync (10 minutes), then goes ahead; a restart at any time (an upgrade, a crash, `systemctl restart`) deletes the packages still in their window. |
| Backups | Not part of the backup set: do not back up `packages/` (the tar command below excludes it). A package is a copy of data that is in the archive. |
| Support bundles | Never included: the bundle holds only the upgrade's own summary, journal lines and audit entries. |
| Uninstall | `--uninstall --keep-data` keeps the data directory; if it was run during the 15 minutes a package may be in it. Delete `packages/` yourself when you remove the data. |
| Where the record is | The Audit Log and the journal: `evidence_package.build` (who, from which address, which environment and period, whether gaps were acknowledged, local mode or MFA), `.build_finished` (rows, bytes, duration, sha256, chain head) or `.build_failed`, and one `.downloaded` for every fetch. Never row content. |

Behind nginx a download is an ordinary proxied response; the template is unchanged. nginx buffers a large response to a temporary
file (its `proxy_max_temp_file_size`, 1 GB by default) and then passes the rest on synchronously, which is fine for a package
within the size limit.

### Backups and restore

The archive, the audit log and the stored credentials exist nowhere else, and
`audit_store.db` is the only copy of evidence older than Okta's 90-day System
Log retention. The paths below are those of a server made by the installer (the
upgrade layout); on an older in-home install the same files sit in the install
folder and the keyring in the application account's `~/.local/share/keyrings`.

**The backup set.**

| What | Where (defaults) | If you lose it | How to copy |
|---|---|---|---|
| The archive: events, sealed manifests, the environments (the `app_environments` table: names, base domain, team, key id, Okta URL), sync schedules, the stored OPA scan, Okta snapshots | `/var/lib/opa-compliance-wizard/audit_store.db` (and `audit_store.db-wal`, `-shm` beside it; or the path `OPA_AUDIT_DB_PATH` names) | Evidence older than 90 days is gone for good | SQLite's online backup only (below). A plain `cp` while the server writes can miss the newest events (they live in the `-wal` file until a checkpoint) or give an inconsistent file |
| The audit log of write actions | `/var/lib/opa-compliance-wizard/audit_log.jsonl` (`.audit_log.jsonl.lock` is only a lock: do not copy it) | The record of who changed what is gone | Copy after the database. It is appended to; the file has no integrity protection of its own |
| Access control, announcement banner | `/var/lib/opa-compliance-wizard/access_control.json`, `banner_config.json` | The admin group and sign-in restriction, and the banner, are reset | Plain copy |
| Key list and revocations this install has learned | `/var/lib/opa-compliance-wizard/release_keys.local.json` | A published key revocation has to be applied again ([Verifying releases](verifying-releases.md#if-the-signing-key-is-compromised)) | Plain copy |
| The credentials: each environment's OPA key secret and Okta API token, the Okta client secret and the admin-check token | The application account's login keyring: `/var/lib/opa-compliance-wizard/home/.local/share/keyrings/` | Every credential has to be entered again | Copy the directory (it changes only when someone saves a credential; copy again after you change one) |
| The settings and the three generated secrets, **including `KEYRING_UNLOCK_PASSWORD`**, which opens the keyring above | `/etc/opa-compliance-wizard.env` (mode 0600, owned by the application account) | The restored keyring cannot be opened; you would enter every credential again | Plain copy, kept with the keyring but guarded as strictly as a password: the two together open every environment's credentials |
| The login gate's session key | `/etc/opa-secrets-wizard-session.key` (root, group-readable) | A new 32-byte key works, but every session ends and everyone signs in again | Plain copy |
| The nginx site (it carries the proxy secret, which must equal `NGINX_PROXY_SECRET`) and the TLS certificate and key | `/etc/nginx/sites-available/opa-secrets-wizard`, `/etc/nginx/ssl/opa-secrets-wizard.crt` and `.key` | Make the site again with the installer, and the certificate again | Plain copy |
| Each additional login gate (`setup-second-gate.sh`) | `/etc/opa-compliance-wizard-<name>.env`, the folder `/etc/opa-auth-gate-<name>/` (its session key), `/etc/nginx/sites-available/opa-<name>` | That gate has to be set up again | Plain copy |
| Older installs only | `environments.json`, `update_check.json` in the data directory | `environments.json` was imported into the database and deleted by an older release; `update_check.json` is re-made by the next check | Plain copy if present |

**Before an upgrade.** The updater takes its own copy of the archive (SQLite's online backup, integrity-checked) with the maintenance page
up and syncs paused, so nothing writes while it is made; allow about 2 extra minutes of downtime for every 1.5 GB. It is a copy of the
archive only. From 5.60.0 the updater may put that copy back by itself, and only when it can show that nothing was written to the archive
after it was made ([Upgrading](upgrading.md#the-archive-check-and-the-automatic-restore)). Every upgrade writes a report; read it with
`sudo ocw-updater status --report` ([Upgrading](upgrading.md#read-the-upgrade-report)). To restore by hand, use the steps below or
[Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand), which has them in order for a damaged archive.

**Never start 5.59.0 or 5.59.1 on a real archive.** Both can damage it (see the [changelog](../CHANGELOG.md)). If a server runs one, stop
it, copy the archive while it is stopped, do not start it again, and upgrade to 5.60.0 with the service stopped ([Upgrading](upgrading.md#upgrading-from-5590-or-5591)).

Not needed: `/opt/opa-compliance-wizard` (the installed releases and the root-owned
updater: install the release again), the `upgrade/` folder of the data directory (the updater's own
pre-upgrade copies and bundles; large; not a substitute for the backup above), the `packages/` folder
(evidence packages are temporary; see "Evidence packages on the server") and
`/var/lib/ocw-updater` (downloads).

**Encrypted backups (5.72.0).** OCW makes its own backups on a schedule, and every file is encrypted before it is written. The file
(`ocw-backup-<UTC time>.tar.gz.age`) holds one consistent copy of the archive (checked by SQLite first), the audit log, the access-control,
banner, key-list and storage-policy files, the keyring and a filtered copy of the settings file. It leaves out the session keys, the proxy
and internal secrets, the TLS key and the nginx site (the installer makes new ones), the backup key file and the check secret. It is
readable only with a backup key. The storage can still delete or replace the file, and OCW cannot see whether a copy was made off the server.

- **Keys, the folder and how many backups are kept are changed on the server's command line, as root.** The web page shows them, builds the
  commands, runs the two checks and holds the schedule, but it cannot add a reader, change the folder, keep fewer backups or delete one: a
  signed-in account then cannot change who can read the backups or remove them. A web request can only raise how many are kept.
- **A backup key opens everything in the backup, including every stored Okta and OPA credential and the keyring password.** Keep private keys off this server and off any machine that does not need them.
- **If every key that opens a backup is lost, no one can open that backup: not you, not OCW, not its makers.** Keep two keys in different places.
- The strength of a backup is bounded by the 128-bit file key that age uses, whatever the key type. The keys are post-quantum hybrid keys (ML-KEM-768 with X25519, `age1pq1...`); older age keys (X25519) and SSH keys are refused.

**Set up encrypted backups (first run).** You need `sudo` on the server and a computer with age 1.3.0 or newer (or rage 0.13.0 or newer). Do these in order.

1. **Make a key** on your own computer (next section) and copy its public half, `key.pub`, to the server.
2. **Add it:** `sudo ocw-updater backup-key add --file key.pub --label 'Security team cabinet'`. Type `ADD` once the fingerprint is the one you computed yourself.
   - If no backup folder is set yet, the command also sets up the default folder, `/var/backups/opa-compliance-wizard`, the same way `backup-destination set` does: it makes the folder if it is missing (owned by the application account, mode 0700, never following a link), checks it against the folder rules, writes the service's write permission for it and prints one line saying what it did: "Set up the default backup folder <folder> (made, or it was already there, owned by the application account) and the service's write grant. Restart the service when you are ready: sudo systemctl restart opa-compliance-wizard".
   - If the default folder exists but fails the checks, the command refuses, says why and prints the two commands to run yourself: `sudo ocw-updater backup-destination set <folder>` and the service restart.
   - To use another folder, run `sudo ocw-updater backup-destination set <folder>` first.
3. **Restart the service** when a command printed a restart line: `sudo systemctl restart opa-compliance-wizard`. The new write permission takes effect then, and the service takes about a minute to answer again on a large archive. `sudo ocw-updater backup-key list` shows "Restart pending" until it is done.
4. **Check the key** in Settings > Backups: download its check file, open it with `age -d -i backup-key.txt ocw-key-check-<first 8 characters of the fingerprint>.age` and type the code.
5. **Pick a time and turn the schedule on** in Settings > Backups. The default is 02:00 UTC. Pick a time at least an hour away from the server's own automatic restart: Debian and Ubuntu `unattended-upgrades` restarts at 02:00 in the server's time zone by default, which is 02:00 UTC on a server set to UTC. A restart during a backup stops it; the backup runs again at the next scheduled check after the server is back, and the half file is removed.
6. **Watch for the first Backup made notice** on every alert channel, or choose **Back up now**. Write down its sha256. Until it arrives, there is no backup.

If a step fails, the message names the reason; [Troubleshooting](troubleshooting.md#encrypted-backups-5720) lists each one. To back out, turn the schedule off in Settings > Backups and remove the key with `sudo ocw-updater backup-key remove <fingerprint>`. The default backup folder (with the backups already in it) and the service's write permission for it stay: the permission is the file `/etc/systemd/system/opa-compliance-wizard.service.d/60-ocw-backup-destination.conf`, and `install.sh --uninstall` removes it. To remove it by hand, delete that file, run `sudo systemctl daemon-reload` and restart the service.

`sudo ocw-updater status` has a "backup state" line from the application's own record: "schedule on, daily 02:00 UTC" or "schedule off", then "last ok" (a time, or "never"), "last try" and its reason when the last run failed, and "a backup is running now" while one runs.

Give the backup folder room: a backup is about the size of the archive, and the number kept multiplies that. Put the folder on its own volume or a quota, not on the disk that holds the archive, so a full backup folder cannot stop the archive, and watch its free space yourself.

**Making a backup key** (on your own computer, never on the server). You need age 1.3.0 or newer, or rage 0.13.0 or newer. Debian and Ubuntu
packages are older (Debian 13 ships age 1.2.1, Ubuntu 24.04 ships 1.1.1), so download a release from the age project's GitHub releases page
(`https://github.com/FiloSottile/age/releases`) or rage's (`https://github.com/str4d/rage/releases`), and compare its sha256 with the value on the release page (the
release page is the only check this guide can point you to). Then, with `age --version` showing 1.3.0 or newer:

```bash
age-keygen -o backup-key.txt          # age 1.4.0 or newer: a post-quantum key is the default
age-keygen -pq -o backup-key.txt      # age 1.3.x: -pq asks for it
rage-keygen -o backup-key.txt         # rage 0.13.0 or newer
age-keygen -y backup-key.txt > key.pub               # with rage: rage-keygen -y backup-key.txt > key.pub
age-keygen -y backup-key.txt | tr -d '\n' | sha256sum        # macOS: ... | tr -d '\n' | shasum -a 256
```

Run the one command that matches your tool. `backup-key.txt` is the private key: keep it where only the people who are allowed to open backups can reach it. `key.pub` is the public half
(it starts with `age1pq1`) and the last command prints its fingerprint. Copy `key.pub` to the server, then:

```bash
sudo ocw-updater backup-key add --file key.pub --label 'Security team cabinet'
```

The command shows the start and end of the key and its full fingerprint and asks you to type `ADD` once the fingerprint is the one you computed yourself.
The key is then Waiting for its check: open **Settings > Backups**, download its check file, open it on your own computer with
`age -d -i backup-key.txt ocw-key-check-<first 8 characters of the fingerprint>.age` and type the code. Backups use a key only once that check has passed.
OCW has no key tool of its own: the keys come from age or rage. Keep two keys.

**The disaster-recovery kit.** With each private key, keep the exact age (or rage) program you used and its checksum and version, on the same media. A restore
then does not depend on finding a post-quantum-capable age later. Test the kit on a second computer before you need it.

**The folder, how many are kept, deleting.** `sudo ocw-updater backup-destination set /path` names the folder (it must belong to the application account and be writable by no one else); `sudo ocw-updater backup keep <N>` keeps the newest N daily backups (3 to 365; the newest backup of each UTC day is that day's restore point, and other backups of the same day are removed once they are 24 hours old; a lower number asks you to type `LOWER` and alerts every channel);
`sudo ocw-updater backup delete <file names>` or `--key <fingerprint>` asks you to type `DELETE`. Copies outside this server are not touched. Settings > Backups
turns the schedule on once a key is checked; each finished backup sends a **Backup made** notice with its name, size and sha256 to every alert channel,
outside the alert limits. That notice is the record of the file kept outside the server: write it down or keep the message.

**The backup folder and the service's sandbox (5.72.0).** The OCW service is read-only everywhere except its own folders (`ProtectSystem=strict`). `sudo ocw-updater backup-destination set <folder>` therefore also writes one systemd setting, `/etc/systemd/system/<service>.service.d/60-ocw-backup-destination.conf`, that holds exactly one line, `ReadWritePaths=-<folder>`: the service can write to that folder and to nothing new. The setting takes effect when the service restarts; the command prints the restart command (`sudo systemctl restart opa-compliance-wizard`) and does not run it, because on a large archive the service takes about a minute to answer again. Until it is restarted, a backup fails with "The backup folder isn't writable by the OCW service", System health shows the same, and `sudo ocw-updater backup-key list` says "Restart pending". The folder must belong to the application account, and every folder above it must belong to someone else and not be writable by the account (otherwise the account could rename the folder away and put a link in its place); it cannot be at or under `/tmp`, `/var/tmp`, `/home`, `/root`, `/run`, `/usr`, `/etc`, `/boot`, `/proc`, `/sys`, `/dev`, `/opt/opa-compliance-wizard` or OCW's own data folders, nor a broad folder such as `/var`; the path can use only letters, digits, dot, dash, underscore and slash. Every upgrade makes the setting match the key file again with these rules; a folder that no longer passes loses it, backups pause and System health names the reason. Deleting the file by hand does not stick (the next upgrade or `set` makes it again). Give backups their own volume or a quota: a compromised service could fill the volume the folder is on. Uninstalling removes the file.

**Where to keep copies.** OCW writes to one folder on this server. Copy the files to storage that is write-once or versioned (object lock, a versioned bucket,
append-only snapshots), so a planted or deleted file does not replace the earlier copies. Anyone who has a public key can make a file that looks like a backup, so
always check a file's sha256 against the Backup made notice before you open it. A system administrator who can write the folder can delete files there.

**Checking that a backup opens.** Every 180 days, open a whole recent backup on your own computer (Settings > Backups shows the command for Linux and for
macOS, and takes the code it prints). On Linux: `age -d -i backup-key.txt <file> | tar -xzOf - backup-check.json`.

**Taking a backup by hand (fallback).** Use it only when OCW's own backups are not set up. The commands below make plain files, so encrypt the
folder with a public key before it leaves the server (the last command; it needs age on the server) and delete the plain files. The last command removes the
plain files only when the encryption finished and left a file. `sqlite3` is the
command-line tool (`sudo apt-get install sqlite3`) and `ocw` the application account. The database is copied as the application account so
SQLite's `-wal` and `-shm` files keep their owner:

```bash
B=/var/backups/opa-compliance-wizard/$(date +%F)
sudo install -d -o ocw -g ocw -m 0700 /var/backups/opa-compliance-wizard "$B"
sudo -u ocw sqlite3 /var/lib/opa-compliance-wizard/audit_store.db ".backup '$B/audit_store.db'"
sudo tar -C /var/lib/opa-compliance-wizard -czpf "$B/data-files.tar.gz" \
  --exclude=./upgrade --exclude=./packages --exclude=./audit_store.db --exclude='./audit_store.db-*' --exclude=./.audit_log.jsonl.lock .
sudo tar -czpf "$B/etc-files.tar.gz" /etc/opa-compliance-wizard.env /etc/opa-secrets-wizard-session.key \
  /etc/nginx/sites-available/opa-secrets-wizard /etc/nginx/ssl/opa-secrets-wizard.crt /etc/nginx/ssl/opa-secrets-wizard.key
sudo bash -c 'set -eo pipefail; tar -C "$1" -cf - . | age -R "$2" -o "$1.tar.age"; test -s "$1.tar.age"; rm -r "$1"' _ "$B" key.pub
```

The second command is SQLite's online backup, which can run while the app is running (`VACUUM INTO '<file>'` makes a compacted copy instead). The first `tar` takes
the audit log, the access-control and banner files, `release_keys.local.json` and the whole `home/` folder with the keyring. Add the files of any additional
login gate to the second `tar`. Then move `$B.tar.age` off the server.

**Restore drill, from an encrypted backup.** Do it once on a spare server before you need it, with the release the backup came from or a newer one (a newer
release migrates the archive when it starts; an older one is refused). `restore-prepare` never overwrites the live archive: it stages the backup in a private
folder, checks it and prints the remaining steps.

1. **Install a new server** as in [Install on a server](install-server.md) with the same `--server-name`, so the proxy secret and session keys are new and the application account exists.
2. **Get the file and its sha256** from where you kept them, and the private key and the age program from your disaster-recovery kit.
3. **Run the one-liner on your own computer** (macOS: `shasum -a 256 -c -` in place of `sha256sum -c -`):

   ```bash
   echo '<sha256>  ocw-backup-<UTC time>.tar.gz.age' | sha256sum -c - && age -d -i backup-key.txt ocw-backup-<UTC time>.tar.gz.age | ssh admin@new-server 'sudo ocw-updater restore-prepare --from-tar - --sha256 <sha256>'
   ```

   The check comes first: if the file's sha256 is not the one you wrote down, `sha256sum` says so and nothing is decrypted. The private key stays on your computer and the
   plain tar crosses the ssh connection only. The server sees only the tar, so it records the sha256 as stated by you.
   - If `sudo` on the new server asks for a password, the pipe cannot carry it. Use two sessions instead. In the first, an ordinary ssh session, run `sudo ocw-updater restore-prepare --from-pipe --sha256 <sha256>`:
     it prints the name of a named pipe and waits. The pipe belongs to the account that ran `sudo` (its folder stays root's), so the second session's `cat >` can write to it. In the second, on your own computer, run the same one-liner with the last part replaced by `ssh admin@new-server 'cat > <the pipe>'`.
     If the one-liner stops before it opens the pipe (for example because the sha256 does not match), press Ctrl-C in the first session.
   - Second choice: copy the encrypted file to a folder the application account can read (for example `/var/tmp`; the file is encrypted) and run `sudo ocw-updater restore-prepare /var/tmp/<file> --identity-from-tty --sha256 <sha256>`. `--sha256` is required: the server hashes the file first, stops if it differs, and only then asks for the key. You type the private key with echo off. It is held in memory and never written, but it has been on the server, so **treat that key as exposed** afterwards (see below).
4. **Read what it printed.** It checks every file against the manifest, runs `PRAGMA integrity_check`, compares the archive's chain heads with the manifest's and prints them,
   refuses an archive newer than this release, merges the settings and prints the exact remaining steps. Any failure removes the staging folder and says which step failed.
   It also opens the staged keyring, read-only, with the password from the backup's settings, in a throwaway session of the keyring daemon on a copy of the files,
   and prints how many entries it holds (no names, no values). A wrong password or a damaged keyring stops it and removes the staging folder. If the keyring
   daemon is not installed on the machine it says the keyring was not opened; step 6 checks it then.
5. **Finish the restore** with the commands it printed, in order. Each is one line you can paste (the ones that touch the application account's own files run as that account with `sudo -u`, so the operator's sudo rule must allow running as another account (the usual `(ALL)` rule does; a rule limited to root refuses printed steps 2, 3 and 8), and root only keeps a copy of the settings file in `/etc`; the account's files are never changed by root, because that account could have put a link in its own folder): stop the services; move only the files the restore replaces
   (the archive with its `-wal` and `-shm` files, the data files the backup holds, the keyring files) aside, each kept beside its place with the time added to its name; copy the staged files in
   as the application account (so it owns them; files 0600, folders 0700); put `merged.env` in place (the old settings file is kept beside it; it keeps this server's own proxy secret, internal secret,
   session keys and sign-in mode, and takes the keyring password and the non-secret settings from the backup, each checked against the pattern for its name); start the services and ask `/healthz`. If this server has a different name, run the printed address command (the `DASHBOARD_ORIGIN` line) BEFORE the start command.
   The application account's home folder is not moved.
6. **Check it.** `curl -s https://<your-host>/healthz` answers `"status": "ok"` (a keyring that does not open shows here). In the app run **Sync now** on an environment and an integrity check, and compare each `head_hash` with the chain heads `restore-prepare` printed.
7. **Add and check the backup keys on this server.** They are not part of a backup, so a planted backup cannot add its own reader. Run `sudo ocw-updater backup-key add --file key.pub --label TEXT` for each key and check each one in Settings > Backups: a key counts as checked only for the add it was checked against.
8. Record the drill in Settings > Backups. When you are satisfied, run the last printed step: it removes the staging folder and the files kept aside (`*.before-restore-<time>`).

**What a restore does not bring back.** The schedule (on or off, and its time), the checked state of every backup key and the check codes stay on the server that made them, in a file that is in no backup. After a restore the schedule is off and every key waits for its check again, so re-check each key before you rely on backups. Where retention is concerned, "keep N" means the newest N UTC days: the newest backup of each day is that day's restore point, and other backups made the same day are removed once they are 24 hours old. **Back up now** from the web runs 3 times per UTC day.

Okta and OPA tokens in a backup can have expired or been rotated, so enter them again where the app asks. Days between the backup and the restore that are now older than Okta's
90-day System Log window cannot be fetched again: that gap stays.

**A lost key.** If one key is lost and another is not, add a new key (above), check it, then remove the lost one: `sudo ocw-updater backup-key remove <fingerprint>`. Older backups still open with the keys they were made for. If every key
that opens a backup is lost, that backup cannot be opened by anyone; make a new key and let the next backup be encrypted to it. A key lost where someone else can find it is an exposed key: follow the next section.

**An exposed key.** If a private key was copied, typed on a server or seen by someone who should not have it, every backup made for it is readable by that person, including the credentials inside. Do these in this order, so a restore point always exists:

1. Make a new key (above) and add it: `sudo ocw-updater backup-key add --file key.pub --label TEXT`. Check it in Settings > Backups.
2. In Settings > Backups choose **Back up now** and wait for the **Backup made** notice. Confirm that its fingerprints include the new key. Until this backup exists, do not delete anything.
3. Remove the exposed key: `sudo ocw-updater backup-key remove <fingerprint>`.
4. Rotate the Okta and OPA credentials the backups held, and the keyring password if it was in a backup.
5. Only then delete the old backups that the exposed key opens: `sudo ocw-updater backup delete --key <fingerprint>`. This removes those restore points for every key, not only the exposed one, which is why step 2 comes first. It skips files that are not in the index and says so.

Copies of those backups outside the server stay readable with the exposed key and cannot be made safe again: delete them where you can. The people's names and e-mail addresses in the archive cannot be rotated, so treat them as disclosed and follow your own incident process.

**Restoring a hand-made backup.** Do it once on a spare server before you need it. Restore into the same
release or a newer one: the app migrates the database forward when it starts. (Restoring into an older
release than the backup came from is a different matter: see "Rolling back past 5.40.4" below.)

1. **A new server only.** Install as in [Install on a server](install-server.md) with the same
   `--server-name`. That leaves a working backend, an empty archive and newly generated secrets.
2. Stop the services: `sudo systemctl stop opa-compliance-wizard opa-auth-gate` (and every
   `opa-auth-gate-<name>` you run).
3. Put the current files aside rather than deleting them:
   `sudo mkdir /root/ocw-before-restore && sudo sh -c 'mv /var/lib/opa-compliance-wizard/audit_store.db* /var/lib/opa-compliance-wizard/home /root/ocw-before-restore/'` (the `sh -c` is needed: the data folder is not listable by your own shell, so the `*` must be expanded by root's).
   The `*` takes `audit_store.db-wal` and `audit_store.db-shm` along. They belong to the file you are moving away: check with
   `sudo ls /var/lib/opa-compliance-wizard` that neither is left before you go on, because SQLite would apply a write-ahead log
   left there to the restored file and damage it.
4. Restore the data files and the database, then the ownership and modes:

   ```bash
   B=<the backup folder>
   sudo tar -C /var/lib/opa-compliance-wizard -xzpf "$B/data-files.tar.gz"
   sudo install -o ocw -g ocw -m 0600 "$B/audit_store.db" /var/lib/opa-compliance-wizard/audit_store.db
   sudo chown -R ocw:ocw /var/lib/opa-compliance-wizard/home
   sudo sh -c 'chown ocw:ocw /var/lib/opa-compliance-wizard/*.json*'
   sudo chmod 0700 /var/lib/opa-compliance-wizard/home
   ```
5. Restore the settings, the session key, the nginx site and the certificate together, so the proxy
   secret in the site and in the settings file are the same ones:
   `sudo tar -C / -xzpf "$B/etc-files.tar.gz"`, then check the modes the installer sets:
   `sudo chown ocw:ocw /etc/opa-compliance-wizard.env && sudo chmod 0600 /etc/opa-compliance-wizard.env`
   (`/etc/opa-secrets-wizard-session.key` is root-owned with the application group and mode 0640, the site
   0640 with that group, the TLS key 0600). Then `sudo nginx -t && sudo systemctl reload nginx`.
6. Check the database before anything uses it:
   `sudo -u ocw sqlite3 /var/lib/opa-compliance-wizard/audit_store.db "PRAGMA integrity_check"` must print `ok`.
7. Start: `sudo systemctl start opa-compliance-wizard opa-auth-gate` (the gate only if it was enabled before).
8. **Check the restore.**
   - `systemctl is-active opa-compliance-wizard` says `active`, and
     `curl -s http://127.0.0.1:8766/api/version` answers with the version.
   - `curl -s https://<your-host>/healthz` (add `-k` for a temporary self-signed certificate) answers
     `"status": "ok"`: the active environment's stored credentials can be read back and the archive is reachable.
     `"degraded"` names the failing check (a keyring that does not open usually means the settings file and the
     keyring come from different backups).
   - In the app, **Environments** lists your environments; open one and run **Sync now**. It continues from the
     last event in the restored archive, so only events still inside Okta's 90-day window can fill the gap since the backup.
   - Run the integrity check on each environment (below), and compare its `head_hash` with the last
     `evidence_chain.sealed` entry in the restored `audit_log.jsonl`.
   - Sign in from a private window to see the login gate works.
9. Apply any key revocation published since the backup, if the project has published one ([Verifying releases](verifying-releases.md#if-the-signing-key-is-compromised)).
   Delete `/root/ocw-before-restore` once you are satisfied.

**Checking the archive afterwards.** Each environment's integrity check
(`GET /api/environments/<name>/integrity`; the admin-only `?deep=1` additionally re-hashes every
sealed curated event).
Evidence chain v2 is on by default since 5.40.4. For manifests
written from then on, an edited or deleted manifest and (with `?deep=1`)
an edited or deleted curated event show as a broken chain; for the whole
chain, v1 and v2, manifests removed from the end after the upgrade show
as broken, because
each environment's newest link is recorded separately (`chain_heads`)
and new manifests link to it. The hashes are unkeyed: this catches
changes made without rewriting the chain to match, not a deliberate edit
by someone with database write access (who can recompute the hashes, or
simply rewrite the `chain_heads` row). For that, compare the result's
`head_hash` with the last `evidence_chain.sealed` entry in
`audit_log.jsonl`. Manifests written before 5.40.4 are legacy v1 rows --
a continuity check over event ids only -- and are never re-sealed; the
response's `legacy_manifests` counts them and `deep_applicable` says
whether any sealed rows exist to re-read.

Since 5.40.7 the same check is in the app too: **Environments → the
calendar icon on your environment → Evidence chain → Verify** (the
**Deep check** button is shown to admins, and to the operator of a local
run; it keeps asking while the server answers `202`).

**Archives left by deleted environments (5.40.7+).** Deleting an
environment without purging its archive leaves those events in
`audit_store.db` with no environment to show them. Admins (and a local
run's operator) see them under **Settings** › **Orphaned archives** and
can purge one after typing the first 8 characters of its id; the server
refuses while the environment still exists or a sync is running, and the
purge is written to the audit log with per-table counts. Purging is
permanent -- take a backup first (above) if you might need the evidence.

**A deep check on a large archive (5.40.6+).** `?deep=1` re-reads every
sealed curated event, and curated events are never pruned, so its cost
grows with the archive (roughly 8-20 s per million sealed events). It runs
in the background, one at a time per environment. The request waits up to
20 s: a check that finishes in time is answered with `200` and the result,
as before. A longer one answers `202 {"status": "running", ...}`; call the
same URL again (every ~10 s) until it answers `200` -- or `500` if the
check failed (reported once; the next call starts a new check). The finished result
carries `checked_at` and is served to repeat calls for 2 minutes; after
that the next call starts a fresh check. For example (`$BASE` and
`$AUTH` stand for however you already call the API):

```bash
until code=$(curl -s -o result.json -w '%{http_code}' -H "$AUTH" \
      "$BASE/api/environments/<name>/integrity?deep=1") && [ "$code" != 202 ]; do sleep 10; done
cat result.json
```

**Rolling back past 5.40.4.** Once a 5.40.4+ sync has run, code from
5.40.3 or earlier cannot read the sealed entries (its deep check fails on
every new manifest) and its next sync writes an unsealed row after a
sealed one (a "downgraded" chain). Take a backup before upgrading (as
above) and restore it together with the old code if you roll back --
knowing that this drops every event synced since the upgrade, and only
events still inside Okta's 90-day System Log window can be fetched again.

Set
`OPA_AUDIT_DB_PATH=/var/lib/opa-compliance-wizard/audit_store.db` (or any
path outside the code checkout) in the service's environment file to keep
the archive out of the directory `deploy.sh` rsyncs over: create that
directory first, owned by the app user (`install -d -o <app-user> -g
<app-user> -m 0700 /var/lib/opa-compliance-wizard`), and add it to the
unit's `ReadWritePaths=` (the shipped unit uses `ProtectHome` /
`ProtectSystem`, so an unlisted path is read-only to the service). The app
creates the file owner-only (`0600`) wherever it lives.

**Health check.** `GET /healthz` (unauthenticated by design, same
`auth_request off` treatment as `/login`) returns `{"status": "ok"|
"degraded", "version": ..., "checks": {...}}` in local mode. In `hosted`
mode (5.40.5+) anyone who can reach the HTTPS port can call it, so it
answers only `{"status": ...}`: the version is on `GET /api/version`
(loopback, `curl -s http://127.0.0.1:8766/api/version`) and a failed
check's detail is a `WARN` line in the service's journal. Point an external uptime
monitor or load balancer at `https://<your-host>/healthz` instead of `/`
(which always 200s, even with zero environments configured or a broken
archive, so it can't actually tell you anything is wrong). Checks are
local-only (no live Okta API call, so polling it doesn't cost rate
limit): whether the active environment's stored credentials can be read
back, and whether the compliance archive (`audit_store.db`) is
reachable. A failing check degrades `status` to `"degraded"` (still a
200 — partial health info is more useful to a monitor than an opaque
500) and names which check failed.

`GET /healthz?strict=1` (5.72.0 and newer) answers 503 while the server is degraded, including while a backup alert is open, a self-check or alert loop has stopped, or a Critical System health item exists. Point an outside monitor at it when you want a failed backup to show as down. Version 5.71.x ignores `strict=1` and answers 200, so after a rollback to 5.71.x a strict monitor stays green while no backups are made: the Backup made notices stopping is the signal. See [Monitoring OCW](monitoring.md).

**Per-user environments.** Once behind the login gate, each logged-in
Okta identity gets their own private set of environments by default (an
environment created by user A is invisible to user B) -- opt an
environment into being visible to every other logged-in user via the
**Shared / Private** badge in the environment manager (or directly:
`POST /api/environments/{name}/share`). Every write action (environment
changes, folder/resource-group/policy/group creates and deletes, sync
starts, admin overrides) is appended to `audit_log.jsonl`, attributed to
the real logged-in identity. The file is created owner-only (`0600`; an
older, wider file is narrowed on its next write), and
every process that writes it takes a lock on `.audit_log.jsonl.lock`
next to it (5.40.6). If an entry cannot be written (disk full, read-only
file), the action it describes has already happened, so it is not turned
into an error: the journal gets an `Audit log append FAILED` line with the
action, the actor's id and the time. The file has no rotation and no
integrity protection of its own; keep it in your backups. Running the CLI or `launch.py` directly (no
login gate in front of them at all) is entirely unaffected by any of
this -- there's exactly one shared, unscoped environment list, matching
this tool's original single-user design.

**What shared users may do (5.42.0).** Sharing is the owner's decision;
what a shared user may then do with someone else's environment is an
admin's. A shared user acts with the owner's stored OPA key and Okta
token (and, for the Folder Builder add-on, the owner's separate write credential), so each of these is a separate setting: view archived reports,
live read queries, write to the OPA tenant / Okta org (checked only by the Folder Builder add-on: resource groups,
projects, folders, policies, group membership, new Okta groups), import a
CSV into the archive, reset the sync watermark, run Sync now, change sync
settings. Admins set a global default in **Settings** › **Shared permissions**
and can override any of them per environment (**Environments → Shared
permissions** on a row): inherit, allow or don't allow. Owners are never
limited, and retention (which deletes archived events) stays the owner's
even for a shared user allowed to change sync settings. The server enforces every setting on every route (a refused call
answers `403` with `"reason": "shared_permission_denied"`); the UI only
mirrors it. **Built-in defaults (5.43.0):** view archived reports, live
read queries and reset the sync watermark are allowed; write to the OPA
tenant / Okta org, import a CSV, Sync now and the sync settings are not.
(In 5.42.0 the tenant writes and CSV import were allowed too, as before
that release.) Admins using someone else's shared environment get the same
limits as anyone else (they can change the setting, which is audited).
Every change is logged as `shared_permissions.update` with each
capability's stored value before and after.

**Per-user exceptions (5.43.0).** Under **Environments → Shared
permissions → Per-user exceptions** an admin can allow or refuse one
capability for one user on one environment, above that environment's
setting: a user exception beats the environment's override, which beats
the global default, which beats the built-in default. A user is the pair
the login gate vouches for -- the gate's Okta issuer (sent to the backend
as `X-Auth-Issuer`, alongside `X-Auth-Sub`; nginx adds
`X-Nginx-Issuer-Forwarded` = the proxy secret where it overwrote it, and
`serve.py` believes the issuer only with that marker) and the user's Okta
id (`sub`)
in that org: an Okta id alone is only unique within one org (OpenID Connect
Core 1.0, section 5.7), and an additional gate (below) fronts another org.
So the same person signing in through two gates is two users, and an
exception never applies to a request that arrives without an issuer (local
mode, or an nginx site / gate older than 5.43.0). The picker lists every
user a gate has vouched for since 5.43.0 (`known_identities`, refreshed when
a user reaches the backend, at most once a day; a user not
recorded for 400 days whom no exception names is dropped) by e-mail, org
and id; you can also type an issuer and id. Saving uses the same MFA
approval and `shared_permissions.update` audit entry (`"scope": "user"`)
as the other settings. Changing a gate's `OKTA_AUTH_SERVER` changes its
issuer: its users' exceptions stop matching and must be set again.

**Every change in the Environments area needs a fresh MFA approval
(5.42.0).** Creating, editing (credentials and rename included), deleting
(with or without the archive), sharing or unsharing an environment, saving
sync settings, resetting the sync watermark, importing a CSV into the
archive, purging an orphaned archive and changing shared permissions all
use the Access Control save's step-up flow below, for every user, not just
admins: the server checks the change and stores it as a pending action
(`pending_admin_actions`, bound to your Okta `sub`, single use, 15 minutes),
the browser goes through the gate's `/step-up`, and the change is applied
on the way back through `/api/environment_changes/save` -- an nginx
location with `auth_request /verify_stepup`, like
`/api/access_control/save`. The approval covers exactly the change that
was stored; whatever the browser sends with the save is ignored, and every
check runs again when it is applied. The environment form's secrets are
never written to the pending action (credentials stay in the keychain
only): they wait in the server's memory, and a restart during the round
trip asks for them again. Activating an environment, Sync now and
read-only views are not gated. **Local mode** has no login gate and no
identity provider to step up with, so there these changes apply at once,
as before.

**Opening Settings and Updates needs a fresh MFA too (5.53.0).** Behind
the login gate, the Access control, Shared permissions, Orphaned archives
and Environments screens (the environment details: OPA domain, team, key
ID, Okta URL, sync schedule) and the whole Updates page, including its
signing-key page and the support-bundle download, show nothing until you
pass the same step-up. The screen offers **Continue with Okta**; the
browser goes through the gate's `/step-up` and comes back to
`/api/environment_changes/save` as `settings.unlock`, whose only effect
is a row in `settings_unlocks` (migration 012) that says *this person, in
this login session, through this gate* may read Settings until it
expires **10 minutes** later. The server checks that row on every
protected request (a refused read answers `403` with `"scope":
"settings"` and `"reason": "settings_locked"`); the browser only explains
it, with a countdown and a **Lock now** link. Every save and every
upgrade still asks for its own fresh MFA, and a completed save of the
kinds listed in the changelog (every Environments change, the Access
control save, the announcement banner, the update settings and upgrade
requests) also restarts the 10 minutes, because it just proved the same
thing. The approval of a Settings unlock can open Settings and nothing
else, and no other approval, such as an evidence package build,
opens or extends it. The window belongs to one sign-in: signing out and
in again, or another person, starts locked. A restart of the application
(an upgrade) keeps it. The announcement banner is also a step-up change
now. The list every screen uses to switch environments no longer carries
the OPA domain, team, key ID, Okta URL or sync schedule; those come with
the unlock. The audit log records `settings.unlocked`, `settings.locked`
(`reason`: `manual`, `expired` when the first refused request after
expiry notices it, or `operator`) and, in local mode,
`settings.access_without_mfa_local`. **Local mode** has no login gate and
no identity provider, so Settings and Updates open without a second
factor there, say so in a notice, and record each opening (at most one
entry per area per 10 minutes). An additional login gate's nginx site
generated before 5.42.0 has no step-up location, so its users cannot
unlock Settings (or approve any change): `setup-second-gate.sh` and the
updater's pre-upgrade checks warn about such a site, and
`sudo bash <install>/current/server/install.sh --regenerate-second-sites`
repairs it. The audit log page itself is not behind the unlock.

**Locked out of Settings (break-glass).** The unlock only guards *reading*
Settings and Updates in the browser; the people who run the server keep
every tool they had. If Okta or the second factor is unavailable, the
browser cannot open Settings, Access control or Updates until it is back,
by design (every save and upgrade would need the same MFA anyway), and
nothing else is affected: reports, the Overview and the Audit Log keep
working. Root on the host can still upgrade, roll back and restore with
`sudo ocw-updater ...` (it does not use the browser), and can change the
Okta group IDs by editing `access_control.json` in the data directory
(the gate reads it at each login). To end **every open Settings and
Updates window now** (for example after a suspected stolen session), run
the application's own command as the application account, then check the
Audit Log for the `settings.locked` entry with `"reason": "operator"`:

```bash
sudo runuser -u <application account> -- env OPA_DATA_DIR=/var/lib/opa-compliance-wizard \
  /opt/opa-compliance-wizard/current/.venv/bin/python -m server.updater settings-unlocks list
sudo runuser -u <application account> -- env OPA_DATA_DIR=/var/lib/opa-compliance-wizard \
  /opt/opa-compliance-wizard/current/.venv/bin/python -m server.updater settings-unlocks clear --confirm CLEAR
```

Clearing only removes access: nobody can read Settings again until they
pass a new MFA, and it can never open one. There is no command that opens
a window without MFA, on purpose. (`ocw-updater` does not forward this
command yet; use the form above.)

### Admin access

Members of one designated Okta group get full admin
rights across the whole dashboard: every environment becomes visible and
editable (not just their own or explicitly shared ones), and a new
Audit Log panel (sidebar, admin-only) shows every write action ever
logged, by anyone. (A local run, with no login gate, shows the Audit Log
and banner settings to its operator; Access control needs the hosted
step-up flow and stays hosted-admin-only.) To set this up:
1. Create (or reuse) an Okta group for admins of this tool, and note its
   **group ID** (Admin Console -> Directory -> Groups -> click the
   group -> the ID is in the URL, `.../groups/<id>/...`) -- a group ID,
   not its display name, is what `OKTA_ADMIN_GROUP_ID` ([settings](#settings-file-reference))
   expects, so this check is one direct API call per login rather than
   a name-to-id lookup every time.
2. Store an Okta API token in the keyring for the admin-membership check
   itself -- this is deliberately separate from any environment's own
   Okta token, since the check must work for every logged-in user
   regardless of which environment(s) they've personally configured:
   ```bash
   python3 -c "import keyring; keyring.set_password('opa-compliance-wizard:<OKTA_ENV_NAME>', 'okta_admin_check_token', '<token>')"
   ```
   A read-only token (Users + Groups read scope) is enough and is the
   right choice for a real deployment -- reusing a broader admin token
   works too but widens the blast radius if this process or its stored
   credential were ever compromised.
3. `OKTA_ADMIN_GROUP_ID` is only a **bootstrap default** now -- it's used
   as-is (with no user group, and login open to any authenticated Okta
   user) only until an admin saves real settings via the dashboard's new
   **Settings** › **Access control** (admin-only), described next. No
   restart is needed for a group ID saved through that panel to take
   effect -- it's read fresh on every login. The env var still needs to
   be set for first boot, before anyone has admin rights to open that
   panel at all (chicken-and-egg).

**Restricting who can log in at all (User Group), and changing either
group ID from the dashboard.** Beyond admin rights, a second Okta group
("User Group") can be required for login itself. Open **Settings** ›
**Access control** (admin-only) to set:
- **Admin Group ID** -- same group as above, now editable here instead
  of only via the env var.
- **User Group ID** -- a second Okta group; members get ordinary
  (non-admin) access.
- **Restrict login to these groups** -- off by default. When off (the
  safe default for a fresh deployment), any authenticated Okta user can
  log in, same as always -- only admin rights are gated. When on, anyone
  in *neither* group is denied at login with a clear message, not just
  denied admin rights. Turn this on only after confirming real users are
  actually covered by one of the two groups, since flipping it on with
  an empty/wrong User Group ID would lock out every non-admin user on
  their next login.

Saving a change in this panel requires completing a **fresh Okta MFA
challenge immediately before the save** -- clicking Save redirects you
through Okta again (even if you're already logged in) to prove you, right
now, still control this identity, then returns you to the dashboard to
finish saving. This is a real Okta Identity Engine step-up request
(`max_age=0` + `acr_values=urn:okta:loa:2fa:any`) -- **it depends on your
OIDC app's own Authentication Policy actually permitting/requiring a
second factor.** If that policy doesn't, Okta may silently satisfy the
step-up from your existing session without ever prompting for MFA; check
this in the Okta Admin Console (Security -> Authentication Policies) if
step-up doesn't seem to be challenging you. Every save is logged as
`access_control.update` with a `step_up_verified: true` marker, alongside
the usual `admin_override` marker convention for admin actions -- and,
where Okta's own System Log has already indexed it (usually within
seconds, but not guaranteed instant), an `okta_mfa_log_event` field
carrying Okta's own `user.authentication.auth_via_mfa` record for that
exact challenge, so the audit trail isn't just this tool's self-reported
marker. A `null` value there means Okta hadn't indexed the event yet at
save time (or the lookup failed transiently) -- it does NOT mean the MFA
challenge itself didn't happen; the save was already gated by a verified,
short-lived step-up cookie before this lookup ever ran.

As with the admin-group check, a change to either group ID or to
`restrict_login` takes effect on each affected user's next login/session
refresh, not instantly -- same accepted tradeoff this project has always
had for the admin-group check.

Every admin override action is logged with an `admin_override: true`
marker, so an admin's own activity is just as visible in the audit
trail as anyone else's -- this is meant to support compliance work, not
to be a quiet backdoor.

---

A login gate configured only through a systemd drop-in (not the shared settings file) looks unconfigured to the upgrade preflight's check for an unset gate (see [Upgrading](upgrading.md)); finish the gate setup in the settings file, or run the refresh command it names.

## Storage encryption (5.69.0)

The archive holds people's names, e-mail addresses and sign-in history, the stored Okta and OPA credentials, and (in `home/`) their keyring. OCW checks and says whether the storage that holds them is encrypted. It does not turn encryption on: that is the operator's job, with the vendor's own guide ([LUKS and dm-crypt on Linux](https://gitlab.com/cryptsetup/cryptsetup), [FileVault on a Mac](https://support.apple.com/guide/mac-help/protect-data-on-your-mac-with-filevault-mh11785/mac), [BitLocker on Windows](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/)).

**What OCW looks at.** The archive and its `-wal` and `-shm` files, the data folder (audit log, access control, the keyring in `home/`, `upgrade/backups`, `packages/`) and the settings file `/etc/opa-compliance-wizard.env` are required: the worst of them is the status. The logs folder is shown, not required. A server is checked by the application (at start, every 6 hours and on **Check now**) and by the root updater (daily, at every upgrade and when you ask). The two readings are combined only when the root reading is under 30 hours old and covers the same paths on the same mounts; where root cannot confirm what the application saw (for example a dm-crypt layer set up with the null cipher), root's answer wins, and where both are definite and differ the status is Can't tell. Without a fresh root reading, the application's own check cannot see a dm-crypt cipher, and System health says so.

**The four statuses.**

| Status | What it means |
|---|---|
| Encrypted | Every layer under every required path was examined and at least one layer on each is a known encryption layer (dm-crypt LUKS or plain, ZFS native encryption, eCryptfs, FileVault as macOS reports it for the volume, BitLocker value 1 as Windows reports it to that account). The method is named. |
| Not encrypted | Every layer was examined, it is not a virtual machine, a container or network storage, and no layer encrypts. A self-encrypting drive cannot be seen this way: declare it. |
| Can't tell | A layer could not be examined: a virtual machine's disk (encryption by the host or provider cannot be seen from inside), network storage, a container, a filesystem OCW does not follow, a tool that did not answer, or an encryption layer whose cipher cannot be read. The reason is shown. |
| Declared encrypted | An administrator recorded that the platform encrypts it (Settings > Storage). The detected reading stays visible beside it, and detection that later finds encryption wins. |

OCW never says Encrypted without a layer it can name. After a check that could not finish, the last definite answer is kept for 24 hours and labelled with its date.

**Declare platform encryption.** Settings > Storage (behind the Settings unlock and, on a hosted server, a fresh MFA approval): choose how the platform encrypts it, write a note (10 to 500 characters; it appears on evidence package cover sheets) and tick that you checked. The declaration names you and the date in the audit log, and it has a review date (12 months by default, 24 at most). When the date passes it stays in force but System health warns until you confirm or remove it.

**Require encrypted storage.** Off by default. When on and the storage does not pass (Encrypted, or Declared if you accept declarations), OCW does not start syncs, scans (including the Okta captures), CSV imports or evidence package builds, and says why. Reading the archive, Settings, credentials, upgrades, restore, sign-in, System health and **Check now** keep working. Turning it off with no working sign-in: `sudo ocw-updater storage require off` (audited, with a warning in System health). If the storage settings file cannot be read, OCW treats the requirement as on and says so. Settings then refuses changes. If you cannot restore the file from a backup, `sudo ocw-updater storage require off` keeps it beside the original as `storage_policy.json.unreadable-<UTC date and time>` (look there to recover a declaration; nothing is deleted), writes a fresh file with the requirement off, and audits both steps. The old file's declaration and acknowledgements are not carried over. If the file cannot be kept or the new one cannot be written, nothing is changed and the command exits with an error. The one exception is a file that had to be moved (an owner other than the application account, a directory or a link) and cannot be moved back after the write failed: the message then names the kept file and says the requirement is off, and OCW audits it and sends the alert.

**Installing.** A fresh install or a migration prints the status before anything is written and asks `Continue on unencrypted storage? [y/N]` (or `Continue?` when it cannot tell). With `--yes` it refuses unless you also give `--yes-unencrypted-storage`. The answer is kept in `install-acknowledgement.json` and imported into the audit log at the first start.

**What this covers.** Disk encryption protects data on a disk that is switched off, removed or copied. It does not protect data while the server is running: anyone who can sign in to the server, or to OCW, can read it. Pre-upgrade copies of the archive are kept on this server unencrypted, in a folder only root can read, and the newest 3 are kept (older ones are removed after an upgrade; the install-time copy of the settings file is deleted once the install worked). The disk they are on is their only protection. Backups you make are yours to encrypt.

**Limits.** OCW cannot see below a virtual machine or a cloud volume, or a self-encrypting drive; it does not follow ZFS on top of LUKS, fscrypt or swap and temp folders yet; Windows detection rests on a value Microsoft does not document and counts only value 1; a requirement stops only new data; and rolling back to an older release ignores the storage settings, so the requirement is not enforced after a rollback.

## Uninstalling

`sudo bash get-ocw.sh --uninstall --keep-data` (or `sudo server/install.sh --uninstall --keep-data` from the installed release) stops and
removes the services, the `ocw-updater` command, `/opt/opa-compliance-wizard`, the staging account, its downloads and its pip cache (`/var/cache/ocw-updater`), and the nginx
site (it keeps the site while an additional login gate exists, because those sites reuse its rate-limit zone), after you type
`UNINSTALL`. It **keeps** everything that holds your data or settings, so installing again finds them:

| Kept | Path (defaults) |
|---|---|
| The archive, audit log, access control, environments, upgrade backups and the application account's home with its keyring | `/var/lib/opa-compliance-wizard` |
| The settings file (with the generated secrets) and the login gate's session key | `/etc/opa-compliance-wizard.env`, `/etc/opa-secrets-wizard-session.key` |
| The TLS certificate and key | `/etc/nginx/ssl/opa-secrets-wizard.crt` and `.key` |
| The application account, the distribution packages, every `*.migrated-*` file and the directory of a legacy install | `ocw` (`userdel`), `apt` |

An evidence package built in the last 15 minutes may still be in `packages/` under the data directory; it is temporary and holds
personal data, so delete that folder together with the rest when you remove the data.

**Removing the data too is a manual step**, on purpose: it deletes the only copy of evidence that may be older than Okta's own log
retention. Make a backup first (see [Backups and restore](#backups-and-restore)), then remove the paths above yourself when you are sure.
Additional login gates (`opa-auth-gate-*`, their environment files, sites and session keys, `cloudflared`) were created by
`setup-second-gate.sh` and are left alone: remove them first.

## Running it as a CLI instead

Since 5.62.0 the folder-creation command line is part of the **Folder Builder add-on**, not of the main download
([The Folder Builder add-on](folder-builder-addon.md)); `python create_secret_folders.py` only says so. With the add-on installed
(`python launch.py addon install folder-builder`, or the server's `sudo ocw-updater addon install folder-builder`), run it from the
add-on's folder with `python -m ocw_addon_folder_builder.cli` in place of `python create_secret_folders.py` everywhere below.
Everything below is a second, independent way to use the add-on's folder-creation engine: a scriptable command-line tool, separate from
the dashboard above. Same engine code, no dashboard required. Unlike the dashboard it has no second factor and no separate write
credential: it uses the four values you give it, so give it the credential you would give the add-on.

## CLI Setup

The CLI needs the four OPA credentials available via one of three
resolution sources (see the main [README](../README.md)'s "Security:
encrypted credential storage" section for the full priority order).
Easiest is to just use the dashboard once (see
[Environments](features.md#environments-dev--uat--prod-etc)) — the CLI
will then automatically follow whatever you activated there. To set them
up independently of the dashboard:

**OS environment variables:**
```bash
export OPA_BASE_DOMAIN="yourorg.pam.okta.com"   # or *.pam.oktapreview.com etc.
export OPA_TEAM_NAME="yourteam-pam"
export OPA_KEY_ID="<service user API key ID>"
export OPA_KEY_SECRET="<service user API key secret>"
```

**Or a local `.env` file** (legacy, plaintext, fully opt-in): copy
`.env.example` to `.env` and fill in the same four values. Real OS
environment variables always take priority over it if both are set.

Auth is a two-step exchange: the script POSTs `key_id`/`key_secret` to
`/v1/teams/{team}/service_token` to get a short-lived bearer token,
then uses that token (`Authorization: Bearer ...`) for every
subsequent call. If a call ever gets a 401, the script refreshes the
token once automatically and retries.

## CSV format

One row per **leaf** folder. `path` uses `/` to express nesting; any
depth is supported. Missing intermediate ancestors are created
automatically (with a blank description, unless you also give that
ancestor its own row).

```csv
path,description
Prod-Servers,Top-level prod credentials
Prod-Servers/DB,DB tier creds
Prod-Servers/DB/Postgres,Postgres-specific
Prod-Servers/App,App tier creds
```

See `folders_template.csv` for a ready-to-edit starting point.

**Folder name character rule (enforced by OPA, validated locally
before any API call):** names may contain only letters, digits, `.`,
`_`, and `-` — no spaces or other punctuation. The script checks every
path segment up front and refuses to run (listing every offender) if
any name violates this, rather than failing midway through a run.

## CLI Usage

Dry-run (default — no changes made, just a preview):

```bash
python create_secret_folders.py \
  --csv folders_template.csv \
  --resource-group-id <resource_group_id> \
  --project-id <project_id>
```

Actually create the folders:

```bash
python create_secret_folders.py \
  --csv folders_template.csv \
  --resource-group-id <resource_group_id> \
  --project-id <project_id> \
  --execute
```

Output: prints an indented tree marking `[exists]` vs `[will create]`
for every path. When run with `--execute`, also writes a results CSV
(`--output`, default `folders_result_<timestamp>.csv`) with columns
`path,folder_id,status,error_message` — `status` is one of `created`,
`skipped_exists`, or `error`. The output file must not exist already unless you add `--force`.


## Serving a second Okta org (optional, 5.38.0+)

One server can sign people in through two Okta orgs, sharing the same app
and data: a second `auth_gate.py` instance with its own settings, and an
nginx site per hostname. The first gate, its env file and nginx site are
untouched.

**Set it up with `server/setup-second-gate.sh`** (5.38.1), as the app user. On a server
made by the installer, run it from the installed release
(`/opt/opa-compliance-wizard/current/server/setup-second-gate.sh`); on an older in-home install it is in your
checkout. The script uses the account that runs it as the new gate's account (it owns the new settings file and
key folder) and calls `sudo` itself, so that account needs `sudo`; the application account the installer
creates (`ocw`) has no login shell, and the script has not been adapted to it, so check the plan it prints
before you accept:

```bash
mkdir -p ~/.opa-setup && chmod 700 ~/.opa-setup
# put the new Okta app's client secret in ~/.opa-setup/<name>-client-secret (chmod 600)
bash /opt/opa-compliance-wizard/current/server/setup-second-gate.sh \
  --name <name> --org-url https://<org or custom domain> --auth-server org \
  --client-id <Okta client id> --admin-group <Okta group id> --origin https://<hostname> \
  [--port 8768] [--listen 127.0.0.1:8080] [--allow-public-listen] [--tunnel]
```

`--listen` must be a loopback address (`127.x.x.x`) unless
`--allow-public-listen` is also given (5.40.5+): the generated site speaks
plain HTTP and expects TLS to end in front of it.

It asks for sudo and for the read-only Okta admin-check token (hidden),
backs up first, and is safe to re-run. What it creates:

- `/etc/opa-compliance-wizard-<name>.env`: that org's `OKTA_ORG_URL`,
  `OKTA_OIDC_CLIENT_ID`, `OKTA_ADMIN_GROUP_ID`, `DASHBOARD_ORIGIN`,
  `OKTA_ENV_NAME` (its own keyring namespace), `OKTA_AUTH_SERVER`,
  `OPA_SESSION_KEY_PATH` (its own key: neither gate accepts the other's
  sessions), `OPA_ACCESS_CONTROL_PATH` (its own access control: admin group =
  `--admin-group`, sign-in restricted to it), plus the same
  `KEYRING_UNLOCK_PASSWORD` and
  `NGINX_PROXY_SECRET` as the main file.
- systemd unit `opa-auth-gate-<name>` (copy of the main unit on another
  port); on an install that still uses the old in-place layout it also adds the sudoers grant `server/deploy.sh` needs.
- nginx site `opa-<name>` built by `server/nginx_second_site.py` from the
  live main site: same rules, listening on `--listen` (loopback by default,
  for a Cloudflare Tunnel; TLS ends in front of it), sign-in routes pointed
  at the new gate. `deploy.sh` doesn't manage this file.
- The hostname added to `EXTRA_ALLOWED_ORIGINS` for `serve.py`.

**Access control is main-org-only (GATE-04, 5.39.4+).** `serve.py` shares
one backend across every gate and has no notion of which gate authenticated
a request, so an admin in the SECOND org's admin group would otherwise be a
full admin of the shared backend -- including the MAIN org's own
`access_control.json` (its admin group, user group, and `restrict_login`).
`server/nginx_second_site.py` closes this at the edge: the generated site
for an additional gate answers `403` on `/api/access_control` (read and
write) instead of proxying it, so that route is reachable only through the
main gate's own site. There is no per-gate equivalent to redirect it to --
the dashboard's Access control page only ever edits the one, default file.

**Shared permissions and archive purges are main-gate-only too (SP-5,
5.43.0).** The same way, the generated site answers `403` on
`/api/shared_permissions` (read and write) and `/api/archives` (the
orphaned-archive list and purge), and on any `DELETE` whose raw query
string mentions `purge` or carries a percent-escape -- deleting an
environment together with its archive (`?purge_archive=1`); a location
can't match a query string, so that one is a server-level check on the
request exactly as sent, before any location. Ordinary deletes (the UI
sends at most `?id=<uuid>`) pass. (`serve.py` also refuses any `/api/`
path with a `.` or `..` segment, so nginx's normalised path and the one
it routes on can't differ.) Admins change these settings
from the main gate's site. A site generated before 5.43.0 has none of
these blocks (nor the `X-Auth-Issuer` forwarding per-user exceptions need)
until it is rebuilt as described below.

`server/deploy.sh` restarts every enabled `opa-auth-gate-*` unit after the
main gate, so deploys keep both gates on the same code.

**Environments changes through an additional gate (5.42.0).** The
generated site keeps the main site's `/api/environment_changes/save`
step-up location (pointed at the additional gate, which serves `/step-up`
the same way), so its users approve Environments changes with their own
org's MFA. A site generated before 5.42.0 doesn't have that location: there
those changes are refused (`"reason": "step_up_unavailable"`) until the site
is rebuilt as described below -- serve.py accepts the save only with a
header that location alone sets. An admin of the additional org's admin
group is otherwise an admin of the shared backend (audit log, banner);
since 5.43.0 the shared-permission settings and archive purges are not
reachable through that site (above).

**The generated site is a snapshot.** It is built once from the live main
site and `deploy.sh` never updates it, so changes to the main template
(e.g. 5.40.5's security headers and sign-in rate limit) reach an additional
gate's site only when you rebuild it: run
`sudo bash /opt/opa-compliance-wizard/current/server/install.sh --regenerate-second-sites`
(5.50.0+). It rebuilds the nginx site of every additional login gate (`opa-auth-gate-*`) from the live main site
with this release's deny rules, runs `nginx -t` first and puts the old site back if nginx refuses it. (Before
5.50.0 the way was to remove `/etc/nginx/sites-available/opa-<name>` and `/etc/nginx/sites-enabled/opa-<name>` and
re-run the same `setup-second-gate.sh` command; every other step is skipped.) Behind a tunnel every request reaches nginx from `127.0.0.1`, so
the per-address sign-in rate limit is shared by everyone using that site.

## Host status for monitoring (optional, 5.39.0+)

`server/host_status.py` reports the server's health as JSON at `GET /__status`, on
`127.0.0.1:8790` only: OS, uptime, load, memory, disk, the state of the systemd services you list,
pending apt updates (security counted separately), reboot-required, the app's version and an
overall `state` (`ok` / `warn` / `down`). It holds no secrets and takes no input.

    bash server/setup-host-status.sh --services "nginx opa-compliance-wizard opa-auth-gate cloudflared"

Publish it only behind an access gate. With a Cloudflare Tunnel, add an ingress rule for your
hostname with path `^/__status$` → `http://127.0.0.1:8790` **above** the hostname's main rule, with
the same `originRequest.access` settings, so Cloudflare Access protects it like the rest of the
site; a monitor can then read it with an Access service token. `server/deploy.sh` restarts the
service on every deploy once it's installed.
