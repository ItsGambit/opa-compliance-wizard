# Monitoring OCW

How to tell that your server is healthy, how to be told when it is not, and where to look. This guide is for the person who runs the
server. To find the cause of a problem you already have, see [Troubleshooting with the diagnostics bundle](troubleshooting.md). What the
pages do is in [Features](features.md); the settings file and the service are in the [Hosting reference](hosting.md).

Everything here is for **administrators** (the people in the admin group). Other signed-in people see only a notice bar when part of the
app is failing, and a reference number on an error.

## What to watch, in order

1. **System health** (menu: Admin > System health). One page, one word per item. Look here first.
2. **An alert to your own chat or mailbox**, so you do not have to look ([Alerts](#alerts)).
3. **An outside check on `/healthz`**, because a server that is not running cannot tell you it is down ([What the app cannot do](#what-the-app-cannot-do)).
4. **Logs** (menu: Monitor > Logs), when something is wrong and you need the detail.

## System health

The page lists the server's own state in ten sections. It is built from the server's memory, needs no Settings unlock and shows no
secret, host name, team name or key id, so it still opens when the archive database does not. **Check now** runs the checks on request.
**Copy summary** copies a plain-text version, with no names, for a ticket. On the Overview, administrators also see a one-line summary
("System health: Warning (2 items). Open").

Every item has exactly one status word, with an icon, so colour is never the only signal:

| Word | Meaning |
|---|---|
| **OK** | Checked and within limits. |
| **Warning** | Working, but heading for trouble or partly failing. Act this week, or today when the page gives a time. |
| **Critical** | Failing now, or about to (within 2 hours). Act now. |
| **Unknown** | It could not be checked. The page says why. |
| **Off** | A feature you have not turned on. It does not count against the page. |

The page's overall state is its worst item, leaving out Off. Every item also shows its reading in plain numbers, when it was last
checked and, unless it is OK, **what to do**. Items that move (open files, connections, memory, disk, database size) show a 24-hour
trend line and, when one is rising toward its limit, "at this rate the limit is reached in about N hours".

### Items and when they change state

| Section | Item | Warning when | Critical when | What to do |
|---|---|---|---|---|
| Process | Uptime, version and start reason | Restarted more than 3 times in an hour | An unexpected stop followed by another within 10 minutes | Open Logs at the time of the stop; download diagnostics. |
| | Open files | Over 50% of the limit, or projected to reach it within 24 hours | Over 80%, or within 2 hours | Restart the service at a quiet time, check for an update, send diagnostics. |
| | Archive connections | Over 32, or rising for 30 minutes with no job running | Over 128 | As above. |
| | Threads | Over 200 | Over 500 | As above. |
| | Memory | Over 1 GB, or up more than 20% an hour for 3 hours | Over 90% of the service's memory limit, when one is set | Restart at a quiet time; send diagnostics. |
| | CPU | Over 90% for 15 minutes | | See which job is running (Background jobs). |
| | Unexpected errors | More than 5 in an hour | More than 50 in an hour, or any resource error | Open Logs filtered to errors. |
| | Log writer | Any line dropped | The log file cannot be written | Check free disk and the logs folder's permissions. |
| Archive database | Opens and writes | Slower than 1 second | Fails | Check disk, permissions and open files. |
| | Size and write-ahead file | The write-ahead file over 256 MB for 30 minutes | | A long read is holding it; restart at a quiet time. |
| | Schema version | | Not the version this release expects | Do not edit the database; finish or roll back the upgrade ([Upgrading](upgrading.md)). |
| | Integrity check | Older than 8 days, or stopped at its time limit | Failed | Stop refreshes and restore the last good copy ([Backups](hosting.md#backups-and-restore)). |
| Disk | Free space on the data volume | Under 15% of the volume, or full within 7 days at the current rate | Under 5%, or full within 24 hours | Free space or grow the volume; lower the log retention. |
| | Logs folder | | | Shows the folder's size against its cap. |
| Background jobs | Scheduler | | No tick for 3 poll intervals | Restart the service; send diagnostics. |
| | Each job (scheduled refresh, System Log sync, scans, heat-map roll-up, pruning, evidence package builds, update check, scheduled upgrade, integrity check, self-checks) | Last run failed, or a scheduled run is more than 2 intervals late | 3 failures in a row | Open the matching lines in Logs. |
| Okta and OPA connections | One item per vendor | The last call failed | Sign-in refused on the last 3 calls | Check the credential in Settings, and the vendor's status page. |
| Updater | State | The last upgrade rolled back | An upgrade stuck over 30 minutes, or a failed rollback | See [Upgrading](upgrading.md). |
| | Update check | Failing for 3 days | | Check outbound access to the release host. |
| Time | Clock | Over 60 seconds from the vendor's clock | Over 300 seconds | Turn on time sync on the server. Sign-in fails with a wrong clock. |
| | Time zone | | | Information only. Schedules run in UTC. |
| Runtime | Python, SQLite | Python newer than this release was tested on | Older than the minimum | Install a supported version. Python 3.9 shows as OK with a note. |
| Alerting | Each channel | The last delivery failed | 3 failures in a row | Send a test from Settings. |
| Last restart | Why the server last started | An unexpected stop in the last day | | Open Logs at that time. |

**How these are read.** The connection items come from the calls the app already makes (last success, last failure, status code); the
page never calls Okta or OPA on its own to measure them, so a quiet server shows "last answered 4 minutes ago", not a live test. The
clock check compares the server's clock with the `Date` header of the latest vendor answer; there is no time-sync client and no new
outside address. The thresholds above are fixed in this version. Planned for 5.60.0 and not in this version: rate-limit headroom, the
token's age, the site certificate and the settable thresholds.

### The checks behind it

A separate thread (so a stuck scheduler is noticed, not hidden) runs: a **start-up check** before the port opens (versions, data folder,
log file, archive and its schema, free disk, open-file limit, clock; at most 5 seconds; a failure starts the server in degraded mode and
says why), a **one-minute check** of open files, connections, threads, memory, CPU and the log writer's queue, a **15-minute check**
(a test write to the archive, the write-ahead file, disk, job lateness, updater and alert state) and a **daily integrity check** at
03:30 server time that stops by itself after 120 seconds (the item then reads "Unknown: stopped at its time limit"; run SQLite's
`PRAGMA quick_check` by hand at a quiet time). The 24-hour record of readings is kept in memory only, so it starts again after a restart.

### The spare open files

At start the server keeps 16 spare open files. When the server runs out of open files it gives them back, so it can still show its
error page, send an alert and build the diagnostics file at that moment; it takes them again when use falls under 50%. A slow leak is
caught by the **trend**, hours earlier: with open files rising it shows as Warning in the first hour. The shipped service sets the
limit to 8,192 (`LimitNOFILE=8192`), which gives a leak days instead of hours; it does not replace the warning.

## The bar under the top bar

When part of the app cannot work (the archive cannot be opened, the disk is nearly full, a vendor cannot be reached, the scheduler has
stopped) a bar under the top bar says so on every page, for everyone, in words that fit the reader. Viewers see that parts are not
working and that evidence is not affected; administrators see the cause and a link to System health. It stays while the problem does,
and says "Everything is working again." for ten seconds when it clears. Pages that do not need the failing part keep working; pages
that do show a panel that loads by itself when the part is back. The browser reads `/api/status` every 30 seconds while the page is open.

## Alerts

Settings > Alerting (administrators, behind the Settings unlock; on a server every save asks for a fresh MFA approval and is written to
the Audit Log). **Off until you save a destination.**

| Channel | How it is sent |
|---|---|
| **Webhook** | An HTTPS POST of JSON, in one of three formats: **Generic** (`text`, `severity`, `condition`, `state`, `instance`, `opened_at`, `reference`, `url`), **Slack-compatible** (`text`) or **Teams workflow**. The address is a secret: it is kept in the credential store, never shown again (the page shows only its host and "Replace"). The Teams message is plain text in this version. |
| **E-mail** | SMTP with STARTTLS or implicit TLS, an optional sign-in, plain text, up to 5 recipients. The password is kept in the credential store and never shown again. |

Syslog is planned for 5.60.0.

**When an alert is sent** (each can be turned off):

| Condition | Severity | Opens when |
|---|---|---|
| A System health item is Critical | Critical | On 2 checks in a row |
| A System health item is Warning | Warning | It stays Warning for 15 minutes |
| The archive database is unavailable | Critical | 2 checks in a row |
| Stopped unexpectedly and restarted | Warning | At the next start |
| A scheduled refresh failed | Warning | 2 runs in a row (you can set 1 to 5) |
| An upgrade failed or rolled back | Critical | At once |
| The settle check after an upgrade did not pass | Warning | At once |
| Unexpected errors | Warning or Critical | More than 5, or more than 50, in an hour |
| An update is available | Info | Off by default |

**How messages behave.** One message when a condition opens, a reminder while it stays open (Critical every hour, Warning every 6
hours; both can be changed) and one when it has been clear for 10 minutes, so a flapping check does not chatter. At most **20 messages
an hour and 100 a day** across all channels; past the limit one message says "More alerts were held back. Open System health." and the
rest are counted, not sent. **Quiet hours** (a daily window in the server's zone or a named one, optional days) hold Warning and Info
and send them as one summary when the window ends; Critical ignores quiet hours unless you change that. **Send a test** on each channel
sends "Test alert from OPA Compliance Wizard. If you can read this, alerts to this channel work. Nothing is wrong." and tells you
whether it arrived ("Delivered.", "The server answered 403. Check the address.", "No answer within 5 seconds."); the other side's reply
is never shown or logged. One test per channel every 30 seconds.

**What a message holds:** the severity, one plain sentence, what to do, when it opened, a reference and, if you leave "Include a link"
on, a link to System health built from the **site address** you enter in the same section. **It never holds** names, e-mail
addresses, environment or tenant names, host names other than that link, tokens, log lines or error text. The **Instance label** (up to
40 characters) is the one free-text field; it is sent to the destination, so put nothing private in it.

**Delivery.** Messages wait in a small durable outbox (`logs/alerts-outbox.jsonl`) and one sender thread tries each three times, after
5 seconds, 30 seconds and 2 minutes, with 5-second connect and read limits. A failed one is shown on System health. Sending never
opens the archive, so alerts still leave when the archive is the problem.

**Where a webhook may go.** HTTPS only. Redirects are not followed. The address is looked up once and the connection goes to that
address. Loopback and link-local addresses (including cloud metadata addresses) and the app's own port are refused. Private network
addresses are allowed, because self-hosted chat and alert tools live there; if that is not what you want, do not point a webhook at
one. A message is at most 28 KB.

### What the app cannot do

**A dead process cannot send an alert.** Point a second, independent check at `GET /healthz` (for example your monitoring tool, or a
free uptime service) and have it page you when it fails. `/healthz` answers without signing in. From a caller that did not come through the proxy it says only `ok` or `degraded`; on the
loopback address it also reports the version, each check and the self-check word. A "still alive" ping and a hook that fires when the service fails are planned (5.61.0).

## The log

The server writes a structured log, so you can ship it, search it and read it without the app.

| | |
|---|---|
| **File** | `logs/app.jsonl` in the data folder (on a server made by the installer, `/var/lib/opa-compliance-wizard/logs/`), mode 0600 in a 0700 folder. |
| **Format** | One JSON object per line, UTF-8, schema version 1. |
| **Rotation** | At 10 MB the file is renamed with its time and compressed (`app-<time>.jsonl.gz`). |
| **Kept** | At most 100 MB in total and 30 days, whichever limit is reached first deletes the oldest file. Both, and the rotate size, are settings (Settings > Logging). |
| **Low disk** | Under 1 GB free the writer stops writing Info lines and keeps warnings and errors, and says so once. |
| **Level** | Info by default. Debug adds detail and switches itself back to Info after 1 hour. |
| **Request lines** | All requests (default), or only failed and slow (over 2 seconds) ones. Successful health checks and status polls are written as one summary line per route a minute. |
| **Sign-in gate** | `logs/gate.jsonl`, the same format. Downloadable with the other logs; shown on the Logs page in 5.60.0. |
| **Journal or console** | The same line for warnings and above and for start, stop and job start and finish. Routine requests and Debug go to the file only, because the host's journal has its own size and rate limits that the app cannot set. |
| **Disk use** | Under 150 MB at the defaults. The logs folder is not in the pre-upgrade copy (that copy is the archive database only). |

**Fields** (a line carries only the ones that apply): `v`, `ts` (UTC, milliseconds), `level` (`DEBUG`, `INFO`, `WARN`, `ERROR`,
`CRITICAL`), `component`, `event` (a stable code such as `request.completed`; calls not yet converted use `legacy`), `msg` (a plain
sentence), `correlation_id` (the **reference**), `route`, `method`, `status`, `ms`, `job`, `outcome` (`ok`, `failed`, `partial`,
`cancelled`, `skipped`), `rows`, `env` (the environment's display name), `actor_ref` (8 hex characters, a keyed hash of the person; the
Audit Log says who), `err`, `kind`, `err_msg`, `trace` (file, line and function, no source text), `repeat`, `repeat_window_s`, `pid`
and `ver`. `route` is always a **route template** (`/api/environments/:name/okta_admins`), never the address or query. `kind` is one of
`database_unavailable`, `open_files`, `disk_full`, `out_of_memory`, `vendor_api`, `timeout` or `bug`. The same error more than 5 times
in 60 seconds is written 5 times and then once a minute with `repeat: N`.

**If you used to read the journal:** the level `SUCCESS` is now `INFO` with `outcome: "ok"`, and timestamps carry real milliseconds.
Read the journal with `journalctl -u opa-compliance-wizard` (warnings, start and stop, job lines), and the file for the rest. To ship
the file, point your log shipper at `logs/app.jsonl*`; each line is already redacted at write time.

### The Logs page

Menu: Monitor > Logs (administrators; no Settings unlock, so it works when the archive cannot be opened).

- **Filters:** level (at least), part of the server, time range (15 minutes, 1 hour, 24 hours or your own), reference, route, event,
  environment and kind. A free-text box searches the sentence and error text only.
- **Reference search:** paste `3f9a-1c2b-77d0` or `3f9a1c2b77d0` into the reference box to search the whole retained log and see the
  request and every line it produced, with a link to the Audit Log entries that carry it.
- **Rows:** time in your zone (the UTC time on hover), level as word and icon, part, message and duration. A row opens to show every field.
  "Copy line" copies the JSON.
- **Live:** a switch that checks for new lines every 2 seconds while the tab is visible and stops by itself after 15 minutes ("Live view
  paused"). Screen readers hear a count of new lines, never each line.
- **Download:** the filtered lines or everything, as `.jsonl.gz`, redacted again on the way out, at most 50 MB, one every 30 seconds per
  administrator. Environment names become placeholders unless you tick **Keep environment names** (off by default).
- A search stops after 5 seconds and says where, so you can narrow the range.

Viewing is recorded in the Audit Log once an hour per administrator, with the filters used (`logs.viewed`); each download is recorded
with the range, the number of lines and bytes, its SHA-256 and whether names were kept (`logs.downloaded`). If the Audit Log cannot be
written, the view or download still goes ahead and the fact is written to the log itself. A **Reference** in any in-app error notice
links here for administrators and is plain text, with a Copy button, for everyone else.

## After an upgrade

Administrators see **what changed**: the entries of the changelog between the old and the new version, read from the file that shipped
with the release (nothing is fetched). For the next 30 minutes the server compares itself with how the old version behaved (open files,
errors, archive connections, memory, failed jobs) at 1, 5, 15 and 30 minutes. If it is using clearly more, System health shows a Warning
that says to roll back from Updates or restart and watch, and, if alerts are on, one message says the same. A server that restarts
during the 30 minutes does not finish the check.

## Planned, not in this version

- **5.59.1:** the Activity timeline (what the server did and when, linked to the Audit Log).
- **5.60.0:** a metrics endpoint for Prometheus-style tools (off by default, bearer token), syslog, the "not answering" page, certificate,
  rate-limit and token-age items, settable thresholds, hourly history on disk.
- **5.61.0:** a "still alive" ping, a service-failure hook.

These are not available yet; nothing in the app refers to them.
