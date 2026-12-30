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
| **Critical** | Failing now, or about to (an item with a time to the limit: under 4 hours). Act now. |
| **Unknown** | It could not be checked. The page says why. |
| **Off** | A feature you have not turned on. It does not count against the page. |

The page's overall state is its worst item, leaving out Off. Every item also shows its reading in plain numbers, when it was last
checked and, unless it is OK, **what to do**. Items that move (open files, connections, memory, disk, database size) show a 24-hour
trend line and, when one is rising toward its limit, "at this rate the limit is reached in about N hours".

### Items and when they change state

| Section | Item | Warning when | Critical when | What to do |
|---|---|---|---|---|
| Process | Uptime, version and start reason | Restarted more than 3 times in an hour | An unexpected stop followed by another within 10 minutes | Open Logs at the time of the stop; download diagnostics. |
| | Open files | Over 50% of the limit, or projected to reach it within 24 hours (clears when more than 30 hours away) | Over 80%, or the limit under 4 hours away while the figure is climbing steadily (it clears when more than 5 hours away; a one-off jump that then stays flat is Warning, not Critical) | Restart the service at a quiet time, check for an update, send diagnostics. |
| | Archive connections | Over 32, or rising for 30 minutes with no job running | Over 128 | As above. |
| | Threads | Over 200 (clears at 180) | Over 500 (clears at 450) | As above. |
| | Memory | Over 1 GB (clears under 0.9 GB), or up more than 20% an hour for 3 hours | Over 90% of the service's memory limit, when one is set (clears under 81%) | Restart at a quiet time; send diagnostics. |
| | CPU | Over 90% for 15 minutes | | See which job is running (Background jobs). |
| | Unexpected errors | More than 5 in an hour. **Writes to the archive or the Audit Log that failed (a full disk, a lock) are counted here too**, and the reading says how many | A storm of errors from several routes | Open Logs filtered to errors. |
| | Log writer | Any line dropped | The log file cannot be written | Check free disk and the logs folder's permissions. |
| Archive database | Opens and writes | Slower than 1 second | Fails. **Checked every minute by really opening and reading the archive file as the service account**: a file whose owner or mode was changed while the server ran (owned by root, mode 0000) is Critical at once, with the cause named ("owned by another account, mode 0000"), the red bar, the bell and an ERROR line, although the connections already open still work | Check disk, permissions and open files. |
| | Archive lock | Another process has held the archive's write lock for 30 seconds or more (writes are waiting). Clears 2 minutes after the last sign | Writes were lost to it | Find the holder (a backup tool, a command-line session, a second copy of the app) with `fuser -v` on the file and stop it. |
| | Size and write-ahead file | The write-ahead file over 256 MB for 30 minutes | | A long read is holding it; restart at a quiet time. |
| | Schema version | | Not the version this release expects | Do not edit the database; finish or roll back the upgrade ([Upgrading](upgrading.md)). |
| | Integrity check | Older than 8 days, or stopped at its time limit | Failed | Stop refreshes and restore the last good copy ([Backups](hosting.md#backups-and-restore)). |
| Disk | Free space on the data volume | Under 15% (or 5 GB) of the volume, or full within 7 days at the current rate (clears 10% above the floor) | Under 5% (or 1 GB), or full within 24 hours (clears 10% above the floor) | Free space or grow the volume; lower the log retention. |
| | Logs folder | | | Shows the folder's size against its cap. |
| Background jobs | Scheduler | | No tick for 3 poll intervals | Restart the service; send diagnostics. |
| | Each job (scheduled refresh, System Log sync, scans, heat-map roll-up, pruning, evidence package builds, update check, scheduled upgrade, integrity check, self-checks) | Last run failed or **incomplete** (the reading gives the reason, for example "Okta calls failed (3)"), or a scheduled run is more than 2 intervals late | 3 failures in a row | Open the matching lines in Logs. |
| Okta and OPA connections | One item per vendor | The last call failed | **The same rule for both**: the last answer was a refused credential (401 or 403). The reading says "Credentials rejected: rotate the token" (Okta) or "key" (OPA) | Check the credential in Settings, and the vendor's status page. |
| Updater | State | The last upgrade rolled back | An upgrade stuck over 30 minutes, or a failed rollback | See [Upgrading](upgrading.md). |
| | Updater watcher | "The updater has not reported for <n> hours." (the readiness file is older than 49 hours, two daily runs missed); "The updater's readiness record can't be read." (unreadable, oversized or a link); Info "The updater reports its readiness after its next run." before the first run | "The updater has not reported for <n> days." (older than 8 days); "The updater has not reported since it was installed, more than a day ago." (no readiness file 26 hours after the install marker `updater-installed.json` was written; a server with no updater has neither file and no row); "The updater's readiness record is dated ahead of this server's clock, so it can't be used yet."; "The updater has not picked up the request from <time>." (a request in the inbox waited more than 10 minutes, counted from the end of an upgrade that was running); "The updater's inbox for requests from this page can't be used (<problem>). Requests from this page wait until it is put right." (Critical; the problem is one of: the folder is missing, belongs to the wrong account, has the wrong permissions, is not a plain folder; root puts the first three right on its next run when it can, and the row stays until it has); "The updater's watcher is not running (<what>). Upgrades and storage checks stop until it runs." (the unit that starts upgrades is stopped or its last run failed). The same file tells the app whether the inbox works and whether the backup folder's service setting is in place; a failure of either raises its own alert. | On the server, run: `sudo ocw-updater status`. |
| | Update check | Failing for 3 days | | Check outbound access to the release host. |
| Time | Clock | Over 60 seconds from the vendor's clock | Over 300 seconds | Turn on time sync on the server. Sign-in fails with a wrong clock. |
| | Time zone | | | Information only. Schedules run in UTC. |
| Runtime | Python, SQLite | Python newer than this release was tested on | Older than the minimum | Install a supported version. Python 3.9 is below the minimum since 5.69.0. The Platform support item (Runtime) warns about 3 months before a platform stops getting security fixes, and after it has. |
| Alerting | Each channel | The last delivery failed | 3 failures in a row | Send a test from Settings. |
| Last restart | Why the server last started | An unexpected stop in the last day | | Open Logs at that time. |

**How these are read.** The connection items come from the calls the app already makes (last success, last failure, status code); the
page never calls Okta or OPA on its own to measure them, so a quiet server shows "last answered 4 minutes ago", not a live test. The
clock check compares the server's clock with the `Date` header of the latest vendor answer; there is no time-sync client and no new
outside address. The thresholds above are fixed in this version. Planned for 5.60.0 and not in this version: rate-limit headroom, the
token's age, the site certificate and the settable thresholds.

The self-check and the alert loop show as two rows: **Health checks** ("Running." or "Stopped <duration> ago, so this page is not being updated.") and **Alert sender** ("Running." or "Stopped <duration> ago, so alerts are not being sent."). A good backup closes its failed-backup alert in the same pass, so the alert does not wait for the 10-minute clear; the Background jobs row for backup shows the last run only, and the Backup result row owns lateness and failure.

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

### What the open-files and memory warnings do and do not say

The server logs one `[health]` line a minute (open files by kind against the limit, database connections, threads, memory). A rising
figure is only called a leak when it matters: nothing is judged in the first 10 minutes after a start (a server that has just started
loads its caches and grows for a while); open files and database connections warn only when the limit would be reached within 24 hours
or use is over 80%; memory must keep rising for 15 minutes, by at least 100 MB. If the open-file limit of the running server changes
(a resource-limit tool, a service override), one warning says from what to what. The open-files item itself warns over 50% of the limit
and is critical over 80%, whatever the trend, and the red bar shows the same figure.

## The bar under the top bar

When part of the app cannot work (the archive cannot be opened, the disk is nearly full, a vendor cannot be reached, the scheduler has
stopped) a bar under the top bar says so on every page, for everyone, in words that fit the reader. For an administrator, while the
server reports a critical condition (out of open files, the archive would not open, a full disk, out of memory) the bar is the red bar of
5.58.2, with the **Download diagnostics** button: one bar, never two. A condition ends as soon as the server is healthy again (the disk has
room, the open files are back under half the limit, the archive opens), and in any case five minutes after its last error. Viewers see that parts are not
working and that evidence is not affected; administrators see the cause and a link to System health. It stays while the problem does,
and says "Everything is working again." for ten seconds when it clears. Pages that do not need the failing part keep working; pages
that do show a panel that loads by itself when the part is back. The browser reads `/api/status` every 30 seconds while the page is open.

## Alerts

Settings > Alerting (administrators, behind the Settings unlock; on a server every save asks for a fresh MFA approval and is written to
the Audit Log). **Off until you save a destination.**

| Channel | How it is sent |
|---|---|
| **Webhook** | An HTTPS POST of JSON, in one of three formats: **Generic** (`text`, `severity`, `condition`, `state`, `instance`, `opened_at`, `reference`, `url`), **Slack-compatible** (`text`) or **Teams workflow**. The address is a secret: it is kept in the credential store, never shown again (the page shows only its host and "Replace"). The Teams message is plain text in this version. |
| **Email** | SMTP with STARTTLS or implicit TLS, an optional sign-in, plain text, up to 5 recipients. The password is kept in the credential store and never shown again. |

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
| Unexpected errors | Warning or Critical | More than 5 in an hour (Warning); 20 or more from at least two routes within 5 minutes (Critical, clears 5 minutes after the last one). Resource errors are not counted here |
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

**A stricter check.** `GET /healthz?strict=1` answers 503 (body `degraded`) while the server is degraded: a Critical System health item, a self-check or alert loop that has stopped, or an open backup alert. It answers 200 otherwise. The plain `/healthz` is unchanged, so a load balancer that uses it is not affected.

## Backups

Encrypted backups (Settings > Backups) report through System health and the alert channels, and everything they send is fixed text: it
never holds a folder name, a file name, a label or a login. The kept number is always "the newest N daily backups": the count of daily
backups, not a number of days. This part lists every backup message and row, one for one, and a test compares it with the alert
catalogue in the code, so this page and the server cannot disagree. A value in angle brackets is filled in at the time; see
"Values in the texts".

**Retries.** A scheduled backup that fails is tried again up to three more times within 24 hours of the first try (1, 3 and 7 hours after it; the window can cross midnight UTC). Back up now is never retried, and a pause is never retried.

**Pick a backup time away from the server's own restart.** The default is 02:00 UTC. Debian and Ubuntu `unattended-upgrades` restarts at 02:00 in the server's time zone by default, which is 02:00 UTC on a server set to UTC. A restart during a backup logs `backup.interrupted` and the backup runs again after the server is back, so pick a time at least an hour clear of it.

**Turning the Backup made alert off.** `backup_result` can be turned off in Settings > Alerting. Then a failed backup and each Backup made notice reach only the page and `/healthz?strict=1`, and you lose the record of each backup's sha256 outside the server. Leave it on.

**Strict health.** `/healthz?strict=1` is 5.72.0 and newer. After a rollback to 5.71.x it answers 200 although no backups are made: the Backup made notices stopping is then the signal.

### Backup alerts

The page clears a row at once. A channel's "Resolved" message follows after the condition has stayed clear for 10 minutes, so a folder that flaps does not send a message each time.

Each alert opens when its row is in the state described, and one message says when it clears. "Next step" is the line the alert ends with.

| Alert | Message | What to do | Clears with |
|---|---|---|---|
| Backup failed | Backup failed at <time>: <reason>. Last good backup: <last>. Next try: <next>. | <todo> | Backups are working again: the backup at <time> finished. |
| No backup for 2 days | No backup has finished in the last 2 scheduled runs. Last good backup: <last>. Last try: <reason>. | Open the last failure in Settings > Backups, fix it, then choose Back up now. | Backups are working again: the backup at <time> finished. |
| Missed-backup alert closed | Scheduled backups were turned off, so the missed-backup alert is closed. No backups are being made. | (none) | (none) |
| Schedule on, no backup yet | Scheduled backups have been on since <time>, but no backup has finished yet. | See the last try in Settings > Backups, fix it, then choose Back up now. | Backups are working again: the backup at <time> finished. |
| Backup running too long | A backup has been running since <time>, much longer than usual (<minutes> min). Upgrades and evidence builds wait for it. | Check the disk under the backup folder, then run sudo systemctl restart opa-compliance-wizard | Backups are working again: the backup at <time> finished. |
| Scheduled backups turned off | An administrator turned scheduled backups off. No new backups are made; kept backups stay. | If you didn't expect this, check the Audit Log and turn the schedule on in Settings > Backups. | Scheduled backups are on again. |
| Backup made notice off | The Backup made notice is off for <channel>, so new backups get no sha256 record there. | If you didn't expect this, turn it on in Settings > Backups. | The Backup made notice is on again for <channel>. |
| Key file refused | Backups are paused: the backup key file <words>. | On the server, run sudo ocw-updater backup-key list and follow System health > Storage. | Backups are no longer paused: the key file is accepted again (key file version <version>). |
| Key file went back | Backups are paused: the backup key file went back to an older version. Don't acknowledge it until you know every key in it. | On the server, run sudo ocw-updater backup-key list, then follow System health > Storage. | Backups are no longer paused: the key file is accepted again (key file version <version>). |
| Key file changed | Backups are paused: the backup key file changed without a new version number. Don't acknowledge it until you know every key in it. | On the server, run sudo ocw-updater backup-key list, then follow System health > Storage. | Backups are no longer paused: the key file is accepted again (key file version <version>). |
| Backup settings file lost | Backups are paused: the backup settings file <words>. It was kept beside the old one. | Check the kept file, run the check for each key again in Settings > Backups, then turn the schedule on. | Backups are no longer paused: the schedule is on again. |
| Encryption library | Backups are paused: this server can't make post-quantum backups. Nothing was written. | On the server, run the check shown in System health > Storage. | Backups are no longer paused: the encryption check passes. |
| Folder not writable | The OCW service can't write to the backup folder, so backups fail. | On the server, run sudo ocw-updater backup-destination set <folder>, then sudo systemctl restart opa-compliance-wizard | The OCW service can write to the backup folder again. |
| Folder refused at upgrade | Backups are paused: the last upgrade refused the backup folder (<words>). | Choose a folder that passes, on the server: sudo ocw-updater backup-destination set <folder> | Backups are no longer paused: the backup folder is accepted. |
| Folder permission not checked | The last upgrade could not check the service's permission to write to the backup folder. | On the server, run sudo ocw-updater backup-destination set <folder>, then sudo systemctl restart opa-compliance-wizard | The backup folder permission is checked. |
| Pruning failing | Older backups could not be removed at the last run, so the backup folder keeps growing. | Search Logs for this alert's reference, then check the folder's permissions on the server. | Older backups are being removed again. |
| Schedule check failing | The backup schedule check has failed 3 times in a row. | Search Logs for this alert's reference and send it with a support bundle. | The backup schedule check runs again. |
| Sha256 records not delivered | <count> backups have no sha256 record on <channel>: the messages expired before delivery. | Check the channel in Settings > Alerting, then compare the list in Settings > Backups. | Every backup has its sha256 record on <channel>. |
| Restore staging folder left | A restore staging folder is still on this server. It holds a plain copy of the archive, the keyring and the settings. | If no restore is running, open System health > Storage on the server; it shows the command. | The restore staging folder is gone. |
| Backup status unreadable | Backup status could not be read, so the backup rows are hidden. | Search Logs for this alert's reference and send it with a support bundle. | Backup status can be read again. |
| Pause state unreadable | Backup pause state could not be read. | Search Logs for this alert's reference and send it with a support bundle. | Backup pause state can be read again. |
| Upgrade record untrusted | Backups are paused: the upgrade's record about the backup folder can be changed by accounts other than root. | On the server, run sudo ocw-updater status; the next upgrade rewrites the record. | The upgrade's record about the backup folder is trusted again. |
| Folder not checkable | The backup folder could not be checked (<errno_word>). | On the server, check the folder exists and is mounted, then choose Check now. | The backup folder can be checked again. |

### Backup notices

Notices are one message each, with no clear message. They tell you that something happened.

| Notice | Message |
|---|---|
| Backup made | Backup made: <name> (<size>), encrypted to <n> (<fps>). sha256 <sha>.<removed> |
| Back up now used twice | Back up now was used twice today. If you didn't expect this, check the Audit Log. |
| Key added | Backup key added on the server: <fp> (key file version <version>). New backups use it after it passes its check in Settings > Backups. If you didn't expect this, run on the server: sudo ocw-updater backup-key list |
| Key removed | Backup key removed on the server: <fp> (key file version <version>). New backups can't be opened with it; older backups still can. If you didn't expect this, run on the server: sudo ocw-updater backup-key list |
| Key check locked | The check of backup key <fp> is locked after 5 wrong codes. Start a new check in Settings > Backups. If no administrator entered them, check the Audit Log. |
| Folder changed | Backup folder changed on the server (key file version <version>). New backups go there after the service restarts. If you didn't expect this, run on the server: sudo ocw-updater backup-key list |
| Restored server | This server was restored from a backup made on <date> (OCW <ocw_version>). Alert channels and backup keys are not part of a backup: check the channels in Settings > Alerting, add and check the keys on the server, then turn the schedule on. |
| Kept number lowered | Kept backups lowered on the server from the newest <a> to the newest <b> daily backups. The rest are deleted at the next run. If you didn't expect this, run on the server: sudo ocw-updater backup-key list |
| Backups deleted on the server | <k> backups were deleted on the server with the delete command (<size>)<newest>. Copies kept elsewhere are not touched. If you didn't expect this, check the Audit Log. |
| Backup files gone | <k> backup files are gone from the backup folder and OCW did not remove them (<size>). Check the folder, the storage under it and your off-server copies. |
| Alert sender stopped | Alerts have stopped on this server: the alert sender is not running. Run sudo systemctl restart opa-compliance-wizard, then check System health. |
| More changes in the hour | <n> more changes of this kind in the last hour: see the Audit Log. |

### Values in the texts

| Value | What it holds |
|---|---|
| `<time>` | A date and time in UTC, for example "Dec 29, 02:00 UTC". |
| `<last>` | The time of the last good backup, or "none yet". |
| `<next>` | The time of the next try, or "when you choose Back up now". |
| `<reason>` | The cause of a failure, in the words of the table "Why a backup fails". |
| `<todo>` | The next step for that cause, from the same table. |
| `<minutes>` | How long a running backup has taken, in minutes. |
| `<channel>` | The alert channel: Webhook or Email. |
| `<words>` | Fixed words from the table "Fixed words in the pause alerts". |
| `<version>` | The key file version. |
| `<count>` | How many backups have no sha256 record on the channel. |
| `<errno_word>` | The system's own words for why the folder could not be checked, for example "no such file or directory". |
| `<name>` | The backup's file name, in the form the backup job writes. |
| `<size>` | A size, for example "4.8 GB". |
| `<n>` | A count, or in "Backup made" a count with its unit, for example "2 keys". |
| `<fps>` | The fingerprints of the keys the backup was encrypted to, in groups of four characters ending in "...". |
| `<fp>` | The fingerprint of one backup key: the full 64 characters in "Key added" and "Key removed", the first 16 elsewhere. |
| `<sha>` | The sha256 of the backup file, in full. |
| `<removed>` | When older backups were removed: " Removed N older backups; keeping the newest N daily backups." Empty when none were. |
| `<date>` | A date. |
| `<ocw_version>` | The OCW version the backup was made with. |
| `<a>` | The number of daily backups kept before the change. |
| `<b>` | The number of daily backups kept after the change. |
| `<k>` | How many backups. |
| `<newest>` | When the newest good backup was among them: ", including the newest good one: choose Back up now". Empty otherwise. |

### Why a backup fails

The cause in "Backup failed" and "No backup for 2 days", with the next step that goes with it.

| Cause | Next step |
|---|---|
| this server's cryptography library can't make post-quantum backups | On the server, run the check shown in System health > Storage. |
| the backup key file can't be trusted | On the server, run sudo ocw-updater backup-key list and follow System health > Storage. |
| no backup key has passed its check | Check a backup key in Settings > Backups, then choose Back up now. |
| there is not enough free space | Free space in the backup folder or lower the number kept, then choose Back up now in Settings > Backups. |
| the file written did not read back whole | Check the disk under the backup folder, then choose Back up now. |
| a sync, an evidence build or an upgrade was running | Open the failure in Settings > Backups, then choose Back up now. |
| the backup folder can't be used | On the server, run sudo ocw-updater backup-key list and check the folder, then choose Back up now. |
| backups are paused | Open the failure in Settings > Backups, then choose Back up now. |
| an unexpected error stopped it | Open the failure in Settings > Backups, then choose Back up now. |
| the backup settings file on the server could not be read | Check the kept file, run the check for each key again in Settings > Backups, then turn the schedule on. |
| the backup check secret could not be read | Check the data folder's permissions on the server, then choose Back up now. |
| a backup was already running | Open the failure in Settings > Backups, then choose Back up now. |
| a file in the backup set is one a restore would refuse | Open Settings > Backups to see the file to rename or move, then choose Back up now. |
| the backup folder isn't writable by the OCW service | On the server, run sudo ocw-updater backup-destination set <folder> again, then sudo systemctl restart opa-compliance-wizard |
| the backup folder was refused at the last upgrade | On the server, choose a folder that passes: sudo ocw-updater backup-destination set <folder> |
| the keyring password in this server's settings can't be written into a backup exactly | Use a keyring password of printable characters without quotes, backslashes or #, then choose Back up now. |
| part of the archive's change record could not be read from its copy | Choose Back up now again. If it fails again, send a support bundle: the archive could not be read in full. |
| the backup settings were written by a newer version of the application | Run the newer version again; it reads the backup settings file. |

The **Backup folder** space row (System health > Storage) warns when the folder's free space holds fewer than 3 more backups of the size of the last good one. It is a row on the page only and sends no alert: the failure it warns about does send one (a failed backup). The restore-drill reminder and the "Updater watcher" rows named above follow their own rules in the tables above.

### Fixed words in the pause alerts

The words that fill `<words>` when a backup folder is refused at an upgrade, the backup settings file is lost, or root's backup key file is refused (the last 11 rows).

| Words |
|---|
| the folder is not owned by an account the service can use |
| the folder is a link |
| a folder above it can be changed by the application account |
| the folder is in a place the service is not allowed to write to |
| the folder does not exist |
| the path is not a folder |
| the path is not an absolute path |
| the path is not written in its plain form |
| the folder can be written by its group or by others |
| the application account cannot write to the folder |
| the path has characters a service setting can't carry |
| the folder is too broad: it holds more than backups, such as a system or home folder |
| the path is longer than a service setting can carry |
| could not be read |
| is damaged or not in the form this version writes |
| is missing |
| is not owned by root |
| can be changed by accounts other than root |
| sits in a folder that accounts other than root can change |
| sits in a folder that root does not own |
| is a link, not a real file |
| is not a regular file |
| cannot be read as a backup key file |
| went back to an older version |
| changed without a new version number |
| cannot be trusted |

### Backup rows in System health

The Backups rows in System health (Storage), the alert condition each one belongs to, when it opens and whether it keeps to quiet hours
and the caps. `backup_paused`, `backup_folder` and `backup_setting` are always on; the others can be turned off in Settings > Alerting.
A row that is page only shows on the page and sends nothing. The rows marked `health_warning` use the general System health rule: a
Warning that stays for 15 minutes.

| Row | Alert condition | Opens | Quiet hours and caps |
|---|---|---|---|
| `result` | `backup_result` | at once | kept within the hourly and daily caps |
| `file` | `backup_paused` | at once | always sent, outside quiet hours and caps |
| `state` | `backup_paused` | at once | always sent, outside quiet hours and caps |
| `pq` | `backup_paused` | at once | always sent, outside quiet hours and caps |
| `destination.grant` | `backup_paused` | at once | always sent, outside quiet hours and caps |
| `marker_untrusted` | `backup_paused` | at once | always sent, outside quiet hours and caps |
| `pause_unknown` | `backup_paused` | at once | always sent, outside quiet hours and caps |
| `destination.readonly` | `backup_folder` | at once | kept within the hourly and daily caps |
| `destination.unknown` | `backup_folder` | at once | kept within the hourly and daily caps |
| `grant_unchecked` | `backup_folder` | at once | kept within the hourly and daily caps |
| `schedule_off` | `backup_setting` | at once | always sent, outside quiet hours and caps |
| `no_notice.<channel>` | `backup_setting` | at once | always sent, outside quiet hours and caps |
| `prune_failed` | `backup_prune` | after 15 minutes | kept within the hourly and daily caps |
| `staging` | `backup_staging` | after 15 minutes | kept within the hourly and daily caps |
| `tick_failing` | `backup_ops` | at once | kept within the hourly and daily caps |
| `records_undelivered.<channel>` | `backup_ops` | at once | kept within the hourly and daily caps |
| `health_failed` | `backup_ops` | after 15 minutes | kept within the hourly and daily caps |
| `changed.<kind>.<time>` | none (page only) | | |
| `keep_lowered.<time>` | none (page only) | | |
| `restored_no_channel` | none (page only) | | |
| `waiting.<key>` | `health_warning` | after 15 minutes | kept within the hourly and daily caps |
| `one_key` | `health_warning` | after 15 minutes | kept within the hourly and daily caps |
| `no_channel` | `health_warning` | after 15 minutes | kept within the hourly and daily caps |
| `real_check` | `health_warning` | after 15 minutes | kept within the hourly and daily caps |
| `restore_test` | `health_warning` | after 15 minutes | kept within the hourly and daily caps |
| `schedule_never` | `health_warning` | after 15 minutes | kept within the hourly and daily caps |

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
| **Sign-in gate** | `logs/gate.jsonl` (a second gate: `gate-<port>.jsonl`), the same format. Downloadable with the other logs; shown on the Logs page in 5.60.0. |
| **Journal or console** | The same line for warnings and above, for start, stop and job start and finish, and one `[health]` heartbeat line a minute. Routine requests and Debug go to the file only, because the host's journal has its own size and rate limits that the app cannot set. |
| **Disk use** | Under 150 MB at the defaults. The logs folder is not in the pre-upgrade copy (that copy is the archive database only). |

**Fields** (a line carries only the ones that apply): `v`, `ts` (UTC, milliseconds), `level` (`DEBUG`, `INFO`, `WARN`, `ERROR`,
`CRITICAL`), `component`, `event` (a stable code such as `request.completed`; calls not yet converted use `legacy`), `msg` (a plain
sentence), `correlation_id` (the **reference**), `route`, `method`, `status`, `ms`, `job`, `outcome` (`ok`, `failed`, `partial`,
`cancelled`, `skipped`), `rows`, `env` (the environment's display name), `actor_ref` (8 hex characters, a keyed hash of the person; the
Audit Log says who), `err`, `kind`, `cause` (why the archive failed, see [Why the archive would not open](#why-the-archive-would-not-open)),
`err_msg`, `trace` (file, line and function, no source text), `vendor` (`okta` or `opa`), `category`, `endpoint` and `attempts` (see
[When Okta or OPA fails](#when-okta-or-opa-fails)), `check` and `state` (the System health item that changed and what it changed to),
`channel` (`webhook` or `email`, on alert lines), `problems` and `reason` (on a job's finish line when it was incomplete), `repeat`, `repeat_window_s`, `pid` and `ver`. `route` is always a **route template** (`/api/environments/:name/okta_admins`), never the address or query. `kind` is one of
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

## Activity

Menu: Monitor > Activity (administrators; no Settings unlock). A plain-sentence timeline of what the server did and when, newest first:
starts and stops (and why: an upgrade, a restart, an unexpected stop), refreshes, System Log syncs, scans, imports, heat-map history,
pruning, evidence package builds, integrity checks, upgrades and rollbacks, System health changes, alerts raised, resolved or sent, and
settings changes. A job that was running when the server stopped says so ("Scheduled refresh was running when the server stopped, so it
did not finish."). Filter by kind, environment, outcome and time range; paste a reference to find one line; page with "Load older".

It is **not evidence**: the Audit Log is the record of who changed what, and the page says so. A line that has Audit Log entries links to
them, and an Audit Log entry links back, by the same reference. Lines hold no person, error text or trace (a failure says that it
failed and links to the reference in Logs). The timeline is a file, `logs/activity.jsonl`, written by the log writer and merged at read
time with the updater's history and the run history, so it does not need the archive. It keeps the newest 400 days or 20 MB, whichever
comes first (Settings > Logging sets both; 1 to 200 MB). `GET /api/activity` is administrators only.

## When Okta or OPA fails

Every failed call to Okta or OPA ends with one line (`vendor.failed`) that says which service, what kind of call, the HTTP status when
there was one, how many tries it made and why, as one of these categories. The kind of call is words only (`users.roles`,
`service_token`): never an id, a name or a host.

| Category | Means | What to do |
|---|---|---|
| `credentials_rejected` | HTTP 401: the key or token is wrong, expired or revoked | Replace it in Settings > Environments. |
| `not_permitted` | HTTP 403, or OPA's "missing capability": valid, but not allowed to do this | Check the role the credential holds. |
| `rate_limited` | HTTP 429 and the call gave up waiting | Wait; check other tools using the same token. |
| `service_error` | HTTP 5xx after the retries | Check the vendor's status page; nothing is wrong on this server. |
| `cannot_connect` | No answer (DNS, refused, timeout, reset) | Check outbound access, proxy and DNS. |
| `certificate` | The vendor's certificate could not be verified | Check the clock and any TLS inspection in between. |
| `invalid_response` | An answer this version cannot read (a proxy page) | Check what sits between the server and the vendor. |
| `not_found` / `client_error` | HTTP 404, or another 4xx | Send the diagnostics file. |
| `feature_off` | HTTP 400 or 403 from Okta saying the org does not have the feature turned on (for example a policy type or governance your plan does not include) | Nothing. It is logged at INFO, it is not an error and it does not make a refresh incomplete. |

Each retry is a `vendor.retrying` line with the same fields and the number of the try (the same condition more than 5 times in a minute is
collapsed into one line with a repeat count). When a vendor that was failing answers again, one `vendor.recovered` line says how many
calls were hurt and for how long. A job that failed because of a vendor carries the same `vendor`, `status`, `category` and `endpoint` on
its finish line, and the error list and the red bar show a vendor that is failing now ("Okta has been failing to answer since 08:37 UTC
(27 calls affected)"). An OPA call that gets a 401 is retried once with a fresh token before it counts as a rejection.

## Why the archive would not open

SQLite says "unable to open database file" for several different problems. The server now looks (with file checks only, so it works when
it has no open files left) and names the cause in the log's `cause` field, in the red bar and in the diagnostics file:

| Cause | Looks like | What to do |
|---|---|---|
| `missing` | The file or its folder is not there | Restore from a backup, or check that the data folder is mounted. |
| `permission_denied` | The file exists but the service account cannot read or write it (owner or mode) | Give the service account ownership of the database and its `-wal` and `-shm` files. |
| `folder_not_writable` | The folder cannot be written, so SQLite cannot make its journal files | Make the data folder writable by the service account. |
| `read_only_volume` | The volume is mounted read-only | Check the disk, then remount read-write. |
| `out_of_files` | The server is within 10% of its open-file limit | Restart, and find what lowered the limit. |
| `disk_full` | No space left | Free space; run the integrity check. |
| `corrupt` | "Database disk image is malformed" or "file is not a database" | Stop the service and restore the newest good backup. |
| `locked` | Another process holds the write lock past this server's 30-second wait | Find the holder (a backup tool, a command-line session, a second copy) and stop it. |

A locked archive shows on System health as **Archive lock**: a warning once another process has held the lock for 30 seconds (reads keep
working; background writes wait), Critical with the red bar once writes were lost to it. It ends 2 minutes after the last sign. The others are
critical. The log line says which job or request waited, and the job's finish line says it failed or is incomplete.

The file itself is checked **every minute**: the server opens the archive file and reads its first bytes as its own account. A file that was
made unreadable while the server ran (for example owned by root with mode 0000 after a restore run with `sudo`) does not stop the connections
that are already open, so nothing fails until the next start; this check makes it Critical at once, names the owner and mode, and writes
an `archive.unavailable` ERROR line (again every 4 minutes while it lasts, so the error list keeps it).

## Jobs that did not finish their work

A job's finish line (`job.finished`) says `ok` only when all of its work happened. When part of it did not (calls to Okta or OPA that gave up,
results or audit entries that could not be stored because of a lock or a full disk) the job finishes as `partial`, with `problems` (how many)
and `reason` (a fixed sentence such as "Okta calls failed (2)"), at WARN. Activity says "... finished in 2 min but is incomplete: Okta calls
failed (2).", and Background jobs on System health reads "Last run 5 minutes ago, incomplete in 3 min: Okta calls failed (2)". A part that
does not exist in the vendor (HTTP 404 on an optional endpoint) is not counted. A job that fails outright is `failed` and carries the same
reason.

## Abrupt stops and requests that wait

A server that was killed or crashed cannot say why. The next start writes a warning and shows on System health (Last restart): **"The last
stop was abrupt (killed or crashed), between 03:11 and 03:12. Last reading: ... The scheduled refresh then running was interrupted."**, one
`job.interrupted` line per job, and the last readings it took. The reason is with the service manager: the diagnostics file includes the last
200 `journalctl` lines for the service when the service account may read them, and [Troubleshooting](troubleshooting.md#abrupt-stops) gives
the commands to read them by hand.

A request that has been running for 30 seconds is named once in the log (`op.warning`: the route template, the seconds, and the file, line
and function its thread is waiting at), while it is still waiting, so a stall (a lock, the credential store, a disk that stopped answering)
shows where it waits. A browser or proxy that gives up while the answer is written is not a server error: the request line says status 499 at
INFO and nothing is counted.

## The error list

The red bar, the bell and the Server health card on the Updates page read a list of recent errors that is kept in the server's memory
only (it starts empty after a restart). Besides unexpected request errors it now lists what the log reports at ERROR: background jobs
that failed, audit entries that could not be written, vendor failures and archive faults, by kind and class only (never a message), with
the reference of the latest one so the bell can open the Logs at it. Its **warning** flag is set whenever a resource condition is active
or more than 5 errors happened in the last hour. A resource condition clears when the server is healthy again, and after 5 minutes at the
most.

## When the server will not start

The Download diagnostics button needs a running server. When the archive is damaged or its folder cannot be used the server stops at
start-up with one plain message on the console and in the journal and a `lifecycle.crash` line in the log: what is wrong, that nothing
was changed, what to do, and this command, which builds the diagnostics file **with the server stopped**:

```bash
sudo -u <service account> python3 /opt/opa-compliance-wizard/current/server/diagnostics_offline.py \
  --data-dir /var/lib/opa-compliance-wizard --out /var/lib/opa-compliance-wizard/ocw-diagnostics.tar.gz
```

(The start-up message prints this line with this server's own folders; use the service account's name. `--data-dir` is the data folder: when it is
left out the command looks at `OPA_DATA_DIR`, then at the service's settings file, then at the `Environment=` lines of the service's unit file and
drop-ins (and the settings files they name), then at `/var/lib/opa-compliance-wizard`. If it finds no archive there it says **"Not found at <path>: if the
data folder is elsewhere, pass --data-dir"** with where the folder came from, and never only "missing". `--out` should be a
folder the service account can write: the data folder is. `--env-file` names the settings file, which is read only to remove its secrets.) It reads the run marker and
history, the self-check state, the tail of the log and the Activity timeline, and checks the archive file **read-only** without changing
or copying it (present, sizes, mode, whether the service account owns it, whether the folder is writable, free disk, a quick check of
the main file) and says in `archive.json` which of the causes above it looks like. It is redacted with the same redactor as the in-app
file (environment names and tenant details are replaced too) and written with mode 0600. It opens every file without following links and reads
only regular files owned by the data folder's owner, so it is safe to run as root. Read `MANIFEST.txt` inside before you send it.

## Memory use at start

On Linux with glibc the server limits the C library to two memory arenas at start, so memory use stays level after large log downloads. The
start-up log carries one line, `lifecycle.malloc_arenas`, with the result: `set`, `refused`, `unavailable` or `skipped` (another system, or
a value you set yourself). To use another number, put `MALLOC_ARENA_MAX=<n>` in `/etc/opa-compliance-wizard.env` and restart; the server then
leaves your value alone.

## After an upgrade

Administrators see **what changed** as a card at the top of the Overview: the entries of the changelog between the old and the new version, read from the file that shipped
with the release (nothing is fetched), with "Read all changes" and "Dismiss" (remembered in that browser). Upgrading from 5.58.2, which kept no run marker, works too:
the server reads the updater's in-progress record of the upgrade (and, if it is not there yet, the completed record within the first hour) and checks against fixed limits. A plain restart or a fresh install shows neither the card nor a check. For the next 30 minutes the server compares itself with how the old version behaved (open files,
errors, archive connections, memory, failed jobs) at 1, 5, 15 and 30 minutes. If it is using clearly more, System health shows a Warning
that says to roll back from Updates or restart and watch, and, if alerts are on, one message says the same. A server that restarts
during the 30 minutes does not finish the check.

## Planned, not in this version

- **5.60.0:** a metrics endpoint for Prometheus-style tools (off by default, bearer token), syslog, the "not answering" page, certificate,
  rate-limit and token-age items, settable thresholds, hourly history on disk.
- **A later release:** a "still alive" ping, a service-failure hook.

These are not available yet; nothing in the app refers to them.
