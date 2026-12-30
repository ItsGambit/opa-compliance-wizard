# Troubleshooting with the diagnostics bundle

How to find out what went wrong, starting from the **reference** an error shows, and how to send what support needs without sending
anything private. For what to watch before something breaks, see [Monitoring OCW](monitoring.md).

Most of this page is for the **administrator of a server install**. If the tool runs on your own computer and something went
wrong while installing it, start with "If you get stuck" in [Install on your computer](install-computer.md#if-you-get-stuck).
Commands on this page are typed in a terminal that is signed in to the server
([how to sign in](install-server.md#1-sign-in-to-the-server)); words such as service, `sudo` and journal are in the
[glossary](glossary.md).

## Start from the reference

Every error the app shows (a page, a message inside the app, an API answer) ends with a **reference** such as `3f9a-1c2b-77d0`. It is
the same id in the answer's `X-OCW-Reference` header and in every log line that request produced. Write it down, or use Copy.

An error also says three things: **what happened**, **whether it is temporary**, and **what to do**. Most are temporary and clear in a
minute or two (the branded error page tries again by itself every 30 seconds). If one lasts more than a few minutes, give your
administrator the reference.

## For the administrator

1. Open **System health** (Admin menu). Anything not OK says what it is and what to do. If the page is all OK and a person still has a
   problem, go on.
2. Open **Monitor > Logs** and paste the reference into the reference box (with or without the dashes). You see the request, every line
   it produced, the route, the status, how long it took and, for an error, the exception class, a **kind** (`database_unavailable`,
   `open_files`, `disk_full`, `out_of_memory`, `vendor_api`, `timeout` or `bug`), a scrubbed message and the file, line and function it
   came from. A link, "Audit Log entries with this reference", shows who did what when the Audit Log has entries for it.
3. If there is no reference, filter by level (Warning and up) and the time you were told about. Or start from **System health > Last
   restart**, which says why the server last started.
4. The **Activity** timeline (Monitor > Activity: what the server did and when, in plain sentences, linked to the Audit Log by the same
   reference) shows the restart, the job that was running when it stopped, the health change and the alert around the time.
5. If you cannot fix it, send the diagnostics file and, if asked, a log download ([What to send](#what-to-send)).

These pages work when the archive database does not: Logs and System health read the server's memory and its own log file, not the
archive, and need no Settings unlock.

## What to send

### The diagnostics file

An administrator downloads it from the red banner or the Updates page's Server health card (5.58.2 and later) and, from 5.59.0, from
the "having trouble" and "something went wrong" pages, which show a **Download diagnostics** link to administrators. It is made at the
moment you ask, needs no archive access and works while the archive is down. It can be made once every 30 seconds. The Audit Log
records who made it and how big it was, never what was in it. It is not sent anywhere.

**It holds:** versions and uptime; open-file, thread and memory gauges; open files by kind (file names only); the recent errors by route,
kind and error class (with the cause of an archive failure); the app's recent warning and error log lines; a stack summary of every
thread; the state of the background jobs; the last starts and how each previous run ended, with the jobs it interrupted; the System health
items (state and reading, no names); whether Okta or OPA calls are failing; a summary of the configuration (names of settings, never
their values, and the archive file's mode and whether the service account owns it); and a manifest of what it holds and what could not
be collected.

**When the server will not start** use the command that works with the server stopped ([Monitoring OCW](monitoring.md#when-the-server-will-not-start)):
the start-up failure message prints it in full with this server's own folders; it looks like `python3 /opt/opa-compliance-wizard/current/server/diagnostics_offline.py --data-dir /var/lib/opa-compliance-wizard --out /var/lib/opa-compliance-wizard/ocw-diagnostics.tar.gz`, run as the service account.

**It never holds:** passwords, API tokens, keys, the session key, webhook addresses or mail passwords; request bodies, query strings,
cookies or headers; e-mail addresses, names, logins or Okta subject ids; client addresses; host names, team names or key ids; any
archived event, report row or person. The redactor is the same module the log uses, so the two cannot drift apart.

**Read it before you send it.** A name that a log line prints without quotes cannot be recognised, and the manifest says so. Open the
file (a compressed archive of text files) and read the log part.

### A log download

On **Logs**, "Download" gives the lines you filtered, or all retained lines, as `.jsonl.gz` (at most 50 MB, one every 30 seconds). It
is scrubbed once when written and again on the way out. Environment names become placeholders such as `env-3fa9c1` **unless you tick
"Keep environment names"**; leave it off for anything you send out. When the download is saved the page says how many lines it holds (and whether the 50 MB cap cut it), or why it could not be made; the
number of things replaced is in the `X-OCW-Redacted` header of the answer. The Audit Log
records each download: the range, the lines and bytes, the SHA-256 and whether names were kept.

### How to send it

Privately. For a vulnerability use a private
[GitHub security advisory](https://github.com/ItsGambit/opa-compliance-wizard/security/advisories/new) (see [SECURITY.md](../SECURITY.md)).
For an ordinary bug, open an issue with the **version**, the **reference** and a sentence of what you saw, and attach nothing: offer the
file when asked. Never paste log lines, tokens, host names or customer data into a public issue.

After a failed **upgrade**, use the support bundle the updater builds instead ([Upgrading](upgrading.md#the-support-bundle)).

## Reading a log line

```json One log line (an example)
{"v":1,"ts":"2026-12-03T05:09:31.482Z","level":"ERROR","component":"http","event":"request.failed",
 "msg":"A request failed.","correlation_id":"3f9a1c2b77d0","route":"/api/overview","method":"GET","status":503,"ms":14,
 "err":"OperationalError","kind":"database_unavailable","err_msg":"unable to open database file",
 "trace":["serve.py:4901:do_GET","audit_store.py:212:_get_connection"]}
```

This is an example, not a real line. `route` is the template of the address, never the address. Status 503 with the kind
`database_unavailable` means the archive could not be opened. `ms` is how long the server took. `trace` lists the file, line and
function of each frame, with no source text and no values. A line with `repeat: 40` stands for 40 of the same error in the window (the
first five are written in full). The full field list is in [Monitoring OCW](monitoring.md#the-log).

## Reading an upgrade report

Every upgrade run by the 5.60.0 updater or newer writes a report. Print it with `sudo ocw-updater status --report` (the last run; `--list` lists
runs; a reference such as `upg-1a2b3c4d` names one), or open **Run details** on the Updates page. An updater older than 5.60.0
(the one that carries out the upgrade to 5.60.0) has no `status --report`: it answers "unrecognized arguments". Use
`sudo ocw-updater status`, which every updater version has. How it is laid out is in
[Upgrading](upgrading.md#read-the-upgrade-report). To read one:

1. **Read the RESULT block first.** Four lines: **Code**, **Service**, **Archive**, **Next**. Each rests on a check that the step list
   names. A line that says "not checked" means the report does not know; nothing is assumed.
2. **Read Archive.**

   | The Archive line says | It means | What to do |
   |---|---|---|
   | intact | The archive passed the check after the old version stopped, and the health checks | Nothing |
   | restored from the backup | The archive was damaged when checked; the backup from this upgrade was put back and the previous version is running on it | Nothing. Keep the damaged copy it names until support says it can go |
   | damaged, not restored | The archive is damaged and the updater could not show that a restore would lose nothing. The service is stopped on purpose | [An operator is needed](#an-operator-is-needed) |
   | not checked | The check could not run (the reason is given), or the updater stopped before it | Read the reason. If the service is up, run **System health > Archive database > Check now** |
   | not touched | The upgrade was refused before anything stopped | Nothing; read WHY |

3. **WHY IT FAILED** quotes the application's own start-up error, with its source and time (its log, its run marker or the journal), and
   says which version reported it. That quote is the cause. A message that says the archive file "is not a database" or "is damaged"
   is an archive problem; anything else is a problem with the release or the server, and the archive may be fine.
4. **WHAT WAS NOT CHECKED** lists the health checks that never ran because an earlier one failed.
5. **Next** is the single step to take. It is the same sentence on the Updates page and in the alert.

A report that ends with "The updater stopped during ..." and no RESULT means the updater was interrupted (a power cut, a killed
process). Run `sudo systemctl start ocw-upgrade`: the updater picks the run up again and checks the archive before it starts anything. Then read `sudo ocw-updater status --report` again.

## An operator is needed

The service is stopped, the maintenance page is up, and the state is `failed_needs_operator`. Work in this order and do not start the
service until step 4.

```bash On the server
sudo ocw-updater status                 # state, reason, and the reference of the run
sudo ocw-updater status --report        # the report: read RESULT, WHY IT FAILED and ARCHIVE (updater 5.60.0 or newer; an older
                                        # updater answers "unrecognized arguments": use the line above and the journal)
sudo ocw-updater bundle                 # build the redacted support bundle (it holds the report)
```

1. **The Archive line says "damaged, not restored".** The updater could not confirm that putting back the backup would lose nothing.
   Read ARCHIVE: it lists the backup, its time, and what could not be shown. If events archived after that time do not matter (they
   are fetched again by the next sync where Okta still holds them, up to 90 days), restore the backup. The command is
   `sudo ocw-updater restore --confirm RESTORE`; it moves the damaged file aside and never deletes it. If you want to do the steps
   yourself, use [Restore a backup by hand](#restore-a-backup-by-hand). If you are unsure, send the support bundle first.
   **If the Code line says 5.59.0 or 5.59.1 is selected, or the failed run was carried out by an updater older than 5.60.0**
   (no report), the restore command is refused or does not check the version it starts: use
   [Restore a backup by hand](#restore-a-backup-by-hand) without its last step (do not start the service), then upgrade with the
   service stopped ([Upgrading from 5.59.0 or 5.59.1](upgrading.md#upgrading-from-5590-or-5591), step 4).
2. **The Archive line says "intact" or "not checked" and the Code line says the previous version is not running.** The release or the
   server failed, not the archive. Read WHY IT FAILED, fix the cause it names (disk space, a missing package, a permission), and start
   the service: `sudo systemctl start opa-compliance-wizard`.
3. When the service is healthy, end the state: `sudo ocw-updater clear-failure`. That also allows the failed version to be tried again, and
   takes the maintenance page down when the application answers `/healthz`; the command says which it did.
4. Check: `systemctl is-active opa-compliance-wizard`, `curl -s http://127.0.0.1:8766/api/version`, then System health.

## Encrypted backups (5.72.0)

| What you see | What it means | What to do |
|---|---|---|
| System health: "The backup key file went back to an older version" or "can be changed by accounts other than root" | The app refuses root's key file and pauses backups; nothing is pruned | `sudo ocw-updater backup-key list` names the fault. After a deliberate restore of an older file: `sudo ocw-updater backup-key list --ack-serial` |
| A key is "Waiting for its check" | The key is listed but nobody has opened its check file; backups do not use it | Settings > Backups: download its check file, open it with `age -d -i backup-key.txt ocw-key-check-<8 characters>.age`, type the code. A key that was removed and added again needs the check again |
| "Not usable: not a valid post-quantum key" | The listed key is not a complete ML-KEM-768 and X25519 public key | Remove it (`sudo ocw-updater backup-key remove <fingerprint>`) and add a key made with age-keygen |
| "This server's cryptography library can't make post-quantum backups. Backups are paused." | The post-quantum check the backup runs failed on this server, so nothing was written | On the server run `sudo ocw-updater check-backup-library`: it runs the same check as the application account and prints `ok` or the reason. If it fails, install the next release from the Updates page (it rebuilds the libraries from its signed list), or restore the application folder from your own backup |
| "This is an older age key (X25519)" when adding | OCW backups take post-quantum keys only (`age1pq1...`) | Make a new key with age 1.4 or newer (`age-keygen`) or age 1.3 (`age-keygen -pq`) |
| Last backup failed | The reason is on the line. Every cause and its next step are in [Why a backup fails](monitoring.md#why-a-backup-fails) | Do the step that goes with the named reason, then use **Back up now** |
| `restore-prepare` says "refused at ..." | The named step failed (the file list, a size or sha256, the integrity check, the schema, the chain heads) and the staging folder was removed. Nothing live was changed | Use the next older backup. A `sha256sum` mismatch before decrypting means the file is not the one the Backup made notice named |
| "A staging folder from an earlier run is still there" | A previous `restore-prepare` left its folder | Look at it, then remove it with the command the message prints |
| Upgrades never start after a rollback from 5.72.0 to 5.71.x | The unit that starts upgrades stayed stopped, and 5.71.x has no row or alert for it | Check `systemctl is-active ocw-upgrade.path`. If it is not `active`: `sudo systemctl reset-failed ocw-upgrade.path ocw-upgrade.service && sudo systemctl start ocw-upgrade.path` |
| After a rollback to 5.71.x, backup alerts say `[Resolved]` and no Backup made notices arrive | 5.71.x has no backup checks: it closes the alerts and makes no backups. It is not a fix | Upgrade to 5.72.0 again, then check Settings > Alerting (the backup alert settings return to their defaults) |
| A first backup fails after you added a key | No backup folder was set up, or the service has not been restarted since the folder was set | Follow "Set up encrypted backups (first run)" in [Backups and restore](hosting.md#backups-and-restore); then `sudo ocw-updater backup-key list` names what is missing |

A restore that does not start the service: see the restore drill in [Backups and restore](hosting.md#backups-and-restore). For a damaged archive after an upgrade, use [Restore a backup by hand](#restore-a-backup-by-hand).

## Restore a backup by hand

Use this when the archive no longer opens and you have a good copy: the updater's pre-upgrade copy
(`<data folder>/upgrade/backups/`, `audit_store-pre-<version>-<time>.db`) or your own backup
([Backups and restore](hosting.md#backups-and-restore)). Paths are those of a server made by the installer; `ocw` is the application
account and `sqlite3` is the command-line tool (`sudo apt-get install sqlite3`).

**Never start 5.59.0 or 5.59.1 on a real archive, to look at it or for any other reason.** Both contain the fault that damaged it
(see the [changelog](../CHANGELOG.md)). Use 5.60.0 or 5.58.2. A server that still runs one of them is upgraded with the service
stopped: [Upgrading from 5.59.0 or 5.59.1](upgrading.md#upgrading-from-5590-or-5591).

```bash On the server
D=/var/lib/opa-compliance-wizard
GOOD=<the backup file you chose>

# 1. Stop everything that can open the archive.
sudo systemctl stop opa-compliance-wizard opa-auth-gate     # and every opa-auth-gate-<name> you run

# 2. Move the current file aside TOGETHER WITH its two side files (-wal and -shm). They belong to the old file: left beside
#    the good copy, SQLite would apply the old write-ahead log to it and damage it. Never delete them: support may need them.
sudo mkdir -p /root/ocw-damaged && for f in "$D"/audit_store.db "$D"/audit_store.db-wal "$D"/audit_store.db-shm; do sudo test -e "$f" && sudo mv "$f" /root/ocw-damaged/; done
sudo ls "$D" | grep -E '^audit_store\.db(-wal|-shm)?$'      # must print nothing. If it prints a name, do not go on: something still has the archive open (step 1)

# 3. Copy the good file in, as the application's account, so SQLite's side files get the right owner.
sudo install -o ocw -g ocw -m 0600 "$GOOD" "$D/audit_store.db"

# 4. Check the owner and the mode.
sudo ls -l "$D"/audit_store.db*            # owner ocw:ocw, mode -rw-------, and no -wal or -shm file yet

# 5. Check the file through SQLite, as the same account (never with a plain read of the file). It must print: ok
sudo -u ocw sqlite3 "$D/audit_store.db" "PRAGMA integrity_check"

# 6. Start once, and watch.
sudo systemctl start opa-compliance-wizard opa-auth-gate
sudo journalctl -u opa-compliance-wizard -n 50 --no-pager
curl -s http://127.0.0.1:8766/api/version
```

Copy only the backup file itself in step 3, never a `-wal` or `-shm` file from somewhere else. If step 5 prints anything but `ok`, do not start the service. Try the next older backup from step 2 on, and send the support bundle.
Start the service **once**: if it fails again, stop it and read the journal before you try again. After the restore, run **Sync now** on each
environment; events stored between the backup and the failure are fetched again where Okta still holds them. If `ocw-updater` said
the state is `failed_needs_operator`, finish with `sudo ocw-updater clear-failure`.

**Finish by taking the maintenance page down, and check a signed-in page.** After a failed upgrade the updater leaves its maintenance
page up in front of the application, and starting the service by hand does not remove it. Run `sudo ocw-updater clear-failure`: when
the application answers `/healthz` it removes the page and says so (otherwise it says why it left it up). `sudo ocw-updater status`
shows `Maintenance page: ON (since ...)`, and marks it a problem when the application is healthy and no upgrade is running; System
health shows the same as **Maintenance page** (critical). Then open a page you reach after signing in. The public address alone can
look fine behind the sign-in redirect while everyone who is signed in sees "Temporarily unavailable".

## Common conditions

| What you see | The health item | Likely cause | What to do |
|---|---|---|---|
| "OPA Compliance Wizard is having trouble right now"; errors mention "unable to open database file" or "too many open files" | Process > Open files (Warning or Critical); Archive database > Opens and writes | The server ran out of open files, or the archive's file or folder cannot be opened | Restart the service. Look at the **Open files** trend: rising means a leak, so upgrade and send diagnostics. Confirm the service has `LimitNOFILE=8192` ([Hosting](hosting.md#watching-the-servers-own-health-5582)). |
| "The archive database can't be opened" bar for administrators | Archive database > Opens and writes | Permissions, a full disk or a damaged file | Check disk space and who owns the data folder. If the integrity check also fails, stop refreshes and restore the last good copy ([Backups](hosting.md#backups-and-restore)). |
| "The server's disk is nearly full" bar (under 1 GB or 5% free), or "getting full" | Disk > Free space | The data volume is nearly full, or audit entries could not be written | Free space or grow the volume; lower the log retention in Settings > Logging; then run the integrity check. Under 1 GB free the log stops writing Info lines. Entries that could not be written are named in the log (`audit.write_failed`). |
| Data from Okta or OPA is "as of" an earlier time | Okta and OPA connections | The vendor refused the call (401 or 403: the token or key is wrong or expired) or could not be reached | Replace the credential in Settings, then Check now. Okta removes a token that is unused for 30 days; the item says when it last worked. |
| Refreshes and syncs stop | Background jobs > Scheduler and each job | The scheduler stopped, or a job keeps failing | Open Logs filtered to the `scheduler` part at that time; restart the service; send diagnostics. |
| Sign-in or time windows fail | Time > Clock | The server's clock is far from real time | Turn on time sync on the server. |
| An upgrade finished but things are slower or failing | Updater, and a Warning that the settle check did not pass | The new version uses more open files, errors, connections or memory than the old one did | Roll back from Updates, or restart and watch. Send diagnostics. |
| An upgrade rolled back, or an operator is needed | Updater > State | A step failed and the old version was restored, or the archive was found damaged | Read the [upgrade report](#reading-an-upgrade-report) (`sudo ocw-updater status --report`), then [the support bundle](upgrading.md#the-support-bundle) if you need help. |
| The server will not start and the journal says "file is not a database" | None (the app is down) | The archive file is damaged; on 5.59.0 or 5.59.1 an upgrade or restart can cause it | [Restore a backup by hand](#restore-a-backup-by-hand). |
| "The last stop was abrupt (killed or crashed)" | Last restart | A crash, a machine restart or a killed process | The next start writes a warning with the same words, how long it ran, and says which job was running ("The scheduled refresh then running was interrupted"). The app cannot see why from the inside: see [Abrupt stops](#abrupt-stops). |
| A line says `vendor.failed`, with a `category` | Okta and OPA connections | See the table in [When Okta or OPA fails](monitoring.md#when-okta-or-opa-fails) | `credentials_rejected` means replace the key or token; `service_error` means the vendor is down; `cannot_connect` means look at the network. |
| "Archive locked by another process" | Archive database > Archive lock; the log says `cause: locked` | Something else holds the archive's write lock (a backup tool, a command-line session, a second copy) | Find it (`sudo fuser -v <data folder>/audit_store.db`) and stop it. It is a warning after 30 seconds of waiting writes and Critical (with the bar) once writes were lost; the jobs that lost them finish as **incomplete** and say so. |
| "The archive file cannot be read or written by this server's account (owned by another account, mode 0000)" | Archive database > Opens and writes (checked every minute) | The file's owner or mode was changed while the server ran, for example by a restore run with `sudo` | The running server still works on the handles it has open, but the next start would fail. Give the service account ownership of the file and its `-wal` and `-shm` files and restore mode 0600, then Check now. |
| A job reads **incomplete** (Activity: "... is incomplete: Okta calls failed"; System health > Background jobs) | Background jobs > the job | Part of its work did not happen: calls to Okta or OPA gave up, or results could not be stored (a lock, a full disk) | The reason is on the line. Fix the cause (the vendor's status page, the lock, the disk) and refresh again; an incomplete capture is never reported as complete. |
| "Credentials rejected: rotate the token / key" | Okta and OPA connections (Critical) | The vendor answered 401 or 403 to the token or key | Create a new Okta API token or a new OPA service-user key and save it in Settings. The same rule applies to both. |
| The red bar names a cause: file missing, not allowed to use the file, folder not writable, volume read-only, damaged | Archive database > Opens and writes | See [Why the archive would not open](monitoring.md#why-the-archive-would-not-open) | Do what the bar says; the bar goes away by itself when the archive opens again. |
| Alerts do not arrive | Alerting > the channel | The destination refuses, the address is wrong, or it points at a refused address (loopback and link-local are never allowed) | Send a test from Settings > Alerting. It says what happened, such as "The server answered 403. Check the address." or "No answer within 5 seconds." |
| Alerts stopped during a busy spell | Alerting | The limit (20 an hour, 100 a day) was reached; one message said so | Open System health to see what is open. |
| A page "can't be found" | None | The address is mistyped or the page moved | The page says so and offers "Go to the Overview"; nothing is wrong with the account or the data. |

If a condition is not here, search the reference in Logs and send the diagnostics file.

## Abrupt stops

When the server was killed (the out-of-memory killer, `kill -9`, a power loss, a crash that left no traceback) nothing inside the process
can say why: it was gone before it could write a line. The next start says that **the last stop was abrupt (killed or crashed)** and which
job was running, and shows the last readings it took (open files, memory, disk), which often point to the cause. The service manager is
the one that knows how the process ended, so ask it. On the server, as an administrator:

```bash On the server
sudo journalctl -u opa-compliance-wizard --since "2 hours ago" --no-pager | tail -200
sudo journalctl -k --since "2 hours ago" | grep -i -E "oom|killed process"
```

Look for `Main process exited, code=killed, status=9/KILL` (killed: an out-of-memory kill or a person), `status=11/SEGV` (crashed) or
`oom-kill` (out of memory). Send those lines with the diagnostics file. The diagnostics file includes the last 200 journal lines for the
service by itself when the service account is allowed to read the journal (add it to the `systemd-journal` group, or ignore this and send the
lines by hand); when it is not allowed the manifest says so and nothing else changes. The lines are scrubbed with the same redactor as the log.

## Where the files are

All in the data folder (`/var/lib/opa-compliance-wizard/` on a server made by the installer). None is in an evidence package or in the
pre-upgrade copy (that copy is the archive database only).

| File | What it is |
|---|---|
| `logs/app.jsonl`, `logs/app-<time>.jsonl.gz` | The application log. |
| `logs/gate.jsonl` (`gate-<port>.jsonl` for a second gate), `gate-*.jsonl.gz` | The sign-in gate's log and its rotated files. |
| `logs/activity.jsonl` | The Activity timeline's lines. |
| `logs/run.json`, `logs/run-history.jsonl` | The run marker (how and when the server last stopped, and the jobs it was running) and the history of starts. |
| `logs/selfcheck.json` | What the self-checks remember between runs: the upgrade settle check and the first-install date. |
| `logs/crash.log` | The last exception and thread stacks after a crash (1 MB, the last 5). |
| `logs/alerts-outbox.jsonl` | Alert messages waiting or recently sent. |
| `observability.json` | The log settings. |
| `alerts.json` | The alert settings. The webhook address and mail password are in the credential store, never here. |

Reading them by hand needs the application account or root; the Logs page is the usual way.
