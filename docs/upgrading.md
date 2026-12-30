# Upgrading

Every release is signed. An upgrade checks the signature against keys your install already trusts, **before** it unpacks
anything, and refuses a file that is unsigned, altered, older than what you run, or built for another version. Your data is
backed up first, the archive is checked again after the old version stops, and a server rolls back by itself if the new version does
not come up healthy. Every upgrade writes a plain-language [report](#read-the-upgrade-report) of what it did and what it checked. Since 5.69.0 the upgrade declines on a Python that is no longer supported (Python 3.9), before it changes anything; a later release will decline on an operating system the same way. See [Supported platforms](supported-platforms.md) and move a server before its cutoff.

Find your case:

| You run it... | Go to |
|---|---|
| On a server, installed with `get-ocw.sh` (the [server guide](install-server.md)) | [Upgrade a server](#upgrade-a-server) |
| On your own computer, from a downloaded release | [Upgrade a computer install](#upgrade-a-computer-install) |
| On a server set up by hand before the one-line installer existed | [Older servers](#older-servers-that-still-run-from-a-home-directory) |
| With no internet access | [Without internet access](#without-internet-access-offline) |

**Running 5.59.0 or 5.59.1?** Read [Upgrading from 5.59.0 or 5.59.1](#upgrading-from-5590-or-5591) before you upgrade or restart.
Those two versions can damage the archive.

Nothing here changes by itself: the update check is **off** until you turn it on, and nothing is installed until you approve it.

> [!NOTE]
> **New to this?** If the tool runs on your own computer, [Upgrade a computer install](#upgrade-a-computer-install) is a short list
> of steps and you need nothing else on this page. If it runs on a server, the upgrade is normally done by the person who looks
> after that server; the quickest route for them is the **Updates** page inside the tool
> ([Upgrade a server](#upgrade-a-server), part 2). The rest of this page is reference for administrators.

Where this page shows a command for a server, type it in a terminal window that is signed in to the server
([how to sign in](install-server.md#1-sign-in-to-the-server)). `sudo` in front of a command runs it with full control of the
server and may ask for your password. Other words are in the [glossary](glossary.md).

## Upgrade a server

**Before you start.** Five checks, so nothing surprises you:

1. `sudo ocw-updater status` shows what is installed and that the updater is ready.
2. No archive sync is running and no evidence package is waiting to be downloaded (the preflight refuses otherwise).
3. There is free space under `/opt` and `/var/lib` for a second release and a copy of the archive.
4. You have a recent full backup ([Backups and restore](hosting.md#backups-and-restore)). The automatic pre-upgrade copy covers the
   archive only, not the settings file, the keyring or the session key.
5. Other users will see a maintenance page from the moment the backup starts until the new version is up. Allow about 2 extra
   minutes for every 1.5 GB of archive (the backup is a copy, and nothing may write to the archive while it is made); tell them the
   time. From 5.60.0 on the approval dialog shows an estimate that includes the backup, worked out from the archive's size.

Then do these in order.

### 1. If your server is older than 5.53.1, run one command first

Servers older than 5.53.1 must refresh their updater before they can take 5.53.1 or any newer release (5.53.1 fixes a check
inside the root-owned updater itself). The old updater refuses the upgrade until you do, and nothing is changed until then. The
refresh touches no data.

```bash On the server
sudo bash get-ocw.sh --refresh-updater --version 5.53.1
```

(You can download `get-ocw.sh` as in the [server guide](install-server.md#step-2-run-the-installer).) If you installed from a checkout
instead, unpack the release and run `sudo bash server/install.sh --refresh-updater` from it. The Updates page names this command
too when it is needed. A server installed with 5.53.1 or newer does not need this step.

### 2. Upgrade

**From the browser (administrators).** Open **Updates** in the menu. The page first asks you to unlock it with a fresh Okta
sign-in:

<!-- site:shot g-updates-unlock -->

Then choose **Upgrade now** (or **Schedule...** for a later time).

1. The page reads the new release's signature and runs a **preflight** check (free disk space, Python and SQLite versions, no
   sync running, no evidence package waiting, the updater present). **Re-check** repeats it.
2. A **confirmation screen** lists exactly what you approve: versions, file, checksum, signing key, what changes, database
   changes (and which of them a rollback cannot undo), where the backup goes, and the downtime. Tick the box and choose
   **Approve with MFA**. A fresh Okta check is tied to this version and time.
3. The page then shows the steps live and waits through the restart. Other users see a maintenance page. When the new version
   answers, the page reloads once.
4. The result page says it worked (with the health checks and a 24-hour rollback window) or failed (what happened, where you are
   now, and a redacted support bundle to download).

A scheduled upgrade is held by the application and handed to the updater at the chosen time. If the application is not running
then, it is marked **missed** and never runs late.

**From a shell on the server.** Use the number of the release you are upgrading to in place of `5.53.0`.

```bash On the server
sudo ocw-updater stage 5.53.0     # downloads, verifies, unpacks, builds the Python environment
sudo ocw-updater apply 5.53.0     # shows what changes, asks you to type the version, then runs the whole sequence
```

(`sudo ocw-updater apply <version> --at "YYYY-MM-DD HH:MM" --tz Europe/London` schedules it.) `ocw-updater status` shows what is
installed, staged and scheduled.

What happens, with every step in the Audit Log and in the [upgrade report](#read-the-upgrade-report) (the steps below are those of
5.60.0 and newer; [which upgrade has which](#which-protections-apply-from-which-upgrade) is further down):

1. Request accepted and checked. The staged release is **re-verified by root** (signature, version, every file against the signed
   manifest).
2. Preflight: free space on both volumes, no archive sync running, the nginx template valid.
3. **The maintenance page goes up and syncs are paused.** From here until the new version is healthy, nobody can write to the
   archive, so the copy taken next is the archive as it was.
4. **Backup** of the archive (SQLite's online backup, integrity-checked, readable by root only, never deleted automatically).
5. **Switch** the code to the new version (an atomic link change).
6. **Stop** the running version, then **check the archive while nothing has it open**. This first check takes seconds even on a very
   large archive: the file's header, the schema and the root pages of every table, run through SQLite as the application's account.
   It catches the damage this release was made for. The report records the time and the result, and names the check.
   - **Intact:** the new version is started.
   - **Damaged:** no version is started on it. If the updater can show that the backup from step 4 is from this run, passed its
     own check and that nothing was written after it, it puts the backup back, checks the restored archive, and starts the
     **previous** version on it (the upgrade counts as failed and you stay on the old version). Otherwise it stops with the
     service down and says an operator is needed ([If the archive is damaged](#if-the-archive-is-damaged-during-an-upgrade)).
   - **Could not be checked** (the tool is missing, or it took too long): nothing is claimed. The new version is started and the
     health checks run; the report says the archive was not checked after the stop, and why.
7. **Start** the new version, then **eight health checks:** the service is active with no restarts; `/api/version` answers the new
   version from a new process; `/healthz` is not worse than before; the login gate answers 401; the archive's quick check; the schema
   version; the audit chain heads are unchanged; an authenticated read works.
8. If any check fails, it rolls back **once, automatically**: it stops the new version, checks the archive again, and starts the
   previous version.
9. The report is finished and the maintenance page comes down. A failed run also builds the support bundle, and an alert is sent if
   alerts are on.

Exit codes of `ocw-updater`: `0` ok, `2` refused (signature, version, key, a sync running, another upgrade in flight, bad usage),
`3` failed and rolled back (this includes a run that put the backup back and stayed on the previous version), `4` failed and an
operator is needed.

### After upgrading to 5.53.0 or newer

On a server with the login gate, opening **Access control, Shared permissions, Orphaned archives, the environment details or Updates**
asks for MFA. You sign in through Okta again, and Settings stay open for 10 minutes (a countdown shows how long). Saving the
announcement banner asks for MFA as well. A computer without a login gate is not asked. An *additional* login gate's nginx site made
before 5.42.0 must be regenerated first ([Hosting reference: a second Okta org](hosting.md#serving-a-second-okta-org-optional-5380)).

After a *minor* upgrade (for example 5.52 to 5.53) the first refresh reads OPA again, because the stored OPA scan is tied to the
release's minor number. A patch upgrade keeps it.

### After upgrading to 5.56.0 or newer

The look changed; nothing needs to be run first and no data moves. **Light is now the default theme** (switch it with the button in
the top bar or in the account menu). **Settings is now one page** with a section for each former dialog (Environments, Access
control, Shared permissions, the announcement banner, Orphaned archives and About), and the environment picker is in the top bar. Old
links and bookmarks to the pages keep working. Rolling back to the earlier version restores the old look exactly.

### After upgrading to 5.57.0 or newer

Nothing needs to be run first and no data moves. New: the Ctrl+K command menu, a notifications bell for administrators, "Evidence over
time" on the Overview, criterion tabs, status chips and saved views, a third theme (Bold) and a setup checklist. Saved views and
the other new settings live in the browser only. Rolling back to 5.56.0 ignores them. An upgraded install whose environment has no refresh
schedule yet will show the setup card on the Overview (it asks for the schedule); close it with the X if you do not want it.

### After upgrading to 5.58.0 or newer

Nothing needs to be run first. New: the events heat map on the Overview. The heat map is built on your server from the events it imports;
after upgrading, it fills in from your existing archive in the background (a few seconds to a few minutes, depending on the archive's
size), and the card says "Building history…" until it is done. One small database change adds two tables; rolling back to 5.57.0 is safe
(the older version ignores them). If the counts ever look wrong, redo them from the archive on the server, as the account that runs the app and with the same data folder
(the support command refuses, and changes nothing, when it cannot find the database or the environment id):

```bash On the server
sudo -u ocw env OPA_DATA_DIR=/var/lib/opa-compliance-wizard <venv>/bin/python heat_rollup.py status
sudo -u ocw env OPA_DATA_DIR=/var/lib/opa-compliance-wizard <venv>/bin/python heat_rollup.py rebuild <environment-id>
```

`status` lists the environment ids that have archived events (the same ids the Audit Log's `heat_map.*` entries and the archive use); the
environment's name is written to the Audit Log. On a personal computer run `python heat_rollup.py status` from the app folder. If you rolled
back to 5.57.0 and upgraded again, the counts are rebuilt automatically at the next start.

### After upgrading to 5.59.0 or newer

Nothing needs to be run first and there is no database change. What is new on disk: a `logs/` folder in the data folder (the
application log `app.jsonl`, the sign-in gate's `gate.jsonl`, and later the crash file and alert outbox) and two small settings files,
`observability.json` and `alerts.json`, written the first time they are changed. The pre-upgrade copy does not include the logs folder
(it is the archive database only) and none of it is needed to restore. The log used to go only to the journal; the journal still gets
warnings and above, and start, stop and job lines, but the full record is now the file or the Logs page. The level `SUCCESS` is now
`INFO` with `outcome: "ok"`, and timestamps carry real milliseconds, so check anything that reads the journal.

**The settle check.** After the upgrade administrators see a "what changed" card on the Overview (the changelog entries between the old and the new
version, from the file that shipped; "Dismiss" hides it in that browser). It also works for the upgrade from 5.58.2, which wrote no run marker:
the server reads the updater's own record of the upgrade instead (the in-progress record when it starts; the updater writes its "completed" line only after the new server is up, so the server also looks again every minute for the first hour), and starts the check with no baseline (it then judges against fixed limits). A plain restart or a fresh install gets no check. For the next 30 minutes the server compares itself with how the old version behaved (open files,
errors, archive connections, memory, failed jobs) at 1, 5, 15 and 30 minutes. System health says if the new version is not healthy,
with the advice to roll back from Updates or to restart and watch, and an alert is sent if alerts are on. A restart during the 30
minutes ends the check without a result. Alerts are off until you save a destination (Settings > Alerting): do that now, and add an
outside check on `/healthz` ([Monitoring OCW](monitoring.md#alerts)).

**What the updater changes in systemd.** One drop-in file beside the installed unit, `/etc/systemd/system/<service>.service.d/50-ocw-managed.conf`, with the service settings of the release (the open-file limit `LimitNOFILE=8192` and `Environment=PYTHONUNBUFFERED=1`; nothing else is taken). It works for either unit name (`opa-compliance-wizard` or the older `opa-secrets-wizard`) and never edits the unit file itself. **`install.sh`** (a fresh install, and `--refresh-updater`) creates the drop-in folder, writes the file and reloads systemd; `--uninstall` removes it. During an upgrade the updater tries the same thing before it restarts the service, but its sandbox keeps `/etc/systemd/system` read-only in 5.59.0 (no updater unit changed, so no upgrade is blocked); it then records "not applied: run `sudo ./install.sh --refresh-updater` once to apply the service settings" and the upgrade finishes as usual. **Upgrading to 5.59.0:** nothing extra is needed. To have the service keep the open-file limit (8192) and unbuffered logs, run `sudo ./install.sh --refresh-updater` from the unpacked release (or `sudo bash get-ocw.sh --refresh-updater --version 5.59.0`) once at a convenient time; System health's Service settings item shows a Warning with that command while the running limit is lower, and OK once it matches (also on a host with a hand-made drop-in with the right values). A later release that refreshes the updater's units will let the updater keep the file current by itself. If you added the two settings by hand in `50-ocw-5582.conf` and the file holds nothing else, `install.sh` or the updater removes it (it is logged) so there is one file; if it holds anything else it stays. Put settings of your own in a different drop-in (for example `90-local.conf`), which overrides the managed one. `ocw-updater status` shows the open-file limit the running service has. A server without the updater adds `LimitNOFILE=8192` itself ([Hosting](hosting.md#watching-the-servers-own-health-5582)).

Rolling back to 5.58.2 is safe: the older version ignores the new files and does not read them. They stay where they are: the `logs/` folder,
`observability.json`, `alerts.json`, and the two alert secrets (the webhook address and the mail password) in the credential store.
Re-upgrading picks them up again. To remove the secrets for good, delete the `alerts` entries (`webhook_url`, `email_password`) from the
credential store, or use Remove on the Alerting settings before you roll back. A script that checks for a 500 when the disk is full or the
archive cannot be opened should now also accept 503, which those cases answer from 5.59.0.

### After upgrading to 5.60.0 or newer

There is no database change, and nothing needs to be run first. **5.60.0 fixes a fault in 5.59.0 and 5.59.1 that could damage the
archive** (the fault, who is affected and what to do are in the [changelog](../CHANGELOG.md) and under
[Upgrading from 5.59.0 or 5.59.1](#upgrading-from-5590-or-5591)). New in the upgrade itself: the report, the archive check after the
old version stops, the automatic restore, and the maintenance page from the start of the backup. The ones that matter are described
in the sections that follow. The **update check, the signature check and rollback work as before**.

### Upgrading from 5.64.0 or older to 5.65.1: refresh the updater first

5.65.0 marks older change-history events as kept and seals them the first time it starts, which moves each environment's evidence
chain head without a sync. The updater that shipped with 5.65.0 and earlier did not accept that, so the upgrade could stop with
"chain head(s) changed although no sync ran", roll back, fail the same check again and ask for an operator. Your data is intact
when that happens. 5.65.1 fixes it, but the fix lives in the root-owned updater, and an upgrade is checked by the updater that is
already installed. So, before upgrading a server that is on 5.64.0 or older, run once:

```bash On the server
sudo bash get-ocw.sh --refresh-updater --version 5.65.1
```

(Since 5.67.0 the Updates page of a server whose updater is older than 5.65.1 gives this command with the version you are about to install, for example `--version 5.67.0`, and the installer form for how the server was installed. Any release from 5.65.1 on carries the fix, so use the version the page names. From a checkout: unpack the 5.65.1 release and run `sudo bash server/install.sh --refresh-updater`.) It refreshes the updater and
touches no data. The Updates page of a 5.64.0 server does not show this step (it still runs the 5.64.0 code), so do it by hand
before you upgrade. If you did not refresh and the upgrade stopped, run `sudo ocw-updater clear-failure` and apply again: the retry
passes because the events are then already sealed. A server that is already on 5.65.0 or newer does not need this step.

### If an upgrade says it needs a newer installer

The refusal `needs_install_sh` ("X.Y.Z needs installer version X.Y.Z or newer; this server's installer is A.B.C") means the release changed
something only the installer replaces (the systemd units or the `ocw-updater` command). Nothing was changed on the server. Run the command that
matches how the server was installed (the report and `ocw-updater status` say which):

| Installed with | Run, on the server |
|---|---|
| the one-line installer (`get-ocw.sh`) | `sudo bash get-ocw.sh --refresh-updater --version X.Y.Z` |
| an unpacked release folder | `sudo server/install.sh --refresh-updater` from the folder of release X.Y.Z |

If you run `sudo server/install.sh --refresh-updater` by hand from the cached release folder on a server installed with `get-ocw.sh`, the install is recorded as a release-folder install, and a later refusal then names the folder command; run the `get-ocw.sh` command once to record it again.

Then `sudo ocw-updater clear-failure` and upgrade again. Do not run `sudo server/install.sh` without `--refresh-updater`: that is a full reinstall.
The refresh touches no data. A server installed before 5.63.0 did not record how it was installed, so its report names both commands; the next
refresh records it. `sudo ocw-updater status` shows "installer X (method)" on its updater line.

### The updater refreshes its own units and command

After a manual refresh (the commands above),  the units, the `ocw-updater` command and the updater's own code are the new release's, and later releases that only
change those files (and keep every sandbox setting as strict or stricter) need no manual step: the updater refreshes them itself, records it in
the audit log and the upgrade report, and undoes it if anything fails. A release that adds a unit, loosens a sandbox or changes anything else the
installer does will still ask for the command above. To keep the updater from ever changing these files by itself, run the installer with
`--no-self-refresh`; `ocw-updater status` shows the switch.

**Where you see it.** The approval screen's preflight list has a line when the release changes the updater's own files: either "the updater does it itself after the upgrade has passed its health checks", or "needs installer version X or newer" with the exact command for how the server was installed (and the Upgrade button stays off until you have run it). If a refresh fails or is skipped, the upgrade still finishes; the Updates page shows "The updater's own files are older than this release needs" with `sudo ocw-updater refresh-updater` (and the installer command if that is refused), System health shows an Updater files warning, and `ocw-updater status` says so, until a refresh succeeds.

**What changes for the command line.** `ocw-updater` starts the updater in a clean environment. The update check and the key tools
(`check`, `enable-check`, `disable-check`, `verify`, `audit`, `keys`) run as the application's account and read their settings (the update
channel, the mirror, the revocation address, the certificate file) from the application's own settings file, as the service does, not from the
environment you run them in; only the proxy settings (`https_proxy`, `http_proxy`, `no_proxy` and their upper-case forms) still pass through.

### After upgrading to 5.68.0 or newer

- **The first OPA scan after the upgrade rebuilds Access Explorer** with the new naming rules (the stored scan of the earlier release is not used). Run
  **Refresh OPA scan** once, or wait for the next scheduled refresh. **Counts change:** server counts for label rules go up; a person's individual
  account counts go down; some rows earlier releases named are now Not named with a reason.
- **Known issue in every release up to 5.67.0.** A label rule that reached servers in more than one resource group showed the rule's wording (from 5.45.1 with
  unconfirmed possible matches), not a server list. From 5.44.5 to 5.67.0 an individual Active Directory account was shown to every member of the granting
  group. Re-export access reviews made on those releases.
- **The first daily snapshot after the upgrade is sealed in map format 3** (a label rule's servers are kept once per distinct set). Snapshots from before
  are kept as they are; the Access map says, on a date before the upgrade, that its figures can show less access than OPA gave and showed each individual
  account for every group member, and comparing two snapshots across the upgrade says that the counting rules changed.
- **Rolling back to 5.67.0 is safe.** It reads a format-3 snapshot without error but does not know the server sets, so its Access map shows label rules
  reaching no servers on days sealed after the upgrade. The snapshots are intact and read correctly again after you upgrade once more. 5.67.0 does not use
  the scan 5.68.0 stored, so it runs a new scan of its own.
- The scan reads one more list (the team's servers) to count servers that the project lists did not show. A service key that cannot read it is
  named in the scan's warnings, and label rules then say "the latest scan could not read the team's full server list".

### After upgrading to 5.72.0 or newer

- **Encrypted backups are new and off until you set them up.** Nothing changes on an upgraded server until an administrator adds a backup key on the server's command line
  (`sudo ocw-updater backup-key add --file key.pub --label TEXT`) and turns the schedule on in Settings > Backups. See [Backups and restore](hosting.md#backups-and-restore). They
  are separate from the updater's own pre-upgrade copies of the archive, which work as before.
- **The updater must have refreshed its own files first.** A server whose updater has not done so shows the command to run in Settings > Backups
  (`sudo bash get-ocw.sh --refresh-updater --version 5.72.0`), because the backup key commands live in the updater.
- **No database change.** Rolling back to 5.71.x works the same way as before: the root-owned backup key file, the backup folder and the backups stay where they are, unused, and the
  older version starts as it did. Upgrading again picks them up. A backup made by 5.72.0 is a plain file in the backup folder; the older version ignores it.
- **Setting up backups the first time:** follow "Set up encrypted backups (first run)" in [Backups and restore](hosting.md#backups-and-restore): add a key, restart the service when the command says so, check the key, pick a time, turn the schedule on.
- Backups are tested on x86_64 Linux servers only.

### After upgrading to 5.71.0 or newer

- **One small database change** (a table that records since when each later-added event type has been kept). A rollback to 5.70.0 or 5.69.0 keeps the
  archive, its seals and evidence packages working: the updater's checks pass and packages built after the rollback verify. The older release
  reports **degraded mode** with a critical `database.schema` self-check, because the database is one version newer than it knows; this is
  expected and clears when you upgrade again.
- **Administrator revocations are kept from the upgrade on.** In an archive that keeps every event type, the first start of 5.71.0 seals the revocation events it already holds. This moves that environment's chain head once. The updater accepts it, and packages built afterwards verify. That first start
  takes longer on a large archive (about 4 minutes on a 3.5 GB lab archive); the updater waits for it. For a period before the upgrade, having no revocation rows does not show that none happened.
- **The report formerly called Admin Privilege Grants is now Admin Privilege Grants and Revocations.** Its key and every link are unchanged.
- **Evidence packages and report downloads.** A package carries one framework, new files and a relabelled coverage line; a 5.70.0 checking program still passes a 5.71.0 package. A report's "Export CSV and sheet (zip)" holds the same CSV as before with how it was produced. See [frameworks.md](frameworks.md) and [evidence-package.md](evidence-package.md).

### After upgrading to 5.70.0 or newer

- **No database change. Run Refresh OPA scan once after the upgrade** (or wait for the next scheduled refresh). A release does not use a scan stored by
  an earlier minor release, so until then Access Explorer says "No stored OPA scan for this environment yet". The archive and its history are not affected.
- **The Users view looks different.** Rows are selected and shown in a panel or drawer, the policy table moved to a Policies tab, and "Resource
  evidence" is gone. See [Access Explorer: the Users view](access-explorer-users.md). The other Access Explorer views are unchanged.
- **Conditions read differently in exports.** A policy's MFA and approval times are worded the same in every view and every export: "every 60 min" (it was "every 3600s" in the other views and in exports), "expires after 15 min" (it was "900s"), "1 min 30 s" for 90 seconds, "8 h" for whole hours from 2 h up. Nothing about the policies changed; if you compare an export made before 5.70.0 with a newer one, expect this difference in the Conditions column.
- **New addresses.** A person and a resource have an address that holds ids only. A link made in one environment does not open in another: it says so
  and shows nothing about the person or the resource.
- **Rolling back to 5.69.0 is safe.** It does not know the new addresses and opens the Users list instead. It does not use the scan 5.70.0 stored,
  so run Refresh OPA scan once after the rollback too.
- **A reverse proxy or gate in front of OCW** needs no change: the new addresses use only the address fragment and the existing data requests.
  Those requests now say `no_active_environment` when no environment is active, and `job_not_done` while a scan is still running.

### A server on Python 3.9 (5.69.0)

**On a computer (the desktop launcher).** If the project's `.venv` was made with Python 3.9, the launcher no longer reuses it: it moves it to `.venv-py3.9-old` and builds a new one with the Python it is running under (install Python 3.10 or newer first). The archive and settings next to it are not touched.

**On a server.** 
OCW 5.69.0 needs Python 3.10 or newer. **From the web Updates page, a server that runs 5.68.0 declines the upgrade on Python 3.9** with "OCW 5.69.0 needs Python 3.10 or newer. This server has Python 3.9.x. Nothing was changed", and the installed release keeps running. From the command line on such a server, `sudo ocw-updater stage` or `sudo ocw-updater apply 5.69.0` stops while building the new Python environment (a pip error, exit code 2) before anything is backed up or switched, so the server keeps running 5.68.0; the 5.68.0 updater has no Python check of its own, so the message is pip's, not a plain sentence. This was seen in a lab run. The 5.69.0 installers refuse Python 3.9 in plain words. To upgrade, move OCW to a server on Ubuntu 24.04, or Debian 12 or newer, as [Supported platforms](supported-platforms.md#move-a-server-to-a-supported-release) describes.

### Upgrading a Python 3.9 or 3.10 server (Ubuntu 22.04) to 5.63.0

On Python 3.9 or 3.10 (Ubuntu 22.04) an in-app upgrade could not finish before 5.63.0: the new release's Python environment was linked to the
running one, the link pointed at itself after the switch, the service failed to start and the upgrade was rolled back. 5.63.0 fixes this, **but the
staging step of the upgrade into 5.63.0 is run by the version you have installed, so the fix only helps upgrades from 5.63.0 on.** Servers on Python
3.11 or newer (Ubuntu 24.04, Debian 12 and 13) are not affected and need nothing. To check, on the server:

```bash
/opt/opa-compliance-wizard/current/.venv/bin/python --version
```

If it prints `Python 3.9.x` or `Python 3.10.x` (use the folder you installed to, if it is not the default), do the steps below once before upgrading to 5.63.0:

1. Open a drop-in for the staging service: `sudo systemctl edit ocw-stage@.service`. Paste exactly this into the editor (it works for any 3.x minor
   version, because it runs the installed release's own Python and puts that release's packages on the staging program's path only), then save and close it:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/bin/sh -c "V=/opt/opa-compliance-wizard/current/.venv; exec \"$$(readlink -f $$V/bin/python)\" -c \"import sys, runpy; sys.path.insert(1, sys.argv[2]); sys.argv[1:] = sys.argv[1:2]; runpy.run_module('server.updater.stage', run_name='__main__', alter_sys=True)\" %i $$V/lib/python3.*/site-packages"
   ```
2. Stage and apply as usual: `sudo ocw-updater stage 5.63.0`, then `sudo ocw-updater apply 5.63.0` (or approve it on the Updates page).
3. When the upgrade has finished, remove the drop-in: `sudo systemctl revert ocw-stage@.service`. If you leave it in place, later staging would run with
   the old release's packages. Later upgrades need nothing else.

The one-line installer cannot do this for you: on a server that already has the upgrade layout, `get-ocw.sh` leaves the installed release alone, and `--refresh-updater` replaces only the updater, the units and the `ocw-updater` command, not the release the service runs.

If an upgrade was already tried and rolled back, run `sudo ocw-updater status --report`, then `sudo ocw-updater clear-failure`, and follow the steps above.
If the report says the upgrade could not be rolled back automatically, run `sudo ocw-updater status` and send the support bundle before doing anything else.

### Upgrading to 5.62.0: Folder Builder is an add-on

**Before upgrading a server to 5.62.0, run `sudo server/install.sh --refresh-updater` from the 5.62.0 download (with the one-line installer: `sudo bash get-ocw.sh --refresh-updater --version 5.62.0`).** Every existing server needs this, with or
without Folder Builder; the upgrade is refused (nothing changes) until it has been done. Folder Builder is no longer in the main download:
if you use it, install the add-on after the upgrade; if you do not, nothing else needs doing. The steps:

1. **First, once:** on the server, from the 5.62.0 download, run `sudo server/install.sh --refresh-updater`. The `ocw-updater` command
   gained `addon`, and the command is rendered by the installer, which is why the upgrade asks for this first. The release notes on the Updates page say so in their opening lines, before you approve
   anything.
2. Upgrade as usual.
3. If you used Folder Builder: `sudo ocw-updater addon install folder-builder`, then **Settings > Add-ons > Turn on** (an administrator, with a
   second factor). Your data, folder templates and Audit Log history are untouched; environments that used Folder Builder keep writing with
   the credential they have until you give them one of their own. Changes now need a fresh second factor (10 minutes), which they did not
   before. Everything is in [The Folder Builder add-on](folder-builder-addon.md).
4. From here on, an upgrade carries the add-on along: it downloads, verifies and installs the add-on for the new version before switching
   anything, and stops with nothing changed if it cannot.

**Rolling back to 5.61.0** is code only, and it ignores the new files (the add-on folder and the add-on setting; the write credential you entered stays in the credential store, unused). **But it brings back 5.61.0's built-in Folder Builder: it writes with the reporting credential and without the 10-minute unlock, for anyone who has Write to the OPA tenant, until you upgrade again.** To stay read-only after a rollback, set **Write to the OPA tenant** to **Deny** for everyone under Shared permissions first. After a rollback, upgrading to a version newer than 5.62.0 stops with `addon_unavailable` while the add-on is installed; run `sudo ocw-updater addon uninstall folder-builder`, upgrade, then install it again.

### Which protections apply from which upgrade

The updater is a separate, root-owned program. It replaces itself only after an upgrade has completed successfully. So **the
upgrade that installs 5.60.0 is carried out by the updater you already have, and the first upgrade carried out by the 5.60.0
updater is the next one.**

| Upgrade | Run by | Report | Archive check after the old version stops | Automatic restore | Maintenance page from the backup start |
|---|---|---|---|---|---|
| From 5.58.2 or older to 5.60.0 | the old updater | No | No | No | No |
| From 5.59.0 or 5.59.1 to 5.60.0 | the old updater | No | No | No | No |
| From 5.60.0 to a newer version | the 5.60.0 updater | Yes | Yes | Yes (when it is provably safe) | Yes |

What the run that installs 5.60.0 **does** have: the signature and manifest checks, the preflight, the backup with its integrity
check, the eight health checks, one automatic rollback, the support bundle on failure, and the 5.60.0 server itself, whose archive
check no longer releases SQLite's locks. What it **does not** have: a report of its own (it writes the same short record and support
bundle as before), a check of the archive between the old version's stop and the new version's start, an automatic restore, and a
maintenance page before the backup starts. **Your recovery from a damaged archive in that run is therefore the pre-upgrade copy and
the steps in [Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand).** The new updater is installed when the run
completes, and `ocw-updater status --report` works from then on.

Installing the 5.60.0 updater first (`install.sh --refresh-updater` from the 5.60.0 release) and letting it carry out an upgrade
of an older application has not been tested and is not supported for this upgrade. Run the refresh after the upgrade has completed.

A server on 5.58.2 or older never had the fault, and its old version is safe to stop. The case that needs care is a server that is
running 5.59.0 or 5.59.1.

### Upgrading from 5.59.0 or 5.59.1

5.59.0 and 5.59.1 contain a fault that can damage the archive when an upgrade or a restart follows (the details are in the
[changelog](../CHANGELOG.md)). The running server holds the fault until it is stopped and replaced, and the upgrade that installs 5.60.0
is carried out by the old updater, which does not check the archive after the stop. So the faulty version must not be running
when the upgrade starts, and must not be started again. Do exactly this, in this order:

1. **Stop the service and leave it stopped.** `sudo systemctl stop opa-compliance-wizard`. From here on, do not start 5.59.0 or
   5.59.1 again, for any reason.
2. **Copy the archive.** Copy `audit_store.db` (and `audit_store.db-wal` and `audit_store.db-shm` if they exist) together to a
   folder only root can read. Copy them; do not move, rename or delete anything in the data folder.
3. **Check the copy**, as described in [Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand) (step 5, run on the
   copy). A stop can be the moment of damage, so do not assume the file is whole. If the check fails, the archive is already
   damaged: do not upgrade yet. Follow [Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand) with the newest
   older backup that passes the check, still without starting 5.59.0 or 5.59.1, and then continue with step 4.
4. **Upgrade with the service stopped.** `sudo ocw-updater stage 5.60.0`, then `sudo ocw-updater apply 5.60.0`. Both work with the
   application stopped. The updater makes its backup while nothing has the archive open, and the first version to start on the
   archive is 5.60.0. The Updates page is not available for this upgrade.
5. **Read the result.** `sudo ocw-updater status`. This run is carried out by the old updater, so if it fails the old updater is
   still the one installed: it has `status` but not `status --report` (that answers "unrecognized arguments"), and it wrote no
   report. Read `sudo ocw-updater status` and the journal (`sudo journalctl -u opa-compliance-wizard -n 50 --no-pager`).
   If 5.60.0 does not start and the journal says "file is not a database" or "database disk image is malformed", the archive is
   damaged. Do the steps of [Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand) yourself, stopping before its
   last step (do not start the service): stop the service, move the damaged archive aside together with its `-wal` and `-shm`
   files, copy in your copy from step 2 if it passed its check (otherwise the updater's pre-upgrade copy), set its owner and
   mode, and check it. Then repeat step 4 with the service still stopped.
   If the updater rolls back, it starts the previous version, which is the faulty one: stop the service again at once
   (`sudo systemctl stop opa-compliance-wizard`), read the support bundle and do not leave 5.59.0 or 5.59.1 running.

From 5.60.0 on, the updater refuses to roll back to, or restore onto, 5.59.0 or 5.59.1, and the Updates page does not offer it.
The run that installs 5.60.0 is carried out by the old updater, which cannot be changed: that is why step 5 says to stop the service
if it rolls back.

There is no other supported route from 5.59.0 or 5.59.1. Do not start the service to use the Updates page, and never start 5.59.0
or 5.59.1 on a real archive again (see the [troubleshooting guide](troubleshooting.md#restore-a-backup-by-hand)).

### Read the upgrade report

Every upgrade started by the 5.60.0 updater or newer writes a report of what it did, step by step, with the time of each step and what
it checked. It exists even if the updater is stopped part way (for example by a power cut): it is written as each step starts.

**Where to read it**

- **On the Updates page** (administrators): **Run details** on the last run, and on each run in the history, opens the report; **Download report** saves
  it as a text file to attach to a ticket (**Download data (JSON)** and **Copy report** are beside it).
- **On the server:** `sudo ocw-updater status --report` prints the report of the last run. It works when the web application is down.
  `sudo ocw-updater status --report <reference>` prints a named run, `sudo ocw-updater status --report --list` lists the runs with their result and reference,
  and `sudo ocw-updater status --report --json` prints the same facts in a form a script can read. `ocw-updater status` shows the command for
  the last run (a "Report:" line).
- **In the support bundle:** the report is the first file in it.
- **On disk:** `<data folder>/upgrade/reports/<reference>/` holds `report.txt` and `report.jsonl` (root-owned, group-readable by the
  application account only). The newest 50 reports are kept, and any report whose backup or damaged copy still exists.

**How it is laid out.** The same text is shown everywhere, so a page, a download and the command agree.

| Section | What it tells you |
|---|---|
| The title | The two versions and the reference (`upg-` and eight characters) to quote to support. Times are UTC. |
| **RESULT** | Four lines, always in this order: **Code** (which version is selected, and whether it runs), **Service** (running or stopped, since when), **Archive** (intact, restored, damaged or not checked) and **Next** (the one thing to do). |
| **WHY IT FAILED** | Only on a failed run. The reason, and the start-up error the application itself reported, quoted with its time. |
| **WHAT HAPPENED, STEP BY STEP** | Each step with its time, what it did, the result (`ok`, `FAILED`, `DAMAGED`, `skipped` or `not reached`) and how long it took. |
| **ARCHIVE** | What was checked, when, and with what result. After a restore, the backup used and the reasons it was safe to use. |
| **WHAT WAS NOT CHECKED** | Every check that did not run, and why. |
| **FOR SUPPORT** | The signature verdict, the schema versions, the updater version and the name of the support bundle. |

**How to read it.** Start with RESULT. Every statement there names the check it rests on and when it ran. If a line says the archive
was "not checked", the report does not know whether the archive is intact; it never fills the gap with a guess. Read **Next** and do
that. If you need support, attach the report (or the support bundle, which holds it); the report is redacted, but read it first
([What to send](troubleshooting.md#what-to-send)).

An upgrade that was refused before anything changed has a short report whose Archive line says it was not touched. A run that
succeeded has one too, with the archive check and the eight health checks in it.

### The archive check and the automatic restore

**After the old version stops, nothing has the archive open.** That is the only moment the file can be checked without the server
changing it. The check is in two parts, and the report says which one a result comes from:

1. **Before the new version starts (seconds).** The file's header, the schema and the root pages, read through SQLite as the
   application's account so that no root-owned side file appears. A WAL file left by a clean stop is part of the database and is read
   normally. This is the check that decides whether to start, restore or stop.
2. **After the new version starts (minutes on a large archive).** SQLite's full quick check runs in the background, at low priority,
   with a time limit that grows with the archive (about ten minutes per GB, never under two hours); the report says how long it took,
   and yields to requests. Its result is added to the same report. If it finds damage, the updater writes
   `<data folder>/upgrade/archive-alert.json`; the application then raises a **critical alert** (if alerts are on) and a critical
   item, **Archive check after upgrade**, on System health. Both give the run reference and the next step, and clear when the file
   is gone (a later full check passed, or an operator dealt with it). On a 3 GB archive the full check took about nine minutes in
   our lab.

**Putting a backup back is fast because the backup was checked once.** When the updater makes the backup it runs the full integrity
check and records the file's SHA-256. A restore copies the file, requires the copy to match that checksum, and then runs the first
check above on it. A backup made by an older updater has no recorded checksum and gets the full integrity check instead. While the
backup is made and while it is put back, the maintenance page and the Updates page show how far it is and the time left at the rate measured so
far ("Backup: copying 62 % · about 20 s left"); until a rate is measured they say "a few minutes for a large archive", never a fixed time.
The percent covers the copy. When the copy is complete the updater checks it, which has no measurable end: the line changes to
"Backup: checking the copy · elapsed 0:14" (no percent, no time left) and keeps counting until the check is done.

When the check finds damage, the updater **never starts a version on it**, and decides between two outcomes:

- **Restored automatically.** Only when all of this is true: the backup is from this run and passed its own integrity check;
  syncs were paused before the backup started and stayed paused (the maintenance page is up from then); no sync or job was
  running when the backup started; no write was made between the backup and the stop, shown two ways that must agree (every application log file that overlaps the window,
  the live one and the rotated ones, covers it without a gap and shows no write; and the application's own last-write record,
  `last-write.json` in the data folder, names a time before the backup started; if a file is missing, linked, too large or
  unreadable, or the files do not cover the whole window, that counts as not shown); and the backup's audit chain heads equal
  the ones read before the backup. The damaged file is moved aside (never deleted) to `<data folder>/upgrade/damaged/<reference>/`,
  the backup is copied in as the application's account with mode 0600, the restored file is checked, and the **previous** version is
  started on it. **The upgrade counts as failed and you stay on the old version.** The report states the backup's time and says that
  nothing archived after that time was lost, with the reasons. Keep the damaged copy until support says it can go.
- **Not restored: an operator is needed.** If any of that cannot be shown, the service stays stopped so nothing writes to the file, the
  maintenance page stays up, and the run ends as `failed_needs_operator` with the reason `archive_damaged`. The report names what was
  missing and what a restore would lose.

The archive check is also made when the updater rolls back, so the report says whether the archive was intact before the previous
version was started again.

### If the archive is damaged during an upgrade

`sudo ocw-updater status --report` exists in the updater of 5.60.0 and newer. The upgrade that installs 5.60.0 is carried out by
the older updater: if that run fails, the command answers "unrecognized arguments" and there is no report. Run
`sudo ocw-updater status` (every updater version has it), do not start the service, and go to
[Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand).

1. Run `sudo ocw-updater status --report` and read RESULT and ARCHIVE. If they say the archive was **restored**, you have nothing to do: the
   previous version is running on the backup taken at the start of the upgrade, and the report says what that means. Keep the
   damaged copy.
2. If they say **damaged, not restored**, the service is stopped on purpose. Do not start it. Follow
   [An operator is needed](troubleshooting.md#an-operator-is-needed) and
   [Restore a backup by hand](troubleshooting.md#restore-a-backup-by-hand). Build a support bundle first (`sudo ocw-updater bundle`).
   When the report's Code line says 5.59.0 or 5.59.1 is selected, the updater refuses `restore` (it never starts those versions)
   and the report's Next step says so: restore by hand without starting the service, then upgrade to 5.60.0 or newer with the
   service stopped ([Upgrading from 5.59.0 or 5.59.1](#upgrading-from-5590-or-5591), step 4).
3. After a restore, events stored in the last moments before the backup may be missing; the next sync fetches them again where the
   vendor still holds them, which for Okta is the last 90 days.

### Roll back, or restore data

**Backups and a rollback to 5.71.0 or older (5.72.0).** The backup folder's write grant (`60-ocw-backup-destination.conf` beside the service unit) stays in place while the older version runs. It is a write grant to a folder the application account already owns, so it costs nothing, and the older unit starts normally with it. An uninstall run from the older version does not know the file and leaves it, and its folder, behind: delete `/etc/systemd/system/opa-compliance-wizard.service.d/60-ocw-backup-destination.conf` and the empty `.service.d` folder after it.

**After a rollback from 5.72.0 to 5.71.x, check the updater.** Symptom: upgrades never start after the rollback. 5.71.0 has no Updater watcher row, so nothing alerts. Check: `systemctl is-active ocw-upgrade.path`. If it is not `active`, run `sudo systemctl reset-failed ocw-upgrade.path ocw-upgrade.service && sudo systemctl start ocw-upgrade.path`, then check again. A rollback run by the 5.72.0 updater recovers by itself; this step is for one run by a 5.71.0 updater.

**Alerts after a rollback to 5.71.x.** 5.71.x has no backup checks, so:
- No backups are made, and nothing alerts about it. The **Backup made** notices stopping is the signal; a monitor that uses `/healthz?strict=1` stays green because 5.71.x ignores `strict=1`. If you want an alarm, set one on your alert channel for "no Backup made for 36 hours".
- Backup alerts that were open send a `[Resolved]` message within 10 minutes. It is not a fix: 5.71.x does not check backups.
- The backup alert settings (for example a Backup made notice you turned off) return to their defaults after a rollback and a later upgrade. Check Settings > Alerting.

#### Rollback is code only; restoring data is a separate, typed decision

- **Rollback** (automatic after a failed health check, or `sudo ocw-updater rollback` within 24 hours, then type `ROLLBACK`) switches
  the *code* back to the previous release and restarts. **Data is never touched.** A newer release may have changed the archive's
  schema; the old code can run on it only when the change was *rollback-safe*. `ocw-updater apply` tells you before you approve.
- **Restore** (`sudo ocw-updater restore --confirm RESTORE`) replaces the archive with the copy taken before the last upgrade. It
  **loses every event archived since**, and is a typed operator decision. (The one exception, from 5.60.0 on: if the archive is
found damaged right after the old version stops, the updater may put back the copy it took minutes earlier, only when it can show
that nothing was written in between; see [The archive check and the automatic restore](#the-archive-check-and-the-automatic-restore).) The Updates page offers it too, naming the exact copy; the database
  it replaces is moved aside, never deleted. Do this only if the maintainers tell you to, and after you have the support bundle.
- If the rollback itself fails, nginx shows a page saying an operator is needed, a `CRIT` line goes to the journal, `upgrade.failed` is
  written to the Audit Log, the state is `failed_needs_operator`, and a bundle is written. `sudo ocw-updater status --report` says what happened
and what to do (from 5.60.0), and so does `ocw-updater status`. Only
  `sudo ocw-updater clear-failure` on the server ends that state; the Updates page does not offer it.
- A version that failed is not tried again until `sudo ocw-updater clear-failure`; after two failures it stays off.
- Deleting old pre-upgrade backups is command-line only: `sudo ocw-updater prune-backups --keep N --confirm PRUNE` (never the newest
  copy, never the last upgrade's). They are the only copies of the archive that the web application cannot touch.

### The support bundle

When an upgrade fails, the updater builds a redacted bundle (`ocw-support-<from>-to-<to>-<time>-<id>.tar.gz`, at most 5 MB) before
anyone asks. From 5.60.0 its first file is the [upgrade report](#read-the-upgrade-report) (`report.txt`, then `report.jsonl`). An administrator can download it from the failed upgrade's Audit Log entry, or from a shell: `sudo ocw-updater bundle`
(`--include-hosts` keeps host and environment names). Attach it to a **private** report as [SECURITY.md](../SECURITY.md) describes.
**Nothing is ever sent automatically.**

- **In it:** versions, the reason and failed step, timings, OS/Python/SQLite/systemd versions, free space, the manifest, the health
  results, `pip freeze`, schema before and after, the last 500 journal lines of each OPA unit and of the updater, `nginx -t`,
  `systemctl status`, this run's audit entries, and `redaction-report.txt` (how many things were redacted, never what).
- **Never in it:** the settings file, anything from the keyring, the session key, the archive or any row of it, environment (tenant)
  details, the nginx site file (it holds the proxy secret), request bodies, cookies.
- **Redacted before it is written:** the values of every secret in the settings file wherever they appear; variables named
  `*SECRET`, `*TOKEN`, `*PASSWORD`, `*KEY`; `Authorization`, `Cookie` and `Set-Cookie` headers; Okta tokens and JWTs; long token-like
  strings; e-mail addresses, Okta subject ids, host names and IP addresses, tenant and environment names (replaced by salted hashes).
  Host and IP detection is pattern-based: read the bundle once before you send it.

### The `ocw-updater` command

| Command | What it does |
|---|---|
| `status [--json]` | Installed, staged, scheduled, updater health, keys, backups, last run, and the command to read its report. Reads only. |
| `status --report [<reference>] [--list] [--json]` | The [upgrade report](#read-the-upgrade-report) of the last run or a named one; `--list` lists runs; `--json` prints the machine-readable twin. Works with the web application stopped (5.60.0). |
| `stage <file or version>` | Verify and stage a release (root). |
| `apply <version> [--at "YYYY-MM-DD HH:MM" [--tz ZONE]]`, `cancel` | Install now or schedule it (typed confirmation); `cancel` removes a schedule. |
| `rollback`, `restore --confirm RESTORE` | Code-only rollback; archive restore (above). |
| `bundle [--correlation ID] [--include-hosts]`, `clear-failure` | Support bundle; allow a failed version again. |
| `prune-backups --keep N` or `--name FILE ...` with `--confirm PRUNE` | Delete old pre-upgrade archive copies. |
| `trust list`, `trust seed`, `trust apply <revocation.json>`, `trust add <key.json>` | The signing keys root trusts. |
| `addon status [--json]`, `addon install <name> [--from-file F]`, `addon uninstall <name>` | The Folder Builder add-on (5.62.0): verify and install the package for the installed version, remove it, say what is there. Root. See [The Folder Builder add-on](folder-builder-addon.md). |
| `nginx-sync` | Apply the current release's nginx template (the maintenance page). |
| `check`, `enable-check`, `disable-check`, `verify`, `audit`, `keys ...` | The update check and key tools (run as the application's account automatically). |

### The units behind it

The installer adds `ocw-stage@.service` (downloads and unpacks as an unprivileged account; optional proxy settings in
`/etc/ocw-updater.env`), `ocw-upgrade.path` and `ocw-upgrade.service` (root: activate, roll back, resume after a crash).

**Start limits on older systemd.** The path unit sets `TriggerLimitIntervalSec=` and `TriggerLimitBurst=`, and `ocw-upgrade.service` sets
`StartLimitIntervalSec=120` and `StartLimitBurst=30`, so a burst of requests can never trip systemd's default limit and leave the service failed.
systemd 249 (Ubuntu 22.04) does not know the two `[Path]` keys and logs "Unknown key name 'TriggerLimitIntervalSec' in section 'Path', ignoring" at every
`daemon-reload`. That is harmless: the limit that matters is the one on the service, which every supported systemd honours, and the path unit then
uses systemd's own default trigger limit. Newer systemd versions apply both.

## Upgrade a computer install

An install made by [Install on your computer](install-computer.md) has no sign-in, so there is **no MFA** for upgrading. The guided
upgrade asks you to **type the version** instead; everything else is the same as on a server: signed, verified, logged. Your data is
copied into the new version, and the old version is kept so that you can go back.

The **Updates** page inside the tool shows the same two commands:

<!-- site:shot g-updates -->

Step by step:

The commands below are run from the folder that **holds** `opa-wizard` (your home folder), not from inside it. The upgrade
renames the `opa-wizard` folder, and Windows refuses to rename a folder while a terminal window is inside it. If your folder has
another name or place, use that in the commands.

1. **Stop the tool.** Click in the terminal window it runs in, hold **Ctrl** and press **C**. On Windows also close File Explorer
   windows that show the tool's folder.
2. **Go to your home folder.** Use the same window, or open a new one ([how](install-computer.md#open-a-terminal)):

   ```bash Mac or Linux
   cd ~
   ```

   ```powershell Windows
   cd $HOME
   ```

3. **Ask whether there is a newer release.** This sends one request to the release host and nothing about your data.

   ```bash Mac or Linux
   python3 opa-wizard/launch.py upgrade --check
   ```

   ```powershell Windows
   py -3 opa-wizard\launch.py upgrade --check
   ```

   ```console What you see when there is nothing newer (a few lines that start with { may come first)
   Installed        X.Y.Z   (/Users/you/opa-wizard)
   Channel          stable
   Latest           X.Y.Z   released ...
   You are up to date.
   The check sent one HTTPS request to the release host and nothing about your tenant, users or data.
   ```

   If it names a newer version, go on.

4. **Upgrade.** It downloads the release, checks its signature, prepares it, and shows what will change.

   ```bash Mac or Linux
   python3 opa-wizard/launch.py upgrade
   ```

   ```powershell Windows
   py -3 opa-wizard\launch.py upgrade
   ```

5. **When it asks, type the version number it shows and press Enter.** That is your approval. Anything else stops the upgrade with
   nothing changed.
6. **Wait for the last line.**

   ```console What you should see at the end (your version numbers will differ)
   Upgraded to X.Y.Z. The previous version (5.58.2) is kept in opa-wizard-previous.
   ```

7. **Start the tool again** with the "start it again" commands in
   [Install on your computer, step 2](install-computer.md#step-2-start-it).

If a message on Windows says the folder is **locked**, a program still has the folder open. Close the tool's window, any File
Explorer window, editor or antivirus scan that shows the folder, and run the command in item 4 again. Nothing was changed.

If a message says the upgrade was **refused** or **failed**, nothing of yours was changed, or everything was put back: the message
says which. Read it, and see "If you get stuck" at the end of this page.

Other forms (Windows: `py -3 opa-wizard\launch.py ...`):

```bash From the folder that holds opa-wizard
python3 opa-wizard/launch.py upgrade --to 5.53.0                        # a specific version (must be newer than the installed one)
python3 opa-wizard/launch.py upgrade --from-file ocw-5.53.0.tar.gz ocw-5.53.0.tar.gz.minisig    # files you brought (see offline, below)
python3 opa-wizard/launch.py upgrade --restore-previous                 # bring the previous version back (type RESTORE)
python3 opa-wizard/launch.py upgrade --discard-previous                 # delete the kept previous version (type DELETE)
python3 opa-wizard/launch.py upgrade --status
```

What it does, in order. It stops, having changed nothing you own, at any step before the last:

1. Downloads `ocw-<version>.tar.gz` and its `.minisig` (or takes the files you name) and applies any published signing-key revocation.
2. **Verifies the signature, the signed manifest and the version against the keys pinned in your install, before unpacking anything.**
   An unsigned, altered, renamed, wrongly signed, downgrading or mislabelled file is refused, and so is an archive with links,
   absolute or `..` paths, Windows device names or files the manifest does not list.
3. Unpacks into a sibling folder, `<your folder>-<version>`, and builds its Python environment from the hash-pinned `requirements.lock`.
4. Shows what changes (database changes, and whether a rollback can undo them) and asks you to type the version.
5. Copies your data into the new folder, swaps the folder names (`<your folder>` becomes `<your folder>-previous`), then starts the new
   code once, which also migrates the **copy** of the database. If that fails, the previous folder is put back automatically.

Your data is **copied, never moved**: `audit_store.db` (copied with SQLite's online backup, integrity-checked), `environments.json`,
`audit_log.jsonl`, `banner_config.json`, `access_control.json`, `secrets_log_cache.json`, `update_check.json`,
`release_keys.local.json`, `.env`, your saved folder templates and `folders_result_*.csv`, with their permissions. Credentials in your
operating system's keychain are not touched. The previous folder keeps its own copies until you delete it (`--discard-previous`),
including the plain-text files above. If you keep the data elsewhere (`OPA_DATA_DIR`), it is not touched at all.

**Restoring.** `--restore-previous` swaps the folders back (the one it replaces is kept as `<your folder>-replaced-<version>`). By
default it is **code only**: your current data stays, and the restore is refused if the newer database can no longer be read by the
older code. `--restore-data` brings back the previous folder's own, older data instead; everything recorded since the upgrade stays in
the replaced folder. If a swap is interrupted (power cut), run `python3 <your folder>-previous/launch.py upgrade --restore-previous`.

Exit codes: `0` ok or up to date, `1` (`--check`) a newer release exists, `2` refused, `3` failed and nothing changed or everything was
put back, `4` failed and you have to act (the message says how). For scripts, `--confirm 5.53.0` (or `RESTORE`, `DELETE`) replaces the
typed confirmation.

**Windows.** Needs no admin rights and no symbolic links. Windows will not rename a folder while a program has a file in it open: close the
dashboard (and its window), File Explorer windows on the folder and editors, and run the upgrade with the system Python, from the folder that holds the install
(`py -3 opa-wizard\launch.py upgrade`), so that the PowerShell window itself is not inside the folder being renamed. Keep the install path short: the upgrade refuses with "The install folder's path is too long for Windows" when the path plus the longest file name passes about 240 characters. Run the install folder's own `launch.py`, not
the one in `<folder>-previous`.

## The update check (off by default)

When you turn it on, the server makes **one HTTPS request a day to `api.github.com`** and nothing else leaves the machine. GitHub sees
the server's address and a fixed User-Agent (`opa-compliance-wizard-update-check`); **nothing about your tenant, users, data or host name
is sent**, and the installed version is not sent unless you tick "share my version". It only reports that a newer release exists; it
never downloads or installs anything. What is stored: the latest version seen, its publish date and link, whether a signed download is
attached, and when the check last ran (`update_check.json`, owner-only).

- Turn it on or off: **Updates** (administrators, sidebar) or `python -m server.updater enable-check` / `disable-check`
  (on a server: `sudo ocw-updater enable-check`).
- `OPA_UPDATE_CHECK=off` in the server's environment always wins and cannot be overridden from the screen; `OPA_UPDATE_CHECK=on` turns
  it on without an admin action.
- Behind a proxy, set `https_proxy` / `no_proxy` in the service's environment file. For a mirror inside your network use
  `OPA_RELEASE_API_URL` and `OPA_REVOCATION_URL_BASE` (https; redirects only to the mirror). Without a mirror, redirects are followed only
  to GitHub's own hosts.
- A failed check (no network, rate limit, bad answer) is shown in plain words on the Updates screen and recorded in the Audit Log.
  An identical failure is not logged again, and the next success says how many failed and since when.
- **Two-person rule** (Update check, "Change..."; off by default): a second, different administrator must approve within 24 hours.
- **One banner at a time** tells every signed-in user what is going on: an upgrade running or failed, then a key revocation
  (administrators), then a scheduled window, then "an update is available" (administrators).

**Release channel.** The default is `stable`. To also see releases the maintainers mark as prereleases (more testing wanted; still signed
and checked against the same keys): `python -m server.updater set-channel prerelease` (back with `set-channel stable`;
`OPA_UPDATE_CHANNEL` fixes it from the environment), or `python3 launch.py upgrade --check --channel prerelease` for one run. A
prerelease is never downgraded when you switch back; you wait for the next stable release. The installed version is added to the check's
User-Agent only if you opt in: `python -m server.updater share-version on`.

## Without internet access (offline)

On a computer with internet access, download from the release page the three files (`ocw-<version>.tar.gz`,
`ocw-<version>.tar.gz.minisig`, `manifest.json`), or, **when the release has one**, the offline bundle
`ocw-<version>-offline.tar.gz` with its `.sha256`. The bundle is the same signed release plus the hash-pinned Python packages for
Windows, macOS (Apple silicon) and Linux (x86-64 and ARM) on Python 3.10 to 3.14 (Linux needs a recent glibc: Debian 12 and Ubuntu 22.04 qualify; Alpine and Intel Macs
are not covered). The maintainers attach a bundle only to releases they built one for, so look at the release's **Assets** first.
Carry the files over on removable media. The bundle carries no signature of its own and needs none: the release inside it is verified
like any other, and `pip` refuses any package whose sha256 is not in that release's signed `requirements.lock`.

- **Computer install:** `python3 launch.py upgrade --from-file ocw-<version>-offline.tar.gz`. Nothing is fetched; packages are
  installed with `pip install --no-index --require-hashes`. For the two loose files, a `revocation.json` next to them is applied
  automatically. If a key revocation was published, you can also apply it first:
  `python -m server.updater keys apply-revocation revocation.json`.
- **First install of a server:** `sudo bash get-ocw.sh --from-dir DIR` where `DIR` holds the three files or the offline bundle
  (add `--wheelhouse DIR` for packages from a directory instead).
- **Server upgrade with an add-on installed (5.62.0):** put `ocw-addon-folder-builder-<version>.tar.gz` and its `.minisig` in the same folder as the
  release file before `sudo ocw-updater stage`; the updater verifies both and installs the add-on with the release.
- **Server upgrade:** `sudo ocw-updater stage ocw-<version>.tar.gz` then `sudo ocw-updater apply <version>` stage and apply the
  release from the file. The updater builds the release's Python environment while staging and **cannot yet install packages from an
  offline bundle**, so the server needs a route to a Python package index (a mirror or proxy is fine; proxy settings go in
  `/etc/ocw-updater.env`). A published key revocation is applied with `sudo ocw-updater trust apply revocation.json`.

## Older servers that still run from a home directory

A server set up by hand (the [manual install](install-server-manual.md)) before the upgrade layout existed runs its code from a home
directory and is upgraded with `server/deploy.sh`. You can **migrate** it once to the layout above (code owned by root, data in
`/var/lib/opa-compliance-wizard`, the root-run updater, rollback and the Updates page). Run as root, starting with the dry run, which
prints exactly what it would do and changes nothing:

```bash On the server, in the unpacked release
sudo server/install.sh --dry-run
sudo server/install.sh
```

The migration copies the data files (the originals are renamed `*.migrated-<time>`, never deleted), rewrites the units, restarts the
services and checks them, and puts everything back if they do not come up healthy. The old directory is left where it is.
`--remove-legacy-sudoers` removes the old deploy sudoers file (after checking it grants only what `deploy.sh` needed; it is moved aside,
not deleted). `--apply-nginx` also applies this release's nginx template. `--wheelhouse DIR` installs packages from a directory
only. `get-ocw.sh` does the same migration when it finds such a server, after two confirmations.

A server with **additional login gates** (`setup-second-gate.sh`): neither `install.sh` nor the updater changes a gate's nginx site. The
dry run and the end of the real run list each gate and whether its site is current. Regenerate old ones from the live main site
(`nginx -t` runs first and the old site is put back if it fails):

```bash On the server, in the unpacked release
sudo server/install.sh --apply-nginx --regenerate-second-sites
```

Until you migrate, upgrade in place with `server/deploy.sh --release <version>`. It downloads `ocw-<version>.tar.gz` and its `.minisig`
from the project's GitHub release, checks them against the key pinned in `server/release_keys.json` (the **installed** copy is the root of
trust), and refuses before changing anything if the file is unsigned, altered, renamed, signed by a standby or revoked key, built for
another version, not newer than what is installed, or needs a newer starting version. The release carries the built frontend, so
**Node.js is not needed**. Then it backs up (if `OPA_DEPLOY_BACKUP_DIR` is set), syncs files, runs `pip install --require-hashes -r
requirements.lock`, restarts with health checks and validates nginx. `--from-dir DIR` installs from files you carried in (the three
files, or the offline bundle); `--reinstall` allows the same version again. There is no automatic rollback on this layout: restore
your backup of the installation and archive. Every refusal is recorded in the Audit Log as `upgrade.verify_failed` with a reason code.
`deploy.sh --ref` (unsigned source from the repository) is for maintainers and test servers only. The settings and warnings of
`deploy.sh` are in [Hosting reference](hosting.md#redeploying-with-deploysh-older-servers).

## Command-line tools of the update check

Everything on the Updates screen is also available from a shell. Run from the install directory with the app's Python
(`.venv/bin/python -m server.updater ...`; on a server `sudo ocw-updater ...` does it for you):

| Command | What it does |
|---|---|
| `status [--json]` | The same data as `GET /api/upgrade/status`: installed version, check on/off and why, latest release, last check, signing-key state. |
| `check [--force] [--json]` | Run the check now. Respects "off" unless `--force` (which is recorded). Exit 1 when a newer release exists. |
| `enable-check` / `disable-check` | The same switch as the screen, with the same audit entry (actor `cli:<os user>`). |
| `verify <tar.gz> <.minisig>` | Verify a download ([Verifying releases](verifying-releases.md)). |
| `keys list` / `keys apply-revocation <revocation.json>` | Show or update the pinned signing keys. |
| `audit [--since DATE] [--json]` | List the upgrade-related Audit Log entries (`upgrade.*`, `deploy.*`). |

Exit codes: `0` ok, `1` a newer release is available (`check`), `2` usage error, `3` failure (the message says what to do).

## If you get stuck

1. **Read what the upgrade said.** A refused upgrade changed nothing. A failed one says whether everything was put back.
2. **On a server,** read the report: `sudo ocw-updater status --report` (or **Run details** on the Updates page), starting with its
   RESULT block ([Read the upgrade report](#read-the-upgrade-report)). If it says an operator is needed, **do not start the service
   yourself**: follow [An operator is needed](troubleshooting.md#an-operator-is-needed).
3. **On a computer,** your previous version is still there. From your home folder,
   `python3 opa-wizard/launch.py upgrade --restore-previous` brings it back (Windows:
   `py -3 opa-wizard\launch.py upgrade --restore-previous`). Type `RESTORE` when asked.
4. **Ask for help.** Open an issue at <https://github.com/ItsGambit/opa-compliance-wizard/issues> with the version you came from,
   the version you were going to, and the exact words of the message. On a server, the support bundle is made for this
   ([The support bundle](#the-support-bundle)): read it first, and offer it when asked instead of attaching it.

> [!CAUTION]
> **Never paste a secret, a token, the settings file or lines from your archive into an issue.** Issues are public. To report a
> security problem, use a private report as [SECURITY.md](../SECURITY.md) describes.
