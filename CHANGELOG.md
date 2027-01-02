# Changelog

Full version history for the OPA Compliance Wizard. Each entry below pairs a one-paragraph summary with the detailed per-item breakdown.

5.72.1 — 2027-01-01 — **Fixes: a damaged updates settings file no longer switches the two-person upgrade rule off; no false scheduler or disk-encryption alarm after a suspend and resume; Okta Admins shows each assignment's own grant event; a System health group that is all Off no longer reads OK.**
No database change. Servers that never turned the two-person rule on see no difference, unless their updates settings file is damaged: then the rule reads as on and upgrades stop until the file is repaired.
- **Fixed (security, tracker #236).** The updates settings file (`update_check.json`) holds the two-person rule for upgrades. Before this version, a file that could not be read (cut short, empty, not valid JSON, the wrong type, or not readable by the service) was treated as "nothing stored yet", and the default for the rule is off, so one administrator could then approve an upgrade alone and nothing said the rule had switched off. Now a file that exists but cannot be trusted, including one nested so deeply that it cannot be parsed (5.72.0 stopped with an error on that one), keeps the rule on. The same holds when the file has gone missing on a server where the rule was switched on (a small marker file, `update_check.json.two-person`, is kept beside it while the rule is on; a server that already had the rule on gets the marker the first time the file is read). A setting that is not plainly true or false counts as damage too.
- **Changed (what an administrator sees).** Upgrade, schedule, reschedule and second-approval requests are refused with "Upgrades are stopped because the updates settings file can't be trusted: <cause>" and the reason `settings_damaged`; nothing is queued. A schedule approved before the damage is not started when its time comes: it is marked missed with the reason `settings_damaged` and an audit line. System health shows a Critical row, "Updates settings file", with the cause and the fix; if the check itself cannot run, the same Critical row says "could not be checked" and points to the application log and the backup (one log line per kind of failure, not one per health pass). The Audit log and the application log get one line each, naming the file and the cause (never the folder or the content), once per distinct damage. Cancel, rollback, restore, the support bundle and Check now are unchanged, except that no update check runs while the file is damaged (the daily check stops, Check now says why, and nothing is fetched every few minutes), because a check could not save its result.
- **Changed (nothing is written over a damaged file; how to repair it).** While the file is damaged the only change accepted is switching the two-person rule on, which is the repair: it replaces the file, keeps the damaged one beside it, and applies any other setting in the same request to the new file. Settings left out of that request go back to their defaults, and the daily check cannot overwrite the file, so the evidence stays as it was. The Updates page shows a red notice naming the cause with one button, **Repair the updates settings file** (the same MFA approval as other settings; the form's own Save is switched off meanwhile, because the two-person box already reads as ticked). Repair renames the damaged file to `update_check.json.damaged-<time>` (the original itself, never a copy, so an unreadable file is kept too; two repairs in one second keep both), writes a new file with the two-person rule on, sets the other updates settings back to their defaults, and records "settings recovered" in the Audit log. Repair writes the marker before it moves the damaged file; if the marker cannot be written or the damaged file cannot be moved, nothing is changed and the page says so. If the new file cannot be written after the move, the file reads as missing while the rule is on, so the rule stays on and the page offers the repair again. You can instead restore `update_check.json` from a backup. Turning the rule off while the file is damaged is refused until a valid file exists. A pipe, device or link in the file's place counts as damage and is never opened. The marker and the kept copies are carried to the new folder by a local upgrade. The server deploy script, the installer's copy of the code and its migration from the old single-folder layout leave the marker and the kept copies in place (the migration moves them to the data folder with the file). The red notice and its button show on the Updates page also while the page is asking the first-run question, which is what a damaged file looks like to the page. If the marker file cannot be removed when the rule is turned off, the settings are still saved and a warning is logged.
- **Added (tests).** Truncated, empty, blank, binary, not-JSON, wrong-type (list, string, null, number, text for the rule), too large, nested too deeply, unreadable (permission denied and an I/O error), vanished-with-the-rule-on, replaced-while-read, and a generated check that no file content can read as "rule off" unless it is a complete settings file that says so with the literal false; plus an end-to-end test that a damaged file refuses every upgrade request and queues nothing.
- **Fixed (tracker #555, #558).** After a suspend and resume of the virtual machine (the wall clock jumped by hours while the server's own timers did not), System health showed the Scheduler as Critical, strict `/healthz` answered 503, and Storage > Encryption said "Can't tell. No check has finished for over 12 hours" until the next check hours later. The scheduler's age is now measured on the monotonic clock while the server runs (a real stall moves both clocks and is still Critical within 15 minutes); a server with no reading from its own process, as right after a restart, uses the wall clock as before. The job rows on System health (the scheduled refresh and the other scheduled jobs) use the same rule, so a resume no longer shows them as late; a job that really was missed still is. The storage check now starts at once when the two clocks disagree by more than a minute. One `selfcheck.clock_jump` line (INFO) is logged per jump.
- **Fixed (tracker #560, Okta Admins).** The evidence column gave every assignment of a person the newest grant event of any role, so an old assignment cited a recent date and one role's grant was shown as another's. The role of an event is read by the same code as the Admin Privilege Grants report, so both screens name the same role. Each assignment now cites the grant event of its own role published within two days of the assignment's creation date, the closest one; when there is none it says "No matching event in the archive" (or "Before the archive began"), never another event. The same rule applies to removed people (a revoke that names the role, or names none, after the previous capture) and to people seen only in the log (one row per role).
- **Fixed (tracker #560, #558, System health).** A group whose items are all Off (Alerting with no channel) read OK and sat collapsed; it now reads Off. Off items that name a set-up step (no alert channel, no backup set up) are listed under Worth checking with that step, and the Overall line says how many items are not set up.
- **Known limitations.** A settings file that is deliberately a link to another file now reads as damaged (the file must be a plain file); an install that links `update_check.json` elsewhere must keep a plain file there. The upgrade command an administrator runs on the server itself does not use the two-person rule (it never did) and is unchanged. A rollback to 5.71.x is still allowed to one administrator while the file is damaged, and 5.71.x reads a damaged file as the rule off and ignores the marker; rolling back to an earlier version drops this protection. Someone who can write the settings file can still write a valid file that says the rule is off; that needs the same access as the server's other files. The repair button is on the Updates page; System health names the state and points there. A job or scheduler age that counts from before the current server process (a last run saved before a restart, the first minutes after a start) still uses the wall clock, so a resume soon after a restart can still show a job as late or the scheduler as Critical; the vendor rows ("Last answered") and the clock-skew row also still age on the wall clock (tracker #570, planned for 5.73.0). A System health item that stays Unknown or Off raises no alert (tracker #564, planned for 5.73.0); the Okta evidence match relies on the role's name in the event, because the event carries no assignment id.

5.72.0 — 2026-12-29 — **Encrypted backups: OCW makes its own post-quantum encrypted backups on a schedule, a restore stages and checks a backup before anything live is touched, and backups, alerts and the updater report their own state on System health and on your alert channels.**
No database change. Backups are off until an administrator adds a backup key on the server's command line and turns the schedule on in Settings > Backups; the first-run steps are in the hosting guide. A rollback to 5.71.x keeps working: root's key file and the backups stay in place, unused. Backups are tested on x86_64 Linux servers only.
- **Added (encrypted backups).** `server/backup.py` makes one encrypted file per backup (`ocw-backup-<UTC time>.tar.gz.age`) on a schedule: the archive copy (checked by SQLite first), the audit log, the small settings files, the keyring and a filtered settings file, then a manifest with each part's sha256. It is encrypted only to keys that are in root's file, valid and checked in the app. The file is written as `.partial`, read back from disk (its sha256, the age header, the stream structure) and only then renamed. The sha256 goes in the audit line, the index (`backups-index.json`), a `.sha256` file and a "Backup made" notice sent outside the alert caps to every configured channel, with an On/Off switch for each channel behind the same fresh approval as the schedule (turning it off warns every channel and says that it removes the record of each backup's sha256 kept outside the server). A crash leaves no half file behind: the next run deletes it. Syncs, evidence builds and upgrades wait while a backup is being written, and the backup waits for them. A backup that would hold a keyring file the restore refuses fails with that file named and writes nothing, and a keyring password that could not be written back exactly stops the backup.
- **Added (kept backups).** "Keep N" counts daily backups: the newest backup of each of the newest N UTC days is kept, other backups of a day go once they are 24 hours old, and an index entry whose file was moved off the server takes no slot and never causes a deletion. Back up now from the web runs 3 times per UTC day (the second run warns every channel). If removing older backups fails part-way, the removals already made are recorded and only the pruning row reports the failure.
- **Added (post-quantum age module).** `server/age_lite.py` writes and reads age v1 files encrypted only to hybrid post-quantum recipients (`age1pq1...`), refuses older X25519 and SSH keys with a plain message, and stops with no fallback when the server's cryptography library has no ML-KEM.
- **Added (backup key commands, root only).** `sudo ocw-updater backup-key list | add | remove`, `backup-destination set`, `backup keep N` and `backup delete` keep the public halves of the backup keys, the backup folder and the number kept in a root-owned file with a history file, typed confirmation and an audit line for every change. The web page shows them and builds the commands but cannot add a reader, change the folder, lower the number kept or delete a backup; the updater's request inbox takes only a request to raise the number kept (a lower or equal number is refused and audited).
- **Added (first run).** `backup-key add` on a server with no backup folder set up sets up the default folder through the same code as `backup-destination set`: it makes the folder if it is missing (owned by the application account, mode 0700, never following a link), checks it, writes the service's write permission for it and prints one line saying what it did. If the default folder exists and fails the checks, the command refuses with the reason and the two commands to run. The service restart is printed, not run.
- **Added (the backup folder under the service's sandbox).** `backup-destination set` also gives the service write access to that one folder (a systemd setting). The folder is held to stricter rules (not under /tmp, /home, /usr and the like, parents the account cannot change, a plain path), every upgrade checks it again, and uninstall removes the setting. Until the service is restarted, the failure and System health say "The backup folder isn't writable by the OCW service".
- **Added (reading root's key file).** The app reads the backup key file only after checking that the file and every folder above it belong to root and cannot be changed by others. A file that went back to an older version, or changed without a new version number, pauses backups and pruning until root writes a higher version; so does a change of folder, number kept or stop marker at the same version number. One acknowledgement clears a rolled-back key file of any size: `sudo ocw-updater backup-key list --ack-serial` lists the keys and asks you to type ACK. A key whose ML-KEM half is not valid shows "Not usable" and is never used. A newer settings file (written by a newer version of the application) is read for the fields this build knows, shown as "written by a newer version of the application", never treated as damaged and never rewritten. A file touched and put back between two reads (made writable for seconds, then not) is noticed at the next read: the same version number in a file that changed on disk pauses backups until root writes a higher version. When the file is accepted again the alert closes in the next alert pass with its own words ("Backups are no longer paused: the key file is accepted again (key file version N)").
- **Added (the two checks).** A waiting key is checked by downloading a check file, opening it with the private key and typing the code (5 tries, 24 hours, one challenge per key, rate-limited; a key that is already checked cannot be given a new check file, and every new check file is audited). A real backup is checked every 180 days by opening the whole file and typing its code; a quick check is recorded but does not reset the reminder. The codes' MACs are kept in the app's state under `backup-check.key`, never in the backup folder or in a backup.
- **Added (Settings > Backups).** Keys, the backup folder and deleting or lowering how many are kept are shown, never changed: the page builds the commands to run on the server, as copyable code. It runs the checks and holds the schedule, Back up now, raising how many are kept and the restore-drill record, each behind a fresh approval. Every unavailable control gives one reason from the server (key file, cryptography library, old updater), and every pause is a red note with its cause and one fix. The rollback next step is two numbered steps with two Copy buttons (list the keys, then acknowledge) and a stop condition. The status line turns amber for a failed, stale or never-on state, the "keys changed" note appears only after a real key or folder change, the key form stacks its labels above its fields at tablet widths, and times read like "02:00 UTC (6:00 PM PST)". Changing the backup time with the schedule on keeps the missed-run clock and any open alerts; they close only when a backup finishes well.
- **Added (the bell).** A failed backup shows in the bell as "The last backup failed", timed at the failure, so Mark all as read holds until the next good backup.
- **Added (restore-prepare).** `sudo ocw-updater restore-prepare --from-tar - --sha256 <sha256>` takes the plain tar from an ssh pipe (the docs' one-liner checks the file's sha256 with `sha256sum -c` before it decrypts, so a wrong value stops it before any decryption). `restore-prepare <file> --identity-from-tty` is the second choice with the key typed on the server (never written; the docs call the key exposed afterwards), and `--from-pipe` is the two-session form for servers where sudo asks for a password. Every path stages into a private folder, accepts only the backup format's own file names (no links, devices, repeated or odd names, bounded sizes), checks every file against the manifest, runs `PRAGMA integrity_check`, refuses an archive from a newer release (the manifest records the archive's schema version), compares and prints the chain heads, merges the settings (this server's own proxy secret, internal secret and session keys are kept; each value is checked against its name's pattern and the sign-in mode is never taken from a backup), opens the staged keyring read-only with the merged password and prints how many entries it holds, and prints the exact remaining steps as commands that run as printed (the ones that touch the application account's own files run as that account with `sudo -u`, so a link planted in the account's folders is never followed as root). Any failure removes the staging folder, and a refused run is audited with its step. Text from a backup is checked before it reaches root's terminal.
- **Added (System health, the cover sheet and the updater).** Backups rows appear in the Storage section, and the storage details list the backup folder as its own row (shown, not part of the storage requirement). An evidence package's cover sheet has an "Encrypted backups" row (when the last backup was made and to how many keys; never that a backup can be restored) and the manifest an additive `backup` object. `sudo ocw-updater status` shows encrypted backups and names what a non-root user cannot read. Root records backup deletions in its own history file (a line before the delete and a line after it), so the application can tell a delete done with the command from files that went by other means.
- **Added (backup alerts).** Every backup alert has fixed wording that survives the alert scrub, so a channel never gets a half-removed command. A scheduled backup that fails is retried up to three more times within 24 hours of the first try (1, 3 and 7 hours after it; never for a pause), then one alert stays open and escalates to Critical after 50 hours without a good backup; it names the reason and what to do, and clears itself with "Backups are working again" when a backup finishes. A backup that runs far longer than usual raises its own alert, a restart during a backup is logged as an interrupted backup, and three failing schedule checks in a row raise one alert. Pauses (key file refused, settings file damaged, post-quantum library missing, backup folder refused at an upgrade) are Critical, bypass quiet hours and the daily limit (at most 3 an hour per condition, then one summary). A key added, a key removed, a folder change, a lowered keep count, a repeated Back up now, a locked key check and a finished backup each have their own alert rule, so a burst of one kind cannot hide another, and a storm of changes ends in one hourly summary. Key alerts show the fingerprint worked out from the key itself, and alerts say "by an administrator" or "the web administrator", never an address or login. Settings and System health warn when a checked key has no backup yet, when the schedule was never turned on and when the last good backup is over 7 days old with the schedule off. An alert about a count of one reads in the singular ("1 backup file is gone"). An administrator's own action, such as turning the schedule on, clears its alert in the same pass; the 10-minute hold stays for conditions the server measures. A failed prune that removed some backups first records the removals already made, so only the pruning row reports the failure and no "files are gone" alert follows. The pruning alert counts its 15 minutes from the failure.
- **Added (files that went from the backup folder).** Backups that were in the folder and are gone are reported: one Warning when root's delete record names them, otherwise a Warning (Critical when the newest good backup is among them). A folder that cannot be listed is a System health row, never a deletion.
- **Added (restored server).** The first start after a restore raises one Warning (when the backup was made and its OCW version) and an audit and log line; without an alert channel the page shows a row instead and the notice goes out when a channel is saved.
- **Added (self-check, alert watchdog and job clocks).** The self-check and the alert loop each stamp every pass. A stopped thread turns System health Critical, and the alert loop sends one last-resort message straight to the channel (outside the queue) once per outage. `/healthz?strict=1` answers 503 while the server is degraded: a Critical item, a stale self-check or alert loop, or an open backup alert; the plain `/healthz` is unchanged. Every scheduled job declares its interval, and the time each job last ran is kept in the self-check file, so a restart neither raises a false "late" alert nor hides a job that was already late. A job that has never run counts from the later of the server's start and the moment its schedule was turned on. Backup runs write `job.started` and `job.finished` lines and a Backup row to System health.
- **Added (alert queue).** Messages that could not be delivered expire after 24 hours (14 days for Backup made), with an `alerts.expired` log line. A Backup made record that expired raises a System health row (Backup record not delivered, per channel) until the backup ages out of the list. The outbox keeps 20 of its places for Critical alerts and logs `alerts.critical_dropped` if one is ever dropped.
- **Added (Updater watcher row).** System health shows an "Updater watcher" row that follows the updater's readiness file (`updater-ready.json`, written at the daily run, after a rollback and before an apply). It is a Warning when the file is older than 49 hours (two daily runs missed), Critical (with one alert) when it is older than 8 days or absent more than a day after the installer or an upgrade put the updater in place (the install writes `updater-installed.json`; a server with no updater has no row and no alert), or while the unit that starts upgrades is stopped or the last upgrade service run failed, and shows "not readable" when the file is unreadable, oversized or a link. A request in the updater's inbox that nobody picked up within 10 minutes (counted from the end of an upgrade that was running) raises its own alert; a time in the readiness record that is ahead of the server's clock says so. The file also tells the app whether the inbox works and whether the backup folder's service setting is in place, and a failure of either raises its alert (for the inbox the alert names the problem: the folder is missing, belongs to the wrong account, has the wrong permissions or is not a plain folder). The next step is `sudo ocw-updater status`.
- **Added (encryption library check).** `sudo ocw-updater check-backup-library` runs the post-quantum check as the application account and prints `ok` or the reason. The paused-backups screen for a library that cannot make post-quantum backups shows that one command, with what to do when it fails.
- **Added (tests and gates).** Tests against age 1.3.0, 1.3.2 and 1.4.0 and rage 0.13.0 (pinned by version and sha256, fetched into a scratch folder by `tools/fetch_ref_tools.py`) and the 19 C2SP age hybrid vectors. The soak runs the real backup job under load and fails on a 5xx from a backup route. The claim guard also refuses the words for "quantum" safety, proof, "future" proofing and "unbreakable" in shipped text, in Python and in the front end.
- **Added (push check).** `tools/push_check.py` checks everything about to be pushed (every commit, its message, added lines, file names, branch and tag names) against a private word list kept outside the repository, and against the shapes real data has (email and IP addresses, Okta org addresses, object ids, host and account names, quoted examples that name a person). It reports the place only, never the text. The shape rules also run in CI. `tools/push_check_allow.txt` lists the public and made-up values they accept, each with a reason.
- **Changed (documentation).** The hosting guide's Backups and restore chapter has first-run steps, making a key with age or rage, the disaster-recovery kit (keep the age program and its checksum with the private key), the restore drill, write-once storage, a lost key and an exposed key (a new backup comes before any deletion); the hand-made backup is a fallback encrypted with a public key. docs/monitoring.md gains a Backups section (every backup alert, notice, failure cause with its next step, and health row, checked against the code by tests so the page, the docs and the product cannot disagree). The upgrading, troubleshooting, hosting health-check and supported-platforms guides say what changed, including the rollback steps. The hosting guide says "the newest N daily backups".
- **Changed (backup alerts).** The direct per-event Warnings for a failed backup, a missed backup, a schedule turned off and a Backup made notice turned off are now System health rows that carry their own alert, so the page and the alerts agree. The backup folder, the settings file's kept name and the staging folder never appear on a channel. The refused-folder record from an upgrade carries a short reason code instead of a sentence with the folder's path, and a record that others can write is treated as a pause. A failed-backup alert obeys quiet hours and the alert limits; the security Warnings do not. A backup row refreshes when a job ends, a setting changes or the key file is refused, not at the next 15-minute pass. One reason text now reads "the folder is in a place the service is not allowed to write to".
- **Changed (alert scrub and redaction).** Redaction runs in a fixed order: secrets first, then tenant words (whole words), then the rest, so a secret that holds a tenant word is removed whole. The application log and the support bundle remove the backup folder and the updater folder paths. Addresses in files that others can read are replaced by the role ("the web administrator"). A configured folder (the backup folder, the updater folder) is replaced whole by its marker before tenant words are looked for, so a tenant name inside the folder's name leaves nothing behind. Whole-word tenant matching is an option of the shared redaction module (the log keeps matching inside words). Environment names in alert text go out as `env-<hash>`.
- **Changed (health and the jobs page).** A damaged backup settings file or check secret is kept aside, backups pause and an alert goes out; a lost backup settings file is saved as lost at once, so a restart no longer turns it back into a first run. A start deferred because a sync was running is a note, not a failure. System health keeps one row for a stale last backup and one row for each kind of key change, names "an administrator on the server" instead of a login, and shows times as the page's own do.
- **Fixed (backups under the service's sandbox; found on the signed release candidate).** A backup folder outside the data folder was read-only to the service, so Back up now failed; see "the backup folder under the service's sandbox". `--identity-from-tty` asks for the key itself (the restore command's child has no terminal under `runuser`), the post-quantum pause prints a check and the supported repair, the printed health wait polls for up to 3 minutes, and the settings step no longer empties the live file if it cannot read the new one. The restore steps put the stop, start, `/healthz` and key re-add commands in order, move aside only the files the restore replaces (each kept beside its place with the time added) and put the staged files in owned by the application account.
- **Fixed (alerts and logs).** The restore staging command on a channel was reduced to `sudo rm -rf //data/.` by the scrub; channels now get fixed words and the page keeps the command. Handlers in the backup code that swallowed an error now log its class and error number, never its message, and the Storage section shows a failure row instead of no rows when the backup rows cannot be built.
- **Fixed (a clock that goes back).** When the server's clock stepped back (a resumed virtual machine, a time sync), alert checks, retries and clears waited until the old time came round again, so a failed backup could open no alert for hours. The alert sender and the health checks now notice the step, carry on from the new time and log a warning with the size of the step (`clock.stepped_back`). Alerts are not affected: a step is noticed within seconds. The warning and other routine log lines can reach the log file late after a step back; see Known limitations.
- **Fixed (the upgrade report reads the same everywhere).** The printed report and `report.txt` showed the real data folder in the damaged-copy line (`/var/lib/.../upgrade/damaged/...`) while the support bundle and the Updates view showed `<data>/upgrade/damaged/...`, so the surfaces disagreed on any install whose data folder is not under a home folder. The report and the printed report now replace the install, data, updater and backup folders the same way the bundle does.
- **Fixed (a failed delivery is visible at once).** A delivery that failed and would be tried again wrote no log line and showed nothing on Settings > Alerting or System health until the last try failed. Every failed try now logs one warning (`alerts.attempt_failed`: the channel, the cause such as a certificate that is not trusted or a timeout, the try number and the next try time, never the address; the final failure line names the cause too) and the channel's row on System health and on Settings > Alerting reads "The last try failed (<reason>). Next try at <time> UTC." in the same second as the try, until a delivery succeeds.
- **Fixed (a backup no longer raises a false "disk full" alert).** A normal backup put the data volume's free-space check in Critical ("full in about 29 minutes") even with 62% free, and `/healthz?strict=1` answered 503 until the step left the 30-minute window. A single jump in used space (the temporary copy a backup makes, or the kept backup file) was read as a fill rate. The projection now counts only when used space climbs through the whole last 10 minutes, and the bytes a backup is writing are left out: the temporary folder and the archive being written into the backup folder (only when that folder is on the same volume as the data folder). The fixed floors (under 5% or 1 GB free is Critical, under 15% or 5 GB is a Warning) are unchanged, and a real fill is still Critical within about 10 minutes.
- **Fixed (an open alert lost to a short channel outage).** When a channel refused messages for a few minutes, an alert that was still open ran out of delivery tries and was never sent again, even after the channel worked. The alert is now remembered for that channel and sent again once (with the time it was first raised) when a delivery to the channel succeeds, or five minutes after the last failure when nothing else has shown the channel works; an alert that has closed meanwhile is not sent. A re-send obeys quiet hours and the hourly and daily limits like any message. While the channel stays down only one alert is tried again (after 5 minutes, 30 minutes, 2 hours and 6 hours), not every reminder, and the channel's row says how many open alerts did not reach it and that they will be sent again once it works. A channel that refuses for good (an address the server will not use) is not tried again until its settings are saved or a message to it works (a test send, or a new alert that is delivered), which clears the hold. One audit row is written for an outage and one when the alerts are sent again.
- **Fixed (updater after a rollback).** After a rollback the updater could stop watching for requests; it now recovers by itself and `apply` says what to run.
- **Fixed (a mistyped backup key on restore).** `restore-prepare FILE --identity-from-tty` printed a long Python error and recorded the step as "unknown" when the typed backup key had one wrong character, was cut short or failed its checksum. It now prints one line, `refused at identity: ...`, asks for the whole `AGE-SECRET-KEY-PQ-1...` line to be copied again, removes nothing live and records `identity` as the step. The refusal and the audit row never hold any of the key's characters.
- **Fixed (memory use under heavy log downloads).** The server keeps its memory use level under heavy log downloads. Before, its resident memory rose in one step of 30 to 90 MB after large log downloads and stayed there, because the memory was free inside the process but not returned to the system, and the first 30 minutes after an upgrade could show "The new version is using more memory than before". The server now limits the C library to two memory arenas at start (Linux with glibc only) and logs one `lifecycle.malloc_arenas` line with the result. To use another number, set `MALLOC_ARENA_MAX` in `/etc/opa-compliance-wizard.env` and restart (docs/monitoring.md). The limit was measured with 8 requests at a time; throughput with more than 8 at a time is not measured.
- **Fixed (evidence package build, tracker #215).** When a build failed (for example the disk filled), the page could read the "failed" status a moment before the partial folder was removed and the audit line written. The folder is now removed and the audit line written first, and the status turns to failed last. The Quick check summary in Settings > Backups keeps its disclosure triangle on phones.
- **Fixed (tests).** A guard that counts open handles on the archive after 300 requests failed on hosted runners (tracker #195): SQLite keeps the descriptor of a connection that closed while another connection of the same process held a lock, which is not a leak. The guard now closes its own connection before it counts and names every archive connection that was never closed, with the thread and code path. A Python 3.10 timing test (tracker 199/221) had too short a deadline on a busy machine; the port-lease test covers two workers asking at once (tracker 196); test folders use the test's own temporary folder; fake test keys are built from parts. The product is unchanged.
- **Removed.** Test-only switches are gone from the application and the root command line: nothing in the environment can change which user counts as root or relax the typed confirmations. The direct per-event Warnings named above are replaced by System health rows. The folder name no longer appears in the alert about a changed backup folder or in the change rows. The full-suite recipe no longer asks for an exclusive box.
- **Security and privacy.** Backup keys change only through root's command line; the web cannot add a reader, change the folder, lower the number kept or delete a backup, and a web request can only raise how many are kept. A backup key opens the stored Okta and OPA credentials, because the keyring and its password are inside the backup; private keys stay off the server (the second-choice restore is the one exception, after which the key is treated as exposed). Anyone who has a public key can make a file that looks like a backup, so check the file's sha256 against the Backup made notice before you open it; the one-liner does. A restore never installs backup keys, so a planted backup cannot add its own reader; keys are added again and checked again on the new server. On the one-liner path the server only records the sha256 you state: the Backup made notice is the one record kept outside the server, so keep it on. The strength of a backup is bounded by age's 128-bit file key. The storage can still delete or replace backup files; use write-once or versioned storage. Files that others can read no longer hold an administrator's address. Examples in this changelog, in code comments and in test copies of earlier releases held real names, a real host name and real account names; they now use example ones (earlier releases, tags and the Git history still hold the old text). `release.py build` stops when the private word list is missing or empty; `--no-deny-list` still makes an unsigned lab build, which `sign` refuses.
- **Fixed (a full data folder when a backup starts).** If the data folder was full or read-only at the moment a backup started, the backup stopped without a failed-backup record and kept its lock, so syncs, evidence builds, upgrades and later backups were refused as "a backup is running" until the service was restarted. The backup lock is now released when the settings file cannot be saved, and the run carries on. With a disk that stays full, a failed backup can still be missing from the Audit Log and the backup history; see Known limitations.
- **Fixed (updater status and the inbox).** When System health shows the updater's inbox as unusable, `sudo ocw-updater status` now names the inbox's real state in the page's words (the folder is missing, belongs to the wrong account, has the wrong permissions, or is not a plain folder; one case is under Known limitations) and what puts it right: `sudo ocw-updater refresh-updater` for the first three; for a link or file where the folder should be, remove it first and then run the same command. Before, status printed "inbox present" for most of these states. `status` only looks and changes nothing.
- **Known limitations.** The declared intervals of the pruning, update-check, integrity-check, self-check, heat-map and scheduled-refresh jobs follow their settings and are not yet checked against them, and a job that has never run shows no missed-run row until it has run once (#363). If every key that opens a backup is lost, no one can open that backup: lost keys cannot be recovered. A backup key opens the stored credentials. Restore needs age 1.3.0 or newer, or rage 0.13.0 or newer, which Debian and Ubuntu packages do not yet ship. Anyone with a public key can make a file that looks like a backup, so check the sha256 first. Backups are tested on x86_64 Linux servers only (aarch64 is added on request). After a rollback to 5.71.x no backups are made, because that version does not have them, nothing alerts about it, a monitor on `/healthz?strict=1` stays green, open backup alerts close with a "[Resolved]" message, and the backup alert settings return to their defaults; the absence of Backup made notices is the signal (see the upgrading guide). The restore's last steps are run by hand from the printed commands. A restore point is not checked by OCW: the checks on this page show only that a key opens a file. `restore-prepare` opens the staged keyring with the keyring daemon, so a machine without it prints that the keyring was not opened (check `/healthz` after the service starts). The schedule and the checked state of keys are not in a backup: after a restore every key must be checked again. Okta and OPA tokens in a backup can have expired, and days older than Okta's 90-day log window cannot be fetched again. On 5.71.0, after a rollback run by a 5.71.0 updater the updater can stay stopped until it is reset: run `sudo systemctl reset-failed ocw-upgrade.path ocw-upgrade.service && sudo systemctl start ocw-upgrade.path` (5.72.0 recovers by itself). The push check reads text: a name inside a picture, a PDF or an archive is not found, a name that is not on the list and has no recognisable shape is not found, and a push can skip the local check with `git push --no-verify`; a daily scan of everything already public is planned (#316). The service unit name in the commands the pages print is `opa-compliance-wizard`; a server whose service has another name has to change it when typing them (#330). The alert text for a backup settings file written by a newer version says "a newer version of the application". Open items found in the final reviews, each with its tracker issue: the app does not read the updater's `stale_after_s`, so fixed 49-hour and 8-day limits stand in, and a few small clean-ups are deferred (#333); the updater's journal state, refresh folder and due timer raise no row of their own (#322); five alert rows (O4, O14, O18, O22, O25) have no lab hook, so they were not proved in a lab (#331); the failed-prune alert did not appear in one lab run and was not reproduced (#332); the count in the "alert resent" audit line includes alerts held back for quiet hours or the cap (#327); moving the updater folder changes the key file's signature and raises a Critical alert that the troubleshooting page does not yet explain (#325); a shared "folder health" warning is not reset on every early exit (#326); `check-backup-library` prints more than the docs say (#328); the size and denied-path helpers exist twice and the two copies are not tested against each other (#329); the troubleshooting row for a refused restore advises an older backup even when the key was mistyped (#364); two first downloads of a reference tool at the same moment can clash on one temporary name (#335). The two-arena memory limit was measured with 8 requests at a time; throughput with more than 8 at a time is not measured. To change it, set MALLOC_ARENA_MAX in /etc/opa-compliance-wizard.env and restart. A log download of about 200,000 lines keeps one server thread busy for 25 to 50 seconds; a faster download is planned (tracker #400). When the updater's inbox folder has been replaced by a file or a broken link (only root can do that), `ocw-updater status` shows "MISSING" as its headline before the correct line "not a plain folder"; the System health page names it correctly. This is fixed in a later release (#411). The alert for a backup folder refused at an upgrade ("Backups are paused: the last upgrade refused the backup folder") was checked by automated tests but not on a lab server in this release. If it did not appear, backups to that folder would still fail and raise the failed-backup alert. A lab check is planned for 5.73.0 (#525). After the server's clock is set back, the warning `clock.stepped_back` and other routine log lines can reach the log file late, by up to the size of the step (3 hours in our lab run). Alerts are not affected: the step is noticed within seconds, and a failed backup opened its alert within 25 seconds in the lab. The lines are written sooner when an error is logged or when an administrator opens Logs in the app, which shows them at once. If the service stops uncleanly before they are written, those lines are lost. A fix is planned for the next release (#526). While scheduled backups are off, the backup settings file is written again at every schedule check and at every key or settings action, although nothing in it changed. Nothing is lost (#528). Encrypted backups and `ocw-updater backup delete` work only when OCW is installed in its default folder, /opt/opa-compliance-wizard. On an install in another folder (used for testing) the delete command refuses with "The backup key file can't be trusted" and no scheduled backups are made (#529). The Audit Log shows that a backup was started with Back up now and when, but not which administrator started it (#530). If the data folder stays full or read-only, a failed backup can be missing from the Audit Log and from the backup history, because saving the failure fails too; the backup lock is released and the error is logged. The same full-disk case is not covered by a test, and two earlier unguarded saves remain in the start path (#532). A disk fill that arrives in separated bursts (for example 1 GB every 15 minutes) is no longer projected as "full in N hours"; it is caught only by the free-space floors (under 5% or 1 GB is Critical, under 15% or 5 GB is a Warning) (#534). The same applies to a fill that speeds up sharply, with more than 80% of the last 10 minutes' rise in the last 5 minutes: it is held back until the rate evens out, and only the floors catch it meanwhile (#534).

5.71.0 — 2026-12-17 — **Reports are grouped under ISO/IEC 27001:2022 Annex A and SOX IT general controls as well as SOC 2, every listing says how it was produced, and administrator revocations are kept.**
One small database change (a table that records since when each later-added event type has been kept; a rollback to 5.70.0 or 5.69.0 keeps working but reports degraded mode with a critical database.schema self-check until you upgrade again). In an archive that keeps every event type, the first start of 5.71.0 seals the revocation events it already holds. This moves that environment's chain head once. The updater accepts it, and packages built afterwards verify. Every grouping is a proposed mapping, not reviewed by an auditor, and none says a control is met.
- **Added (three groupings).** The 18 reports now relate to items of SOC 2, ISO/IEC 27001:2022 (ten Annex A numbers) and SOX ITGC (the four areas the SEC gives as examples, eleven objectives in this project's own wording). Each item has a label in this project's words, each mapping has a **Relation** shown as a word (Closely related, Partly related, Loosely to partly related, Loosely related), a rationale and what it cannot show. Four SOX objectives have no OCW report and each says why in its own words, and three reports say why they relate to nothing under ISO or SOX (the cover sheet and README of a package list them too). The archive as a whole (ISO 8.15) and Change history are listed under the items they relate to. No score, percentage, tick or colour is shown across items. [docs/frameworks.md](docs/frameworks.md) lists everything.
- **Added (Framework groupings).** A new item in the menu, under Compliance Reports, opens a view that groups the reports under a framework's items with the rows each holds for a UTC range, the reasons, the limits, the archive's scope and the coverage statement the disclaimer points at ("Days the archive read: a of b days. Gap days: g. Data as of ..."). It exports as Markdown and CSV with the disclaimer, the framework note, the range, the scope and the coverage statement inside the file; the CSV has one row for each item and report, with that report's own relation and rows. A SOX objective is always written with "Objective (this project's wording):" in front, on the screen and in every file. Change history's limits on this view are worded for a screen. On a phone each report under an item is a short list instead of a table that scrolls sideways, and the controls are at least 44 px tall. The address carries the framework and the days.
- **Changed (the reports list and a report's page).** A Framework picker on the list changes the ids column and the tabs (SOC 2 families, Annex A sections 5 and 8, SOX areas). A report's page shows its mappings under all three frameworks, each id beside its own Relation word (in the framework's own order), the reason where a framework has no proposal, the disclaimer under the mappings and the framework notes under "About these groupings".
- **Added (How this report was produced).** Every listing OCW produces carries a sheet: the exact event types and period, the counts per event type and outcome, how many rows were read through the API and how many were imported from a System Log CSV, since when each type has been kept (with a warning when the period begins before that date), the coverage as a count of days, the seals (sealed when read, sealed later, not sealed), the report's limits, what each column comes from, the System Log query that repeats the count at the source, and the CSV's size and SHA-256. It states how the listing was selected and what the archive read. It does not state that the listing is complete. It is on the report's page (under the mappings, before the table), in the Markdown export, in the new zip and in the evidence package (`methodology/<report>.txt`, plus `how-produced.json`). A Markdown file made from filtered or capped rows says what it holds ("This file holds 12 rows: the rows on screen after the table filters. The selection above describes all 340 rows of the period.") and names the filters; it never says "no other filter" or "all rows" for a file that is not the whole selection. In a package, a report that has no proposed item under the framework has no report file, and its sheet says so. The System Log query on a sheet is URL-encoded, asks for 1,000 events a page and says to follow the `next` link.
- **Added (zip download).** "Export CSV and sheet (zip)" on a report downloads the CSV, byte for byte what the CSV export writes, with the sheet as text and JSON. `export.csv` gains the headers `X-Report-Total` and `X-Report-Period`.
- **Added (evidence packages for ISO and SOX).** Step 1 picks one framework per package. A package gains `framework-groupings.csv` (one row for each item and report), a `confidence` column in `control-matrix.csv` (items in the framework's own order), `how-produced.json` and a `change-history/` folder (every change seen in the period with the events that name it, an index over sealed snapshots that are not in the package, with its six limits; it names every event in each window, with no cap, and a build that ever reached a limit stops with a named error instead of leaving events out). The cover sheet lists one row for each item and report (the report's own relation and rows, a SOX objective with its prefix) and, in a third table and in the README, the reports with no proposed item and why. The cover sheet opens with the grouping, carries the disclaimer and framework note, and reads "Days the archive read: n of m days", with counts only and no percentage (the table under it lists the gap days, the days before the archive began and the days after the data-as-of time). A package from 5.70.0 verifies with this release's checking program, which prints the grouping ("SOC 2 (not stated in this package)" for an older package), and a 5.70.0 checking program passes a 5.71.0 package. The checking program also checks that the Change history events named inside the period are in `events.ndjson`.
- **Added (revocations).** Administrator revocations (`user.account.privilege.revoke`) are kept as curated events from this upgrade on, sealed and never pruned, in both ingestion scopes. The report is now called Admin Privilege Grants and Revocations (its key and links are unchanged). Okta's event list describes a revocation as all of a user's administrator privileges being revoked; whether removing one of several roles produces a revocation row has not been confirmed. The Overview says since when revocations are kept while any charted week is older.
- **Added (archive scope badge).** "Archive keeps: curated events" or "Archive keeps: every event" on the Overview's archive row, the groupings, a report's page and every sheet.
- **Changed (wording).** The Compliance Reports subtitle, the Evidence package subtitle and the README describe the three groupings. Pages and packages say "Days the archive read" as a count, with no percentage anywhere. The wording guards are one shared pattern used by the tests, the site build and the screens, and now also refuse "control coverage", "mapped controls", "population", "complete list" and "demonstrates ... control". The packages' texts no longer use "may" or "prove".
- **Changed (the control catalogue).** `server/control_catalogue.json` is format 2 and is checked as a whole when first read (and before a release is built). A file that fails the check does not stop the server: reports, groupings, sheets and package builds answer with the named error, and collection, the archive, Change history, Settings and the updater carry on. The SOC 2 rationales now describe the records and every SOC 2 mapping has a Relation.
- **Changed (Change history CSV).** The note row of a capped export is in "What changed" with the kind of object "(note)", so a filter on the kind finds it.
- **Changed (the groupings and sheet reads).** The groupings and sheet routes take the same at-once limit as the package's coverage check (a busy archive answers "try again in a moment"). The zip that carries a report's CSV is written in zip64 form, so a CSV over 4 GiB no longer fails. The app's footer and About line name the same bodies as every other page (Okta, ISO, IEC, the AICPA, the SEC, the PCAOB and COSO). The Overview describes a package as grouped under a proposed SOC 2, ISO/IEC 27001:2022 or SOX ITGC mapping, and dates the revocation note like its chart labels.
- **Changed (the coverage statement adds up).** Wherever the statement appears (the groupings view, a report's sheet, the Markdown and CSV exports, the zip's sheet) it now reads "Days the archive read: 89 of 91 days. Gap days: 0. Before the archive began: 1. After the newest data: 1. Data as of 2026-12-17 12:00:00 UTC." The two last parts show only when they are not zero.
- **Fixed (the default range holds 90 days).** The default range of a report and of the groupings, and the card exports, now start 89 days before today, so with today they hold exactly 90 UTC days, as the page text says (they held 91).
- **Changed (a busy answer is tried again).** When the server is busy (it answers 429) the groupings and a report's sheet try again three times, after about 1, 2 and 4 seconds, and the screen says "Busy, trying again" while it waits. The server's limit is not raised.
- **Changed (report page and step 4).** On a report's page the date fields now sit above the mappings, so the range is set before anything reports on it. Step 4 of the evidence package names the reports the framework leaves out, with the same reasons as the cover sheet, and says the package holds no file for them; on a phone a divider separates the stacked reports. An item with no report now starts with "No OCW report for this item." and then gives its own reason, on the screen and in the Markdown. The "Rows in period" column no longer wraps.
- **Changed (report list wording).** The one-line descriptions on the Compliance Reports list now say in one plain sentence what each report holds. Limits and gaps stay in each report's "Known exclusions".
- **Fixed (wording).** The docs headings of the SOC 2 and ISO tables read "Label (this project's words, describing OCW's records)" again; only the SOX table says "Objective (this project's wording)", and a test keeps the word to the SOX parts. The Markdown note says the table filters were applied "to the rows in this file", and the independent-count note says to follow the `next` link in the response's Link header.
- **Removed.** The per-report methodology note in a package (the longer sheet replaces it) and the "Not available yet" framework options in the package's first step.
- **Security and privacy.** The new endpoints (`export.zip`, `production`, `groupings`) need `view_archive`, read the stored archive only (no Okta or OPA call) and are audited by who, environment, report or framework, range and row count, never event content. `/api/frameworks` carries static text only. A framework in a build request is checked against the three ids and travels through the MFA approval with the period. No ISO title or text is in any file; a test hashes every tracked file against a committed list of hashed phrases (digests only, never the titles) and fails the build if a listed title is found or if the list is missing. It finds a title as a public listing gives it, not a paraphrase.
- **Tests only.** The refresh test that checks a stopped System Log sync is not adopted now says, when it fails, the part state, the sync job and the elapsed time; it set its deadline before the sync reached its first page and failed under load on Python 3.14 (tracker #209), so the deadline now shrinks once that page is being fetched. A package build that reaches the Change history failsafe is now tested for its named reason (`change_history_cap`) and for leaving no file behind.
- **Known limitations.** Every mapping is proposed and has not been reviewed by an auditor; an auditor decides what evidence they accept. ISO/IEC 27001:2022 is limited to ten numbers checked against public listings, not a licensed copy. Revocations are kept from the upgrade on; for an earlier period, no revocation rows do not show that none happened. There is no access-review sign-off and no privileged listing as of a date yet. The groupings and sheet reads were not timed on the large lab archive in this round. The Okta System Log query on a sheet is not confirmed at the exact millisecond of a range's ends: Okta decides how a range is cut. The evidence package CSVs still show an id where an event names a person or group by id only; a name column next to it is planned.

5.70.0 — 2026-12-16 — **Access Explorer answers "what can this person reach?" one row at a time: a person view with a details panel, a page for each resource a person can reach, and an export of every way in.**
No database change. Run **Refresh OPA scan** once after upgrading (or wait for the next scheduled refresh): this release does not use the scan 5.69.0 stored, and a rollback to 5.69.0 needs one new scan too. Access Explorer's other views (Groups, Projects, Resource Groups, Policies) keep their current layout.
- **Changed (the Users view).** The person's header is now one line of counts ("<n> groups, <n> policies (<m> in effect), <k> named resources"; what could not be read says so in words, never as 0) and a Groups list. The policy table moved to a Policies tab, with inactive policies behind "Show <n> inactive". "Resource evidence" is gone: the list below it is the evidence. A row is selected, not opened in place: its details show in a panel beside the list (a drawer below 900 px), and the list keeps focus. A row shows the verbs as short words, one conditions button, and what all rows of a section share once in a caption ("All 8 named: Not used up to last sync (163 days)").
- **Added (Needs a look).** Four toggles above the list: No MFA or approval, Not used up to last sync, Not named, Rows not in effect. The count is in the name; a chip with nothing behind it is dimmed and not a button, and while last-used data loads or could not be read the chip says so instead of showing 0.
- **Changed (narrow windows).** Below 1120 px the person list collapses to a bar ("<Person> · change person (<n> users)") and opens as a panel; below 900 px a row opens its details in a full drawer with Previous and Next. Groups, Projects, Resource Groups and Policies are unchanged.
- **Added (a page for each resource).** A person has an address (`#/access/users/<id>`) and so does each resource they can reach (`#/access/users/<id>/resource/<ref>?env=<environment id>`): the person, how they get it (each way in as a chain: person, group, policy, rule), the conditions as the policies list them, last used, and Previous and Next resource. The address holds ids, never names. A link made in another environment shows "This link was made in another environment" and nothing about its person or resource, and makes no request for them. Opening a link never starts a scan.
- **Added (export of every way in).** From the person header (all rows, or only the rows the filters leave, marked `-filtered` in the file name) and from a resource's details ("Export this resource's ways in"): one row per resource and way in, 12 columns, with the same header lines as the other access exports plus the person, the environment and the scan time. Every export is recorded in the audit log by ids and a row count only; a one-resource export also records the resource's id (its ref).
- **Changed (conditions are worded the same everywhere, exactly).** A policy's MFA and approval times now read in the same words in the Users view, in every other Access Explorer view and in every export that prints conditions: "every 60 min", "expires after 15 min", "every 1 min 30 s", "8 h" (whole hours from 2 h up). Before, the other views and the exports said "every 3600s". A value is never rounded (90 s is "1 min 30 s", not "2 min"). If you compare an export from an earlier release with one from this release, this wording is the difference.
- **Changed (one scan line).** The Users view no longer says the scan time twice: the page's own line now reads "OPA scan of <environment> as of <time>" in every Access Explorer view, and the activity strip says only what last used covers ("Activity read to <time>. From the archive; newer activity is not included."), with the detail under "Sources and times".
- **Changed (server answers).** When no environment is active, the Access Explorer data requests say so (`no_active_environment`), and "the scan is not finished yet" says `job_not_done`, so a page can tell them apart.
- **Changed (wording).** Remove from group now says "Access that only this group gives them ends." and offers Remove and Keep, and gives focus back to the Remove button. The stale-scan bar says "shown as of <time>; changes since then are not included". The Project view's empty note says rules that name no single resource can still give access. The Okta lookup note says "the account was added after the lookup ran, or they have none". A test now fails on "may", "might", "probably", "possibly" or "dormant" in user-facing text; a short list of older screens (mostly "may" in the sense of "is permitted to") is allowed with a reason each and will be reworded one screen at a time.
- **Fixed (a resource page missed label-rule ways in).** The page for a resource reached by a label rule listed no way in through that rule, because it did not use the scan's server sets. It does now. The Policies view no longer fails to open when a policy's history answer has no rows.
- **Fixed (status chips with a person).** With a person chosen, the Users status chips (Privileged, Service accounts) work again and are kept in the address (`#/access/users/<id>?status=…`); choosing a person keeps the chips.
- **Changed (rows keep their words).** A row never cuts a resource name or the last-used text: both wrap, the conditions button and the group sit on their own line, a row that only an inactive policy gives says "Not in effect", and a collapsed section's risk summary is shown in full. "Go to details" on the selected row works with a mouse. The "Use the button above" sentence no longer appears in the drawer (its button is on the page behind it), and the Remove confirm names the person as the other screens do.
- **Changed (tighter rows, clearer controls).** In the Users view a row's project and group share one line with its conditions, so a row is two or three lines at every width. "Clear", "Expand all", "Collapse all" and "Remove from group" look like links, a collapsed section's summary reads "· ⚠ No MFA or approval ·" with its separators and a lower-case "not named", the Policies table's sideways scroll area can be reached with the keyboard, and the Remove button's accessible name uses the person's display name like the confirm sentence.
- **Fixed (tracker #206).** A random failure of the nginx template test ("record layer failure"): parallel test workers could be handed the same port, so one worker's TLS client could meet another worker's plain listener. Each worker now draws from its own range, and a failed request says which ports and nginx process were involved.
- **Added (docs and checks).** A user guide for the Users view, the resource page and its states, and the per-way-in export columns (`docs/access-explorer-users.md`), and an upgrade note. Automated accessibility checks (axe, development only) now run on the Users view at all three layouts, with the drawer open, and on every state of the resource page; the guide and the upgrade note are checked for the same wording rules as the screens.
- **Tests only.** One refresh-job test now says what the overview and sync state were when it fails (tracker #208, a timing-dependent test that failed once under load).
- **Security and privacy.** The new addresses hold ids only (never a name) and are read against fixed patterns; anything else opens the person's list. The resource page checks the environment first, then your permission, before it looks anything up, shows nothing about the person or resource in a link before then, and reads only the stored scan and the archive (it makes no Okta or OPA call; the existing "Check since last sync" button is the only live action). Exports guard every cell against spreadsheet formulas.
- **Known limitations.** The Users view's other windows (below 560 px) follow the narrow layout of the other views. Not-named and standing rows can be selected to read why, but have no page of their own. The per-way-in export holds last-used data only through the screen, not the file.

5.69.0 — 2026-12-16 — **OCW says whether the storage under the archive is encrypted, drops Python 3.9, warns before a platform stops getting security fixes, and shows names for the Okta users and groups in Change history.**
No database change. Rolling back to 5.68.0 is safe: the older version ignores the new files, and a requirement for encrypted storage that was on is no longer enforced after a rollback. **Python 3.9 is no longer supported (it stopped getting security fixes on 31 October 2025):** an upgrade to this release declines on it and changes nothing; the installers and launchers refuse it.
- **Added (storage encryption status).** System health has a Storage section: Encrypted (with the method), Not encrypted, or Can't tell (with the reason), plus Declared encrypted when an administrator records that the platform encrypts it. It is checked for the archive, the data folder and the settings file, by the application (at start, every 6 hours and on Check now) and by the root updater (daily, at every upgrade and on request); the root reading is used only when it is under 30 hours old and covers the same paths on the same mounts, and where root cannot confirm what the application saw (for example a dm-crypt layer set up with the null cipher) its answer wins, so on a server with a fresh root reading that case is never Encrypted. Linux (dm-crypt LUKS and plain, LVM, RAID and btrfs under or over it, ZFS native, eCryptfs), macOS (FileVault, as macOS reports it for the volume) and Windows (BitLocker value 1 as Windows reports it to the signed-in account) are read. A virtual machine, a container, network storage, a filesystem OCW does not follow and an encryption layer whose cipher cannot be read are Can't tell, never Encrypted.
- **Added (declaration).** Settings > Storage: choose how the platform encrypts it, write a note (10 to 500 characters), tick that you checked, and set a review date (12 months by default, 24 at most). It is behind the Settings unlock and an MFA approval, is written to the audit log under the administrator's name, appears on evidence package cover sheets, and turns System health to a warning when its review date passes. Detection that later finds encryption wins.
- **Added (Require encrypted storage).** Off by default. When on and the storage does not pass, OCW does not start syncs, scans, Okta captures, CSV imports or evidence package builds, and says why. Reading, Settings, credentials, upgrades, restore, sign-in, System health and Check now are never blocked. `sudo ocw-updater storage require off` turns it off without a sign-in (audited, with a warning). An unreadable storage settings file counts as on and Settings refuses changes until it is restored; if you cannot restore it, the same command moves it aside to `storage_policy.json.unreadable-<UTC date and time>` (it is never deleted or overwritten), writes a fresh file with the requirement off, and records both steps in the audit log. The declaration and acknowledgements held in the old file are not carried over. A failed write changes nothing and the command ends with an error; if the old file cannot be put back after a failed write, the message names the kept file and says encrypted storage is no longer required, and that is audited and alerted. A file the application account cannot read or link is moved aside instead of copied. The server also raises the alert when the requirement goes from on to off because the settings file is gone.
- **Added (acknowledgement).** The installer prints the storage status before anything is written and asks before continuing on storage that is not Encrypted (`--yes` needs `--yes-unencrypted-storage`). The first administrator sign-in after an install or upgrade on such storage shows a dialog; "I understand" is recorded in the audit log.
- **Added (cover sheet).** Evidence package cover sheets have a "Storage of the archive" section and the manifest an additive `storage` object. Older checking programs still pass a new package.
- **Changed (how Can't tell looks).** On System health and in Settings > Storage, Can't tell is shown in the existing neutral Unknown state, not amber: amber means a risk OCW has found (Not encrypted, Mixed, a declaration due for review, work being stopped). This is a deliberate deviation from the first design, which showed Can't tell as a warning, because a state OCW cannot see into is not a finding. It still asks for the first-sign-in acknowledgement, and System health lists such an item under a neutral "Worth checking" heading (it is not in "Needs attention").
- **Added (platform support).** System health has a Platform support item (Runtime) from a table shipped with the release (never fetched): a warning from 92 days before an operating system or Python stops getting security fixes, and after. The upgrade preflights (web, `sudo ocw-updater apply`, desktop) and staging also read a release's `platform_floor`; no release sets one yet. The Updates page links "Supported platforms" on a declined upgrade.
- **Changed (Python 3.10 is the minimum).** The updater's own floor makes the signed manifest say `min_python` 3.10.0. `sudo ocw-updater apply` now declines before it backs anything up (it had no check of its own), and staging and root refuse a release that needs a newer Python before anything is unpacked or moved. The launchers print plain messages (a Mac's built-in Python is 3.9), `start-wizard.sh` tries newer `python3.NN` names first, `requirements.lock` lost its Python 3.9-only lines, and CI runs 3.10, 3.12 and 3.14 plus a job that keeps the auditors' checking program running on 3.9.
- **Changed (pre-upgrade copies).** Only the newest 3 pre-upgrade copies of the archive are kept (the newest and the one the last upgrade took are never removed, and nothing is removed while an upgrade is running or after one needs an operator). The install-time copy of the settings file, which held the password that opens the stored credentials, is deleted once the install worked.
- **Added (Change history names).** Where a diff shows an Okta user or group by id, it also shows the display name and login from OCW's own stored snapshots (never the e-mail address, never a call to Okta). A deactivated user shows "Deactivated in Okta (as of <date>)"; a user or group Okta no longer has shows the details an older snapshot held and "Not in Okta on <date> (last seen <date>). Details from <date>.", using only dates the snapshots show; an id nothing ever held stays an id ("User not in OCW's stored data", with a pointer to look it up in the Okta Admin Console). The JSON export carries the same names and the app names it used to drop.
- **Changed (the desktop launcher and Python 3.9).** A project `.venv` made with Python 3.9 is moved aside to `.venv-py3.9-old` and a new one is made with the Python in use, instead of being reused (it could not run this release); your data is not touched.
- **Added (a kept reading ends after 24 hours).** When a check cannot finish, the last definite answer is kept and shown as such for at most 24 hours; after that the status is Can't tell. A reading dated in the future (the clock was stepped back) counts as expired, and Can't tell is never labelled "confirmed by the root updater".
- **Fixed (access map).** A request that started the background build of the access map could be told "building" with no start time when the build finished a moment later (seen once in a random-order test run). It now returns the finished map, and a "building" answer always says since when.
- **Fixed (Access Explorer on a real tenant).** Access Explorer now names servers and accounts from real OPA selectors. 5.68.0 treated OPA's own `_type` field (present on every selector it returns) as a key it did not understand, so every real rule showed as Not named. A key OCW really does not know still makes a rule Not named. A rule whose type fields disagree with each other, or that uses a kind OCW does not know, is Not named. A scan stored by 5.68.0 keeps its Not named rows (the stored input was already marked as not understood); the names appear after the next refresh.
- **Fixed (installer answer).** The storage answer the one-line installer gives is now recorded in the audit log without a restart, however late the installer wrote it (the application looks for it once a minute).
- **Fixed (found in review).** Detection reads a layer only when it can follow it: a filesystem OCW does not walk (FUSE, bcachefs and other multi-device ones, a network block device, a mount table too long to read) is Can't tell; a partition of an array is followed to the array; a dm-crypt table that is not entirely `crypt` or whose cipher cannot be read as root is never Encrypted; on a Mac only FileVault reported for the volume counts as Encrypted (the FileVault-off reading has not been checked on a real Mac, so any other reading is Can't tell). A reading older than 12 hours is not shown as current, and a hung check is given up on after 2 minutes. Settings refuses changes while the storage settings file is unreadable; the only way past it without a backup is the `ocw-updater storage require off` command, which keeps the old file (see Require encrypted storage). A user Okta no longer has stays marked as gone when a fallback source names them. The pre-upgrade copies are pruned again once an operator has closed a failed run.
- **Fixed.** The coverage check no longer drops the System Log time when Okta's event time is ahead of this server's clock (tracker 191-15); the preflight says "Updater present" once (191-16); the deny-list tests ignore a list passed to the whole run (197).
- **Security and privacy.** The storage readings hold device names, layers and methods, never key material; commands run as fixed argument lists with no shell and short time limits; the root reading is trusted only when fresh, owned by root and about the same mounts; names in Change history are name and login only and sit under the existing Change history permission. See SECURITY.md.
- **Known limitations.** OCW cannot see below a virtual machine or a cloud volume, or a self-encrypting drive (declare it). ZFS on top of LUKS, fscrypt and swap and temp folders are not followed yet. Windows detection rests on a value Microsoft does not document and counts only value 1 (values 3 and 5 are Can't tell); it is not tested on every Windows version, and Windows Server editions are not on the platform list. On a Mac only FileVault counts as Encrypted. Disk encryption does not protect a running system, and the requirement stops only new data. On a server that still runs 5.68.0 on Python 3.9, the Updates page declines 5.69.0 ("needs Python 3.10 or newer … Nothing was changed"), and `sudo ocw-updater stage` or `sudo ocw-updater apply 5.69.0` stops while building the new Python environment (a pip error, exit code 2) before anything is backed up or switched, so the server keeps running 5.68.0. The 5.69.0 installers refuse Python 3.9. This was seen in a lab run. Debian 11 is refused by both 5.68.0 and 5.69.0 for another reason: its SQLite is 3.34 and OCW needs 3.35. Without a fresh root reading the application cannot see a dm-crypt cipher. Network block devices, Windows Server editions and an unusual mount table are reported as Can't tell or left unjudged. After a rollback the requirement is not enforced. A name in Change history can be older than the version it appears in and says so.

5.68.0 — 2026-12-12 — **Access Explorer now names what a rule reaches from OPA's own data, and says what it cannot name.**
**Counts change after this upgrade.** Server counts for label rules go up; a person's individual Active Directory account counts go down; and some rows earlier releases named are now Not named, each with a reason. The first OPA scan after the upgrade rebuilds Access Explorer with the new rules; no database change, and rolling back to 5.67.0 is safe (see Upgrade notes).
**Known issue in every release up to 5.67.0.** A label rule that reached servers in more than one resource group showed the rule's wording (from 5.45.1 with unconfirmed possible matches), not a server list, so server lists, "who can reach" answers, the Access map, counts and exports left that access out. From 5.44.5 to 5.67.0 an individual Active Directory account was shown to every member of the granting group, not only to the person it belongs to. Read figures from those releases accordingly; re-export access reviews made on them.
- **Changed (how a selector is named).** A selector is named only when every reading of the questions OPA's documentation leaves open gives the same set. Where the readings differ, the part that differs is one **Not named** row with a category, a code and a plain reason ("Not listed: the scan cannot yet tell how this rule's labels combine."), and "Next:" advice in its details. The rows no longer offer "possible matches", candidate names, "inferred" matches or "(deleted)" labels anywhere. A selector that was changed on its way in (a credential-shaped value, a key OCW does not know) is Not named too, never empty. The open questions are listed in every export header and in the scan itself (14 of them, each with its code).
- **Added (label rules across resource groups).** A label rule is matched against every enrolled server in the team, using each server's own labels (two labels that differ only in letter case both count). The servers of a rule are stored once per distinct set and shown as one chip ("<n> servers by label, across the team"), opening to the names 500 at a time (display only). Servers that are not active, or whose state the scan could not read, are counted in Not-named rows. The scan now also reads the team's server list once to count servers that no project list showed ("<k> servers could not be read in the latest scan."); the servers that were read are still named, and a rule is never blanked.
- **Added (Active Directory owners).** An individual account belongs to the person OPA matched it to and is shown only for that person, in the Users view, the Groups and Projects views, the Access map ("who can reach" shows only the owner) and the cross-checks. An account with no matched person, or whose owner is not in the policy's groups (or, in a group's view, not in the group), stays in the list with a line saying why ("Gives no access: ...") and is left out of every count. An account whose match is partial, duplicated, or says no match while naming a person, is one Not-named row that counts the accounts. An owner the scan did not list is marked and named in the scan's warnings. Shared rules that give names and domains together are read both ways and named only when both agree.
- **Added (standing rows, empty rules, counts).** A shared-by-name rule whose name matches no account today is a **standing** row (it still matches an account of that name added later). A rule that matches nothing in lists the scan read completely says so. Every resource count shows the rows that are not named beside it ("7 servers (+2 not-named rows, 1 standing grant)").
- **Added (Resource Groups).** A section "Label rules from other resource groups" lists each rule of another resource group's policy that reaches servers in this one, with the servers; the group counts and the types covered include them.
- **Changed (exports).** Every access export (the whole explorer, Groups, Projects, Resource Groups, Policies) opens with four lines (the naming rules version, what is not yet settled, what is assumed, and the rules that match nothing, with their policy). The rule rows lose "Candidate Names" and "Match Note", and "Why Not Listed By Name" becomes "Not-named reason"; they gain "Not-named category", "Owner" and "Label scope". A standing row is exported as "Shared Active Directory account (standing grant)". File names carry ids, never names, and end in `-filtered` when search or filters narrowed the export; each export is recorded in the audit log by view, id, format and row count.
- **Added (older figures say so, both ways).** The Access map on a date before this release, the evidence package's cover sheet, the snapshot compare and the Overview's trend say: figures from before 5.68.0 can show less access than OPA gave (the servers a label rule reached in other resource groups were not listed) and showed each individual Active Directory account for every member of the granting group, not only its owner. The map offers "Show today", and the Overview names the date the new rules began.
- **Changed (release tooling).** The soak judges memory by the median of its last five readings against the median of its first three after a fixed warm-up (tracker #193). The release build checks the tag's tracked file names and lines against a deny-list kept outside the repository and passed in (`--deny-list`), records that in the manifest, and `sign` refuses a build without it; a contributor's checkout skips that test with its reason shown.
- **Security and privacy.** The cleaned selectors the naming was made from stay on the server (they are not sent to the browser, sealed, exported or put in a support bundle); a selector value shaped like a credential is replaced before it is stored, also on a server the project lists did not show, and marks its rule, and the scan is still stored. Code comments that named objects from a test tenant now use neutral examples.
- **Known limitations.** These questions are still open until they are tested against OPA, so the rows that depend on them stay Not named: how several labels combine; whether label matching ignores letter case; which Active Directory name a condition compares; how a name and a domain combine; whether the policy's resource group limits an account rule; whether a label rule reaches servers that are not active; whether shared rules also match individual accounts, and the reverse; whether the label scope of an account rule's server limit is the team or the resource group; who owns an account whose match is partial or duplicated; whether an Active Directory domain match ignores letter case; whether shared names and other name formats ignore letter case; how several database name conditions combine, and whether their values ignore letter case; and what a rule with no resource group covers. **Assumed, not yet observed:** custom (non-`system.*`) label rules reach servers in every resource group; this is observed for `system.*` labels only, and every export says so. A team with more than 10,000 servers behind one label set has not been measured. Figures, exports and evidence from 5.67.0 or earlier carry the two-sided note above.
- **Upgrade notes.** Run **Refresh OPA scan** after upgrading (or wait for the next scheduled refresh). The first daily snapshot is sealed in a new map format; earlier snapshots are kept as they are. Rolling back to 5.67.0 works, and its Access map shows label rules reaching no servers on days sealed after this upgrade; the data is intact and reads correctly after upgrading again.

5.67.0 — 2026-12-12 — **The updater now refreshes its own units and command during an upgrade, so most upgrades no longer need `install.sh --refresh-updater`.**
One small database change (schema 17: a nullable column that records how far the System Log was read), and rolling back to 5.66.1 is safe (the older version ignores the new records and the new column). **This release is itself one the installer must apply once:** it replaces the `ocw-updater` command with a fixed trampoline and changes the units. On a server older than 5.67.0, run `sudo bash get-ocw.sh --refresh-updater --version 5.67.0` once (or `sudo bash server/install.sh --refresh-updater` from the unpacked release); from then on the updater keeps its own files current. A server whose updater is older than 5.65.1 should do the same before upgrading: its old updater can stop an upgrade at the chain check, and the approval screen says so before you start.
- **Changed (the `ocw-updater` command).** It is now a fixed trampoline: it starts the updater in a clean environment and passes every argument on. The commands, the usage text and the update-check commands (which run as the application's account) moved into the updater's own code, so a new command no longer needs the command file replaced. Proxy settings still reach the update check; no other part of the caller's environment reaches the updater. The update check and the key tools now read their settings (channel, mirror, revocation address, certificate file) from the application's own settings file instead of the environment you run them in, and their audit entries name the person who ran them (under sudo, root), as before. Existing servers keep their old command until the installer is run; this file is one the installer must replace, so the release that ships it needs `install.sh --refresh-updater` once.
- **Added (release tool).** `install.sh` changes must be classified: the build stops when `install.sh` differs from the previous release and says neither that an operator is needed nor that none is. The manifest names `install_sh_operator_version` and `updater_refresh`. The updater keeps two version records (`install_sh_version`, `updater_files_version`) and a root-owned `self_refresh` switch that `install.sh` keeps across re-runs (`--no-self-refresh`, `--self-refresh`).
- **Fixed in review.** The release build stops when the previous release tag is not visible or cannot be read, when a unit is added, removed or renamed or an `[Install]` section changes without the operator marker being raised, and when the installer's helper files or the launcher change; an operator marker above the minimum raises the minimum. The updater never replaces its own code with an older release's, a switch value that is not exactly `on` is read as off, and an updater layout it does not know is refused.
- **Added (the updater refreshes its own units and command).** At the end of an upgrade whose release changed only the units or the `ocw-updater` command (and kept every sandbox setting as strict or stricter), the updater replaces them itself instead of asking for `install.sh --refresh-updater`. The upgrade run verifies the release's files against the signed list, renders and checks them, and leaves a plan; a new short-lived unit, `ocw-refresh.service`, applies exactly that plan (it can write the unit directory and the bin directory, nothing else), keeps a journal so a failure or a crash puts every file back, checks the new command by running `ocw-updater status --json`, and only then records the new version. A refresh that fails or is skipped never fails the upgrade; it shows in `ocw-updater status` with the one command that fixes it. `ocw-updater refresh-updater` repeats it from the installed release; `--recover` puts the files back after an interrupted refresh (an unreadable record pauses apply and stage only; status, rollback, restore and bundle keep working). Anything that loosens a unit, adds a unit, or changes something only the installer does still asks for the installer. The feature is on by default; `install.sh --no-self-refresh` turns it off. See SECURITY.md.
- **Changed.** `ocw-upgrade.service` may now write the backend service's drop-in folder (the managed service settings; tracker 114), nothing wider. The units and the command are the files the release that ships this needs the installer for, once.
- **Fixed (found on real servers, Ubuntu 22.04 and 26.04 test machines).** `ocw-updater apply` no longer waits for hours when a second request starts before it saw its own result: it reads the result from the history, or says "superseded by another request" with a non-zero exit when the request was taken and nothing is running. `ocw-updater status` now names the installer (the same step as the refusal) when the refresh folder or its record is damaged; `refresh-updater --recover` cannot clear that state and changes nothing. The "Next:" line of the "needs the installer" card names `--refresh-updater`, as its detail line does. Documented: systemd 249 ignores the two path-unit trigger-limit keys; the start limit on `ocw-upgrade.service` applies everywhere.
- **Added (what you see).** The approval screen says whether the updater will refresh its own files by itself or the installer is needed first, with the exact command for how the server was installed, and lists "Updater files" among what you are approving. A failed or skipped refresh shows on the Updates page (above the available release, so it is seen first), as an Updater files warning in System health and in `ocw-updater status`, with the one repair command and the installer command in a copyable box, until a refresh succeeds. Commands in the preflight, the approval and the failure lines now show as code, never with literal backticks. The older-updater advice has an information icon instead of a green check.
- **Fixed in review (a refresh that did not finish).** While a refresh of the updater's own files is unfinished, the preflight now fails with "A refresh of the updater's own files did not finish. Upgrades are paused until you run `sudo ocw-updater refresh-updater --recover` on the server.", and Upgrade now and Schedule are off with that reason (before, the page said all checks passed and the upgrade was refused after the MFA step). When the first helper run was stopped part-way but the retry put every file back, the page no longer says the files may be half-replaced or that upgrades are paused: it says the refresh was interrupted and then undone. `refresh-updater --recover` and the recovery at start-up update that record too. The release's `install.sh` marker now names 5.67.0, and a test reads it the way the release build does, so a wrong marker fails the tests instead of the release build.
- **Off switch and limits.** `install.sh --no-self-refresh` turns the feature off (the updater then asks for the installer as before); `--self-refresh` turns it back on. It does not cover a release that changes the installer itself, a unit setting that loosens a sandbox, a new or renamed unit, an `[Install]` change, the launcher, or anything else only the installer does: those still need `install.sh --refresh-updater`. The updater's own Python files (including those changed in 5.65.1) were already refreshed after every verified upgrade; that is unchanged.
- **Changed (advice for older updaters).** The approval-screen advice added in 5.65.1 (refresh the updater first when it is older than 5.65.1) still applies, because the old updater is the one that runs the upgrade. It now names the release being installed (for example `sudo bash get-ocw.sh --refresh-updater --version 5.67.0`, or the installer form for how the server was installed), not a fixed 5.65.1, because 5.67.0 also carries the trampoline and one refresh covers both. It does not appear once the server runs 5.65.1 or newer.
- **Changed (docs).** "What to get before you start" now opens with one clear statement: the tool only reads, so ask for an Okta API token created by a dedicated Read-only Administrator account; OPA has no read-only role today, so for OPA ask for the role the tool was tested with. The message to the Okta administrator asks for that account, and the administrator notes say plainly that an Okta API token cannot be limited by itself (use a dedicated account with the Read-only Administrator role, and what that role does not cover) and that OPA has no read-only role. The README and the computer install guide say the same.
- **Added (Python floor in the release).** The signed manifest of a release now says the oldest Python it runs on (`min_python`, 3.9.2 today), read from the release's own updater code. An upgrade that needs a newer Python than the server or computer has is declined before anything is changed, with a plain message: "OCW <version> needs Python <n> or newer. This server has Python <m>. Nothing was changed, and this server keeps running <version>. To upgrade, move OCW to a server with a supported system (Ubuntu 24.04, or Debian 12 or newer): see Supported platforms." The desktop upgrade (which had no Python check) gives the same decline: "OCW <version> needs Python <n> or newer. This computer runs Python <m>. Nothing was changed, and this computer keeps running <version>. Install a current Python from python.org/downloads (or with your package manager), then run the launcher again." This ships now so that servers reaching a release that drops Python 3.9 see the clear message; an updater older than 5.67.0 still declines, but with its old short text.
- **Fixed (Change history, tracker 187: not read yet is not "no event").** When the System Log has been read only up to a time (the sync watermark), a change whose window ends after it no longer says "No event found in OCW's archive". It says "Not read yet" with the time the System Log was read up to (in your own time zone; the UTC value is in the hover); a window that straddles that time says "Partly read: the System Log has been read up to <time>; this window ends at <time>. Sync the System Log to look for the rest.", and events found in it are counted "so far". OCW now also records the time a finished System Log pass read up to, so a quiet organisation with no new events counts as read after a sync, and a window right after a full refresh is not "Partly read". A window that starts exactly at the read time counts as partly read. The page shows a note with a "Sync the System Log now" button (it reads the System Log only; "Read Okta now" still reads policies and apps), the version list says "Not read yet" or "Partly read", and the JSON export gives each version `system_log_coverage` (`read`, `partial`, `not_read`, `unknown`) with `read_until`. A server that has never synced the System Log says "OCW has no record of reading the System Log for this window." (`unknown`). A server that has not synced on 5.67.0 yet uses the older read time until its first sync. The CSV and the feed name people from a change's own events only, never from an event just outside its window, and a window with events only just outside it says "No event inside this window".
- **Fixed (Change history, tracker 188: the 5-minute margin is disclosed and events are not counted twice).** The object page lists events up to 5 minutes outside a change's window because Okta's event time and OCW's read time can differ; it now says so, labels each one "Just before this window" or "Just after this window", and leaves them out of the count. An event in that margin that lies inside another change's window is labelled "Probably belongs to v<n>" and counted there only. The feed and the Versions list count events inside the window only (so their counts can be lower than in 5.66.1 and earlier, where one event was counted for two neighbouring changes). A window now runs from the previous read up to, not including, the read that saw it, so an event at the exact instant of a read belongs to one change. In the JSON export, `events` still holds a change's own events only (position `in_window`); the new `events_nearby` field holds the events just before or after the window and the ones that belong to a neighbouring change, each with `position` and, where it applies, `belongs_to`. Each version also gives `events_margin_total` and `events_elsewhere_total`; the format id is unchanged. The "What is in an export" text and the features guide say the same.
- **Fixed (Change history export stops at 5,000 rows without saying so).** The list's CSV holds at most 5,000 rows. When the filtered list is longer, the file now ends with a note row: "Note: this file holds the newest 5,000 of N rows (the export stops at 5,000). Narrow the date range or the filters and export again to get the rest." The note appears only when the file holds the full 5,000 rows, its count stops at 1,000,000 ("more than 1,000,000"), and it fills the row's columns so a spreadsheet does not spill it. The audit entry for the download records that it was cut. The one-object JSON export gets `versions_total` and `versions_exported` next to `truncated`, and its note says how many of how many versions it holds.
- **Fixed in review (round 3).** Running the installer (`install.sh --refresh-updater`) now also clears the note a stopped refresh left behind, so the Updates page no longer keeps upgrades paused after the installer already replaced the files. `ocw-updater refresh-updater --recover` with no record to recover also clears such a note, says what it did, and points to `sudo ocw-updater refresh-updater` (the files were not checked). Change history: a window the System Log has not been read up to can still hold events that are stored (a pass that stopped early, a re-read, an import); it now shows "Partly read" with its counts marked "so far" instead of unmarked counts and the "show Not read yet" note. Every count for a window that was not fully read (partly read, not read, or no record of a read) is marked "so far" on the card, the version list, the list, the CSV and the JSON. A "read up to" time later than the current time is ignored. The audit record of a refresh that was interrupted and then put back keeps the first run's failure code. One event that probably belongs to a neighbouring change now reads "belongs" in the singular. The list's partly read line reads "Partly read: System Log read up to <time>." The Updates page says the refresh "was interrupted, and its changes were put back", a window with no record of a read says "Sync the System Log to look for events in it.", commands no longer break across lines inside a sentence or in a copy box, and the two installer commands are labelled for when to use each. The release tests now check the installer, unit and timer files the same way the release tool does, and the rollback test runs against the 5.66.1 code.
- **Fixed in review (round 4).** A cleared record of an interrupted refresh now says in its own words that the files were not checked and may be a mix of old and new (and the command clears it as an `upgrade.step` audit entry); an interrupted refresh that was undone no longer repeats itself; inline commands on the Updates page wrap between words and no longer push the page wider than a phone screen; and a window where a finished System Log read stopped before the window but OCW holds events from it says so.
- **Security.** See SECURITY.md, "The updater refreshes its own units and command": the helper unit can write only the unit and bin directories, applies only a plan built from signed files, journals every change and restores on failure. **Known limitations:** systemd 249 (Ubuntu 22.04) ignores the two path-unit trigger-limit keys; a server needs the installer once to get the first self-refreshing updater.

5.66.1 — 2026-12-11 — **Report wording now matches what the reports hold, and Policy Modifications lists the archived policy and rule change types.**
No database change. A fix-only release.
- **Fixed (Session Activity wording).** The report has always listed every outcome of an Okta sign-in session start (`user.session.start`), failed sign-ins included, plus OPA web-session token issuance. Its description, methodology note and known limits said "successful sign-ins only" and "across all apps", which was wrong on both counts. **Evidence packages and exports built before this release carry that wrong sentence; the rows in them are right.** To read an older package, use the Outcome column to tell successful from failed sign-ins. The report covers Okta sign-in only: sign-ins to individual apps (single sign-on events) are not in it. The Overview's sign-in figures leave failed sign-ins out, so they are lower than or equal to this report's row count. The outcome is that of the session-start event as Okta logs it: Okta says it reflects the first authenticator verification attempt, so it does not show that the whole sign-in or a later MFA step succeeded, and not every failed attempt necessarily produces one. The SOC 2 rationale now names the evidence ("Okta sign-in session start events, successful and failed"). The rows are unchanged. **The same applies to packages built before this release for the old MFA Enforcement ("success and abandoned"), API Token Lifecycle ("service-account") and Policy Modifications ("global") text.**
- **Fixed (other report wording).** MFA Enforcement no longer says "success and abandoned" or "every" (it lists archived MFA events with every outcome; its limit now says that a sign-in with no MFA challenge has no challenge row, that the Outcome of a policy evaluation row is Okta's own value (Okta documents Allow, Deny and Challenge), and that the report does not match an evaluation with a sign-in, say whether MFA was required or say which users a policy exempts). PAM Policy Modifications says deletions are not included. API Token Lifecycle says "Okta API token", not "service-account". Admin Privilege Grants says it holds grants to user accounts as Okta logs them under user.account.privilege.grant (revocations, group grants and custom role or resource set assignments are not included). Threat Detection says ThreatInsight detections and account lockouts are not included. Provisioning says it covers Okta user accounts only, not assignment to apps. PAM Sessions says SSH logins only. PAM Credential Reveals says vaulted secret reveals are in PAM Secrets. The Device Management SOC 2 rationale is rewritten. No rows change for any of these.
- **Changed (Policy Modifications).** The report now also lists policy update, delete, activate, deactivate and overwrite, and policy rule delete, activate and deactivate events, as well as the creations, rule adds and updates and mapping creations it listed before, so **its row counts rise**. These events have been kept since this server was upgraded to 5.65.0 or later (earlier only where the archive kept all event types and retention had not removed them); 5.65.0 did not backfill them. **For a period before that upgrade, having no rows of these types does not show that none happened.** A package or export built now for a period after that upgrade includes them; one built before this release does not. Only policy update has been seen in a real org so far: the other types come from Okta's published event list and have no rows until one happens. The report description, methodology note and known limits say so. A type that is both a Change history event and a Policy Modifications row is one curated type: it is stored, sealed and counted once, and a new package lists it under `curated_event_types` only (`change_history_event_types` now holds the app and app-group types). **Side effect:** for a package built from 5.66.1, the verifier fails on an unsealed row of these eight types, instead of counting it as not verified. That is the correct behaviour for a report type.
- **Changed (catalogue).** The control catalogue version is 5.66.1-1.
- **Changed (wording checks).** The site build and the Access map screen test now also refuse "meets", "satisfies", "ensures", "achieve", "guarantee", "proves", "compliance score" and "pass the audit"-style phrases. The guard also catches "ensuring", "proven", "proof" used as a claim, "guaranteeing" and "achieving". Twelve spots that used "prove" or "guaranteed" for what a check cannot show were reworded (4 in the site pages, 7 in the docs, 1 in the verifier): "shows", "confirm", "promised". The one in the verifier is its closing note ("It does not show who produced the events..."). **The verifier file changed, so its sha256 differs from 5.66.0's; its checks do not.**
- **Added (tests).** A report with a failed sign-in row returns it. A test stores a FAILURE row of every report event type and checks that both the report query and the evidence package reader return it, for all 18 reports. A test over all 18 reports refuses the known phrasings that claim an outcome filter ("successful only", "failed only", "success and abandoned", "failed sign-ins are not shown", "sign-ins that succeeded" and similar) while the selection code applies none. The Policy Modifications type set includes the policy and rule change types, and its known limit names 5.65.0. A type in both sets is counted once.
- **Known limitation.** Older packages keep their original text; the wording is not rewritten after the fact.

**Also in 5.66.1 (developer-facing): the backend test suite runs in parallel by default and no longer depends on the machine it runs on.** No change to the product.
- **Changed (tests, parallel).** `pytest` now uses every core (pytest-xdist, `-n auto --dist loadgroup`, set in `pyproject.toml`). On a 16-core build machine the full suite takes about three minutes instead of about twenty-one. A serial run is still one flag away: `pytest -n 0` (or `-p no:xdist`); it is documented in CONTRIBUTING.md. Tests that really share one resource take `@pytest.mark.xdist_group("name")` with a comment saying what is shared.
- **Fixed (tests).** The installer and updater tests (about 280 of them) failed for anyone whose shell umask was 002, the Debian default for a normal user, because the updater's tree check rightly refuses group-writable files and the tests built their trees under the caller's umask. Every test now runs with umask 022 (the umask root runs under). The installer tests also no longer see the machine's real `ocw` or `ocw-updater` accounts: a build machine that had ever run a real install made the "create the account" tests use the real one and fail. Both were test-environment bugs; nothing shipped changed.
- **Added (tests).** `@pytest.mark.needs_root` for a test that needs real root: it skips with a reason when not root. None are marked today.
- **Changed (tests).** The unlock-window test no longer requires the countdown to be within 10 seconds of the full 600; it only has to be inside the window, so a loaded machine cannot fail it.
- **Added (CI).** One extra job runs the suite in a random order (`pytest-randomly`, pinned in `requirements-random.txt`, installed only there) and prints its seed; reproduce a failure with `pytest -p randomly --randomly-seed=<seed> -n 0`. The normal legs stay in file order.

5.66.0 — 2026-12-11 — **Opening the Access Explorer and Service Accounts screens no longer reads OPA or Okta: they show what the last scan and sync stored, and say how old it is.**
No database change. A scan stored before 5.66.0 works as before; the one thing it lacks (the Active Directory rules) says so until the next scan.
- **Changed (Service Accounts report).** The account list now comes from the stored OPA scan, not from a fresh walk of every resource group and project. Before this, each page open, each Refresh and the end of every sync made OPA calls (one per resource group, two per project, plus pages). Now none do. The page says "From the OPA scan of \<time\>" with its age, and a stale or very stale badge when the scan is old. **Refresh OPA scan** on that page runs a full OPA scan (the same as in the Access Explorer; it can take a while on a large tenant, and it does not read Okta or sync the System Log) and shows its progress; the report reloads when it ends. An old scan gets the same "This OPA scan is N days old" banner as the Access Explorer, with a Refresh OPA scan link, and the footer button reads "Refreshing…" (not "Syncing…") while only OPA is read. If the scan could not read some projects' account lists, an "Incomplete roster" notice says how many, because accounts in them would be missing and could read as deleted or unknown. CSV and Markdown exports of the list and of the Active Directory rules now say which OPA scan they come from (and, for the list, that it was edited since the scan). With no stored scan the page says so and offers **Start OPA scan**. Nothing the report shows is removed or changed when the scan is stored, so no new field is kept.
- **Changed (Users, Last accessed).** The answer is the archive as of its last sync. Before this, selecting a person looked them up in Okta and read the live System Log (up to four reads, a full 90 days when there was no archive), again 30 seconds later. Now the person's Okta id comes from the stored Okta lookup, and nothing is sent to Okta. The page says "Includes activity up to the last sync at \<time\>". The new **Check since last sync** button reads the live System Log once for that person, from the last sync onward, once per click; it needs the same live-read permission as before and is written to the audit log as `access.live_check` (counts and an ok or error outcome, no person names), also when the check fails. The page now words the limit exactly: the archive includes events read up to the sync's watermark (the newest event time the sync has read, which is slightly earlier than when the sync ran), and a row with nothing found says "Not used up to last sync", not "Never used". When nothing could be read the button says "Check the live System Log" and reads the last 90 days once. If the archive, the permission or the stored Okta lookup for that person is missing, the rows say "Unknown: not read" and what is missing (never "Never used"); the button then looks the person up once, or reads the live 90 days, when the connection allows it.
- **Changed (Resources, Active Directory rules).** The OPA scan now reads every Active Directory connection's discovery rules and settings (two calls per connection per scan, with the same error handling as the other scan parts), and the panel shows that stored copy with "From the OPA scan of \<time\>". Opening the panel makes no OPA call. A scan made before 5.66.0 says "Not captured yet" (it kept no rules; the next scan captures them). A connection the scan's key cannot read says "Not available" and is listed in the scan's warnings: it is never shown as "no rules". Only the fields the panel shows are kept from OPA's answer. The rules are kept in the scan itself (no separate sealed record) because they are a view of one scan's configuration, not evidence that needs its own history.
- **Fixed (scheduled daily run).** A manual refresh earlier in the UTC day no longer cancels that day's scheduled run (tracker #183). "Already ran today" now counts only a scheduled run whose System Log part completed; a failed or stopped scheduled run is still retried after the back-off, as before. The day a scheduled run counts for is the day it started (a run that crosses midnight UTC does not hide the next day's), and a failed scheduled run followed by a completed sync settles the day instead of restarting every poll. An environment that has never recorded a scheduled run keeps the earlier rule until it has one.
- **Added (tests).** A guard drives every GET route these two screens use (and the default Last accessed lookup) against clients and a transport that fail on any call, so a route that starts calling OPA or Okta again fails the build.
- **Known limitations.** What these screens show is as old as the last scan and the last sync, that is as old as the schedule's interval (up to a day on the daily schedule): an account created or deleted since the last scan appears after the next refresh, and System Log activity after the last sync appears after the next sync or when you press **Check since last sync**. A person added to OPA since the last Okta lookup has no stored Okta id until the next refresh; the button can look them up once.

5.65.1 — 2026-12-11 — **Dependency security updates and automatic checks for known-vulnerable dependencies.**
No database change.
- **Security.** The Python cryptography library moves to 51.0.1 (the pinned list already used 50.0.2 on Python 3.9.2 and newer). The older 47.0.0 entry, kept only for the two earliest Python 3.9 releases, is removed.
- **Changed (Python 3.9.0 and 3.9.1 are no longer accepted).** OCW now needs Python 3.9.2 or newer. Those two early 3.9 releases are not supported by the security-critical libraries any more. The server installer (and the one-line installer), the computer launchers, the in-app health check and the upgrade check refuse them with a plain message that names 3.9.2. Any current 3.9, 3.10 or newer is unaffected.
- **Security (build tools, not shipped).** The frontend build and test tools move to vite 8.4.2 and undici 8.14.1, which fix the advisories reported against 8.2.1 and 8.11.2. These are development-only; they are not part of what runs on a server.
- **Added.** Automatic checks. Two new CI jobs audit what ships. (1) The hash-pinned Python list (`requirements.lock`) is audited with a pinned, hash-installed pip-audit on Python 3.9, 3.10, 3.11, 3.12 and 3.13 on Linux and on Python 3.12 on Windows, because pip-audit skips the lock lines whose environment marker does not match the Python it runs under: no single run sees every shipped package. The gate fails unless each run's report lists every package the lock has for that interpreter, and on an empty, malformed or package-less report. Any known vulnerability in a shipped Python package fails the job (pip-audit gives no severity). (2) The frontend audit covers the packages that ship (`npm audit --omit=dev`; high or critical fails) and also lists development-only findings as warnings; those include vite and rolldown, which build the pages the server serves but do not run on a server. A fix-not-yet-available exception can be recorded in `tools/audit-allowlist.json` with a reason and an expiry date; an expired entry fails CI. The gate also fails on npm's error output and on an empty file, so a broken audit step cannot pass as clean.
- **Known limitation.** The checks report what public advisory databases know on the day they run; they cannot see unpublished problems.
- **Fixed (upgrade from 5.64.0 stopped for an operator).** Upgrading from 5.64.0 to 5.65.0 could fail the updater's chain check ("chain head(s) changed although no sync ran"), roll back, fail the same check again and stop with "rollback failed, operator needed". Cause: 5.65.0 marks older change-history events as kept and seals them at its first start, which legitimately moves each environment's evidence chain head, and the updater only accepted a moved head after a sync. The updater now also accepts a head that moved only because the new version sealed older events: every record added after the head recorded before the upgrade must be a recovery seal created after the upgrade began, linked one to the next from that recorded head, with the current head at the end. It says so in the report ("sealed older events at its first start ... not lost"), on the way up and after a rollback. A lost head, a broken link, any other kind of record without a sync, or a record from before the upgrade began still stops the upgrade as before. Each accepted record is also re-hashed from its own fields (an edited record is refused), and none of the events it seals may already have been sealed before the recorded head. The check only reads the archive. Your data was intact in the failed upgrade; nothing was lost.
- **Added (release checks).** The lab archive builder (`tools/lab_archive.py --reflag-events N`) can now seed unsealed events of the types 5.65.0 started to keep, plus a recorded chain head per environment, so the release gate exercises this case. A new upgrade test starts from the previous release's archive code with such events and proves that the upgrade and the rollback both pass.
- **Known issue in 5.65.0 (fixed here).** On a server that goes from 5.64.0 to 5.65.0 and holds change-history events stored before the upgrade, the upgrade can stop as described above. Your data is intact. To recover, run `sudo ocw-updater clear-failure`, then apply the upgrade again: the retry passes because the events are already sealed. A server that is still on 5.64.0 or older and upgrades straight to this version is checked by the updater it already has, which has the old rule. **Refresh the updater first**: `sudo bash get-ocw.sh --refresh-updater --version 5.65.1` (or `sudo bash server/install.sh --refresh-updater` from the unpacked release). It touches no data. See [Upgrading](docs/upgrading.md). (Corrected after release: the changelog bundled in 5.65.1 also said the Updates page shows this as advice. It cannot on a 5.64.0 server, which still runs the 5.64.0 code; refresh the updater as described here.)

5.65.0 — 2026-12-11 — **Change history for Okta policies and apps: what each one looked like before, what changed, and when.**
Database change: one additive migration (16) adds seven tables for the change history index. Older versions ignore them, so rolling back to 5.64.0 is safe: nothing is lost, and the next run of this version catches up from where it stopped.
- **Added (database).** The change history index. It is a finding aid over the sealed daily snapshots, not a second copy of them: it records which object changed, in which sealed snapshot, and a summary of the field names and counts that changed. It never stores a value; every value shown later is read from the sealed snapshot and re-checked against its sealed hash first. The index can be deleted and rebuilt at any time.
- **Added (the engine).** Policies (with their rules and the apps they apply to), device assurance policies and apps (with their group and direct-user assignments) are tracked from the sealed snapshots, in the background, after the daily read and never inside it. A change that only moves Okta's own "last updated" time, the order of an id list, the numbering of rule priorities, the priority numbers of policies when another policy is inserted or removed, or a direct user's name is not a change. A rule inserted into a policy is one change ("rule added at position 2"), not a list of every later priority.
- **Added (honest gaps).** A read that failed, was refused, timed out, was cut short or capped never marks anything as removed, and completeness is judged per kind of policy: an org that lacks one policy type (Okta answers 400 for it) still sees deletions of every other type, a failed or capped list holds back only its own type, and an object first listed after a read that could not list its type is its first record, not an "added" change. A part that could not be read (rules, app mappings, an assignment list that was cut short) is "not fully read", not "removed"; the next full read shows the net change since the last full read. Each change says "between A and B" and which bound is sealed and which is OCW's own log of reads.
- **Added (versions kept).** The default is 5 states per object (the first-recorded state counts, so at most 4 changes are listed). Pruning removes index rows only; the sealed snapshots and the evidence chain are untouched and still verify. Lowering the number prunes in the background; raising it returns older states only after "Rebuild history".
- **Added (who changed it: the events are kept).** The System Log events for changes to policies (not device assurance policies), rules, apps and the groups assigned to apps are now sealed and never pruned, even when the archive keeps only the compliance event types, so a change can be matched with the event behind it. Per-user app assignment events are not kept (one event per assigned user, millions on a bulk import). Events of these types that the archive already holds are marked as kept and sealed at once after the upgrade, so the deep integrity check does not report them as unsealed. No report card or control mapping changes. The evidence package's manifest states them in a new, optional field (`change_history_event_types`) beside the unchanged `curated_event_types`; the offline verifier ignores keys it does not know, so packages verify as before. Rolling back keeps those events sealed and unprunable; events of these types that arrive while an older version runs are not archived in "curated" scope, so a change in that period may show "No event found" without a reason that names the rollback.
- **Added (when it runs).** History is derived as its own background step after a refresh or a manual capture, and a catch-up runs from the scheduler, so it never uses time of the Okta read and never delays it. A run is limited to two minutes and continues at the next run. A failure is recorded with a back-off, never fails the refresh, and shows on the Settings card.
- **Added (reading it).** The feed lists changes newest first, 50 at a time, for a date range (the last 30 days unless you choose another), with a count that stops at 1,000, a search by name, and filters for policies or apps and for added, changed or removed. Each row says what changed in words from the stored summary alone ("Rules: 1 added", "Status changed") and the System Log events found for that object in the change window, or why none was found (a System Log sync that did not finish, events that were not kept in that archive scope, or a window that starts before the archive). Who made a change is never claimed: the page lists the events for the object in the window.
- **Added (the evidence behind a change).** Every diff is computed when you open it from the two sealed snapshot items, after each item is checked against its sealed hash. If an item does not match, the page says "This evidence does not match its sealed hash" and shows no values. Each version cites its sealed snapshots, their hashes and the sealed record that holds them; the JSON export carries the same and says that the file is an index into the sealed snapshots, which are the evidence.
- **Added (routes, exports and the setting).** The feed, one object's history, a diff, the status of the build, a CSV of the filtered feed (up to 5,000 rows, times in UTC) and a JSON export of one object are available over the API for people who may view the archive and the live Okta data; every read and export is written to the audit log (counts and the object's Okta id, never names or values). "Rebuild history" needs the permission that changes the sync settings, is refused within ten minutes of the previous one, and keeps the erasure list and the settings. "Versions kept" is saved with the sync schedule (2 to 100).
- **Security.** The page never accepts a snapshot, item or hash from the browser: it names an object and a version, and the server looks up the rest and checks that they belong to that environment and that object. Names from Okta are returned as plain text and any CSV cell that starts like a formula is neutralised. Nothing in this feature calls Okta or OPA.
- **Added (the page).** Reports, Change history: the feed (View changes opens the version on that row, the address carries it, day groups, "Seen between" with the exact time and UTC offset on hover, filters for name, policy or app, kind of change and time range, all kept in the address so a link and Back work), one object's history (versions, a before and after side by side or inline with a glyph and a word for every row, System Log events for the window, and the evidence behind each version with copy buttons for the hashes), an Export menu (CSV of the list, JSON of one object with seals) with a "What is in an export" panel, and the states for no reads yet, no match, being built, failed and a read that did not finish. On a phone the changes come first, the versions after, and the evidence is a closed section. A link "History" is on every policy and app row of Okta apps and policies, and "Change history" is in the command menu.
- **Added (settings).** Sync settings: Versions kept per object (2 to 100, with the worst-case space), the status of the history, Rebuild history and a table of what is tracked and never kept. The Save button stays in view.
- **Accessibility.** Every version button says its number, whether it is current and which side of the comparison it is; each diff row is a labelled group; Before and After are real text; the Export menu and its panel return focus to the Export button on Escape; the page was checked with an automated scan in all three themes at desktop and phone width with no findings, and by keyboard.
- **Known limitation.** The page does not show the evidence chain's last check (no stored result exists to read without running the check); use Verify the chain in the Overview's Refresh menu. There is no list of unchanged settings under a comparison, only the statement that no other tracked setting changed.
- **Known limitation.** An app's assignment lists are read together. When Okta's list for an app was cut short (a very large app), its group and direct-user changes show as "not fully read" until a full read.
- **Security and privacy.** The index holds an object's display name and no other value. Removing an environment's archive removes its history rows too, and a start-up check removes rows left behind by an older version's removal.
**Also in 5.65.0 (documentation only): a published platform support policy.** OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. From the next release the app warns about 3 months before a cutoff and the upgrade declines with a clear message naming the release; until then the Supported platforms page is where to check.
- **Added.** A new guide, [Supported platforms](docs/supported-platforms.md): the version table (Python 3.9 and Debian 11 are no longer supported), which support counts, what happens at a cutoff, moving a server to a new one with a full backup and restore, and how to check your versions. It is linked from the server and computer install guides, the upgrade guide, the README and SECURITY.md, each of which carries a short summary.
- **Changed.** The upgrade guide says the declining upgrade arrives in the next release.
- **Changed.** The computer install guide now says Windows 11: Microsoft's free support for Windows 10 ended on 14 October 2025, and the policy does not count paid extended updates. The supported-platforms guide covers desktops too (Windows, macOS releases Apple still patches, desktop Linux) and says that hand installs on another Linux distribution are possible but not tested, under the same rule.
- **Added.** Moving a server now includes testing the new server with `curl --resolve`, pointing the DNS name at it, and a note that events written after the backup are fetched again by the first sync.
- **Known limitations.** This only states the policy. The code that enforces it (dropping Python 3.9, the in-app warning, an operating-system check in the upgrade) is a separate release; until then the install guides still say Python 3.9 or newer.

5.64.0 — **Sign in to Okta with an OIDC app that is read-only by scope (a second way; the API token is unchanged).**
No database change. Existing environments keep their API token and behave exactly as before. Rolling back to an earlier version is safe: it ignores the new settings and uses a stored API token if there is one.
- **Added (sign-in choice).** Settings, Environments: each environment can choose how the tool signs in to Okta, the API token (the default, the simpler way) or an OIDC app. The tool makes the app's RSA key itself and keeps the private half in the server's credential store; you paste the public half into the app in Okta. A key is created as pending, tested, then promoted; the old key is deleted when the new one is used. Creating or promoting a key needs a fresh second factor on a server and is audited; so is switching the method.
- **Added (read-only by scope).** The tool asks only for read scopes, refuses a token that holds any other scope, and refuses to run while the app's own grants (readable when the app has the Super Administrator role) include any scope outside its read list. With a smaller role it says "Could not check this app's granted scopes (its role cannot read them). Make sure it has only read scopes." and goes on.
- **Added (Test the Okta connection).** One read per feature with a result in words: signed in or not, scopes the app has not been granted, and for each feature missing scope, "Okta refused" (the app's role) or not offered. Works for an API token too. One test at a time per environment, 30 seconds apart; the Okta URL may not point at an address inside your network or one that cannot be looked up: for the sign-in request and every request of this test (both ways of signing in) the tool looks the host up once, refuses anything but a public address, and connects to the address it checked. Ordinary reads during a sync are not checked this way.
- **Changed (messages).** The refusal text of the admin roles and apps and policies reports also says what an OIDC app needs (the Super Administrator role for admin roles and group push; while the app is granted read scopes only, it still cannot change anything). The Folder Builder settings say that changes in Okta need an API token.
- **Security.** The private key, the access token and the assertion never appear in a route, export, log or support bundle (a private key block is now removed by the log scrub and the bundle redactor, and refused in stored data). SECURITY.md: read-only is a property of the tool; whether a leaked key could write depends on the scopes granted to the app in Okta.
- **Added (Okta users: today's churn, #173).** On the Overview, under the Okta users chart in "Inventory over time", a line says how many users were created and deleted today ("+30 created, -30 deleted today (UTC)"), with a link to the user lifecycle report (Provisioning & De-provisioning) opened on that day, and bars show the last 30 days. The count itself is read once per refresh, so users created and deleted between two refreshes left no trace in it; the figures come from the archived System Log, counts only, no names. Nothing is shown until the archive has been synced. It reads only the current environment's events, through the same access as the rest of the Overview, over a capped 30-day window that uses an existing index, so it stays fast on a large archive. A report link can now carry its days (`?from=...&to=...`).
- **Fixed (Access map: folded Okta groups, R1).** For a resource group read as "Who can reach it", an OPA card the map opened by itself could show as open with nothing under it. The people under its Okta groups now open with it; a card whose Okta groups could not all be opened is shown closed.
- **Fixed (Access map: inactive policy, R2).** "Who can reach it" from a policy that is inactive in OPA no longer counts its people. The sentence says the policy is inactive and its paths are shown to review, not counted, the same as the "Not counted" line.
- **Fixed (Access map: export header, R3).** "Drawn" in the image and PDF header counts only groups and policies that are on a counted path, so it agrees with the totals.
- **Fixed (Access map: hung request).** A map request that does not answer within 30 seconds now stops with "The map took too long to answer" and a Try again button, instead of "Opening the map..." staying up for ever.
- **Fixed (review of this release).** An app blocked because it holds a write grant is checked again a few minutes later and after every connection test, so removing the grant in Okta needs no restart, and the test table never says "Grants ok" while the features fail on it. A failed OIDC sign-in (the token endpoint is down, the key was refused) now degrades one section exactly as an API token that Okta refuses does, instead of failing the whole job. The app's grants are read page by page. Clock errors are recognised by the words `exp` and `iat` only. Promoting a key right after a successful test of that same key (within 10 minutes) promotes it without testing again; with no such test, the promotion runs its own, under the connection test's 30-second spacing. The Okta client id can be cleared by saving it blank. An OIDC environment with no key says so, in words that fit it. A report link with an impossible date (2026-02-31) is ignored. The users-churn read is pinned to the (environment, event type, time) index, with a test of the query plan. Key dates and the client id are no longer treated as secrets in the log scrub.
- **Changed (setup of the OIDC app, from the design review).** The guide now gives the Okta Admin Console steps in the order that works (make the key in the tool, then in Okta: create the API Services app, set Client authentication to Public key / Private key, add the whole public key, check DPoP is off, grant the read scopes, assign the role, then test and use the key in the tool), says which steps were not verified in the Console, and states the Super Administrator trade-off plainly. In Settings, Environments: the API token field is hidden while the OIDC app is chosen; the key buttons are switched off while the form holds unsaved Okta changes; "Use the new key" waits for a test that got a token; "Create a new key" reads "Replace the new key" while one is waiting; the test ends in one answer ("Ready: 8 of 10 features work. 2 need the Super Administrator role"), roles say "Needs Super Administrator" instead of a doubled "Okta refused"; on a phone the results stack and the buttons are 44 px; there is a "Test the Okta connection" button for the API token too, and a link to the setup guide. On the Overview the users-churn line is under the inventory heading whichever chart is picked, names the UTC day ("Today (Dec 11 UTC, so far): +30 created, −28 deleted"), links to "Provisioning & De-provisioning" and says that report lists every user lifecycle event; its bars use whole-number ticks and a different colour for deleted. Smaller: "made today", copy-button and test announcements for screen readers, the inactive-policy sentence reads in one piece, the map timeout message says the server may be busy and links System health, and a remote error page in a "could not connect" message is shown as short plain text.
- **Fixed (final review).** Behind an outbound proxy the OIDC sign-in and "Test the Okta connection" work again: the Okta host's own address is checked (a private or unresolvable one is refused), then the connection goes through the proxy's tunnel; protection against DNS rebinding is not offered behind a proxy (proved on a lab proxy: a token request and the whole test went through a CONNECT tunnel). A remembered successful test of the new key now counts only when it was an OIDC test of that key, signed with that key, for the same Okta URL and Client ID, and is dropped when the environment is saved, deleted or the key is replaced; a key replaced while Promote's own test ran is not promoted. The API-token test no longer says "Sign-in worked" before any read, and a Read-only Administrator token reads as ready like the OIDC app. A failed OIDC sign-in in a refresh says what happened ("The tool could not sign in to Okta: ...") instead of "refused (HTTP 401)", and is announced once. Messages that said the app's scopes "still prevent any change" now say that this holds while the app is granted read scopes only; the guide gains a table of what a leaked key can read for each role, what to do if a key leaks, and what is not tested.
- **Known limitations.** DPoP is not supported: the tool is built to name the Okta error and say how to turn it off, but this was not tested against an app that requires it. Without DPoP an access token is a plain bearer token, valid for up to an hour. The key does not expire (its age is shown, with a reminder after a year). The tool asks for a new token about once an hour; Okta is expected to record each request in the System Log (not checked). Behind an outbound proxy the sign-in and "Test the Okta connection" check the Okta host's own address, then go through the proxy's tunnel; DNS-rebinding protection (connecting only to the address checked) does not apply there. An OIDC environment cannot use an Okta URL on a private address. A stored API token is kept while the OIDC app is chosen: revoke it in Okta if you no longer want it. Changing the key does not revoke the old one: delete its public key in Okta. The grants check runs only when the app's role can read app grants (Super Administrator was the only role where it worked), at most once a day. Rolling back to a version older than 5.64.0 and deleting the environment there leaves the key in the credential store. Not verified through the Admin Console (every Console step in the guide is marked *check*): its DPoP default, whether it keeps the key id when the public key is pasted (the API does, and Okta picks the key by that id, so paste the whole key including `kid`), and the "Public client app admins" setting. The connection test now also reads the group push mappings, and a refusal it expects is not logged as a failure.

5.63.0 — **The Access map is redrawn in lanes: every name in full, one card per item, and the answer as one sentence. When an upgrade is refused because the server's installer is too old, the report says exactly what to run.**
No database change, no `install.sh --refresh-updater` needed to reach 5.63.0, and rolling back to 5.62.2 is safe. The map reads the same data and the same routes as before; the changes are in how it is drawn.
- **Changed (the drawing).** The map is now one lane per kind (Person, Okta groups, OPA groups, Policies, Resources) over the width of the page, with an "In Okta" and "In OPA" band over the lanes and the headings pinned while you scroll. Each item is a card: the first line shows a sample of the link into it and its words ("member, rule group", "named in policy", "SSH, admin"), then the name in full over up to four lines (a longer name keeps its start and its end), then what it is. Round corners are Okta and the start, square corners are OPA. A parent is level with its first child, so the start and the first path are always at the top left.
- **Added (one card for a pushed group).** An Okta group and the OPA group of exactly the same name, joined by a push, are one card across the Okta | OPA line with the name once, each half with its own count ("Okta: 302 members", "OPA: 302 members"). Each half is its own item for the keyboard and for details, and says "pushed, active" (or "push error").
- **Added (stacks).** Leaves that share a link are one list: "SSH, admin, 214 servers", with "Show 25 more" and "Find in these 214" inside it. On a wide page the last lane stretches and a long list of resources becomes a small table with Kind, Project and Resource group.
- **Added (one answer bar).** One bar holds the answer sentence ("alex.rivera has configured paths to 42 resources, through 3 policies and 4 OPA groups." or "35 people have a configured path to prod-db-01, through 2 policies and 3 OPA groups."), the "to review" chip and Find in this map. Inactive policies grant nothing, and a group with no counted path is not a group the person reaches: both are left out of the sentence (the server counts them for every row) and the inactive policies are said once under it ("Not counted: 1 inactive policy ... marked “inactive” on the map, with a grey dashed outline"). An inactive policy is drawn with that grey dashed outline and the word, apart from the amber of an item to review. The chip and its stepper count the same items, the ones drawn that are to review, and when the List has a different number it says both ("5 to review on this map, 4 rows in the List"). The direction choice sits in this bar. The chip steps through the items and says what each one is ("To review, 1 of 3: ..."). Find shows its answer in the bar with Previous and Next buttons that walk the places the item appears. A search with no match says "Nothing on this map matches ...".
- **Changed (details).** Details sit under the map on a normal screen (docked to the bottom of the window, so the map keeps its width and the start stays in view) and beside the map on a wide screen, in three widths you can change with the mouse or with the left and right arrow keys. Facts are stacked, ids are on one line with Copy, and "Why this is linked" is numbered. The chosen width is remembered in this browser (the only thing the map keeps there: no names, no e-mail addresses, no starts). It is forgotten at Log out, and the next time the Access map is opened by a different person on the same browser; the browser keeps only a salted hash of the sign-in's opaque identifier (never an e-mail address) to tell.
- **Added (start screen).** With nothing chosen, the page shows a tile for each kind to start from. The "building" state shows a moving bar that stops after a few seconds and does not move at all when your system asks for less motion.
- **Changed (opening state).** The map opens drawn to the end of its chain: a policy's first resources, or an Okta group's first people, appear as one stack instead of a closed "+ 12 resources". For a resource group or project read "Who can reach it", the Okta lane is dropped and each OPA group card says "Pushed from Okta, active" (or the push error). Two or more notes about the map are one line ("3 notes about this map", Show) on every screen. Lanes with nothing in them yet shrink to their heading, captions are never cut and names wrap to four lines. The legend has "Policy inactive, grants nothing".
- **Changed (phone).** Below about 900 px of map width the same tree is an indented outline: full names, no panning or zooming, each branch with a 44 px open or close button that says how many it holds, the indent stops at four levels, and each level has its own rail. It also reflows at 200% and 400% zoom, which a drawing cannot.
- **Changed (exports).** The PNG and PDF draw the same lanes with every name wrapped in full and the headings drawn once above the first row (a test keeps them there); the CSV is unchanged.
- **Fixed (List of a resource group on a phone).** Every row said the resource group's name. Each row is now named by its project, and the table has a Project and an Items column instead of empty policy columns.
- **Fixed (page wider than the window).** The Access Explorer never scrolls sideways at any width from 320 px up or at any browser zoom: the page and the map card clip rather than grow, the drawing pans inside its own frame, text wraps, the controls in the answer bar wrap below, and the details dock puts its three columns (why, facts, read from) under each other when it is narrow. Moving through the tree by keyboard no longer lets the browser scroll the page sideways. The lab click-through checks it for a person, a server and a resource group at eight widths, with and without details.
- **Changed (colour).** The "pushed" line on the light theme is a slightly deeper green so it meets the contrast bar on the Okta tint.
- **Fixed (the refusal "needs the installer", #163).** The next step now names the one command for how this server was installed: `sudo bash get-ocw.sh --refresh-updater --version X.Y.Z` for the one-line installer, or `sudo server/install.sh --refresh-updater` from the unpacked release folder, then `sudo ocw-updater clear-failure` and upgrade again. It never sends you to a bare `sudo server/install.sh` (that is a full reinstall). A server installed before this release did not record how, so it names both. The text says "X needs installer version Y or newer; this server's installer is Z", the report's reason block shows the same reason code as the page (`needs_install_sh`), and it links to docs/upgrading.md, "If an upgrade says it needs a newer installer".
- **Fixed (a contradiction in the report).** The steps said the release signature was checked, while the support line said "Release signature not checked in this run". The signature and key are now recorded as soon as they are verified, so the line is right even when a later check refuses the release.
- **Changed (`ocw-updater status`).** The updater line shows the installer version recorded by the last installer run and how the server was installed (for example "installer 5.62.0 (get-ocw)"), instead of the old "install marker 5.53.0" and "release not known".
- **Changed (the Updates page).** The failure card for this refusal names the command even when the server's updater is too old to write one.
- **Added (install.sh).** `--install-method get-ocw|release-folder` (set automatically: get-ocw.sh always passes `--release-info`) records how the server was installed. On an existing server nothing needs doing; if you want the method recorded now, run `sudo bash get-ocw.sh --refresh-updater --version X.Y.Z` (or the folder command) once. It is optional.
- **Changed (docs: what access to ask for).** "What to get before you start" now opens with one clear statement: the tool only reads, so ask for an Okta API token created by a dedicated Read-only Administrator account; OPA has no read-only role today, so for OPA ask for the role the tool was tested with. The message to the Okta administrator asks for that account, and the administrator notes say plainly that an Okta API token cannot be limited by itself (use a dedicated account with the Read-only Administrator role, and what that role does not cover) and that OPA has no read-only role. The README and the computer install guide say the same.
- **Fixed (in-app upgrades on Python 3.10, Ubuntu 22.04).** On a server whose Python is 3.9 or 3.10 (Ubuntu 22.04, Debian 11), an in-app upgrade built the new release's Python environment on top of the running release's environment instead of the system Python. After the switch that link pointed at itself, the service could not start (exit 126), the health check failed and the upgrade was rolled back; a second try could end with "could not be rolled back automatically". The updater now builds the new environment with the real system Python (read from the environment's own record of it), and refuses with a clear message, changing nothing, if it cannot find one outside every virtual environment and outside the install folder. The same fix is in the command-line upgrade of a computer install. **The fix takes effect for upgrades FROM 5.63.0.** The upgrade INTO 5.63.0 is staged by the installed (older) updater, so a Ubuntu 22.04 server on 5.62.x still hits the problem on that one upgrade: see "Upgrading a Python 3.9 or 3.10 server (Ubuntu 22.04) to 5.63.0" in the upgrade guide for the one-time step. Servers on Python 3.11 or newer (Ubuntu 24.04, Debian 12 and 13) were not affected.
- **Fixed (rollback after a release that kept crashing).** When a new release crash-looped, systemd kept its restart count and failed state on the service. The automatic rollback started the previous, healthy release, but the health check read the old count as "restarted by systemd", so the upgrade ended as "could not be rolled back automatically" with the maintenance page still showing although the application was running. The rollback now clears the failed state before it starts the previous release, and every health check compares the restart count with the count right after its own start, so a restart during the check still fails it but an old count does not. This applies to upgrades from 5.63.0 on (the 5.63.0 upgrade itself is carried out by the installed updater).
- **Known limitations.** The answer bar has no "people per privilege" chips (they need a new field from the server), the older-snapshot banner keeps its 5.62.2 wording, and the List has no Policy state, Conditions or Okta status columns (and a server's List does not list its people one by one with their Okta status): these need new fields from the server and are left for a later release. The tooltip on a focused card can sit over the card below it. Wrapped names are sized with a safe estimate of text width, so on some fonts a card is a little taller than it needs to be. The updater still cannot refresh its own units and command during an upgrade: a release that changes them still needs the manual refresh above. A design for refreshing them automatically is under review and is not part of this entry.

5.62.2 — **The Access map fills in names and resource groups the same day, and can start from a resource group or a project.**
No database change, no `install.sh --refresh-updater` needed, and rolling back to 5.62.1 is safe (the extra snapshot is a row the older version ignores).
- **Fixed (resource names right after an upgrade).** After upgrading from 5.61.0 the map showed ids instead of names, and "Server or other resource" found nothing by name, because the day's sealed snapshot had been taken before names were stored and a new one is only sealed every 20 hours. When the latest sealed snapshot lacks this version's map data, the next successful scan now seals a new one at once (once), and the Audit Log entry says why (`reason: map_data_added`). A scan that could not read the map's sections (the servers of a project, the resource groups) does not count as done, so the next complete scan seals again. The extra snapshot moves the 20 hour clock to its own time. Present since 5.62.0.
- **Fixed (search before the new snapshot).** Until that snapshot is sealed, the newest map and its search read resource names, projects and resource groups from the latest stored scan instead of showing ids, only for items the sealed snapshot already knows, and say so on the result ("name from the latest scan"), in the details and in every export (an evidence line, and a Name source column in the CSV). A past date is never completed from a later scan: it shows what its own snapshot held.
- **Added (notes above the map).** While the saved snapshot was taken by an older version, a note says what will show after the next daily snapshot (resource names, resource groups), where it is read from meanwhile, and when the next snapshot is saved, and offers **Scan now** to anyone allowed to refresh. All the notes about how to read a map (an older map, a date in the future, map data from an older version, names missing from a snapshot, pushed Okta groups with no OPA group of the same name, a push that could not be read, snapshots more than a day apart) now sit in one compact card, one item per note with its own action; on a phone the card is one line ("3 notes about this map") with a **Show** button.
- **Added (start from a resource group or a project).** Start from now lists **Resource group** and **Project**. What it can reach draws a resource group's projects and a project's servers, secret folders and other items; Who can reach it draws every policy, group and person that reaches the container or anything inside it, each person counted once, with the same "to review" chip, List and export. Search results show the project and resource group an item sits in.
- **Fixed (Updates page after a failed upgrade is closed).** Once a failed upgrade is closed or cleared, the page leads with the **Update available / Upgrade now** card, and the failure collapses to one line with a **Show details** button. The closed failure no longer says "Clearing it allows the version to be tried again" (it says it can be tried again now), and no longer says "The rollback put the previous code back" when nothing had been switched. Only the page changed; the updater is untouched.
- **Fixed (a resource group or project drawn as one column).** What it can reach from a resource group or a project drew every level in one column, with the start, the projects and the servers on top of each other and the links running backwards. It now draws Resource group, Projects and Resources (or Project and Resources) in their own columns, left to right, in the window and in an exported image, and the legend says "Contains" instead of "Named in policy".
- **Fixed (how a big resource group opens).** A resource group now opens with every project closed (each says how many items it holds) and the start at the top of its column, so the start and all its projects are on the first screen; a project opens with the first page of its items. The 40-node opening limit now also holds on a phone. Links that mean "contains" are neutral grey with a long dash in all three themes, clearly different from the green pushed-to-OPA line.
- **Fixed (a resource group's items).** What it can reach from a resource group now lists its projects and the items in them (the List, the CSV and the counts too), and the summary says "3 items in 1 project" instead of "No configured path".
- **Fixed (As of showed another date's map).** Choosing one past date and then another could draw the first date's map, label it "Older map; a newer one is being built", or say "No OPA access state is stored" for a date that has one, until the page was reloaded (and an export could pair one date's data with another date's label). Each date now has its own map in memory (the two most recent dates per environment are kept), every spelling of one day shares it, and no more than four map builds wait at a time.
- **Fixed (inactive policies counted as access).** A policy that is inactive in OPA grants nothing, whether it names a group or uses a relationship. It is still drawn under its groups, marked "inactive: grants nothing" and listed to review, but it reaches no resource, so it adds nothing to the counts, the List, the CSV, Find or Who can reach it.
- **Fixed (disabled and suspended people).** A person who is disabled in OPA, or suspended or deprovisioned in Okta, is shown with "not counted", flagged in the "N to review" chip, the "Show only N to review" filter and the CSV "To review" column, and is not counted as able to reach anything (the summary says how many were left out). A map started from such a person draws their configured paths to review with zero counted, and Find shows the paths marked "not counted".
- **Fixed (the List said "None" for a path that ends at one person).** A group that has both pushed Okta groups and direct members now lists its direct members in the List and CSV.
- **Fixed (Who can reach it from an Okta group).** It was offered but always empty; it now lists the people in the Okta group who match an OPA user.
- **Fixed (search).** Typing words finds names written with underscores, dashes or dots ("AWS Service" finds `OPA_AWS_ServiceAccount_Full`); the list says when more than 25 match; servers that no policy reaches are sealed and found, drawn with "No configured path"; a pushed Okta group whose push target matches no OPA group by exact name can be found and a line above the map names it.
- **Changed (wording).** Conditions say "every 1 hour" and "expires after 2 hours" instead of seconds.
- **Fixed (details panel, #165).** The facts are stacked (label above value, full width), long ids sit on one line with a Copy button (at least 44 px high), the title wraps at underscores and dashes, the label says "Push to OPA" instead of repeating the group name, and the panel is wider on a large screen.
- **Fixed (map layout, #165).** Full names show on hover and on keyboard focus (and in the exported image, wrapped instead of cut). The columns use the width of the window instead of sitting at the left, and no node label overlaps another label or a link label. A start item is no longer clipped at the left edge. The "Grants:" tooltip is clearer and Escape closes it.
- **Fixed (start and direction).** A person can no longer be put in "Who can reach it", and no start leaves the page on "Counting..." for ever. A server or other item asked for "What it can reach" moves to "Who can reach it".
- **Fixed (a date in the future).** As of a date after today draws the newest map, says "That date is in the future, so the map shows the latest snapshot." with a **Show today** button, and is never labelled as that date (in the page or an export).
- **Fixed (Open in).** "Open in Policies / Groups / Users" opens that item, not the whole list.
- **Fixed (search).** A failed or rebuilding search says so instead of "No match". Both searches (Start from and Find in this map) work from the keyboard: Down and Up choose, Enter picks, Escape closes.
- **Changed (List).** Sorting says it applies to the loaded rows, a Grant column is added, and a row to review lists every reason (an inactive policy first; a row through an inactive policy never says "In OPA only" and its resources say "None: the policy is inactive").
- **Changed (details and drawing).** The details of a resource say when its project or resource group comes from the latest scan. An inactive policy's link says "inactive" (the tip and details say it grants nothing), and edge labels wrap to two lines instead of being cut.
- **Fixed (Updates page).** The one-line closed failure says in words what the updater was doing ("stopped while the release was being checked and staged"), says when nothing had been switched, says it can be tried again only when it can (after two failed upgrades it says the Upgrade button stays off and to send the support bundle to the maintainers), and its **Show details** button is 44 px high on a phone.
- **Changed (the count line names its map).** The line under the map that says "Counting..." and then the counts now also records, for automated checks, which start, direction and date it counts and whether the count is in. Our pre-release click-through sometimes reported "Counting... stuck for more than 20 s" right after a Direction change although the page had counted in well under a second: it had read the previous direction's line before the page redrew. The check now waits for the line of the map it asked for. Nothing changes on screen.
- **Fixed (every scheduled refresh reported "incomplete: Okta calls failed").** Since 5.61.0 the refresh asks Okta for every policy type, and an org that does not have a policy type turned on (device signal collection, for example) answers HTTP 400 "Missing Required Feature Flag". The capture already recorded the type as not available and nothing was missing, but the log counted the answer as a failed call, so every refresh finished "partial", System health showed a warning and the error list showed an Okta failure. That answer now has its own category, `feature_off` (also Okta's 403 "feature not enabled" answer for governance): it is logged at INFO, it does not make a refresh incomplete and it is not listed as an error. Any other HTTP 400 still counts as a failed call. Present since 5.61.0.
- **Known limitations.** A resource group or project lists its servers and the items that policies and assignments name; secret folders and accounts that no policy names are not listed. Names read from the latest scan can be newer than the sealed snapshot they sit beside, until the next snapshot is sealed, and they are labelled as such. The updater-side fixes from the same report (the exact command for a refused upgrade, the support report wording) are planned for 5.63.0.

5.62.1 — **Charts on the Overview now draw at their real size on a wide window.**
No database change, no `install.sh --refresh-updater` needed, and rolling back to 5.62.0 is safe (nothing is stored differently).
- **Fixed (chart size).** On a wide window the Overview's charts were drawn several times too large (axis text about 29 px instead of 12 px, each chart about 400 px tall), because each chart was stretched to the width of its card. Charts now draw at their real size at every width: the text stays the same size and each chart keeps its height. On a very narrow screen a chart keeps a minimum drawing width and scrolls sideways inside its card instead of squeezing. Present since 5.50.0.
- **Added (a guard against it coming back).** A test now fails the build if a chart is drawn as a fixed-size picture stretched to its container, and tests check the text size and height of the chart at narrow, normal and very wide cards. The rule is written in CONTRIBUTING.md.
- **Known limitations.** The charts follow the width of their card when the window is resized, with a short delay of one frame. Not checked on a screen reader beyond the existing text table and arrow-key readout, which are unchanged.

5.62.0 — **Folder Builder is now a separate, signed add-on, and a new Access map shows who can reach what in OPA.** The main download contains no code that creates, changes or deletes anything in OPA or Okta.
**Before upgrading a server to 5.62.0, run `sudo server/install.sh --refresh-updater` from the 5.62.0 download (or, if you installed with the one-line installer and have no download, `sudo bash get-ocw.sh --refresh-updater --version 5.62.0`)** (every existing server, with or without Folder Builder: the `ocw-updater` command gained `addon`, and the upgrade is refused until the installer has been run). 
Everything that changes OPA or Okta (creating vault folders, resource groups, projects and access policies, changing a policy, creating an Okta group, removing someone from a group) has moved out of the tool into one add-on that you install on purpose. What is left reads only, and a check in every release checks it. If you use Folder Builder, after the upgrade run `sudo ocw-updater addon install folder-builder` and turn it on under **Settings > Add-ons**; if you do not, nothing else changes for you. No database change. Rolling back to 5.61.0 loses nothing but brings the old built-in Folder Builder back, which writes with the reporting credential and no unlock: first set Write to the OPA tenant to Deny (Known limitations). Details: `docs/folder-builder-addon.md` and the 5.62.0 section of `docs/upgrading.md`.
A new first tab of the Access Explorer draws every configured path from a person, a group, a policy or a server to the other end of the chain, with a List that has the same paths, details for every item, "Find in this map", and image, PDF and CSV exports. No database change. Rolling back to 5.61.0 loses only the map (the new sealed items are rows the older version ignores). The map shows how access is configured, not whether a sign-in would succeed.
- **Added (the add-on).** `ocw-addon-folder-builder-5.62.0.tar.gz` and its `.minisig` are published with the release, signed with the same release key, and must be the same version as the tool. Its signed note names the add-on and the version of the tool it is for, so a release signature is never accepted as an add-on and an add-on signature is never accepted as a release.
- **Added (install and removal, on a server).** `sudo ocw-updater addon status | install folder-builder [--from-file FILE] | uninstall folder-builder`, for someone with root only. The signature is checked against the keys the server already trusts before the package is opened; only an add-on's own files (its Python package and its built page files) are accepted; every file is checked against the signed list; links and files outside that list are refused; the folder is put in place with one rename under `/opt/opa-compliance-wizard/addons/`, owned by root. Each install, refusal and removal is written to the Audit Log. Nothing in the web application can install code.
- **Added (on a computer).** `python launch.py addon install | enable | disable | uninstall | status folder-builder`, with the same checks. There is no sign-in gate on a computer, so each change asks you to type the add-on's name.
- **Added (turning it on).** **Settings > Add-ons** (administrators, behind the Settings unlock): shows whether Folder Builder is not installed, installed and off, on, or refused (with the reason in plain words), and turns it on or off after a fresh second factor. When it is off or not installed the **Build** group is not in the menu and nothing is shown for it.
- **Added (a write credential of its own).** Folder Builder writes with a separate OPA service-user key (and Okta API token, for creating Okta groups) kept in the credential store under its own name, entered in **Settings > Add-ons** by the environment's owner or an administrator. For new setups the reporting credential is never used to write, so it can be as narrow as the vendors allow, and new environments must enter a write credential. The one exception: environments of an install that used Folder Builder before 5.62.0 keep writing with the reporting credential they have until a write credential is saved, labelled "same credential as reporting" with a recommendation to split; that is decided once, when the add-on is first turned on, and saving a write credential ends it for that environment for good.
- **Added (a second factor before every change).** On a server, creating, changing or deleting anything in OPA or Okta needs a fresh second factor, then stays open for 10 minutes (**Folder Builder unlock**). It is its own window: it never opens Settings, and the Settings unlock never opens it. Reading, loading a tree and Preview need none. Audit entries of a change carry the approval. A computer install has no gate and says so.
- **Added (upgrades carry it along).** An upgrade on a server installs the next version's add-on package, verified and listed by the signed release, before anything is switched. If it cannot be had the upgrade stops with nothing changed and says what to do. A rollback finds the previous version's folder where it was. An air-gapped upgrade takes the package from next to the release file. Add-on folders of releases that are pruned are pruned with them.
- **Added (the proof that core only reads).** The connections to OPA and Okta refuse any request that is not a GET or HEAD, apart from the one OPA token exchange, which is allowed for its own address only. A refusal is logged and counted. `tests/test_core_read_only_5620.py` scans every file that ships (no call passes a write method to anything that sends, none of the add-on's names appear) and runs the transport against a scripted server that fails the test on any other method; a mutation test proves the scan fails when a write is added.
- **Added (release tooling).** `tools/release.py build` makes the add-on package from the same tag and front-end build, takes its page files out of the main download, and fails the build if anything of the add-on is left there; `sign` makes two more signing calls (six per release); `verify --addon` checks the pair a user downloads; `soak` runs once for core alone and once with the add-on on.
- **Added (the Access map).** The **Access map** is the first tab of the Access Explorer and the one it opens on. Choose a person, an OPA group, an Okta group, a policy or a server, and see person, Okta group, OPA group, policy and resource drawn left to right (or the other way round for "Who can reach it"). Each link says why it exists in words; links to review (in OPA only, in Okta only, push error) are dotted, in the warning colour, with words and a dashed outline. It reads the archive one item at a time (10 children first, 25 per "Show 25 more", at most 400 items drawn) and never loads the whole access model.
- **Added (the List).** The same paths as a table, one row per path (a row stands for many paths when a policy reaches many resources, and says how many), sortable, rows to review first with a "Show only N to review" chip, 50 rows at a time, and the true path count in its heading. Below 560 px the Access map opens on the List as cards, with Map one tap away.
- **Added (find, details, export).** **Find in this map** answers "why can this person reach this server?" across every branch, in a sentence, with all the paths drawn. Details (a panel, or a sheet on a phone) give the reason for a link as numbered sentences, the facts and the snapshot each was read from. **Export** gives a PNG image and a PDF (always light, with the environment, both snapshot times and ids, who exported, the counts drawn and not drawn, the legend and the configuration sentence) and a CSV of every path through the same safe CSV code as every other export.
- **Added (keyboard and screen reader).** The map is a tree with one tab stop: Up and Down move through it in order, Right opens, Left closes, Home and End, a letter jumps by name, Enter opens details, Escape returns focus to the node. Every item has a sentence for a name (kind, name, why the link exists, child count, level and position), and loading, paging and search results are announced. The List is a real table.
- **Added (built in the background).** The map index is built by one background job (one at a time for the whole server, started when a snapshot set lands) and kept in memory under one cap; nothing is saved on disk. Until it is ready the page says "Building the access map from the latest snapshots… (started ...)" and opens by itself. An older map keeps being served, labelled "Older map" and never "Current", with the reason (a newer one is being built, or could not be built and is retried).
- **Added (grants through relationships).** A group named through an OPA relationship's assignment is drawn "by assignment" with only that assignment's own resources.
- **Added (sealed OPA access state).** The daily sealed access state now also holds rule names, privilege types and condition summaries, the names of resources, projects and resource groups, and relationships and assignments (no new OPA call: all of it was already read by every scan). Snapshots from earlier versions still load and draw with ids.
- **Added (Okta group rules and group push).** With the Okta capture on, each refresh also reads the group rules (`GET /api/v1/groups/rules`) and the OPA app's group push mappings, the groups on both ends and the members of each pushed source group (up to 25,000 per group, marked partial above that), as the sealed snapshots `okta_group_rules` and `okta_group_push`. This part has its own time (10 minutes, run last), stores a copy only when something changed, notes a failure per part and keeps the last read time per part. It only reads.
- **Added (audit and permissions).** Four read routes and one export-log route under `/api/environments/<name>/access_map/` need both View archive and Live read. Opening a map (decided by the server: every map request names a root, its own `via` or the node, and each root is recorded once a minute), the first page of the detailed path list, each search and each export are recorded in the Audit Log (kind, counts and format; never what was typed).
- **Changed (where things moved).** The Folder Builder page and its pickers and dialogs, "Assign access", deleting an empty folder, the remove-from-group control in the Access Explorer, the command-line folder creator (now `python -m ocw_addon_folder_builder.cli`, part of the add-on) and eight server routes moved to the add-on, under `/api/addons/folder-builder/`. `create_secret_folders.py` keeps its name (updaters read the version from it) and now says what it is.
- **Changed (the unlock of Settings is untouched).** Turning the add-on on or off needs the Settings unlock and then its own approval; neither opens the Folder Builder unlock.
- **Changed (the `ocw-updater` command).** It gained `addon`. The command is rendered by the installer and is not updated by an upgrade, so existing servers are asked to run `sudo server/install.sh --refresh-updater` once before upgrading to 5.62.0 (`OCW_INSTALL_SH_REQUIRED_SINCE` is 5.62.0).
- **Changed (shared permissions).** "Write to the OPA tenant / Okta org" is listed under Shared permissions only where the add-on is installed (it is checked only by the add-on).
- **Changed (docs and site).** New guide `docs/folder-builder-addon.md`; Features, Upgrading, Releasing, Verifying releases, What you need, the install-on-your-computer guide, the glossary, Hosting, Security, Contributing and the README describe it; the website says what the download can and cannot change.
- **Changed (the capture setting).** The setting is now called **Okta apps, policies and groups capture** (same on/off setting, same default).
- **Changed (Access Explorer).** The Access map is the default tab, and the other tabs' whole-model load now starts only when one of them is opened, so opening the Access Explorer no longer downloads the whole model. The page title's description names the map.
- **Changed (colours).** Four new map colours (ground, link, warning line, grant line) in all three themes; the contrast test holds the text on the map ground to 5.2:1 and each line colour to 3.3:1.
- **Fixed (review of the first build).** Nothing below an "in Okta only" group is drawn or counted in Find, the List, the CSV, the totals or "Also via" (one shared walk). "Also via" and the lists no longer cost seconds at 100,000 users, and the List and the CSV resume one walk page after page instead of starting again. "Find in this group" works when group push was read and is reachable by keyboard; the link reason shows for the focused item. A group with an assignment keeps the policy's ordinary rules, and relationship resources go only to groups that hold the relationship. Members of an Okta group that was read only in part are "not known", not "in OPA only". The daily snapshot never fails because of the map's extra items (assignments and resources are chunked; if they do not fit, the 5.61.0 items win and the map says so).
- **Removed (from the main download).** Folder Builder's write code: the vendor clients' create, change and delete calls, the folder plan and policy-editing helpers, the eight write routes with the preview and CSV-save routes, the folder-builder pages, and the folder-creating command line. Nothing else was removed, and what Folder Builder created, its audit entries and the folder templates are untouched.
- **Security and privacy.** Folder Builder add-on: The main download cannot write to OPA or Okta (its only requests that are not reads are two sign-in exchanges that create nothing: the OPA service-key-for-token step, and on a server the sign-in gate's OpenID code exchange with Okta); the one add-on that can is signed with the same key, verified before it is opened and again at every start (a changed, missing or extra file, a link, a revoked key or a version that is not the tool's means it is not loaded and the reason is logged and shown), installed only by someone with root, and used with a separate credential (except on migrated environments, above) after a second factor from the last 10 minutes, on a server. Credential values are never shown after they are saved and never written to the Audit Log (only the field names). An add-on runs inside the same server process: this is separation by design and by review, not a sandbox. Access map: The routes only read stored snapshots. The sealed snapshots now hold resource, project, rule, relationship and assignment names, and the Okta part holds the id and login of the members of pushed Okta groups, the names of Okta groups and the text of group-rule expressions; no secret value, token or Okta credential is stored. Exports contain names and e-mail addresses from the map and the e-mail address of the person exporting, and the menu says so. The image and PDF are built in the browser from the data on screen; the image needs `img-src 'self' blob:` if a strict Content-Security-Policy is ever turned on, and the map itself uses no inline style, no inline script and no external asset.
- **Known limitations.** Folder Builder add-on: (1) The least OPA role and Okta role that are enough for reading and for writing have not been documented yet; give each credential the narrowest access you can. (2) System health does not yet show a refused add-on: **Settings > Add-ons**, the log and the Audit Log do. (3) On a computer, `launch.py upgrade` does not install the new version's add-on; run `python launch.py addon install folder-builder` after it. (4) Uninstalling removes the code only; remove the write credential in **Settings > Add-ons** first, because the credential store belongs to the application's account. (5) Turning the add-on off stops its routes at once, but its code stays in memory until the service restarts. (6) The release soak signs the add-on package with a throwaway key for its own run; the real signature is made after it passes. (7) Rolling back puts 5.61.0's built-in Folder Builder back: it writes with the reporting credential and without the 10-minute unlock, for anyone with Write to the OPA tenant, until you upgrade again. To stay read-only after a rollback, set Write to the OPA tenant to Deny for everyone under Shared permissions first. After a rollback to 5.61.0, upgrading to a version newer than 5.62.0 stops with `addon_unavailable` while the add-on is installed: run `sudo ocw-updater addon uninstall folder-builder`, upgrade, then install it again. Access map: (1) The map shows configured paths, not whether a connection would succeed; approvals, conditions and session rules are shown, not evaluated, and changes made with Folder Builder appear after the next refresh. (2) An OPA group is matched to the Okta group pushed to it by exact name, because the push targets an Okta app group that holds only a name (the link says "by name"); a person is matched to the OPA user by login, then e-mail. (3) Okta cannot say which rule added a given person, so the map says only that a rule assigns to the group. (4) Reading group push needs an Okta role that can view it: a Read-only Administrator token is refused (the smallest role that works was not tested), and the map then says so and draws no Okta groups. Checked on an Identity Engine org; Okta Classic Engine was not tested. (5) Okta groups are drawn only when pushed to OPA, so the map cannot say how many other Okta groups a person is in. (6) At most 400 items are drawn; the List and the CSV are never capped. (7) A pushed Okta group is read up to 25,000 members. (8) Ctrl or Command with the scroll wheel zooms, so a plain scroll still scrolls the page. (9) A map for a date before the upgrade shows ids instead of resource names, and the first 5.62.0 snapshot is sealed when the daily gate allows (up to about 20 hours after the last one), so maps show ids for up to a day after the upgrade. (10) Per-assignment granting is read from OPA's data as the scan states it; whether OPA grants per assignment or across the shared relationship is still to be confirmed in a test org. (11) "Open in Access map" from the other Access Explorer tabs is not part of this release. (12) A pushed group of 25,000 members is read 200 at a time (Okta's page size for group members); a very large org's group part can use its whole 10-minute budget and then finish at the next refresh, and a group part that never finishes stores nothing. (13) The map's screen-reader tree is a visually hidden HTML tree (the robust option), chosen without a recorded VoiceOver or NVDA pass; PNG export is untested on Safari. (14) Measured on the lab archive (100,000 users, 3,000 groups, 500 policies, 60,000 resources, 25,000- and 60,000-member groups, 60 pushed groups; buildvm, fresh process): the background build takes about 1.4 s (the index 0.6 s), the process holds about 300 MB while building (peak about 345 MB) and about 125 MB afterwards, and after a restart the map is simply built again; once built, a page of 100 people with "Also via" takes under 30 ms, a search about 10 ms, every path to a server under 1 ms, and the detailed list of 25,000 paths pages through in about 0.1 s. (15) Vitest cannot start on Node 20.19.0 (the test toolchain needs a newer Node; the same on 5.61.0), although `engines` promises 20.19.0 for the build.

5.61.0 — **Okta apps and policies: every app, every policy (global session, app sign-in, account management, MFA and more), and how they link to groups, users and devices.**
A new report, **Okta apps & policies**, in the Evidence group of the sidebar. No database change; nothing needs to be run first, and rolling back to 5.60.0 is safe (the new snapshots are ordinary rows the older version ignores). It also carries the rewritten install guides (written for readers who are not technical) and a set of documentation fixes; those are code-free.
- **Added (the capture).** Each refresh now also reads Okta's policies, apps, devices, and the groups and users those apps and policies name, and stores them as four sealed, chained snapshots (`okta_policies`, `okta_apps`, `okta_directory`, `okta_devices`) in the same evidence chain as the Okta Admins report. It is read-only and uses the Okta token already saved for the environment; the scheduled refresh reads at most once a day (a refresh within 23 hours of the last read skips it; 24 hours after a refusal), a person pressing Refresh or **Read Okta now** is never held back. **A part is stored again only when its content changed** since the stored copy, so a quiet org adds almost nothing, and a read that finds nothing new says so. The step runs **last** in the Okta part of a refresh and has its own time (20 minutes, never more than the Okta part has left minus 3 minutes; a manual **Read Okta now** can hold the capture slot for up to those 20 minutes, and a scheduled refresh that starts meanwhile waits for it): if a large org runs it out, it stops, keeps what it had already stored, and the AD accounts, principal status, inventory and the other Okta captures of that refresh are not affected. One kind failing (or one item the store refuses) is recorded for that kind and the others still run. Each part of the page shows when it was captured and when Okta was last read, says so when the parts are far apart, and says plainly when the latest read of a part failed or ran out of time (and that the part shown is an older good read). A read that finds nothing new is recorded in the Audit Log (`okta_snapshot.verified_unchanged`, with the part, the stored copy and its hash), and the daily timing survives a restart. A token that cannot read policies is recorded as a refusal, never shown as an empty list. The Refresh dialog has a new line, "Okta apps, policies, groups and devices".
- **Added (policies).** Global session policies, app sign-in policies, **Okta account management policy**, MFA (authenticator enrollment), password, profile enrollment and the read-only kinds, each with every rule (who it names, network, the access it grants, the factor, re-authentication, session lengths) and the apps it is mapped to. The account management policy is told apart the way Okta does it (`_embedded.resourceType` is `END_USER_ACCOUNT_MANAGEMENT`; it is an `ACCESS_POLICY`, not a type of its own), and the report says that Okta does not list mappings for it: it applies to every user's own account actions, not to an app. A policy type the org does not offer (for example device signal collection) is noted, not reported as an error.
- **Added (a setting to turn it off).** **Okta apps & policies capture** (on by default) is a new checkbox in the environment's sync settings. Off means nothing is read and nothing new is stored, the page says it is off and how to turn it on, and the snapshots already stored are kept and can still be viewed. It stores names and e-mail addresses (group members, users assigned to apps, device users), so it is a data decision for you: turn it off if you do not want that data in the archive. The setting is kept in a small file beside the archive (`okta-apps-policies-capture.json`), not in the database; the in-app upgrade, the deploy script and the move to the server layout all carry it over, so an "off" choice is never reset by an upgrade. A file that exists but cannot be read keeps the capture off.
- **Added (apps).** Every app with its status, sign-on mode, the sign-in policy it uses, the groups assigned to it, and the users assigned to it directly (as opposed to through a group). For an app with many direct users only the first 100 keep a login, e-mail address and name, the rest keep an id and a status, and the page says how many are "more not shown by name"; the assignments are read up to the first 1,200 of an app, and a longer list is marked partial. Only configuration is kept: never an app's credentials or settings, never a user's app profile or app user name.
- **Added (all groups).** The Groups tab lists **every group in the org** (up to 5,000), not only the groups an app is assigned to or a policy names (an org with 37 groups showed 5). Each group says whether an app or policy names it. Members are read for up to 1,000 of the groups an app or policy names (no fewer than before) and then for up to 500 more of the others, by name; Okta's Everyone group is never read, and a group whose members were not read (past those limits, or because the step ran out of time) shows "not read", never empty, and the page says how many. A named group that is gone from Okta still shows as "no longer exists". The Links view for a person says "Groups the user is in (among the groups whose members were read)".
- **Added (links).** A **Links** view follows any user, group, app, policy or device to what it is connected to, and every item in it opens in turn: a user to their groups, the apps they are assigned (directly or through a group), those apps' sign-in policies and the rules whose people condition names them, the global, MFA, password and profile policies that name their groups, the account management rules, and their devices; a group to its members, apps, the policies that include or exclude it and its members' devices; an app to its policy, groups, direct users and devices; a policy to its apps, the groups and users it names, and the devices that satisfy a rule's registered or managed condition; a device to its users, their groups and apps, and the rules with a device condition it satisfies. A search finds an item by name, login or id.
- **Added (review).** A **Review** list of candidates, not findings: an active app with no sign-in policy, an active app nobody is assigned to, users assigned straight to an app, an active rule that allows one factor from any network, a rule that excludes people, an app sign-in policy no listed app uses (Okta's own first-party apps are not always in the app list), and a group or user a policy or app names that no longer exists in Okta.
- **Added (as of a date).** Everything on the page is computed from the stored snapshots, so choosing an earlier date shows what Okta said then. Both CSV and Markdown exports cover the five lists. Each snapshot can be compared and exported from the existing snapshot history, and a deep integrity check verifies it with the rest of the chain.
- **Changed (review of the first build).** A strong single-factor rule (one that requires a phishing-resistant factor, or only registered or managed devices) is no longer flagged "Rule allows one factor from any network". The report no longer sends the full user list, and caps devices at 500 rows with their first 3 users. Words replace Okta codes ("SAML 2.0", "Okta group", "Names this user", "Not offered by this org: device signal collection"), a device with no associated user shows "—" for managed, the Links tab has no count, the date field is named "As of", the search waits for a pause and announces its results, and focus moves to the heading of the item opened with a Links button (and back to the search box on Clear). One model is cached per environment and built under a lock, so two first requests build one.
- **Changed (tests).** Three test doubles for the Okta client gained the one list call the new step makes; the route matrix lists the four new routes.
- **Changed (docs).** Install on your computer, Install on a server, What to get before you start and Verifying releases are rewritten for someone who has never used a terminal. Each has a list of what to have ready, says how to open a terminal and how to paste a command, gives one action per step with the command to copy, shows what you should see (the text the 5.60.0 scripts print, from a real run), says what to do if you see something else, and ends with "If you get stuck": what to check and what to send when asking for help, and what never to send. Words such as terminal, sudo, SSH, DNS name, certificate and service are explained where they first appear and in the glossary.
- **Changed (docs).** Install on a server now says plainly that it is usually done by an IT person or server administrator, shows how to sign in to a server and how to check that it is a supported system (with the commands and their expected answers), and keeps the warning that the installer runs with full control of the server and has had no independent audit at the top. Its steps keep their numbers, so links to them still work.
- **Changed (docs).** The guides describe the 5.60.0 screens: the first page is titled "Set up OPA Compliance Wizard", the Overview shows a "Finish setting up" card whose "Open sync settings" button leads to the sync settings, and the line at the bottom of the page reads "Last refresh" with a date and time. The first start asks the Node.js question twice.
- **Changed (docs).** Upgrading has a short step-by-step list for a computer install and an "If you get stuck" section; Troubleshooting and Install on a server by hand say at the top who they are for. Every command block and sample output in these guides now has a label saying where it is typed or what it shows.
- **Fixed (docs).** Upgrading a computer install now runs the upgrade from the folder that holds the install (`python3 opa-wizard/launch.py upgrade`; Windows `py -3 opa-wizard\launch.py upgrade`), not from inside it: the upgrade renames the install folder, and Windows refuses that while a terminal window is inside it.
- **Fixed (docs).** Install on your computer: on a computer with no supported package manager (most Macs) the first start asks no Node.js question and prints "Please install it manually ... then run this launcher again"; the guide now shows those lines and says to ignore them. A later start may ask the Node.js question again. The port-in-use messages are the ones 5.60.0 prints. The guide also covers the macOS prompt for access to the Downloads folder, and names where the saved key and token can be deleted.
- **Fixed (docs).** Install on a server and Verifying releases run `apt-get update` before `apt-get install`; the verifier command uses the install's own Python; the server guide says that saving the connection asks for a second factor.
- **Fixed (docs).** Install on a server: when the login gate is not running, the check of `/login` answers 502, not 500 (a 500 is what the site's front page shows). The settings file is opened with `EDITOR=nano sudoedit`, with the keys to save and close.
- **Fixed (docs).** The glossary entry for Folder Builder now says it can also create an Okta group, and that everything else in the tool only reads.
- **Fixed (docs).** Install on your computer named the sync setting "Enable daily refresh". The app calls it **Enable scheduled refresh**, and the guide now says so.
- **Fixed (docs, safety).** Verifying releases showed the signature check of `get-ocw.sh` and the command that runs it in one block, so pasting the whole block ran the installer even when the check failed. They are now two blocks: the check (which opens the script for reading only if the signature is good), and a separate run step.
- **Fixed (docs).** The Windows command that unpacks the download failed when two release files were in the Downloads folder or the target folder already existed. It now names the one file to unpack, and stops with a plain message, changing nothing, if that file is missing or the folder already exists.
- **Removed.** Nothing.
- **Security and privacy.** A user keeps id, status, login, e-mail and first and last name only. A device keeps no serial number, UDID, IMEI or MEID. Reading the page needs both the archive-viewing and live-read permissions (it names users, groups and devices, like the Okta Admins report), and reading Okta needs live-read and sync-now, as the other captures do. Every read is audited: the page, each Links lookup (the kind and id looked up), each policy opened and each search (the kind and the number of results, never the text typed). The groups' members and the users assigned to apps and devices are stored with login, e-mail address and name, so the data table in `docs/features.md` lists them; the archive holds them as evidence and retention does not prune them. Size: a changed capture of a very large org can be tens of megabytes; turn the capture off if that is not wanted.
- **Known limitations.** (1) The links are the configuration as Okta states it, not a simulation of Okta's policy evaluation: a rule shown for a user means its people condition names the user or one of the user's groups; network zones, device state, risk and time are not evaluated, and for a device assurance policy only the platform is matched (not OS version or encryption). Network zones are shown by id. (2) Every group is listed, but members are read for up to 1,000 named groups and then 500 more, with up to 5,000 members each (Okta's Everyone group is never read; every user is a member); the others show "not read". The page says how many apps (over 5,000), referenced groups (over 1,000) or named users (over 1,000) were not read. A group with more members, or an app with more than 1,200 assignments read, is marked partial, and a rule's people match is then "unknown" instead of a false "no". (3) Up to 1,000 direct assignments per app (the first 100 with names) and 20,000 devices are kept. Okta cannot filter an app's users by how they were assigned, so on an app with more than 1,200 assignments, direct ones past the first 1,200 are not seen (marked partial). (4) The report shows each part's own capture time; a change made in Okta appears at the next daily capture or when **Read Okta now** is pressed. (5) The minimum built-in Okta role for the token is not documented by the project: the read scopes the endpoints list are `okta.policies.read`, `okta.apps.read`, `okta.groups.read`, `okta.users.read`, `okta.devices.read` and `okta.deviceAssurance.read`. (6) Size and time, measured on a synthetic org of 100,000 users (800 apps, 3,000 groups, up to 1,500 of them with members read, the largest with 5,000 members, 20,000 devices) against the lab archive of more than 3 GB: one full read is about 9,100 Okta calls, takes about 36 seconds with no network delay (add the time of 9,100 calls: at 100 ms each about 15 more minutes; a slower or rate-limited org can use up the step's 20 minutes, which then stops cleanly and tries again the next day), a changed capture stores about 43 MB (a new copy is stored on a day when anything changed, so a large org whose memberships change daily adds about 16 GB a year, never pruned, and a day without changes adds nothing; to stop it, untick Okta apps & policies capture in the environment's sync settings), the page's model takes about 245 MB of server memory and the page body is about 3.4 MB. An unchanged read costs the same calls and stores nothing.

5.60.0 — **Upgrades keep the archive safe and tell you what they did: the fault that damaged the archive in 5.59.0 and 5.59.1 is fixed, every upgrade checks the archive after the old version stops, and every upgrade writes a plain report.**
**If you ran 5.59.0 or 5.59.1, check your archive.** Those two versions can damage it. (1) **The server runs 5.59.0 or 5.59.1 now:** do not restart it and do not upgrade from the Updates page. Stop the service, copy the archive, check the copy and upgrade to 5.60.0 with the service stopped, never starting 5.59.0 or 5.59.1 again: follow [Upgrading from 5.59.0 or 5.59.1](docs/upgrading.md#upgrading-from-5590-or-5591) step by step. (2) **The server has already moved to another version and runs:** open System health, Archive database, and press Check now, or run the integrity command in [Restore a backup by hand](docs/troubleshooting.md#restore-a-backup-by-hand) (step 5) with the service stopped. (3) **The server will not start**, or fails later, and the journal says "file is not a database" or "database disk image is malformed": the archive is damaged. Stop the service, never start 5.59.0 or 5.59.1 on it again, and restore the newest good copy ([Restore a backup by hand](docs/troubleshooting.md#restore-a-backup-by-hand)). A server that never ran them (5.58.2 and earlier) was never affected. There is no database change.
- **Fixed (data safety, 5.59.0 and 5.59.1).** What went wrong: every minute the server's self-check opened the archive file directly and closed it again. On Linux and macOS, closing a file silently releases the locks SQLite holds on it, so the server was still running but no longer held its lock. The next program to open the archive, the upgrade's own safety copy, then tidied away the archive's write-ahead file while the server still used it. When the server was stopped a moment later, it wrote wrong pages into the archive, and the next start refused with "file is not a database". It happens only when something else opens the archive while the server runs (an upgrade, a backup tool, a command-line session) and the server is then stopped. **Who is affected:** servers that ran 5.59.0 or 5.59.1 and were then upgraded or restarted; a server that was only left running may be intact but is at risk until it is replaced. A damaged archive is not repaired by this release. The self-check now reads the archive through SQLite, which keeps the lock.
- **Added (release checks).** A guard test fails if any part of the server opens the archive, or its two side files, other than through the database engine. A new release gate (`tools/archive_gate.py`) runs the release's server on a made-up archive of more than 3 GB (`tools/lab_archive.py` builds it; no real data) through repeated load, stop and restart cycles, including the upgrade's snapshot and safety copy, and fails on any damage, any lost row or a released lock.
- **Added (the upgrade report).** Every upgrade now writes a report of what it did, step by step with times, and what it checked. It is written as each step happens, so it exists even if the updater is stopped part way. Read it on the Updates page (Run details, Download report), on the Activity timeline (a line for each upgrade, linking to it), on the server with `sudo ocw-updater status --report` (it works with the web application stopped), or as the first file of the support bundle. Its RESULT block always has four lines (Code, Service, Archive, Next), and each rests on a named check; where nothing was checked it says "not checked" rather than guess. A failed run quotes the application's own start-up error. Everything in it is redacted. It is the same text on every screen. The maintenance page and the alerts use the same wording.
- **Added (archive check and automatic restore).** The updater now stops the old version, then checks the archive while nothing has it open, before it starts anything. If the archive is damaged it never starts a version on it. When it can show that the backup it took in this run passed its integrity check and that nothing was written after it (syncs paused, no job running, no write logged, audit chain heads equal), it puts that backup back, checks it, starts the **previous** version on it and ends the run as failed, so you stay on the old version; the damaged file is kept aside. When it cannot show that, it leaves the service stopped, says an operator is needed and lists what is missing. The same check runs when the updater rolls back.
- **Fixed (found in production).** After a failed upgrade that needed an operator, the maintenance page stayed up in front of an application that had been restored by hand, for about two hours, and the public address only showed the sign-in redirect, so nobody saw it. `ocw-updater clear-failure` now removes the page when the application answers `/healthz` (and says so, or says why it left it); `ocw-updater status` shows `Maintenance page: ON (since ...)` and marks it a problem when the application is healthy and no upgrade is running; System health has a critical **Maintenance page** item (and an alert) for the same condition; the manual restore steps end with it.
- **Fixed (found in production).** Closing a failed upgrade no longer rewrites what happened. `ocw-updater clear-failure` (and Clear failure on the Updates page) used to change a run that needed an operator into a plain "failed" run, and the banner every signed-in user sees for 48 hours then said "could not start and nothing was changed", which was untrue, with no way to dismiss it. Now the run keeps its real result and gains "closed by an operator at <time>" (audited); a closed run shows no banner to other users, and administrators see one line on the Updates page. The banner only says nothing was changed when the run's record shows the switch never began, and it says when the archive was restored from the backup. The clear-failure dialog says what it does (clears the record that blocks a retry and closes the run) and nothing it cannot check; when there is nothing to clear the command says what the state is.
- **Fixed (found by the start-up timing runs).** The time the updater allows the new version to start and answer was fixed at 60 s plus the release's own estimate; on a 3.5 GB archive a cold start that also runs the one-time event scan took 85 to 121 s, so a slower disk could have failed the health check and rolled back a good upgrade. The allowance now grows with the archive (about 40 s per GB, and about 30 s per GB more while the one-time scan has still to run, which the updater reads from the archive before it starts the application), and the report states what was allowed. The write pause during an upgrade also grows with the archive (ten minutes, or five minutes plus five per GB) and is renewed while the backup or the copy back makes progress, so it cannot run out in the middle of a long step; a pause that ran out before the stop counts as no proof for an automatic restore. The application's service unit has no start timeout that could cut a slow start short.
- **Changed (found by replaying the failure on a real install with a 3 GB archive).** (1) The maintenance page and the Updates page now say what the updater is doing inside the long steps: the backup is made in steps and the backup and the copy back report how far they are, so both show "Backup: copying 62 % · about 20 s left" from the rate measured so far (no time is shown before a rate exists, and no fixed estimate such as "about a minute" is shown any more). The percent covers the copy only; while the copy is then checked, which has no measurable end, the line reads "Backup: checking the copy · elapsed 0:14" and is rewritten at least every two seconds, so it never stands at "100 %" while work continues. Putting a backup back shows the same two stages. Each finished step shows on the page at once, and the Updates page asks every second while an upgrade runs, so even the quick steps (switch, restart, health checks) are seen in order with their real times. (2) Putting a backup back no longer repeats a full integrity check of a file that was already checked when the backup was made: the backup records its checksum, the copy must match it and then passes the seconds-long check before the start. A backup without a recorded checksum (made by an older updater) still gets the full check. The backup step also skips its second full check when the root-only copy is byte-for-byte the file that was just checked. (3) The report no longer ends with a step that "did not finish" on a run that ended well, and its FOR SUPPORT block lists only what is known (signature and key, release checksum, updater version, schema version before) instead of placeholders. (4) A run's result is shown only once its report and support bundle exist, so `ocw-updater` no longer says "support bundle: not created" for a bundle that is a second away; one bundle is made per run, report first, and `ocw-updater bundle` for that run points at it. (5) The full check after the start has a time limit that grows with the archive (about ten minutes per GB, never under two hours) and the report says how long it took. (6) **The evidence that nothing was written fails closed.** The updater now reads every application log file that overlaps the window from the start of the backup to the stop, including rotated and compressed ones (a write that landed in a rotated file used to be missed in a lab replay), requires them to cover the whole window without a gap, and also requires the application's own last-write record (`last-write.json`, kept by the server from this version) to name a time before the backup started. Any doubt means no automatic restore and an operator is asked. The report names what was read. (7) The restore is quicker and reads the backup fewer times: one copy in the kernel, the recorded checksum, and the seconds-long check, instead of two copies and a full integrity check. Measured on a 3.2 GB archive without other load: 53 s before, 35 s after (cold cache); 1.4 GB: 21 s before, 14 s after. With other work on the same disk, or with the file out of the system's cache, it takes longer: about one to ten minutes was seen. (8) The restore line says how "nothing archived after the backup was lost" was shown: the pause file and the application log.
- **Changed.** The maintenance page now appears when the backup starts, not when the version switches, so nothing can write to the archive while the copy is made. Allow about 2 extra minutes of downtime for every 1.5 GB of archive. The page no longer says that data has not changed. It makes no claim about data at all; the report holds it. The application's start-up error message no longer says "Nothing has been changed" when the archive is the cause, and says what to do instead.
- **Changed (restore, found in the acceptance lab).** A restore now treats the archive and its two side files (the write-ahead log and its index) as one set. Both the automatic restore and `sudo ocw-updater restore --confirm RESTORE` already moved them aside with the old file; they now also check that neither name is left before the backup goes in, move a link with one of those names instead of leaving it, and stop without replacing anything when a side file is back at once (another program still has the archive open). In that case the archive that was in place is put back with its own side files, the services are started again and `ocw-updater status` says what to do; the automatic restore stops for an operator instead. The pre-upgrade backup is refused if part of it would live in a write-ahead log beside the copy, so the one file that is kept and checksummed is always complete. The manual steps in [Restore a backup by hand](docs/troubleshooting.md#restore-a-backup-by-hand) now name the three files, say why and add a check that none is left. Background: in the lab an archive read "database disk image is malformed" after an operator restore. The restored file was sound; the version that was started on it was the lab's copy of the withdrawn 5.59 self-check, which gives up the server's lock, and the restore's own health check then removed the write-ahead log under the running server (the 5.59.0 fault again). A server running 5.58.2 or 5.60.0 keeps its lock and is not affected.
- **Changed (found in review, before release).** (1) An operator's own actions write their own report: `sudo ocw-updater restore --confirm RESTORE` writes a **Restore report** that names the backup, when it was taken, that anything archived after that time is not in it, and where the replaced file is kept; `sudo ocw-updater rollback` writes a **Rollback report** that ends "Completed. The previous version is running." (2) A restore that is interrupted (a power cut) no longer reports "Nothing was switched" or "Not touched": its report says what is not known and what to check, and "Nothing was switched" is now said only when the run's record shows that nothing was stopped, moved or switched. (3) A run that is refused before the switch (for example, not enough disk space) says why in its report. (4) The report and `ocw-updater status` name the installed updater's release; the install marker is shown apart from it. (5) When an operator is needed, the next step names commands that work on the server (`sudo ocw-updater status --report`, `sudo ocw-updater bundle`, `sudo ocw-updater restore --confirm RESTORE`), never a page of an application that may be stopped. (6) The downtime shown before you approve an upgrade, on the Updates page and on the command line, now includes the backup, estimated from the archive's size (about 2 minutes for every 1.5 GB); it is an estimate, and a slow disk takes longer. (7) The updater decides that "the application says the archive is damaged" only from the application's own crash record of the same run, in its own fixed sentence. A line from the system journal is read only from the time of this run's stop and is never treated as proof, so an old error line can no longer turn an ordinary rollback into a stopped service or a restore. (8) The updater refuses to roll back to, or restore onto, 5.59.0 and 5.59.1, and the Updates page does not offer it. (9) The release allows ten minutes for its first start, so that an older updater, which cannot scale the time by the archive's size, does not roll back a slow first start on a large archive. (10) Creating a missing archive file can no longer open a file that exists (the last place the server opened the archive outside the database engine), and the guard test covers it. (11) No value in a report can add a line of its own or send control characters to a terminal: line breaks and control characters in quoted text are replaced by spaces, also for runs recorded before this release. (12) The command's own help text lists `status --report`; it reaches an installed server at the next `install.sh --refresh-updater`.
- **Security and privacy.** The report and its quotes pass the one redactor at write time, are size-capped, are written by root without following links and are readable only by administrators and root. Nothing is sent anywhere.
- **Fixed (found by the final lab runs).** (1) `ocw-updater status` shows since when the maintenance page has been up ("Maintenance page: ON (since ...)"). The time used to move each time the updater rewrote the page during a run; the updater now records when the page went up and shows that. (2) A report no longer names a command the updater refuses. When an upgrade from 5.59.0 or 5.59.1 ended with the archive damaged and not restored, the report's next step named `sudo ocw-updater restore --confirm RESTORE`, which the updater refuses while one of those versions is selected. It now points to "Restore a backup by hand" in the troubleshooting guide and lists the steps. A test runs every command a next step names on such a server. (3) The guides no longer name a command the installed updater does not have: a failed upgrade from 5.59.0 or 5.59.1 is still under the old updater, where `sudo ocw-updater status --report` answers "unrecognized arguments". That path now names `sudo ocw-updater status` and the steps to do by hand, and the guides say that `status --report` exists in the updater of 5.60.0 and newer. (4) The report of a restore an operator asked for now times the copy of the backup (it showed 0.1 s for a copy of half a minute), gives the backup the same time as the report of the upgrade that made it, and says "The application was already stopped" instead of claiming a stop when nothing was running. (5) The Updates page stays on screen through an upgrade. Its unlock check is answered by the maintenance page while the application is away, and after a few such answers the page was replaced by "Could not check whether Settings is unlocked", which hid the live steps for most of the upgrade. The check now keeps its last known state while the application does not answer (the maintenance page, a 502, 503 or 504, or no answer), repeats every 5 seconds and follows the server again when it answers; a refusal (401 or 403) still locks. (6) Wording: the preflight step shows the free space or leaves it out (never "?"); the banner during an upgrade says which phase it is in instead of "will restart within the next minute" during a long backup; and a finished upgrade that changed no schema says "No database change" instead of listing every migration the release knows.
- **Known limitations.** (1) **The upgrade that installs 5.60.0 is carried out by the updater you already have**, which has none of the three protections above (no archive check after the stop, no automatic restore, no maintenance page from the backup start) and writes the older, shorter record. The 5.60.0 updater takes over when that run completes, so the first upgrade with every protection is the next one, and **the Updates page shows the new step-by-step progress from the upgrade after this one** (this upgrade looks in the browser as upgrades did before). Installing the 5.60.0 updater first with `install.sh --refresh-updater` is untested with an older application and not supported for this upgrade. If you run 5.59.0 or 5.59.1, do not restart it: follow [Upgrading from 5.59.0 or 5.59.1](docs/upgrading.md#upgrading-from-5590-or-5591) first. (2) An archive already damaged by 5.59.0 or 5.59.1 is not repaired; restore the safety copy taken before the upgrade. Events stored in the last moments before that copy may be missing and are fetched again by the next sync where the vendor still holds them (Okta keeps 90 days). (3) The check before the start covers the header, the schema and the root pages; damage deeper in the file is found by the full check that runs after the start, which can take minutes on a very large archive, has a time limit (if it cannot finish, the report says so) and raises a critical alert and a System health item when it finds damage. (4) A visual step view for upgrades is not part of this release; the Activity timeline has one line for each upgrade, and says when the backup was put back. (5) When the archive passes the check before the start and the new version itself then reports it damaged as it starts, the updater does not put the backup back automatically: the new version's own start is logged as a write after the backup, so the proof that nothing was written cannot be made. It fails safe: the service is stopped, nothing more is started on the archive, and the report's next step tells an operator how to restore. An automatic restore for this case is planned for 5.60.1.

5.59.1 — **Pages that fail to draw say so instead of going blank, and the post-upgrade check no longer mistakes start-up warm-up for a leak.**
A fix-only release. Nothing needs to be run first and there is no database change; the upgrade works in the app as usual and rolling back to 5.59.0 is safe.
- **Fixed.** A Monitor page (Logs, Activity or System health) that failed while it was drawing took the whole app with it and left a blank screen. Each of the three pages now has its own safety net: if one cannot be drawn it shows a plain message ("The Logs page could not be shown"), a Reference to quote, and a Download diagnostics button, the rest of the app keeps working, and the error is also written to the browser's console. The card has an "Open Logs without filters" link ("Open Activity without filters"; on System health, "Go to the Overview") and a Reload button, because the failure often comes from one particular filter or reference. The message also clears when you open another page.
- **Fixed.** The Logs and Activity pages are stricter about what a log line may contain. A component, level or kind that is not in the page's own list, a message that is not plain text, or a duration that is not a number is now shown as it is (or as a dash) and can no longer stop the page from drawing. Two things that could not be shown in the old page, a component with the same name as a built-in JavaScript property and a message stored as structured data, are covered by new tests that draw the page from lines shaped like a real server's.
- **Fixed.** The settle check after an upgrade reported "failed" on a server that was only warming up (memory settling from 83 MB to about 107 MB in its first half hour, open files steady). It now ignores the first 10 minutes after the server starts, needs at least 15 minutes of settled readings before it judges, measures memory growth from the level the server settled at rather than from its start, and counts growth only when the latest 10 minutes are still climbing at least three quarters as fast as the whole settled span (a real leak does not slow down; a curve that is levelling off is warm-up). The check no longer depends on a narrow margin below the limit. A server that really leaks still fails the check.
- **Fixed.** A crash anywhere in the page frame (top bar, notification bell, status bar, upgrade notice, side menu) no longer leaves a blank page. The bell, the status bar, the notices and each top bar control now have their own small safety nets: if one cannot be drawn it is hidden and the rest of the page keeps working. A crash that none of them catches shows a plain full-page message ("This page could not be shown") with a Reference and a Reload button; no error text is shown, and the error and its location are written to the browser's console.
- **Changed.** When the settle check does fail, it now says why with the numbers: the log line, the Activity entry and the updater item on System health read, for example, "open files rose from 29 to 46" or "memory rose from 98 MB to 143 MB". The log line's `reason` field now also appears on `selfcheck.settle` lines.
- **Fixed (operators).** `ocw_activate.py cli service-settings` (run by `install.sh --refresh-updater`) reported "none in this release" and succeeded when the release folder was not installed, for example when the refresh was run before the upgrade or from a newer tarball than the installed release. It now stops with a message that names the missing release and what to run, and it rejects a `--version` that is not a plain `MAJOR.MINOR.PATCH`.
- **Known limitation.** The Reference on the error card is made in the browser and is written to its console only; it is not yet recorded on the server, so support also needs the browser console message. "Load older lines" on the Logs page does not yet fetch older lines (found in review; tracked).
- **Known limitation.** A server whose 5.59.0 settle check already recorded "failed" keeps that result until the next version's check replaces it. The updater units and the install marker are unchanged, so the upgrade stays in the app.

5.59.0 — **See what the server is doing: System health, a Logs page, alerts by e-mail or chat webhook, and errors that explain themselves.**
A minor release. Nothing needs to be run first and there is no database change; rolling back to 5.58.2 is safe (the older version ignores the new files). The server now keeps its own log in a file in the data folder, and the service's open-file limit can be raised (run `install.sh --refresh-updater` once; System health says when). After upgrading, administrators see a short "what changed" card and the server checks itself for 30 minutes. Alerts are off until you set a destination. What is planned for 5.60.0 is listed under Known limitations.
- **Added.** **System health.** One page for administrators (in the Admin group of the menu) that shows the server's process, the archive database, disk, background jobs, the Okta and OPA connections, the updater, the clock, the Python and SQLite versions, alert channels and the last restart. Every item says OK, Warning, Critical, Unknown or Off (a word and an icon, never colour alone), the reading in plain numbers, when it was last checked and, when it is not OK, what to do. The page is built from the server's memory, needs no Settings unlock, and still answers when the archive cannot be opened. "Copy summary" puts a plain-text version (no names) on the clipboard for a ticket, and "Check now" runs the checks on request. The Overview shows a one-line summary for administrators.
- **Added.** **Warnings before a limit is reached.** Open files, archive connections, memory, disk and database size are sampled every minute into a 24-hour record held in memory. When a figure keeps rising toward its limit the item says so ("at this rate the limit is reached in about 3 hours") and shows a small 24-hour trend, so a slow leak shows up in the first hour and not after nine. The server keeps 16 spare open files at start, released the first time it runs out, so it can still show its error page, send an alert and build the diagnostics file at that moment.
- **Added.** **Self-checks.** A start-up check (Python and SQLite versions, the data folder, the log file, the archive and its schema, free disk, the open-file limit, the clock) before the port opens, every-minute and every-15-minute checks, and a daily archive integrity check at 03:30 server time that stops by itself after 120 seconds. A failed start-up check does not stop the server; it starts and says why. `/healthz` on the loopback address adds a `self_checks` word.
- **Added.** **Logs.** The server's own log, inside the app (Monitor group, administrators). Filter by level, part of the server, time range, reference, route, event, environment or kind of error; search the message text; paste a reference (`3f9a-1c2b-77d0` or `3f9a1c2b77d0`) to see the request and everything it caused. Rows open to show every field, and "Copy line" copies the JSON. A Live switch checks for new lines every 2 seconds while the tab is open and stops by itself after 15 minutes. "Download" gives a redacted `.jsonl.gz` of the filtered lines or of everything (at most 50 MB, one every 30 seconds, with a tick box to keep environment names). Viewing is recorded in the Audit Log once an hour per administrator and every download is recorded with its size and SHA-256.
- **Added.** **A structured log file.** The application log is now one JSON line per event in `logs/app.jsonl` in the data folder (mode 0600 in a folder 0700), with a fixed list of fields, event codes and parts. Each request is one line with its route template (never the address or its query), method, status, time and reference. Jobs write a start and a finish line. A background writer keeps logging from ever slowing a request; if its queue fills, lines are dropped and counted (shown on System health). The same line is mirrored to the journal for warnings and above and for start, stop and job lines; routine requests go to the file only. The file rotates at 10 MB into compressed files and keeps 100 MB or 30 days, whichever limit is reached first; below 1 GB free disk it stops writing Info lines and keeps warnings and errors. A repeated error is collapsed after five lines into one line a minute with a count. The sign-in gate writes `logs/gate.jsonl` the same way.
- **Added.** **Settings > Logging.** Rotate size, total size, days kept, level (Debug switches itself back to Info after 1 hour) and "all requests" or "failed and slow only". Behind the Settings unlock, MFA-approved on a server, and written to the Audit Log.
- **Added.** **Alerts.** Settings > Alerting sends a message to a chat webhook (generic JSON, Slack-compatible or a Teams workflow) or by e-mail (SMTP with STARTTLS or TLS, up to 5 recipients) when a System health item is Critical or stays Warning for 15 minutes, the archive is unavailable, the server restarted after an unexpected stop, scheduled refreshes failed twice in a row, an upgrade failed or rolled back, or the settle check did not pass. One message when a condition opens, reminders while it stays open (Critical hourly, Warning every 6 hours), one when it has been clear for 10 minutes. At most 20 messages an hour and 100 a day; quiet hours hold Warning and Info as one summary (Critical ignores them unless you change that). Each channel has a "Send a test" button. Messages hold the severity, a sentence, what to do, when it opened, a reference and an optional link to System health; never names, e-mail addresses, environment names, tokens or log lines. Off until a destination is saved; the webhook address and the mail password are write-only and kept in the credential store. Delivery runs from a small durable outbox with three tries and never touches the archive.
- **Added.** **After an upgrade.** Administrators see what changed (the changelog entries between the old and the new version, read from the file that shipped with the release; nothing is fetched). For 30 minutes the server compares itself with how the old version behaved (open files, errors, connections, memory, failed jobs) at 1, 5, 15 and 30 minutes and says on System health, and by alert, if the new version is not healthy and how to roll back.
- **Added.** **Why the server last restarted.** System health says whether the last stop was an upgrade, a clean stop, a restart or an unexpected stop, and for an unexpected stop what the last readings were. A crash file (`logs/crash.log`, 1 MB, last 5) keeps the last exception and thread stacks.
- **Added.** **A status line for everyone.** `GET /api/status` (any signed-in person) says ok, degraded or maintenance and which parts are affected, with no numbers or detail.
- **Added.** **Activity.** A plain-sentence timeline of what the server did and when (Monitor group, administrators): starts and stops and why, refreshes, syncs, scans, imports, heat-map history, pruning, evidence package builds, integrity checks, upgrades and rollbacks, System health changes, alerts and settings changes, newest first, with filters by kind, environment, outcome and time. A line with Audit Log entries links to them and back, by the same reference. It is not evidence; the Audit Log is the record. It is a file in the data folder (`logs/activity.jsonl`, 400 days or 20 MB by default, set in Settings > Logging), so it does not need the archive.
- **Added.** **Okta and OPA failures say why.** Every call that gives up writes one line with the service, the kind of call (`users.roles`, never an id or a host), the HTTP status, the number of tries and a category (credentials rejected, not permitted, rate limited, service error, cannot connect, certificate, unreadable answer) with one plain sentence, for example "Okta rejected the credentials ... Replace it in Settings > Environments." Each retry carries the same fields, and when a service that was failing answers again one line says how many calls it hurt and for how long. A job that failed because of a vendor carries the status and category on its finish line, and the red bar names a vendor that is failing now. OPA's 401 for an expired token is not called a rejection until the one retry with a fresh token has also failed.
- **Added.** **The real reason the archive would not open.** "Unable to open database file" is now named: the file or folder is missing, another account owns the file (with its mode), the folder cannot be written, the volume is read-only, the server is out of open files, the disk is full, the file is damaged, or another process holds the write lock past the server's 30-second wait (a warning, with the job or request that waited). It shows in the log's new `cause` field, in the red bar with what to do, in the error list and in the diagnostics file.
- **Added.** **The error list sees what the log sees.** Background jobs that failed, audit entries that could not be written (a full disk), vendor failures and archive faults are listed beside unexpected request errors, by kind and class only, with the reference of the latest one so the bell can open the Logs at it. Its warning flag now sets whenever a condition is active (it never did), the open-files figure is a warning over half the limit and critical over 80% even when nothing has failed yet, and a nearly full disk (under 5% or 1 GB) is critical on the bar before any write fails. If the open-file limit of the running server changes, one warning says from what to what.
- **Added.** **A stop leaves a record.** The next start says the previous run stopped unexpectedly, how long it ran, and names each job it interrupted ("Scheduled refresh was running when the server stopped, so it did not finish."), on the log and the Activity timeline.
- **Added.** **Diagnostics when the server will not start.** A start-up failure prints one plain message (what is wrong, that nothing was changed, what to do) and the exact command (with this server's own folders) for `server/diagnostics_offline.py`, which builds the redacted diagnostics file with the server stopped; the data folder defaults to the one in the service's settings file. It reads only the data folder's own small files, opened without following links and only when the data folder's owner owns them, and checks the archive read-only (present, sizes, mode, owner, folder, disk, quick check, and which known cause it looks like), without changing or copying it. The in-app file gains the run history, the System health items and the vendor state. Environment and team names, and the secrets of the service's settings file, are removed from it.
- **Added.** **Site address for alert links.** Settings > Alerting has a field for the address people use to open the server, so a message can link to System health (https only, no sign-in details). `GET /api/status` adds, only while a part is degraded, `disk_free` ("1.2 GB") and `as_of` (the time of the last good Okta or OPA answer), and the alert settings answer and request are typed.
- **Changed.** **Errors explain themselves.** Every API error carries `code`, `temporary`, `what_to_do` and a reference (also in the `X-OCW-Reference` header), in addition to the `error` text older code reads. A failure on a page address now shows a branded page (no script, no outside files, light or dark) with what happened, whether it is temporary, what to do and a reference, instead of a bare "404" or "Internal server error"; an expected full disk, an archive that will not open or out-of-open-files now answers 503 with `Retry-After: 30` (they were 500). After 3 failed archive opens in 10 seconds the server answers 503 at once for 10 seconds, which ends an error storm. The pages that need no archive are served from memory.
- **Changed.** **When part of the app is failing, the app says so.** A bar under the top bar on every page names what is affected and, for an administrator, links to System health; pages that do not need the failing part keep working. It is also the 5.58.2 red banner: while the server reports a critical condition an administrator sees the one red bar with the Download diagnostics button, never two bars; the condition ends as soon as the server is healthy again (it used to stay for an hour) and after 5 minutes at the most. In-app error notices show the reference, with "View in Logs" for administrators.
- **Fixed (operators).** The service's settings (the open-file limit and unbuffered logs) can now follow the release. Before, an upgraded server kept the old settings because nothing rewrote the installed service; 5.58.2's startup warning caught it. The settings live in one managed drop-in (`50-ocw-managed.conf`) next to the installed unit (either unit name), written from the release's own service file. **`install.sh` writes it** (a fresh install and `--refresh-updater`); `--uninstall` removes it. During an upgrade the updater tries to keep it current too and puts the previous drop-in back if the upgrade rolls back automatically; where its sandbox keeps the folder read-only (every server on 5.58.2's updater), it records "not applied: run `sudo ./install.sh --refresh-updater` once to apply the service settings" in the run record and one line of the upgrade log, and the upgrade finishes normally. A hand-made `50-ocw-5582.conf` holding only these two settings is removed when the managed one is written. System health has a Service settings item: OK when the running service's open-file limit matches the release (including a hand-made drop-in with the right values), Warning with that one command when it is lower. `ocw-updater status` shows the running service's open-file limit. Your own drop-ins are never touched.
- **Upgrade note.** The upgrade works as usual: this release changes no updater unit, so a 5.58.2 server upgrades in the app with no extra step. To have the updater keep the service settings (open-file limit 8192, unbuffered logs), run `sudo ./install.sh --refresh-updater` from the unpacked release (or `sudo bash get-ocw.sh --refresh-updater --version 5.59.0`) once, at a convenient time; System health tells you if it is needed. The updater will be allowed to keep the settings current automatically from a later release that refreshes its units.
- **Fixed (operators).** System health: the Open files item no longer flips between Warning and Critical every minute or two during a steady leak. It turns Critical when the limit is under 4 hours away (the same rule as the growth warning, which used 2 hours in one place and 4 in another) and leaves Critical only when it is more than 5 hours away; Warning has the same margin. A one-off jump in open files (not a leak) is Warning, not Critical: a projection makes the item Critical only while the figure has been climbing through the last 10 minutes (a real leak still does). Share-of-limit thresholds clear 10% inside the threshold. After an upgrade completes, the updater line no longer says "upgrade in progress" for up to 15 minutes: it is checked every minute while a run is going and clears within a minute of the finished record.
- **Changed (operators).** The service's open-file limit is 8,192 (`LimitNOFILE`, set by 5.58.2). Log lines gain fields, the level `SUCCESS` is now `INFO` with `outcome: "ok"` and timestamps carry real milliseconds (they ended in a fake `.000`); anything that parses the journal should read the new fields. The log is no longer only in the journal: read `logs/app.jsonl` or the Logs page. Disk use at the defaults is under 150 MB.
- **Changed (API, additive).** New: `GET /api/health/system`, `POST /api/health/check_now`, `GET /api/status`, `GET /api/logs`, `GET /api/logs/download`, `GET` and `POST /api/logs/settings`, `GET` and `POST /api/alerts/settings`, `POST /api/alerts/test`, `GET /api/upgrade/whats_new`. Administrators only, except `/api/status`; the settings routes need the Settings unlock, the others do not. `GET /api/server_health` stays for now.
- **Fixed.** Log timestamps no longer end in a fake `.000`.
- **Fixed.** The early warning no longer cries wolf. Nothing is judged in the first 10 minutes after a start (memory growing at every start was reported as a leak), memory must keep rising for 15 minutes by at least 100 MB, and a rising open-file count warns only when the limit would be reached within 24 hours or use is over 80% ("stops answering in 78 hours" is not a warning). The scheduler's own warning at every poll above half the limit is replaced by the System health item, so there is one warning per change, not one per poll.
- **Fixed.** A credential-store failure answers with its own code and wording (it was reported as the archive being unreachable), and the other 4xx answers have their own branded page wording.
- **Fixed.** The upgrade check after the first upgrade to this version: 5.58.2 kept no run marker, so the 30-minute check, the "Last restart" line and the "what changed" card now use the updater's own record of the upgrade instead (the check then judges against fixed limits). The updater writes its "completed" line only after the new server has started, so the server reads the updater's in-progress record when it starts and, failing that, looks again every minute for the first hour; a plain restart or a fresh install gets no check.
- **Fixed.** A storm of unexpected errors (20 or more, from at least two different routes, within 5 minutes) now puts the bar on every page for administrators, with a link to the error lines in Logs; `GET /api/status` gains an `errors` part for it. A single error, or errors on one route only, never raise it, resource errors (full disk, no open files) have their own condition and do not count, and the bar clears 5 minutes after the errors stop.
- **Fixed.** Two sign-in gates no longer share one log file (a second gate writes `gate-<port>.jsonl`), and the gate's own start line no longer carries the tenant's address. Background jobs that are scheduled but have not run since the start show on System health (late after two intervals), not nowhere.
- **Fixed.** Wording and accessibility: times in the "Last restart" line carry their zone and a stop's length is stated ("3 s", "about 2 hours"); a status change reads "Disk is now Warning"; a rolled-back upgrade no longer claims a cause; "Logs are kept for N days" uses the real setting; the error pages' focus ring has enough contrast; the bar's two announcement regions are always in the page so screen readers announce them; the Live switch has a clear name; the log download saves from the answer and says how many lines it holds or why it could not be made.
- **Added.** System health: a Download diagnostics button, and a "Needs attention" list above the sections (worst first, with what to do and a link to the lines); sections that are all fine start collapsed. Activity: a reference box and an environment list. Alerting: Remove for the webhook and for the e-mail channel. Error pages: administrators get a link that opens Logs at the reference. After an upgrade administrators see the "what changed" card on the Overview.
- **Security and privacy.** The log is designed to hold no secret and no personal data: no passwords, tokens, keys, webhook addresses or mail passwords; no request bodies, query strings, cookies or headers; no e-mail addresses, names, logins, Okta subject ids, client addresses or user agents (a person who triggered something appears only as an 8-character keyed hash that cannot be turned back without the Audit Log and a key kept on the server); no Okta or OPA host names, team names or key ids; no archived event or report row. Fixed field names and sentences keep these out by construction, free-text fields are scrubbed by the same redactor the support bundle uses (now one shared module), and a download is scrubbed again, replacing environment names with placeholders unless the administrator keeps them. Administrators can read System health, the logs and the diagnostics file without the Settings unlock, because the unlock is kept in the archive that may be what is broken; changing log or alert settings and sending a test needs it. Webhooks go through an outbound guard: HTTPS only, no redirects followed, the address resolved once and pinned, loopback and link-local addresses (including cloud metadata addresses) refused, at most 28 KB a message, and the response body is never shown or logged. Private network addresses are allowed, because self-hosted chat tools live there. Nothing is sent to the maker. The secrets this server holds (the OPA key secrets, Okta tokens, the webhook address and the mail password) are removed by value, from the moment they are read (the log knows a secret before the code that read it can log it), wherever an error message echoes them, as are secrets written in the shapes of a web address query (`sig=`, `key_id=`, `token=`, `code=`), a header dump, `client_secret: value` and a bearer token of any length; alert messages pass through the same redactor before they leave the server. Changing the mail server, port, security or user name removes the stored mail password (type it again), so it can never be sent to a server someone else typed in; mail to this machine is allowed only on ports 25, 465 and 587; every webhook and mail delivery has an absolute time limit (15 s and 30 s) that includes the closing QUIT of a mail exchange, so a destination that answers one byte at a time cannot stop other alerts.
- **Fixed.** **An archive file the server can no longer read now shows.** If the archive file is made unreadable while the server runs (owned by another account, mode 0000, for example after a restore run with `sudo`), the connections already open keep working and nothing used to show, although the next start would fail. System health now opens and reads the file as the service account every minute: it goes Critical within a minute with the cause named ("owned by another account, mode 0000"), puts the archive bar and the bell on, writes an error line, and says how to fix it. It clears when the file is usable again.
- **Added.** **"Archive locked by another process".** A new System health item. When another process (a backup tool, a command-line session, a second copy of the app) holds the archive's write lock for 30 seconds, the item is a Warning; once writes were lost to it, it is Critical with the bar. It ends 2 minutes after the last sign.
- **Fixed.** **Jobs no longer say "ok" when part of their work did not happen.** A refresh, scan or sync in which calls to Okta or OPA gave up, or whose results or audit entries could not be stored (a lock, a full disk), now finishes as incomplete, with how many parts failed and why ("Okta calls failed (2)"). Activity and the Background jobs on System health show it. A missing optional resource (HTTP 404) is not counted. System health also now really shows how each job ended (before, only the integrity check reported there).
- **Fixed.** **"0 errors" while writes were failing.** Writes to the archive or the Audit Log that fail (a full disk, a lock) now count as unexpected errors on System health, and the reading says how many.
- **Changed.** **One rule for a refused credential.** An Okta token or OPA key that is answered with 401 or 403 is Critical on System health for both ("Credentials rejected: rotate the token" or "key"); before, Okta needed three refusals in a row and OPA was only a warning.
- **Added.** **Abrupt stops explain themselves.** The next start says "The last stop was abrupt (killed or crashed)" and which job was then running ("The scheduled refresh then running was interrupted"), on System health, in the log and on the Activity timeline. The diagnostics file includes the last 200 lines of the system journal for the service when the service account may read it (otherwise it says it did not, and nothing else changes), scrubbed like the log lines. The troubleshooting guide gives the commands to read the journal and the kernel's out-of-memory messages by hand.
- **Fixed.** **Offline diagnostics find the data folder.** Run with no `--data-dir` and no settings file, the command also reads the service's unit file and drop-ins, and when it still finds no archive it says "Not found at <path>: if the data folder is elsewhere, pass --data-dir" instead of only "missing".
- **Fixed.** **Thresholds no longer flap.** Threads, memory and free disk space clear only 10% inside their limit (for example, a thread warning at 200 clears at 180).
- **Fixed.** **A browser that gives up is not a bug.** A connection closed by the browser or proxy while an answer was being written was logged as an unexpected error ("bug") with a second answer attempted; it is now a quiet 499 request line and is not counted. A request that has waited 30 seconds is named once in the log with the line it waits at, so a stall like the 108-second activation seen in testing shows where it waits (its cause was not found: the evidence shows the wait was inside the activation, before any Okta or OPA call, with no lock or vendor line).
- **Added (developers).** Tests for each of these; the System health tests now fix the host's thread, memory, CPU, open-file and disk readings so a busy machine cannot move a result.
- **Known limitations.** A server that is not running cannot alert: point an outside check at `/healthz` as well. The metrics endpoint, syslog, the "not answering" page for the proxy, certificate and rate-limit and token-age items, and the sign-in status line are planned for 5.60.0. The disk, open-file and memory thresholds are fixed in this version and not yet settings. After a Settings save that needs the MFA approval the form is not restored from a draft. A "locked" archive is named, but which process holds the lock cannot be told from inside the app (the guide gives the `fuser` command). The offline diagnostics command must be run on the server itself, as the service account. Live view checks every 2 seconds. Integration status is as of the last real call and no extra call is made to Okta or OPA to measure it. The Teams message is plain text until it has been tried against a real workflow. The log's own request line is written after the response, so a search made at that moment may not show it yet. Python 3.9 shows as supported with a note that it is past its makers' support. The Settings > About line (version and install date) is not built; the version is on System health. The Activity and Logs pages and the app log time column show the browser's local time with its zone. Only the scheduled refresh is listed as "not run since the server started"; the other jobs appear after their first run because they have no fixed interval in this version. The service settings (open-file limit 8192, unbuffered logs) are applied by `sudo ./install.sh --refresh-updater`, run once at a convenient time (System health says when it is needed); the updater can keep them current by itself only from a later release that refreshes its units.

5.58.2 — **Fixed: the server could stop answering after several hours because it never closed its database connections.**
A patch release: one fix and the means to see such a problem early. No upgrade note: nothing to run first, no database change. Rolling back to 5.58.1 is safe (and brings the problem back).
- **Fixed.** **The server ran out of open file handles after several hours and then answered with errors and "not found".** Every request, and every background job, opens its own connection to the archive database, and nothing closed it when the request or job ended. Python does not free such a connection when its thread ends (the connection refers to itself); it waits for a full memory clean-up, which on a busy server can be hours away. On a server used all day the open connections piled up (about 500 in 9 hours) until the operating system's limit of 1024 handles was reached; then the archive could not be opened ("unable to open database file", "Too many open files") and even the page files were not found. Each request and each background job now closes its database connection the moment it finishes. The earlier releases (5.57.0 and before) have the same flaw but, with less going on, usually reached the limit later or not at all.
- **Fixed.** **Log lines reached the journal hours late.** The start-up limits line and the minute-by-minute `[health]` line were held back by Python's output buffer when the server runs under the service manager, so they appeared only after about 8 KB of output. Every log line is now written at once, and the shipped service and start script also set `PYTHONUNBUFFERED=1`.
- **Fixed.** **The diagnostics file showed where the app is installed.** Absolute paths (the install folder, the data folder, a home folder with an account name) in the log tail and every other part are now replaced by `<install>`, `<data>` and `<home>`; the same redaction is used by the upgrade support bundle. The uptime in the diagnostics file counted from the first download, not from the server's start, and so read 0; it now counts from the start.
- **Added.** **The server's own trouble now shows inside the app.** Unexpected request errors and resource errors (out of open files, the archive database not opening, a full disk, out of memory) are counted in the server's memory by route and error type only (never a query, a name, a message or anything a request carried; the list is empty after a restart). Administrators see: a **solid red banner across the top of every page** (white text, the first sentence in bold, the same in the light, dark and bold themes) while a resource problem is active ("The server is running out of open files: 812 of 1024. Restart it or upgrade."; it cannot be dismissed and clears by itself an hour after the last such error, and it works even when the archive cannot be opened because it does not read it); an item in the **notification bell** (a resource problem at once, or more than 5 unexpected errors in an hour); and a **Server health** card on the Updates page with open files against the limit, open database connections and the last 50 errors. The server also logs a warning once it uses more than half of its open-file limit.
- **Added.** **A health heartbeat in the log, and early warning of growth.** Every minute the server logs one `[health]` line: open files (database, wal, sockets, other) against the limit and the percentage used, database connections, threads and memory. It keeps the last 15 samples; when a figure rises five samples in a row without a drop (or by a large amount over ten minutes) it logs a warning with the rate and, for open files, when the server would stop answering ("Open database handles growing: +2/min, 412 of 1024 files in use; at this rate the server stops answering in about 2 hours"), and the banner, the bell and the Server health card show it at once (critical when under 4 hours remain or more than 80% of the limit is used). It clears when the figure stops rising. At start the server logs its open-file limit and Python version and warns when the limit is below 4096.
- **Changed.** The shipped service sets `LimitNOFILE=8192` as defence in depth (not as the fix). On a server you installed earlier, add the line to the service and restart it; the log warning at start tells you whether you need to.
- **Added.** **Download diagnostics.** A button in the banner and on the Server health card downloads one small file for support: versions and uptime, the open-file, thread and memory gauges, open files by kind (file names only), the error list, the app's own recent warning and error log lines, a stack summary of every thread, the state of the background jobs, a configuration summary (names of settings, never secret values) and a manifest of what it holds and what could not be collected. It uses the same redaction as the upgrade support bundle (passwords, keys, tokens, e-mail addresses, Okta ids, host names, IP addresses and environment names are replaced). Quoted names in those log lines (users, groups, folders) are replaced too, and environment names are remembered from the server's start so they are still replaced while the archive cannot be opened; if none are known, the log lines are left out. A name a log line prints without quotes cannot be recognised, so the manifest asks you to read the log part before sending the file. It works while the archive cannot be opened, is for administrators only, can be made once every 30 seconds, and the Audit Log records who downloaded it and how big it was, never what was in it. It is not sent anywhere.
- **Added.** **Open handles on the Updates status** (administrators): `process` shows open files, the limit and open database connections.
- **Added (developers).** Permanent guards: a test that sends every GET route 20 times from several threads with the garbage collector off and fails if open files or threads grow; a test that fails if the server starts a thread that does not close its database connection; `python tools/release.py soak <tarball>` runs the built release under load for 10 minutes and fails the release if open files, threads or memory grow (see docs/releasing.md); CI runs the tests on Python 3.9, 3.12 and 3.14; the leak only shows on 3.11 and later (where the connection's cache refers back to it), so the 3.12 and 3.14 jobs are the ones that prove the fix, and 3.14 is what the server runs.
- **Changed (API, additive).** `GET /api/server_health` and `GET /api/diagnostics` (administrators only).
- **Security and privacy.** Nothing new is stored or sent; the error list lives in memory and holds no request data. The diagnostics file is redacted by the support bundle's own rules and needs an administrator, but not the Settings unlock (the unlock is kept in the archive, which may be the thing that is broken).
- **Known limitations.** The Server health card is on the Updates page, which asks for the MFA unlock; the banner's Download diagnostics button does not. A server that is already out of handles still needs a restart; the upgrade itself restarts it.

5.58.1 — **Admin Privilege Grants shows who received the role, and the "Evidence over time" charts are sized to what they show.**
A fix-only release. No upgrade note: nothing to run first, no database change and no new route. Rolling back to 5.58.0 is safe.
- **Fixed.** **Admin Privilege Grants now shows the person who received the role.** A grant row named the role (for example "Super Organization Administrator") but dropped the person it was granted to, and a row that showed the person had no role. Each row now shows the role as the affected resource and "Granted to" the person's name, login and Okta id under it. The same two lines are in the table, its filter, the CSV and Markdown exports of a report (the page's Export CSV and Markdown buttons) and the server CSV in an evidence package (three new columns, **Relation**, **Related Resource** and **Related Email/ID**, are added before Outcome; a script that reads the CSV by column position should read it by name). A grant that names no role still shows who received it, with a dash for the role, and never shows the person as the role.
- **Fixed.** **Other reports that dropped a second name.** Role/Group Changes now shows the group ("Added to group" or "Removed from group") next to the person, and the credential-change rows of PAM Secrets show the server ("On server") next to the server account.
- **Fixed.** **The second line under Timestamp read "unknown" on many rows.** It is the Okta request id, and Okta writes the word "unknown" there for changes made by the system rather than by a request. The word is no longer treated as an id: the real request or transaction id is used when there is one, and the line is left out when there is not (the CSV column is empty). Before, a row with no real id showed the event's own id. The Request ID column in exports follows the same rule.
- **Fixed.** **The "Admin role holders per snapshot" line drew only a short stub.** The Okta and OPA counts come from two snapshots taken moments apart, and the chart matched them by the exact second, so each line had a value only where the other had none and almost nothing was joined up (a count of "66 daily snapshots" was really 33 days counted twice). The two are now lined up by day and the line runs across the whole range; a day with no snapshot for one of them is bridged, and its readout still says "no data".
- **Fixed.** **Chart sizes on the Overview's "Evidence over time".** The audit coverage card is now a compact card beside the refresh history (one row on a wide screen, stacked on a phone) instead of a mostly empty box. The refresh history draws a slim bar per run (at most 12 px wide, 14 px per run, 72 px tall) and no longer stretches one run into a slab. The events heat map's cells are at most 1.75 rem wide, so the grid is a seven-row block and not 400 px tall on a large screen; the labels, the legend and the busiest-cell line are as before. The charts read the same by keyboard and screen reader.
- **Fixed.** **A grant's stored role now matches the one shown.** For a grant event that names the role only as an assigned role (no separate role entry), new events are stored with that role's id, not the person's; the report shows the role in both cases. Events already in the archive are not rewritten (the archive is evidence and stays as stored): the report derives the role and the person from the saved event every time it is shown, so old rows display correctly, and only a filter on the stored resource id of such an old row can still see the person's id. Nothing runs at start-up.
- **Fixed.** Markdown exports escape the angle brackets in a cell, so a value such as `<b>x</b>` stays plain text.
- **Changed (API, additive).** Report rows add `related_label`, `related_resource`, `related_alternate_id` and `related_id` (empty when an event has no second target). `request_id` is empty rather than the event id when Okta gave none. The archive's stored resource columns are unchanged.
- **Security and privacy.** Nothing new is stored or sent; the second name was already in the archived event and is shown to people who can already read that event. The exports neutralise formula characters in the new columns like the others.
- **Known limitations.** Archived events from a CSV import carry no request id, so those rows show none. Only the three event kinds above show a second name; other reports are unchanged.

5.58.0 — **The Overview's events heat map: when the archive is busy, by weekday and hour, built by your own server as it imports events.**
A minor release. One small database change (two new tables, additive). Rolling back to 5.57.0 is safe: the older version ignores the new tables and the heat map simply disappears. After upgrading, the heat map shows "Building history…" while the server counts the events it already holds; the build runs in the background and needs nothing from you.
- **Added.** **Events heat map on the Overview, under "Evidence over time".** A grid of the last 13 weeks of archived evidence events by weekday and hour, in your own time zone (the zone's name is shown, and a daylight-saving change lands in the right local hour). Darker cells are busier; the legend says "Fewer" to "More" and names the busiest cell's count. Move through it with the arrow keys (Home and End jump to the first and last hour, Esc clears), hover or tap a cell to read it, and screen readers get a table of every cell. On a phone the grid shrinks to fit and a tap reads a cell. Four colour steps were added for it and are checked against WCAG AA in Light, Dark and Bold.
- **Added.** **The heat map is built on your server, from the events it imports.** The counts are kept in Python on the server as events are written to the archive (a System Log sync or a CSV import), in the same step that stores them, so the page only reads small stored counts and never counts events while you wait. After an upgrade the server fills the counts in from the events already in the archive, in the background, in small chunks that can be stopped and resumed; until it finishes the heat map says "Building history…" with a percentage, and the rest of the Overview is not held up. On a test archive of a million events the one-time build took about 1.3 seconds and the heat map is read in about 40 milliseconds (95th percentile; the budget was 0.3 seconds, and counting the same figures straight from the archive took about 1.5 seconds).
- **Added.** **Support command.** `python heat_rollup.py status`, `build <environment-id>` or `rebuild <environment-id>` shows, finishes or redoes the counts for one environment; each run is written to the Audit Log with the environment's name (`heat_map.build_started`, `heat_map.build_finished`, `heat_map.build_stopped`, `heat_map.build_failed`). It refuses, and changes nothing, when it cannot find the archive database or the environment id has no events (the upgrade notes give the exact command for a server). If a build fails the card says "History couldn't be built: <reason>. It will retry at <time>."; the server tries again after 5 minutes, then 10, 20 and so on up to 6 hours, and writes one audit entry per failure. An environment with no archived events says "No events archived yet. The heat map appears after the first sync." and is not read again until you reload.
- **Changed (API, additive).** `GET /api/overview` adds `trends.heat_map` and accepts `tz` (a time-zone name such as `Europe/Berlin`; an unknown or missing name falls back to UTC and the answer says which zone it used): `state` (`none`, `building` or `ready`), `progress`, `timezone`, `weeks`, `days`, `cells` (7 days from Monday by 24 hours, counts only), `total`, `max` and `busiest`. It is served to the same people as the rest of the Overview, administrators and people with view_archive and live_read on the environment; no names, emails or event content are in it.
- **Fixed.** A request whose address was longer than 64 KB (on any page or route) made the server drop the connection and print an error instead of answering; it now gets a normal "request too long" (414) answer.
- **Not in this version.** Active Directory changes per recording are still not built; the heat map's method (stored counts) is the one that will serve them, but they need their own rollup. The mock-up's highlighted "gap day" cell is not drawn: a quiet hour and a missing day look the same in the heat map, and the audit coverage ring above it is where gap days are shown.
- **Security and privacy.** Only counts per UTC hour are stored (no names, no event content). The new tables are deleted with an environment's archive. Only evidence events (the kinds the compliance reports use) are counted. The retention and size settings never remove those, so the counts do not need to change when old events are pruned; an event type that becomes an evidence type later is moved into the counts in the same step; deleting an environment's archive deletes its counts. No new route, and the same permissions as the rest of the Overview. The server never contacts anything to build it.
- **Known limitations.** The heat map shows evidence events, not every event an "all events" archive holds. It covers the last 13 weeks. Hours are counted when an event is written, so a heat map needs the server to have been running 5.58.0 or newer when the events arrived or the background build to have read them; 5.57.0 cannot keep the counts, so each count set remembers the evidence-chain head it last saw, and at start-up a server that finds a different head (events written, or an archive deleted and imported again, while running an older version) throws that environment's counts away and builds them again in the background. That check can only notice a change to the chain; it is not a full recount at every start. Time zones that are not a whole number of hours from UTC (for example India or Nepal) are bucketed by the UTC hour, so a cell can be off by half an hour or three quarters. On a Windows computer with no time-zone database the heat map uses UTC. Events with an unreadable time are not counted.

5.57.0 — **Press Ctrl+K to jump anywhere, a notifications bell and "Evidence over time" on the Overview, saved views with criterion tabs and status chips, a third theme called Bold, and a setup checklist for new installs.**
A minor release. No upgrade note: nothing to run first, no database migration and no new server route. Rolling back to 5.56.0 restores the old screens; the new browser-side settings are simply ignored.
- **Added.** **Command menu.** Ctrl+K or Cmd+K, or the search field in the top bar (an icon button on a narrow screen), opens a small search window. It finds the pages you can open, the Settings sections you can open, the reports of the active environment (by name, description or control number), other environments you can switch to (it asks first), and a few actions: Refresh everything, Record now (Active Directory accounts), Build an evidence package, Lock now (while Settings is unlocked) and Check for updates now (administrators, while unlocked). Each result says where it lives and the matching letters are highlighted. Up and Down move, Enter opens, Escape closes and returns focus. People and groups are included only when the Access Explorer has loaded them.
- **Added.** **Setup checklist.** A new install with no environment now shows a three-step page (connect an environment, run the first refresh, set the refresh schedule) instead of the bare form. After that, the Overview shows the same checklist as a card until the steps are done ("1 of 3 done", the next step and its button, and what to do next). Each step is marked done from data the app already has. The card can be closed with the X; that is remembered for that environment in this browser.
- **Added.** **Notifications bell for administrators.** It shows how many things need attention and opens a panel on the right (full width on a phone) listing, grouped by day, a refresh that finished with a failed part, an available update (only while the newest check still says so), and a Settings unlock by another administrator. Each row has one action (open the Overview, Updates or the Audit Log). "Mark all as read" clears the count; the count shows "9+" past nine and is announced to screen readers. Only administrators see the bell, and nothing is requested for anyone else.
- **Added.** **Overview, "Evidence over time".** An audit coverage ring for the last 90 UTC days (days with events, days with none, gap days, each printed as a fraction such as "84 of 90", with a legend table) for people who may run the evidence coverage check, and a refresh history of the last 30 refreshes (bar height is how long each took; colour and an icon say the outcome; the chart can be read with the arrow keys).
- **Added.** **Criterion tabs on Compliance Reports** (All, Access controls CC6, System operations CC7, Change management CC8, each with its count; a report mapped to several criteria shows under each) replace the group heading rows, and **status chips on the Users list** (Privileged, Okta inactive, Service accounts, each with its count; several chips narrow the list to people who match all of them).
- **Added.** **Saved views** on both pages: the current filters under a name of 1 to 40 characters (unique on the page, at most 20 per page), kept in this browser only. The filters are also in the address (`#/reports/browse?criterion=CC6`, `#/access/users?status=privileged,okta_inactive`), so a copied address or a reload opens the same list; unknown values are ignored.
- **Added.** **Bold, a third theme.** Choose it in the account menu: Light, Dark, Bold, Match system. Bold is a deep blue-black with a four-step surface ladder, a frosted top bar, one brand blue on the active menu item, the primary button and the focus ring. Match system still picks Light or Dark only; the top-bar button still flips Light and Dark. An unknown stored value shows Light.
- **Changed.** Every colour pair the contrast test lists must now also meet WCAG AA in Bold. The Overview's six figures are one evidence strip at normal laptop widths. The top bar gains the search field and the bell. The "add an environment" form for a first run is now inside the checklist.
- **Changed (API, additive).** `GET /api/overview` adds `trends.refresh_history`: up to 30 entries, oldest first, each with `started_at`, `seconds`, `outcome` (`ok`, `failed_part` or `stopped`) and `trigger` (`manual`, `scheduled` or `other`), built from this environment's finished refreshes in the Audit Log. Older versions of the page ignore it.
- **Fixed.** The refresh history on the Overview now follows the environment itself, not just its name: two owners with environments of the same name no longer see each other's run times and outcomes, and an environment deleted and created again starts with an empty history. New refreshes record the environment's id; older entries are used only when exactly one environment on the server has that name. A damaged run length in the log is ignored instead of making the Overview fail.
- **Fixed.** The Users list's Privileged chip now follows the same rule as the Overview's privileged OPA roles figure: roles are compared in lower case, and members of a group that a resource group names as a delegated admin group count too. "Record now" in the command menu says "A recording is already running" when one is. A notification's "Open the Overview" opens the environment the notification names. The setup card sits under the Overview's title. The upgrade banner no longer says "undefined" when the version is unknown. The first letter in the command menu's search box is no longer clipped. The Bold theme's gradient title falls back to a solid colour where the browser cannot draw it.
- **Fixed.** The Active Directory report's counts no longer leave "Accounts now" alone on the last row. Raw action codes in the Audit Log (for example `upgrade.bundle_created`) wrap after a dot or an underscore instead of mid-word on a narrow screen, and the full code is the cell's tooltip.
- **Not in this version.** The heat map (events by weekday and hour) and the Active Directory per-recording change view are not built: on a large organisation the data took several seconds to read (about 2 seconds on a test archive of a million events, against a budget of 0.3 seconds). They are parked until a stored daily summary exists.
- **Security and privacy.** No new route and no database change. The command menu matches what you type in your browser only; nothing is sent or stored, and there is no search history. It loads as a separate small file on first use. A role that cannot open a page does not see it listed (the server still checks every request), and matches are drawn as text, never markup. The setup card shows only the steps the signed-in person may do. The refresh history carries only time, length, outcome and trigger (no names, addresses, messages or environment names), because people who can read the archive can see the Overview. The bell reuses the Audit Log's administrator-only route. Saved views, the closed-checklist flag and the time you last marked notifications read live in this browser; when read back they are checked entry by entry and a damaged or edited value is dropped. The theme script stays an external same-origin file.
- **Known limitations.** Saved views are not shared between people or browsers, and clearing the site's data clears them. The Okta inactive chip needs an Okta lookup to have been run. The command menu searches the active environment only, and people and groups appear after the Access Explorer has loaded them. Notifications are for administrators only; an Active Directory re-creation is not a notification because the Audit Log does not record one. The refresh history reads at most the newest 20,000 Audit Log lines, so a quiet environment on a very busy log can show fewer than 30 runs. The checklist card does not come back after it is closed. Bold's glow and frosted bar are decoration and are not drawn where the browser lacks backdrop blur.

5.56.0 — **A new look: a top bar with the environment picker, a grouped menu, Settings as a page, the Audit Log as one-line rows that expand, light theme by default, and its colour pairs checked against WCAG AA by a test.**
A minor release. No upgrade note: nothing to run first, no database migration and no new server route. The same data and the same actions as 5.55.1, in a new layout. Rolling back to 5.55.1 restores the old look exactly.
- **Changed.** **The light theme is now the default.** Switch with the button in the top bar, or choose Light, Dark or Match system in the account menu. A light theme you chose in 5.55.1 is kept. 5.55.1 wrote its theme setting on every load, so a stored "dark" cannot be told from never having chosen: it now shows light until you pick dark again. The new choice is stored under a new name; the old one is only read, never changed, so a rollback shows what you had.
- **Changed.** **Text is never smaller than 12 px, labels are no longer in capitals, and every token pair the contrast test lists meets WCAG AA in both themes.** The light theme's solid red buttons were below it (dark text on red, about 3.1:1); they now use white text (6.3:1). Input and switch outlines now reach 3:1. A test recomputes every pair it lists from the stylesheet (including status colours on hovered and selected rows), so a colour that fails the standard fails the build.
- **Changed.** **The font is the system font** (Inter is used when it is installed on your computer). The app no longer asks an outside font service for it.
- **Changed.** **A new layout.** A top bar with the environment picker (a health dot says healthy, needs attention or not refreshed yet), the theme button and the account menu; a menu grouped into Monitor, Evidence, Build and Admin; and a larger page title with a group label above it on every page. The Access Explorer's views are a switch at the top of that page instead of sidebar items.
- **Changed.** **Settings is now a page** with a section for each area: Environments (a table), Access control, Shared permissions, Announcement banner, Orphaned archives and About, each with its own link (and the sync settings of one environment at `#/settings/environments/sync/<id>`). The five dialogs and the sidebar buttons for them are gone. The Settings unlock is unchanged: nothing in a protected section is loaded before the MFA unlock, and typed input survives an unlock that ran out mid-edit. A form has "Discard changes" and, behind the login gate, "Verify and save" with a line saying a save asks for a fresh MFA approval and is written to the audit log.
- **Changed.** **Overview:** the six tiles are one "Privileged people" strip with the sentence that backs each figure (small trend lines on the two admin counts only); "Where the figures come from" is a table; Refresh and the export controls are in the page header.
- **Changed.** **Compliance Reports** is a list (report, criteria, what it covers, events, Open and CSV; the CSV button is always visible, it used to appear on hover only). **Audit Log** entries are one-line rows that expand to the full details; a deploy or update entry carries a badge instead of a coloured edge. The Active Directory report's counts are one strip; the Updates page opens with a versions strip.
- **Changed.** On narrow screens, header actions move into a "More actions" menu (it opens on whichever side keeps it on screen), tables keep their key columns and open the rest under the row (the Overview's sources, the Settings environments and the Audit Log), and the page no longer scrolls sideways. The phone menu now behaves as a dialog: focus moves into it, Tab stays inside, Escape closes it and focus goes back to the button that opened it. The Settings sections are links at every width, not a list that jumped on selection. The top bar, the menu and the page switch layout at the same width.
- **Changed.** A button that cannot be used now looks plainly off (grey text on a grey surface) instead of faded; "Address" and "Client IP" are both called "IP address" on screen (the CSV column names stay as the server writes them); the Overview's explanation of Refresh sits above the sources table and the scheduled-refresh row shows its time once; the environment picker's dot also turns to "needs attention" when the stored OPA scan is stale; the Updates page no longer repeats the installed version.
- **Changed.** Motion is quieter: a row's details open with a short animation, toasts fade in and out. It turns off when your system asks for reduced motion. Tables do not animate.
- **Added.** **Shared building blocks** (badge, note, evidence strip with trend lines, table with expandable rows, settings row, page header, segmented control) used by the pages above.
- **Removed.** The Settings dialogs, the sidebar buttons for them, the sidebar theme button and the environment button on the Overview and Access Explorer.
- **Security and privacy.** The app no longer loads its font from an outside font service, so no request leaves the server's own address. The theme is set by a small same-origin script file (no inline script). No new routes, no new stored data beyond the theme choice in this browser; the Settings unlock is unchanged. The new Settings addresses are checked against a fixed list of sections and a plain id pattern, and an environment id from the address is only a lookup key, read after the unlock.
- **Known limitations.** The designs for search, notifications, saved views and a setup checklist are not in this version. The sync settings form keeps its 5.55.0 field layout inside the new page. The Settings page shows the unlock status where the unlock puts it, just under the page title, not beside it. Closing a row's details has no closing animation.

5.55.1 — **Fixes from lab testing: a re-created Active Directory account is one row, the schedule says "every N hours", Run time greys out when an interval is set, and two phone-screen layout problems.**
A fix-only release. No upgrade note: nothing to run first.
- **Fixed.** **An Active Directory account that OPA dropped and later re-created showed as two rows and was counted twice** ("Removed" and "Re-created") when a refresh fell between the two. It is now one "Re-created as a new object" row that says when it left ("Removed between A and B; returned between B and C") and when it came back, and it is counted once. The report's CSV and Markdown follow, because they read the same list. Recordings taken before this version are re-read with the fix; nothing needs to be run. An account removed and returned between the same two recordings reads "Removed and returned between A and B". The report's CSV and Markdown gain "Removed from" and "Removed to" columns (empty for rows that were not re-created), so an export still shows that the account was gone. If two objects share one name and both go, a later return is matched to the most recent removal and the other stays listed as removed.
- **Fixed.** **The Overview said "Daily at 02:00 UTC" when the refresh runs every N hours.** It now says "Every N hours" ("Every hour" for 1), and the line shown before the first OPA scan says "or wait for the next scheduled refresh (every N hours)". The upgrade scheduling hint says "a refresh runs every N hours" when an environment refreshes on an interval.
- **Fixed.** **In the sync settings, Run time stayed editable while "Refresh every (hours)" had a value.** It is now greyed out with "Not used while an interval is set". The saved run time is kept and applies again if you clear the interval.
- **Fixed.** **On a phone-sized screen, the AD account changes table and the Access Explorer's "Refresh OPA scan" button were cut off on the right.** The table now scrolls sideways inside its own box (focusable, labelled "Changes, scrolls sideways"), the Explorer's buttons wrap and the Refresh button takes the full width on a narrow screen, and the page margins are narrower on small screens.
- **Changed (API, additive).** `GET /api/overview` adds `sources.refresh.schedule.interval_hours` (a whole number or null), and `GET /api/upgrade/status` adds `sync_hint.interval_hours_utc` (the sorted intervals of enabled schedules). `daily_run_times_utc` now lists daily-only schedules. Older pages ignore the new fields.
- **Security and privacy.** No change. No new data is stored, no new route is added, and the new fields carry only a schedule number that was already visible to the same users.
- **Known limitations.** The phone-screen fixes are checked in automated tests by their layout classes only; the 390 px screenshot review is the real check. An account removed and returned within a single refresh interval is still reported as a single re-creation (unchanged from 5.55.0).

5.55.0 — **Active Directory accounts that OPA drops, re-creates or un-matches are now reported; user changes (profile and name edits, the full user lifecycle, imports, the AD agent's rotation steps) now reach the compliance reports; and the scheduled refresh can run every N hours.**
A minor release. No upgrade note: nothing to run first. The AD report fills in from the second refresh after you upgrade; the new report entries and the refresh interval are off or empty until used.
- **Added.** **A new report, "AD account changes" (Reports).** When an Active Directory account that OPA manages is disabled, moved out of every assignment rule's OU scope or deleted, OPA drops its object, and when the account returns OPA creates a new one (new id, rotation history reset, manual user match lost). Okta's System Log records none of it (reproduced on a test tenant, 2026-11-24: only a generic `account_discovery.complete` event). Each refresh now records OPA's own list of those accounts (`GET /v1/teams/{team}/all_active_directory_accounts`) as a sealed snapshot in the same hash chain as the Okta admin and inventory snapshots, and the report compares consecutive snapshots: an account removed, an account re-created under the same name with a new OPA id (and whether its SID changed, which tells a deleted-and-recreated account from a disabled-and-re-enabled one), a manual user match lost, a rotation turning to failed, and plain changes such as a rename or an OU move. A removal and the return in a later refresh are linked as one re-creation.
- **What the report does not claim.** It shows that a change happened and between which two recordings; not who did it, when exactly, or why (disabled, out of scope and deleted look the same from OPA's side). A change undone between two recordings is not seen, so the report states the longest gap between recordings. A recording OPA refused or failed is kept as a record and never compared as an empty list. Only allow-listed fields are stored; no password or verification value is ever read into a snapshot.
- **Changed.** The refresh's Okta scan has a fifth step, "Active Directory accounts in OPA" (it reads OPA, so it needs no Okta token; an OPA problem is shown on its own line and never makes the Okta scan look refused). A recording is skipped if one was made in the last 50 minutes, so a refresh every hour records every time. "Record now" on the report records one on demand. The service user needs the OPA `security_admin` role to read the list; without it the refusal is recorded and shown.
- **Fixed (tests).** Two tests that hard-coded 2026 dates but read the real clock (`test_people_counts_and_lists_for_the_privileged_cohort`, `test_after_a_refused_automatic_capture_the_next_one_waits_24_hours_but_manual_capture_does_not`) started failing as the calendar moved on; their dates are pinned.
- **Known limitations.** Detection is as frequent as the refresh: set "Refresh every (hours)" in the sync settings for a narrower window. An account that is removed and re-created inside one refresh interval is reported as a single re-creation. The report cannot tell you the cause; compare with Active Directory's own records.
- **Added.** **Refresh every N hours.** The schedule only ever supported one run a day at a fixed time; there was no hourly mode, so nothing could run hourly on its own. A new "Refresh every (hours)" setting (1 to 168) in the sync settings runs the same full refresh (OPA scan, Okta scan, System Log) once N hours have passed since the last completed sync; empty keeps the once-a-day run at the run time, so every existing schedule is unchanged. A failed or stopped run is held back by the same one-hour back-off as before. A full refresh includes the OPA scan (up to 45 minutes), so a 1-hour interval on a large team runs it nearly continuously; the dialog says so. Database migration 14 adds one nullable column (`interval_hours`); the previous release keeps working on the migrated database (rollback-safe).
- **Fixed.** **A user profile change (for example a name change) appeared in no report.** The Provisioning & De-provisioning report listed only `user.lifecycle.create` and `user.lifecycle.deactivate`, and a curated sync dropped every other user event. It now also lists `user.account.update_profile`, `user.lifecycle.activate`, `user.lifecycle.suspend`, `user.lifecycle.unsuspend`, `user.lifecycle.delete.initiated`, `user.lifecycle.delete.completed`, `user.account.expire_password`, `user.mfa.factor.reset_all`, `user.realm.update`, `user.session.clear`, and the per-user import events `system.import.user.create`, `system.import.user.update` and `system.import.profile.source_type.update`. Each type was seen in a real System Log: all but `delete.completed` by creating, renaming, suspending, unsuspending, deactivating and deleting a throwaway test user (since removed), and `delete.completed` in the same org's existing log (five entries since September). Rows already in the archive are re-flagged as curated at the next start; a change made before the archive's earliest sync, or older than Okta's 90-day log window, cannot be recovered.
- **Added.** **The Credential Rotation report now also lists `system.agent.ad.invoke_dir` and `application.provision.user.push_okta_password`.** In a recreated Active Directory account whose rotation kept failing, the rotation rows said only that it failed; the agent's `invoke_dir` FAILURE rows (568 of 587 since September in the test org) are the log record of the failed directory step, and the push row is the matching success record. `invoke_dir` is a generic directory command, not password-only, and the push row covers every app Okta pushes a password to; both limits are stated in the report's known limits. Seen live in the org's System Log; the import run-phase and `read_ldap` / `realtimesync` events stay out because they fire on every sync.
- **Changed.** The report's description and its methodology and known-limits text in `server/control_catalogue.json` say it now covers profile changes and the full user lifecycle.
- **Known limitations.** The import run-phase events (`system.import.start`, `.complete`, `.object_creation.*` and similar) are not listed: they say a job ran, not what changed for a user. A rename more than 90 days old is outside Okta's log window and cannot be recovered.

5.53.1 — **A security fix to release checking, and new install guides for your computer and for a server, upgrading and release checking on their own pages, a glossary, and every page checked against the 5.53.0 code.**
A patch release. Before upgrading, run the one refresh command in the upgrade note below. The standby signing key can no longer be retired or revoked through a release's key list (only a signed revocation can change it); everything else is documentation.
- **Upgrade note (read first).** Every existing server needs one command before this upgrade, because the fix is in the root-owned updater: on a server installed with `get-ocw.sh`, run `sudo bash get-ocw.sh --refresh-updater --version 5.53.1`; on a server with a checkout, unpack the 5.53.1 release and run `sudo bash server/install.sh --refresh-updater` from it. The updater refuses 5.53.1 until you run it (`needs_install_sh`); nothing is changed until then. The command refreshes the updater, the units and the `ocw-updater` command and touches no data. A computer (non-server) install upgrades as usual with `python3 launch.py upgrade`.
- **Security.** A release's key list can no longer change the status of the standby key; only a signed revocation can. The check is applied identically by the in-app updater and by the standalone installer verifier, and a release is also refused if it would leave no usable standby key.
- **Changed (upgrade note).** `install_sh_min_version` is 5.53.1 (`OCW_INSTALL_SH_REQUIRED_SINCE` raised), so the root updater that checks releases gets the fixed check before it installs anything newer.
- **Changed (CI).** The Python 3.9 test job runs on Ubuntu 24.04: the newest GitHub runner image has no Python 3.9 build. Python 3.9 stays the documented minimum and is still tested.
- **Added (docs).** `docs/install-computer.md`: install and first start on Windows, macOS or Linux from the release download (no Node.js needed), what to answer at the first prompts, how to connect an OPA team and an Okta org, how to fill the archive (choose the 90-day backfill) and what a finished sync and a working report look like, and what to do when it fails.
- **Added (docs).** `docs/install-server.md`: the one-line installer in numbered steps (Okta app and group first, then the installer, the three settings, the two secrets and a command that shows they are stored, the login gate, the first sign-in and what each outcome means), with a three-line picture of how nginx, the login gate and the backend fit together, and the most likely failures. `docs/install-server-manual.md` keeps the by-hand install for other distributions. `docs/glossary.md` explains the words the guides use.
- **Added (docs).** `docs/upgrading.md` (upgrading a server, a computer or an older home-directory server, with a "before you start" checklist; rollback and restore; the support bundle; the update check; offline) and `docs/verifying-releases.md` (what is signed, checking `get-ocw.sh` and a tarball by hand, and the signing-key compromise procedure, including `ocw-updater trust add` on a server). These sections moved out of the README with their text intact apart from the corrections below.
- **Changed (docs).** The README is short and leads with one sentence of what the tool does, then the choice between your computer and a server, then project status, no warranty, the credential-storage summary and the licence. It keeps three short sections under their old names ("Upgrading", "Rollback is code only; restoring data is a separate, typed decision", "If the signing key is compromised") because the application and older messages link to them. `docs/hosting.md` is now reference material: the install steps moved to the install pages and its settings are in a new "Settings file reference". The table of stored data moved from the README to `docs/features.md`.
- **Fixed (docs).** **The Okta URL and Okta API token were described as optional ("only to create groups").** They are required for the Okta System Log archive and every Okta report: a sync refuses to run without them ("No Okta URL/API token configured for this environment"). The README, the features guide and the computer guide now say so, with the URL format and what the token needs. (The environment form's own label still says "optional"; that is a product text issue, not changed here.)
- **Fixed (docs).** **The by-hand install's copy-paste commands left `__APP_UID__` in both systemd units**, so the services pointed at `/run/user/__APP_UID__` and could not reach the keyring. The same commands in the old `docs/hosting.md` (5.53.0 and earlier) had the same gap. The page now fills in all five placeholders, checks that none are left, starts nginx explicitly, and was run end to end in a disposable Debian 12 container with systemd: both services came up, the keyring held both secrets, and `/healthz` and the Okta redirect answered through nginx.
- **Fixed (docs).** The README and the features guide told you to build the web pages with Node.js before starting; a release download already contains them and needs no Node.js. The prerequisites did not name the SQLite 3.35 minimum that `launch.py` checks, nor Python on a minimal server (the installer refuses without `python3`), nor `pypi.org` and `files.pythonhosted.org` among the hosts a server must reach. The server guide now says which Okta authorization server is used by default (`default`, with how to check it and `OKTA_AUTH_SERVER=org` when it is missing), that the Okta API token for the sign-in check stops working after 30 days unused, that the MFA confirmation needs Okta Identity Engine, and that before the login gate is started the site answers with a plain 500 error.
- **Fixed (docs).** The offline bundle was described as part of every release; only 5.49.0 has one attached. The guide now says to check the release's assets, and says plainly that a server upgrade through `ocw-updater` still needs a route to a Python package index. The CLI guide now mentions `--force`. Four links in this file that pointed at anchors in other pages now name the page, and a changelog line no longer names an internal test tenant.
- **Changed (docs).** Second reader round: a new `docs/what-you-need.md` says which five values to get, from whom, with a message to copy, and moves the OPA service-user and Okta token notes out of the install steps; the glossary gained the remaining terms; the computer guide names the exact sync controls (the calendar button, **Enable daily refresh**, **Backfill last 90 days (live)**), says what a sleeping or closed computer does (the next run after the daily time fetches everything published since the last sync), and warns that deleting the folder deletes the archive; the server guide creates the admin group before the app, says exactly what to tick, adds a success check (`/login` answers 302 to Okta), and moves the sample settings file, restart table, DNS and TLS details, who-can-sign-in table and proxy and mirror variables to `docs/hosting.md`.
- **Security and privacy.** Apart from the fix above, no change to the product. The project's independent key page is still named, in `docs/verifying-releases.md` and `SECURITY.md`. A comment and its test no longer use a real-looking tenant host name.
- **Known limitations.** The one-line installer was run end to end in a Debian 12 container with systemd (fresh install, Okta settings, keyring commands, login gate start), the computer install from the release download in a Debian 12 container, and the by-hand server page in a Debian 12 container. None was run on Ubuntu, on ARM, with a real Okta app, or on Windows or macOS. Some messages printed by the installers and the application still say "README" or "docs/hosting.md, step N"; those names remain as pointers, and the messages are not changed in a docs-only change.

5.53.0 — **Evidence packages for your auditor (SOC 2, mappings proposed), MFA to open Settings and Updates, complete report exports, and a safer upgrade path: every existing server runs one refresh command first.**
A minor release. Before upgrading, run the one refresh command in the upgrade note below; the old updater refuses 5.53.0 until you do, and nothing changes until then. New: build an evidence package for an audit period (one zip with a cover sheet, a read-me for auditors, per-control CSV files, the raw events and an offline verifier; it is not signed and does not prove who produced the events), with a per-environment choice of who may build one and MFA in hosted mode. Opening Settings or Updates now asks for MFA and stays open for 10 minutes. Report exports are no longer cut at 1,000 rows. Two database migrations (012, 013), both rollback-safe.
- **Upgrade note (read first).** Every existing server needs one command before this upgrade: on a server installed with `get-ocw.sh`, run `sudo bash get-ocw.sh --refresh-updater --version 5.53.0`; on a server with a checkout, unpack the 5.53.0 release and run `sudo bash server/install.sh --refresh-updater` from it. The old updater refuses 5.53.0 until you run it; nothing is changed until then. The command refreshes the updater, the units and the `ocw-updater` command and touches no data. (Why: an updater older than 5.53.0 fails the upgrade, and its rollback, on a server whose login gate is installed but not set up yet.)
- **Fixed.** **An upgrade no longer fails, and its automatic rollback no longer fails, on a server whose main login gate is installed but disabled and not set up** (exactly how a one-line `get-ocw.sh` install is left until the Okta setup is done). The updater restarted that gate and health-checked it; without Okta settings it crash-loops, so the upgrade failed, the rollback failed with it, and the server needed an operator. The root updater now restarts and health-checks the main login gate only when its unit is enabled or already running (additional gates already needed to be enabled), and logs one line when it skips a gate. The updater's own version (`ACTIVATOR_VERSION`) is now 5.53.0; because an old updater cannot be fixed by the upgrade it runs, `install_sh_min_version` is raised to 5.53.0 (see the upgrade note above).
- **Added.** **The Updates preflight refuses an upgrade that would hit the bug above.** When the installed updater is older than 5.53.0, the main login gate is installed but neither enabled nor running, and no Okta settings are present, the preflight shows "The login gate is installed but not set up yet" with the command to run first. Any doubt (updater version unknown, `systemctl` not answering) does not refuse.
- **Changed (upgrade note).** `install_sh_min_version` is 5.53.0 (`OCW_INSTALL_SH_REQUIRED_SINCE` raised), so an updater from 5.50.0 to 5.52.0 refuses 5.53.0 with `needs_install_sh` before it changes anything; its message names `sudo server/install.sh --refresh-updater` from the unpacked release, which a get-ocw.sh server has no checkout for: use the get-ocw.sh command in the upgrade note above.
- **Fixed.** **`get-ocw.sh --uninstall --keep-data` (and `install.sh --uninstall --keep-data`) now also removes the staging account's pip cache, `/var/cache/ocw-updater`,** which was left behind owned by the removed account. It is removed only when it is a real directory (not a link) named `ocw-updater`, owned by the staging account or root, and at a path the uninstaller would remove; otherwise it is left alone. The dry run lists it.
- **Known limitations (5.52.0 to 5.53.0 upgrade).** Every existing server must run the refresh above first. The old updater's refusal message names only the checkout form of the command. The Updates preflight also names the refresh for a server with an unset login gate (defence in depth). The fixes are tested against a simulated machine, not yet on a real server.
- **Added.** **Evidence packages.** One zip of the archived events of an audit period, grouped into report files under proposed SOC 2 criteria, built from one consistent read of the archive, with the data an auditor needs to check it offline with the shipped verifier (`tools/verify_evidence_package.py`): `README-FOR-AUDITORS.txt` (what the tool is and is not, the period, builder and version, what "proposed" means, gap, zero-event and pruned days, the verifier steps, what a pass does not show, the apostrophe in some cells), a static `cover-sheet.html` (no scripts, nothing loaded from elsewhere; period, data-as-of time, coverage percentage, archive start, the verifier's sha256), `control-matrix.csv`, one report file per criterion and report, `events.ndjson` (every event of the period exactly as stored), the manifest chain and seals, `completeness.json`, `what-this-tool-reads.txt`, a methodology note per report, a copy of the verifier and `package-manifest.json`. In our tests, a package passes the verifier, and fails it after one changed byte in the events, a report file or the manifest. Format: `docs/evidence-package-format.md`; guide: `docs/evidence-package.md`.
- **Added.** **The Evidence package page** (Compliance Reports, **Build an evidence package…**, and the Overview's evidence card): framework (SOC 2; ISO 27001 and SOX shown as "Not available yet"), period (last quarter, last 12 months or custom UTC dates), a coverage check written as text (covered with events, covered with zero events, pruned by retention, not covered, before the archive began, after the last successful sync) with the gap days listed and an acknowledgement worded as a fact and its consequence, a control matrix preview, the build with announced progress, and the result with a download button, the 15-minute window, the package's sha256 and the chain head to compare with the server's build log. Each step heading takes focus. On a hosted server the build asks for MFA first and the period and acknowledgement come back with you.
- **Changed.** **"Export all (CSV)" on Compliance Reports is now a link to the Evidence package page.** The Overview's "Export all reports" button is replaced by "Build evidence package" (per-report CSV export from each card and report page is unchanged). One export path for everything is 5.54.0.
- **Added.** **Who can build evidence packages.** A new shared permission, "Build evidence packages", **off by default**. Building needs this and "View archived reports"; the environment's owner always can. The environment form asks for it as an explicit choice ("Environment owner only", preselected, or "Owner and people this environment is shared with") and says the package holds people's names and activity and is not encrypted or signed. Changing it later is an environment save, so it needs MFA on a hosted server. The permission is checked again when a build starts, on every status read and on every download.
- **Added.** **The build log.** The Audit Log and the journal record `evidence_package.build` (who, from which address, which environment, the period, whether gaps were acknowledged, local mode "no MFA" or the MFA step-up), `evidence_package.build_finished` (events, report rows, bytes, duration, the package's sha256, the chain head, gap, zero-event and pruned day counts) or `evidence_package.build_failed` (outcome and reason), and `evidence_package.downloaded` for every fetch. Never row content. The Audit Log page labels them in plain words.
- **Added.** Hosted-mode build approval is its own action type: it cannot open or extend the Settings and Updates window, and an approval of the Settings unlock cannot start a build (both directions are tested). Packages are **not** behind the Settings unlock.
- **Security.** **Packages are temporary.** A package is written to `<data folder>/packages/<job>/` (folder 0700, file 0600), is available for **15 minutes** after it is finished and then **deleted**; everything in the folder is also deleted when the application starts, and a failed build deletes its partial file. Status and download answer only the person who built the package (their Okta identity, the login gate that signed them in, their sign-in session and a 192-bit job id); anyone else, including the owner of the environment, gets a 404. Downloads are `Cache-Control: no-store`, have a sanitised file name and a `Content-Length`, are repeatable inside the window and are all logged. One build at a time on the whole server; a hard size limit of 2 GiB and a free-space check fail a build with a plain reason; the build checks free space before starting (a sync running at the same time can still use space, and a disk that fills mid-build fails the build with a plain message and removes the file). Packages are never part of a support bundle and the pre-upgrade backups do not copy them. The upgrade preflight refuses while a build runs.
- **Security and privacy.** A package holds people's names, email addresses, IP addresses and what they did, is **not encrypted** and **not signed**, and its hashes are unkeyed: the verifier detects accidental or partial change and checks the exported events against the archive's hash chain as it stood at build time; it does not show who produced the events. The server's build log is the independent record. SECURITY.md describes the limits ("Evidence packages").
- **Changed.** The environment details list now also carries each environment's "who can build evidence packages" choice (owners and administrators only). The shared-permission catalogue has a seventh capability.
- **Added.** **The verifier's sha256 is published with each release.** `tools/release.py build` writes `verifier_sha256` into the signed `manifest.json` and the release-notes excerpt and prints a ready-to-paste line; `docs/releasing.md` has the step to put it in the notes and on the signing-key page, and SECURITY.md says where an auditor finds it and how to check it. The cover sheet and the copy inside a package are conveniences.
- **Added.** The upgrade preflight also refuses while a finished package is still inside its download window, and a start-up that finds the packages folder is a symbolic link skips the clean-up instead of following it.
- **Added (docs).** `docs/evidence-package.md` (before you start, building, what to send, what auditors usually ask, what to do when a build is refused; build well before the audit date, no response time is promised), `docs/hosting.md` ("Evidence packages on the server": where packages are kept, disk needs, deletion, backups, uninstall) and SECURITY.md ("Evidence packages").
- **Added (tests).** A package built through the real routes from a synthetic archive passes the verifier as a subprocess under `python3 -I` from an empty directory and fails after one changed byte in the events, a report file or the manifest; per-control row counts equal a direct database count; the matrix covers a build approval never opening Settings, an unlock never building, a viewer without the permission (403), another person's job id, the same person's other session and another login gate's issuer (404), an expired download (410), a hosted build without step-up (202, nothing started) and a local build at once; unacknowledged gaps and a period with no coverage are refused; one build at a time; the support bundle never reads the packages folder; clean-up at start-up and when the window ends; the frontend flow including the MFA round trip that keeps the period and the acknowledgement. A performance test (`OPA_PERF=1`) times one 1,000,000-event build.
- **Known limitations (evidence packages).** (1) Not yet run against a real Okta org, a real nginx or a browser. (2) Additional login gates may build and download packages (intended). The control is the capability: a per-user grant for that gate's issuer, or the environment-wide setting. "Owner and people this environment is shared with" allows every person who sees the environment, through any gate; to keep packages to the main gate, leave the setting at owner only and grant per user. (3) Coverage before the first recorded sync or import rests on manifest windows and is labelled inferred; pruned days before the first recorded prune rest on the audit log or the retention setting. (4) Only one framework (SOC 2, proposed) is available. (5) The page is built from today's components; the redesign is 5.54.0. (6) A package is not redacted: choose a shorter period to share less. (7) The status route answers an expired package with `status: expired`; only the download answers 410. (8) The environment form's choice is required in the form, not by the server: a save without it leaves the stored choice unchanged (new environments start as owner only unless an administrator changed the global default). (9) The verifier needs about 650 MB of memory per million events (streaming it is planned for 5.54.0). (10) A restart deletes finished packages still in their window; the upgrade preflight refuses while one waits, but a scheduled upgrade waits for a running build only 10 minutes.
- **Fixed.** **The in-app upgrade now keeps its steps on screen, and shows the result before the page reloads.** Before, the step list stopped moving at the restart, then the page reloaded the instant the new version answered, so an upgrade looked like a spinner followed by a silent refresh. Now the steps stay as they were while the server restarts; when the new version answers, the page shows "Upgraded to X" with from → to, every step with its time and duration, and the health checks, then reloads on its own after a visible 10-second countdown (a "Reload now" button and a "Keep this summary open" button are there too). It reloads by itself at most once per upgrade.
- **Fixed.** **A locked Updates page is no longer mistaken for a failed or missing upgrade.** If the 10-minute MFA unlock runs out during an upgrade, the page used to freeze or show an error. It now keeps following the upgrade from the limited progress view that administrators always get (step names, times and health check pass or fail; no step details), says that Updates is locked again and that the upgrade is not affected, and shows the result the same way. The success page also lists every step with its time.
- **Changed.** The administrator progress notice (`/api/upgrade/notice`, `run`) now carries the step list (step name, time, duration) and the health checks (id, passed or not) so the above works while locked. Still no step details, check text, backup name or failure text; those stay behind the unlock.
- **Fixed.** **In the Audit Log, `upgrade.check` is now blue like the other upgrade entries.** Only upgrade entries with no administrator behind them were styled; a manual "Check now" or a settings change carries one, so those were plain. Every `upgrade.*` entry now gets the upgrade styling, failures and refusals (failed upgrade or check, rolled back, verification failed, missed schedule, refused request, rejected key revocation, failed local upgrade) stay red, and each entry shows a plain label beside the action name ("update check", "update check failed", "upgrade rolled back", and so on) so the meaning does not rest on colour alone. A test reads the server code and fails if an upgrade action is added without a label.
- **Known limitations (5.53.0 upgrade page).** The 10-second reload countdown and the locked-again note are exercised in tests, not yet on a real server.
- **Added.** **A control catalogue.** Each report's SOC 2 criteria (for example CC6.1), a plain-text methodology note and its known limits now live in one versioned data file, `server/control_catalogue.json`, that ships with the release. Every mapping is labelled "proposed"; nothing is reviewed by an auditor.
- **Added.** A report's detail view lists the criteria it is mapped to under a "Proposed mapping" label, with the sentence "Suggested by this project; not reviewed by an auditor.", then a "How this is calculated" note and a visible "Known limits" list. The report list the server sends carries `controls`, `mapping_status`, `methodology` and `known_limits` for each report.
- **Changed.** **API Token Lifecycle and Credential Rotation moved from Change Management (CC8) to Access Controls (CC6)**, mapped to CC6.1, because tokens and rotated passwords are credentials. The reports list, the Overview's evidence readiness block and the features guide follow. The grouping on report cards comes from the first criterion in the catalogue.
- **Changed.** Report descriptions no longer say a report "proves" a request, or is "Zero Standing Privileges evidence", "device-trust evidence" or "evidence that" accounts stay in sync; they say what the report shows.
- **Changed.** The Okta Admins report's configuration capture note no longer calls the hash chain "tamper-evident"; it says captures are sealed into the same hash chain as the archived log.
- **Added (tests).** The catalogue is checked against the report definitions (every report present, every criterion real, statuses only proposed or auditor-reviewed, file stable-sorted), and a wording test scans the README, security policy, docs, issue forms, tools, server templates and app text for claims this project does not make ("tamper-proof", "tamper-evident", "audit-ready", "certified", "auditor-accepted", "compliant").
- **Known limitations.** The mappings are suggestions. Each report's detail view shows its methodology note ("How this is calculated") and known limits next to the proposed mapping. The Device Management mapping (CC6.1) is a judgement call and is a candidate for auditor review.
- **Added.** **Opening Settings or Updates now asks for MFA on a hosted server.** The first time you open Access control, Shared permissions, Orphaned archives, the environment details or the Updates page (with its signing-key page and the support-bundle download), the wizard sends you through your Okta step-up sign-in and back, then keeps Settings open for 10 minutes. A countdown shows how long is left (amber in the last minute), **Lock now** ends it early, and if it runs out while a form is open the form stays on screen with what you typed and one **Verify with Okta** button carries on: the same dialog reopens with your input put back (the key secret and Okta token are never kept). A save asks for its own MFA anyway. Every save and every upgrade still asks for a fresh MFA, as before; a completed save of an Environments change, the Access control save, the announcement banner, the update settings or an upgrade request also restarts the 10 minutes. The unlock belongs to you and to this sign-in: signing out ends it, and nobody else's session can use it. An application restart (an upgrade) keeps it.
- **Added.** The Audit Log records each unlock (`settings.unlocked`), each lock (`settings.locked`: by hand, by expiry, or by the operator) and, on a computer without a login gate, each opening without MFA (`settings.access_without_mfa_local`, at most once per area per 10 minutes). The Audit Log page shows a plain-language label beside them.
- **Added.** `python -m server.updater settings-unlocks list` and `clear --confirm CLEAR` (run as the application account; docs/hosting.md, "Locked out of Settings") list or end every open Settings and Updates window and write an audit entry. It can only remove access.
- **Added.** The updater's pre-upgrade checks, `setup-second-gate.sh` and the second-site generator now also warn (read-only; nothing is rewritten) about an additional login gate's nginx site that has no step-up location, because its users could not unlock Settings or approve any change. `install.sh --regenerate-second-sites` repairs it.
- **Changed.** **Saving the announcement banner needs a fresh MFA approval** on a hosted server, like every other setting (it reaches every user).
- **Changed.** **Local mode** (no login gate) keeps working without MFA; Settings and Updates now say so in a notice, and the Audit Log records each opening.
- **Changed.** The environment list every screen uses to switch environments no longer carries OPA domains, team names, key IDs, Okta URLs, token flags or sync schedules; the Environments screen reads those after the unlock (`/api/settings/environments`). The screens that refresh when you reconnect an environment to another team watch an opaque token instead.
- **Changed.** The Updates badge, the "update available" line in the footer, the signing-key revocation banner and the upgrade progress notice no longer need the Updates page to be unlocked: administrators get them with the one-line notice.
- **Changed.** The first screen of a new sign-in no longer shows the team name beside an environment shared with you.
- **Security and privacy.** The unlock is enforced by the server on every protected request, bound to your Okta identity, the gate that signed you in and your current login session (a hash of the gate's session cookie; the server never reads its content), and ends 10 minutes after the MFA. Only the action types on an explicit list renew it, and the approval of a Settings unlock can do nothing but open it (it cannot be spent on a save, and no other approval can open or extend it). There is no new cookie, token, nginx location or gate change: the existing step-up flow carries it, and the nginx template, the systemd units and the second-site deny list are unchanged. Tenant host names and key-ID prefixes are no longer sent to every signed-in user on every page. Nothing leaves the server; no new credential, host or scope.
- **Known limitations.** (1) The Audit Log page is readable to an administrator without the unlock. (2) A stolen session used inside an open 10-minute window can read what the signed-in person could read (never change it). (3) An additional login gate's nginx site generated before 5.42.0 must be regenerated by an operator before its users can open Settings. (4) A per-user permission exception being typed is not carried across an unlock (the rest of the open dialog is). (5) The announcement banner dialog is not behind the unlock, only its save. (6) `ocw-updater` does not forward `settings-unlocks` yet (it would change the installed command); use `python -m server.updater settings-unlocks` as the application account. (7) Not yet run against a real Okta org, a real nginx or a browser; see the release checklist.
- **Changed (docs).** Docs brought up to date with the code: the README, features guide, hosting guide, releasing guide, API notes and CONTRIBUTING no longer say the reports are mapped to SOX or ISO 27001 (only SOC 2 is mapped, and the mapping is labelled proposed; the others are planned), no longer give a fixed report count or claim more than the evidence the tool produces, and describe the Overview, Access Explorer, Okta Admins, Audit Log and Updates pages and where the sidebar items are. The README now says which secrets a hosted server keeps on disk and where (the settings file, the session key, the nginx site, the keyring), and that environment details live in the archive database. The page tagline above the reports says the same as the docs.
- **Added (docs).** `SECURITY.md` now lists the deployment modes (including the root-run updater and the root installer), says the installer has had no independent audit, publishes the two release signing key ids and fingerprints with how to verify a release and what to do if a key is compromised, names the project's signing-key page outside GitHub as the second source to check a key id against (the README's installer check points there too), describes the support-bundle route, and states the documented limit that installed Python packages are not covered by the signed manifest (a re-check is planned for 5.54.0). It has a placeholder for the evidence-package limits.
- **Changed (docs).** The hosting guide's backup section is now a full backup-set table (archive, audit log, access control, keyring, settings file, session key, nginx site and certificate) with a restore drill and checks; it also gives the current second-site commands (`install.sh --regenerate-second-sites`) and service name. The releasing guide counts four signing calls, real migration declarations and the default offline platforms; CONTRIBUTING lists what CI runs, the new installer tests, the files that need root-level review and the migration and version-marker rules; the API notes list the Okta reads behind the inventory counts and devices.
- **Added.** GitHub issue forms for a bug report, feedback on an evidence package (with a warning never to paste package data) and a control mapping proposal, and a link that sends security reports to the private advisory route.
- **Changed (tests).** The stored-scan test now derives "another minor version" from the running version instead of a fixed number, so a release bump cannot break it.
- **Changed (tests).** The rollback-safety test now opens the database with 5.52.0's code, the release before this one; it had still been using 5.50.1's.
- **Changed (tests).** A new test keeps the nginx site template, the systemd units and the second-site deny list exactly as released in 5.52.0, so this release cannot make the updater rebuild an install's nginx site.
- **Added.** **An offline verifier for evidence packages** (`tools/verify_evidence_package.py`, one file, Python standard library only; run `python3 -I tools/verify_evidence_package.py package.zip`). It reads the zip without extracting anything, refuses unsafe entry names, checks every file against the package manifest (sha256 and size, nothing missing or extra), recomputes the exported events' hashes and the archive's manifest hashes, checks the chain from the first record to the recorded head, and fails when a sealed event is missing, unsealed or out of order or the matrix counts differ from the report files, prints the zip's sha256 and the chain head to compare with the operator's server-side build log, shows package text as printable ASCII only (a crafted uuid cannot forge a result line), fails on an event outside the period, a seal date that differs from the event, an over-long line or an unsupported compression method, and checks that every report row that names an event (`event_uuid` column) names one in the package. It ends with `RESULT: PASS` or `RESULT: FAIL (...)` (exit 0, 1; exit 2 for unusable input). Legacy, older-format and snapshot manifests, events with no seal and report rows without an event are listed as "not verified", never counted as verified. A pass detects accidental or partial change and checks the events against the archive's chain as it stood at build time; the hashes are unkeyed and the package is not signed.
- **Added (internal groundwork, not reachable from the app yet).** The reading side of the evidence package: the period check (two UTC dates, inclusive), a single-snapshot archive reader that streams every event and report row of a period without a row cap and without being disturbed by a sync that commits meanwhile, the server CSV writer (every field quoted, formula-neutralised with the same test cases as the app's export, an `event_uuid` column on every report), the manifest chain and seal data the verifier needs, day-by-day coverage (covered with events, covered with no events, not covered, pruned by retention, before the archive began, after the last successful sync) and the completeness counts. A 12-month read of a synthetic archive of a million events streams in well under a minute in under 100 MB. Known limitation: runs and prunes before this release were not recorded, so earlier days rest on manifest windows and on the audit log or the current retention setting, and are labelled as inferred.
- **Added.** The archive now records each sync, import and prune (new tables `sync_runs` and `prune_history`, migration 013, rollback-safe: older code ignores them), so coverage statements in an evidence package rest on records: a failed, stopped or unfinished run never counts as coverage, an import counts only for the date range of its rows, and pruned days come from recorded prune runs. Days before the first record are still derived from manifests and labelled inferred. Known limitation: the two tables are never trimmed (one small row per run).
- **Added.** **`docs/evidence-package-format.md`**: the evidence package format v1 for auditors and implementers (files, fields, the three hash formulas with golden values, verification steps, what a pass does and does not show, how to check the verifier's sha256).
- **Added (tests).** Golden hash vectors asserted against the archive code and the verifier; synthetic archives built with the real ingestion code and packed by a test-only packer; the verifier and the chain check agree on intact, edited-event, deleted-manifest, cut-tail, reordered, downgraded, partially pruned, legacy, snapshot and older-format archives; byte changes, extra and missing files and unsafe names fail; a subprocess run under `python3 -I` from an empty directory imports nothing from the application.
- **Security.** In local mode the dashboard now answers only requests whose `Host` is its own address: `127.0.0.1`, `localhost` or `[::1]` with the port it is running on (or a host named in `EXTRA_ALLOWED_ORIGINS`). Anything else gets a short "421 Misdirected request" before any part of the application runs, for every method. This closes the DNS-rebinding route, where a web page on another name that points at your own computer could otherwise talk to the dashboard. Hosted mode is unchanged (nginx sets the host there). The address the launcher opens still works.
- **Security.** The offline bundle is limited to about 1 GB (a package to 64 MB), checked against free disk space before anything is unpacked, and refused with a plain reason if it has a `./` entry. Its packages are kept and swept together with the work directory on a dry run.
- **Changed.** The front-end development server's proxy now rewrites the host to the backend's own, so `npm run dev` keeps working with the new local-mode check.
- **Added.** `get-ocw.sh --from-dir DIR` accepts the offline bundle (`ocw-X.Y.Z-offline.tar.gz` from `tools/release.py build-offline`), alone or next to the loose release of the same version. The release inside is verified exactly like a downloaded one, the bundle is unpacked with a fixed set of names (no links, no other paths, size limits), and its Python packages are installed with `pip --require-hashes` against the signed `requirements.lock`. An explicit `--wheelhouse` still takes precedence. Two bundles, a loose release of another version, or a bundle with unexpected contents are refused before anything is installed.
- **Changed.** The installer creates its directories with their final permissions at once (`mkdir -m`), removing the short window in which an empty directory had the default permissions.
- **Fixed (tests).** The nginx template tests no longer depend on timing: they wait until nginx really listens on every port, stop with nginx's own error text if it exits or never listens (before, the wait gave up silently and the test then failed with a refused connection), and never reuse a loopback port within a run.
- **Fixed.** The error text for a bad version in the installer renderer now gives a neutral example (`MAJOR.MINOR.PATCH, for example 5.53.0`).
- **Known limitations.** (1) The local-mode host check refuses an empty or repeated `Host` header, so a very old HTTP/1.0 client that sends none is refused. (2) A server on the upgrade layout still cannot install packages from the offline bundle through the updater; `get-ocw.sh` on a fresh install can. (3) The offline-bundle path with `get-ocw.sh` was tested with fake packages, not with a real bundle on a real server.
- **Fixed.** **A report's CSV export is complete: no more silent cut at 1,000 rows.** The CSV on a report card and on a report's page now comes from the server (`GET /api/environments/<name>/reports/<report>/export.csv?since=&until=`, UTC days, inclusive), which writes every event of the range from one consistent read of the archive. Before, both were written from a list capped at 1,000 rows, and the card's file said nothing unless a toast appeared afterwards. Same permission as viewing the report (`view_archive`); it does not need the Settings unlock; each export is recorded in the Audit Log (`report.csv_exported`: who, environment, report, range, number of rows; never event content). If the export fails you see an error and no file is written.
- **Changed.** The report card's export says its range on the button: the last 90 days (UTC), the same window a report opens on, instead of "all time"; open the report to choose another range. The report page's **Export CSV (whole range)** covers the date range on screen and does not apply the table's filters (it says so). The Markdown export stays made from the rows on screen; its button is labelled that way, and when the list was cut or filtered a note and the file's own heading state how many of how many events it holds. The server's CSV file has the same columns as before plus `event_uuid`, every field quoted, and the Timestamp in UTC (the old file used the browser's locale).
- **Fixed.** **"Export all" (reports page and Overview) no longer writes a partly cut file and warns afterwards.** If any report holds more events than it can list, it now writes nothing and says which reports, before any file is made. A failed request shows an error instead of nothing (the reports page had no error handler).
- **Known limitations.** The server builds the file before it sends it (an anonymous temporary file in a `tmp` folder of the data directory, owner-only, removed afterwards; below 256 MB of free disk space the export is refused with a clear message), so a very large export starts to download only once it is built; a hosted server's proxy read timeout (60 seconds by default) bounds how long that may take. The resource history's export (Resources tab) is still made from a list capped at 1,000 rows and its banner says so.

5.52.0 — **One command installs a server (`get-ocw.sh` verifies the signed release before anything is installed and leaves a running backend and nginx site waiting for your Okta settings), the stored-scan safety check and the refresh are hardened, and small fixes from testing.**
A minor release. The one-line installer leads; the bullets labelled "one-line installer" describe it. The rest (the hardening, the refresh and Updates page fixes) uses no new credential, host or scope, and there is no database change (no migration). The stored OPA scan is tied to the release's minor number, so the first refresh after this upgrade reads OPA again instead of reusing the scan stored by 5.51.
- **Added: one-line installer.** `curl -fsSLO https://github.com/ItsGambit/opa-compliance-wizard/releases/latest/download/get-ocw.sh && sudo bash get-ocw.sh` on a clean Debian 12 or newer or Ubuntu 22.04 or newer server (x86-64 or ARM) checks the system (systemd, Python 3.9+, SQLite 3.35+, disk), looks for an existing install, downloads the release and its signature into a root-only work directory, checks for a published key revocation, **verifies the signature with a verifier of the project's own (Python standard library; no `minisign`, no extra package) before the release is unpacked or anything is installed**, unpacks it with every file checked against the signed manifest, shows the plan (the release's own installer in dry-run mode) and asks once. The file is downloaded and then run, not piped into a shell; its body is inside functions so a truncated copy does nothing. `--dry-run` does a real download and verification and changes nothing; `--version X.Y.Z` names a release (a mirror, `OCW_RELEASE_BASE_URL`, must name one: a mirror cannot choose what is installed); `--from-dir DIR` installs from the release file, its signature and an optional `revocation.json` brought over by hand; `--allow-older` permits a release older than the installer's own (otherwise refused).
- **Added: one-line installer.** `get-ocw.sh` is generated for each release from `server/get-ocw.sh.in` and published, signed with the release key, next to it (five assets per release: the tarball, its signature, `manifest.json`, `get-ocw.sh`, `get-ocw.sh.minisig`; the manifest lists `bootstrap_sha256`). `tools/release.py build` renders it, `sign` signs it (four KMS `Sign` calls per release now, not two) after checking that it is exactly what the tagged template, verifier and key list render, and `verify --bootstrap` re-renders it from the tarball and compares byte for byte. The verifier inside it is a byte-for-byte copy of `ocw_crypto.py`, `ocw_trust.py` and the new `ocw_bootstrap_verify.py` (a test compares them), and the safe unpacker was lifted into that module so `server/updater/verify.py` and the installer use one copy.
- **Added: one-line installer.** **`server/install.sh` fresh mode now makes the server work.** It creates the application account (`--create-app-user`, default `ocw`: a regular account with its home under the data directory, shell `nologin`) and turns on lingering; writes `/etc/opa-compliance-wizard.env` (mode 0600) with `DEPLOYMENT_MODE=hosted`, three generated secrets, the allowed origin and the Okta settings as commented lines; writes the login gate's session key; installs the two application units with the account's real numeric id (the unit templates use `__APP_UID__` instead of a hardcoded `/run/user/1000`); makes the nginx site from the release's template for `--server-name` with the proxy secret and a certificate (`--cert FILE --key FILE`, or a temporary `--self-signed` one, the interactive default; `--yes` must choose explicitly) and loads it after `nginx -t`, putting the old state back if nginx refuses; starts the backend and checks it (active, no restarts, `/api/version` from a new process, `/healthz` through nginx). The login gate is installed but neither enabled nor started: it needs your Okta settings (an enabled, unconfigured gate crash-loops at every boot); the end of the run prints `sudo systemctl enable --now opa-auth-gate`, and the end of the run prints the exact steps. `--no-nginx` skips the site and says where the template is; `--backend-port N` moves the application's loopback port. A verified release's provenance is recorded (`--release-info`; `ocw-updater status` then shows the key that signed it) and verified key revocations are applied to root's trust list and kept for the application (`--revocation FILE`).
- **Added: one-line installer.** **Existing installs are respected.** A server that already runs the upgrade layout is left alone (status printed, nothing changed; `get-ocw.sh --refresh-updater` refreshes the updater, units and command from a release); an in-home install is migrated with the existing checks and rollback after two confirmations; an interrupted fresh install is resumed by running the same command again, and nothing under the data directory or the settings file is ever overwritten. **`--uninstall --keep-data`** (typed `UNINSTALL`) removes the services, the `ocw-updater` command, `/opt/opa-compliance-wizard`, the staging account and the nginx site, and keeps the data directory, settings file, session key, TLS files, application account and packages; removing the data stays a manual step (docs/hosting.md, Uninstalling).
- **Added: one-line installer.** Every run writes `/var/log/ocw-install/<time>.log` (directory 0700, file 0600) with everything it printed; exit status 0 done, 2 refused and nothing changed, 3 failed and everything put back, 4 failed and an operator must act. Unsupported systems are refused with the reason before anything changes: the Red Hat family (RHEL, Rocky, Alma, Fedora, Amazon Linux) is recognised and refused, as are Debian 11 and older, Ubuntu 20.04 and older, Alpine, systems without systemd as PID 1, and any system without `/etc/os-release`.
- **Changed: one-line installer.** `server/install.sh`: every refusal before a change exits 2 (it was 1), a failure after changes began exits 4, a rolled-back migration exits 3; the confirmation prompt reads the terminal, not standard input (so a piped run cannot answer for you); `--help` prints the whole header; `start-headless.sh` honours `OPA_BACKEND_PORT`; the unit templates take `__APP_UID__`, `__APP_DIR__` and `__APP_USER_HOME__`; docs/hosting.md says what the installer does and keeps the manual steps for other distributions.
- **Fixed.** **A refresh no longer adopts a scan or a System Log sync that was already told to stop.** When a part ran past its time limit, the job ended while the scan or sync was still unwinding in the background; a refresh started right then attached to it and ended as a stop or a timeout too. It now waits for the stopping run to exit (up to its own time limit, and a Stop ends the wait) and runs a fresh one. A scan or sync that is running normally, with no stop asked, is still attached to as before.
- **Fixed.** **A Stop that lands just before a time limit is recorded as a Stop** (within the one-minute stop grace), not as a timeout, so the Overview does not count it towards "the System Log sync timed out N runs in a row". That counter now also resets after any run of the System Log part that did not time out (a failure or a Stop as well as a success), so it counts runs in a row.
- **Fixed.** **Sync now (and Refresh) while only a System Log sync runs** no longer shows a red "Could not start the refresh" with a sentence that did not say what to do. Nothing is wrong and nothing is lost, so it is a plain notice: "A System Log sync is running. Sync now can start the full refresh when it finishes (usually within a few minutes)." The Overview's menu items and the Access Explorer's Refresh OPA scan say the same for their own part ("... The OPA scan can start when it finishes (usually within a few minutes)."). The request is still refused, not queued.
- **Fixed.** **The Updates page and `ocw-updater status` no longer show a "latest stable" release older than the one installed.** When the last check was made before this version was installed, the page says "Not checked since this version was installed — Check now" (badge "Not checked since upgrade"); when the check was made after, it says "Up to date as of the last check (<time>); the last check saw <version>". `ocw-updater status` adds "older than installed, check again" to its latest-stable line. The updater's own version is now 5.52.0.
- **Fixed.** **`tools/release.py build` printed a signing command that no longer exists.** It now prints the KMS command (`release.py sign <tarball> --signer kms --kms-key alias/ocw-release-primary --aws-profile <profile> --require-minisign`), and `sign` without boto3 says that boto3 is needed for the maintainer's signer only (never by the app) and how to install it into a separate virtual environment.
- **Security and privacy: one-line installer.** No option takes a secret and none is ever printed or logged: the settings file and the session key are created in-process with their final mode (0600 / 0640) before the first byte is written, the nginx site that carries the proxy secret is written 0640, no secret is in a command line or an environment variable, `set -x` is switched off, and a proxy address is never copied into a world-readable file. Downloads are https only (plain http only to a loopback host), follow redirects only to the release hosts (or only the mirror's host), are capped in size, are written to `.part` files and renamed when complete, and a body shorter than announced is refused. The signature, trusted comment, file name, version, sha256, manifest, the version inside, the key list the release carries and its key's role and status are all checked before the tarball is opened; the tarball is hashed again after it was unpacked, so a file swapped during the run cannot be what was installed. A key revocation (signed by the standby key) is applied before the release is checked; an unreadable, replayed, forged or malformed revocation file is reported and ignored and never blocks an install; if no revocation source can be reached the run says so and asks (`--yes` then needs `--yes-no-revocation-check`). The README states what is and is not trusted: the first file is trusted on TLS and the project's GitHub account unless you verify it with `minisign` (commands in the README); no independent third-party audit has been performed.
- **Security and privacy.** The stored-scan safety check is tighter. (1) Keys named `api_key`, `apikey`, `secret_key`, `access_key` and `passwd` are dropped at any depth, like the other credential-named keys. (2) A name field's lenient treatment (a long name-like string is allowed) now covers a string or a list of strings directly under it, not an object nested below it, so a long random secret hidden in a nested object under `labels` or `tags` now refuses the scan instead of being stored. (3) An Okta API token is recognised at 40 to 44 characters after its leading `00` (it was exactly 40), still with word boundaries, so a 40-character SHA-1 and a 64-character hex digest are still stored.
- **Fixed: one-line installer.** Found by running it on real Debian 13 servers. (1) The release tree and its virtualenv were unreadable to the application account when the installer ran under `umask 077` (as `get-ocw.sh` does); `install.sh` now sets its own umask, keeps every secret file at 0600/0640, and refuses to start the service if the account cannot run the release. (2) The root-run updater created its handoff copy, history file, support bundles and self-update directory with whatever umask root had, so on hardened servers (umask 077/027) `ocw-updater stage <file>` failed for the staging account; they now get their intended modes whatever the umask. (3) After a rolled-back migration the new layout stayed behind and the next run said "already installed"; a rollback now removes the `current` link and the next run offers the migration again. (4) The login gate is installed disabled (an enabled, unconfigured gate crash-looped at every boot). (5) The key revocation is kept in a root-owned directory (not in an application-owned one) and the application's own key list is updated from the release directory, as the printed `sudo ocw-updater keys apply-revocation FILE` does. (6) Debian's `default` nginx site is taken out when the installer installed nginx itself; otherwise the end of the run mentions it. (7) The work directory is removed after a failed or interrupted run (the log stays), the revocation line says "NOT checked" when a source could not be reached, and the plan is printed once.
- **Known limitations: one-line installer.** (1) **Run end to end on a real Debian 13 x86-64 server only; Ubuntu and ARM (aarch64) are covered by automated tests, not yet by a real-machine install.** (2) Red Hat family systems are refused; follow docs/hosting.md by hand. (3) The offline bundle is not accepted by `--from-dir`; bring the release file, its signature and use `--wheelhouse`. (4) The Okta settings, the client secret and the admin-check token are still entered by hand (the run prints the steps). (5) Removing the data after `--uninstall --keep-data` is manual. (6) With the login gate stopped, the site answers HTTP 500 instead of a 'starting' page (the nginx template is deliberately unchanged in 5.52.0, so no existing install re-bakes its site on this upgrade). (7) The first file, `get-ocw.sh`, is trusted on TLS and the GitHub account unless verified with `minisign`; the page that would publish the key id independently of GitHub does not exist yet, and neither does the `revocation` release (both are go-live items). (8) `--backend-port` other than 8766 is accepted for a fresh install but the second-gate tooling still assumes 8766. (9) The venv's contents are not covered by the signed manifest (unchanged since 5.47.0); `pip --require-hashes` is what protects them. Also: (10) A Stop is honoured over a time limit for one minute; a part stopped but still stuck inside one call to OPA or Okta after that minute is recorded as timed out, as before. (11) A scan or sync started by an older browser tab (not by a refresh) cannot be told apart as "stopping", so a refresh still attaches to it.

5.51.0 — **One Refresh for everything, and the OPA scan is stored: the Access Explorer opens instantly with an "as of" time, every refusal says what happened and what to do.**
A minor release. Everything new is read-only against OPA and Okta, uses the credentials the environment already has (no new credential, no new host, no new scope), and runs only when you select **Refresh** or **Sync now**, or on the daily schedule.
- **Added.** **One Refresh.** The Overview's **Refresh** (a split button) runs the OPA scan, the Okta scan (admin roles, lifecycle status of OPA users, inventory counts, sign-in figures) and the System Log sync as one job per environment, with a progress card that shows each part's state, step and outcome. One part failing, being refused or timing out never hides the others ("2 of 3 parts completed"), and a failed part keeps its message and a **Retry this part**. A second click attaches to the running job (a request for a part the running job does not include is answered "A refresh of System Log is running. The OPA scan can start when it finishes." instead); **Stop** asks it to stop at its next checkpoint. The menu runs a single part (OPA scan only, Okta scan only, System Log only) and holds **Verify the chain**.
- **Added.** **The OPA scan is stored** in the local archive (one replaceable row per environment, compressed). The Access Explorer opens at once from it, also after a restart, and says when it was read ("OPA scan as of 21 Oct 2026, 02:20 UTC, 6 h ago") with a **Stale** badge from 24 hours and a **Very stale** badge from 7 days; **Refresh OPA scan** reads OPA again, and removing a user from a group updates the stored scan ("Edited since the scan"). The Overview, the cross-checks and the Okta Admins report use the stored scan too, so they no longer ask you to open the Access Explorer first.
- **Added.** **Daily sealed OPA access state.** Once a day (at most every 20 hours), from the scan just read and with no extra call, the refresh seals one record per user, group and policy (names and e-mails of people, ids for resources) plus counts into the evidence chain, so "who could reach what on that date" is evidence. Listed, compared and exported with the other snapshots (the list needs View archive; opening, comparing or exporting one also needs Live read); never pruned; removed with the environment's archive. The Okta Admins page lists them as "Daily OPA access state".
- **Added.** Overview: the sources strip shows the stored scan's time, age and counts, the scheduled refresh (time and last outcome), and a banner line when the last scheduled refresh did not read OPA. Archive viewers (View archive and Live read on the environment) can now open the Overview and see its counts; the lists of names stay administrators-only and the counts show "list: administrators only".
- **Fixed.** **A refused OPA service key no longer breaks the Okta scan, and is no longer reported as an internal error.** When OPA refused the key exchange (HTTP 401 or 403) the OPA part showed "Internal error (reference …)" and the Okta part failed the same way with its steps left pending, although Okta was fine. The OPA part now says "OPA refused the service key when exchanging the key for a token (HTTP 401). Nothing was changed: the scan from <time> is still shown and stored. To fix: open Environments and check the service key…" (a network failure or a 5xx is an ordinary error with a plain message), and the Okta part no longer needs OPA at all: admin roles and Okta counts are recorded, and the steps that need OPA's scan say so. `ocw-updater status` now labels an earlier staged release with its own version.
- **Fixed.** **A newer release can be checked for and installed at any time, also in the 24 hours after an upgrade.** While the rollback window was open, the Updates page hid the installed-version card (with Check now) and the update-available card. The success cards now stay at the top, and the installed-version card and any available update follow them. The update card says "Upgrading now replaces the rollback to <previous> from the last upgrade: afterwards you can roll back to <current> instead." This matches the updater, which never held an upgrade back for the rollback window (new tests pin it, and that the rollback afterwards goes to the version that was running).
- **Fixed.** **A Stop or a timeout of the System Log sync no longer restarts at the next poll.** A stopped run is recorded as "cancelled" and one that hit its time limit as "timed_out" (neither is shown as a failure of Okta); the daily schedule waits one hour after either, like after a failure, before trying again, so a run that keeps timing out cannot hit Okta and OPA every five minutes and a person's Stop is not undone. A manual Refresh is never held back. The Overview banner stays quiet after a Stop and says the System Log sync timed out N runs in a row once it has happened on two runs in a row (a finished run clears it).
- **Fixed.** **A token pasted into free text is now caught.** The stored-scan safety check recognised an Okta API token or a JSON web token only when the whole value was the token; "SSWS <token>", a full Authorization header or a sentence containing one was stored. Both shapes are now found anywhere inside a string, under a name field or not, and still refuse the scan (the message names where, never the value). An Okta token is exactly 42 characters, so a 64-character hex digest that happens to start with 00 is no longer mistaken for one.
- **Changed.** Users view, as in the approved design: the summary line in the user's card now carries the counts ("3 groups → 5 policies → 38 servers, 2 secret folders, 1 SaaS account"); the count tiles, the Filter menu and the per-user CSV/MD buttons that sat under the list are gone (the toolbar's Export CSV and Export Markdown export the whole Access Explorer), and the note that policy grants come from the stored scan appears once, in the user's card. A refresh that completes every part now says "all three parts completed" everywhere.
- **Changed.** **Sync now** in the footer runs the whole refresh (the same job as the Overview's **Refresh**), attaches to one that is already running, shows its progress in a toast with a link to the Overview off that page, and the footer shows the last refresh and its outcome. Its permission gate follows the parts: Sync now and Live read. The sync settings dialog's own button is now **Sync System Log now** and runs the System Log part only. No screen calls the old `sync/start` route any more (it still works for existing tabs and scripts, as the System Log part only).
- **Changed.** The daily schedule runs the same job ("Daily refresh"): the OPA scan runs on every scheduled run. The OPA scan and the log sync run side by side; the Okta scan follows the log. Each part has its own deadline (45, 90 and 30 minutes) and a part that runs out keeps its previous data. A failed OPA part alone does not delay the next day's run. The admin capture and the inventory point are forced by a manual refresh and keep their cadence gates on scheduled ones. `ocw-updater` waits for a running refresh, OPA scan included.
- **Changed.** **Every message says what happened, whether anything changed, and what to do.** A refused OPA scan names the section and the real HTTP status and says the previous scan is kept; a System Log refusal or stop says the events fetched before it are saved and the next run continues; times carry their time zone; the banner for a failing sync depends on how long ago the last success was (Okta keeps 90 days: "still inside the window", "leave the window in N days", or "no longer available from Okta, the archive has a gap"); empty states point to **Refresh** instead of the Access Explorer; "Daily sync" is now "Daily refresh".
- **Changed.** **The updater's `tree_mismatch` is split in two**: `release_files_mismatch` (a prepared file differs from the signed release, is missing or is extra; an extra file now has its own message) and `environment_unexpected` (the release's Python environment has something the updater does not expect, such as a link outside the release or group-writable file). The old code stays valid for earlier history. The updater writes what happened, whether anything changed on the server (one of three fixed sentences) and what to do into the run's state, its history and its refusals, and `ocw-updater` and the Updates page print those same words, with the raw code second; every reason code has a sentence (a test iterates the set) and every command in a next step is checked against the real command line. The wording no longer talks about tampering or attacks for conditions that are not security findings.
- **Added.** On Windows the app warns (in the log and in About) when its data folder is one other users of the computer can read (`C:\Users\Public`, `C:\ProgramData`, the root of a drive, a network share); move it with `OPA_DATA_DIR`.
- **Added.** A scan, sync or capture can be stopped between steps (between resource groups, projects, users, policies, System Log pages and principals) instead of only running to the end; a stopped System Log sync keeps its saved position and the next run continues from there.
- **Accessibility.** The split button is a real menu button (arrow keys, Home, End, Escape returns focus, Tab and an outside click close it); a control that is off for lack of a permission stays focusable and its reason is read out (`aria-disabled` with a description) instead of living in a tooltip; each part's end state is announced once in a polite live region (not every step); every step icon has its state as text; the as-of explanation is attached to its label and button; the secondary text colour is slightly darker in both themes (about 5:1 contrast; this touches every screen); spinners hold still under "reduce motion"; refresh toasts stay at least 10 seconds.
- **Security and privacy.** What the stored scan holds is listed in the README's data table: names and e-mails of OPA users, group names and roles, resource names, and the Okta device fields the Resources tab and its exports show (display name, platform, manufacturer, model, OS version, serial number, registration date, management state, secure-hardware and disk-encryption flags, authenticator enrolment names and status, and the Okta user ids bound to the device); other device fields are dropped before anything is written. Secret values, service-user key secrets, the OPA service key and the Okta token are never stored: keys named like credentials are dropped at every depth before anything is written, and a scan that still contains a JWT- or Okta-token-shaped value, or a credential-shaped value outside a name field, fails and stores nothing (audited as `access_scan.failed` with the key path, never the value); a token-prefix-shaped value inside a name field (name, hostname, description and the like) is replaced with "[redacted]" and the scan continues (audited as `access_scan.redacted` with the key paths, and shown as a warning on the Access Explorer). The stored scan is deleted with its environment (also at start-up if an older release left one behind), is never exported as a file, and is served only to callers with Live read. Refresh audit entries carry counts, seconds and outcomes only: no name, e-mail, host or URL. No step-up approval is added: every part is a read against OPA and Okta and a write only to the local archive, like Sync now today. Overview counts for archive viewers contain no names.
- **Changed.** **Four existing screens now match the approved design.** (1) The Overview's controls are one row (Environment, As of, Export…, PDF for leadership; Export… is a menu holding the CSV and Markdown exports and the paper size) and the "Connected:" line is gone from that page. (2) The Overview's tiles use the design's wording and layout: Okta role names written out ("3 Super · 2 Organization ..."), a unit beside the figure ("days held", "to review"), count links with a list icon to the Okta Admins report, the Access Explorer's Users view and the Service Accounts dashboard (administrators only), a chain "intact" badge on the evidence tile, the key figures of the state paragraph in bold, and a figure that cannot be read (Okta refused the admin roles) is a plain sentence with the Okta error code instead of "Not readable" in large type. (3) The sidebar lists **Okta Admins** as its own item after the Access Explorer. (4) The Access Explorer's Users view has a searchable list of people in a 300 px rail on the left (keyboard: arrow keys, Home, End, Enter) instead of the dropdown, with the selected person's detail beside it: name and badges (the admin role through a group, the Okta status when a lookup was run), the summary line, the Resource evidence button, and a table of the policies that reach them (Policy, Via group, Grants, Conditions); the existing resource list with last-accessed lookups stays below it, and the Access Explorer's header has the same Environment control as the Overview. The rule for who sees **Okta Admins** in the sidebar is unchanged from 5.50 (no gate of its own); only its position moved. Compliance Reports no longer lists Okta Admins as a sub-item.
- **Upgrade note.** No installer step is needed on the updater layout: the Updates page (or `sudo ocw-updater apply 5.51.0`) installs it, and the updater then updates itself to 5.51.0 from the verified release (tested from 5.50.1). Optional: running `sudo bash server/install.sh --refresh-updater` from the unpacked release first makes this one upgrade report its own steps with the new wording. The database gains a table for the stored scan and a column for the last refresh (migration 11, rollback-safe: the previous release ignores both; a scan left behind by a rollback is removed at the next start).
- **Known limitations.** (1) **The archive is not encrypted by the app** (names, e-mails and the stored scan sit in `audit_store.db` like the archive always has): keep the data folder on an encrypted disk (FileVault, BitLocker, LUKS); application-level encryption is on the backlog. (2) A scan larger than 96 MB (a very large tenant) is kept in memory only and read again after a restart; the refresh says so. (3) The command-line reports build what they need and do not use the stored scan. (4) The Service Accounts and Secrets Access reports keep their live reads. (5) Not run on a real Windows machine: the location warning is tested with Windows path rules on any host. (6) A refresh of every environment at once is not offered (each has its own credentials and rate budget). (7) The daily access-state record keeps resource ids only: a resource's name on a past date is not kept (the stored scan holds today's names).

5.50.1 — **Fix-only: the updater accepts Python 3.14's extra interpreter link, so upgrades through `ocw-updater` work on Python 3.14 servers.**
A patch release with two fixes in the root-owned updater. Nothing in the web application changes.
- **Fixed.** **Upgrades through the updater were refused on servers running Python 3.14** ("failed before anything was switched: tree_mismatch — .venv/bin/𝜋thon is a link that leaves the release directory"). Python 3.14's virtual environments add a second name for the interpreter, `𝜋thon`, next to `python`; the updater's check allowed only `python…` links to point at the system interpreter. Interpreter links are now judged by what they resolve to, not by their own name: any link in `.venv/bin` (`python`, `python3`, `python3.14`, `𝜋thon`, …) may point to the base interpreter, meaning an executable named like a Python interpreter either under `/usr` or among the interpreters in the directory the virtual environment records as its home (`pyvenv.cfg`), so a Python installed in `/opt`, `/usr/local` or a framework build works too (free-threaded `python3.14t` builds are recognised as well). Any other link leaving the release is still refused. A new test builds a real virtual environment with the Python that runs the test suite and runs the updater's check on it, so every supported Python's real layout is checked on every change. The refusal happened before anything was switched, so no install was affected beyond the upgrade not starting.
- **Fixed.** `ocw-updater status` no longer shows "IN PROGRESS" after a maintenance action such as applying the nginx template: a state with no step and no result now reads "no upgrade in progress". It never blocked upgrades.
- **Upgrade note.** The fix is in the updater itself, and the installed updater runs its own (older) check, so on the updater layout refresh it first from this release: unpack it and run `sudo bash server/install.sh --refresh-updater`, then `sudo ocw-updater apply 5.50.1`. A 5.50.0 attempt refused by this bug is recorded as failed; it does not block 5.50.1.
- **Known limitations.** Unchanged from 5.50.0.

5.50.0 — **Foundation and first Okta insight: an Overview home page for administrators, an Okta Admins report, a lifecycle cross-check, tamper-evident configuration snapshots, and a System Log sync that no longer skips late events. Existing installs keep working with no action.**
A minor release. Everything new is read-only against Okta, uses the environment's existing Okta API token (no new credential, no new host), and reads nothing until you open a screen or run a sync.
- **Added.** **Overview**, the new first item in the sidebar and the home page for administrators (everyone else still lands on Compliance Reports): where each figure comes from and when (Okta snapshot, archive, evidence chain, OPA access model), a paragraph written from the figures (also the first thing in the one-page PDF), six tiles, trends (admin role holders per snapshot, Okta admin grants and revokes per week, OPA access requests per week), the cross-checks C1 and C5, Okta sign-ins and MFA by week and factor class for everyone and for privileged people, inventory over time (OPA and Okta counts per daily snapshot with 7-day, 30-day and since-first change), an As-of picker over the snapshots, evidence readiness with Export all reports, a counts-only CSV or Markdown export and a **PDF for leadership** (A4 or Letter, always light, counts only, printed from a new window). A count that stands for people opens a drawer with the names; opening it is audited. **Okta Admins** report (Compliance Reports): who holds an administrator role in Okta, as of any date there is a snapshot for, with role, scope (group or app targets, resource set, custom-role permissions), standing or time-bound access, the privilege events the archive holds for them, and a status of active, removed or unknown between snapshots; CSV and Markdown export. It lists users with a direct role assignment. It also lists which of those people hold an OPA admin role (separation of duties), matched by login or e-mail, as candidates for review. **Cross-checks** page with the first check, **C1**: the Okta status of every OPA user and Okta service account, flagging those whose Okta user is deprovisioned, suspended or missing; the same flag appears in the Access Explorer Users view. **Configuration snapshots**: every capture is stored, sealed into the same hash chain as the archived log (deep integrity verifies them; deleting an environment's archive removes them; they are never pruned), with a history list, a comparison between any two snapshots, and a JSON export carrying the hashes. A capture is taken after each sync (at most every six hours) or on demand with **Capture now**; a refused capture is recorded too. Daily **inventory counts** (counts only, no names) of everything the product models on the OPA side and of Okta users, groups, apps, policies by type and admin role holders, and **weekly sign-in and MFA figures** by factor class from the archive (FastPass, passkey, smart card, Okta Verify, SMS, voice, email, other), phishing-resistant share, failure rate, for everyone and for privileged people, are recorded for the Overview. The Overview endpoint is admin-only, audited, and never available through an additional login gate; the names behind the privileged figures are on a separate audited endpoint. System Log events can be found by transaction, session and API token through new indexed fields. Audit-log entries: `okta_admins.report_read`, `okta_admins.report_exported`, `okta_snapshot.captured`, `okta_snapshot.failed`, `config_snapshot.exported`, `cross_checks.read`, `overview.read`, `overview.privileged_read`, `overview.people_read`. A failed automatic capture after a sync is audited as `okta_snapshot.failed` with its trigger, and the daily inventory capture records how long it took.
- **Changed.** Daily sync now follows Okta's System Log `next` links from a saved cursor ("polling" mode, as Okta's query guide recommends) instead of walking one day at a time; the first sync on a new environment still backfills 90 days day by day and then switches. A `since` older than Okta's 180-day limit is moved inside it instead of failing. A System Log request that Okta times out is retried with a smaller request. Upgrading needs no action: the first sync after the upgrade continues from your existing watermark (an hour of overlap, de-duplicated by event id), so nothing is skipped and nothing is stored twice. Database migration 10 adds the new tables and columns; it is declared not rollback-safe because older code cannot verify a snapshot in the chain (restore the pre-upgrade archive copy to go back).
- **Fixed.** **Verify now reports curated events that are stored but not sealed (for example after an interrupted sync), and the next sync seals them.** A sync that was killed mid-run (a restart, a crash) could leave events in the archive that no evidence-chain entry named, and the deep integrity check still said "intact". The deep check now says how many events are stored but not sealed (it calls it pending, not broken, while a sync is running right now), and the next sync seals them first in a recovery entry (source "sync_recovery", with the count and the published range) so the chain says plainly what happened. Versions 5.49.0 and earlier had the same gap (they sealed once at the end of a run); events they stored before the first sealed run of an old chain are not claimed. **A slow Okta no longer makes a sync grind.** After a timeout the first-run backfill grows its window back by at most one and a half times and never to a size that already failed in that run, and a run that has met too many timeouts stops as "partial" and carries on next time; a page size shrunk by a timeout is no longer saved in the System Log cursor, so later healthy runs use the normal size; and a run that continues from its saved cursor no longer reports a `since` it never used. **An environment name can no longer inject Markdown into an export**, and **a failed background capture is audited by its error class and status only** (the message carries the request URL, which names the OPA team or the Okta host). **Small honesty fixes.** An Okta count that hit its 50,000 stop is shown as "≥ N" and described as a lower bound where the number is. The lists of privileged people behind the MFA tiles now follow the As-of date (and the SMS or voice list covers the same last five weeks as its tile). The sync result reports its mode as "bounded+polling" for the first run (a 90-day backfill plus one polling pass). The export log refuses an over-long As-of value. **A token that cannot read admin roles is no longer asked every six hours.** After a refused or failed automatic capture the next automatic one waits 24 hours (Capture now is never held back). **Retention now also deletes the per-person weekly sign-in counts** for weeks older than the retention window (they used to outlive the events they were counted from; the all-people totals hold no names and stay). **The lifecycle cross-check no longer reports people as missing from Okta when their OPA e-mail differs from their Okta login.** It now looks a person up by login first and by e-mail second, and a "not found" row names both ("no Okta user with login X or e-mail Y"). **Evidence completeness: the old sync could miss an event for good.** Okta persists some events long after their `published` time; the previous day-by-day walk had already moved past that day and never fetched them, and they aged out of Okta's 90-day window. Polling mode reads events in the order Okta stores them, so they are archived. Events archived by an earlier version are unaffected; events Okta persisted late and the old sync missed cannot be recovered.
- **Security.** Snapshot comparison and export need "Live read queries" as well as "View archived reports" on a shared environment, except for the counts-only inventory snapshots, so a viewer who may not read the OPA roster cannot read it from a snapshot. Read-only: no write to Okta beyond today's optional group creation; no `manage` scope is needed. No new outbound host (only your Okta org). Pagination links are followed on your org's origin only; a link to another origin or another endpoint is refused. Ids are percent-quoted into request paths. Snapshot, inventory and aggregate data are included in the environment purge. A stored polling cursor is only used if it is a System Log path of this org. The second-gate rules gain `/api/overview` (run `sudo server/install.sh --regenerate-second-sites` on a server with additional login gates; the installer's notes now name every denied route).
- **Privacy.** A snapshot of Okta users keeps only id, status, login, e-mail and first/last name: the `credentials` object and every other profile attribute are dropped before anything is stored, and no token appears in a snapshot, log line or message. Inventory snapshots hold counts only. The weekly sign-in tables hold, per person and week, counts of sign-ins and factor classes (the archive already holds those events); they are used for the privileged figures and are removed with the environment's archive. See "Data the Okta Admins report holds" in the README.
- **Known limitations.** Overview: it is for administrators only (the counts endpoint is admin-only, so other archive viewers still land on Compliance Reports); the Environment control shows the active environment (switching is in the Environments dialog) and there is no all-environments roll-up table; the "OPA access requests" chart shows requests created, resolved and expired because Okta's log does not record approve or deny decisions; the evidence readiness table has no "last exported" column (report exports are made in the browser and are not recorded server-side) and its pack period is the one set on each report; the lists of people cannot be exported from the Overview (no step-up-protected people export yet); the PDF is a print-ready page without charts; the sign-in figures read `debugContext.debugData.factor`, which the archive keeps for events synced from the API but not for events imported from a CSV file; "Last OPA activity" is not shown in the people list. The Okta Admins report needs a token whose admin can view roles and admin assignments (Super Administrator, or a custom admin role with that permission); Organization Administrator and Read-only Administrator tokens are refused by Okta (E0000006) and the report then says: "Your Okta token cannot read admin role assignments; this report needs a token whose admin can view roles and admin assignments (for example a custom admin role with that permission, or Super Administrator)." Nothing else breaks. Admins who hold a role only through a group, and OAuth service apps with roles, are not listed yet. Revoke events are in the archive only with the "all events" ingestion scope. There is no check of the token's permissions beyond what each report needs. "Password only" sign-ins in the sign-in figures are derived (sign-ins minus multi-factor sign-ins), not observed; the privileged group is today's admins applied to the whole history. Kubernetes clusters are not part of the product's model, so they have no inventory series. The user count in the inventory is of the users Okta's list returns (it omits deprovisioned users) and each Okta count stops at 50,000. A late event with a `published` time older than the one-hour overlap that Okta persists after a first-run backfill can still be missed by the backfill (polling catches it afterwards).

5.49.0 — **Local installs can upgrade themselves with a guided, signature-verified command; computers without internet get an offline bundle; early testers can opt in to a prerelease channel. Existing installs keep working exactly as before with no action.**
A minor release. Nothing is checked, downloaded or installed unless you run it. Builds on the 5.48.0 Updates page: the hosted flow there is unchanged. For local installs the Updates page now shows the upgrade and restore commands; the upgrade itself runs in a terminal.
- **Added.** `python launch.py upgrade` for local (laptop or desktop) installs on Windows, macOS and Linux: `--check`, `--to X.Y.Z`, `--from-file`, `--restore-previous` (with `--restore-data`), `--discard-previous`, `--status`, `--channel`, `--confirm` for scripts. It downloads the signed release, **verifies the signature, the signed manifest and the version against the keys pinned in your install before unpacking anything**, unpacks into a sibling folder `<your folder>-<version>`, builds its Python environment from the hash-pinned `requirements.lock`, shows what changes (including database migrations and whether they are rollback-safe), asks you to **type the version** (local mode has no sign-in, so there is no MFA and none is faked), copies your data, swaps the folder names (the old folder is kept as `<your folder>-previous`) and starts the new code once to check it; if that fails the previous folder is put back automatically. Exit codes: 0 ok, 1 newer release found (`--check`), 2 refused, 3 failed and nothing changed or everything put back, 4 failed and you must act. Upgrades are recorded in the new folder's Audit Log (`upgrade.local_completed`, `upgrade.local_restored`; refusals as `upgrade.verify_failed` / `upgrade.local_failed` in the old one).
- **Added.** What is carried over, exactly: `audit_store.db` (copied with SQLite's online backup and integrity-checked, so a half-written page can never be copied), `environments.json` and its backups, `audit_log.jsonl`, `banner_config.json`, `access_control.json`, `secrets_log_cache.json`, `update_check.json`, `release_keys.local.json`, `.env`, saved folder templates and `folders_result_*.csv`, with their file permissions. Everything is copied, never moved. Credentials in the operating system keychain are not touched. Other files in the old folder are listed and left there.
- **Added.** Restoring: `--restore-previous` (typed `RESTORE`) swaps the folders back; the folder it replaces is kept as `<your folder>-replaced-<version>`. By default it is code only and your current data stays; it is refused, with the reason, when a migration the newer version made is not rollback-safe, and `--restore-data` then brings back the previous folder's own older data instead. An upgrade interrupted by a power cut is repaired by running `--restore-previous` from the previous folder.
- **Added.** The offline bundle: `tools/release.py build-offline` produces `ocw-<version>-offline.tar.gz` (and a `.sha256`): the signed release unchanged plus hash-pinned wheels for Python 3.9 to 3.14 on Linux (x86-64, ARM), macOS (Apple silicon) and Windows. Install it with `python launch.py upgrade --from-file` (local) or `server/deploy.sh --release X --from-dir DIR` (servers on the in-place layout); packages are installed with `pip install --no-index --require-hashes --only-binary=:all:`. The bundle needs no signature of its own: the release inside is verified like any other and pip refuses any package whose sha256 the signed `requirements.lock` does not record.
- **Added.** A prerelease channel, off by default: `python -m server.updater set-channel prerelease|stable`, `OPA_UPDATE_CHANNEL`, `upgrade --channel` for one run, and `{"channel": "stable"|"prerelease"}` on `POST /api/upgrade/settings` (`channel` and `channel_source` also in `GET /api/upgrade/status`, and `latest.prerelease`). The prerelease channel reads the list of releases and offers the newest of either kind; every release is still verified against the same pinned keys. `OPA_RELEASE_LIST_URL` names the list endpoint of a mirror. Changing the channel is audited (`upgrade.settings`).
- **Added.** On the Updates page, a **Release channel** choice (Stable or Pre-release) in the update-check settings, saved like the other settings (step-up MFA on a hosted install, immediately in local mode); it is read-only, with a note, when `OPA_UPDATE_CHANNEL` sets the channel from the environment. An available prerelease carries a PRERELEASE badge. In local mode the page shows `python launch.py upgrade` and `python launch.py upgrade --restore-previous` instead of the hosted upgrade buttons.
- **Added.** `python -m server.updater share-version on|off`: the existing opt-in that adds the installed version to the update check's User-Agent (off by default) now has a command-line switch; `status` shows it.
- **Changed.** The release unpacker (used by `deploy.sh --release`, the updater's staging and the local upgrade) now also refuses Windows device names (`CON`, `NUL`, `COM1` ...), names with `:` or trailing dots or spaces, and names that differ only by letter case, so a release unpacks identically on every operating system.
- **Fixed.** `build-offline` told pip the target was exactly Python 3.9.0, for which the pinned `cryptography` refuses to install, and also asked for an older `cryptography` that has no 3.9 wheel; it now targets a supported 3.9 patch release and builds for every listed combination.
- **Changed.** The root-owned updater (activator 5.48.0) is unchanged in this release, so a server that already runs the 5.48.0 updater needs no updater reinstall.
- **Changed.** The update check reads release data through one shared parser; a stored channel that is not `stable` or `prerelease` is treated as `stable`.
- **Security.** Verification always precedes unpacking; the archive is unpacked with regular files and folders only (links, hard links, devices, absolute or `..` paths and unlisted files are refused) and each file is hashed against the signed manifest; the offline bundle's outer archive is unpacked with a fixed set of member names, size caps and no links. The guided upgrade never deletes before the new version has started, never replaces an existing folder it did not create, never follows a symbolic link for your data (it refuses), and the Windows hand-over file is used only if it names exactly this install's folders and was not writable by other users. The dashboard process is only stopped when it is this folder's own, and only after you agree.
- **Privacy.** Unchanged: the check sends one HTTPS request to the release host and nothing about your tenant, users or data; the installed version is sent only if you opt in. The upgrade downloads the release files from the release host (or a mirror you configure) and sends nothing else.
- **Known limitations.** (1) **Not run on real Windows:** the folder-rename retries, the hand-over between the two launcher processes and the path-length check are covered by tests that simulate Windows; try an upgrade on a throwaway Windows install before relying on it. (2) The previous folder keeps its own copy of your plain-text settings (`.env`, `environments.json`) until you run `--discard-previous`. (3) A folder that is a git checkout is replaced by a plain release folder (the old one, with its `.git`, is kept as `-previous`). (4) The offline bundle does not cover Alpine/musl Linux, 32-bit systems or Intel Macs (the pinned `cryptography` has no wheel for them; pass `--platform macos-x86_64` to try once the lock pins a version that has one), and a server on the upgrade layout (5.47.0 or later, installed with `server/install.sh`) cannot yet install packages from it (the updater stages only the release); `deploy.sh` says so and changes nothing. (5) The Updates page has no buttons for the local upgrade or the restore (it shows the commands); the offline bundle has no button either. (6) Not scheduled: a laptop may be asleep. (7) `build-offline` needs the internet and `packaging` on the maintainer's computer and was run for real against PyPI before release (see the Fixed entry). (8) If the archive database lives outside the install folder (`OPA_AUDIT_DB_PATH` or `OPA_DATA_DIR`), the guided upgrade migrates that database in place rather than a copy, so `--restore-data` cannot bring older data back; back it up first. A refusal or warning for this case is planned for 5.49.1. (9) `python launch.py upgrade --channel prerelease` applies to that run even when `OPA_UPDATE_CHANNEL` is set; the environment lock governs the Updates page.

5.48.0 — **Upgrade from the Updates page: review what changes, upgrade now or on a schedule with a fresh MFA approval, watch the live progress through the restart, and get the result (or the failure bundle) without a shell. Everything the page does is also available from the command line.**
A minor release on top of the 5.47.0 updater. Nothing happens unasked: the page only reads until an administrator approves a specific version and hash with step-up MFA, and an install that has not run `server/install.sh` still shows the old notify-only page with the manual command.
- **Security and privacy.** An upgrade is approved with the app's existing step-up MFA transaction (one action type, `upgrade.request`): the pending request holds the exact version, sha256 and time the administrator was shown, is bound to that administrator, is single-use and expires after 15 minutes, and every check runs again when the approval returns (a changed release, a time that has passed, a failed preflight or a recorded failure refuses it with the reason). The sha256 that is approved comes from the signature file's trusted comment, checked against the pinned signing keys; the updater then checks the archive against that same signed hash and re-verifies the signature and every file itself, so a web request can only ever ask for a genuine, signed, newer release. The request the page writes to the updater's inbox never carries a start time. Restore is bound to the backup file the page showed, rollback and deleting need a typed word, and every operation is admin-only and audited. A second login gate's site answers 403 on every `/api/upgrade` route, but a site generated before 5.47.0 keeps its old rules until it is regenerated, and neither `install.sh` nor the updater used to touch it: now `install.sh` names every additional login gate (`opa-auth-gate-*`) in the dry run and at the end of the real run, says whether its nginx site denies `/api/upgrade`, and prints the exact command; `sudo server/install.sh --regenerate-second-sites` rebuilds those sites from the live main site (each keeps its port, listen address and host; `nginx -t` runs first and the old site is put back if it fails; the old copy is kept in the install backup directory); and the updater's preflight only reads those sites and warns (journal and an Audit Log entry, `upgrade.step`) while one lacks the deny. `setup-second-gate.sh` never rewrites an existing site: the 5.47.0 note that running it again adds the deny was wrong, and it now warns and names the command instead. Nothing new is sent anywhere: the page fetches two small files (the release's signature file and manifest) from the release host the update check already uses, only when an administrator opens an available update or presses Re-check. The support bundle stays redacted, size-capped and never sent anywhere automatically. Requests to the updater from the web application are advisory and the updater checks each one itself: building a support bundle can no longer change the record of the last upgrade (so it cannot reopen or close the 24-hour rollback window, which now only opens after a completed upgrade); a restore is tied to the exact backup copy shown when it was approved and is refused if another upgrade ran in between or one is running; deleting pre-upgrade backups is a command-line action only, because the root-held copies are the ones a compromised web process cannot reach; clearing a failure from the page is refused while the last upgrade needs an operator; at most 10 on-demand support bundles are kept, a second bundle for the same run within 5 minutes is refused, and the handled-request and refusal records are capped at the newest 200 each; the record of used approval ids is read from its newest end and rotated, so replay protection cannot stop working as it grows; and the audit entries made on the application's request say that the requester's name is the application's claim, not verified by the updater.
- **Added.** The full flow on the Updates page, built to the approved mockups: the available-update view (signed badge and key, hash, what is new, schema migrations with what each does and whether it is rollback-safe, downtime, and a preflight with sizes, backups, sync times and the updater's version, plus a Re-check button); **Upgrade now** and **Schedule…** below the details; the schedule dialog (date and time entered in the server's zone or the administrator's own, the same moment in server, local and UTC in a box, a clock-agreement note and a maintenance-window hint from the sync schedule); a **confirmation screen** (what is approved, artifact and hash, signature, what changes, migrations, the backup directory and free space, the rollback policy with a link to the README, downtime, requirements re-checked just now, and an acknowledgement) and then the MFA approval; right after it, a page with only a "How the approval travels" explainer and the **Starting** card ("Received by the updater", with Follow progress); the **live progress** page (nine steps with what the updater recorded for each, elapsed time, a thin progress bar and live region, polling every two seconds and tolerating the restart: when the server answers 502, 503 or nothing the page says "Restarting" and keeps waiting, then reloads once when the new version answers; the header says "Upgrading A → B…" and nothing unrelated is shown); the **result** pages (success with who approved it, whether it ran on a schedule, the outage, the updater, the eight health checks and the 24-hour rollback window; failure with what happened and when, where you are now, the support bundle, clear-failure and restore, or "an operator must act" when the rollback itself failed; the failure page shows nothing else below it); a scheduled-upgrade page (the schedule in server, local and UTC, reschedule, cancel, run it now instead; the installed version with Check now off; the audit events of this upgrade; a schedule the application missed is shown as **missed**); and an upgrade history table. When the new version answers, a one-time toast says so.
- **Added.** One banner at a time for every signed-in user, by priority: an upgrade running or failed (including "an operator must act"), then a signing-key revocation (admins), then a scheduled maintenance window (dismissible for the session), then "Version X is available. Admins can review and upgrade from the Updates page." (admins, dismissible).
- **Added.** Rollback, restore, clear failure and rebuilding the support bundle with host and environment names are **buttons on the page** (each also stays a command: `sudo ocw-updater rollback | restore --confirm RESTORE | clear-failure | bundle --include-hosts`). Rollback needs the typed word `ROLLBACK` and restore `RESTORE`, and every one needs a fresh step-up MFA approval; the typed word is part of the request and the updater refuses a request without it. Restore names the backup file shown on the page; if the backup changed since, it is refused and the page says to reload. Clear failure is not offered while an operator must act (the page shows the command instead). After a bundle is requested the rebuild buttons stay off for five minutes (the updater refuses a repeat sooner). If the server's updater is older than this release, these buttons stay off and the page shows `sudo server/install.sh --refresh-updater`.
- **Added.** A **Pre-upgrade backups** table (version it was taken before, date, size, integrity result) from a path-free status file the updater publishes. **Deleting old backups is command-line only** (`sudo ocw-updater prune-backups --keep N --confirm PRUNE`, which always keeps the newest copy and the last upgrade's): these copies are the only ones of the archive the web application cannot touch, so removing them needs a shell on the server. Until the updater has published a list the page says "Backups will be listed after the first upgrade with this version."
- **Changed.** The root-owned updater (activator 5.48.0) accepts these request kinds in its inbox in addition to "install now": a closed set of fields per kind, plain types, bounded lengths, replay protection for every kind (approval ids are remembered), the typed confirmations, the same 24-hour rollback window as the command line, and the same hardened file helpers as the rest of the updater; a request that is not a JSON object, has an unknown kind or field, or carries a start time is refused and discarded. From the start of the preflight to the end of the run it writes `upgrade/quiesce.json`, which the application reads, so no new sync starts while an upgrade runs (this also covers upgrades started from the command line). `ocw-updater prune-backups` is new.
- **Added.** Scheduling. A scheduled upgrade is approved with MFA now and held by the application (`upgrade_schedule.json` in the data directory); the scheduler tick writes the updater's request when the time comes. If the application is not running within 15 minutes of that time the upgrade is marked **missed**, logged (`upgrade.missed`) and never run late. Reschedule and cancel are step-up changes. A running sync is allowed to finish (the updater waits for it too), and no new sync starts from the moment the request is handed over.
- **Added.** An optional **two-person rule** (Update check settings; off by default): the first administrator's approval is held for 24 hours until a different administrator approves the same release with MFA; the second may instead decline, the first may withdraw, and every step is in the Audit Log.
- **Added.** Audit Log: the failed-upgrade entry offers **Download support bundle** (admin-only, audited as `upgrade.bundle_downloaded`) and shows the bundle as one line instead of raw data; rows written by the updater are labelled `ocw-updater (server)`; failures and missed upgrades use the red style. "View the N audit entries" on the result pages opens the Audit Log already filtered to that upgrade. New events: `upgrade.preview`, `upgrade.requested`, `upgrade.scheduled`, `upgrade.rescheduled`, `upgrade.cancelled`, `upgrade.missed`, `upgrade.started_by_schedule`, `upgrade.backups_pruned`, `upgrade.clear_failure`, all with the correlation id that ties them to the updater's rows.
- **Added.** New routes: `POST /api/upgrade/preview`, `POST /api/upgrade/request`, `GET /api/upgrade/notice`; `GET /api/upgrade/status` gains an `upgrade` block. The status also reports the release channel and a PRERELEASE badge for a pre-release when the server provides them; a channel control appears in the update-check settings only then (locked, with an explanation, when the operator set it in the server's environment). Each migration in `server/schema_migrations.json` now carries a one-line description that the release manifest passes to the page.
- **Added.** The root-owned updater (activator 5.48.0) accepts rollback, restore, clear-failure, bundle-rebuild and backup-delete requests in its inbox in addition to "install now": a closed set of fields per kind, plain types, bounded lengths, replay protection for every kind, the typed confirmations, the same 24-hour rollback window as the command line and the hardened file helpers; a request that is not a JSON object, has an unknown kind or field, or carries a start time is refused and discarded. From the preflight to the end of the run it writes `upgrade/quiesce.json`, which the application reads, so no new sync starts while an upgrade runs (also for upgrades started from the command line). `ocw-updater prune-backups` is new.
- **Added.** Local mode shows the version and the check, and the two commands to use instead (`python launch.py upgrade`, `python launch.py upgrade --restore-previous`); the hosted flow is not offered there.
- **Changed.** "Check now" is disabled while an upgrade is scheduled or running. A failed version, two failures in a row, a missing or unwritable updater, an upgrade already in flight and a rollback that failed (`failed_needs_operator`) are shown as the reason the Upgrade and Schedule buttons are off, and the request is refused before any MFA. Sizes read "1.1 GB" above a gigabyte and durations are spelled out ("52 seconds").
- **Changed.** `server/deploy.sh --ref` (and a bare run) prints a deprecation notice: it installs unsigned source, is for maintainers and test servers, and will be removed for operators. `OPA_DEPLOY_MAINTAINER=1` silences the notice. `docs/hosting.md` no longer walks through creating the deploy sudoers rule (installs that already have one are unchanged; `install.sh --remove-legacy-sudoers` removes it).
- **Fixed.** The date-time helper rejects impossible dates ("2026-13-45") instead of rolling them over. The support-bundle text now points to a private GitHub Security Advisory (the contact SECURITY.md actually gives) instead of an e-mail address.
- **Fixed.** An upgrade could be refused forever with "needs_install_sh" when a release changed the systemd units, the `ocw-updater` command or `server/install.sh`: running `install.sh` did not change anything the updater looked at, so the instructions looped. Now `install.sh` records the version of the release it was run from in the updater's own config, each release says the newest version that changed those files (`install_sh_min_version` in its manifest), and the updater refuses only while the recorded version is older (or nothing is recorded). The message names the command: unpack the release file you downloaded and run `sudo server/install.sh --refresh-updater` from that directory; it refreshes the units, the command and the updater, records the version and touches no data. The old `requires_install_sh` field stays for 5.47.0 updaters (which refuse whenever it is true): it is now true only when a systemd unit file itself changed.
- **Fixed.** `install.sh` migrated indented unit files wrongly: units whose lines start with spaces (the usual hand-written ones) silently did not get `Environment=OPA_DATA_DIR`, `PYTHONDONTWRITEBYTECODE` or `ProtectSystem=strict`. Every edit to a unit or to the environment file now accepts leading whitespace and keeps the line's own indentation, and if a line the migration needs (`WorkingDirectory=`, and `ProtectSystem=` or `ProtectHome=` for the main service) is missing, `install.sh` stops with the reason before changing anything (the dry run too) instead of skipping the edit. `setup-second-gate.sh` reads its environment-file lines the same way.
- **Upgrade note.** This release changes the `ocw-updater` command (new `prune-backups`) but no systemd unit, so an install on the 5.47.0 layout upgrades to 5.48.0 normally: the 5.47.0 updater does not refuse it. The new command and the version record arrive when you run `sudo server/install.sh --refresh-updater` from the 5.48.0 release once (`prune-backups` is not available until then); the updater asks for exactly that (reason `needs_install_sh`) when a later release needs it. Installs still on the original layout are not affected (`server/deploy.sh --release 5.48.0` works as before). **Migrating to this layout with a second login gate:** `install.sh` does not change that gate's nginx site; afterwards run `sudo server/install.sh --regenerate-second-sites` (add `--apply-nginx` to also apply the main site's maintenance page first).
- **Known limitations.** (1) Rollback, restore and the other operations are done by the root-owned updater when it next runs (seconds); a request it refuses (for example a rollback after the 24-hour window) is shown on the page with the reason, and nothing is changed. (2) **The restricted "upgrade group" (an Okta group narrower than administrators) is not in this release:** it needs the login gate to pass one more header through nginx; today every administrator may upgrade (with the optional two-person rule). (3) The release is **downloaded, verified and staged when the upgrade starts**, not when it is approved: the page reads the signature file and manifest at approval, so a bad signature is caught then, but a bad archive is found by the updater at the start time. For the same reason the scheduled page says "Signed hash approved", not "Staged and verified". (4) The change summary, migrations and downtime estimate on the confirmation screen come from the release's `manifest.json` file, which is **not itself covered by the signature** (the signed copy inside the archive is what the updater checks); the page says so. Only the target release's summary is shown, and the "Crosses" row (releases skipped between the installed and the new one) appears only when the server knows them, which it does not today because the update check reads only the latest release. (5) A scheduled upgrade is held by the application: if the application is down at the time it is **missed**, not run late (by design); the updater's own shell scheduler (`ocw-updater apply --at`) is separate and unchanged. (6) The backups table lists what the updater last published (after each upgrade and each updater run), not a live directory listing, and deleting backups is a command, not a button. (7) The step the maintenance page shows is a number ("6 of 9"), not the step's name. (8) Local mode shows commands only, not a guided flow. (9) The sizes and times of the root-rendered maintenance page and of the updater's command-line output are the updater's own. (10) Nothing was run against a real systemd host, nginx or Okta in this change; the root updater was exercised through its test machine. (11) Not checked in a real browser by the test suites (they cover behaviour, not pixels); the screens were compared with the mockups side by side. (12) **Deleting old pre-upgrade backups is a command-line action** (`sudo ocw-updater prune-backups`); a delayed in-app deletion that stays visible for a week is a candidate for a later release. (13) **After a rollback that itself failed (`failed_needs_operator`) only an operator on the server can clear the failure** (`sudo ocw-updater clear-failure`); the page says so. (14) If the updater's own self-update failed and an older updater (before 5.48.0) is still installed, the page answers that the updater is too old for these actions instead of sending a request it would refuse; the updater is replaced by the next upgrade. (15) The application cannot prove the administrator's MFA to the root-owned updater: the updater's own checks (typed word, 24-hour window, bound backup copy, no run in progress) are what to rely on. (16) On a server that was migrated with a custom nginx site name or backend port (`OPA_NGINX_SITE` / `OPA_BACKEND_PORT` in `.deploy.conf`), re-running `server/install.sh` (for example `--refresh-updater` or `--regenerate-second-sites`) writes the default site name and port back into the updater's configuration; check `sudo ocw-updater status` afterwards and re-run with the same settings if they differ. Installs with the default site and port are not affected. A fix is planned for 5.48.1.

5.47.0 — **A privileged updater and a command-line upgrade: one command stages a signed release, backs up the archive, switches versions, health-checks the result and rolls back by itself if it is not healthy. Existing installs keep working exactly as before until the operator chooses to run `server/install.sh`.**
A minor release: a new, optional install layout and a new root-run component. Nothing is installed or restarted unasked; `deploy.sh` on an install that has not run `install.sh` works as it always did (and now says how to migrate). The in-app flow (approving with MFA, scheduling and watching progress in the browser) is the next release; this one is the command line and the machinery underneath it.
- **Security and privacy.** The web application's account no longer has to be able to write its own code: with the new layout the code lives under `/opt/opa-compliance-wizard` owned by root, the application writes only to `/var/lib/opa-compliance-wizard` (`OPA_DATA_DIR`), and the deploy sudoers rules (which were effectively root for that account) are no longer needed (`install.sh --remove-legacy-sudoers` removes them, only when asked and only after checking what they grant). Three identities: the web application's account (can only leave a request file), an unprivileged `ocw-updater` account (downloads, verifies and unpacks a release, builds its environment) and the root-run updater, which is Python standard library only, **executes nothing from a release tree**, trusts none of the other two, and re-verifies the signature, the version and every file against the signed manifest itself (from a private root-only copy of the file, and only after the tree has been moved out of the staging account's directory into a directory only root can write, owned by root and hashed, so nothing can be swapped between the check and the switch). Root keeps its own trust list (`updater/trust.json`, root-owned) and applies revocations itself; the application's key state is never read as a key. Every place root touches a directory the application or the staging account can write opens files without following links, without blocking on a named pipe, and never changes the owner or mode of anything it did not just create. The `releases/` directory is root-owned (the staging account builds in `staging/<version>` and root moves the finished tree in), an operator's own file is handed to the staging step through a root-owned directory instead of being written into the staging account's, the whole tree including the virtual environment is checked for links that leave it, hard links and setuid or world-writable entries, a revoked signing key can no longer vouch for a release with a date or version number it wrote itself (a revocation can instead list the exact known-good releases by file digest), stray files in the request inbox are cleared instead of making the service restart in a loop, no new upgrade is accepted while the last failed and needs an operator, and `sudo ocw-updater` ignores environment overrides (it starts the root code with a clean environment). The root service's sandbox now allows what `nginx -t` needs; the nginx site is changed only when the release's template actually differs, and a site with another layout (or none) is skipped with a warning instead of blocking the upgrade. The support bundle contains no secrets, tokens, e-mail addresses, personal identifiers or (by default) host and environment names, and is never uploaded; nothing in this release sends anything anywhere new.
- **Added.** `server/install.sh` (idempotent; `--dry-run` prints the plan): creates the `ocw-updater` account, the `/opt` and `/var/lib` layout and the units; **migrates** an existing in-home install (data files copied and verified, originals renamed `*.migrated-<time>`, never deleted; units rewritten with the keyring and `/run/user` carve-outs kept; services restarted and checked; everything put back if they do not come up healthy); `--remove-legacy-sudoers`, `--apply-nginx`, `--wheelhouse DIR` (no internet), `--refresh-updater`.
- **Added.** The upgrade sequence, run by the root-owned updater (`ocw-upgrade.path` and `.service`, `ocw-stage@.service`): request validated (strict schema, replay-protected approval ids, at most 24 hours old, owned by root or the application account, no links) → release staged and **re-verified by root** → preflight (free space on both volumes, no archive sync running, the nginx template bakes) → **backup** (SQLite online backup, integrity-checked, root-only, never pruned automatically; audit log and access control copied; audit-chain heads recorded) → atomic symlink **switch** while nginx shows the maintenance page → restart → **eight health checks** (unit active with no restarts; `/api/version` from a new process; `/healthz` not worse than the baseline; the gate answers 401; `quick_check`; schema version; chain heads unchanged; an authenticated read answers 200) → completed. The position is written (atomic, fsync) before every step, so a crash or power loss resumes correctly at boot or when `ocw-upgrade.service` is started; a failure before the switch changes nothing; a failure after it does **one automatic code-only rollback**. If the rollback also fails the service is never left down silently: the maintenance page says an operator is needed, a CRIT line goes to the journal, `upgrade.failed` goes to the Audit Log, the state is `failed_needs_operator` and a bundle is written. The updater then updates itself from the verified release (after a self-test of the new copy) and keeps the current, the previous and one more release.
- **Added.** `ocw-updater` (`/usr/local/bin`): `status`, `stage <file|version>`, `apply <version> [--at "YYYY-MM-DD HH:MM" [--tz ZONE]]` (typed confirmation; `cancel`), `rollback` (typed, code only, within 24 hours), `restore --confirm RESTORE` (puts the pre-upgrade archive copy back; the replaced database is moved aside; never automatic), `bundle`, `clear-failure`, `trust list|apply|add|seed`, `nginx-sync`, plus the 5.46.0 tools (`check`, `verify`, `audit`, `keys`) run as the application account. Exit codes: 0 ok, 2 refused, 3 failed and rolled back, 4 failed and an operator is needed. Every action writes the audit events the in-app flow will write (`upgrade.requested`, `.step` for each step, `.started`, `.migrated`, `.health_check`, `.completed`, `.rolled_back`, `.failed` with a fixed set of reason codes, `.bundle_created`, `.restore_requested`, `.restored`, `.scheduled`, `.cancelled`, `.clear_failure`, `.nginx_synced`, `.verify_failed`), actor `cli:<os user>` for a person and `ocw-updater` for the machine, one correlation id per run, and JSON lines in the journal (`journalctl -u ocw-upgrade -o cat`).
- **Added.** The maintenance page: nginx answers 503 with a static page (honest "upgrading", no version numbers, the affiliation line) while the updater switches versions, because the template now has a flag-file check; without the file nothing changes. `install.sh --apply-nginx` or `ocw-updater nginx-sync` adds it to an existing site (with `nginx -t` first and a restore on failure); a site generated for a second login gate before this release gets it when `setup-second-gate.sh` is run again.
- **Added.** The failure support bundle: built by the updater the moment an upgrade fails (or on request), at most 5 MB, redacted as described in the README, written where the web application can offer it, and downloadable by an **app administrator without shell access**: `GET /api/upgrade/bundle?name=...` (admin-only, read-only, plain file names in one directory, no links, audited as `upgrade.bundle_downloaded`). The failed upgrade's `upgrade.failed` Audit Log entry carries the bundle's name, size and sha256. `GET /api/upgrade/status` now includes `upgrade_run` (the updater's current or last run, no paths).
- **Added.** `tools/release.py` records every schema migration with its `rollback_safe` flag (declared in `server/schema_migrations.json`, enforced by a test and by the build), `expected_schema_version`, a migration-time estimate and the updater's version in `manifest.json`; the confirmation shows the not-rollback-safe migrations before you type the version.
- **Changed.** `server/deploy.sh` on the upgrade layout is a thin wrapper: `--release <version>` runs `ocw-updater stage` then `ocw-updater apply`, so the manual and the in-app paths are one code path (`--ref` and `--reinstall` are refused there, with the reason). On an install that has not run `install.sh` it behaves as before and prints how to migrate.
- **Changed.** The data files (audit log, access control, banner, legacy environments, folder templates, the update check's state, the key state) follow `OPA_DATA_DIR` when it is set; unset, everything is where it always was. `server/opa-compliance-wizard.service` and `opa-auth-gate.service` templates use `__DATA_DIR__`; the backend unit adds `ProtectSystem=strict` (not the gate unit, which creates its session key under `/etc` on first start).
- **Changed.** A second login gate's generated nginx site now also answers 403 on `/api/upgrade` (host upgrades belong to the whole backend, like the access-control and shared-permission routes).
- **Fixed.** Nothing user-visible; the earlier update-check code is unchanged apart from reading its files from `OPA_DATA_DIR` and keeping a copy of an applied revocation for the updater to re-verify.
- **Known limitations.** (1) **Not yet run on a real systemd host:** the unit sandbox of the root service (notably `CapabilityBoundingSet` and the loopback-only network filter) and the nginx directives were written to the documentation and unit-tested, not exercised; `tests/integration/updater-vm.sh` (synthetic data and test-only keys, run locally, not in CI) is how they get verified, and the nginx template change was not run through a real nginx in the environment this was written in (CI does). (2) The virtual environment a release brings is built with hash-checked, wheels-only pip (a dependency without a wheel needs `install.sh --wheelhouse`) but is **not covered by the signed manifest** (it cannot be): root now checks it for links leaving the release, hard links and unsafe permissions, but not its contents, so a compromised `ocw-updater` account could alter it before root takes the tree; the result runs as the application's account, which is the same reach a compromised web process already has, but it is not nothing. (3) Migrations run when the new application starts (as before), not in the updater, because root runs nothing from a release; a slow migration is covered by a longer wait for the version check. (4) The chain-head check accepts a changed head only when a sync ran after the upgrade began (there is no "pause syncs" call yet; that arrives with the in-app flow). (5) Bundle redaction of host names and tenant names is pattern-based (known top-level domains, plus the environment names, team names and domains the archive holds); the application's own log lines are included only at warning level or above, or when they belong to the upgrade: read the bundle before you send it. (6) The audit-log screen does not yet show the bundle download button (the route and the audit data are there); the Updates screen still only reports; scheduling from the browser, MFA approval and the progress page are the next release. Scheduling from the shell works, but a scheduled upgrade is started by a timer that runs only while one is scheduled. (7) Local (laptop) mode has no updater. (8) A first install is built from the checkout it is run from and is not signature-checked (as every deploy has been); every upgrade after it is. (9) Folder templates saved in the browser live in the data directory on the new layout; templates shipped with later releases are not copied there automatically. (10) Not checked in a real browser (tests cover behaviour, not pixels). (11) The systemd units, the `ocw-updater` command and `install.sh` are not replaced by an upgrade: a release that changes them is refused with a request to run `server/install.sh` from it first. (12) The owner-controlled revocation URL (`OPA_REVOCATION_URL`) must be set up and given to operators before go-live; GitHub's immutable releases allow one `revocation` tag file for ever, so later revocations use `revocation-<serial>` tags and that URL.

5.46.0 — **Signed releases, an opt-in update check that only notifies, and a way to replace the signing key if it is ever compromised. Existing installs keep working exactly as before with no action.**
A minor release: new install path, new Updates screen, new command line. Nothing is installed automatically, the update check is OFF until an admin turns it on, and `deploy.sh` without arguments or with `--ref` works as before (it now says the source is unsigned).
- **Privacy.** The update check, when you turn it on, makes one HTTPS request a day to api.github.com and sends nothing about your tenant, users, data or host name. GitHub sees the server's egress IP address and a fixed User-Agent; the installed version is sent only if an admin ticks "share my version". It is off by default; `OPA_UPDATE_CHECK=off` in the server environment always wins.
- **Added.** Signed releases. `server/deploy.sh --release <version>` downloads a release (or reads it from `--from-dir` for a server without internet access), verifies it against the signing key pinned in `server/release_keys.json` (Ed25519, minisign format, checked in-process; no new dependency), and refuses anything unsigned, altered, renamed, signed by a standby or revoked key, whose version differs between signature, manifest and code, that is not newer than the installed version (no downgrades; `--reinstall` allows the same version), or whose starting-version requirement is not met. Every file is checked against the signed manifest before anything on disk changes. The release carries the built frontend, so Node.js is not needed on the server. Anyone can check a download by hand with `python -m server.updater.verify` or `minisign -Vm ... -H`.
- **Added.** `tools/release.py` for the maintainer (build from the tag, sign through AWS KMS with an MFA-backed session, verify, rotate keys, print public keys) and `tools/revoke.py` (interactive-only, signs a revocation with the standby key in Azure Key Vault), and `docs/releasing.md`. No signing key is ever a file: boto3 and the Azure SDK are optional dependencies of the tools only, never of the app. Every signature the tools make is checked by the app's own verifier (and by the official `minisign` program when installed) before anything is printed. The cloud backends are tested with fake clients only; no test calls a cloud service.
- **Added.** The update check (notify only). Once a day, if enabled, it asks for the latest stable release (ETag, proxies from the standard environment variables, 10-second timeout, 1 MiB cap, redirects only to GitHub or the configured mirror) and stores only the latest version, its date and link, whether a signed download is attached, and when it last ran. Admins get **Updates** as a top-level page (a count badge on its nav item when a newer release exists): installed version and status, a one-time "Enable the update check?" card that says exactly what is and is never sent, a Daily / Manual only / Off choice (and the optional version-sharing switch), "Check now" (at most once a minute, recorded in the Audit Log), the newer release with its signed-download note, release-notes excerpt and the install command, and the pinned release signing keys with a **Release signing keys** page (key table, what each key can and cannot do, key history, and a red notice after a revocation). A one-line banner appears for admins when a newer release exists and, in red, for 30 days after a revocation is applied. Changing the check is a step-up MFA change like other settings in hosted mode (local installs apply at once). `GET /api/upgrade/status` is admin-only and read-only. Upgrading from the page (Upgrade now / Schedule) is not in this release: those buttons are shown disabled.
- **Added.** The Logo B brand (a ledger shield) with the tagline "Evidence for OPA audits": the sidebar brand row, the About dialog, the README header and the log-out confirmation page; favicon (SVG and ICO), apple-touch icon, 192/512 and maskable icons and a web manifest in `frontend/public/` (made by `tools/brand_assets.py` and `tools/brand_rasters.mjs`). About and the footer carry the line "An independent open-source tool. Not affiliated with or endorsed by Okta, Inc. Okta and Okta Privileged Access are trademarks of Okta, Inc." The product is no longer described as a secrets-folder tool; Folder Builder keeps its name.
- **Changed.** Muted text and the active navigation item use lighter colours that reach 4.5:1 contrast (new `--color-muted` and `--color-accent-text` tokens).
- **Added.** Command line: `python -m server.updater status | check | enable-check | disable-check | verify | keys list | keys apply-revocation | audit`, with the same audit entries as the app (actor recorded as `cli:<os user>`) and exit codes 0 ok, 1 newer available, 2 usage, 3 failure.
- **Added.** Recovering from a compromised signing key. The project keeps a primary key (signs releases) and a standby key (can only sign a revocation). Each key in `server/release_keys.json` has a `role` (`release` or `standby`), an `alg` (`ed25519-minisign` or `es256`), a `status` (`active`, `retired`, `revoked`) and the version it is valid `since`; the verifier dispatches on `alg`, a key whose algorithm does not fit its role is refused, and an unknown algorithm is kept but never used. A release may add or retire release keys; a release that changes any standby entry is refused, and no release can bring a retired or revoked key back (this install remembers statuses and the highest revocation serial). A revocation is a single `revocation.json` envelope (signed payload with a serial, issue time, keys to revoke, keys to add, reason and advisory link; signed with ES256 by the standby key) published by the project in two places (the `revocation` GitHub release and an optional owner-controlled URL, `OPA_REVOCATION_URL`) or applied offline with `python -m server.updater keys apply-revocation`. (Corrected in 5.47.0: a revoked key's releases are refused, whatever date or version they carry, unless the revocation lists the exact file by version and sha256.) Installs apply a published revocation during the update check and before `deploy.sh --release` verifies.
- **Added.** Audit Log entries for all of it: `upgrade.settings`, `upgrade.check` (one per daily check; an identical repeated failure is logged once and the next success says how many failed and since when), `upgrade.verify_failed` (with a reason code), `upgrade.key_list_installed`, `upgrade.key_revoked`, `upgrade.key_added`, `upgrade.key_revocation_rejected`. They carry a correlation id that also appears in the server's JSON log.
- **Added.** `requirements.lock`, a hash-pinned list generated from `requirements.txt` (installable on every supported Python, 3.9 and newer); `deploy.sh` installs it with `pip install --require-hashes`, falling back to `requirements.txt` with a warning only for older refs that have no lock.
- **Changed.** `deploy.sh` without `--release` prints that it installs unsigned source and is not for production. Its `deploy.started` entry now records `source` (`signed_release` or `unsigned_git`).
- **Changed.** `.gitignore` and the deploy sync list keep this install's own `update_check.json` and `release_keys.local.json` across deploys.
- **Security.** Signature algorithm "ED" (prehashed) only; the legacy non-prehashed form is refused. The trusted comment is signed and compared with the file name, version and sha256. Unpacking writes only regular files and directories, refuses absolute paths, `..`, links and device files, caps size and file count, and matches every file to the manifest. A damaged key file stops signed installs with a message instead of falling back to trusting anything.
- **Release keys.** This version ships the project's two public keys: the release key (Ed25519, key id 88DFB54FC6C0E819) that signs every release, and the standby key (ES256, key id 76A2D96A6B0FAAAD) that can only sign a revocation. Both private keys live in managed key services and cannot be exported; see `docs/releasing.md`.
- **Known limitations.** There is no automatic code rollback; a signed `--release` never installs an older version (restore your backup, or use the unsigned `--ref`). The release manifest lists no schema migrations yet. `launch.py` (local mode) still installs from `requirements.txt`. A stolen standby key is as serious as a stolen primary (see `docs/releasing.md`). Not checked in a real browser (tests cover behaviour, not pixels).

5.45.1 — **The Access Explorer now names Active Directory accounts and servers wherever it can, shows a server limit in plain words instead of turning the rule back into text, and every row that still shows rule wording says exactly why.**
A fix release for the Access Explorer. The Resources tab and the resolver read the very same loaded lists (the model's `servers` and `active_directory_accounts`), so no new data is read, no new permission is needed and nothing new is stored.
- **Fixed.** Active Directory rules by domain ("AD accounts in domain(s): ...") stayed as rule text. The earlier check required EVERY account in the whole tenant to have a readable domain name and compared only one spelling of it; a single account without a domain (or a differently shaped one) kept every domain rule as text. Now the domain is read from every spelling (`domain.name`, a plain `domain` text, `domain.domain`, `domain_name`, `dns_name`), an account with no readable domain no longer blocks the others, and such an account is only a problem (reported, not guessed) when its user-principal-name or distinguished name points at a wanted domain.
- **Fixed.** A rule limited to some servers (by label, by server, or SSH servers) used to stay one rule-text row. The accounts are now named, and the row says in plain words "Only on servers labeled ..." in its opened view and lists the server names when they can be named with certainty (or says why not).
- **Fixed.** A rule with both a name condition AND a domain is now evaluated both as "both must match" and as "either may match". The accounts are named only if both readings give the same accounts; otherwise the row stays a rule-text row, says the readings disagree, and shows the accounts found as "possibly" candidates (the first three beside the rule text, all of them in the opened row), never as certain.
- **Fixed.** A shared Active Directory account named in a rule appeared twice: as a named row and again inside a "Shared AD account(s): name@domain" rule-text row of a limited-to-servers rule. A shared account is now named in every case and matched to the listed account by name, user principal name, or name plus domain, so it is one row however the rule spells it; its server limit is shown in the opened row.
- **Added.** Servers are named for the built-in labels. `system.hostname` matches the server's hostname exactly (a different letter case, or the server's alternative names, are only accepted when every reading agrees, else the row says they disagree); `system.os_type` (linux or windows) matches the server's OS family exactly; `system.os` matches the server's OS text exactly. If no server's OS text equals the label value but the value equals it once both are written in lower case with runs of spaces and punctuation as a single underscore (for example `ubuntu_24.04`), the servers are named but marked "Matched by OS name (inferred)" in the opened row and the exports. Several labels in one rule are read as "all" and as "any" and used only when both agree. Custom labels keep the 5.44.6 rules. The server rows now also show the server's OS in the opened row.
- **Added.** "Why this is not listed by name". Every row that stays a rule-text row carries a reason (a short code for the exports and tests, and a plain sentence on screen: "Why this is not listed by name: ..."). Codes: accounts_unavailable, servers_unavailable, no_resource_group, unsupported_selector, unsupported_name_format, name_field_unreadable, domain_unreadable, server_field_unreadable, system_label_unsupported, no_account_matched, no_server_matched, readings_disagree, resource_group_scope, shared_selection_unsupported, unsupported_selector_kind, no_selector. When several parts of one rule are unresolved the sentences are joined.
- **Added.** Exports gain "Why Not Listed By Name", "Candidate Names", "Server Scope" and "Match Note" columns. Search also finds candidate names, scope text and reasons.
- **Changed.** Rule-text rows keep their "selector" tag; when candidate names were found the first three follow it ("possibly: a, b, c +2 more") and the full list is in the opened row.
- **Security and privacy.** None. The new fields are derived in memory from lists the model already loaded; no new Okta or Okta Privileged Access call, permission or stored data. Candidate names are shown only to people who can already see the same lists in the Resources tab.
- **Known limitations.** Not verified against live data: (1) that `system.hostname`, `system.os_type` and `system.os` are computed by Okta from the server's `hostname`, `os_type` and `os` fields exactly as described in Okta's documentation; (2) the exact text of a server's `os` (the normalised "inferred" reading exists because the label value may be written differently from it); (3) that a server limit on an Active Directory rule combines alternatives as "or"; (4) which spelling of the domain the live account list uses. Still not named, with a reason: shared Active Directory accounts chosen by domain or by name rules (the model cannot tell which accounts the rule treats as shared); labels other than the three built-in ones that are not on a server's own label list (for example `system.cloud_provider`); any rule whose result depends on upper/lower case, on how conditions combine, or on the policy's resource group; and any list that could not be read completely. Not checked in a real browser (tests cover behaviour, not pixels).

5.45.0 — **The Access Explorer now answers "last used" from everything the app knows: the synced System Log archive plus a live top-up, with the evidence shown (when, how often, what counted, where it came from and how far back it looks). Several wrong answers ("Never used", "No policy grants access", inactive policies shown as access) are fixed.**
A minor release: a new server-side lookup and screen changes. No new permission is needed and no new data is stored.
- **Added.** One evidence lookup behind "last used". For a user and a list of resources it returns, per resource: the newest use (time, outcome, request id), the number of uses in the window, the latest events (time, event type, outcome, request id), the event types it counted, its source (archive, live, or archive + live) and the window it covers. The synced archive is read first (it is sorted, indexed per actor and reaches back up to 365 days, not only Okta's 90), then the live System Log is asked only for the time since the archive's last synced event (starting one hour before it, events de-duplicated), so a fresh answer never misses recent events and an old one does not stop at 90 days. One archive read and one live walk are made per distinct set of event types and shared by every kind that uses it.
- **Added.** Cross-validation. When the live log shows an event newer than the archive's last synced event, the union is shown and flagged "newer than the last sync". When the live top-up fails, the archive answer is shown and the row says the newest events could not be checked. Events whose ids match no resource in the model are never displayed.
- **Added.** Honest fallbacks. With no synced archive, no permission to read it, or an ingestion scope that does not hold a needed event type, the live 90-day answer is given and the screen says so ("The archive does not hold this event type: showing live 90-day data"). Today every event type the lookup needs is in the curated set (a test pins this). If the archive was last synced more than 90 days ago, a stretch of time cannot be read by anyone, so "never used" is not claimed and the row reads "Unknown".
- **Added.** Screen. A row reads "Last used 3 days ago" with a small count chip ("12 uses · 90d"). The opened row has a "Last used" section with a short Recent activity list (time, the action in plain words such as "Revealed password", "Checked out", "Issued gateway credentials", outcome, copyable request id), and a one-line footer ("Source: archive + live · covers 2026-07-20 to now · last synced 3 hours ago"). "Never used" always names its window ("Never used in 120 days"). Unknown and Not tracked always give a reason. A note above the Users rows states the source and coverage; the row tooltip lists the event types counted, because "last used" means a reveal, checkout or credential issue, not a login.
- **Added.** Server accounts. A server rule's account name (the rule's `username`) is now read into the model, the row is headed "server / account", and last used matches on the account. Counted: password reveals of a server account (matched by server and exact account name), checkouts of a server account (matched by exact account name only, because that event names no server; used only when the name is unique across the model, otherwise reported as ambiguous), and gateway-credential and user-credential issues (server-level: they name the server, not the account, and are labelled "server-level"). Event shapes were read from real events (read-only); names, ids and counts are not recorded here.
- **Added.** "Hide inactive-policy access" filter (offered only when some access comes from an inactive policy).
- **Fixed.** Inactive policies were counted as effective access. They are now listed as "inactive policy", show "Not in effect" instead of their actions, are marked in the opened row and the exports, and never make a resource "no approval or MFA".
- **Fixed.** SaaS and Okta account rows fell back to the Okta-side id, which is never a log target, and could say "Never used" wrongly. Without the account's own tracking id there is now no lookup and the row reads "Unknown: could not match this account".
- **Fixed.** A user whose groups could not be read showed "No policy grants access". The model now flags that user and adds a warning; the Users view says "groups could not be read".
- **Fixed.** A folder that could not be found now reads "Unknown: not found in the loaded projects" instead of "Not tracked (or the folder is empty)"; an empty folder says it is empty.
- **Fixed.** A combined Active Directory selector no longer loses its shared-account or server-scope parts: a selector with a server scope stays one selector row, and every selector description lists every branch (it used to stop at the first).
- **Fixed.** Rows with no stored name no longer crash the view's sorting (the id is shown); an object that no longer exists in any project shows "(deleted)". Same-named secrets, accounts or servers are told apart by a short id.
- **Fixed.** Secrets granted through a relationship are now tracked (they were "Not tracked"); a relationship-granted folder is tracked through its secrets.
- **Fixed.** The usage filters stayed disabled for a user with nothing trackable. Selector rows now say "(any account)" instead of a bare time.
- **Fixed.** The per-account list for database and Active Directory selectors was capped at the newest 50 events in total, hiding rarely used accounts; it now keeps the newest five per account, with no cap on the number of accounts.
- **Fixed.** Exports now match the screen in Users, Groups and Projects: only the visible rows (after search and filters), with the groups or policies they come through, whether the policy is active and, where the view has a lookup, the last-used text, time and count. The Projects export no longer lists unfiltered grants.
- **Changed.** Filter wording: "Used in the period read" and "Never used in the period read" (the period is no longer always 90 days).
- **Security and privacy.** The lookup reads the stored archive of the active environment only, filtered to the one user's own events, and never returns another environment's or another user's events. Reading the archive needs the same "view archive" permission as the reports; without it the lookup is live-only. Live access still needs "live read", unchanged. Every id, kind and name in the request is validated (plain identifiers only, size limits, 400 otherwise). No new secret material is read or stored; the response carries the same fields as before plus event types, counts and time stamps.
- **Known limitations.** Groups and Projects still have no last-used column: they would need one lookup per member. Two assumptions are unverified against live data: that a server account's name in the log equals the username in the rule, and that a SERVER_ACCOUNT checkout (which names no server) is always the account the rule means when the name is unique. A folder path is not added to same-named secrets (the model does not hold it); the short id is used instead. The archive window is read as far back as 365 days and the coverage start is the oldest event stored for the environment. Not checked in a real browser (tests cover behaviour, not pixels).

5.44.6 — **Last used no longer says "Never used" for a database or Active Directory account the user did use; Active Directory rows show the account's own name; server rules that can be named with certainty now list the servers.**
A fix-and-polish release for the Access Explorer. No new permission and no new stored data; the same project server lists the model already loaded are used.
- **Fixed.** A database account the user had revealed or checked out could still read "Never used". The last-used lookup matched the System Log's account id against the account's id in Okta Privileged Access, an equality that is documented only for SaaS and Okta accounts and was never verified for database and Active Directory accounts. An event now also counts when it is of the right account family (database, or Active Directory, as the event itself says) and the account name in the event equals the account's name exactly (same case, no partial match). Such events are marked as matched by name. The name is used only when it is unique among all accounts of that family; when two accounts share a name the row reads "Unknown" ("cannot tell which account") instead of guessing or claiming "Never used". The log event carries no project, so the match cannot be narrowed by project.
- **Changed.** Active Directory rows are headed by the account's own name only. The domain, which rule granted it and the rule text are in the opened row (a "Domain" line and "Matched by the rule selector"), in the rule cards, and in the CSV/Markdown exports (the "Applies To" column no longer appends the domain; a new "Connection or Domain" column and the existing "Rule Selector" column keep it). Shared Active Directory accounts that a rule lists by name are now rows named by that account; a rule that also covers accounts by domain or name pattern that cannot be named keeps a selector row for that remainder only. An account matched by both an individual and a shared reading appears once.
- **Changed.** A server rule written as labels ("Servers labeled env=prod") now lists the matching servers by name, with their project, when the answer is certain: the project server lists were all read, every server carries a readable label list, the rule has at least one plain label, every plausible reading (all labels or any label, upper/lower case, all servers or only active ones) gives the same servers, the policy's resource group does not change the result, and at least one server matches. Last used for these rows is unchanged ("Not tracked", as for servers named directly by id).
- **Deliberately unchanged.** A label rule stays a selector row when any of those conditions fails. Labels starting with `system.` (for example `system.os_type`) are always kept as selector rows, because it is not known that Okta lists those on a server's own label list.
- **Security and privacy.** None: the last-used request now also sends the account name it is asking about (the same name already shown on screen) to the app's own server; no new Okta or Okta Privileged Access call is made and nothing is stored.
- **Known limitations.** The account-name fallback and the label matching rest on unverified assumptions that need one check against the real console: that the listed server objects carry their labels, and that the System Log account name equals the account name shown by Okta Privileged Access. Case-insensitive or partial matches are never used, so an account renamed since the event reads "Never used". Individual Active Directory rules do not yet separate shared from individual accounts when matching by name or domain. A server rule is never named when it matches servers in a different resource group.

5.44.5 — **Database and Active Directory access is now listed by account name, not by the rule's wording, wherever the accounts can be named with certainty.**
A minor-behaviour release: the access model now names the accounts a rule covers. No new permission and no new stored data.
- **Changed.** A database rule such as "Database accounts in example-conn where name contains 'svc'" used to appear as one row with the rule text. Now each matching account is its own row labelled with the account name, with the connection (or Active Directory domain) as a muted sub-label; the opened row says which rule selector matched it. Rules for Active Directory accounts (by name condition or by domain) work the same way. This applies everywhere the access model is shown: Users, Groups, Projects, Resource Groups, Policies (rule cards), the per-type counts and rail lists, search (find an account by its name or by the rule text) and the CSV/Markdown exports ("Applies To" carries the account names and a new "Rule Selector" column keeps the rule text).
- **Changed.** Last used for these rows is now exact for that account (it no longer says "any database account" and no longer ignores the rule's connection or name pattern). One account matched by two rules appears once, with both grants.
- **Deliberately unchanged.** A selector stays a selector row (with the earlier "any account" last-used wording) whenever the match is not certain: a name format other than contains, starts with, ends with or equals; no connection or no name condition; a result that would differ depending on upper/lower case, on how several conditions combine, on which Active Directory name field is compared, or on the policy's resource group; an account list that could not be read completely; or no matching account at all. Shared Active Directory accounts and server rules ("Servers labeled ...") are also unchanged, because the loaded server list does not carry its labels.
- **Security and privacy.** None: the same data the model already loaded, matched in memory.
- **Known limitations.** A rule matching many accounts now produces many rows and many chips on a rule card. Check a real database rule against the console once.

5.44.4 — **Active Directory account access now shows when it was last used instead of "Not tracked".**
A fix-only release; no data is stored and no new permission is needed.
- **Fixed.** In the Access Explorer, a row for Active Directory account access (a rule such as "AD accounts in domain(s): ...") used to say "Not tracked". It now shows the newest time the user revealed an Active Directory account password in the last 90 days, or "Never used" / "Unknown" as for other kinds. Opening the row lists each account name with its newest access time, outcome and a copy-able request id, labelled "Any Active Directory account this user revealed" because the rule is a selector and the list is not narrowed to its domain or name pattern.
- **Changed.** Database and Active Directory selector rows now share one implementation, in every view that shows last accessed.
- **Not included.** Password rotations (system activity, very high volume) are never read. Only password reveals are counted: no Active Directory check-out event has been seen in the System Log, so none is guessed; if Okta starts recording one it will need adding.
- **Security and privacy.** None: the same on-request System Log query as other kinds, nothing stored.
- **Known limitations.** Two Active Directory rules for the same user show the same list. At most the newest 50 events are shown.

5.44.3 — **Database account access now shows when it was last used instead of "Not tracked".**
A fix-only release; no data is stored and no new permission is needed.
- **Fixed.** In the Access Explorer (Users, and the other views that show last accessed), a row for database access used to say "Not tracked: the System Log does not record access per resource of this kind". That was wrong: Okta Privileged Access records a database account being revealed or checked out. The row now shows the newest such access in the last 90 days ("Last used 3 days ago", "Never used", or "Unknown" when the lookup hit its page limit).
- **Changed.** Opening such a row lists, per database account name, the newest access time, outcome and a copy-able request id, with older events folded. Because a database rule is a selector (connections plus account-name conditions) and not a single account, the list is labelled honestly as "Any database account this user accessed" and is not narrowed to the rule's connection or name pattern.
- **Not included.** Password rotations are system activity, not a person using an account, and are left out. Active Directory accounts are not covered by this change; they still read "Not tracked".
- **Security and privacy.** None: the same System Log query the other kinds use, run only on request for the selected user, nothing stored.
- **Known limitations.** Because the rule's own connection and name conditions are not applied, two different database rules for the same user show the same list. At most the newest 50 events are shown.

5.44.2 — **In the Access Explorer, the per-type counts in the rail ("servers 2", "SaaS accounts 5" ...) are now dropdowns that list which resources are in that type.**
A minor release: screen behaviour only. No server, API or data change.
- **Added.** Each type count in the left rail (Users, Groups, Projects, Resource Groups, Policies, Relationships, and the current kind in Resources) opens in place, like the members and groups lists: a chevron, the count on the right, collapsed by default, several can be open at once. The list shows each resource by the name shown in the main pane (selectors by their label, for example "Servers labeled system.os_type=linux"); a long list scrolls inside the rail.
- **Added.** Clicking a name opens its type section if needed, opens its row (still one open row at a time), scrolls to it and moves keyboard focus to it. "Go to section" is the first item in every opened list and keeps the old jump-to-section behaviour.
- **Changed.** The list respects the search and filters: it shows only the resources currently visible, and the count reads "2 of 5" while something is hidden. When the page is narrower than 1100 px, the counts stay a band and an opened list appears as a panel under the band.
- **Security and privacy.** None: display code only; no new request or stored data.
- **Known limitations.** Not checked in a real browser (tests cover behaviour, not pixels); please look at both themes at wide and narrow widths. In Resources, the other kinds in the quick view still just switch kind.

5.44.0 — **The Access Explorer has a new, calmer layout in all seven views: a left rail with the selector, counts and filters, and a wide main pane of one-line rows that open in place.**
A minor release: screen layout only. No server, API or data change, and nothing was removed from what the views show; where a view now hides detail, it is one click away in the opened row.
- **Added.** A shared layout for Resource Groups, Projects, Resources, Policies, Relationships, Users and Groups. At 1100 px or wider (measured on the page content, not the window, so the side navigation is accounted for) the page is two columns: a sticky left rail (selector or identity, a count per resource type, filters, export) and a full-width main pane. Narrower, it stacks, and below 560 px rows wrap onto two lines. Sections can be expanded and collapsed individually or all at once, and clicking a count in the rail opens and jumps to its section.
- **Added.** Resource-first rows. For Users, Groups and Projects the old stack of rule cards is now one row per resource (a server, an account, a secret ...), grouped by resource type, with aligned columns: name, what they can do (in plain words), how they get it (the group or policy, "+N" for more) and, for a user, when it was last used. Rows alternate light and dark within each section and the stripes follow the rows you can see, so a search or filter never leaves a gap in the pattern. One row is open at a time, framed, and shows: what it is, what they can do, conditions, how they get it (every policy rule and group behind it) and last accessed.
- **Added.** A Filter menu in the rail. "No approval or MFA" (resources reachable by at least one rule that needs neither MFA nor an access request) for Users, Groups and Projects; for Users also "Used in the last 90 days", "Not used in 90 days" and "Not tracked", which wait until the last-accessed lookup has finished. Policies offer "Inactive policies" and "A rule with no approval or MFA"; Relationships offer "No assignments" and "Not used by any policy". Only filters the loaded data can answer are offered.
- **Added.** Last accessed (Users) shows a relative time ("3 days ago", exact time on hover) with the result, and a "N older" fold. Request ids are shortened and can be copied with one click.
- **Changed.** Resources is now an expandable list instead of a table: the row shows the name, a one-line summary, resource group and project, and state; opening it shows every column of the kind and the access history (or an Active Directory connection's discovery rules). A quick view in the rail lists the kinds that have resources and switches kind.
- **Changed.** Policies and Relationships are lists you open (no separate selector). A policy opens to its principals, last-modified line, per-policy export and every rule; a relationship opens to each of its assignments with principals, resolved resources and the policies using it. Resource Groups show Projects and Policies as sections with the delegated admin groups, who has access and the resource types covered in the rail. Project settings stay available as a section of the Projects view.
- **Changed.** Removing a user from a group (Users view) moves to two places, both with the same confirm step and the warning when the group also backs other policies: "Remove" beside each group in the rail's group list (only for groups that grant something, as before), and "Remove from group" in every opened resource. The Export and Refresh buttons stay in the bar above the layout.
- **Changed.** The page now uses the full width instead of stopping at a fixed width. Search stays the shared typo-tolerant search in every view.
- **Fixed.** Muted text had less than the recommended contrast on the lighter row stripe in the dark theme and in some places in the light theme; it is now lifted in both themes.
- **Removed.** Nothing user-visible. The old per-rule "Access via" chips and the table in Resources were replaced by the rows above; their information is in the opened row.
- **Security and privacy.** None: display code only; no new request, no new stored data, nothing is logged. Request ids are copied to the clipboard only when the button is clicked.
- **Known limitations.** The layout and zebra stripes could not be checked in a real browser during development (automated tests cover the logic, not the pixels); please look at both themes at wide, narrow and phone widths. Folders show "Not tracked" per folder and roll up the newest access of the secrets inside them. Usage filters exist only in the Users view because only it looks up last access.

5.43.1 — **Fuzzy (typo-tolerant) search now works in every picker and list that filters data already loaded in the browser.**
A fix-only release; no server, API or data change.
- **Added.** The per-user exception picker (Environments → Shared permissions) is now the shared searchable dropdown instead of a plain native one, so a long list of users can be searched by e-mail, Okta org or user id, with typo tolerance and match highlighting. The group and workload-role checkbox lists in the Assign access dialog get the same search box once they have 8 or more entries.
- **Changed.** The shared dropdown can now search text that is not displayed: users are found by e-mail, login name and first/last name as well as display name; resource groups and relationship assignments are also found by their description. All of it uses the one shared matcher (`useFuzzyFilter`).
- **Left exact on purpose.** The typed-confirmation box for permanently deleting orphaned archives (a typo must never confirm a destructive action), the CSV import mapping, ID lookups, and the fixed short lists (outcome, banner style, allow/deny settings).
- **Known limitation.** The audit log search box searches only the entries already loaded in the browser (it was already fuzzy; use "Load more" to search further back). There is no server-side search.
- **Security and privacy.** None; all of this filtering stays in the browser.

5.43.0 — **Shared users can no longer write to the owner's OPA team / Okta org or import a CSV into the owner's archive unless an admin allows it; admins can make exceptions for one user; an additional login gate's site no longer reaches the shared-permission settings or archive purges.**
A minor release: the per-user exceptions are a new feature (a new
migration, a new API field, a new screen section and a new header from the
login gate). The new defaults and the second-gate blocks were 5.42.0's open
decisions SP-1, SP-2 and SP-5.
- **What shared users lose on upgrade.** A user working in an environment
  ANOTHER user owns and has shared now gets `403` with `"reason":
  "shared_permission_denied"` when they:
  - **write to the owner's OPA team or Okta org** with the owner's
    credentials (`tenant_write`): create resource groups, projects, folders
    and security policies, delete folders, change group membership, create
    Okta groups with Group Push, run the Folder Builder's Create Folders;
  - **import a CSV into the owner's compliance archive** (`import_csv`).
  This applies from the first start of 5.43.0 (they are built-in defaults,
  not stored settings, so there is nothing to migrate) -- including when
  upgrading straight from 5.41.0 or older, where shared users could do both.
  Owners are never limited. Reading (archived reports, live queries) and
  resetting the sync watermark stay allowed; Sync now and the sync settings
  stay off, as in 5.42.0.
- **How an admin allows it again.** **Shared permissions** (sidebar) sets
  the global default for every shared environment; **Environments → Shared
  permissions** on one environment overrides it for that environment; set
  *Write to the OPA tenant / Okta org* or *Import a CSV into the archive*
  to *Allow*. Each change needs a fresh MFA approval (hosted mode) and is
  audit-logged as `shared_permissions.update`. Do it from the main login
  address (see below).
- **Per-user exceptions.** **Environments → Shared permissions → Per-user
  exceptions** allows or refuses one thing for one user on one
  environment, whatever that environment's setting says (a user exception
  beats the environment's override, which beats the global default, which
  beats the built-in default). Pick the user by e-mail from everyone the
  login gates have vouched for since this version (they must have signed
  in once), or type their Okta issuer and user id. Same admin-only rule,
  same MFA approval, same `shared_permissions.update` audit entry (`"scope":
  "user"`, with the user and each value before and after). One check still
  decides everything (`shared_capability_allowed`, now told the caller's
  issuer), and the environment list's `permissions` show `"source":
  "user"` for the caller's own exception.
- **Users are told apart by Okta org.** A user is the login gate's Okta
  issuer plus their Okta user id (`sub`): an id alone is only unique
  within one Okta org (OpenID Connect Core 1.0, section 5.7), and an
  additional gate fronts another org. The gate now sends its issuer as
  `X-Auth-Issuer` on `/verify`; nginx forwards it like `X-Auth-Sub`
  (overwriting a client-sent copy) together with `X-Nginx-Issuer-Forwarded`
  set to the proxy secret, and `serve.py` believes the issuer only with
  both the proxy secret and that marker -- an older site passes a
  client-sent issuer through untouched and never sends the marker. An
  exception never matches the same id from another org, nor a request
  without a believed issuer (local mode, or a site or gate older than this
  release). The audit log records the actor's issuer
  (`details.actor_issuer`) when there is one. Changing a gate's Okta
  authorization server (`OKTA_AUTH_SERVER`) changes its issuer, so its
  users' exceptions stop matching and must be set again. The picker's list
  (`known_identities`) is refreshed when a user reaches the backend, at
  most once a day, and a user not recorded for 400 days whom no exception
  names is dropped from it.
- **An additional login gate's site (SP-5).** Like Access control
  (GATE-04), the site `setup-second-gate.sh` generates now answers `403`
  on the shared-permission settings (`/api/shared_permissions`, read and
  write), the orphaned-archive list and purge (`/api/archives`), and an
  environment delete that also purges its archive (`?purge_archive=1`): a
  location can't match a query string, so the site refuses any `DELETE`
  whose raw query string mentions `purge` or carries a percent-escape,
  checked before any location and on the request exactly as sent (nginx's
  normalised path could differ from the one `serve.py` routes on).
  Ordinary deletes (`?id=<uuid>` at most) pass. These are settings of the
  whole backend, changed from the main gate's site; there the dashboard
  says so instead of a bare `403`. Its users' own Environments changes
  still work. The environment list no longer carries other users'
  exceptions (only `/api/shared_permissions` does).
- **Paths with `.` or `..` segments** (also percent-encoded) under
  `/api/` are refused with `400`: nginx resolves them before its own checks
  while `serve.py` routes on the raw path, so the two could disagree about
  which route a request is. No route of this app has one.
- **Operator action and deploy impact.**
  - **Migration 009** (automatic at start): adds `shared_permission_grants`
    (removed with their environment) and `known_identities`. Nothing
    existing is altered; no evidence-chain table is touched. Rollback-safe:
    older code ignores both tables. A rollback to 5.42.0 or older also
    brings back that release's defaults: shared users may write to the
    owner's tenant and import CSVs again unless an admin stored a global
    *Don't allow* for both before rolling back.
  - **nginx:** the main site template forwards `X-Auth-Issuer`;
    `deploy.sh` applies it and restarts every login gate, as usual.
  - **An additional gate's site picks up none of this until it is
    regenerated** (`deploy.sh` never touches it): remove
    `/etc/nginx/sites-available/opa-<name>` and its `sites-enabled` link
    and re-run the same `setup-second-gate.sh` command (docs/hosting.md),
    AFTER deploying 5.43.0 (it is built from the live main site). Until
    then that site has no SP-5 blocks, its users' issuer is not believed
    (no marker, so no per-user exception applies there), and -- if it
    predates 5.42.0 -- it still refuses Environments changes
    (`step_up_unavailable`).
- **Tests.** The built-in defaults are pinned in two places (the engine
  test and the authz matrix, which now states them itself), and every
  tenant-write and CSV-import route is driven as a shared user with
  nothing configured (`403 shared_permission_denied`) as well as through
  global/override changes. Per-user exceptions: precedence in both
  directions, no match across orgs or without an issuer, the issuer header
  believed only from nginx, a granted user can run Sync now and another
  shared user (or the same id from another org) can't, MFA binding (the
  save's body can't change the user or capability; single use; another
  admin can't spend it), audit details, migration 009 constraints, the
  picker. The generated second site is served by a real nginx: every
  blocked route (and encoded / mixed-case / double-slash forms of the
  purge, including `..` / `%2e%2e` paths that nginx and `serve.py` would
  read differently) answers `403` without reaching the backend, everything
  else is still proxied with the gate's issuer; a client-sent issuer or
  marker never reaches the backend. Every new rule was mutation-checked.

5.42.0 — **Admins decide what users may do with an environment shared with them (a global default plus per-environment overrides), and every change in the Environments area now needs a fresh MFA approval.**
A minor release (two new features). Until now a shared environment gave
every other logged-in user the owner's credentials for everything this app
does except the sync controls. Sharing stays the owner's decision; what
sharing allows is now an admin's. Separately, every change made from the
Environments area now goes through the same step-up MFA approval as the
Access Control save, for every user.
- **Upgrade behaviour: nothing changes until an admin changes a setting.**
  The built-in defaults are exactly what a shared user could do before:
  view archived reports, live read queries, write to the owner's OPA team /
  Okta org, import a CSV into the archive and reset the sync watermark are
  allowed; **Sync now and the sync settings stay off** (owner-only, as
  before -- a shared user now gets `403 shared_permission_denied` there
  instead of the old `404`). Owners are never limited, on any setting. Migration 008 adds two
  empty tables, so every setting starts at its built-in default.
- **Shared permissions (admins only).** Seven settings, one per thing a
  shared user can do: *view archived reports* (reports, resource history,
  sync status, the basic evidence-chain check), *live read queries* (Access
  Explorer, Folder Builder lists and preview, the Secrets and Service
  Accounts dashboards -- these two also need *view archived reports*),
  *write to the OPA tenant / Okta org* (resource groups, projects, folders,
  security policies, group membership, new Okta groups with Group Push),
  *import a CSV into the archive*, *reset the sync watermark*, *run Sync
  now*, *change sync settings*. Set a global default in **Shared
  permissions** (sidebar) and override it for one environment under
  **Environments → Shared permissions**: inherit, allow or don't allow,
  shown with the value in effect and where it comes from (built-in default,
  global default or the environment's override). Only admins can see or
  change them (the local-mode operator is the admin there); every change is
  audit-logged as `shared_permissions.update` with each capability's stored
  value before and after. Admins using someone else's shared environment
  get the same limits as anyone else.
- **Enforced by the server, on every route.** One check, run after the
  route's own visibility check (a private environment is still a 404,
  never a 403 that confirms it exists); a refusal is a `403` with
  `"reason": "shared_permission_denied"` and the capability. Environment
  rows in `GET /api/environments` now carry `permissions` (what the caller
  may do; only on rows the caller's by-name routes reach) and, for admins,
  `permission_overrides`; the UI only mirrors them:
  each shared row lists what you may and may not do, a notice above the
  page names what the active shared environment doesn't allow, and Sync
  now, the sync settings, the watermark reset, the Folder Builder's Preview
  and Create Folders are disabled with the reason. Other actions refused by
  the server show its message.
- **Sync now on a shared environment, when an admin allows it,** runs the
  owner's sync: the owner's stored Okta token and the owner's saved sync
  settings, both looked up by the environment's id, never its display name
  (display names are not unique across owners, nor among owner-less
  environments, which could hand a sync another environment's token). Only
  the owner can choose a different ingestion scope for a run, and a shared
  user allowed to change sync settings still can't change retention (it
  deletes archived events). The scheduler and every sync now read the
  schedule and credentials by id too.
- **MFA for every Environments change (hosted mode).** Creating, editing
  (credentials and rename included), deleting (with or without its
  archive), sharing or unsharing an environment, saving sync settings,
  resetting the sync watermark, importing a CSV into the archive, purging an
  orphaned archive and changing shared permissions now each need a fresh
  Okta MFA approval -- the Access Control save's own mechanism, for every
  user: the change is checked and stored as a pending action (bound to your
  Okta identity, single use, 15 minutes), you approve it at the gate's
  `/step-up`, and it is applied on the way back through
  `/api/environment_changes/save` (its own nginx location with
  `auth_request /verify_stepup`). The approval covers exactly the change
  that was stored: whatever the browser sends with the save is ignored, an
  approval can't be used twice or for another change, an Access Control
  approval can't be used here (or the other way round), and every check runs
  again when the change is applied -- including that the environment's name
  still means the environment that was checked (otherwise `409
  target_changed`, nothing applied). A request the server would refuse is
  refused before the MFA step, as in local mode. One user can have at most
  20 changes waiting for approval. A form whose approval doesn't complete
  (cancelled, failed, expired) reopens with your input. The environment
  form's key secret and Okta API token are never written to the pending
  action (credentials stay in the keychain only); they wait in the
  server's memory, and if the server restarts during the round trip the
  save asks you to type them again. **Not gated** (not configuration
  changes): activating an environment, Sync now, and read-only views such
  as the integrity check. **Local mode** has no login gate and no identity
  provider to step up with, so there these changes apply at once, as
  before. On a brand-new environment's first sync, "save settings, then
  import a CSV" is two approvals in hosted mode.
- **Operator action and deploy impact.**
  - **Migration 008** (automatic at start): adds `shared_permission_defaults`
    and `shared_permission_overrides` (overrides are removed with their
    environment). Nothing existing is altered; no evidence-chain table is
    touched. **Rollback-safe:** older code ignores both tables; settings
    made in 5.42.0 simply stop applying until it is re-deployed.
  - **nginx:** the site template gains the `/api/environment_changes/save`
    step-up location, and `location /` now drops a client-sent
    `X-Auth-Action-Id` / `X-Nginx-Stepup-Location`. `deploy.sh` applies it as
    usual. **An additional gate's site** (`setup-second-gate.sh`) is a
    snapshot `deploy.sh` doesn't update: until it is rebuilt (remove it and
    re-run the same `setup-second-gate.sh` command, see docs/hosting.md),
    Environments changes made through that hostname are refused with
    `"reason": "step_up_unavailable"` -- they fail closed, never ungated.
  - Your OIDC app's Authentication Policy must really require a second
    factor for step-up, as for the Access Control save (docs/hosting.md).
- **Also:** `consume_pending_admin_action` takes an optional list of the
  action types its caller applies (the Access Control save now passes its
  own), so one kind of approval can't be spent on another. A session whose
  environment was deleted under it gets "no active environment" (`409`).
- **Tests.** The HTTP authz matrix now pins every environment and session
  route to the capabilities it checks (read from the route's code, so a new
  environment route without a declared capability fails CI) and drives each
  one as a shared non-owner with the built-in defaults, a global deny, a
  per-environment allow, a per-environment deny and back to inherit -- the
  owner and an admin alongside. Every Environments change is driven through
  its step-up: nothing happens before approval, a save not through the
  step-up location, by another user, without an approval, replayed,
  expired, or with another kind of approval is refused, and the stored
  request (not the save's body) is what runs. Plus migration 008, the audit
  entries, secrets never in the pending table, the nginx location (served
  by a real nginx), and frontend tests for the permission mirroring, the
  admin screens and the MFA round trip.

5.41.0 — **Deploy script, launcher and CI: the remaining twenty-three findings from the 2026-10-05 external review (OPS-02, OPS-05..11, OPS-13, OPS-14, OPS-16, OPS-17, LNCH-01..07, TEST-10..13), plus the nginx site template no longer carries one server's values.**
Batch 6 of the review's remaining findings. A minor release, not a
patch: `server/deploy.sh` gains settings (`--ref`, `.deploy.conf`, an
opt-in archive backup) and the launcher gains a project virtual
environment. Nothing in the app, its API, its reports or its data
changed.
- **Operator action and deploy impact.**
  - **Before deploying, check the deploy sudoers rule.** `deploy.sh` now
    checks every `sudo` command it will run (`sudo -n -l`) before it
    changes anything, and stops with the list of missing grants. A rule
    written for `deploy.sh` before 5.36.0 is missing the current rollback
    grant, `cp <install dir>/.nginx-deploy-backup
    /etc/nginx/sites-available/opa-secrets-wizard` (docs/hosting.md step
    7c has the full rule). The first deploy of 5.41.0 still runs the
    previous release's fetch-and-sync step, so on that one deploy the
    check happens after the files are synced and before anything is
    rebuilt or restarted.
  - **The nginx site template is now a template.** Its `server_name`
    lines say `REPLACE_WITH_SERVER_NAME` (they held the maintainer's
    address, which `deploy.sh` then wrote over everyone else's). On every
    deploy, `deploy.sh` carries the live site's own proxy secret,
    `server_name` values and certificate paths into the new template
    (`server/nginx_bake.py`), so a site that already follows the template
    sees no change. It refuses before changing anything when the live
    site has a different number of those directives than the template
    (e.g. an extra server block added by certbot), or still has the
    placeholder proxy secret.
  - **File modes `deploy.sh` now reports (OPS-09).** It can't change them
    without new sudo grants, so it prints the one-time fix on every run
    until it's done: a live nginx site readable by every local account,
    or owned or writable by anyone but root (`sudo chown root:<app user's
    group> <site> && sudo chmod 0640 <site>`; `sudo cp` keeps that owner
    and mode on every later deploy); a leftover
    `sites-available/opa-secrets-wizard.deploy-backup` from a pre-5.36.0
    deploy (it holds an old copy of the proxy secret: `sudo rm` it); a
    systemd unit file the app user can write (`sudo chown root:root`,
    `chmod 0644`).
  - No systemd unit, environment variable or nginx directive changed:
    no `daemon-reload` is needed, and the nginx site changes only if it
    still predates 5.40.5's template.
  - **Create `.deploy.conf` only after the first 5.41.0 deploy**: that run
    still syncs with the previous release's exclude list, which deletes
    it. Use environment variables for that one run.
  - Rollback: `deploy.sh --ref <commit>` deploys any commit from 5.41.0
    on. A release before 5.41.0 brings a `deploy.sh` that only works in
    its own hardcoded install directory, so `--ref` to one is refused
    anywhere else (on the maintainer's server it is allowed and logs
    `deploy.started` twice for that run). Nothing new is stored.
- **`server/deploy.sh`.**
  - **Runs from wherever it's installed (OPS-02).** The install directory
    is the script's own location; there is nothing to edit (an edited
    path used to be overwritten by the script's own sync, and the rest of
    the run used the maintainer's). Optional settings come from the
    environment or `<install dir>/.deploy.conf` (read, never executed;
    kept across deploys): `OPA_REPO_URL` (a fork), `OPA_DEPLOY_REF`,
    `OPA_BACKEND_PORT`, `OPA_NGINX_SITE` (a site file outside
    `sites-available`), `OPA_DEPLOY_BACKUP_DIR`.
  - **Deploys a chosen version (OPS-06).** `--ref <branch | tag | full
    commit>`; the deployed version and commit are printed and logged.
    `npm ci --ignore-scripts`: no dependency runs an install script on
    the server (the lockfile's only one is a macOS-only optional
    package).
  - **Checks before changing anything (OPS-11).** One deploy at a time
    (`flock` on `.deploy.lock`); every sudo grant, and -- where sudo can
    show it (classic sudo 1.9.15+ prints the matching rule for `sudo -l -l
    <cmd>`) -- that it needs no password, since an account that is also in
    `%sudo` would otherwise pass for a rule it doesn't have. sudo-rs
    (Ubuntu's default since 25.10) and older sudo print only the command,
    so there the check confirms the grant exists and says so;
    that the live nginx site's layout carries over onto the new template;
    that the live nginx
    site is readable; that no nginx rollback copy is left from a run
    whose rollback failed (that copy may be the last good config, so the
    deploy stops instead of overwriting it). The temp copy it runs from
    is started with `bash <file>`, so a `noexec` `/tmp` works.
  - **Services must actually stay up (OPS-11).** The backend must answer
    `/api/version` with the new version from a new process (so a
    same-version hotfix whose restart didn't happen is caught) within
    30 s; each login gate must answer `401` on `/verify`; and none of
    them, nor the host status service, may have been restarted by
    systemd on its own since (a crash one second after the restart used
    to pass) -- checked again 5 s after the last restart.
  - **The frontend is built beside the live one and swapped in.** A
    failed build leaves the running UI untouched; the server never
    serves a half-emptied `dist/`.
  - **Exactly one result in the Audit Log (OPS-10).** Every run that gets
    past the clone logs one `deploy.started` and one `deploy.completed`
    or `deploy.failed` with the stage (`preflight`, `rsync`,
    `pip_install`, `frontend_build`, `db_backup`, `restart_gate`,
    `post_restart_check`, `nginx_validate_failed`, ...). Several failure paths
    used to leave only `deploy.started`. "Done" is printed at the very
    end, after the nginx step.
  - **Secret-bearing files owner-only from the first byte (OPS-09).** The
    baked copy of the site in the install directory is `0600` (it was
    left `0664`), and the rollback copy is created `0600` rather than
    copied and then narrowed.
  - **Opt-in archive backup.** With `OPA_DEPLOY_BACKUP_DIR` set, an
    online copy of `audit_store.db` (SQLite's backup API, checked with
    `integrity_check`, at the path the service actually uses) and of
    `audit_log.jsonl` is taken before the services restart, after a free
    space check. Nothing there is ever deleted by `deploy.sh`.
  - **The "unit file changed on disk, run daemon-reload" warning
    explained.** It is not caused by `deploy.sh` (the unit files are
    outside the directory it syncs). systemd marks EVERY unit that way
    after any enable/disable that wasn't followed by a reload -- e.g.
    snapd mounting a refreshed snap -- until the next `daemon-reload`.
    `deploy.sh` now tells that case (harmless) apart from an OPA unit
    whose own file changed (the restart then uses the old definition --
    a warning with what to do).
  - GNU `grep -P` is no longer required.
- **`server/setup-second-gate.sh`.**
  - **The Cloudflare tunnel token stays off sudo's log (OPS-13).** It is
    handed to `cloudflared service install` by file path inside a root
    shell (sudo records the command line it runs); the staged file is
    shredded whether or not the install works, and a failure shows
    cloudflared's output with the token masked. The script's header now
    says what cloudflared itself does with the token (it writes it into
    its own unit file and process arguments).
  - **A generated site that breaks `nginx -t` is never left enabled
    (OPS-14).** The script finds out whether the new site is the cause
    (by testing without it); if so it is removed (a copy kept in the run's
    backup folder) and nothing is reloaded; if nginx is broken for another
    reason, it says so. A re-run checks an existing site the same way.
    Temp files holding secrets are removed on every exit, failing steps
    show their output, the informational checks can't stop the script,
    an origin already in `EXTRA_ALLOWED_ORIGINS` is matched as a whole
    entry (`opa.example.com` used to match `xopa.example.com`), and the
    generated sudoers line uses this host's `systemctl` path and the app
    user's real primary group.
- **Launcher (`launch.py`, `start-wizard.sh`, the `.bat`).**
  - **Never stops a process that isn't this folder's server (LNCH-01).**
    It used to SIGKILL every process whose command line contained
    "serve.py" (another project's server, an editor). Now only the process
    LISTENING on the port, only if it runs this checkout's
    `server/serve.py`, only after asking, and with SIGTERM first.
  - **Installs that work (LNCH-02).** Python packages go into a project
    virtual environment (`.venv`), which the launcher then uses
    (`pip install` into a system Python is refused on current
    Debian/Ubuntu/Homebrew, and the failure used to be silent); a
    package-manager Node that's still too old is named as such instead of
    "close and re-run" forever; Arch uses `pacman -S --needed` (no
    partial upgrade); a missing Node no longer blocks a launch that has a
    build to serve.
  - **Build failures are not hidden (LNCH-03).** The frontend is rebuilt
    only when its sources changed; a failed build offers `npm ci` and
    retries; with no earlier build the launcher stops; with a stale one it
    asks. `npm ci` replaces `npm install` (never rewrites the lockfile).
    The launcher exits with the server's status.
  - **Clean shutdown (LNCH-04).** On Mac/Linux the launcher becomes the
    server process, so Ctrl+C, SIGTERM and SIGHUP reach it directly and it
    can't be orphaned; on Windows the server gets 10 s after Ctrl+C before
    it is terminated.
  - Runs from the checkout's folder whatever the current directory
    (LNCH-06). The wrappers check for Python 3.9+ before handing over and
    say what to install (LNCH-05); `start-wizard.sh` said 3.8.
- **Python 3.9 really works (OPS-07).** `server/auth_gate.py` crashed at
  import on 3.9 (`list[str] | None` annotations); fixed, and CI now runs
  the whole suite on 3.9, 3.12 and 3.14.
- **CI and dependencies (OPS-16, OPS-17).** Read-only token, actions
  pinned to commit SHAs (Dependabot now updates them), ShellCheck at
  warning level, `npm run lint`, `npm audit` of runtime dependencies,
  newer pushes cancel older runs off `main`, and the frontend build is
  checked on the oldest Node versions `package.json`'s new `engines`
  field accepts (20.19.0, 22.12.0). The README now says the frontend
  tests need Node 22.22.2+/24.15+, and the quickstart uses a virtual
  environment and `npm ci`. `source-map-js` (a build-time dependency)
  goes to 1.2.2 for GHSA-68fv-2mgg-jv7q. `server/start-headless.sh` and
  `start-wizard.sh` are executable in git (OPS-08). `.bat` files are
  checked out with CRLF line endings.
- **Hosting guide (OPS-05, OPS-08, OPS-10).** A first-install checklist
  (packages, `loginctl enable-linger`, the environment file created
  `0600` before any secret goes in, `KEYRING_UNLOCK_PASSWORD`, a
  certificate, the site installed `root:<group> 0640`); the sudoers step
  now says plainly that the deploy grant is root-equivalent for that
  account; a "Redeploying" section covering the settings and every new
  message; the stale "nginx drift only warns" text is gone.
- **Tests (TEST-10..13, LNCH-07).** `tests/test_deploy_sh.py` runs the
  real `deploy.sh` end to end against a temp install with stubbed system
  commands (66 cases: relocation, settings, refs, preflight, lock, the
  handoff from the previous release's script, every failure stage, nginx
  carry-over, rollback and file modes, the daemon-reload note, the
  backup); `tests/test_setup_second_gate_sh.py`,
  `tests/test_nginx_bake.py`, `tests/test_launch.py`; the scheduler's
  date math and back-off with an injected clock (`_scheduler_tick`,
  split out of the loop); table and seeded property tests for the
  dotenv, Link-header, folder-name and CSV round-trip parsers and the
  CSV formula guard; a second admin can't save the first admin's
  prepared change over HTTP (TEST-12); the Windows half of the
  `allow_reuse_address` rule is pinned (TEST-13). `tmp_audit_store` now
  closes and restores its connection, and a test that reaches
  `audit_store` without it fails instead of opening the real database
  (LNCH-07) -- which found one test whose `monkeypatch.undo()` would
  have. An adversarial review of this release found ten more issues
  (rollback to a pre-5.41 ref outside the maintainer's path, `.deploy.conf`
  lost on the first upgrade, password-requiring sudo rules passing the
  pre-check, the launcher not recognising its own venv, late crashes,
  the nginx layout check running after the restarts, Windows Ctrl+C after
  the venv relaunch, and smaller ones); all are fixed and tested.

5.40.7 — **Frontend: twenty-four findings from the 2026-10-05 external review (UI-04/05/07/10..22, FE-04/05/07/09/11..13/15), plus an admin screen for archives left behind by deleted environments.**
Batch 5 of the review's remaining findings. No report content or export
format changed: every compliance report and export shows and writes the
same rows, columns and timestamp format as before (the review's UI-08
export-timestamp change and the CSV byte-order mark are open decisions,
not shipped). Server changes are additive.
- **Operator action and deploy impact.**
  - Nothing to do. Rollback to 5.40.6 is code-only and safe: nothing new
    is stored, and the new response fields are ignored by older pages.
  - After the deploy, open browser tabs keep running the old page until
    they are reloaded.
- **Noticeable changes.**
  - **Expired sessions (FE-05).** In hosted mode, when the login gate
    refuses a request, one "Your session has expired" prompt appears
    instead of a stream of "Failed to fetch" errors. "Sign in in a new
    tab" keeps the current page (and an unsaved Folder Builder tree);
    "Continue" then retries. API calls no longer follow redirects
    (`redirect: 'manual'`); the app never redirects an `/api` call
    itself, so a redirect there (or a bare `401`) means the gate wants a
    login. A `401` that carries the server's own JSON error (a proxy-secret
    misconfiguration) is shown as that error instead. A failed Access
    Control save after step-up says the step-up expired and to save again,
    without the session prompt. After signing in again, "Continue" retries
    only what failed and picks a running sync's progress back up.
  - **Switching environment clears the old one (UI-05).** Every cached
    view, selection, progress poll and Access Explorer model from the
    previous environment is dropped -- before anything re-renders -- when
    the active environment changes, when the active environment is
    reconnected to a different OPA team or Okta org, and when another tab
    switches it (the environment list is the one query that still
    refetches on window focus).
  - **Environments dialog acts on the row you click (UI-07, UI-16).** The
    "active" badge is matched by id (an admin no longer sees several
    owners' same-named rows all marked active). Activate is offered only
    on rows that activating by name would actually reach; the server
    refuses (`409`) if the name now points somewhere else, and otherwise
    activates (and stores as active) exactly the row that was clicked. Sync settings
    and the footer's "Sync now" are offered only on your own environments
    (on a shared one they always failed). Sharing an environment asks
    first; a fresh form never shows the last attempt's error; "Saved, but
    could not connect" closes the form and shows the saved row.
  - **Access Explorer keeps its data between pages (UI-10).** Leaving and
    coming back no longer re-runs the full tenant scan. A failed refresh
    re-enables Refresh (it used to stay "Refreshing…") and keeps the
    previous data on screen.
  - **Failures are no longer shown as "no events" (UI-04).** A failed
    report, resource history or report list shows the error with Retry.
    Changing the date range keeps the previous rows visible (labelled)
    while the new range loads, and export waits for the new rows.
  - **Date ranges (UI-18).** The pickers say they are UTC days, From after
    To is refused, an untouched To follows today, and the Timestamp column
    names the viewer's time zone. An outcome filter that no longer matches
    anything is cleared.
  - **Reports home (UI-14).** Card counts say "events, all time" (the
    report opens on 90 days). Per-card and "Export all" exports show
    progress, can't be double-clicked and report failures; "Export all"
    still writes nothing unless every report loaded (a file named "all"
    is never partial), and now names the reports that failed.
  - **Audit Log (UI-13).** "Load more" appends instead of reloading the
    whole list, and each older page is checked against the last entry
    shown (new activity in between reloads the list rather than showing a
    duplicate or skipping one); same-second entries no longer collide;
    Refresh runs one MFA backfill at a time; the search says it covers the
    loaded entries.
  - **Folder Builder (UI-17, UI-21, FE-11, FE-13).** Changing the resource
    group or project drops the folder ids loaded from the previous one
    ("Delete from OPA" / "Assign access" used to send them to the new
    project). Loading a CSV over an edited tree and saving over an
    existing file both ask first; a CSV without a `path` column is refused
    with a message; Save, Preview and Create wait until every folder has a
    valid name that is unique among its siblings.
  - **Users tab (UI-12).** "Last accessed" no longer says "loading…"
    forever: not shown at all for a service account, "unavailable" with
    Retry when the lookup failed.
  - **Evidence-chain check in the app (FE-15).** Environments → sync
    settings → Evidence chain → Verify (Deep check for admins and local
    runs; it polls the `202` itself).
  - **Orphaned archives (DATA-12 UI).** Admins (and a local run's
    operator) get an "Orphaned archives" screen listing archives whose
    environment was deleted, with event count, size, date range and
    manifest count, and can purge one after typing the first 8 characters
    of its id.
  - **Smaller fixes.** A dismissed announcement no longer hides later ones
    (UI-11); two toasts at once no longer share an id, and error toasts
    stay 8 s (UI-15); the assign-access warning names new workload roles
    too (UI-20); CSV export quotes a bare carriage return and Markdown
    export escapes newlines, pipes and backslashes so tables stay intact
    (FE-09); search highlights can't duplicate text (FE-12).
  - **Accessibility (UI-19).** Every form field has a label tied to it,
    every icon-only button has a name, resource rows open from the
    keyboard, the per-card export button is visible on keyboard focus,
    `<select>` gets the focus ring, the active nav item is marked.
- **Requests and retries (FE-04, FE-07).** Queries no longer refetch on
  window focus (the banner still does) and retry only network errors and
  5xx, at most twice. Progress polling never overlaps, stops on unmount
  and environment change, survives one failed read, and treats a job the
  server no longer knows about (restart) as an error instead of polling
  forever; a sync already running (scheduled, another tab) is shown (a
  CSV import holding the slot is not mistaken for one). Views that a
  write changes are refreshed by that write (policy assignment, folder
  create/delete -> Secrets Access report; removing a user from a group ->
  groups and "last accessed").
- **Server (additive).**
  - `GET /api/environments` adds `active_id` and, per row, `addressable`.
  - `POST /api/environments/<name>/activate` accepts an optional `{"id"}`:
    `409` when the name resolves to a different environment, `400` for a
    non-string id; otherwise that id is activated and stored as the active
    pointer (the audit entry records it). Without `id`, unchanged.
  - `POST /api/access/bootstrap/start` returns `steps` with
    `already_running` too.
  - A sync now claims its slot before the worker thread starts, so two
    starts can't both run and the first status poll never sees the
    previous run's "done"; a start that fails unexpectedly releases it.
- **Removed dead code (UI-22, FE-15).** `TabBar.tsx`, the unused
  self-contained dialog triggers, the unused `contains` parameters and
  `findNode`; `Content-Type` is sent only with a body; the `run_time`
  comment now says UTC.
- **Tests.** Python: `tests/test_review_batch5_routes.py` (10). Frontend:
  vitest grows from 58 to 191 (polling loop, both job hooks, fetch
  wrapper, query defaults, environment rows/dialog, reports, audit log,
  CSV bar, folder builder, orphaned archives, export escaping, tree
  utilities, accessibility labels). Smoke-tested in headless Chromium
  against `server/serve.py` in local mode with fake data. Three rounds
  of adversarial review: round 1 found that the first cut of the
  environment-switch reset ran after remounted views had already read
  the old tenant's cache (fixed: the reset now runs before anything
  re-renders), plus six medium and six minor issues; rounds 2-3 found
  only minor ones. All are fixed.

5.40.6 — **Sync and report engine: eighteen findings from the 2026-10-05 external review (ENG1-07..12, ENG2-02/03/05..13/15; ENG2-10 in part), one manifest per sync, and a deep integrity check that no longer runs inside one request.**
Batch 4 of the review's remaining findings. The evidence chain is
unchanged: same hash formats, same link rule, same `chain_heads`, same
verifier results for existing data. No schema change, no migration.
- **Operator action and deploy impact.**
  - Nothing to do. `server/deploy.sh` now also leaves
    `.audit_log.jsonl.lock` alone (a new lock file next to the audit log).
  - Rollback to 5.40.5 is code-only and safe: nothing new is stored in
    the database, and the lock file is ignored by older code.
- **Noticeable changes.**
  - **`GET /api/environments/<name>/integrity?deep=1` can answer `202`
    (deep-verify decision).** The deep check now runs in the background,
    one at a time per environment. The request waits up to 20 s and, if
    the check is done, answers `200` exactly as before (plus
    `checked_at`). Otherwise it answers `202 {"status": "running"}`; call
    the same URL again until it answers `200` (or `500`: a failed check
    is reported once, and the next call starts a new one). A finished
    result is served for 2 minutes. Why: a deep check re-hashes every sealed curated event,
    curated events are never pruned, so the cost grows with the archive
    for ever (8-20 s per million); inside one request it would eventually
    pass nginx's 60 s proxy timeout and every retry would start another
    full pass. See `docs/hosting.md` for a polling example.
  - **Folder Builder: a planned folder is matched only at its exact path
    (ENG2-02).** If the project has `Dev/DB` and the CSV asks for
    `Prod/DB/creds`, `Prod/DB` used to be marked "exists" with `Dev/DB`'s
    id, and `creds` was created under `Dev/DB` (inheriting its policy
    grants) while the results said `Prod/DB/creds`. Now the preview shows
    **name in use** with the other location, nothing is ever created under
    the wrong parent, and the create is attempted where the CSV says (OPA
    refuses a name already used in the project, so that row ends as an
    error and its sub-folders are skipped).
  - **Assign access to an existing policy can answer `409` (ENG2-05).**
    The policy is re-read right before it is written; if it changed in the
    meantime (in the OPA console or by another wizard user), nothing is
    written and you are asked to reload. Wizard writes to one policy are
    serialised. The policy must belong to the resource group in the URL,
    the folder must exist in the project (its name now comes from OPA),
    privileges must be `true`/`false` (a non-UI client sending `"false"`
    used to grant), and malformed group refs or MFA settings are a `400`
    instead of a `500`. OPA offers no ETag for policies, so the window is
    narrowed to one round trip, not closed: any rate-limit wait now happens
    before the re-read, and the write goes out right after it (a `429` on
    the write re-waits and re-reads).
  - **Access Explorer loads even when the service key may not read some
    sections (ENG2-07).** Gateways, connections, assignments,
    relationships, enrolled clients and the per-project account lists come
    back empty on `401`/`403`/`404`, and a banner names each incomplete
    section. Resource groups, projects, users, groups, folders and
    policies still fail the load.
  - **Partial results say so (ENG2-09).** The live (pre-sync) Secrets
    report and the "last accessed" lookup show a caveat when the System
    Log walk hit its page limit.
  - **A locked OS keychain is reported as such (ENG1-10)** — `503` with
    "The OS credential store could not be read", instead of looking like
    every environment had lost its secrets.
  - **CLI (ENG2-13).** Credentials come from one source: all four from
    the environment/`.env`, or all four from the dashboard's active
    environment. A partial set in the environment stops with the missing
    names. `--output` is never overwritten without the new `--force`, and
    the file is opened before anything is created. A non-UTF-8 CSV ends
    with a clear message.
  - **CSV and names (ENG2-12).** `Path`, ` path ` and `PATH` headers are
    accepted. Folder names `.` and `..` and names longer than 255
    characters are rejected up front (OPA documents no limit; 255 is the
    limit its spec gives other names). Names that differ only by case are
    warned about.
- **Fixed.**
  - **A sync wrote a second manifest for the same rows** when the final
    status write failed after the manifest committed (`row_count` counted
    twice). Exactly one manifest is written per sync now, and the rows are
    sealed even if writing the error status fails too.
  - **Archive Secrets report (ENG2-03).** It read the whole environment's
    secret/folder events capped at 100,000, then filtered to the project:
    past that volume the oldest events (the creates) silently vanished.
    It now filters to the project in SQL through the indexed
    `event_targets` table, streams the rows, and has no cap. The live and
    archive reports now share one implementation (pinned by a test that
    feeds both the same events).
  - **Environment save (ENG1-07).** Every check runs before anything is
    stored: a rejected save no longer replaces the stored secret or leaves
    an orphaned keychain entry. The lookup, the duplicate-name check and
    the write are one transaction, so two concurrent local creates of one
    name make one environment, and an admin rename onto an existing name
    is a clean `400`.
  - **Rate-limit waits are bounded (ENG1-08).** Each wait is clamped to
    0-120 s (a negative or NaN `Retry-After` used to crash the call as a
    `400`; `1e9` slept for ~31 years), an HTTP-date `Retry-After` is
    honoured, and one call gives up with `429` after 10 minutes of waits.
  - **HTTP client (ENG1-09).** A credential only ever goes to the
    configured origin: a pagination link naming another host is requested
    as a path on the configured origin, with a WARN (the OPA client used to
    send its bearer token to any host a `Link` header named); host case and default ports are
    normalised, so an org URL saved with capitals no longer breaks page 2;
    a repeating link is an error, not an endless loop. POSTs are no longer
    retried after a 5xx or an ambiguous network error (duplicate Okta
    groups); GET/PUT/DELETE still are. Timeouts, resets and non-JSON
    responses become normal API errors (`502`) instead of tracebacks or
    `400`s. A `401 Missing capability` no longer triggers a token refresh.
    An unexpected list response is logged by shape, not by content.
  - **App audit log (ENG1-11).** Created owner-only (`0600`), and an
    existing wider file (local mode used the process umask) is narrowed to
    `0600` on its next write; every writer takes a cross-process lock
    (waited for at most 5 s, then the in-process lock for a minute; the MFA
    refresh, which rewrites the file, answers `409` instead of rewriting
    without it -- it could otherwise lose another process's line); a failed append no longer turns a
    completed action into a `500` (it is logged to the journal instead);
    the Audit Log page reads from the end of the file instead of parsing
    all of it.
  - **`.env` loader (ENG1-12).** A UTF-8 BOM, a UTF-16 file (PowerShell's
    `>`) and `export KEY=value` lines work; an unreadable file is skipped
    with a warning instead of crashing at import.
  - **Folder execute keeps its record (ENG2-06).** A network failure
    mid-run used to lose every result already recorded (no results file,
    no `folders.execute` audit entry). That row is now an error, the rest
    are reported as not attempted, and the response and the
    `folders.execute` audit entry are always produced (if the results file
    itself can't be written, `output_file` is `null` and the journal says
    why).
  - **Access Explorer bootstrap (ENG2-08).** Per-user group lookups run on
    four workers (the rest stays sequential).
  - **Null fields (ENG2-11).** A policy with `"rules": null`, a rule with
    null privileges, a folder without a name and similar API shapes no
    longer crash the policy picker, the reports or the access model.
  - **Results CSV (ENG2-15).** Cells starting with `=`, `+`, `-`, `@`, tab
    or CR get a leading `'`, so a spreadsheet does not evaluate them.
  - **Relationship policies (ENG2-10, additive).** Each relationship-derived
    resource now also carries the principal of the assignment that granted
    it. How the view should pair them is an open decision (it needs one
    live check of OPA's semantics).

5.40.5 — **Login gate, nginx template and second-site generator: nine findings from the 2026-10-05 external review (GATE-06/07/08/09/10/12/13/14/15), plus the MFA log lookup now reports Okta failures as failures.**
Batch 3 of the review's remaining findings. Nothing changes for a normal
sign-in. GATE-05 (session revocation) and GATE-11 (systemd sandboxing)
need a maintainer decision and are not in this release.
- **Operator action and deploy impact.**
  - `server/deploy.sh` applies the changed nginx template to the main
    site (`sites-available/opa-secrets-wizard`) as usual: `nginx -t` and
    then a reload, with rollback if either fails. No systemd unit
    changed, so no `daemon-reload` is needed. The gates and the app
    restart as on every deploy.
  - An additional gate's nginx site (`opa-<name>`, made by
    `setup-second-gate.sh`) is a one-time snapshot that `deploy.sh`
    does not manage. It gets the new headers and rate limit only when
    you rebuild it: remove `sites-available/opa-<name>` and
    `sites-enabled/opa-<name>`, then re-run the same setup command. This
    is optional; until you do, that site behaves exactly as before.
  - The nginx site defines a rate-limit zone (`opa_auth`) at the top of
    the file. If the main site is included twice (a stray copy in
    `sites-enabled` or `conf.d`), `nginx -t` now fails on the duplicate
    zone and `deploy.sh` rolls back. Check that `sudo nginx -T | grep -c
    'zone=opa_auth:'` prints 1. A rebuilt additional-gate site uses the
    main site's zone, so the main site has to stay enabled.
  - The session key now has to be at least 32 bytes or the gate refuses
    to start. A key the gate created itself is always 32 bytes, so check
    only a key you made by hand: `stat -c %s <OPA_SESSION_KEY_PATH>`.
  - `docs/hosting.md` now gives the command to create the key, and
    documents replacing it plus restarting the gate as the emergency way
    to sign everyone out.
- **Noticeable changes.**
  - **In hosted mode, anonymous `/healthz` returns only `{"status": ...}`
    (GATE-06).** It no longer includes the version or the per-check
    detail. Get the version from `curl -s
    http://127.0.0.1:8766/api/version` on the server. A failed check is
    logged as a WARN line in the journal. Local mode, and a request that
    carries the proxy secret, still get the full answer.
  - **Too many sign-in callbacks get `429` (GATE-06).** The limit is per
    client address on `/authorization-code/callback` and `/step-up`:
    30 a minute, with a burst of 60. A person signing in never reaches
    it, and the burst leaves room for many people behind one NAT or for a
    scripted login test. A loop replaying the callback used to make the gate call Okta's
    token endpoint each time. `/login` is not limited, because it is the
    internal target for every 401, and limiting it would turn ordinary
    session-expiry redirects into 429s.
  - **If another site links to `/logout`, you are asked before being
    logged out (GATE-12).** A cross-site GET (Fetch Metadata
    `Sec-Fetch-Site: cross-site` or `same-site`) shows a static "Log
    out?" page, and its button POSTs back to the gate. A POST is accepted
    only if `Origin` equals `DASHBOARD_ORIGIN`. The app's own Log out
    link, typed URLs, and browsers that send no Fetch Metadata log out
    as before. Logging out now clears the step-up and in-progress-login
    cookies as well as the session cookie.
  - **A sign-in that was halfway through during the deploy has to be
    retried once (GATE-13).** Login now sends an OIDC `nonce` and
    requires it in the ID token, and a flow cookie minted before the
    upgrade has none. Flow cookies last 10 minutes.
  - **An additional gate whose `access_control.json` is missing or has
    never parsed refuses sign-in with `503` (GATE-14).** Before, it
    silently opened sign-in to every user assigned to its Okta app. This
    applies whenever `OPA_ACCESS_CONTROL_PATH` is set, which
    `setup-second-gate.sh` always does. The main gate (variable unset)
    keeps the documented first-boot default.
- **nginx template (GATE-06).** On every response, including errors
  (`always`): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'` and
  `Referrer-Policy: same-origin`. The referrer policy is `same-origin`,
  not `no-referrer`: under `no-referrer` a browser sends `Origin: null`
  on a same-origin form POST (WHATWG Fetch), which the Origin checks
  would refuse. Also added: `server_tokens off` and an explicit
  `ssl_protocols TLSv1.2 TLSv1.3`. `/healthz` is now an exact-match
  location (`/healthzanything` goes through the login) and drops any
  client-sent `X-Auth-*` and proxy-secret headers. The port-80 redirect
  uses `$server_name` instead of the client's `Host` header. HSTS ships
  commented out: browsers ignore it for an IP address (RFC 6797
  §8.1.1), and with a self-signed certificate it removes the
  click-through (§12.1). A `default_server` that drops unknown hosts was
  left out, because it would refuse anyone who reaches the LAN site by
  another name; that is the maintainer's call.
- **Session key (GATE-07).** A key shorter than 32 bytes refuses to start.
  The old code accepted an empty file, and with it anyone could forge a
  cookie. A new key is written to a private temporary file, fsynced, and
  hard-linked into place, so it is either complete or absent. If two
  processes start at once, both use whichever key landed first. Mode
  is `0600`.
- **Constant-time secret checks (GATE-08).** `serve.py`'s proxy-secret
  check and the gate's `X-Internal-Secret` check use
  `hmac.compare_digest`.
- **Gate error handling and logging (GATE-09).** The outbound Okta calls
  now also catch read timeouts, truncated bodies and non-JSON replies.
  The callback no longer echoes exception text to the browser; it logs
  the detail and shows a reference id. Any unexpected error is a logged
  `500` with a reference, instead of a dropped connection (which nginx
  reported as a 502). The journal now records sign-in, denial, step-up,
  logout and failures, by `sub` only. An e-mail address that isn't plain
  printable ASCII (any non-ASCII character, a space or control character,
  or more than 320 characters) falls back to the `sub` in `X-Auth-User`.
  Before, a non-latin-1 address locked that user out on every request. A session whose `sub` is not printable ASCII is refused.
- **Group lookup paging (GATE-10).** Okta's spec documents no paging for
  `GET /api/v1/users/{id}/groups`, so the gate follows its general `Link:
  rel="next"` convention. It reads every Link header line, because Okta
  sends `self` and `next` as separate lines. `rel` is matched without
  regard to case, and quoted parameters are parsed whole. It follows at
  most 20 pages, within 25 s in total, and
  only within this org's `/api/v1/`, so the admin-check token is never
  sent to another host. The lookup fails closed if any page fails,
  returns something other than a list, or points its next link
  elsewhere. A refused link logs only its host. The JWKS fetch timeout
  drops from PyJWT's default of 30 s to 10 s, so a callback against a
  slow Okta (token exchange + keys + group lookup) still answers inside
  nginx's 60 s proxy timeout.
- **ID token checks (GATE-13).** The gate now requires `exp`, `iat`,
  `sub`, `aud` and `iss`, compares `nonce` and the OAuth `state` in
  constant time, and requires `sub` to look like an Okta user id.
- **Access-control file (GATE-14).** A JSON value that is not an object
  counts as malformed. Reads and the last-good copy are held under a lock.
- **Second-site generator and host status (GATE-15).**
  `nginx_second_site.py` now scans braces and `server`/`location`
  keywords the way nginx's tokenizer does. It ignores comments and quoted
  strings, including a `#` or a brace inside the proxy secret, and
  `${var}`. It refuses unbalanced braces and no longer treats a
  commented-out `location` as real. It rewrites `listen`/`server_name`
  wherever they sit on a line, and refuses to write a site whose 443
  listen was not rewritten. It recognises `=`, `^~`, `~` and `~*`
  locations: a `/api/access_control/save` location with any modifier is
  removed, and a regex location mentioning `access_control` is refused
  (quoted patterns included), because it could beat the GATE-04 deny.
  A `$server_name` variable is never mistaken for the directive. `--listen` must be loopback unless
  `--allow-public-listen` is passed, and `setup-second-gate.sh` gained
  the same flag. The gate and `host_status.py` drop idle connections
  after 30 s. In `host_status`, concurrent requests no longer queue
  behind the 60 s apt simulation; they get the previous result.
- **MFA log lookup (batch 2 carry-over).** `/internal/mfa_log_lookup`
  answers `502` when its own System Log query fails or returns something
  unusable. It used to answer `200 null`, which `serve.py`'s backfill
  counted as a definite miss, so an Okta or token outage used up
  entries' lookup attempts. `serve.py` maps any 5xx to "lookup
  unavailable": the run stops and no attempt is charged. A `sub` that is
  not an Okta id shape gets `400` before it reaches the System Log
  filter expression; that charges an attempt to that entry only. A
  `near` time with a UTC offset is now converted to UTC; before, it was
  formatted with the wrong hour. The review's other point, that an
  additional gate's lookup is never used, needs no change: since GATE-04
  (5.39.4) a second-org admin cannot reach `/api/access_control`, so no
  entry from that org needs a lookup.
- **Tests.** New `tests/test_nginx_template.py` runs the real nginx. It
  checks the template and the generated second site with `nginx -t`,
  then serves the template on loopback ports in front of stub upstreams
  and checks the headers on 200/302/429 responses (including the 401
  that redirects to login), the `/healthz`
  exact match and header stripping, the `429`, that `/login` is
  unlimited, and the port-80 redirect. On Linux `nginx -t` binds
  the listen sockets, so the tests rewrite 80/443 to free loopback ports. CI installs nginx and fails rather
  than skips if it is missing (`OPA_REQUIRE_NGINX_TESTS`).
  `tests/test_auth_gate.py` goes from 23 to 121 tests. They run the real
  gate handler on a loopback server and cover GATE-07/09/10/12/13/14
  and the MFA lookup end to end through `serve.py`'s client and the
  engine's backfill. The second-site, host-status and HTTP authz matrix
  suites gain tests for GATE-15, GATE-06 and GATE-08. Full suite: 643
  Python tests. 53 hand-made mutations of the new checks were each caught
  by the suite. Two rounds of adversarial review found one real bug before release
  (paging ignored Okta's second Link header line); it is fixed and
  covered by a test against a real HTTP server.

5.40.4 — **Evidence chain v2 is on: every new ingestion manifest now seals the content of the curated events it archived, and the end of the chain is recorded (DATA-04).**
5.40.2 shipped the v2 chain dormant (`audit_store.EVIDENCE_CHAIN_V2 =
False`) because changing what the Phase 6 chain seals is a maintainer
decision; this release makes that decision and turns it on.
- **What changes.** From the first sync or CSV import after upgrading,
  each manifest stores `content_hash` (sha256 over every curated event's
  raw JSON) and `entry_hash` (sha256 over the previous link and every
  manifest field), and links to the previous `entry_hash`. For manifests
  written from this release on, the integrity check (`GET
  /api/environments/<name>/integrity`) reports as broken: an edited or
  deleted manifest, a later row written without v2 fields ("downgrade"),
  and -- with the admin-only `?deep=1` -- an edited or deleted curated
  event. The review reproduced each of these against the v1 chain and got
  "valid".
- **The end of the chain is recorded (new migration 007).** `chain_heads`
  holds each environment's newest link, written in the same transaction
  as each manifest and backfilled at upgrade from every existing chain's
  last row, so manifests removed from the end from the upgrade onward --
  v1 or v2, including every sealed one -- show as a broken chain. A new manifest links to the
  recorded head, not to whichever row is last, so the next sync keeps
  such a gap visible instead of covering it. The manifest write (read of
  the head, insert, sealed entries, head update) is one `BEGIN IMMEDIATE`
  transaction, and the check reads everything from one snapshot, so a
  sync running during a check is not reported as tampering. Rows that
  older code appended after the recorded head (a code-only rollback,
  which never updates `chain_heads`) are checked like any others and
  reported as `head_stale: true` rather than as a cut-short chain; the
  next sync links past them and refreshes the head.
- **Sealed entries get their own table (migration 007).**
  `manifest_entries` holds the `(uuid, sha256)` of each sealed curated
  event, one row each, instead of 5.40.2's single `entries_json` cell (a
  90-day first backfill of a mid-size tenant would have made that one
  ~95 MB value). Deep verification streams them with the events in one
  query and hashes as it goes, and the plain check no longer reads them;
  a 5.40.2-format `entries_json` row is still verified. An archive purge
  removes both new tables, and the orphaned-archive listing includes them.
- **What it does not do -- read this before relying on it.** The hashes
  are unkeyed. The chain detects changes made by someone who does not
  also rewrite the chain to match: a careless or partial edit, a tool
  that rewrote rows, restoring the wrong backup. It does not stop a
  deliberate edit by someone with database write access: they can
  recompute the hashes, and defeating the end-of-chain check needs no
  hashing at all (rewrite or delete the `chain_heads` row along with the
  manifests). The out-of-band check is comparing the result's
  `head_hash` with the last `evidence_chain.sealed` entry in
  `audit_log.jsonl`. Event content is checked only with `?deep=1`, and
  only for curated events (the ones retention never prunes).
- **History is not re-sealed.** Manifests written before this release
  stay v1 rows (a continuity check over event ids, not tamper evidence);
  the first v2 row chains to the last v1 row's `batch_hash`, and
  `legacy_manifests` counts the v1 rows before that boundary. A deploy
  from 5.40.1 or earlier runs migrations 006 and 007 in the same start.
- **Not rollback-safe once a sync has run.** Rolling the code back to
  5.40.3 or earlier after any 5.40.4 sync breaks the chain in two ways: 5.40.3's deep check
  cannot read the sealed entries, so every 5.40.4 manifest with curated
  rows fails at once, and its next sync writes an unsealed row after a
  sealed one ("chain downgraded"). Restoring the pre-upgrade
  `audit_store.db` backup avoids that, but also drops every event synced
  since the upgrade; only events still inside Okta's 90-day System Log
  window can be fetched again.
- **Tests.** The tamper tests run on the shipped default; new cases for
  sealed entries, a removed tail (staying broken after the next sync),
  removing every manifest, a missing head, a sync committing during a
  check, the transaction's atomicity, the row-count bound, the
  5.40.2-format fallback, purge of the new tables, and upgrades from a
  real pre-006 and pre-007 schema, a code-only rollback, prefix-sharing
  uuids, and known-answer hashes that pin `batch_hash` to the v1 format;
  the Phase 6 chaining and tampered-hash tests cover both formats. The
  safeguards were mutation-checked; the cross-process `BEGIN IMMEDIATE`
  is reasoned about, not covered by a multi-process test.
- Known, not changed here (pre-existing): if writing sync state fails
  after a successful sync's manifest has committed, the failure path
  writes a second manifest for the same rows (the chain stays valid,
  `row_count` is double-counted). Deep verification of a manifest with
  about a million sealed rows takes tens of seconds inside one request.
  Both are queued for the engine batch.

5.40.3 — **Server routes and tests: an HTTP authorization matrix for every route, plus twelve findings from the 2026-10-05 external review (TEST-01/03/07/08/09, SRV-03/05/06, ENG2-16, ENG1-05, ENG1-06, UI-06).**
Batch 2 of the review's remaining findings. Behaviour changes an operator
or user can notice are listed first.
- **Noticeable changes.**
  - **Local mode now shows the Audit Log and the Announcement banner
    settings (UI-06).** The server always let a local run's operator read
    the audit log and set the banner, but the UI only showed them to a
    hosted Okta admin, so a single-user install had no way to see its
    own audit trail. `/api/whoami` gains `can_admin` (what the admin-only
    routes will actually allow this caller) and the sidebar follows it.
    Access control stays hosted-admin-only: saving it needs the hosted
    step-up MFA flow.
  - **Unexpected server errors no longer return the raw exception text
    (SRV-03).** A 500 now says `Internal server error (reference <id>)`
    and carries `correlation_id`; the exception and traceback go to the
    server log under that same id. `/healthz` (unauthenticated) reports a
    failed check as `"error"` and logs the detail. A failed Access
    Explorer or sync background job reports the same generic message (with
    its reference) on the status routes unless the error is the tenant's
    own OPA/Okta response or a deliberate validation message. An internal
    `KeyError` in a DELETE route is a 500 now, not a 404 naming the key.
    Deliberate 400/404/409 messages, and 502s carrying the tenant's own
    OPA/Okta error, are unchanged.
  - **Save CSV (`POST /api/csv`) only writes folder templates (SRV-06).**
    Any authenticated user could create or overwrite any bare `*.csv` in
    the project folder -- including an Okta System Log export waiting to
    be imported, or a `folders_result_*.csv` execution record. Now: the
    name must be ASCII letters, digits, spaces and `. _ ( ) -` ending in a
    lower-case `.csv` (so `Prüfung.csv` or `x.CSV` is a 400); result files
    are never overwritten (409); an existing file is overwritten only if
    it is already a `path,description` template (409 otherwise); at most
    500 CSV files (execution results not counted) can exist before a new
    name is refused; the write is atomic, keeps an existing file's
    permissions and creates a new file owner-only (`0600`). A CSV name containing a path separator (e.g.
    `../x.csv`, `./x.csv`) is now a 400 everywhere (read, save, import)
    instead of being silently reduced to its basename.
  - **IDs that could reshape an upstream URL are a 400 (ENG2-16).**
    Resource group, project, folder, policy and AD connection ids taken
    from a request path or body must match `[A-Za-z0-9_-]{1,128}`
    (OPA/Okta ids are UUID/alphanumeric); the OPA client also
    percent-quotes every id it puts in a URL path, and the two Okta
    System Log filter builders validate the id they embed. An id like
    `..%2F..%2Fusers` used to be sent to OPA as-is.
  - **A request body that is not a JSON object is a 400** (it was a 500).
  - **An admin editing another user's environment is saved without
    activating it for the admin (ENG1-06).** After a successful save the
    route used to activate the environment *by name* for the admin, which
    either failed with a 500 (the admin can't see it by name) or silently
    switched the admin to their own same-named environment. The response
    is now `{"saved": true, "activated": false}` and the dialog says the
    admin's active environment didn't change. The audit entry gains
    `environment_id` and `edited_other_owner`.
  - **Restoring a saved session is by environment id, not by name.**
    When a user's live session is restored (first request after a
    restart, or after an edit dropped it), the stored active pointer --
    an environment id -- used to be turned back into a display name and
    resolved again, so a rename, or the user's own same-named environment
    shadowing a shared one, could silently connect them to a DIFFERENT
    tenant. It now reconnects to exactly that id if it is still theirs or
    still shared AND its name still resolves to that same id for them
    (`restorable_active_environment_credentials`, shared by the server and
    the CLI's "use the dashboard's active environment"); otherwise the user
    is left with no active environment and picks one, rather than ending up
    with a session on one tenant while the UI and every name-keyed route
    show another.
  - **`HEAD` requests are behind the hosted-mode guard too.** The
    inherited static-file `HEAD` handler skipped it (it only exposed the
    public bundle's metadata); it now answers 401 without a body, like
    every other method.
  - **Hosted mode refuses a proxied request with no verified identity**
    (401). A request carrying the nginx proxy secret but no `X-Auth-Sub`
    would have resolved to the exempt local owner; no real request has
    that shape (both proxied nginx locations sit behind `auth_request`),
    so this only closes a fail-open if the gate ever misbehaves. The
    local-operator admin exemption itself now applies only in
    `DEPLOYMENT_MODE=local`.
- **ENG1-06 (rest) -- editing an environment ends other users' stale
  sessions.** Saving changes to an existing environment (an owner
  rotating a shared environment's key, or an admin fixing someone's
  credentials) used to leave every other user who had activated it on a
  client built from the OLD credentials until the next restart. Those
  sessions are dropped -- including the editing admin's own, if they had
  it active -- and each user's next request re-runs the saved-session
  restore (by id, see above), which re-checks visibility and connects with
  the stored credentials. (Unshare and delete were covered in 5.40.2.)
- **ENG1-05 -- the Audit Log's MFA "Refresh" can no longer stall the app
  or lose the log.** It held the audit-log lock across up to 20 network
  lookups (15 s timeout each), so every audited action blocked behind
  one click; it rewrote the file in place (a crash or full disk lost the
  whole trail); and it retried the same oldest entries forever, so 20
  uncorroboratable entries starved every newer one. Now: lookups run
  without the lock and results are applied to a fresh re-read of the file
  by exact line (entries appended meanwhile are kept); the rewrite is
  atomic (temp file + rename, via the shared `_atomic_write_text` that
  `_atomic_write_json` now also uses) and keeps the file's permissions;
  entries are tried newest-first; a definite "no such event" for an entry
  more than an hour old (so not just indexing lag) increments
  `okta_mfa_log_lookup_attempts`, and an entry stops being retried after 5
  such attempts or once it is older than Okta's 90-day System Log
  retention; a lookup that could not be made at all (lookup secret unset,
  auth gate down, timeout, gate 5xx) costs no attempt -- the run stops
  and keeps what it already found; an entry the gate refuses outright
  (HTTP 4xx other than 401/403/404) is counted and skipped so it can't
  block the entries behind it; a second concurrent Refresh gets a 409
  `reason: "busy"` at once (the page says so) instead of repeating the
  same lookups;
  valid-JSON non-object lines are skipped (one used to 500 every Refresh)
  and `read_audit_log` no longer returns them. A cross-process lock for
  the CLI appending at the same time remains open (ENG1-11).
- **SRV-05 -- expired step-up actions are swept at runtime.** Abandoned
  `pending_admin_actions` rows were only deleted at process start; each
  prepare now sweeps never-consumed rows that expired over an hour ago,
  in the same transaction (the hour keeps a late return from the step-up
  redirect reporting "expired", not "not found"). (`_seen_owners` is bounded by the number of authenticated
  users -- unauthenticated requests were already refused by SRV-01's fix
  -- and the job dicts by the number of environments; left as is.)
- **One admin predicate.** `_can_admin(owner_key, headers)` replaces the
  `owner_key != LOCAL_OWNER_KEY_HEADER and not _is_admin_from_headers()`
  check that was copied into ten routes; `/api/whoami`'s `can_admin` is
  the same function.
- **Tests.**
  - **TEST-01 / TEST-03 / TEST-08:** `tests/test_http_authz_matrix.py`
    (108). The route list is parsed from `serve.py` with `ast` and must
    equal the matrix (a new route without an entry fails); each sample
    path is checked to reach its own route under serve.py's first-match
    order. Every route is driven through a real server: hosted mode with
    no secret, a wrong secret or no identity -> 401 (static files too);
    every admin route 403 for a non-admin and through for an admin, in
    both modes, and through for the local operator; the admin-only
    `?deep=1` / `?purge_archive=1` flags; every environment-name route
    404 for another owner (with that owner's real id in the request) and
    served for the owner; every session route 409 for an owner with no
    session while another owner's live client exists, and served through
    the caller's OWN client; the environment list for a non-admin vs an
    admin; a non-admin save carrying another owner's id; the ENG1-06
    edit/session cases; disallowed Origin on every mutating route;
    Content-Length `-1`/`-5`/`abc`/oversize; non-object and invalid JSON
    bodies; CSV traversal on read and import; the SRV-06 write rules;
    ENG2-16 ids; SRV-03 responses and `/healthz`. Upstream clients are
    probes that never touch the network. Mutation-checked: removing any
    of the ten admin checks, M18, M20, M22, M23, M24, M35, M36 and M37
    (the `-1` case -- any value below -1 raises on its own and masked
    the mutation), plus each fix in this release, now fails the suite.
  - **TEST-03 (engine):** admin edit by id across three same-named
    owners; own beats a same-named shared environment
    (`tests/test_review_batch2_engine.py`, with ENG1-05 and SRV-05).
  - **The suite no longer writes the developer's real `audit_log.jsonl`.**
    Tests that used the temporary database but not the temporary audit
    log appended entries (mostly `evidence_chain.sealed`) to the
    repo-root file on every run; an autouse fixture now redirects it for
    every test. A developer who ran the suite before 5.40.3 may want to
    review that file for test entries (environment ids such as
    `11111111-1111-4111-8111-111111111111`).
  - **TEST-07:** the suite no longer reads a developer's repo-root `.env`
    or ambient `DEPLOYMENT_MODE`/`NGINX_PROXY_SECRET`: `_load_dotenv`
    honours `OPA_WIZARD_SKIP_DOTENV=1`, which `conftest.py` sets before
    the engine is imported, and the deployment-mode subprocesses run
    outside the checkout. Verified by running the full suite with a
    repo-root `.env` containing `DEPLOYMENT_MODE=hosted`.
  - **TEST-09:** `_atomic_write_json` is now tested by mechanism (the
    target is never opened for writing; it is only ever swapped in by
    `os.replace` from a complete sibling temp file) and with a
    non-default mode (`0o640`) so the explicit chmod is exercised.
  - The matrix's route scan also refuses a new `do_*` method handler or a
    route-shaped condition outside the three dispatchers, and treats any
    comparison with a `/...` literal as a route, whatever it compares.
  - Every `OpaClient` method that takes an id is driven with a hostile
    value (no path gains a segment, query or fragment), and the Secrets
    report's System Log filter is tested on its own.
  - Frontend: `utils/whoami.test.ts` (3) and `components/SideNav.test.tsx`
    (3).
- **CI type check now checks something (OPS-04 follow-through).** The
  frontend job ran `npx tsc --noEmit` against a root `tsconfig.json` that
  only holds project references (`"files": []`), so it type-checked zero
  files. It runs `npx tsc -b` now, and the ten type errors that had
  accumulated unseen (a nullable active-environment name passed where
  `undefined` was expected, and a global `JSX` namespace reference) are
  fixed. CONTRIBUTING.md says the same.

5.40.2 — **Archive integrity: nine data-integrity findings from the 2026-10-05 external review (DATA-03/04/05/08/09/11/12/13/14, ENG2-04/UI-09, TEST-06).**
Batch 1 of the review's remaining findings, all in the compliance
archive's ingest, sync and retention paths. No API shape an existing
client depends on changed; three response objects gained fields.
- **DATA-03 — CSV import no longer sets the live-sync watermark.** A
  file's newest timestamp used to become `last_synced_at`, so a future or
  garbage timestamp silently disabled every later sync (confirmed: a
  `2099-01-01` row made every sync a 0-call "success"), a partial export
  skipped everything it didn't contain, and an import on a new
  environment skipped the first sync's 90-day backfill. Imports now
  record `sync_state.last_import_at` only; `is_first_sync`/report routes
  use the new `environment_has_archive()` (completed sync OR import).
  Every stored `published` -- live or CSV -- is canonicalised to
  `YYYY-MM-DDTHH:MM:SS.mmmZ` (`_canonical_published`: space or T
  separator, 0-9 fractional digits, Z/offset/none-as-UTC); an
  unparseable CSV timestamp is skipped and counted
  (`skipped_unparseable`), never stored. An unusable stored watermark
  (unparseable or in the future) is now an explicit error, not a no-op.
- **DATA-05 — a sync that raises mid-way is recorded.** The exception
  path writes `last_sync_status="error"` + `last_sync_error`, seals a
  manifest for every row already inserted, and re-raises;
  `last_sync_completed_at` is now written ONLY by a successful
  completion (new `last_sync_attempt_at` records every start). The
  scheduler keys "already ran today" off completion and backs off a
  failed/unfinished attempt for `SCHEDULER_RETRY_BACKOFF_SECS` (1 h)
  instead of either never retrying or retrying every 5 minutes.
- **DATA-09 — a day busier than the page cap no longer stalls the sync
  forever.** The fetch is ascending, so when a chunk hits `max_pages` the
  watermark is set to the newest `published` actually returned and the
  sync resumes from exactly there (the one inclusive instant is re-read
  and deduplicated). Only a chunk that returns no progress at all stops
  the run. Result gains `incomplete_chunks`. TEST-06's under-asserting
  watermark test is replaced by one that pins the exact resume instant.
- **DATA-11 — write paths roll back.** `_insert_rows`,
  `_record_ingestion_manifest`, prune and migrations each roll back on
  error (a bad row used to leave the thread's write transaction open
  and block every other writer); `_upsert_sync_state` is one
  `INSERT ... ON CONFLICT DO UPDATE` of only the supplied fields, under
  the lock (no stale read-merge-write); `VACUUM` runs under the lock;
  `POST .../sync/import_csv` is refused (409) while a sync is running
  for that environment.
- **DATA-12 — orphaned archives are visible and purgeable; the size cap
  is per environment.** Deleting an environment left its events,
  targets, sync state and manifests under an id nothing could address,
  and `retention_max_size_mb` measured the whole file, so a neighbour's
  (or an orphan's) bytes pruned a live environment's history. The cap now
  measures the environment's own `raw_json` payload (computed once,
  decremented per step). New `audit_store.list_orphaned_archives()` /
  `purge_environment_archive()` (refuses an id that still has an
  environment), admin-only `GET /api/archives/orphaned` and
  `DELETE /api/archives/{id}` (audit-logged with per-table counts), and
  `DELETE /api/environments/{name}?purge_archive=1` for an explicit
  delete-with-evidence (default unchanged: keep the archive).
- **DATA-13 — report windows are validated.** `from`/`to` go through
  `normalize_window()` inside `query_events`/`count_events`: a bare date
  means that whole UTC day (start/end respectively), any other ISO-8601
  value is converted to UTC, anything else (e.g. `2026-09-29T10:00`,
  `from` after `to`) is a 400 instead of a silently wrong window.
  `reflag_curated_rows()` at start promotes stored rows whose event type
  has since been added to `COMPLIANCE_EVENT_TYPES` (never demotes).
- **DATA-14 — the database is created owner-only.** First connect runs
  under umask 077 and re-tightens `audit_store.db`/`-wal`/`-shm` to
  `0600` (local/desktop mode used to create them world-readable; hosted
  mode was already covered by the unit's UMask). `OPA_AUDIT_DB_PATH`
  moves the archive outside the code checkout. `docs/hosting.md` gains a
  backup (`sqlite3 .backup` / `VACUUM INTO`) and restore procedure.
- **DATA-08 — migrations are atomic and the SQLite floor is explicit.**
  `run_migrations` refuses SQLite < 3.35 with a readable message (the
  launcher too), runs each migration under `BEGIN IMMEDIATE` re-reading
  the version after taking the write lock (two processes starting
  together serialise; DDL and the version row commit or roll back as one),
  and migration 4 is idempotent (a crash between its DROP COLUMN and the
  version INSERT used to make every later start fail).
- **ENG2-04 / UI-09 — sync-schedule validation on both sides.**
  `validate_sync_schedule_config`: only known keys, `enabled` a real
  bool, `run_time` `HH:MM`, retention values `null` or an int >= 1 (bool
  rejected) -- `0` used to mean "prune every non-curated event on the
  next sync". The dialog validates the same way before sending, its
  inputs are `min=1`, `doSave` reports failure so the first-run flow can
  no longer start a 90-day backfill or CSV import after a save that
  failed, and Save waits for the sync status to load.
- **DATA-04 — evidence chain v2, implemented and tested, shipped
  dormant.** The v1 chain (`prev_manifest_hash` -> previous `batch_hash`,
  a hash of uuids only) verified as valid after deleting or editing any
  event, editing any manifest field, truncating the tail, or deleting
  any manifest from a run of empty batches. Migration 006 adds
  `content_hash` (sha256 over `uuid:sha256(raw_json)` of every curated
  row), `entry_hash` (sha256 over the previous link and every manifest
  field) and `entries_json` to `ingestion_manifests`;
  `verify_ingestion_chain(deep=True)` (route `?deep=1`) recomputes entry
  hashes and re-reads every sealed curated event, tolerating pruned
  non-curated rows; the result gains `reason`, `head_hash`,
  `legacy_manifests`, `verified_rows`, `unverifiable_rows`; sync/import
  results carry `chain_head` so the head lands in `audit_log.jsonl` as an
  anchor outside the database. **New manifests are still written in the
  v1 format** (`audit_store.EVIDENCE_CHAIN_V2 = False`): changing what
  the Phase 6 chain seals is the maintainer's decision, not a reviewer's;
  flipping the flag starts sealing content from the next ingestion with
  no re-seal of history (the first v2 row chains to the last v1 row).
  Tests exercise both modes, including every tamper the review
  reproduced against v1.
- Migration 006 also adds `idx_events_env_type_published` (DATA-10: the
  report picker's per-card counts become index-only).
- **Hardening from this release's own adversarial review (all tiers):**
  the Secrets Access report route now switches to the archive on
  `environment_has_archive()` too, not on "a sync_state row exists" (a
  first sync that failed at once would otherwise have served an empty
  archive as authoritative); the DATA-09 resume point is the newest row
  FETCHED, not the newest row stored, so curated scope cannot stall on a
  capped chunk of non-curated rows; cursors are millisecond-exact so the
  no-progress guard compares like with like; existing rows with a
  non-canonical `published` (pre-5.40.2 CSV imports) are rewritten at
  start (`canonicalize_stored_timestamps`); an unusable watermark has a
  remedy -- `POST /api/environments/{name}/sync/reset_watermark` and a
  **Reset watermark** button in the sync dialog -- and still records the
  attempt so the scheduler backs off; a credential failure in
  `_start_sync_job` records an attempt too; a stored `retention_days` /
  `retention_max_size_mb` below 1 is read as "no limit" (and logged)
  instead of pruning everything; `?purge_archive=1` is admin-only (local
  mode exempt) -- an owner may delete the environment but not evidence
  other users report from -- and its audit entry carries the per-table
  counts (logged even if the purge itself fails); purge, delete-with-purge
  and watermark reset are refused (409) while a sync or import holds the
  environment's ingest slot, which a CSV import now takes atomically (so a
  sync cannot start during an import either); purging an id with no
  archive rows is a 404 with no audit entry; the orphan existence check
  runs inside the delete transaction; the retention-days prune rolls
  back on error; the final manifest/state writes of a successful sync are
  inside the error handling; the size cap counts UTF-8 bytes
  (`LENGTH(CAST(raw_json AS BLOB))`); `_canonical_published` returns None
  (never raises) for offsets like `+24:00` and out-of-range years and
  only accepts ASCII digits; the DB file is pre-created `0600` with
  `os.open` instead of a process-wide `umask`, and a missing
  `OPA_AUDIT_DB_PATH` directory is a clear error; `reflag_curated_rows`
  runs per environment (index-served); migration 006 drops the now
  redundant `idx_events_env_type`; the version row is `INSERT OR IGNORE`
  so two processes racing a fresh database both finish. Chain v2 (still
  dormant): `entries_json` lists curated rows only (a 1M-row backfill no
  longer produces a tens-of-MB manifest), a legacy row after a sealed
  row breaks the chain ("downgrade"), `deep=1` is admin-only, the result
  carries `deep_applicable`, and every manifest -- success, failure or
  import -- is anchored outside the database as an
  `evidence_chain.sealed` audit-log entry.
- **ENG1-06 (partial, from the same review): unshare and delete now end
  every other owner's live session on that environment immediately**
  (`_drop_sessions_for_environment`) instead of at the next restart;
  admin edit of another owner's credentials is covered in the next batch.
- **UI:** the Footer and the Compliance Reports gap banner now show
  `last_sync_completed_at` ("Last sync" -- a successful completion, which
  is what it now means) instead of the event-time watermark; the sync
  dialog shows the watermark as "Events covered up to", the last CSV
  import, a status-load error, and a CSV import's skipped-row count.
- **Tests:** `tests/test_archive_integrity_fixes.py` (79 new, incl. HTTP
  routes and owner/admin isolation), `tests/test_sync_watermark.py` (two
  new resume tests replace the under-asserting one; the no-progress case
  is a realistic same-instant burst), `tests/test_ingestion_manifest.py`
  adjusted for the richer verify result. 319 pass.

5.40.1 — **Fix: the browser's back button left the app instead of returning to the Compliance Reports home.**
Navigation (top-level tab, Access Explorer / Compliance Reports sub-tab,
and an opened compliance report) lived only in React state, so the
browser never had an in-app history entry -- pressing Back (the mouse
button included) from a report detail view navigated away from the
site. Every navigable view is now a URL hash route
(`#/reports/browse/<report_key>`, `#/reports/secrets_access`,
`#/access/<sub_tab>`, `#/builder`, `#/audit_log`), written on every
in-app navigation and read back on `hashchange`, so Back/Forward,
reload and a pasted link all land on the same view -- Back from a
report returns to the reports home. Frontend only; no API change.
- `utils/route.ts` (parser/builder, every segment validated against the
  known tab/sub-tab values; a report key is limited to `[A-Za-z0-9_.-]`
  and only ever used as a lookup against the server's own report list),
  `hooks/useHashRoute.ts` (hash is the single source of truth; the
  initial empty/unknown hash is `replaceState`d, never pushed), `App.tsx`
  wires it, `ComplianceReports` becomes controlled (`selectedReport` /
  `onSelectReport`). Tests: `utils/route.test.ts` (8).

5.40.0 — **Service Accounts Dashboard: SaaS app and Okta service accounts get the same per-account roster, status, history and export the Secrets Access Dashboard has.**
Until now SaaS app service accounts and Okta Universal Directory service
accounts only ever appeared as a live inventory (Access Explorer →
Resources) and as rows lumped into the generic "Service Account" bucket
of the Credential Reveals / Credential Rotation cards, shared with server,
database and Active Directory accounts -- no roster, no
active/deleted/unknown status, no per-account history, no export. This
release adds a dedicated report built to the Secrets bar, plus one
cheap consistency fix for the generic cards.
- **New report builder** `build_service_accounts_report_from_archive`
  (`create_secret_folders.py`), modelled on
  `build_project_secrets_report_from_archive`: merges the live SaaS/Okta
  rosters (`list_project_saas_app_accounts` /
  `list_project_okta_ud_accounts`, walked across every resource group
  and project by the new `walk_service_account_rosters`) with the
  compliance archive, keyed by the account's own OPA-internal id. Status
  follows the Secrets honesty rules exactly: present live => `active`;
  absent live => `deleted` only with a SUCCESS delete event; otherwise
  `unknown`, never inferred. Each account carries created / updated /
  assigned / deleted entries, password reveals, checkouts (with expiry)
  and a rotation summary (totals by outcome, first/last, newest N rows).
  Every entry carries the event's real outcome -- a service-account
  create or rotation genuinely ends DEFERRED or FAILURE on real tenants.
- **Validated, not guessed.** Built against a read-only probe of a real
  archive (~130k rows across these event families, two environments):
  `pam.service_account.create/.update/.delete/.assign/.password.reveal/
  .password_rotation.start/.end` all exist with real payloads; the
  account is the "Service Account" target (uuid id == alternateId);
  `debugData.serviceAccountType` names the family (`APP_ACCOUNT`,
  `OKTA_USER_ACCOUNT`, `DATABASE_ACCOUNT`, `PAM_AD_ACCOUNT`);
  `pam.resource.checkout` shares the same target type with database
  accounts and is told apart by `debugData.resourceType`. Because
  reveal/rotation events are shared across all four families, every
  event is classified before bucketing; database/AD accounts and ids
  with no recognisable marker are excluded and COUNTED in the response
  rather than silently dropped or guessed. No Okta UD checkout
  `resourceType` has been observed, so an unlisted value can attach to
  an account the report already knows but never creates one.
- **Tenant-wide by design.** Service-account events carry no project
  co-target (unlike secrets), so a since-deleted account's project is
  not knowable; a per-project page could never report "deleted"
  honestly. The dashboard filters by type (SaaS / Okta), status,
  resource group and project client-side instead, and says how many
  no-longer-live accounts a scope filter hides.
- **Scales to the real rotation volume.** `password_rotation.end` was
  115k rows (83k of them AD) in the probed archive, so it is never
  bulk-loaded: new `audit_store.count_events_by_resource` groups on the
  indexed `resource_id` column (chunked under SQLite's variable limit),
  only the newest `rotation_limit` rows per account (default 25, max
  200, `?rotation_limit=`) are read as entries, and an account that only
  ever rotated (lifecycle predates the archive) is still discovered from
  one raw row.
- **New route** `GET /api/service_accounts_report` (`server/serve.py`):
  same auth posture as `secrets_access_report` (inside the nginx /
  owner-session gate, scoped to the caller's own active environment,
  not admin-only), correlation-id logging with the summary counts,
  ValueError → 400, OPA/Okta errors → 502. Archive-only by design: an
  environment that has never synced gets a 409 with `reason:
  "not_synced"` and guidance, not a thinner live-query fallback.
- **New dashboard** Compliance Reports → **Service Accounts**
  (`ServiceAccountsDashboard.tsx`): summary tiles, type / status /
  resource group / project filters, fuzzy search, Refresh, CSV / MD
  export of the filtered rows (`serviceAccountsReportExportSections`,
  with a Type column so a SaaS-only or Okta-only file is one filter
  away), expandable per-column history, and a per-account drill-down
  into every archived event via the shared history panel (date range,
  fuzzy filters, truncation notice and export, same as the generic
  reports). `sync_status` / last password change are shown as
  **informational** context only -- a freshly registered SaaS account
  can legitimately sit NOT_SYNCED (see docs/api-notes.md) -- never as a
  finding.
- **Shared code, not copies.** `AuditCell` / `AuditHistoryCell` moved
  out of `SecretsAccessDashboard.tsx` into `AuditCells.tsx`, the
  status label/variant helpers into `utils/accessStatus.ts`, and
  `ResourceHistoryPanel` out of `ResourcesTab.tsx` into its own file --
  the Secrets dashboard, Resources tab and the new dashboard all render
  through the same components. `AuditEntry` gains optional `outcome` /
  `outcome_reason`.
- **Generic cards tell the account families apart now.** New
  `audit_store._resource_type_detail_fallback` (shared by
  `_resource_fields` at ingest and `_four_field_row` at read time, so no
  backfill migration is needed) surfaces `serviceAccountType` as
  `resource_type_detail` on every `pam.service_account.*` row;
  `ReportRowsTable` labels the four values (SaaS Service Account, Okta
  Service Account, Database Account, Active Directory Account). The
  Credential Reveals / Credential Rotation card descriptions say so and
  point at the new dashboard. The same read-time fallback also covers
  MFA-factor rows ingested before that branch existed.
- **The Secrets reports get the same honesty rules.** Both Secrets
  builders (`build_secrets_access_report` and the archive variant) now
  share `_audit_entry` / `_record_create` / `_record_delete` with the
  new report: a delete only counts with a SUCCESS outcome (a FAILED
  `pam.secret.delete` used to mark a live secret "deleted"), `created`
  prefers the successful attempt, and every Secrets entry now carries
  `outcome` / `outcome_reason` so the shared `AuditCell` shows a
  non-success outcome there too. A missing outcome still counts as
  success (every real System Log event has one; only a hand-built
  payload wouldn't).
- **Schema migration 005** adds two indexes on `events` --
  `(environment_id, resource_id, event_type, published)` and a covering
  `(environment_id, event_type, resource_id, outcome_result,
  resource_type_detail, published)`. Found with EXPLAIN QUERY PLAN during
  this release's review: per-account newest-N reads walked the whole
  environment newest-first (~100ms per account on a 175k-row
  environment) and the rotation GROUP BY scanned every row with a
  resource_id (0.5s on 515k rows; 0.014s with the covering index).
  Plain CREATE INDEX, no data migration; a one-off few seconds on a large
  archive at first start after upgrade. `query_events` gains
  `match_alternate_id=False` for callers that know alternateId == id
  (every service-account event), which is what lets those reads use the
  index at all (the `OR resource_alternate_id` form can't).
- **Rotation-only accounts are classified from stored markers**, not by
  reading a raw row per id: `count_events_by_resource` also groups on
  `resource_type_detail` (where `serviceAccountType` now lands at
  ingest), so an id whose newest row carries an empty marker is still
  classified by the rows that do; raw rows are only read for ids with no
  stored marker on any row (pre-5.40.0 ingests).
- **Honest about cut-offs and conflicts.** The response carries
  `event_total` / `truncated` for the bulk-loaded lifecycle / reveal /
  checkout families (same UI-03/DATA-07 convention as the generic
  reports; the dashboard shows a notice) and
  `warnings.conflicting_family_markers` for an id whose evidence
  disagrees with itself (also logged with the correlation id) -- the
  roster stays authoritative, nothing is resolved silently. Route: a
  sync that started but never completed a chunk is still "not synced"
  (`last_sync_completed_at`, not just a `sync_state` row); a corrupt
  stored `raw_json` row is reported as a 500, not mislabelled a 400.
- **Frontend hardening from the same review:** the report query is keyed
  by the active environment and never auto-refetches on focus/reconnect
  (every fetch re-walks every project on the OPA side -- Refresh and the
  post-sync invalidation are the only triggers); the per-account history
  drill-down matches by id only (`ResourceHistoryPanel`'s new
  `matchByName={false}`), never by display name, so a same-named DB/AD
  account or user can't leak into a service account's history; summary
  tiles and export now follow the fuzzy search as well as the structured
  filters; the "unknown" label says what it means for this report ("not
  in live roster, no delete event"); export/options/scope counts are
  memoised; selection clears on search. The resource-type label map moved
  to `utils/resourceTypeLabels.ts` so the generic report CSV export shows
  the same labels as the table (it used to write the raw value).
- **Fix:** a completed global sync now also invalidates the Secrets
  Access Dashboard's query (`Footer.tsx` only refreshed the generic
  reports and resource history before), alongside the new report.
- **Public-repo hygiene:** a pre-existing code comment in
  `ResourcesTab.tsx` quoted a real-looking organisation name and tenant
  login as field examples; replaced with neutral examples.
  `OPA_APP_REVIEW.md` (local-only review notes) is now gitignored so a
  `git add -A` can never publish it.
- **Tests:** `tests/test_service_accounts_report.py` (39): status
  matrix, SaaS/Okta split, DB/AD exclusion with counts, the checkout
  attach-vs-create rule, conflicting markers, SUCCESS-over-DEFERRED
  create (including a newer DEFERRED attempt), rotation
  totals/limit/oldest-captured, rotation-only discovery from stored
  markers and from pre-fallback raw rows, truncation flag, empty cases,
  cross-environment scoping, roster rows without ids, ordering,
  `rotation_limit` validation, the Secrets archive builder's new
  delete/create rules, `_entry_succeeded`, migration 005's indexes,
  `query_events(match_alternate_id=False)`, `count_events_by_resource`
  (outcomes + stored markers), the ingest-time and read-time
  `serviceAccountType` fallback, and the route through a real HTTP
  server: 409 without an environment (with or without a client), 409
  never-synced / sync-not-completed, 200 for two synced owners each
  getting their own roster and archive through the real builder, 400 on
  a bad `rotation_limit`, 401 in hosted mode without the nginx proxy
  secret, 502 on an upstream OPA failure, 500 on a corrupt archive row.
  Timestamps come from one frozen base time so no assertion recomputes
  "now". Frontend: `utils/serviceAccounts.test.ts` (12),
  `utils/exportSections.serviceAccounts.test.ts` (3) and
  `components/AuditCells.test.tsx` (5).
- Docs: README, `docs/features.md` (new "Service Accounts Dashboard"
  section), `docs/api-notes.md` (new confirmed-behavior item 17).

5.39.10 — **Add missing report/query layer tests (TEST-05).**
No production code change -- tests only. `query_events`, `count_events`,
`run_report`, `resource_history` and `_normalize_until` had zero tests
before this file. 8 new tests (`tests/test_report_queries.py`), each
mutation-proven against the exact mutations the review's own harness
found surviving:
- Cross-tenant scoping on `query_events`/`count_events`/`run_report`/
  `resource_history` -- reproduced the review's M47 (environment_id
  scoping removed from the WHERE clause) and confirmed a report for one
  environment leaked another's rows before reverting.
- `_insert_rows`' dedup-by-uuid is `INSERT OR IGNORE`, not `OR REPLACE`
  -- reproduced M44 and confirmed a re-ingested uuid silently overwrote
  the original stored row before reverting.
- `ingestion_scope="curated"` only ever writes curated event types --
  reproduced M45 (filter removed) and confirmed a non-curated event got
  written anyway before reverting.
- `_normalize_until`'s day-inclusion fix: a bare `to:` date now has a
  real test asserting it includes that day's events through 23:59:59,
  not just up to the bare date string's own lexicographic cutoff.

(`prune_events`' FOREIGN KEY fix and `run_report`/`resource_history`'s
truncation reporting -- the rest of TEST-05's named gap -- were already
covered by `tests/test_prune_events.py` and
`tests/test_report_truncation.py`, added earlier in this same review
pass.)

5.39.9 — **Fix: the Access Explorer owner-isolation test was tautological (TEST-02).**
No production code change -- tests only. `test_access_and_sync_jobs_
keyed_by_full_environment_id_not_bare_name` populated `server.serve.
_access_jobs` itself and asserted on a plain dict's own behavior,
never calling the real `/api/access/bootstrap/result` route or
`_run_access_job`. Mutation M25 (reverting the route to
`next(iter(_access_jobs.values()), None)` -- the original, confirmed-
exploitable cross-tenant leak this project's own history names)
survived against it. Two new tests drive the same scenario through the
real HTTP route with two owners each holding their own session:
reproduced the M25 mutation locally and confirmed the new tests fail
against it (owner B received owner A's leaked tenant model with a 200)
before reverting.

5.39.8 — **Fix: activating a shared environment failed after a successful auth (ENG1-03); non-deterministic name collision across shared environments (ENG1-04).**
- **ENG1-03.** `server/serve.py`'s `activate_environment` calls
  `get_environment_credentials` first (resolves via
  `list_environments_for` -- own + `shared=True`), authenticates to
  OPA/Okta, writes the live client into the caller's session, THEN calls
  `set_active_environment` -- which resolved by a narrower rule
  (`_find_own_environment_sql`, the caller's own row only) and raised
  `KeyError` for anything only visible because it's shared. A request to
  activate a real, visible, shared environment failed outright even
  though the harder half of the work (a live auth round trip) had
  already succeeded. `set_active_environment` now resolves through the
  same `list_environments_for` visibility rule.
- **ENG1-04.** `list_environments_for` collapses every visible
  environment into a flat `{name: meta}` dict; when two DIFFERENT owners
  each share an environment under the SAME display name, both rows
  matched the "shared" query with no `ORDER BY`, so which one a third
  party's lookup resolved to (and whose credentials) was effectively
  arbitrary -- SQLite doesn't guarantee row order for an unordered
  `SELECT`. Added `ORDER BY created_at, environment_id` so the same
  collision always resolves the same way, call after call. This makes
  the collision deterministic, not ambiguous between different same-name
  shared environments entirely -- that needs `environment_id`-based
  addressing throughout the API/frontend, tracked as a longer-term item.
- 7 new tests (`tests/test_activate_shared_environment.py`,
  `tests/test_shared_environment_name_collision.py`), ENG1-03's
  reproduced and mutation-proven against the review's exact described
  failure.

5.39.7 — **Fix: unit-name drift (OPS-01), rsync wiping user CSVs (OPS-03), credential-leaking redirects (ENG1-02).**
Three more findings from the 2026-10-05 external review.
- **OPS-01.** The backend unit was renamed `opa-secrets-wizard` ->
  `opa-compliance-wizard` at 5.20.0, but `deploy.sh`/
  `setup-second-gate.sh` still hardcoded the OLD name unconditionally --
  correct for an install that predates the rename (this project's own
  real server), wrong for a fresh install from the shipped
  `opa-compliance-wizard.service` template, which every restart in both
  scripts would then silently fail to target. Both scripts now detect
  which unit is ACTUALLY installed (`systemctl cat`, no side effects)
  instead of assuming either; `docs/hosting.md`'s sudoers example now
  grants restart on both names (sudoers itself can't do runtime
  detection -- it matches the literal command).
- **OPS-03.** `rsync --delete`'s exclude list only ever covered the one
  specific CSV name pattern this project's own code generates
  (`folders_result_*.csv`) -- any OTHER `*.csv` an admin drops into
  `$APP_DIR` for the Folder Builder's CSV-bar workflow or `/api/csv`'s
  ingestion route was never excluded, so the next deploy silently wiped
  it. Now excludes every `*.csv`, with an `--include` for the one
  tracked repo file (`folders_template.csv`) so it still updates when
  the repo's own copy changes -- verified live on the real server with a
  throwaway temp dir (template updated, three different user-CSV shapes
  all survived).
- **ENG1-02.** `base_domain`/`okta_url` had no validation at all, and
  flowed into `OpaClient`/`OktaClient`'s base URL verbatim; `urllib`'s
  default redirect handling follows ANY redirect -- including
  cross-host and https->http -- while carrying forward the
  `Authorization`/`SSWS` header. Confirmed exploitable with a two-local-
  server PoC: an unguarded request delivered its auth header to a second
  host after one 302. Fixed with two independent layers: `validate_base_
  domain`/`validate_okta_url` reject anything that isn't a bare hostname
  / bare `https://` origin (rejects a path, query, port, or an
  `@`-userinfo authority like `real-tenant.okta.com@attacker.example.com`)
  at save time; `_SAFE_OPENER` (a custom `HTTPRedirectHandler`) refuses
  any redirect that changes host, port, or scheme, as a defense-in-depth
  backstop even if a bad value somehow reached the HTTP layer anyway.
  27 new tests (`tests/test_url_redirect_safety.py`), mutation-proven
  against the exact PoC.

5.39.6 — **Fix: "Assign access" silently replaced a folder's existing rule (UI-01).**
`AssignAccessDialog` always started from a blank form, and the server
replaced the matched rule wholesale with whatever that blank form
submitted -- silently dropping an existing MFA condition, any other
condition type the form has no field for at all, and (worst case) every
OTHER folder a shared rule's selector also named, since the replacement
rule's own selector only ever lists the one folder being assigned.
- `create_secret_folders.upsert_folder_rule_in_policy` now raises
  `MultiTargetRuleError` -- refusing the replace outright -- when the
  matched rule's selector names more than this one folder;
  `server/serve.py` turns that into a `409`. Any non-mfa condition on the
  matched rule is now always carried over (nothing the form could have
  meant to replace it with); the mfa condition is exactly what the
  caller's `mfa` argument says.
- `AssignAccessDialog.tsx` now prefills privileges/groups/workload-roles/
  MFA from the rule it's about to replace the moment an existing policy
  is selected, and shows "this will replace the existing rule '...'" (or,
  for a shared rule, a blocking warning instead of Save) -- a real user
  choice to uncheck "Require MFA" is now an intentional "turn it off,"
  not an accidental default.
- 7 new backend tests (`tests/test_folder_access_assignment.py`),
  mutation-proven against the two real failure modes the review
  described. Frontend build/vitest/tsc all green (same 10 pre-existing
  type errors as OPS-04, unaffected).

5.39.5 — **Sanitize identifying details from comments, docs and templates (review section 10).**
No behavior change -- comments, docs and systemd unit templates only.
- Replaced a real email address in two code comments with a generic
  `user1.lastname@example.com` placeholder.
- Reworded an internal test-tenant name to "a real tenant" (or
  dropped the specific name entirely) across ~20 comments in
  `audit_store.py`, `create_secret_folders.py`, `conftest.py`,
  `server/serve.py` and two frontend files -- comments only, no behavior
  change; `conftest.py`'s own fixtures already redirect every test away
  from any real file regardless of what the comment calls it.
- `server/opa-auth-gate.service` and `server/opa-compliance-wizard.service`
  (install-time templates, not read programmatically by anything in this
  repo -- confirmed `server/setup-second-gate.sh` copies the LIVE unit
  from `/etc/systemd/system/`, never these files) now use
  `__APP_USER__`/`__APP_DIR__`/`__APP_USER_HOME__` placeholders instead of
  a real username and path; `docs/hosting.md` documents a `sed` install
  step for filling them in. `docs/hosting.md`'s sudoers example (already
  "e.g." placeholder text) now uses `<app-user>` consistently.
  `server/deploy.sh` and `server/auth_gate.py`'s own comments were
  reworded the same way; `server/deploy.sh`'s actual `APP_DIR=` value is
  UNCHANGED (a real, functional path this project's own live server still
  needs -- not a comment, left exactly as the review's own C2 caution
  recommends).

5.39.4 — **Fix: four more findings from the 2026-10-05 external review (GATE-04, DATA-01, DATA-02, UI-03/DATA-06).**
Follow-up to 5.39.2/5.39.3's P0 blockers -- the review's remaining
deferred items that affect evidence completeness and the second-org gate.
- **GATE-04 (cross-org privilege escalation).** An additional gate's
  admin group used to be a full admin of the SHARED backend, including
  the main org's own `access_control.json` -- `server/nginx_second_site.py`
  now generates a flat `403` on `/api/access_control` (both read and
  write) for every additional gate's site, instead of proxying it. There
  is no per-gate equivalent to redirect it to; the dashboard's Access
  control page only ever edits the one, default file. 1 new test.
- **DATA-01 (retention pruning always failed).** `prune_events` raised
  `sqlite3.IntegrityError` on ANY non-curated row that had a target
  (`event_targets` has a FOREIGN KEY on events) -- which is nearly every
  real Okta event, so retention never actually deleted anything on a
  fresh install and the archive grew without bound. Fixed by deleting the
  matching `event_targets` rows first, in the same transaction, in both
  the retention-days and size-cap code paths. 4 new tests, mutation-proven
  against the exact `IntegrityError` the review reproduced.
- **DATA-02 (sync watermark permanently skipped late-indexed events).**
  The System Log is eventually consistent; a sync's final chunk used to
  reach literal wall-clock "now" and set the watermark from whatever came
  back, so an event Okta indexed moments late (with a `published` time
  just behind the watermark) was never fetched again -- permanently,
  since Okta's own 90-day retention makes the gap unrecoverable later.
  Fixed with two margins: `SAFETY_LAG_SECONDS` (a sync's chunking never
  asks for events newer than "now minus 5 minutes") and
  `WATERMARK_OVERLAP_SECONDS` (resuming from a stored watermark starts an
  hour before it, not exactly at it -- `INSERT OR IGNORE`'s existing
  dedup-by-uuid makes the overlap free of duplicates). Only the automatic
  resume-from-watermark path is affected; an explicitly-passed `since` is
  unchanged. 4 new tests plus 1 existing test updated for the new,
  intentional resume semantics.
- **UI-03/DATA-06/DATA-07 (reports silently capped, negative limit
  uncapped them entirely).** `query_events`/`run_report`/`resource_history`
  now reject `limit < 1` (SQLite's `LIMIT -1` means "no limit," not an
  error -- confirmed and demonstrated directly in the new tests).
  `run_report`/`resource_history` return `{"rows", "total", "truncated"}`
  instead of a bare list; `/api/reports/{key}` and
  `/api/resources/{id}/history` surface `total`/`truncated` in the JSON
  response and reject a non-positive `?limit=`. `ReportRowsTable` shows a
  "Showing newest N of M" notice when truncated (used by both the report
  detail view and the Resources tab's per-resource history); the report
  card's quick-export and "Export all" buttons toast a warning when the
  exported CSV is incomplete, since those paths write directly to a file
  with no table to show a banner in. 12 new backend tests
  (`tests/test_report_truncation.py`), frontend types/vitest/build all
  green.
- 21 new backend tests total this release; full suite green on CI
  (Linux); `tsc -b`'s 10 pre-existing type errors (OPS-04, a separate,
  already-tracked finding) are unchanged by this release.

5.39.3 — **Fix: 5.39.2's own SRV-01 guard blocked deploy.sh's restart check.**
Caught live during the 5.39.2 deploy itself: `deploy.sh`'s restart-
confirmation step calls `http://127.0.0.1:8766/api/version` directly,
bypassing nginx entirely, specifically to prove `serve.py` came back up --
but 5.39.2's new hosted-mode guard (`_reject_if_hosted_without_nginx`)
had no exception for it, so every deploy would now fail that check even
though the restart succeeded. `/api/version` returns only a version
string (no tenant data, no admin check) -- same risk class as the
existing `/healthz` exception, so it's exempted the same way. 1 new test
(`test_hosted_mode_still_allows_api_version_with_no_proxy_secret`).

5.39.2 — **Fix: pre-auth authentication bypass in hosted mode (external review, 2026-10-05).**
A full external security/correctness review of the hosted deployment found a
Critical pre-auth bypass, CONFIRMED EXPLOITABLE IN PRODUCTION: the login
gate signed all three cookie kinds (flow/session/step-up) with one key and
no "what kind of cookie is this" marker, so the flow cookie `/login` hands
to ANY unauthenticated visitor verified equally well as a session cookie.
Replayed as `opa_wizard_session` against an admin-only route on the live
host, it returned `200`. Combined with `serve.py` silently downgrading any
request that failed the nginx proxy-secret check to the admin-exempt
`__local__` owner instead of rejecting it, this was reachable over the
network with no Okta account at all. Fixed together, both release blockers
from the review:
- **`server/auth_gate.py`** — every signed payload now carries a `typ`
  claim (`flow`/`session`/`stepup`); `_verify_signed_payload` takes an
  `expected_typ` and refuses a mismatch. `_verify_session` additionally
  requires a non-empty `sub`. Step-up also now checks the ID token's
  `auth_time` is fresh (`STEPUP_MAX_AUTH_AGE_SECONDS`) before issuing a
  step-up cookie, closing the second half of the "step-up proves nothing"
  gap (an existing Okta SSO session could otherwise silently satisfy
  `max_age=0` with no prompt). `action_id` (from `/step-up`) is now
  validated against the exact shape a real id has
  (`secrets.token_urlsafe(32)`) before it can ride through a signed cookie
  or a response header -- closes a CRLF header-injection path toward
  nginx's `auth_request` response.
- **`server/serve.py`** — in `hosted` mode, a request that fails
  `_request_is_from_nginx` is now rejected with `401` before any routing,
  rather than silently mapped to the privileged `__local__` owner.
  `/healthz` stays exempt (nginx's template never attaches the proxy
  secret to it either). `local` mode (the default, no nginx at all) is
  completely unaffected.
- **`create_secret_folders.py`** — removed the admin by-name fallback in
  `upsert_environment`/`_resolve_admin_target` entirely (not just
  de-prioritized). An admin "create" (which never has an `environment_id`)
  now always targets the admin's OWN `(owner, name)` row, same as the
  non-admin path -- it can no longer silently adopt/overwrite another
  owner's same-named environment and write the admin's real credentials
  into that owner's keyring entry. `set_environment_shared`/
  `delete_environment` with `is_admin=True` and no id now also resolve to
  the caller's own row instead of an ambiguous cross-owner scan.
- 28 new tests: `tests/test_auth_gate.py` (new, 23 tests -- this module
  had zero tests and 0% coverage before this release), 5 new cases in
  `tests/test_auth_headers.py` (the SRV-01 guard), 1 new cross-owner
  collision test in `tests/test_two_owner_collision.py`.
- **Operational note for any existing hosted install:** after deploying
  this version, rotate the gate's session key (`OPA_SESSION_KEY_PATH`) so
  any outstanding cookies minted under the old, untyped scheme are
  invalidated, and review `audit_log.jsonl` / `access_control.json` for
  entries with a null or empty actor.
- Deferred from this release (tracked, not forgotten): GATE-04 (second-org
  gate admins are full admins of the shared backend), evidence-completeness
  findings (report truncation, retention pruning, sync watermark overlap),
  and the remaining Medium/Low findings in the review.

5.39.1 — **Restarts no longer crash-loop on the port.**
`serve.py` bound its port with `SO_REUSEADDR` off everywhere (to make a
second instance fail loudly on Windows). On Linux that also refuses a
restart while the old process's closed connections are in TIME_WAIT (up to
60 s), so a `systemctl restart` under traffic crash-looped and the 5.39.0
deploy stopped at deploy.sh's version check (OPA came back by itself about
a minute later). Port reuse is now on except on Windows; on POSIX it still
refuses binding over a live listener. 2 tests (`tests/test_strict_bind.py`;
the TIME_WAIT one fails on the old setting).

5.39.0 — **Optional read-only host status for monitoring.**
`server/host_status.py` (standard library only) answers `GET /__status` on
127.0.0.1 with OS, uptime, load, memory, root-disk use, the state of a
configured list of systemd services, pending apt updates (security ones
counted separately), whether a reboot is required, this app's version, and
an overall `state` (down if a listed service isn't active; warn for a
pending reboot, security updates, or disk/memory over 90%). No secrets, no
input beyond the path. It's meant to be published only behind an access
gate (e.g. a Cloudflare Tunnel path rule protected by Cloudflare Access).
- **`server/setup-host-status.sh --services "..."`** installs unit
  `opa-host-status` (app user, `NoNewPrivileges`, no capabilities,
  `ProtectSystem=strict`, `ProtectHome=read-only`, 64 MB) and a sudoers
  line for deploys; the unit text is generated and validated by
  `host_status.build_unit` (service names can't start with `-`).
- **`deploy.sh`** restarts it when installed.
- 20 tests (`tests/test_host_status.py`).

5.38.4 — **Setup screen offers environments already available to you.**
A new identity (e.g. someone signing in through a second Okta org's gate)
has no active environment, so the app showed only the "Connect to Okta
Privileged Access" form, with no way to pick an environment already shared
with them (the environment picker lives in the gear menu, which only appears
once configured). The setup screen now lists the caller's own and shared
environments ("Use this environment" → the existing activate endpoint) above
the add-new form. `frontend/src/utils/usableEnvironments.ts` decides what's
listed: own + shared only (an admin's listing includes other owners' private
environments, which activation can't use), one entry per name preferring the
caller's own (activation is by name and the backend prefers it too). 3 tests.

5.38.3 — **Per-gate access control for an additional Okta org.**
Both gates read `access_control.json` (admin group, user group,
restrict_login), which holds the MAIN org's group IDs, so the second org's
gate looked for its users in the main org's groups and refused everyone
("You don't have access to this dashboard").
- **`OPA_ACCESS_CONTROL_PATH`** (optional; unset = `access_control.json`,
  unchanged) via `gate_config.access_control_path`. 3 tests.
- **`setup-second-gate.sh`** writes the gate's own
  `/etc/opa-auth-gate-<name>/access_control.json` (600): admin group =
  `--admin-group`, no user group, `restrict_login: true` (only that group's
  members get in, as admins), and sets `OPA_ACCESS_CONTROL_PATH` in the
  gate's env file (also for existing installs).
- Limitation: the dashboard's Access control page (`serve.py`) edits only the
  default file; change an additional gate's file on the server.

5.38.2 — **Fix: second gate could inherit the main gate's env file.**
`server/setup-second-gate.sh` (5.38.1) edited the copied systemd unit with
line-anchored `sed` patterns. On a server whose live `opa-auth-gate.service`
is indented (systemd accepts that), the `EnvironmentFile=` and
`ReadWritePaths=` edits silently didn't apply while the unanchored `--port`
edit did, so the second gate ran with the MAIN env file: main org, shared
session key. Its own verify step caught it (the second hostname's login
redirected to the main org). Fixed:
- **`server/unit_second_gate.py`** (new) generates the unit from the live
  main unit, handling indentation, writing a clean unindented unit, and
  validating it (exactly one `EnvironmentFile=` = the new file, no reference
  to the main env file, the new `--port`, the key-folder `ReadWritePaths=`).
  13 tests (`tests/test_unit_second_gate.py`) cover the repo template and an
  indented copy; reintroducing the old behaviour fails 3 of them.
- **`server/setup-second-gate.sh`**: uses it; an existing unit that doesn't
  use the gate's own env file is stopped, backed up and regenerated (never
  kept); refuses to start a gate whose loaded `EnvironmentFiles` isn't its
  own; if the final check sees the login going to the wrong org, it stops
  and disables the gate and exits non-zero (was only a warning).

5.38.1 — **Second Okta org: setup script, deploy support, shell checks in CI.**
Follow-up to 5.38.0 so an additional gate is set up and kept current
through the normal GitHub → `server/deploy.sh` path instead of by hand.
- **`server/setup-second-gate.sh`** (new): one-time, idempotent setup of an
  additional gate for another Okta org. Args, not secrets, on the command
  line (`--name --org-url --auth-server --client-id --admin-group --origin
  [--port --listen --env-name --tunnel]`); the Okta client secret is read
  from a staged 600 file (`~/.opa-setup/<name>-client-secret`, shredded) and
  the read-only admin-check token with hidden input. Backs up first; creates
  `/etc/opa-compliance-wizard-<name>.env` (shares only
  KEYRING_UNLOCK_PASSWORD and NGINX_PROXY_SECRET with the main file), its
  own session-key folder, keyring entries under
  `opa-compliance-wizard:<env-name>`, unit `opa-auth-gate-<name>`, a narrow
  sudoers grant to restart it (for deploy.sh), and nginx site
  `opa-<name>`; adds the origin to EXTRA_ALLOWED_ORIGINS. Optional
  `--tunnel` installs cloudflared with a staged token. The main gate, env
  file and nginx site are never replaced.
- **`server/nginx_second_site.py`** (new): builds that nginx site from the
  LIVE main site (so the proxy secret is copied, never typed), keeping every
  auth rule and only changing listen address, hostname, TLS handling and
  the gate port. 10 tests (`tests/test_nginx_second_site.py`) run it against
  the repo's real nginx template.
- **`server/deploy.sh`**: after the main gate, also restarts every
  *enabled* `opa-auth-gate-*` unit, fail-fast like the main gate.
- **CI**: new `shell` job — `bash -n` and ShellCheck (error level) on every
  tracked `.sh` file.

5.38.0 — **Second Okta org on the same server (optional, off by default).**
Two new optional settings for `server/auth_gate.py`, read through the new
side-effect-free `server/gate_config.py`, let a SECOND auth gate instance
serve another Okta org from the same server and the same app/data, next to
the existing gate. Unset, both keep the long-standing behaviour exactly.
- **`OKTA_AUTH_SERVER`**: which Okta authorization server issues login
  tokens. Unset/`default` = `{OKTA_ORG_URL}/oauth2/default` (unchanged).
  `org` = Okta's org authorization server, whose issuer is the org URL
  itself: needed with a custom domain (e.g. `https://login.example.com`),
  where the default server's issuer can be the `*.okta.com` URL and token
  validation would otherwise fail. Any other value is a custom
  authorization server ID; anything malformed refuses to start.
- **`OPA_SESSION_KEY_PATH`**: per-gate session-signing key (absolute path;
  unset = `/etc/opa-secrets-wizard-session.key`, unchanged). Two gates
  sharing one key would accept each other's session cookies, so a session
  from one org would be valid on the other org's address.
- Tests: `tests/test_gate_config.py` (7). Docs: `docs/hosting.md`
  "Serving a second Okta org".

5.37.0 — **Report enhancements: request/transaction ID, device-user
enrichment, outcome/network context, policy attribution, JIT request
subject.** Grounded in external research (NIST SP 800-53 AU-3, PCI-DSS
10.2.2, SOC2 CC6/CC7, ISO 27001) on what real audit reports actually
require, cross-referenced against a full sweep of this app's own reports
and Access Explorer tabs for "data already captured, never shown" gaps.
Every field added here comes from data already ingested (the full raw
Okta event, already persisted in `events.raw_json`) or one new, reliable
Okta API call — no schema/migration changes.
- **Request/transaction ID on every report row**, not just secret
  reveals: `_extract_request_id` (already existed, already used for
  reveals) is now called for created/updated/deleted entries too, and
  for all 19 `ComplianceReportDetail` reports via `_four_field_row`. Lets
  an admin jump from any report row to the exact matching entry in
  Okta's own System Log for follow-up investigation. Also fixes an
  independently-confirmed existing gap: reveals already had a request ID
  but it was silently dropped from CSV/MD export.
- **Okta-Managed Devices now show associated user(s)**, via a new
  `OktaClient.get_device_users` call (`GET /api/v1/devices/{id}/users`,
  never called by this codebase before). Confirmed live a device can
  genuinely have multiple associated users (shared/kiosk-style device) —
  2 of 7 real devices in this session's test tenant had 2 users each —
  rendered as a comma-separated list, same convention already used for
  the Authenticators column.
- **Outcome reason + client IP/location on `ComplianceReportDetail`**:
  `outcome.reason` (why a request was denied/blocked — e.g. a real
  confirmed "Authenticator method unanswered"), `client.ipAddress`, and
  `client.geographicalContext` are all already captured per-event but
  were never surfaced; now shown as sub-lines under the Outcome and User
  cells respectively. Directly closes the gap where the Threat Detection
  (CC7) report could show something was blocked but never why or from
  where.
- **Policies tab now shows "Last modified by {user} on {date}"**, reusing
  the exact same per-resource compliance-history lookup the Resources
  tab's drill-down already uses — `pam.security_policy.create`/`.update`
  events already target the policy's own id, confirmed live, so this
  needed a new call site, not new backend plumbing.
- **UsersTab's "last accessed" now shows outcome**, not just timestamp —
  the field was already fetched and typed, just never rendered.
- **JIT Access Requests report now shows the actual request subject**
  (e.g. "A user is requesting Connecting to server-01 as
  a shared account") across its full create→update→resolve lifecycle,
  instead of degrading to a non-descriptive "Task with id X was
  resolved" string on later rows in that lifecycle — confirmed live
  against this tenant's own real JIT request history.
- Deliberately deferred (documented, not silently dropped): Groups tab
  "who was added, when" — the underlying event type is unverified to
  even fire in this project's own extensive live-verification record,
  and there's a likely id-scheme mismatch between OPA's and Okta's own
  group ids; needs its own live-verification pass before any UI work.

5.36.2 — **Fixed a third real `ProtectHome=read-only` conflict, found
applying Phase 8's systemd hardening to the real Ubuntu server for the
first time.** `ProtectHome=read-only` also implicitly covers
`/run/user/<uid>` (the keyring daemon's own `XDG_RUNTIME_DIR`), not
just `/home` -- confirmed live when `opa-secrets-wizard`/`opa-auth-gate`
crash-looped with `gnome-keyring-daemon: couldn't create socket
directory: /run/user/1000/keyring: Read-only file system` the moment
the hardened unit files were actually applied. A third
`ReadWritePaths=/run/user/1000` closes it, on both units.
- Also documented a real, pre-existing operational gap this incident
  surfaced: the two systemd unit files are a ONE-TIME manual install
  (`docs/hosting.md` step 6) that `server/deploy.sh` never automates --
  unlike the nginx site config, which that script actively diffs and
  re-applies on every run, a `.service` file change requires manually
  re-copying it to `/etc/systemd/system/` + `daemon-reload` +
  `restart`. The server's live unit also still pointed its
  `EnvironmentFile=` at an older, pre-rename path
  (`/etc/opa-secrets-wizard.env`) holding the real secrets, while the
  checked-in template points at `/etc/opa-compliance-wizard.env` --
  applying the new template without first merging the two env files'
  contents started both services with `KEYRING_UNLOCK_PASSWORD` unset.
  `docs/hosting.md` step 6 now calls this out explicitly for future
  deploys that touch either `.service` file.
- Also rotated `INTERNAL_API_SHARED_SECRET` on the live server after
  its value was briefly visible in a terminal session during this
  incident's diagnosis, and tightened `/etc/opa-compliance-wizard.env`
  from world-readable (`644`) to `600`, owned by the service's own
  app user (a separate, pre-existing permissions gap, fixed
  opportunistically while already in there).

5.36.1 — **`server/deploy.sh` fixes from a FOURTH, independent review**
(same session as 5.36.0's third-party hardening pass) -- found one real
security gap in that pass's own new safe-cleanup guard, plus three
smaller completeness gaps.
- **`_safe_rm_rf_temp`'s path check was bypassable with `..` traversal.**
  The first version matched the path's TEXT against a glob
  (`"${TMPDIR:-/tmp}"/opa-deploy-source.*`) -- confirmed via direct test
  that `$TMPDIR/opa-deploy-source.fake/../../some-other-path` matches
  that glob textually (bash's `*` matches literal `/..` segments) while
  `rm -rf` resolves the `..` itself and deletes somewhere else
  entirely, outside the intended temp root. Fixed by canonicalizing
  both the temp root and the candidate path with `realpath -m` BEFORE
  matching, and requiring the canonical path's parent to be exactly the
  temp root with a matching basename -- not just "the string looks
  right somewhere in there." (`realpath`/`dirname`/`basename` added to
  preflight, since this fix now depends on them.)
- **Phase-handoff validation was asymmetric**: phase 1 never required
  `DEPLOY_SH_PHASE1_FROZEN_DIR` even though its own cleanup trap
  references it, and phase 2 never required `DEPLOY_COMMIT`. Both now
  validated.
- **Preflight command list was incomplete** -- missing `cp`, `chmod`,
  `rm`, `sleep`, `npm`, `npx` (all actually used later in the script).
- **Clarified what "standalone" actually means for this script**, after
  the review correctly flagged an apparent conflict between requiring
  `nginx`/`systemctl` in preflight and an earlier comment's "nginx
  might legitimately be absent" framing: `deploy.sh` is ONLY ever used
  for the hosted/nginx-fronted path (`docs/hosting.md`'s "Hosting on a
  server" section) -- the genuinely standalone/no-nginx mode is a
  separate workflow (`docs/hosting.md`'s "Running it as a CLI instead")
  that never invokes this script at all. So requiring both tools is
  correct, not conflicting; `NGINX_REPO` (checked into every clone) is
  now also required rather than silently skippable, matching that same
  reality. Only `NGINX_LIVE` not existing YET stays legitimately
  non-fatal (first-time server setup, nginx site not installed yet).
- **`SCRIPT_VERSION` is now parsed and validated during phase 1**,
  against the freshly-cloned source, before `rsync --delete` touches
  anything on `$APP_DIR` -- previously parsed only after the live tree
  was already mid-upgrade, so a format change/parse failure would have
  surfaced after production was already modified, not before.

5.36.0 — **`server/deploy.sh` hardened for third-party operators, not
just our own two installs.** Every prior pass on this script (5.34.0
through 5.35.2) reasoned about "this specific server" -- a wrong
assumption once this is a tool other people download from GitHub and
run on machines/distros neither of us has ever seen, as first installs
AND as redeploys of future releases. This pass re-examined every
previously-deferred finding from the three independent deploy.sh
reviews under that corrected lens and implemented the ones that no
longer hold once "control the server" isn't a safe assumption.
- **Tool preflight checks**: every external command this script calls
  (`git`, `rsync`, `curl`, `grep`, `awk`, `sed`, `diff`, `find`,
  `mktemp`, `sudo`, `systemctl`, `nginx`) is confirmed present on PATH
  BEFORE the destructive `rsync --delete` step, so a missing dependency
  is caught before anything on disk changes, not mid-deploy. `grep -P`
  (PCRE) support is checked separately, since GNU grep has it but it's
  not universal (BusyBox/macOS/other distros' grep may not).
- **`DEPLOY_SH_PHASE` and its handoff variables are now validated**,
  not trusted blindly -- an externally-supplied `DEPLOY_SH_PHASE` value
  other than unset/`1`/`2` now fails explicitly instead of silently
  falling through into phase 2's logic with none of phase 1's setup
  having run.
- **Temp-directory cleanup now validates paths before `rm -rf`** --
  both `mktemp -d` calls use a recognizable prefix
  (`opa-deploy-{frozen,source}.*`), and a new `_safe_rm_rf_temp` helper
  confirms a path matches that prefix before deleting it, so a
  corrupted/tampered handoff variable can't turn a cleanup trap into an
  unexpected arbitrary-path deletion.
- **nginx config files are now validated as real regular files**
  (rejecting symlinks, including dangling ones) before this script
  reads from or writes to them -- `NGINX_LIVE` legitimately not
  existing at all is still a fine, non-fatal skip (standalone/local-only
  mode, or nginx not set up yet); only its TYPE is now checked once it
  exists.
- **The nginx config backup no longer lives under `/etc/nginx`, and no
  longer needs its own sudo grant to create.** Previously backed up to
  a fixed path inside `/etc/nginx/sites-available` (needing sudo just
  to write there, even though the live file is already readable without
  sudo), where it sat world-readable (containing the real
  `NGINX_PROXY_SECRET`) indefinitely after every deploy with no
  sudoers-free way to clean it up. Now backed up to `$APP_DIR` (which
  the deploying user already owns): creating it needs no sudo at all,
  it's `chmod 600`'d immediately, and it's deleted outright after a
  successful reload. **Removes one of the three nginx-related sudoers
  grants** (`docs/hosting.md`'s setup now documents 6 required grants,
  not 7) -- a smaller privilege footprint for whoever is setting this up
  on their own server.

5.35.2 — **`server/deploy.sh` fixes from a THIRD, independent review of
the same script** (same session as 5.35.0/5.35.1 -- confirmed the
earlier nginx fatality fixes actually closed the prior gap, then found
one real miss in that same fix pass).
- **The main service's `/api/version` confirmation failure path never
  logged `deploy.failed`** -- a bare `exit 1` on that path (unlike every
  nginx failure path, already fixed in 5.35.1 to log explicitly first)
  relied on bash's `ERR` trap, which a bare `exit` does NOT fire. A
  deploy that got all the way through code sync, dependency install,
  and a service restart, but never confirmed the new version was
  actually live, exited nonzero with no matching failure event in the
  audit log at all -- just an orphaned `deploy.started`. Now logs
  `deploy.failed` explicitly before exiting, matching the pattern
  already used everywhere else.
- **Restored nginx configs are now revalidated with a second `nginx -t`**
  after both rollback paths (validation failure and reload failure) --
  confirms the BACKUP file itself is a valid config, not just that the
  `cp` restoring it exited 0. Not expected to ever actually fail (the
  old config was already serving traffic before this deploy touched
  it), but costs one cheap extra check to confirm rather than assume.

5.35.1 — **`server/deploy.sh` follow-up fixes from a second, independent
review of the same script** (same session as Phase 8, confirmed as real
bugs against the actual shipped code, not reiterating already-fixed
points): a deploy where nginx validation, reload, or even the rollback
itself failed could still end up logged as `deploy.completed`, with no
exit code and no record of which stage actually failed.
- **All three nginx failure paths are now unconditionally fatal**, not
  just warned-and-continued: `nginx -t` failing, `systemctl reload
  nginx` failing (distinct from the `nginx -t` case, which already
  rolled back), and the whole backup/apply/validate/reload sequence
  being denied outright by sudoers. Each path logs its own
  `deploy.failed` with a `stage` detail before exiting -- confirmed via
  a direct test that a bare `exit 1` does NOT fire bash's `ERR` trap, so
  relying on that trap alone (as the three paths previously did
  implicitly, by just printing and falling through) would have left
  these failures unlogged even after making them fatal. `SUDOERS_GAPS`
  is retired entirely -- nothing populates it anymore now that every
  sudoers-gated nginx path exits instead of warning. nginx is at least
  as security-sensitive as the `opa-auth-gate` restart (already made
  fatal in 5.35.0) -- it's this app's own auth boundary -- so treating
  its failures as softer than that restart's was an inconsistency, not
  a deliberate distinction.
- **Fixed real secret corruption in the nginx `NGINX_PROXY_SECRET`
  carry-forward step**: `awk -v secret="$LIVE_SECRET"` was silently
  interpreting C-style backslash escapes in the secret itself (awk's own
  `-v` assignment behavior, confirmed via direct test -- independent of
  anything `sub()` does), and separately feeding the secret into
  `sub()`'s replacement-text argument, where a literal `&` means
  "whatever matched." A secret containing either character was not
  reproduced literally in the deployed config. `openssl rand -hex 32`
  (the documented generation command) never produces either, so this
  was never hit in practice -- fixed anyway by passing the secret
  through `ENVIRON` instead of `-v` and replacing `sub()` with plain
  `index`/`substr` string ops, neither of which has special characters
  of its own. Verified byte-for-byte faithful for a secret containing
  `&`, `"`, `\`, and `\t`/`\n`-shaped sequences.
- **Fixed Python-source string interpolation in `_log_deploy_event`**:
  shell values were previously interpolated directly into a `python -c`
  string (quotes/backslashes/newlines in a value could produce invalid
  Python, silently swallowed by this function's own `|| true`). Every
  value this script actually passes is a hardcoded literal, so this was
  never exploitable in practice -- fixed anyway by passing values
  through the environment and a heredoc instead, which costs nothing
  and removes the whole class of failure.
- **Every deploy event now records the actual deployed git commit**
  (`DEPLOY_COMMIT`, captured via `git rev-parse HEAD` right after the
  clone, before `$TMP_DIR` is cleaned up), not just `SCRIPT_VERSION` --
  the version is bumped by hand and can lag or not change at all in a
  hotfix, while the commit SHA is the unambiguous answer to "what code
  is this." Merged into every event's details centrally inside
  `_log_deploy_event` rather than repeated at each of its 8 call sites.

5.35.0 — **Fast-follow Phase 8 of 11 of docs/fast-follow-redesign.md:
production-grade serving, observability, and operational hardening —
bundled with a full review of `server/deploy.sh`.** The "makes a 2am
debugging session possible" phase: structured logging, a real health
check, pinned dependencies with automated update tracking, systemd
hardening, and several real deploy-script integrity gaps closed.
- **Structured JSON logging with correlation IDs.** `log(level,
  message)` (`create_secret_folders.py`) now emits one JSON object per
  line instead of colorized plaintext — signature-compatible, so none
  of its ~65 existing call sites needed to change. A per-request
  correlation ID (`contextvars.ContextVar`, thread-safe across
  `ThreadingHTTPServer`'s one-thread-per-request model) is generated at
  the top of every `do_GET`/`do_POST`/`do_DELETE` and threaded
  explicitly into both background job types this app spawns
  (`_run_sync_job`, `_run_access_job` — a new thread never inherits its
  parent's contextvars, so this has to be passed as an argument, not
  assumed) and into `_scheduler_loop`'s own per-tick id (no request to
  correlate a scheduled sync with, so it gets a `sched-`-prefixed id
  instead). `server/serve.py`'s ~10 bare `print()` calls now go through
  `engine.log()`. `server/auth_gate.py` gets its own minimal, same-shaped
  `log()` (deliberately not shared with the engine module — a separate
  process with no existing import relationship to it) and the same
  per-request correlation-ID treatment on its own `do_GET`.
- **New `/healthz` endpoint** (`server/serve.py`, unauthenticated by
  design — see `server/nginx-opa-secrets-wizard.conf`'s matching
  `auth_request off`): local-only checks (no live Okta call) for
  whether the active environment's credentials can be read back and
  whether the compliance archive is reachable. Gives an external uptime
  monitor/load balancer something real to poll instead of inferring
  health from `/` always 200ing.
- **Exact-pinned `requirements.txt`** (`keyring==25.7.0`,
  `pyjwt[crypto]==2.15.1`, both floors before this) + new
  `.github/dependabot.yml` (pip at repo root, npm at `/frontend` since
  that lockfile isn't at repo root) — a pin that nothing watches only
  ever goes stale, so this ships both together.
- **systemd hardening** on both units (`NoNewPrivileges`, `PrivateTmp`,
  `ProtectKernelTunables`, `ProtectControlGroups`, `UMask=0077`).
  `ProtectHome=read-only` specifically needed TWO `ReadWritePaths=`
  carve-outs, not the one originally assumed — confirmed via
  exploration that this app's own data files live directly under
  `$HOME` (never deployed to a dedicated non-home directory) AND
  `start-headless.sh`'s headless keyring daemon separately needs
  `~/.local/share/keyrings/` to persist its unlocked state.
- **`server/deploy.sh` integrity fixes**, from a requested full review
  (two independent AI-generated reviews converged on the same findings):
  the `opa-auth-gate` restart is now fatal, not a soft warning — it's
  this app's own security-sensitive OIDC auth gate, and
  `docs/hosting.md`'s sudoers setup already documents this restart as
  required, so a deploy that silently failed to run it while still
  reporting `deploy.completed` was never actually correct; nginx
  reload-failure (distinct from the already-handled `nginx -t` failure)
  now rolls the live file back too, so it can't silently diverge from
  what nginx actually has loaded; a bounded retry loop confirms
  `/api/version` reports the just-deployed version before declaring
  success, since `systemctl status` alone can't tell "running" apart
  from "running the OLD code" — exactly the failure class this script's
  own self-modification/one-version-lag fixes were about; 5 patterns
  confirmed genuinely missing from the rsync exclude list (a live,
  current gap, verified by diffing against `.gitignore` directly, not
  hypothetical) are now excluded. A full release-directory/rollback
  pattern and deriving the exclude list from `.gitignore` automatically
  were both explicitly scoped out as disproportionate to a 2-real-
  install project — documented as deliberate deferrals in
  `docs/fast-follow-redesign.md`, not silent gaps.

5.34.0 — **Fast-follow Phase 5 of 11 of docs/fast-follow-redesign.md:
retires `secrets_log_cache.json` + a session-wide stale-code cleanup
sweep.** Now that `audit_store.py`'s compliance archive is a strict
superset of what the per-project local cache ever captured, the cache,
its Fernet encryption machinery, and the "preserve logs locally" toggle
that controlled it are all fully retired — along with three stale
docstrings and a stale module docstring left over from earlier phases
this session.
- Removed `secrets_log_cache.json` and its dedicated Fernet encryption
  (`_get_or_create_cache_encryption_key`, `_cache_fernet`,
  `_secrets_log_cache_path`, `load_secrets_log_cache`,
  `save_secrets_log_cache`, `_merge_system_log_events`) from
  `create_secret_folders.py`. `build_secrets_access_report` (the live-
  Okta-query fallback used only before an environment's first
  compliance sync) is now a pure live-query function with no local
  caching step; its response still carries `local_retention_enabled`/
  `oldest_captured_at` (now unconditionally `False`/live-query-only),
  since the frontend's report-completeness caveat text depends on both
  fields for both the live-query and archive-backed report paths.
- Fully retired `preserve_logs_locally` — the toggle, its
  `app_environments` column (new migration 4:
  `_migration_004_drop_preserve_logs_locally`, `ALTER TABLE
  app_environments DROP COLUMN preserve_logs_locally`), its
  `set_preserve_logs_locally` backend function, its `server/serve.py`
  route (`/api/environments/<name>/preserve_logs_locally`), and its
  frontend surface (`LogRetentionIndicator.tsx`,
  `useSetPreserveLogsLocally.ts`, the two render call sites in
  `EnvironmentManagerDialog.tsx`/`SecretsAccessDashboard.tsx`) — a real,
  user-facing toggle whose own tooltip promised cache behavior that no
  longer exists.
- One-shot cleanup on `init_db()` (`_cleanup_retired_secrets_log_cache`,
  mirroring Phase 1's own `_legacy_environment_storage_name` precedent):
  deletes any leftover `secrets_log_cache.json` from disk and its
  Fernet key from the OS keyring.
- Dropped the `cryptography` dependency (`requirements.txt`) — used
  nowhere else in the codebase outside the removed Fernet machinery.
- Session cleanup sweep: fixed three stale docstrings in
  `create_secret_folders.py` referencing functions deleted in earlier
  phases this session (`load_environments()` → the real
  `list_environments_for()`/`list_all_environments()`;
  `_find_stepup_mfa_log_event` → the real `_query_mfa_log_event`), and
  `server/serve.py`'s top-of-file module docstring, which still
  described the pre-Phase-2 `environments.json`-based credential design
  instead of the real SQLite-metadata/keyring-secrets split.
- Also bumped `actions/checkout` (v4→v5) and `actions/setup-python`
  (v5→v6) in CI, both newly flagged by GitHub as being force-upgraded
  off their original Node 20 runtime — a trivial, unrelated maintenance
  fix folded into this release rather than its own version bump.

5.33.0 — **Fast-follow Phase 7 remainder of 11 of
docs/fast-follow-redesign.md: frontend unit tests + CI**, the "dev-hat
gap every other phase depends on." Five phases shipped back-to-back
this session (1, 2, 3+4, 6, 10), each surfacing at least one real bug
only caught by manual live-testing — this closes the automated-
regression gap that relied on, rather than mechanized.
- New frontend test infrastructure from scratch (vitest, jsdom,
  `@testing-library/react`, `@testing-library/jest-dom` -- none existed
  before this). Reuses the existing `vite.config.ts` (Vitest reads it
  automatically) rather than a separate config file; new `npm test`
  script (`vitest run`).
- `frontend/src/hooks/useAccessBootstrapJob.test.ts` (5 tests): covers
  the real, previously-fixed bug documented in that hook's own
  comment -- `stopPolling()` used to fire before
  `fetchAccessBootstrapResult()` even ran, so a transient network blip
  fetching the result left polling permanently dead with no auto-retry,
  forcing a full bootstrap restart. Tests the happy path, the exact
  regression scenario (result-fetch failure surfaces as `error`, not
  stuck or silently retried; a subsequent Retry cleanly restarts), the
  `status: 'error'` path, a `/status` network failure, and interval
  cleanup on unmount.
- `frontend/src/utils/fuzzySearch.test.tsx` (9 tests): covers
  `useFuzzyFilter`'s real behavioral contract (not the documented
  `useMemo` dependency choice itself, which is a style tradeoff) -- a
  new `items` reference always produces fresh results, matching on a
  non-primary field (email), the empty-query "show everything
  unfiltered" case, and a new inline `keys` array literal across
  renders not breaking matching. Plus `HighlightedText` (empty/single/
  multiple-range highlighting, sorted by start index). Used by six
  components (`Select.tsx`, `ComplianceReportDetail.tsx`,
  `ResourcesTab.tsx`, `ReportRowsTable.tsx`, `AuditLogPage.tsx`,
  `UsersTab.tsx`) -- a regression here has a six-way blast radius.
- New `.github/workflows/ci.yml`: two parallel jobs (backend/frontend,
  so one failing never masks the other's signal) running on every
  push/PR -- `pytest` + a full-repo `ast.parse` sweep (not just whatever
  one PR touched) for backend; `tsc --noEmit` + `vitest run` + `vite
  build` for frontend. Deliberately uses `npx vite build` directly
  (matching `server/deploy.sh`'s own real build invocation), not `npm
  run build`'s stricter `tsc -b` chain, which has 8 pre-existing,
  unrelated type errors across 4 files (found during Phase 3's testing)
  not yet cleaned up -- fixing those is a separate, future item, not
  bundled into this phase.
- `CONTRIBUTING.md` updated to describe both test suites and CI
  accurately, replacing the now-stale "not yet comprehensive -- no
  frontend tests, no CI" line.

5.32.0 — **Fast-follow Phase 10 of 11 of docs/fast-follow-redesign.md:
surfaces evidence completeness and MFA-approval state in the UI** —
backend guarantees from Phases 2/3/6 made the data model more honest,
but none of it was visible to anyone using the dashboard. Exploration
against the real code (not the doc's original framing) found the Sync
Settings dialog already shows good running/success/error text for both
the live job and the persisted sync state — that item was already
done, confirmed and left alone rather than adding redundant UI.
- **Compliance Reports** now calls the already-existing
  `useSyncStatus(activeEnv)` hook (previously unused by this page) and
  shows a non-dismissible notice when the active environment's most
  recent sync failed: "This report's source data has a known gap — the
  last sync for {environment} failed: {error}." — shown by default, not
  opt-in, per the explicit "doesn't silently present partial data as
  complete" requirement. Scoped to the latest sync's status (not "any
  day in the report's window," which would need new backend date-range
  scanning out of scope for this frontend-surfacing phase).
- **`/api/access_control/save`'s HTTP response** now includes
  `step_up_verified`/`saved_at` (previously these were only ever
  written into the audit log entry, never returned to the caller) --
  `saved_at` reuses the audit entry's own logged timestamp rather than
  computing a second one. The post-save toast now reads "Access control
  settings saved — Approved via step-up MFA at {time}" instead of a
  generic message, making Phase 3's new transaction-binding guarantee
  legible to the admin who just relied on it.
- `tests/test_pending_admin_actions.py`'s HTTP round-trip test updated
  for the new response shape (checks the confirmation fields' presence
  without over-asserting their exact values, keeping the test focused
  on what it actually verifies: the reviewed payload won, not the
  tampered save-body).

5.31.1 — **Fixes a real bug found live-testing v5.31.0's
`pending_admin_actions` table against this machine's own local/direct
server run**: the schema's `actor_sub TEXT NOT NULL` rejected the
legitimate `actor_sub=None` case (a local/direct run with no login gate
in front at all -- `server/serve.py`'s own
`actor_sub = None if owner_key == LOCAL_OWNER_KEY_HEADER else owner_key`,
the same exemption the save route's admin check already applies) with a
`NOT NULL constraint failed` the instant `/prepare` was hit without a
real Okta session. Changed to a nullable `actor_sub TEXT` --
`consume_pending_admin_action`'s `actor_sub` comparison already handled
`None == None` correctly; only the schema's own constraint was too
strict. Live-verified end-to-end after the fix on this machine's real
local server: `/prepare` → `/save` (with a deliberately different,
"attacker" payload in the save request body, confirming it's ignored) →
replay attempt on the same `action_id` (confirmed rejected with
`already_consumed`) → `GET /api/access_control` (confirmed the reviewed
payload, not the tampered one, is what persisted). New regression test
(`test_actor_sub_none_round_trips_for_local_direct_runs`).

5.31.0 — **Fast-follow Phase 3+4 of 11 of docs/fast-follow-redesign.md:
step-up MFA is now a real server-side transaction, not a browser-held
replay window.** Real gap closed: previously, the step-up cookie
`auth_gate.py` issues after a passing Identity Engine MFA challenge only
proved "fresh MFA happened for this sub within the last 120s" -- it was
never bound to the specific `admin_group_id`/`user_group_id`/
`restrict_login` values the admin reviewed before clicking Save. The
actual settings lived unsigned in the browser's `sessionStorage` and
were POSTed fresh on return, with `/api/access_control/save` never
comparing them against anything reviewed earlier -- once issued, a
step-up cookie authorized **any** payload submitted by that sub within
its TTL, not specifically the one shown on screen.
- Researched Okta's own guidance before designing a fix: Okta's ACR
  step-up docs only cover assurance *level* (`auth_time`/`acr` claims),
  not transaction binding. Okta's dynamic-linking/Rich-Authorization-
  Request guidance (FAPI 1 Advanced, PAR, JAR, mTLS, CIBA push
  approvals) is the full-strength version of this problem -- financial-
  grade infrastructure for a dedicated authorization server and a
  separate approver device, a different product tier than an admin-
  settings form on this app. The right-sized fix matches the standard
  OAuth/OIDC `state`-parameter best practice (confirmed via Auth0's own
  guidance): never trust a client-held copy of the pending action --
  store the real payload server-side, keyed by an opaque id carried
  through the redirect.
- New `pending_admin_actions` SQLite table (migration 3,
  `audit_store.py`): `create_pending_admin_action`/
  `consume_pending_admin_action` mint/redeem a `secrets.token_urlsafe`
  `action_id`, single-use (`consumed_at` set via an atomic
  `UPDATE ... WHERE consumed_at IS NULL` + rowcount check, same dedup
  discipline as `_insert_rows`), with a specific `PendingActionError`
  reason (`not_found`/`expired`/`already_consumed`/`actor_mismatch`) for
  precise, auditable rejection. Deliberately no FK to `app_environments`
  -- `actor_sub` is an Okta subject identifier, not an environment-scoped
  row, matching `ingestion_manifests`' own precedent. A bounded cleanup
  sweep (`_cleanup_expired_pending_admin_actions`, called from
  `init_db()`) removes abandoned-and-never-consumed rows.
- `action_id` rides through `auth_gate.py`'s *existing* signed flow
  cookie (`FLOW_COOKIE`, which already carries `state`/PKCE
  `verifier`/`purpose`) and into the step-up cookie itself -- one more
  field on infrastructure this app already has, not a new mechanism.
  Surfaced to `serve.py` as `X-Auth-Action-Id` (nginx `auth_request_set`,
  mirroring the now-removed `X-Auth-Mfa-Log-Event` pattern exactly).
- New `POST /api/access_control/prepare` validates the proposed config
  (`create_secret_folders.validate_access_control_config`, extracted
  from `set_access_control_config` so both share one rule, not two
  copies) and stores it server-side before the browser ever redirects to
  Okta. `AccessControlDialog.tsx`'s `handleSaveClick` now calls
  `/prepare` first and carries only the returned `action_id` through
  `/step-up?action_id=...` -- the browser never holds the actual
  settings again. `App.tsx`'s step-up-return handler is now a no-arg
  finalize call; the `sessionStorage` round-trip (`PENDING_SAVE_KEY`) is
  deleted entirely, not left as dead code.
- `/api/access_control/save` no longer trusts its request body for the
  settings themselves -- it consumes the pending action via
  `X-Auth-Action-Id` and applies **exactly** the stored payload.
  `step_up_verified: true` in the audit entry now actually means
  something (derived from a successful consume), not hardcoded-true-by-
  construction as before.
- **Phase 4**: the synchronous Okta System Log corroboration lookup
  (`_find_stepup_mfa_log_event`, up to 4 retries / ~6s of added redirect
  latency) is removed outright -- `pending_admin_actions` is now the
  authoritative record, so blocking the step-up redirect on Okta's own
  log catching up bought nothing but optional corroborating evidence.
  The existing async Audit-Log-page Refresh button
  (`backfill_mfa_log_events`/`_lookup_mfa_log_event`/
  `INTERNAL_API_SHARED_SECRET`'s loopback endpoint) is left exactly as-is
  -- it already provides "best-effort corroboration, filled in later,"
  just without a synchronous blocking call. `_mfa_log_event_from_headers`
  and the now-dead `base64` import were removed from `server/serve.py`.
- New `tests/test_pending_admin_actions.py` (12 tests): create/consume
  round-trip, single-use enforcement, expiry, actor-mismatch rejection,
  canonical-hash stability, cleanup sweep correctness, and an HTTP-level
  test proving `/save` applies the EXACT payload prepared earlier even
  when a tampered body is sent to `/save` itself -- the actual regression
  this phase exists to prevent, plus a direct replay-rejection test.

5.30.0 — **Fast-follow Phase 6 of 11 of docs/fast-follow-redesign.md:
a hash-chained ingestion batch manifest**, giving the compliance archive
a cheap, mechanical answer to "has this been tampered with since
ingestion." A much smaller lift than Phases 1-2: no existing data to
migrate, no credential logic, no two-install collision resolution --
just a new table plus a few lines in ingestion code that already exists.
- New `ingestion_manifests` table (migration 2 in `audit_store.py`'s
  schema-migration registry): one row per `sync_okta_events()`/
  `import_from_csv()` CALL (not per internal day-chunk), recording
  `source`, `since`/`until` (sync only), `row_count`, a `batch_hash`
  (sha256 of the batch's sorted newly-inserted event uuids), and
  `prev_manifest_hash` chaining to the immediately preceding manifest
  row for the same `environment_id`.
- **Design correction made during implementation**: the initial draft
  put a `REFERENCES app_environments(environment_id) ON DELETE CASCADE`
  on this table, matching `active_environments`/`sync_schedules`'s
  pattern -- wrong category. `delete_environment()` only ever touches
  `app_environments`, never `events`/`sync_state`/`event_targets` (an
  environment *configuration* being removed must not destroy years of
  archived audit *history*). `ingestion_manifests` is evidence, same
  category as those three archive tables, none of which reference
  `app_environments` either -- an `ON DELETE CASCADE` here would have
  silently erased the integrity chain the moment someone deleted and
  re-added an environment. Caught immediately by the test suite (a real
  FK IntegrityError) before reaching live code; the FK was removed
  rather than patched around.
- Hash computed over sorted *uuids*, not row content, at ingestion time
  -- `verify_ingestion_chain(environment_id)` never needs to re-read
  `events` later to recompute anything, so it stays fast regardless of
  archive size and is unaffected by `prune_events` deleting old
  non-curated rows afterward.
- Manifests cover every ingested row regardless of `ingestion_scope`/
  `is_curated` -- restricting to curated-only would create a silent gap
  for "all"-scope installs with no real integrity benefit. A batch with
  zero new rows (nothing new found) still gets a manifest row (hash of
  an empty set) -- "nothing new happened" is itself a chained,
  verifiable fact, not a silent skip. An interrupted sync (hit
  `get_system_log`'s max_pages cap mid-run) still records a manifest
  for whatever rows were genuinely inserted before it stopped.
- `_insert_rows`'s return value extended from `(inserted, max_published)`
  to `(inserted, max_published, new_uuids)` -- its only two callers
  (`sync_okta_events`, `import_from_csv`) updated accordingly; both now
  call the new `_record_ingestion_manifest` once per invocation.
- New `create_secret_folders.verify_environment_evidence_chain(name,
  owner)` wrapper (same visibility-resolution pattern as
  `get_environment_credentials`) and a new `GET
  /api/environments/<name>/integrity` route in `server/serve.py`,
  following the same resolve-via-`list_environments_for` pattern every
  other Phase 2 route already uses. No UI wiring in this phase (tracked
  separately as Phase 10) -- a bare JSON response
  (`{"valid": bool, "manifest_count": int, "broken_at": id|None}`) is
  the full surface for now.
- New `tests/test_ingestion_manifest.py`: chain-building across multiple
  sync/CSV-import calls, the zero-new-rows case, an incomplete-chunk
  sync still recording a manifest, independent chains per
  `environment_id`, `verify_ingestion_chain` detecting a deliberately
  tampered `batch_hash` (proving the mechanism actually catches
  tampering, not just that it runs without error), and the new HTTP
  route's success/404 paths against a live `serve.py` instance.

5.29.2 — **Fixes a real data-loss bug found live deploying v5.29.1 to
the Ubuntu server**: v5.29.0's `server/deploy.sh` update dropped
`environments.json`/`banner_config.json`'s rsync exclude lines, reasoning
"the migration deletes these files anyway, so excluding is a no-op." That
reasoning only holds AFTER a successful migration -- on an install
deploying the very release that introduces the migration, `rsync -a
--delete` runs BEFORE the server process (and its one-shot
`migrate_legacy_environments_json()`) ever starts, so `--delete` removed
the real `environments.json` itself before the server got a chance to
read and import it. Confirmed live: the Ubuntu server's real 4-environment
metadata (including its genuine two-owner collision case) was deleted
this way -- recovered in full from a manual pre-deploy backup taken
outside `$APP_DIR` (so a later `--delete` couldn't remove it too), which
is the only reason no real data was permanently lost. The archive itself
(`audit_store.db`, all 193,924 real events) was never touched -- confirmed
via row counts and `PRAGMA foreign_key_check` before and after. Both
exclude lines are restored (plus their own `.* ` backup-file patterns,
and `audit_store.db.*` for its own backup convention) -- the exclude is a
harmless no-op on an already-migrated install and load-bearing on one
that isn't, so it must stay regardless of migration status.

5.29.1 — **Fixes a real crash-loop found live deploying v5.29.0 to the
Ubuntu server**: `main()` called `_try_activate_saved_environment()`
(which queries `active_environments`) BEFORE `audit_store.init_db()`
(which creates that table) -- on this machine it had already been run
manually in an earlier test, masking the bug; a genuine fresh process
start (every systemd restart) crash-looped with "no such table:
active_environments." Fixed by moving `init_db()` first. Caught before
any real data was touched -- `migrate_legacy_environments_json()` never
got to run during the crash loop, confirmed via the server's
`audit_store.db` still showing the old pre-migration schema and all
193,924 real events intact afterward.

5.29.0 — **Fast-follow Phase 2 of 11 of docs/fast-follow-redesign.md:
environment metadata (`environments.json`/`banner_config.json`) and the
compliance archive (`audit_store.py`'s `events`/`sync_state`/
`event_targets`) move into one unified, transactional SQLite store**,
now that Phase 1's real `environment_id` (UUID4) gives every environment
a stable key to re-partition the archive around. The single biggest item
in the whole fast-follow doc.
- New `schema_migrations`/`MIGRATIONS` registry in `audit_store.py`
  (`_schema_version`, `run_migrations()`) replaces the old ad hoc
  `ALTER TABLE ... except OperationalError` pattern -- every future
  schema change lands as a numbered, resumable migration function from
  here on, not another one-off patch.
- Migration 1 creates `app_environments`, `active_environments`,
  `sync_schedules`, and `banner_config` tables, and renames
  `events`/`sync_state`/`event_targets`'s `environment` column to
  `environment_id` in place (`ALTER TABLE ... RENAME COLUMN`, confirmed
  to preserve PK/FK/index relationships automatically on both installed
  SQLite versions, 3.46.1 and 3.49.1).
- `active_environments.environment_id REFERENCES app_environments
  ON DELETE CASCADE` is a real schema-level fix for the "a deleted
  environment leaves a dangling active-pointer" bug class that
  previously needed hand-written cleanup logic in `delete_environment`.
- `create_secret_folders.py`'s environment-management functions
  (`list_environments_for`, `list_all_environments`,
  `get_active_environment_name`/`set_active_environment`, `upsert_environment`,
  `_resolve_admin_target`, `set_environment_shared`, `delete_environment`,
  `get_sync_schedule`/`set_sync_schedule`, the banner config functions)
  are now SQL-backed instead of JSON-file-backed, behind unchanged public
  signatures where possible -- `_resolve_admin_target`'s signature changed
  from `(data, name, environment_id)` to `(environment_id, name=None)`
  since there's no longer an in-memory `data` dict to scan.
  `load_environments()`/`save_environments()` are deleted outright (no
  callers left).
- `access_control.json` deliberately stays a flat file, permanently --
  `server/auth_gate.py` is a separate OS process with zero `sqlite3`
  import today, by design (minimal dependency footprint on the most
  security-critical path in the app). Coupling it to the same SQLite
  file every sync/admin-write touches would mean lock contention risk at
  login grows as the app's real scaling axis grows -- the opposite of
  what "scales well" should mean for a security-critical path.
- New one-shot `migrate_legacy_environments_json()` (called from
  `audit_store.init_db()`): reads `environments.json`/`banner_config.json`
  directly, inserts their data into the new tables, re-keys the
  archive's `environment_id` column VALUES from bare display name to the
  real `environment_id` (`PRAGMA defer_foreign_keys = ON` for the
  circular `events`<->`event_targets` FK remap -- found and fixed during
  this migration's own live test against this machine's real
  `audit_store.db`), verifies row counts match before/after, and only
  deletes the JSON files once every step is verified.
- **Real two-owner-collision archive attribution, decided from real
  data, not an arbitrary pick**: when more than one `environment_id`
  shares a display name, historical archive rows attach to whichever
  `environment_id` has an actual stored keyring `key_secret` (checked by
  length only, never by value) -- confirmed on the Ubuntu server that
  the shared/no-owner copies in that exact scenario have zero
  credentials and therefore could not have produced any of the real
  archived history; attaching history to the uncredentialed copy instead
  would have exposed sensitive audit data (PAM credential reveals, admin
  privilege grants) to anyone who can merely see a shared environment.
- `server/serve.py`'s ~9 call sites that previously passed a bare
  display name into `audit_store` functions now pass the real
  `environment_id` (sync job start/run, the scheduler loop, sync-status/
  reports/resource-history routes, the secrets-access-report route, CSV
  import). Found and fixed a pre-existing (since v5.28.0) argument-count
  bug in `/sync/start`'s call to `_start_sync_job` while doing this --
  it was missing its required `env_id` positional argument entirely,
  silently shifting every argument by one position. The now-unused
  `_environment_visible_to` helper (superseded by resolving
  `environment_id` directly via `list_environments_for`) was removed.
- Live-verified end-to-end on this machine's real data (2 real
  environments, 5,336 real archived events): backed up `environments.json`
  and `audit_store.db` first, ran the migration, verified exact row-count
  match pre/post (1995 + 3341 = 5336), confirmed `PRAGMA foreign_key_check`
  returns clean, confirmed keyring credentials resolve identically under
  the same `environment_id`s as before, confirmed idempotency (a second
  `init_db()` call is a no-op), and confirmed a live running `serve.py`
  instance's `/api/environments`, `/api/reports`, `/api/reports/<key>`,
  `/api/environments/<name>/sync/status`, and `/api/banner` routes all
  return correct data against the real migrated archive.
- **Real incident during this work, caught and fixed**: a test calling
  `audit_store.init_db()` with only the `tmp_audit_store` fixture applied
  (not `tmp_environments_file`) ran the real migration against this
  machine's actual `environments.json` and deleted it. Recovered in full
  from a pytest temp directory's copy of the same run (the migration
  copies data into SQLite before deleting the JSON source, so nothing
  was actually lost) and the file was restored. `tmp_audit_store` now
  also redirects `environments.json`/`banner_config.json` to disposable
  temp paths unconditionally, closing this class of mistake for every
  future test rather than relying on remembering to combine fixtures.
- `tests/test_resolve_admin_target.py` and `tests/test_two_owner_collision.py`
  rewritten against the new SQL-backed storage (inserting rows directly
  via `app_environments`/`list_all_environments()` instead of
  hand-constructing `environments.json`'s old shape).
- `server/deploy.sh`'s rsync exclude-list drops the now-obsolete
  `environments.json`/`banner_config.json` lines (those files no longer
  exist post-migration) and gains `access_control.json`, for consistency
  with the locked decision that it stays flat long-term.

5.28.1 — **Deletes v5.28.0's one-shot environment UUID migration code,
now that both of this project's real installs (this machine + the
Ubuntu server) are confirmed migrated** -- the exact "delete it once
both installs are confirmed migrated" step that migration's own plan
called for, done immediately rather than left as a someday item. Pure
cleanup, no behavior change for an already-migrated install (which is
every real install there is).
- `load_environments()` collapsed back down to a plain loader -- the
  two-legacy-shape detection/rekey loop and its persist-immediately logic
  are gone; it now just reads the file and normalizes `active`/
  `environments` to dicts if either is missing or malformed.
- `_legacy_environment_storage_name` and `_LEGACY_STORAGE_PREFIX`
  deleted outright (not kept as dead code).
- `_migrate_environment_keyring_entries` deleted (its read-old/write-new/
  verify/delete-old sequence has no caller left).
- `keyring_get`/`keyring_delete` lost their storage-name-SHAPE fallback
  branch (the bare pre-multi-user name, `_LEGACY_STORAGE_PREFIX`-based) --
  that was Phase 1's own migration concern. Their separate, unrelated
  keyring SERVICE-PREFIX fallback (`opa-secrets-wizard`, pre-5.20.0-
  rename) stays untouched -- confirmed via live inspection on both real
  installs during v5.28.0's verification that genuine, still-orphaned
  credentials exist under that oldest prefix+bare-name combination, so
  removing that fallback now would have been a real regression, not
  cleanup.
- `tests/test_environment_id_migration.py` deleted -- it tested the
  removed migration code directly; the stable-contract behavior it
  partially overlapped with (the two-owner collision scenario) is still
  covered by `tests/test_two_owner_collision.py`, unaffected by this
  change.
- Live-verified after the cleanup: real `environments.json` (already
  migrated to v5.28.0's UUID shape) still loads correctly with the exact
  same ids, both environments' credentials still resolve, and a live
  `GET /api/environments` call against a real running `serve.py`
  instance returns identical output to before the cleanup.

5.28.0 — **Fast-follow Phase 3 of 11 of docs/fast-follow-redesign.md
(local-only, not pushed): every saved environment now has a real,
stable `environment_id` (UUID4) as its primary key, replacing the
`"{owner}::{name}"` storage_name string.** `storage_name` carried the
real Okta `sub` directly into URLs, browser history, and support
screenshots; a UUID carries no information about owner or display name.
One-shot migration (not a permanent compatibility shim, since this
project's install base is exactly two real instances, both directly
controlled) -- `load_environments()` detects any pre-UUID record on
load, mints a fresh id, migrates its keyring credentials (read-old ->
write-new -> verify -> delete-old), and persists immediately so a random
id is never minted twice for the same environment.
- **Engine (`create_secret_folders.py`):** `environment_storage_name` is
  retired (renamed to migration-only `_legacy_environment_storage_name`).
  New `_find_own_environment(data, owner, name)` helper replaces 5
  functions that used to recompute a storage key live from `(owner,
  name)` -- `set_environment_shared`/`delete_environment`'s non-admin
  branches, `set_preserve_logs_locally`, `get_sync_schedule`,
  `set_sync_schedule` -- with a direct lookup against the stored `name`
  field instead. `upsert_environment` now mints a real UUID4 on create
  and returns `(name, environment_id)`. `list_environments_for` now
  carries each record's real id forward (`meta["environment_id"]`)
  instead of callers having to re-derive it.
- **Server (`server/serve.py`):** `_public_entry` no longer MANUFACTURES
  the id by calling `environment_storage_name` -- every caller already
  has the real id in hand and passes it in directly. Session state
  (`_sessions`) now carries `env_id` alongside `env_name`, resolved ONCE
  at `activate_environment` time -- the 7 call sites that used to
  recompute a storage key purely to key `_access_jobs`/`_sync_jobs`
  (sync status/start routes, Access Explorer bootstrap status/result/
  start, resource_access, the background scheduler loop) all read it
  from the session/iteration instead.
- **Tests:** new `tests/test_environment_id_migration.py` covers both
  legacy shapes migrating correctly, idempotency (a second
  `load_environments()` call must NOT mint a new id), and the keyring
  credential round-trip. `tests/test_two_owner_collision.py` and
  `tests/test_resolve_admin_target.py` updated to read real ids back
  from the system (`upsert_environment`'s own return value) rather than
  precomputing them via the now-retired function.
- **Live-verified end to end** against this machine's real
  `environments.json` (2 real environments, `dev`/a real tenant): backed up
  first, ran the real migration, confirmed both environments' real
  keyring credentials (`key_secret`/`okta_api_token`) resolved correctly
  under their new UUID service names, confirmed idempotency (a second
  load produced the exact same ids), and confirmed via a live
  `GET /api/environments` call that both environments activate and
  display correctly with their new `id` field. The Ubuntu server's
  `environments.json`/keyring secrets have NOT yet been migrated --
  that's the next, separately verified step.
- **Explicitly out of scope** (per locked-in plan): Phase 2 (SQLite
  migration for environment metadata and the compliance archive) is a
  separate future task; `audit_store.py`'s bare-display-name
  partitioning is untouched.

5.27.1 — **Two real bugs found while verifying v5.27.0's deployment-mode
work live on the hosted server: audit logs captured nginx's own loopback
IP instead of the real client, and `deploy.sh` silently reverted a
correctly-configured `NGINX_PROXY_SECRET` back to its placeholder on
every deploy.**
- **Fix: audit log client IP.** `server/serve.py`'s `_log_audit_event`
  and the manual sync-start route both read `self.client_address[0]`
  directly — when reverse-proxied behind nginx (this app's hosted-
  deployment mode), that is always nginx's own loopback address
  (`127.0.0.1`), never the real browser/user, since nginx terminates the
  real TCP connection and opens a new one to this process. nginx already
  sets `X-Real-IP` from `$remote_addr` on every proxied request (see
  `nginx-opa-secrets-wizard.conf`) — it was just never read. New shared
  `Handler._request_client_ip()` reads that header, but ONLY when
  `_request_is_from_nginx` confirms the request actually transited
  nginx's proxy (same trust boundary already gating `X-Auth-Is-Admin`/
  `X-Auth-Sub` — `X-Real-IP` is exactly as spoofable by a direct loopback
  request as those are); standalone/local-only mode (no nginx in front at
  all) is unaffected, since the raw socket peer IS the real client there.
- **Fix: `deploy.sh` no longer reverts `NGINX_PROXY_SECRET`.** The
  checked-in nginx template (`server/nginx-opa-secrets-wizard.conf`) can
  never contain a real secret value — it's a public repo file, so it ships
  with a literal placeholder. Every prior deploy that detected "drift"
  against this template and applied it over the live config was
  therefore reverting a correctly-configured secret back to that
  placeholder, requiring a manual reapply after every single deploy.
  Fixed by having `deploy.sh` read whatever secret is currently live and
  bake it into the freshly-rsynced local copy of the template BEFORE the
  existing drift-diff/apply logic runs — if nothing else in the config
  changed, the diff now comes back clean and nothing gets overwritten at
  all; if something else did change, the copy that gets applied already
  carries the real secret forward. Needed no new sudoers grant — both
  files involved are already readable/writable by the deploying user
  without `sudo`.
- Both bugs were found live, immediately after v5.27.0's `DEPLOYMENT_MODE`
  rollout to the hosted server surfaced them in practice — not found via
  code review alone.

5.27.0 — **First automated test suite (pytest, backend), plus an explicit
`DEPLOYMENT_MODE=local|hosted` startup guard.** First two items from the
fast-follow architecture plan's own suggested sequencing — regression
protection and deployment-safety hardening, both deliberately shipped
before any bigger migration work (environment UUIDs, SQLite) begins.
- **New: `DEPLOYMENT_MODE` environment variable** (`server/serve.py`,
  optional, defaults to `local`). `NGINX_PROXY_SECRET` being optional was
  the right call for not breaking standalone usage, but it meant the SAME
  binary, with ONE missing environment variable, could silently run in a
  dramatically weaker trust mode with no error, no startup warning,
  nothing — an easy misconfiguration to make exactly once, on exactly the
  deploy that matters, and never notice. In `hosted` mode, `serve.py` now
  refuses to start at all unless `NGINX_PROXY_SECRET` is also set — fails
  loudly at boot, matching this project's existing `_require_env` pattern
  in `server/auth_gate.py`, instead of failing silently at the first
  spoofed request. An unrecognized value (anything other than `local`/
  `hosted`) also fails fast rather than silently falling back to `local`.
  `local` (the default) is byte-for-byte unchanged behavior for every
  existing standalone/CLI run. See `docs/hosting.md` for setup.
- **New: first pytest suite in this repo** (`tests/`, `conftest.py`,
  `pyproject.toml`, `requirements-dev.txt`). Covers the functions with the
  most direct history of silent breakage this quarter:
  `_resolve_admin_target`/`environment_storage_name` (admin same-name
  disambiguation), `_is_admin_from_headers`/`_request_is_from_nginx` (the
  P0 header-spoofing fix — a regression test that fails loudly if anyone
  ever reverts it), `sync_okta_events`'s incomplete-chunk watermark
  behavior, `_atomic_write_json`'s crash-mid-write safety, and the new
  `DEPLOYMENT_MODE` guard above. Also adds a two-owner collision
  integration test (`test_two_owner_collision.py`) — two environments
  both named `"dev"` under different owners, exercised through the real
  admin HTTP routes — the single test that would have caught the
  cross-tenant F1/F2/F3 bugs (fixed by hand, external review, 2026-09-30)
  automatically instead of needing a human review to surface them.
  Written against today's `environment_storage_name`/`storage_name`
  scheme deliberately, asserting against the stable public contract
  (explicit `environment_id`, `_environment_visible_to`, the HTTP routes'
  `id` round-trip) rather than `environments.json`'s on-disk shape — so it
  keeps passing unchanged once a future UUID/SQLite migration lands.
  `CONTRIBUTING.md`'s "no automated test suite" note updated to match.

5.26.0 — **README/About wording fix (overselling what the Compliance
Reports Dashboard produces), plus two new live-verified resource kinds:
enrolled OPA Clients and Okta-managed Devices, now visible in Access
Explorer's Resources tab and reflected in two new compliance reports.**
- **Wording:** the README, About dialog, and header subtitle previously
  implied this tool generates a finished SOC 2/SOX/ISO 27001 report. It
  generates the underlying audit *evidence* those frameworks ask for —
  closer to "gets a PAM admin most of the way to what their auditor
  needs," not a certified report in itself. Reworded in all three places;
  the "About" dialog's description is now framework-agnostic ("SOC 2,
  SOX, ISO 27001, and similar frameworks") rather than naming exactly
  three as if they were the only ones supported.
- **New: Enrolled Clients.** `OpaClient.list_clients` (confirmed live
  against the real `opa-minimal.yaml` OpenAPI spec AND a real tenant, 10
  real clients returned) surfaces every end-user OPA client (laptop/
  workstation running the desktop app or `sft`) enrolled for the team —
  distinct from a managed server/gateway resource; this is what a HUMAN
  enrolls to make SSH/RDP connections at all. New compliance report
  "Client Enrollment" (CC6) backed by the real `pam.client.enroll`
  eventType.
- **New: Okta-Managed Devices.** `OktaClient.list_devices` (confirmed
  live, `GET /api/v1/devices`) surfaces Okta's own org-wide device
  inventory — genuinely separate from an OPA Client (a person can have
  one without the other; confirmed by comparing both tenant's real lists,
  which only partially overlap). Each device additionally carries its
  real `authenticator_enrollments` (confirmed live after the org enabled
  the underlying Okta feature mid-session; empty, not an error, on orgs
  without it — same for `GET .../os-accounts`, also now feature-gated on
  rather than always 401ing). New compliance report "Device Management"
  (CC6) backed by three live-confirmed eventTypes
  (`device.enrollment.create`, `device.lifecycle.activate`,
  `device.user.add`) — deliberately NOT also claiming
  suspend/unsuspend/deactivate/delete, which Okta's own device-lifecycle
  docs describe but which never fired in this tenant's real activity
  within the probe window; add them once a real example exists, per this
  project's standing "never guess an eventType" rule.
- **MFA Enforcement report enrichment:** `user.authentication.auth_via_mfa`
  events previously had an always-blank `resource_type_detail` column
  (this eventType's `debugContext.debugData` has no `resourceType` field
  at all) — now surfaces the real authenticator/factor used instead
  (confirmed live across a 50-event sample: `SIGNED_NONCE`/`signed_nonce`
  → "Okta Verify (FastPass)", `OKTA_VERIFY_PUSH` → "Okta Verify (Push)",
  `PASSWORD_AS_FACTOR` → "Password"), the real information an auditor
  asking "which factor types are actually in use" needs.
- Report count references in the README/features doc bumped 14 → 16 to
  match (two new reports this release).

5.25.1 — **Fixed a real `systemctl restart` crash-loop, and a UI color
nit from 5.25.0.** `server/serve.py` now retries binding its port a few
times with a short backoff before giving up — on the hosted Linux
server, `systemctl restart` can start the new process before the OS has
actually released the old one's socket, which surfaced as a real,
reproducible crash-loop (confirmed via repeated clean restarts, no
concurrent interference) that only ever recovered via systemd's own
`RestartSec=3`. Also: `deploy.failed` entries in the Audit Log now use
the existing red/`text-loss` error color (same as every other failure
state in this app) instead of the same neutral accent color as a
successful deploy — a mismatch caught immediately after 5.25.0 shipped.

5.25.0 — **New: deploys now show up in the Audit Log.** `server/deploy.sh`
logs `deploy.started`/`deploy.completed`/`deploy.failed` entries directly
to the same audit trail every other write action already uses — visually
distinct (accent-colored, left-bordered) in the Audit Log page, since a
deploy has no logged-in human actor behind it and reads differently from
every other entry around it. Previously a deploy was only ever visible in
`deploy.sh`'s own terminal output, invisible to anyone looking at the
dashboard's own audit history.

5.24.4 — **Fixed a stale `gnome-keyring-daemon` process pile-up on the
hosted server.** `server/start-headless.sh` calls `gnome-keyring-daemon
--unlock --login` on every service start/restart, but `--login` is
specifically a PAM-style, one-time-at-login invocation that deliberately
never fully initializes (per `gnome-keyring-daemon(1)`) — nothing ever
tore down the previous invocation first, so repeated restarts (e.g.
back-to-back `deploy.sh` runs) accumulated multiple competing daemon
processes with none reaped, one observed still running from over a week
earlier. (A separate crash-loop pattern observed during this session's
deploys turned out to have a different root cause — a TCP port-rebind
race on `systemctl restart`, not this — but the daemon pile-up was a
real, independently-confirmed leak worth fixing regardless.) Fixed by
killing any stray `gnome-keyring-daemon` for this user before starting a
fresh one — safe on this box specifically because
it has no desktop/login session at all, so this script is the only thing
that ever starts one here.

5.24.3 — **Fixed `deploy.sh` running one version behind its own fixes.**
The self-modification fix added in 5.24.1 (re-exec from a frozen copy
before `rsync` can overwrite this file mid-run) protected the clone/sync
steps, but froze that copy BEFORE `rsync` pulled the newest code — so
every deploy's restart/nginx-apply logic actually ran the PREVIOUS
version's code, one version behind what had just been pulled. Confirmed
live: a run that correctly rsynced 5.24.2's nginx fix to disk still
printed 5.24.1's old warning text for the rest of that same run. Fixed
by re-executing a second time, right after `rsync`, so the steps that
follow run from the version just deployed, not the one before it. See
this version's changelog entry below.

5.24.2 — **Fixed `deploy.sh`'s nginx config backup path.** Found during
the first real deploy after widening the server's sudoers rule per
5.24.0/5.24.1's own instructions: the backup-before-apply step wrote to a
path inside a freshly-`mktemp -d`'d temp dir, which is different on
every single run — a sudoers rule naming one fixed `cp` argument list can
never match a path that changes every time, so the backup (and therefore
the apply) step was silently denied even with an otherwise-correct,
intentionally-widened rule. Fixed by backing up to a fixed path next to
the live config instead, so the sudoers rule in the README's "Hosting on
a server" setup can actually name it. If you already widened your
sudoers rule per the previous version's instructions, re-check it
against the (now 3-line, not 1-line) `cp` rule in that same section —
see this version's changelog entry below for exactly what changed.

5.24.1 — **Fixed a self-modification bug in `server/deploy.sh`** found
during the very first real deploy of 5.24.0: that script's own rsync
step overwrites itself on disk while still running, which (for the first
time, now that this script does more after that step than just print a
warning) made it silently keep executing its OLD in-memory tail instead
of the newly-deployed one — meaning the previous version's `opa-auth-gate`
restart and nginx-apply logic never actually ran, even though the app
itself deployed correctly. See that version's changelog entry below for
the fix (and 5.24.0's entry, right after it, for the security remediation
pass that exposed this).

### Changelog
- **5.25.1**:
  - **Fixed a real `systemctl restart` crash-loop.** On the hosted Linux
    server, a restart could start the new `serve.py` process before the
    OS released the previous one's socket on the same port — confirmed
    live via several clean (no concurrent manual interference) restarts
    failing 2-3 times each before settling, relying entirely on
    systemd's `RestartSec=3` to eventually succeed. `main()` now retries
    the bind itself (5 attempts, 1s apart) before falling back to the
    same clear "could not bind" error — `StrictBindHTTPServer`'s
    deliberate `allow_reuse_address=False` (what makes a genuine
    double-bind mistake fail loudly) is unchanged.
  - **Fixed `deploy.failed` using the wrong color.** 5.25.0's new Audit
    Log entries for a deploy used the same neutral accent color for
    started/completed/failed alike — a failed deploy now uses this
    app's existing red/`text-loss` error convention instead.
- **5.25.0**:
  - **New: deploys now show up in the Audit Log.** `server/deploy.sh`
    logs `deploy.started`/`deploy.completed`/`deploy.failed` via the same
    `log_audit_event` call every other write action already uses — no
    new audit mechanism, just a new caller. The Audit Log page renders
    these with an accent-colored left border and action text, and
    "deploy.sh (server)" in place of an actor, since these have no
    logged-in human behind them and would otherwise be confusingly
    indistinguishable from a real local/CLI action.
- **5.24.4**:
  - **Fixed `gnome-keyring-daemon` processes piling up across restarts
    on the hosted server.** `server/start-headless.sh` ran `--unlock
    --login` on every start/restart, but `--login` is a one-time
    PAM-style invocation that never fully initializes and has no
    corresponding teardown — confirmed live, a daemon from over a week
    prior was still running untouched, with more added on every
    subsequent restart. Now kills any stray daemon for this user first;
    safe since this box has no desktop session, so this script is the
    only thing that ever starts one.
- **5.24.3**:
  - **Fixed `deploy.sh` always running one version behind its own
    fixes.** 5.24.1's self-modification fix re-exec'd from a frozen copy
    taken BEFORE `rsync` pulled the newest code, so the restart/
    nginx-apply logic that followed always ran the version that was live
    before this deploy started, never the one it just pulled — confirmed
    live: a run that correctly rsynced 5.24.2's fix to disk still printed
    5.24.1's old (pre-fix) warning text for its own nginx step. Added a
    second re-exec, right after `rsync` and the executable-bit restore,
    so the rest of each run actually executes the version just deployed.
- **5.24.2**:
  - **Fixed `deploy.sh`'s nginx config backup landing in a path that
    changes every run.** The pre-apply backup of the live nginx config
    was written inside that run's own `mktemp -d` temp dir — a different
    path every single invocation, which a fixed-argument-list sudoers
    `cp` rule can never match twice. Moved the backup to a fixed path
    (`<live config>.deploy-backup`) next to the live file instead. The
    sudoers rule in "Hosting on a server" (step 7) is now 3 `cp` lines
    (backup, apply, rollback-on-failure), not 1 — re-check your rule
    against the updated version there if you set this up under 5.24.0/
    5.24.1's instructions.
- **5.24.1**:
  - **Fixed `server/deploy.sh` silently skipping its own newest logic.**
    Confirmed live: the rsync step overwrites this script's own file on
    disk while bash is still executing it, so anything added to the tail
    of a deploy (here, 5.24.0's `opa-auth-gate` restart + nginx apply)
    could silently never run — the process kept executing the OLD
    in-memory copy for the rest of that run. Fixed by having the script
    re-execute itself from a frozen temp copy before touching anything
    else, so the running process is never reading from the path rsync is
    about to overwrite.
- **5.24.0**:
  - **Critical: closed the nginx header-spoofing trust gap.** New
    required `NGINX_PROXY_SECRET` env var + matching nginx
    `X-Nginx-Proxy-Secret` header on every request proxied to
    `server/serve.py` — without it, that process trusted
    `X-Auth-Is-Admin`/`X-Auth-Sub` from any request reaching its loopback
    port directly, regardless of whether it actually went through
    nginx's login/step-up-MFA flow. See "Hosting on a server" for setup.
  - **Critical: fixed 3 cross-tenant data leaks.** Access Explorer job
    state, compliance-sync job state, and compliance report/history
    queries were all previously scoped by bare environment display name
    only — two different logged-in users with same-named environments
    (e.g. both named `dev`) could see or interfere with each other's
    results. Every one of these now uses the environment's existing
    owner-qualified stable ID (already computed everywhere internally,
    now also returned to the frontend and threaded through every
    mutation/lookup) instead of a bare name.
  - **Critical: config writes are now atomic.** `environments.json`,
    `banner_config.json`, `access_control.json`, and the encrypted System
    Log cache were all written via a plain truncating `open(path, "w")`
    — a crash or a login landing exactly mid-write could leave a
    corrupted file, and `auth_gate.py` previously treated a corrupted
    (but present) `access_control.json` as "no restrictions configured,"
    silently disabling the login-restriction gate. Writes now go through
    a tempfile + fsync + atomic rename, and a parse failure on an
    existing file now serves the last-known-good config from memory
    instead of falling back to unrestricted.
  - **High: admin environment edit/share/delete could silently target
    the wrong owner.** Previously resolved by scanning every owner for
    the first same-named match; now resolves directly by the stable ID
    above (an O(1) lookup) whenever the frontend provides one.
  - **High: `POST /api/banner` had no admin check at all** — any
    authenticated user could publish/edit the org-wide announcement
    banner. Added the same admin check its sibling (Access Control) already
    had; the sidebar's banner-settings pill is now also hidden from
    non-admins to match.
  - **High: CSV import (`sync/import_csv`) took a server filesystem path
    straight from the request body**, confined only by an `os.path.isfile`
    check — no path confinement at all. Now resolves through the same
    basename-only, project-root-confined helper the dashboard's other CSV
    picker already used; the "Import from a CSV export" first-run choice
    in Sync Settings now picks from that same project-folder file list
    instead of typing a free-text path. Also found and fixed: this route
    had **no ownership check at all** (unlike its sibling, sync status) —
    any authenticated user could inject rows into another owner's
    compliance archive just by guessing their environment's name.
  - **High: `server/deploy.sh` only ever restarted the main app
    service** — a change to `auth_gate.py` or to the nginx config could
    sit deployed-but-not-live until a separate, easy-to-forget manual
    step. It now also restarts `opa-auth-gate` and applies + validates
    (`nginx -t`) + reloads the nginx config (with an automatic rollback
    if validation fails), given a one-time, narrowly-scoped sudoers
    grant — see the new step-by-step setup in "Hosting on a server."
    Deploying without that grant still fully deploys the app; it just
    prints exactly which step was skipped and the manual command to run.
  - **Fixed a real SQLite connection leak.** `audit_store.py` kept one
    open connection per OS thread ID forever, with the dashboard's
    threaded HTTP server spawning a new thread per request — unbounded
    memory/file-descriptor growth on a long-running server. Now reuses
    exactly one connection per thread via `threading.local()`.
  - **Fixed log pruning only ever fully deleting, never partially
    pruning.** Retention-by-size pruning checked the on-disk file size to
    decide when to stop, but that size only shrinks after a `VACUUM` —
    which was running every loop iteration (a full database rewrite each
    time, badly slow) and, worse, meant the loop's own stopping condition
    could never actually trigger mid-run. Now checks live (non-freed)
    data size via `PRAGMA page_count`/`freelist_count` instead, and
    `VACUUM` runs at most once, after pruning finishes.
  - **Fixed a sync watermark bug that could silently and permanently lose
    events.** If a single day's System Log volume exceeded what one sync
    chunk could page through, the chunk's results were used (and the
    watermark advanced) exactly as if that day were fully synced —
    Okta's System Log has no way to re-fetch an aged-out window later,
    so anything past the page cap was gone for good. An incomplete chunk
    now stops the sync immediately, leaves the watermark at the end of
    the previous (complete) day, and records the failure so the next run
    retries that exact day instead of skipping past the gap.
  - **Fixed a frontend polling deadlock** in the Access Explorer
    bootstrap job: polling could stop before the final result had
    actually been fetched, in which case the UI never left its "loading"
    state. Several `useMemo`-wrapped array derivations (Resources tab,
    Compliance Report detail, Users tab's user picker) also now have
    stable array references across re-renders, fixing an issue where
    their fuzzy-search index was being needlessly rebuilt on every
    keystroke on a large tenant.
  - **Fixed CSV/formula injection in exported CSVs.** A cell value
    starting with `=`, `+`, `-`, `@`, a tab, or a carriage return is
    interpreted as an executable formula by Excel/Sheets/LibreOffice when
    the exported file is opened — any exported field that ultimately
    traces back to Okta System Log data (actor/resource display names)
    could carry such a value. These are now prefixed with a leading
    apostrophe before export, the standard neutralization.
  - **Fixed several minor correctness bugs found during this pass:** a
    malformed or negative `Content-Length` header could crash a request
    handler (or, for a negative value, hang the handling thread entirely)
    instead of returning a clean 400; several `/api/environments/{name}/...`
    routes never URL-decoded the name segment, breaking on environments
    with spaces or special characters in their name; admin deletion of an
    environment now also clears the environment's real owner's active
    pointer, not just the deleting admin's own, if it pointed at the
    deleted environment.
- **5.23.2**:
  - **New: scheduled sync audit trail.** `sync.scheduled_start` /
    `_completed` / `_failed` / `_skipped` entries now exist — previously
    only a manual "Sync now" click was logged at all; a scheduled run had
    zero audit trail regardless of outcome. A catch-up run (the server
    was down past the scheduled time) gets an explicit `minutes_late`
    field once it's more than one poll cycle late, distinguishing "the
    scheduler correctly caught up" from "the scheduler is broken." An
    unexpected exception in the scheduler loop itself is now also logged
    as `sync.scheduler_error`, not just printed to a log that's easy to
    miss.
  - **New: local-time equivalent on the sync schedule's Run Time field.**
    The field was already labeled "(UTC)," but that was easy to miss on a
    native time picker — confirmed live when a 2:00 PM UTC schedule was
    entered assuming local time. Now shows e.g. "= 7:00 AM in your local
    time (America/Los_Angeles)" directly under the input, updating live
    as you type.
  - **Fixed: step-up MFA corroboration could miss a real, existing Okta
    event.** Confirmed live: a single immediate System Log query right at
    step-up completion missed an event that Okta had published only ~2
    seconds earlier — the event existed, but Okta's own indexing hadn't
    caught up yet. Now retries a few times with a short delay before
    giving up (still fails open — a miss never blocks the save).
  - **New: Audit Log's Refresh also backfills missing MFA corroboration.**
    Clicking Refresh now also re-queries Okta for any older
    `access_control.update` entry whose `okta_mfa_log_event` is still
    `null`, closing the gap for entries that missed corroboration at save
    time. Requires the new optional `INTERNAL_API_SHARED_SECRET` env var
    (see "Register an OIDC application," step 4) — safely a no-op without
    it. A toast reports how many entries were found and backfilled, if
    any.
- **5.23.1**:
  - **Fixed: Audit Log's Refresh button failed silently.** `useQuery`'s
    `isError`/`error` were never checked, so a failed fetch (expired
    session, transient network error) just left the last-successful data
    on screen with zero indication anything went wrong. Now shows both a
    toast and a persistent inline error card (matching the pattern
    `SecretsAccessDashboard` already uses), with a note that what's shown
    may be stale.
  - **New: Okta System Log corroboration on step-up MFA audit entries.**
    `access_control.update` entries now carry an `okta_mfa_log_event`
    field — Okta's own `user.authentication.auth_via_mfa` System Log
    record for that exact challenge (published time, outcome, display
    message), looked up by `auth_gate.py` at the moment step-up completes
    and carried through to the audit write via a new `X-Auth-Mfa-Log-
    Event` header. Correlated by actor + tight timing proximity, since
    Okta's own step-up sequence has no shared transaction/request ID to
    join on (confirmed live against a real tenant — see
    `api_event_type_reference.md`). A `null` value means Okta hadn't
    indexed the event yet (or the lookup failed transiently) — it does
    NOT mean the MFA challenge didn't happen; the save was already gated
    by a verified step-up cookie before this lookup ever runs, so a miss
    here never blocks or invalidates a save.
- **5.23.0**:
  - **New: User Group + "Restrict login to these groups."** Previously,
    `OKTA_ADMIN_GROUP_ID` only gated admin *rights* — any authenticated
    Okta user in the org could log in and get non-admin access, with no
    way to restrict that. A new User Group ID, combined with a
    restrict-login toggle (off by default, so a fresh deployment never
    locks anyone out), lets an admin require membership in either group
    just to log in at all. See "Admin access" for the full setup.
  - **New: Access Control panel (sidebar, admin-only)** — both group IDs,
    and the restrict-login toggle, are now editable from the dashboard
    itself instead of only via `/etc/opa-compliance-wizard.env` +
    `systemctl restart opa-auth-gate` (no restart needed at all now — a
    saved change is read fresh on the very next login).
    `OKTA_ADMIN_GROUP_ID` becomes a first-boot bootstrap default only.
  - **New: step-up MFA required to save Access Control changes.**
    Clicking Save redirects through Okta again (Identity Engine's
    `max_age=0` + `acr_values=urn:okta:loa:2fa:any`) to prove a fresh
    second factor was just completed, before the save is accepted — a
    genuinely new interaction pattern for this app (previously every
    "dangerous action" was a plain inline confirm, never a re-auth step).
    Depends on the OIDC app's own Authentication Policy actually
    permitting/requiring MFA; see "Admin access" for the caveat. Every
    save is logged with a `step_up_verified: true` marker alongside the
    usual `admin_override` convention.
- **5.22.1**:
  - **Fixed: Compliance Reports card grid broke below tablet width.**
    `grid-cols-2` was unconditional, so each card had too little room for
    its icon+description+count row — the event count overlapped the
    description on a phone-width viewport. Now stacks to one column below
    `md`, matching every other multi-column layout from the 5.22.0 mobile
    pass. Checked every other grid in the app (`KeyValueGrid`, the Sync
    Settings run-time/retention/max-size row) — both hold up fine at
    390px as-is, no change needed there.
  - **Fixed: sidebar showed both the icon rail and the labeled panel at
    once on desktop**, widening it instead of collapsing — a real
    regression from 5.22.0's mobile pass. Replaced with one column that
    toggles between an icon-only rail and the full labeled panel via a
    new collapse/expand button; the choice persists across reloads
    (desktop-only — the mobile drawer is unaffected and always shows the
    full labeled panel when open).
- **5.22.0**:
  - **New: Relationships tab (Access Explorer).** Browse every
    relationship → its assignments → the policies that use them, in one
    dedicated drill-down (previously this data was only visible indirectly,
    folded into ordinary policy rules with no way to inspect the
    relationship/assignment config itself). Shows each assignment's real
    principal(s) and resolved resource(s) by name, not raw IDs.
  - **New: "via {relationship} → {assignment}" annotation on relationship-
    derived grants**, wherever they render — Projects, Resource Groups,
    Policies, Users, and Groups tabs all pick this up automatically
    through the shared `PolicyRuleCard`, with zero per-tab changes needed.
  - **Mobile-friendlier UI.** Sidebar collapses to a hamburger-triggered
    overlay drawer below tablet width (unchanged above it); every dialog
    (Environments, Sync settings, Assign Access, Banner, About, delete
    confirmations) now caps to the viewport width instead of overflowing;
    two-column tabs (Policies, Relationships) stack vertically on narrow
    screens; the footer wraps instead of clipping. Not a full redesign —
    dense tables still scroll horizontally, as before.
  - **Fixed: footer's "Sync now" showed only a spinner**, no indication of
    how far along a sync actually was. Now shows the same real (date-
    window-derived, not animated) progress bar the Sync Settings dialog
    already had — extracted into a shared helper so both stay in sync.
- **5.21.0**:
  - **Split into its own standalone repo.** No longer nested inside the
    `ItsGambit/Okta` monorepo — now `github.com/ItsGambit/opa-compliance-wizard`,
    full history preserved. `server/deploy.sh` now clones from the repo
    root instead of a monorepo subdirectory. (Left the footer's
    README/Changelog links pointing at the old monorepo path when this
    happened — fixed in this same release, see below.)
  - **New: tenant-wide resource inventory (Access Explorer → Resources).**
    Every resource kind OPA manages, live-verified against a real tenant:
    Windows/Linux/Gateway servers, Okta and SaaS service accounts, Active
    Directory accounts, database accounts, workload roles/connections,
    gateways, and the database/SaaS-app/AD "connections" (integration
    configs) each account family is discovered through — 13 kinds total,
    several via undocumented API paths found live rather than in any
    published spec.
  - **New: per-resource compliance-report history.** Click any resource in
    the Resources tab to see its full compliance-report history — every
    report row where that resource was involved, not just one report at a
    time. Backed by new indexed `resource_id`/`resource_alternate_id` and
    a normalized `event_targets` table on the compliance archive (so "was
    this resource ANY target on this event" is a fast indexed lookup, not
    a full-table scan), plus an exact-display-name fallback match for
    database accounts and individual Active Directory accounts, which
    (confirmed live) have no discoverable log-side id at all — Okta's
    System Log references a different, internal id for those two kinds
    with no API lookup back to the account object.
  - **New: relationship-based policy grants resolve correctly.** A small
    number of real security policies specify their principal and resource
    target through OPA's newer "relationships/assignments" feature instead
    of the ordinary principals/resource-selector fields — previously
    invisible to every tab (a policy like this showed no real
    principal or resource at all). Now resolved into the exact same shape
    every other policy already renders, including the case where one
    relationship is shared across multiple assignments with different
    principals and different granted resources.
  - **New: Active Directory discovery-rules panel.** Click an Active
    Directory Connection in the Resources tab to see exactly which
    discovery rules and matching criteria caused a given AD account to be
    found and matched to an Okta identity in the first place (e.g. "matches
    by username, partial match: starts with 'adm'") — previously no way to
    answer "why does this AD account exist as a managed resource at all."
  - **New: fuzzy, typo-tolerant search everywhere.** Every dropdown picker
    and every report/resource filter now does typo-tolerant matching with
    highlighted match text showing why a result matched, instead of plain
    exact-substring filtering.
  - **New: one global "Sync now," not a Refresh button per screen.**
    Every report and resource-history view reads the same shared
    compliance archive, so pulling fresh data from live Okta is now one
    action (in the footer, next to a new "Last Okta import" timestamp)
    that updates every open view at once — replacing several previous
    per-view Refresh buttons that, on inspection, only ever re-queried the
    already-archived data and never actually talked to Okta.
  - **New: Audit Log is a full page, not a pop-up**, with real per-field
    rendering (was a raw JSON dump) and the same fuzzy search as everywhere
    else. Also now captures client IP and user agent on every logged
    action (Okta's own System Log always has; this log never did) — older
    entries predate this and show as "—", not backfilled.
  - **Fixed: gateway servers misclassified as Linux servers.** Every
    OPA-managed server carries `"broker"` in its services list (the
    always-present connectivity agent), which an earlier version of the
    gateway-detection logic wrongly treated as gateway-specific — every
    real Linux server was showing up as a gateway instead. Now matched by
    hostname against the real Gateway resource list instead.
  - **Fixed: Okta/SaaS service accounts showed a raw ID instead of a
    name.** The resource list read a field that doesn't exist on the real
    account object; now reads the real name/username fields.
  - **Fixed: broken README/Changelog links in the footer** after the
    standalone-repo split above left them pointing at the old monorepo
    path.
  - Nav restructure: Compliance Reports is now the default landing tab
    (was Folder Builder); Secrets Access Dashboard moved under Compliance
    Reports as a sub-item instead of its own top-level tab; Folder Builder
    moved to last.
- **5.20.0**:
  - **Renamed the project** from "OPA Secrets Wizard" to **"OPA
    Compliance Wizard"** throughout (page title, sidebar, About dialog,
    footer, launcher filenames, CLI/server startup messages) — the
    compliance reporting feature set (5.19.0) is now this tool's
    primary purpose, not an add-on to a secrets-folder manager.
    Internal implementation details that would be riskier to rename —
    the OS keychain credential-storage prefix, the live server's
    systemd service names — were deliberately left unchanged for this
    release to avoid a credential-migration/downtime risk; see the
    project's own internal notes if you're tracking that follow-up.
  - **New: Okta-group-based admin roles.** Members of a designated Okta
    group (`OKTA_ADMIN_GROUP_ID`, see "Admin access" in
    [Hosting on a server](docs/hosting.md#hosting-on-a-server-optional)) can see and
    manage every environment on a hosted, multi-user deployment, not
    just their own or explicitly shared ones — checked once at login
    via a direct Okta API call, carried through the session the same
    way identity already was, and forwarded to the app via a new
    `X-Auth-Is-Admin` header (same pattern as the existing
    `X-Auth-Sub`/`X-Auth-User` headers). Every admin override action is
    logged with an `admin_override: true` marker.
  - **New: admin-only Audit Log viewer.** The `audit_log.jsonl` write
    path and its `GET /api/audit_log` read endpoint already existed
    (every mutating action has always been logged) but had no UI until
    now — a new sidebar panel, visible only to admins, lists every
    entry most-recent-first with load-more pagination.
  - **New: Shared / Private indicator on every environment.** Found
    while debugging a sync that looked "stuck" — the real cause was an
    Okta API token added to the wrong owner-scoped copy of an
    environment, with no way to see from the UI that separate
    owner-scoped copies even existed. The environment manager now shows
    a clickable Shared/Private badge and disables Edit/Delete for
    environments you don't own (unless you're an admin).
  - **Fixed: sync errors were silently swallowed.** The sync settings
    dialog only ever rendered `sync_state.last_sync_error`, which is
    `null` on a first-ever failed sync (nothing had been written yet to
    produce a `sync_state` row) — so a real, immediately-returned error
    like "No Okta URL/API token configured for this environment" looked
    like the Sync button had simply done nothing. The real error was
    already present in the job's live status the whole time; it just
    was never displayed. Fixed, plus a compact progress bar (with a
    real percentage, computed from how far the backfill's date window
    has actually advanced) replaced what was previously a raw, unbounded
    scrolling list of one line per day-chunk.
  - **Fixed a deploy gap that let nginx silently run a stale config.**
    `server/deploy.sh` syncs the app directory and restarts the app
    service, but nginx's config is a plain file copy on the server, not
    something this script ever touched — so a real nginx change (like
    the new `X-Auth-Is-Admin` header-forwarding rule this release needs)
    could sit committed and "deployed" for a while with nginx quietly
    still serving the old config underneath it, no error anywhere.
    `deploy.sh` now diffs its own nginx config against what's actually
    loaded and warns loudly (it can't safely auto-apply this itself, no
    sudo access to nginx by design) if they've drifted. **Superseded in
    5.24.0** — `deploy.sh` now actually applies/validates/reloads it
    (and also restarts `opa-auth-gate`) given a widened, still-narrowly-
    scoped sudoers rule; see that release's note and the "Hosting on a
    server" setup steps.
- **5.19.0**:
  - **New: Compliance Reports Dashboard.** A new top-level tab
    generates 14 audit-ready reports (grouped by SOC 2 CC6/CC7/CC8,
    plus a Privileged Access/PAM group) from a local, indefinitely-
    retained archive of Okta System Log + OPA PAM events — closing the
    gap between Okta's 90-day log retention and the 12-month-plus
    windows most audits actually cover. See
    [Compliance Reports Dashboard](docs/features.md#compliance-reports-dashboard) for
    the full feature description.
  - **New archive engine (`audit_store.py`).** SQLite-backed (see
    [Hosting on a server](docs/hosting.md#hosting-on-a-server-optional) for why SQLite
    over a client-server database), with an admin-configurable
    **ingestion scope** (curated ~20 event types vs. everything) that
    governs what's written at ingest time, and a separately-configurable
    **retention** policy (time window and/or size cap) layered on top —
    curated events are never auto-pruned regardless of retention
    settings. Supports both live-API delta sync (chunked day-by-day to
    stay well under Okta's pagination safety cap on high-volume
    tenants) and direct import from an already-exported System Log CSV.
  - **New restart-safe background scheduler.** A daemon thread in
    `server/serve.py`, started once at boot, polls every saved
    environment's persisted sync schedule/state rather than keeping an
    in-memory timer — survives `systemd` restarts and redeploys with no
    missed or duplicate runs (see the timezone bug below for how this
    was verified).
  - **First-run choice.** Enabling sync for an environment for the
    first time offers three paths: backfill the last 90 days live,
    import a CSV, or start fresh with no backfill.
  - **Secrets Access Dashboard merged into the same archive.** A new
    `build_project_secrets_report_from_archive` function serves this
    report from the compliance archive once an environment has synced
    at least once, removing the old 90-day/5-reveal caps entirely; any
    environment that hasn't opted in falls back to the exact original
    live-Okta-query behavior, unchanged. Verified byte-identical output
    between old and new for the same real project before switching the
    route over.
  - **CSV export everywhere.** Every report supports CSV export from
    its detail view, from its card on the picker (hover to reveal), and
    in bulk via a single "Export all reports" action — reusing the
    existing export utilities used throughout the rest of the app.
  - **Corrected several eventType names inherited from an external
    audit-requirements guide** that don't match real Okta System Log
    data — see finding #16 in
    ["Confirmed tenant behavior"](docs/api-notes.md#confirmed-tenant-behavior-found-via-live-testing-not-docs)
    for the specifics (`app.oauth2.authorize.code`, not `.success`;
    `access.request.resolve`, not `.resolved`; `pam.security_policy.*`,
    not `pam.policy.*`; several guide-listed events confirmed genuinely
    absent from two real tenants). Every one of the 14 reports' event
    types was individually verified against live tenant data before
    being wired into a report definition.
  - **Two real bugs found and fixed via live testing, not caught by
    typecheck/build alone:**
    1. A timezone mismatch between the archive's UTC-stored sync
       timestamps and the scheduler's original local-time due-check
       could cause a duplicate same-day sync to queue right after a
       real one completed, once local time and UTC crossed a calendar-
       day boundary at different moments. Fixed by making the entire
       due-check UTC end-to-end; the sync schedule's run-time field is
       now explicitly labeled "(UTC)" in the UI.
    2. A bare date string from an HTML date picker (e.g.
       `"2026-09-29"`) compared directly against a full ISO timestamp
       column via plain string comparison silently excluded every
       event on that day from a report's date-range filter. Fixed by
       normalizing a bare date to end-of-day before comparing.
  - Preceded by a standalone HTML mockup, reviewed and iterated on
    (ingestion-scope choice, CSV-import option) before any real
    backend code was written — same process used for the 5.18.0 UI
    redesign.
  - Live-verified end-to-end: a full regression pass across all 5
    build phases together against fresh data, including deliberately
    deleting the archive's last 24 hours and re-syncing to confirm
    delta-sync correctly re-fetches exactly what was removed with no
    data loss.
- **5.18.0**:
  - **Okta Admin Console-style redesign.** New `SideNav` component
    replaces the top `TabBar` for all top-level navigation (Folder
    Builder / Access Explorer / Secrets Access Dashboard), rendered as
    a 48px icon rail + a 256px sidebar panel — matches the real Okta
    admin console's layout, confirmed against real screenshots of it
    rather than guessed. Access Explorer's 5 sub-tabs (Resource Groups/
    Projects/Policies/Users/Groups) now render as nested sidebar items
    under "Access Explorer" instead of their own separate tab row — sub-
    tab state moved from `AccessExplorer`'s internal `useState` up to
    `App.tsx` (`ACCESS_SUB_TABS` is now exported from `AccessExplorer`
    for `SideNav` to render). "Environments" in the sidebar opens the
    same `EnvironmentManagerDialog` as the existing gear icon rather than
    duplicating it as a page — the dialog gained optional `open`/
    `onOpenChange` props (falls back to its own internal state when
    omitted, so the gear-icon trigger is completely unaffected).
  - **Light/dark theme toggle**, docked directly under the nav items in
    the sidebar. Dark stays the default (unchanged from every prior
    version); light is opt-in and persists via `localStorage`. Implemented
    as a `html[data-theme="light"]` CSS override block in `index.css`
    with light-palette values for every existing `--color-*`/`--shadow-*`
    token — zero component-level changes were needed for this, since
    every component already routed all color through these Tailwind v4
    `@theme` variables rather than hardcoded hex values (confirmed via a
    full-codebase grep before starting: zero hardcoded hex colors existed
    in any `.tsx`/`.ts` file outside `index.css` itself).
  - Content areas lost their old `max-w-4xl`/`max-w-6xl mx-auto` centering
    wrappers and now stretch to fill the width beside the sidebar,
    matching Okta's own admin console layout, per explicit user
    preference over keeping a centered column.
  - Preceded by a standalone HTML mockup (three static screens: Folder
    Builder, Access Explorer/Policies, Environment Manager + user menu)
    built and iterated on with the user first — dark-mode contrast bug
    (buttons/inputs/dialogs hardcoded to `background: #fff`, invisible
    against a dark page) and toggle placement/transparency feedback were
    both fixed in the mockup before any real app code was touched.
  - Live-verified end-to-end via Playwright against the real running app
    (not just a clean build): sidebar renders, all 3 top-level tabs
    switch, Access Explorer's 5 sub-tabs switch from the sidebar, theme
    toggle flips `data-theme` and the actual computed background color,
    theme choice persists across a full page reload, the Environments
    dialog opens correctly from the new sidebar item, and zero browser
    console errors throughout. Scratch Playwright project (not a
    permanent dependency), deleted after — same pattern as prior
    Playwright verification passes on this project.
- **5.17.0**:
  - **Announcement banner.** New `engine.get_banner_config`/
    `set_banner_config`, backed by a standalone `banner_config.json`
    (gitignored — deployment-specific content, not credentials, but
    still local instance state). `GET /api/banner` is unauthenticated
    (same reasoning as `/api/whoami`/`/api/version` — it has to render
    even before an environment is configured) and `POST /api/banner`
    writes + audits the change (`banner.update`). New
    `BannerSettingsDialog` (megaphone icon, next to the ⓘ/⚙ header
    icons) lets an admin toggle it on/off, edit the message, pick a
    style (info/warning/danger), and choose whether viewers can dismiss
    it. New `AnnouncementBanner` renders it above everything else,
    including the loading and first-run setup screens — matches Okta's
    own admin console pattern (its "Preview Sandbox"/incident banners
    are one announcement for the whole org, not per-admin). Dismissal is
    per-browser-tab-session (`sessionStorage`) and keyed by the message
    text itself, so editing the message (even with the same
    enabled/style) reaches everyone again instead of staying hidden for
    anyone who'd dismissed the previous wording.
- **5.16.0**:
  - **Hosted deployment**: the dashboard can now run as a persistent,
    centrally-reachable service instead of only `launch.py` on someone's
    own machine. New `server/opa-secrets-wizard.service` (systemd unit,
    `Restart=on-failure`, enabled at boot) + `server/start-headless.sh`
    (unlocks a headless `gnome-keyring` Secret Service before `exec`'ing
    `serve.py`, since a hosted Linux box has no desktop/login session for
    `keyring`'s SecretService backend to attach to — `--login` mode is
    what actually persists the unlock across restarts, plain `--unlock`
    was not sufficient) + `server/nginx-opa-secrets-wizard.conf` (TLS
    termination with a self-signed cert, reverse-proxies to `serve.py`
    on `127.0.0.1:8766`, which keeps binding to localhost-only exactly as
    before — nginx is what's actually reachable on the network, not the
    app itself).
  - **Okta OIDC login gate, not HTTP Basic Auth.** Basic Auth was the
    original plan (`nginx auth_basic` + `.htpasswd`), but a real-world
    gap killed it: a managed Chromium/Edge policy on the machine used to
    test this restricted `AuthSchemes` to `ntlm`/`negotiate`, so the
    browser silently swallowed the Basic Auth challenge (server sent a
    correct `401` + `WWW-Authenticate`, browser never showed the login
    popup) — a real, hard-to-diagnose failure mode worth remembering for
    any future "gate a local tool with Basic Auth" plan. Replaced with a
    real Okta Authorization Code + PKCE flow: new standalone
    `server/auth_gate.py` (`127.0.0.1:8767`, fronted by nginx's
    `auth_request` module) exchanges a code for tokens, verifies the ID
    token's RS256 signature via Okta's JWKS (`pyjwt[crypto]`, new
    dependency — chosen over hand-rolling JWT/JWKS verification for this
    security-sensitive path), and sets a signed (HMAC-SHA256) session
    cookie. `/logout` clears the local session AND redirects through
    Okta's own logout endpoint, so it doesn't just forget the user
    locally while Okta's own SSO session silently logs them back in on
    the next visit.
  - **Real Okta org gotcha, worth remembering for any future OIDC work**:
    a brand-new custom authorization server's access policy list can be
    completely empty — with zero policies, every token request is denied
    by default (`access_denied — Policy evaluation failed`), which reads
    like an MFA/access problem but is actually just "nobody ever told
    this authorization server any client is allowed to use it." Fixed by
    adding a policy (`ALL_CLIENTS`) + a rule (all grant types, all
    scopes) — a normal one-time setup step for a fresh authorization
    server, not a bug in this tool.
  - **Per-user environments, not one shared list.** `environments.json`
    entries gained `owner` (Okta `sub`, `null` for local/CLI use) and
    `shared` (bool, default `false`); `"active"` became a dict keyed by
    owner instead of one global string. Every pre-existing environment
    migrates automatically on first load (`owner: null, shared: true` —
    preserves "everyone could already use these" instead of silently
    hiding them). Storage/keyring keys are now `owner::name`-namespaced so
    two different users can each have their own "dev" without colliding;
    a same-named environment a user actually owns always takes precedence
    over a same-named one merely shared by someone else. New
    `PUT /api/environments/{name}/share` lets an owner opt an environment
    into being visible (read/use, not edit/delete) to every other user.
    `serve.py`'s three module-level globals (`client`/`okta_client`/
    `active_env_name` — one shared session for the entire process) became
    a per-owner session table instead. **Local/direct runs and the CLI are
    completely unaffected** — no verified identity present means every
    call resolves through one fixed local sentinel, which is exactly
    today's original single-shared-environment behavior; this was the
    explicit hard constraint driving the whole design, not an
    afterthought.
  - **Audit log**, per explicit request: every write action (environment
    create/activate/share/delete, resource group/project/policy/group
    create, folder execute/delete, group membership changes) now appends
    to `audit_log.jsonl` via a new `engine.log_audit_event`, attributed to
    the real logged-in Okta identity when one is present (`null` for
    local/CLI-triggered actions, so those stay auditable too, just without
    a real identity attached). New `GET /api/audit_log` route, viewable by
    any logged-in user for now.
  - **Identity bridge, the missing piece that took real debugging to get
    right**: nginx's `auth_request` module does NOT forward the auth
    subrequest's response headers into the main proxied request by
    default — `auth_gate.py`'s `/verify` response sets `X-Auth-Sub`/
    `X-Auth-User`, but without `auth_request_set` + `proxy_set_header` in
    nginx, `serve.py` never saw them at all. Also: **the real Okta `sub`
    claim did NOT match this authorization server's documented claim
    override** (`(appuser != null) ? appuser.userName : app.clientId`,
    which reads like it should return the login/email) — live capture via
    a temporary debug log showed the real token's `sub` was actually the
    internal Okta user ID (an id starting `00u`), not the login string. Cost
    real back-and-forth (private per-user environments were briefly
    created under the wrong, guessed owner key before this was caught and
    fixed) — the concrete lesson: verify a claim's real runtime value
    directly rather than trusting its configured expression, the same
    "live-verify over trust the config/docs" principle this project has
    hit before with the OPA API itself.
  - **Origin-check bug, real and would have blocked every write in the
    hosted deployment**: `serve.py`'s CORS/Origin allowlist
    (`_allowed_origins`) and its hardcoded `Access-Control-Allow-Origin`
    response header both predated hosting entirely — written when this
    app only ever ran at `127.0.0.1`/`localhost`. Once reverse-proxied
    behind nginx on a real LAN IP, the browser's real `Origin` header was
    never in the allowlist, so every mutating request (environment
    switch, preserve-logs toggle, etc.) failed with `403 Origin '...' is
    not allowed to call this API` — caught via live testing in the actual
    browser, not assumed from reading the code. Fixed with a new
    `EXTRA_ALLOWED_ORIGINS` env var (comma-separated, set via the
    systemd unit's `EnvironmentFile`) rather than hardcoding any specific
    IP/hostname into source — local/direct runs are unaffected since the
    var is empty by default there.
  - **Who's logged in + logout, in the UI.** New `GET /api/whoami`
    (echoes the same `X-Auth-User` header the identity bridge above
    established — `is_local: true` when absent, so the frontend can hide
    login-specific UI for local/direct runs instead of showing a
    logout button that does nothing) + new `UserMenu.tsx`, placed next to
    the existing About/gear icons per explicit request. Logout is a plain
    link to `/logout` (already routed to `auth_gate.py`'s real
    Okta-session-ending logic above), not a new mutation.
  - Live-verified end-to-end against the real hosted deployment and a
    real Okta test login throughout, not just locally: TLS
    handshake (including a real self-signed-cert SAN gap that broke Edge
    outright with a scrambled-credentials error, fixed by regenerating
    the cert with a proper `IP:` SAN), the full OIDC redirect/callback
    round trip, per-user environment isolation (two different owners each
    with their own same-named "dev", confirmed neither could see or
    delete the other's), the origin-check fix, and real folder/resource
    group API calls succeeding post-login.
- **5.15.0**:
  - **Refresh button on the Secrets Access Dashboard.** Re-pulls the
    report on demand (spinner via `isFetching`, same convention as
    `GroupPicker`'s existing refresh) without touching the RG/Project
    selection — previously the only way to re-fetch was reselecting
    the project.
  - **Opt-in local preservation of Secrets Access Dashboard history
    past Okta's 90-day System Log retention.** New per-environment
    `preserve_logs_locally` flag (toggled via a new
    `POST /api/environments/{name}/preserve_logs_locally` route,
    `engine.set_preserve_logs_locally`) — when on, every report fetch
    merges newly-seen System Log events into a local, git-ignored
    `secrets_log_cache.json` (keyed by environment → project → event
    uuid, deduped) via `engine._merge_system_log_events`, so events
    already captured survive Okta aging them out of its own 90-day
    window. `build_secrets_access_report` now returns
    `local_retention_enabled` and `oldest_captured_at` so the UI can
    say exactly how far back local coverage actually goes, rather than
    implying a hard 90-day ceiling once enabled. Cannot retroactively
    recover events already older than 90 days the first time this is
    turned on for a project — only forward accumulation.
  - New `LogRetentionIndicator` component: a shield icon + label
    (never color-alone) shown read-only next to the dashboard's
    "based on the last N days" note, and as a click-to-toggle in each
    environment's row in the environment manager dialog.
  - **`secrets_log_cache.json` is encrypted at rest** (new `cryptography`
    dependency, Fernet/AES128-CBC). Key resolution mirrors this tool's
    existing "server override, desktop fallback" pattern for credentials:
    `OPA_SECRETS_WIZARD_LOG_CACHE_KEY` env var checked first (server-
    hosted use, since a headless Linux box has no desktop secret-service
    session for `keyring` to use), falling back to a key generated once
    and stored in the OS keychain (standalone/desktop use, same as
    `key_secret`/`okta_api_token`). A pre-encryption plaintext cache file
    is read once and transparently re-encrypted on its next write — no
    manual migration, no data loss. A file that fails to decrypt under
    whichever key is active is logged as a warning and started fresh
    rather than crashing the dashboard.
  - Also fixed a pre-existing dead `return results` immediately after
    `build_secrets_access_report`'s real `return` — unreachable
    leftover from before the function's current return shape,
    unrelated to this feature but trivial to clean up while touching
    the function.
- **5.14.0**:
  - **New Secrets Access Dashboard tab.** `build_secrets_access_report`
    merges the live folder/secret walk ("what exists now") with one
    System Log query per report, scoped to the project and filtered to
    7 confirmed real eventTypes (`pam.secret.create/.update/.delete/
    .reveal`, `pam.secret_folder.create/.update/.delete` — see
    "Confirmed tenant behavior" #15). A resource missing from the live
    walk is only marked "deleted" with direct log evidence (a real
    delete event); otherwise it's "unknown" rather than guessed —
    most likely just older than the 90-day System Log retention
    window than it is truly untouched.
  - **`full_path` promoted from `serve.py` into the engine** so the new
    report and the pre-existing `/folders` route share one
    path-reconstruction walk instead of two copies of the same logic —
    verified the existing route's behavior is unchanged after the move.
  - New route `GET /api/resource_groups/{rg}/projects/{proj}/
    secrets_access_report`, guarded by both the OPA and Okta client
    requirements (same pair Access Explorer's "last accessed" lookup
    already needs) since the entire audit trail comes from Okta's
    System Log, not OPA's own API.
  - Frontend: `SecretsAccessDashboard.tsx` (new top-level tab, plain RG
    + Project `Select`s — deliberately not `ResourceGroupSelect`/
    `ProjectSelect`, whose "+ Create new" affordance doesn't belong in
    a read-only audit view), reusing the existing expand/collapse
    history interaction from `PolicyRuleCard`'s reveal-history display
    for both "updated" and "retrieved" columns. `StatusBadge` gained
    `active`/`deleted`/`unknown` variants.
  - Live-verified end-to-end: real create/update/reveal history from
    this project's own past sessions rendered correctly; a fresh
    throwaway secret was created and deleted live mid-session to
    confirm the "deleted" status path works for a brand-new event, not
    just historical data (and cleaned up immediately after). Full
    Playwright pass — tab navigation, RG/Project selection, both
    tables rendering with real active + deleted rows, reveal-history
    expand/collapse, CSV export, MD export (both downloaded and their
    contents spot-checked, not just "a file appeared") — zero console
    errors throughout.
- **5.13.0**:
  - **Service accounts now appear in Access Explorer.** `list_users()`
    wasn't passing `include_service_users=true` — confirmed live that
    the exact same `/users` endpoint (not a separate one) returns both
    kinds unified with that one flag, and every other part of the
    existing per-user resolution pipeline (group membership, policy
    matching) already worked correctly for a service user with zero
    changes once it's in the list at all. All 4 real service accounts
    in this tenant now show up, not just this dashboard's own — that's
    correct (they're real principals with real access; hiding them was
    the actual gap), not scope creep.
  - **Visually distinct, not just present.** A service account's name
    renders in `text-warn` (already `#fb923c` — literally Tailwind's
    orange-400 — reused as-is, no new color token) everywhere it
    appears in the Users tab, plus an explicit "Service account" tag
    next to it — color alone isn't relied on to carry the meaning.
  - **"Remove access" on any group-backed grant, for any user.** Every
    group shown as the reason a selected user (service or human) has a
    given policy's access now has a small remove action, confirm-first
    (same inline-banner pattern as the existing folder delete), with a
    blast-radius warning if that same group also backs other policies
    — removing it takes that access away too, not just the one you
    started from. New `DELETE /api/groups/{group_id}/members/{user_name}`
    (wraps `OpaClient.remove_user_from_group`, added but unused in the
    previous release). A removal patches the already-loaded Access
    Explorer model locally instead of forcing the ~30s+ full
    re-bootstrap, consistent with this feature's existing "fetch once,
    Refresh button" design.
  - **Skips a lookup known to fail instead of erroring visibly.** A
    service account has no Okta identity/email, so "last accessed"
    (System Log) can never resolve for it — the server already handled
    that gracefully (a clear message, not a crash), but the Users tab
    now skips firing that request at all for a service-type user
    rather than let it fail every time.
- **5.12.0**:
  - **Service account group membership.** A security policy can only
    grant a privilege (like the `folder_create` behind fact #12) to an
    Okta-sourced `user_group` principal — and this dashboard's own
    service-user API key has no Okta identity, so it was never a
    candidate for one. Turns out OPA has its own group-membership API,
    independent of Okta Group Push (`POST /groups/{name}/users`,
    confirmed live), that works for exactly this case: adding any user
    — service or human — to any group, Okta-sourced or not.
    - Any group this dashboard **creates itself** (as a resource
      group's admin group, or a policy principal) now automatically
      adds the running service account as a member the moment the
      group is confirmed visible in OPA — no manual step afterward.
      Non-blocking: if this fails (the account needs the `pam_admin`
      role for this specific write), the group is still created; you
      just get a warning toast instead of a silent gap.
    - For a group that **already existed** before the dashboard
      touched it (so there was never an automatic moment to do this),
      every group shown in the Group(s) picker (new-resource-group
      flow, Assign Access) and every principal group already on a
      policy you're about to reuse now shows "service account" if
      it's already a member, or a one-click "Add service account" if
      not — surfaced exactly where you'd want to notice it, before it
      turns into a 404 later.
    - New: `OpaClient.get_current_user()` (whoami — confirmed this
      returns the OPA-native Service User identity, not an Okta one),
      `.add_user_to_group()` / `.remove_user_from_group()`; server
      routes `GET /api/service_account`, `POST
      /api/service_account/groups`; frontend `ServiceAccountGroupStatus`.
  - **Rate-limit retries hardened for large tenants / shared
    credentials.** Checked live against this tenant:
    `x-ratelimit-limit: 2000` per short window — the wait mechanism
    itself was already correctness-safe at any tenant size (never
    crashes, always waits the authoritative amount), but two real gaps
    for actual large-scale use: 429 retries shared the same low budget
    as genuine 5xx/network error retries, even though a 429 isn't a
    failure in the same sense (the response says exactly how long to
    wait, so retrying is always correct) — 429s now get their own,
    much higher retry allowance, independent of the error-retry cap.
    Separately, the proactive throttle used to cruise right up to the
    last request in a window before pausing, which is fine for a
    single client but leaves no margin if this same service-user
    credential is used concurrently (multiple dashboard/CLI instances,
    or several people on a large team sharing one credential) — the
    safety margin is now wider. Flagged honestly in the same breath:
    this doesn't change the fact that a few code paths (the recursive
    folder-tree walk, Access Explorer's per-user group lookups) make
    roughly one API call per item, so wall-clock time on a very large
    tenant scales with its size — that's proportional, not a rate-limit
    bug, and out of scope for this pass.
- **5.11.0** (fixes from a full code review — see PR/review notes):
  - **Concurrency: request-scoped client snapshots.** `/api/preview`,
    `/api/execute`, and every other API route were reading the
    module-level `client`/`okta_client` globals directly, mid-request.
    Since the server is threaded, switching or deleting the active
    environment while a long `execute` was still running could make
    that in-flight request silently continue against a stale, `None`,
    or (worse) a *different* tenant partway through. Every request
    now snapshots `client`/`okta_client` into a local variable once at
    the start and uses only that snapshot for its entire duration.
  - **`.env` inline comments no longer corrupt values.**
    `OPA_KEY_SECRET="mysecret" # prod key` used to load the literal
    string `mysecret" # prod key` into the environment. The parser now
    takes a quoted value verbatim between its quotes (discarding
    anything after the closing quote) and only strips an *unquoted*
    trailing comment when the `#` is preceded by whitespace — a
    secret that legitimately contains `#` with no space before it
    (quoted or not) is left untouched either way.
  - **Rate-limit wait math is now immune to local clock skew.** The
    proactive pre-429 wait and the reactive 429 retry both used to
    compute `x-ratelimit-reset - time.time()`, which is wrong by
    however much this machine's clock is skewed from Okta's. Both now
    anchor the countdown to the response's own `Date` header (the
    server's clock, not this machine's) and track elapsed time via
    `time.monotonic()`, which can't be affected by wall-clock skew or
    adjustment. `Retry-After` (already a relative delta) is unaffected
    and remains the first choice on an actual 429.
  - **Local API hardening:** `_read_json_body` now rejects any request
    whose `Content-Length` exceeds 5 MB with a `413` *before* reading
    it into memory, instead of trusting an attacker-controlled header
    to size a buffer. Mutating requests (`POST`/`DELETE`) now check the
    `Origin` header against this dashboard's own frontend origins (the
    Vite dev server, or this same server's own origin in production)
    and reject anything else with a `403` — protects the credential-
    handling local API against another local process or a malicious
    page/DNS-rebinding attempt; requests with no `Origin` at all (curl,
    scripts) are still allowed, matching how CORS itself only
    constrains browsers.
  - **Group Push propagation window widened** from 5 retries x 1.5s
    (7.5s total) to 20 x 1.5s (30s) — real Okta Group Push/SCIM
    propagation can take longer than the old window under load.
  - **Code quality:** `server/serve.py` no longer reaches through the
    imported engine module for `datetime`/`timezone`
    (`engine.datetime.now(engine.timezone.utc)`) — it imports them
    directly, so it's no longer silently dependent on exactly how
    `create_secret_folders.py` happens to import them. The frontend's
    client-side ID fallback (used only if `crypto.randomUUID()` is
    unavailable, which requires a non-secure context — never true for
    this app, which only ever runs on `localhost`) now also mixes in a
    monotonic counter, so even that unreachable-in-practice path can't
    collide.
- **5.10.0**:
  - **"Last accessed" now covers SaaS app accounts and Okta service
    accounts.** These resource kinds resolve to an Okta-side
    identifier (an AppUser ID or Okta user ID) for display, but that
    ID is never logged as a System Log target for any account, in any
    tenant — confirmed against a full, unpaginated 90-day export
    (65,972 rows) after a live API scan had come up empty and looked
    like a dead end. The account's own internal ID (fetched from the
    same OPA API calls that already list these accounts) does show up,
    on `pam.service_account.password.reveal` and `pam.resource.checkout`
    — both consistently actor'd by the real requesting person, unlike
    `pam.resource.checkin.end`'s mostly-system actor. Resolved grants of
    these kinds now carry a separate `access_tracking_id` alongside
    their displayed `id`, used transparently for the lookup.
  - **Found this by reading a full CSV export instead of re-querying
    live.** A live, paginated System Log scan for these account IDs
    found nothing and risked more rate-limit exhaustion chasing a
    dead end. Given a full 90-day CSV export instead, the same search
    took seconds, with no API calls and no ambiguity about whether
    "found nothing" meant "doesn't exist" or "got rate-limited before
    finding it." A handful of individual `transaction.id`/event-based
    lookups (not broad rescans) filled in the raw JSON detail the CSV's
    flattened columns didn't carry.
- **5.9.0**:
  - **"Last accessed" now covers individual server-account grants.**
    Validated against a second, busier tenant with a richer resource
    mix. `pam.server.ssh_login` looked like the obvious mapping (its
    `target[]` does include the server's own ID) but its `actor.id` is
    the OS-level SSH username (e.g. `local-admin`, or a per-user
    provisioned name), never the Okta identity ID this feature filters
    by — wiring it up as-is would have silently matched nothing for
    any real user. `pam.gateway_creds.issue` is the real fix: its
    `actor.id` is a genuine Okta identity, and the server being
    connected to is recoverable from
    `debugContext.debugData.nextHopServerIds` instead of `target[]`.
    The access-event matching logic is now pluggable per resource kind
    to support this (`extract_ids` per entry in
    `RESOURCE_ACCESS_EVENT_TYPES`, not just a fixed `target[]` lookup).
  - **Fixed silent System Log pagination truncation.** `get_system_log`
    only ever fetched one page; found because the second test tenant
    has far higher log volume (needed just to establish this) and a
    real one-off discovery query truncated at a hard 50-page safety
    cap. Also fixed a related bug in the pagination itself: this Okta
    org sends the `Link` response header as multiple separate header
    lines (one per `rel`) rather than one comma-joined value, so
    reading it with `.get("Link")` (which only returns the first line)
    silently dropped the `rel="next"` link whenever `rel="self"`
    happened to come first — `get_all("Link")` is required to see all
    of them. This same fix applies to the OPA API list-pagination
    helper too, in case any OPA endpoint sends Link the same way.
  - **SaaS and Okta service accounts remain unmapped, confirmed not
    just unlucky.** Real grants of both kinds exist in the second
    tenant's policies, but a full 90-day System Log scan (unfiltered
    and filtered) found zero events of any type referencing those
    specific resource IDs — the one Okta-account grant only shows up
    in password-rotation/lifecycle noise. These are left as
    `supported: false` rather than guessed.
- **5.8.0**:
  - **"Last accessed" for secret grants, backed by Okta's System
    Log.** For each policy grant that resolves to a secret (or a
    secret folder — see below), the Users tab now shows up to the 5
    most recent times the selected user revealed it, each with its
    Okta request ID, sourced from `pam.secret.reveal` events in the
    last 90 days (Okta's System Log retention window — confirmed live
    against the real tenant, not assumed). Grants with no matching
    event show "not accessed (or not within the last 90 days)"; grants
    of a resource kind with no verified, ID-matchable System Log event
    (servers, SaaS/Okta service accounts) show "access tracking not
    available for this resource type" instead of guessing.
  - **Folder-level grants are expanded to their underlying secrets.**
    Almost every real secret-based policy grant in a typical tenant is
    to a *folder*, not an individual secret — and a reveal event only
    ever references the secret's own ID, never its parent folder's. So
    a folder grant now lists (behind a collapsed "N secrets in this
    folder" toggle) the last-accessed status of every secret nested
    anywhere in that folder's subtree, resolved during the same
    bootstrap pass that already walks the folder tree.
  - **Fixed the identity mismatch between OPA and Okta.** A PAM user's
    own ID has no relationship to the Okta identity ID that System Log
    events are actually recorded against — this was found and fixed
    during live end-to-end testing, where it initially caused every
    lookup to silently return zero events. The server now resolves the
    PAM user's email against Okta's Users API (`GET
    /api/v1/users/{id|login|email}`) to get the real actor ID before
    querying the log.
- **5.7.0**:
  - **Packaged for a public GitHub release.** Added an MIT
    [LICENSE](LICENSE); expanded `.gitignore` to also exclude
    `frontend/node_modules/`, `frontend/dist/`, editor/OS junk files,
    and stray `*.log` files; removed leftover local test artifacts
    (`folders_result_*.csv`, `__pycache__/`) that had accumulated
    during development. This is an early, community-testing release —
    see the "No warranty" section above.
  - **`launch.py` now checks prerequisites before doing anything
    else**, cross-platform: Python (>=3.9, for `keyring`) and Node.js
    (^20.19.0 or >=22.12.0, Vite 8's own requirement — confirmed from
    its published `engines` field, not guessed). If either is missing
    or too old, it detects the OS's own package manager (`winget` /
    `brew` / `apt-get` / `dnf` / `pacman` / `zypper`, whichever is
    present), shows the exact install/upgrade command, and asks before
    running it — it never installs anything without that
    confirmation, and if no supported package manager is found it
    prints a manual install link instead of guessing further. A
    missing `keyring` (this tool's one Python dependency) or missing
    frontend `node_modules/` are handled the same way, but
    non-fatally, since both are recoverable later without blocking the
    dashboard from booting. New `--skip-checks` flag bypasses all of
    this for anyone who'd rather not be asked. Verified against real
    winget package IDs (`OpenJS.NodeJS.LTS`, `Python.Python.3.13`) —
    confirmed live via `winget search`, not assumed — and against the
    version-boundary cases of Vite's disjoint `^20.19.0 || >=22.12.0`
    requirement (20.18.x, 20.19.0, 21.x [deliberately excluded, an odd
    non-LTS release], 22.11.x, 22.12.0).
  - **No-warranty disclaimer**, in the dashboard itself: an ⓘ icon next
    to the gear/settings icon opens a dialog stating the tool is
    provided as-is with no warranty and the end user assumes all risk
    — same wording as the "No warranty" section above.
- **5.6.0**:
  - **Launcher auto-recovers from a stale server on the port.**
    `server/serve.py`'s `StrictBindHTTPServer` deliberately refuses to
    share a port (see 3.1.0 below) — correct for catching a real
    double-launch, but it meant any leftover process from a prior run
    (closed window, crashed session, one left running deliberately)
    made every subsequent launch fail to bind and exit before
    `webbrowser.open()` ever ran, with no dashboard and an easy-to-miss
    console message as the only clue. `launch.py` now checks whether
    the target port (`--port`, default 8766) is already accepting
    connections before starting; if so, it looks for processes whose
    command line matches `server/serve.py`'s own absolute path
    (Windows: `Get-CimInstance Win32_Process`; Mac/Linux: `pgrep -f`),
    kills any it finds, waits briefly for the OS to release the port,
    then proceeds. If the port is occupied by something that doesn't
    look like this project's own server, it's left alone — the
    existing bind-failure message still explains the conflict rather
    than the launcher guessing and killing an unrelated process by
    port number alone. `Start OPA Secrets Wizard.bat` / `start-wizard.sh`
    needed no changes — both are already thin wrappers that just call
    `launch.py`, so the fix applies through every entry point.
  - Live-verified by deliberately starting a leftover `serve.py`
    process, confirming it was bound (`netstat`/`Get-CimInstance`), then
    running `launch.py` and confirming it detected and stopped it (a
    run mid-session had actually accumulated 4 leftover instances from
    testing, all found and stopped in one pass) before binding cleanly
    and serving real API responses.
- **5.5.0**:
- **5.5.0**:
  - **Delete a folder from Folder Builder.** New engine method
    `OpaClient.delete_folder`; new route
    `DELETE /api/resource_groups/{rg}/projects/{proj}/folders/{folder_id}`,
    which calls `list_folder_items()` first and refuses (`409`) if the
    folder isn't empty — see "Confirmed tenant behavior" #13 for why.
    The tree's existing Trash icon now calls this route (with an
    inline "Delete from OPA? This can't be undone" confirm banner,
    matching the existing environment-delete UX pattern) for any
    folder that has a real `folder_id`; folders never saved to OPA
    still just disappear locally, as before.
  - **Fixed a real, longstanding bug found while building the above:**
    the engine's `create_folder` sent `parent_id` in the request body,
    but the API's field is `parent_folder_id` — OPA silently ignores
    unknown fields, so every folder created with an intended parent
    (via CLI or dashboard, 5.0.0 through 5.4.0) actually came out
    top-level. See "Confirmed tenant behavior" #12 for the fix and the
    separate `folder_create`-privilege requirement discovered testing
    it, and #13 for why that limited how far the delete feature's
    safety assumptions could be live-verified.
  - **New group creation inside `AssignAccessDialog`**, reusing the
    existing "create in Okta, push into OPA" flow from `GroupPicker`
    rather than duplicating it: extracted a shared `useCreateGroup`
    mutation hook and a shared `GroupCreateForm` presentational
    component, used by both. A "+ New Group" button next to the
    Group(s) MultiSelect opens the form inline; the created group is
    auto-selected once OPA confirms it's visible.
  - Live-verified end to end: created and deleted real throwaway
    folders via the new HTTP route directly and via a Playwright
    browser pass (create → save → delete → confirm banner → row gone,
    zero console errors); created a real Okta group from inside the
    dialog via Playwright and confirmed it appeared checked in the
    MultiSelect immediately, zero console errors. All test folders and
    the test Okta group were deleted afterward.
- **5.4.0**:
  - **Policy assignment for secret folders**, in Folder Builder (not
    Access Explorer, which stays read-only). New engine surface:
    `get_security_policy`, `create_security_policy`,
    `update_security_policy`, `delete_security_policy`,
    `list_workload_roles`, `build_secret_privilege`,
    `build_secret_folder_selector`, `build_mfa_condition`,
    `upsert_folder_rule_in_policy` (edits an existing rule in place if
    one already targets the folder, else appends), `merge_principals`
    (dedups groups/workload-roles into a policy's principals — additive
    only, never removes), `summarize_security_policy` (presentation
    shape for the UI, deliberately separate from Access Explorer's
    `build_access_model` output — this context never needs cross-
    project resolution).
  - New routes: `GET /api/resource_groups/{rg}/security_policies`,
    `GET /api/workload_roles`,
    `POST /api/resource_groups/{rg}/projects/{proj}/folders/{folder_id}/policy`
    (`mode: "new"|"existing"`). The existing `/folders` route now
    includes each row's real `folder_id` — previously only used by the
    frontend for tree-loading, now also the key that makes policy
    assignment possible at all.
  - Frontend: a `FolderAccessBadge` per tree row (disabled — a `—`,
    not a button — until the folder has a real ID from Load/Preview/
    Execute; a tree edit clears IDs, since a path's meaning can shift),
    and `AssignAccessDialog` with the existing-policy/new-policy split
    described above, including a blast-radius warning when attaching
    to an existing policy would grant a new principal access to that
    policy's other rules too (inherent OPA behavior: principals are
    policy-wide, not per-rule).
  - Two real API facts confirmed live before writing a line of engine
    code (not assumed): `PUT /security_policy/{id}` is a full replace
    (fetch-modify-resubmit is the only way to change one field), and
    the `everyone` group is rejected outright as a principal — both
    now documented in "Confirmed tenant behavior" and handled
    (`everyone` filtered out of the picker; full-replace semantics
    built into `upsert_folder_rule_in_policy`/`merge_principals` from
    the start rather than discovered as a bug).
  - Live-verified end to end multiple times: pure-function unit tests,
    a full create → summarize → attach-to-existing (privileges
    replaced, not duplicated) → delete round trip directly against the
    engine, the same round trip again through the actual HTTP routes,
    and a Playwright-driven browser pass (10/10 checks: badges render
    with real policy/group data after Load, new-policy creation, the
    blast-radius warning actually appearing, Cancel provably not
    mutating anything, zero console errors). All test policies deleted
    afterward; the one real policy touched during the blast-radius
    test (Cancelled, not saved) was independently confirmed unchanged
    — 6 rules, 1 principal group, exactly as before the test.
- **5.3.0**:
  - **Step-by-step progress for the bootstrap job.** `build_access_model`
    now takes an `on_progress(key, status, detail)` callback and reports
    start/progress/done for each of 8 canonical steps
    (`ACCESS_MODEL_STEPS`), including per-item detail for the two
    expensive loops (indexing each project's resources; fetching each
    user's groups). The bootstrap is no longer one blocking request —
    `POST /api/access/bootstrap/start` kicks off a background thread,
    `GET /api/access/bootstrap/status` is polled every second, and
    `GET /api/access/bootstrap/result` returns the model once done. The
    frontend renders real progress (not just elapsed time) on first
    load (full-page) and on Refresh (a compact panel at the bottom of
    the screen, while the previous result stays visible/interactive) —
    both with a Retry button on failure that restarts the job cleanly
    from scratch, since steps build on each other and resuming mid-way
    isn't worth the complexity for what should be a rare failure. This
    replaces the single blocking `GET /api/access/bootstrap` route from
    5.2.0 with `POST .../start` + `GET .../status` (polled) +
    `GET .../result`.
  - **CSV / Markdown export.** Every Access Explorer tab and the header
    (whole-model export) got Export CSV / Export MD buttons. Multiple
    logical tables render as separate titled sections in one file for
    both formats (blank-line-separated blocks for CSV, `##` headings
    for MD) — no server round-trip, pure client-side `Blob` download.
  - Live end-to-end tested via a Playwright-driven browser (not just
    curl/API-level checks this time): full first-load progress flow,
    all 5 sub-tabs with a real selection made in each, CSV export from
    a per-tab button and MD export from another, the whole-model
    export, and Refresh's bottom-panel-while-old-data-stays-visible
    behavior — 16/16 checks passed with zero browser console errors.
    Downloaded CSV/MD content spot-checked directly, not just "did a
    file appear."
- **5.2.0**:
  - **Access Explorer** — new top-level dashboard tab with 5 sub-tabs
    (Resource Groups, Projects, Policies, Users, Groups). See "Access
    Explorer" above for what each shows and how policy-to-project
    resolution works (and why some rules show plain-English text
    instead of a resolved resource).
  - New engine surface: `build_access_model` (the orchestrator),
    `fetch_all_folders_and_secrets`, `list_users`, `list_user_groups`,
    `list_security_policies`, `list_project_servers`,
    `list_project_saas_app_accounts`, `list_project_okta_ud_accounts`,
    `describe_dynamic_selector`. New server route:
    `GET /api/access/bootstrap`.
  - **Generic Link-header pagination** folded directly into `_list()`
    (used by every list-returning method, old and new) — no endpoint
    in this tool ever wants only page 1, so this closes a latent
    completeness gap on any tenant with more results than one page
    holds, not just the new Access Explorer calls.
  - Two real API-shape surprises found and handled while building the
    resolution engine, both live-verified against the test tenant, not
    assumed: (1) SaaS/Okta individual-account selectors reference an
    Okta/SaaS-side ID, not the OPA account's own `id` — resolved via
    each account's `privileged_resource_id`/`okta_user_id` field
    instead. (2) Active Directory selectors have a second "shared
    account" shape (specific accounts by SID, optionally scoped to a
    server-label sub-selector) distinct from the name/domain-condition
    shape found first — both are described as text, per design, but
    the shared-account shape needed its own description branch to
    avoid a vague fallback.
  - Live-verified end to end against the test tenant's real 14
    policies: every secret/SaaS/Okta-account selector resolved to the
    correct project; every server-label/AD/database selector produced
    accurate human-readable text; one genuinely stale server reference
    in an existing policy surfaced as "project unknown" rather than
    crashing or silently mis-attributing — confirming the graceful-
    degradation path works, not just the happy path.
- **5.1.0**:
  - **Fixed a real gap in existing-folder detection.** The engine's own
    docstring claimed the plain "list folders" call returned every
    folder in a project; live-verified that's wrong — it's
    `ListTopLevelSecretFoldersForProject`, top-level only. Any existing
    *nested* folder was invisible to `resolve_existing_folders` (the
    CLI's idempotency check) and to the dashboard's "Load Current
    Structure" button, which is why that button only ever loaded roots.
    Added `fetch_all_folders`, which walks the real per-folder children
    endpoint (`.../secret_folders/{id}/items`) recursively from each
    root to see the whole tree. "Load Current Structure" now
    reconstructs true nested paths from the walk instead of flattening
    everything to root; the CLI's dry-run/execute plan now correctly
    shows nested existing folders as `[exists]` instead of
    `[will create]`. Live-verified end to end against the test tenant:
    discovered a real 14-folder, 3-level-deep tree that the old code
    only ever saw 3 of; created one genuinely-new leaf, confirmed the 5
    pre-existing nested folders it was also asked to create were
    skipped with zero errors (previously would have 409'd), then
    confirmed a second dry-run showed the whole tree, including the new
    leaf, as `[exists]`. Cleaned up the test artifact afterward.
  - **Proactive rate-limit handling.** The recursive tree walk is one
    API call per folder instead of one per project, so the shared HTTP
    helper now tracks the `x-ratelimit-limit/-remaining/-reset` headers
    every OPA/Okta response carries and sleeps out the window
    proactively once headroom is nearly gone, instead of waiting to get
    hit with a `429`. A `429` that slips through anyway is retried
    using `Retry-After`/`x-ratelimit-reset` for an accurate wait rather
    than blind fixed backoff. Verified the wait logic fires for the
    right duration when headroom is low and doesn't fire at all when
    it's fine; real tenant calls throughout this work never approached
    the limit (2000/window).
- **5.0.0**:
  - **Renamed** the dashboard to **OPA Secrets Wizard** throughout
    (page title, header, launchers `Start OPA Secrets Wizard.bat` /
    `start-wizard.sh`).
  - **Encrypted credential storage**: secrets (`key_secret`,
    `okta_api_token`) now live exclusively in the OS keychain via the
    `keyring` package, never in `environments.json` or any plaintext
    file. The dashboard no longer writes `.env` at all (that was a
    plaintext bridge for the CLI in v3.2/v4.0 — removed in favor of
    the CLI reading the encrypted store directly as a fallback
    resolution source). Migrated the one pre-existing plaintext
    secret from before this change into the keychain and deleted the
    leftover plaintext `.env`. Found and fixed a real bug during this
    work: the environment-upsert logic never stripped a lingering
    plaintext secret field from an old-format entry when only
    "preserving" it — fixed to always strip secret fields from the
    JSON metadata dict before saving, regardless of whether a new
    value was provided.
  - **Resource group / project / group creation from the dashboard**:
    `OpaClient.create_resource_group`, `.create_project`,
    `.list_groups` and a new `OktaClient` (`.create_group`,
    `.find_privileged_access_app`, `.create_group_push_mapping`) added
    to the engine — endpoints and required fields confirmed by
    downloading and reading Okta's actual OpenAPI specs from
    `okta/okta-management-openapi-spec` on GitHub (the `opa-minimal.yaml`
    and `management-minimal.yaml` specs) rather than guessing, then
    live-verifying every call end-to-end (including the exact 400
    error text that confirmed resource groups require a group).
    `ResourceGroupSelect`/`ProjectSelect` gained "+ Create new..."
    inline forms; new `GroupPicker` component handles the
    create-in-Okta-then-push flow with automatic propagation-delay
    retries. New server endpoints: `POST /api/resource_groups`,
    `POST /api/resource_groups/{id}/projects`, `GET/POST /api/groups`.
  - Environment form/storage extended with optional `okta_url` /
    `okta_api_token` fields (only required for the group-creation
    flow); environment listing now reports `has_okta_token` instead of
    ever exposing the token itself.
  - Full end-to-end live test performed after all changes: fresh
    group created in Okta → pushed to OPA → new resource group created
    with it → new project created → folder tree previewed and
    executed for real → everything deleted afterward, confirmed clean.
- **4.0.0**: Dashboard needs zero pre-configuration — prompts for
  credentials in-UI on first boot, supports multiple named
  environments (dev/uat/prod) via a gear-icon manager. New endpoints:
  `GET/POST /api/environments`, `POST /api/environments/{name}/activate`,
  `DELETE /api/environments/{name}`. All OPA-dependent endpoints return
  `409` with a clear message if no environment is active.
- **3.2.0**: Added `.env` file support after hitting a real Windows
  friction point (double-clicking a `.bat` doesn't inherit temporary
  terminal env vars). Superseded by the encrypted store in 5.0.0.
- **3.1.0**: Fixed the launcher being Windows-only (`.bat` doesn't run
  on Mac/Linux) by extracting all logic into cross-platform
  `launch.py`. Also fixed a real Windows-specific bug:
  `http.server.HTTPServer`'s default `allow_reuse_address=True` lets a
  second process silently bind to a port already in active use on
  Windows (unlike POSIX) — disabled it so port conflicts fail fast and
  visibly on every OS.
- **3.0.0**: Added the interactive dashboard (`frontend/` + `server/`,
  React + Tailwind v4 + TanStack Query) reusing the CLI engine with
  zero duplication (`create_secret_folders.py` imported directly by
  the server).
- **2.0.0**: Replaced the single-token auth model with the real
  two-step service-user token exchange; fixed the endpoint paths
  (missing `/v1/teams/{team}/` prefix), the list response envelope key
  (`list`, not `items`/`results`/`data`), and the nesting field name
  (`parent_id`, not `parent_folder_id`). All discovered by live-testing
  against a real OPA tenant.
- **1.0.0**: Initial version, based on architecture described in
  Okta's own blog posts (endpoint paths/fields unverified at the
  time):
  https://iamse.blog/2024/09/19/using-the-secrets-api-with-okta-privileged-access
  https://iamse.blog/2025/02/03/automating-individual-secret-folders-in-opa-with-workflows
