"""5.59.0 observability contract, part 4: the copy table (spec 11).

User-facing strings exactly as the spec words them. Voice: calm, factual,
short sentences, no blame, no jargon, sentence case. Every message has three
parts: what happened, whether it is temporary, what to do; the reference is
always last.

Terms used the same everywhere: "Reference" (never "correlation id" in the
UI), "archive" or "archive database" (never "DB", "SQLite"), "open files"
(never "fds", "handles"), "System health", "Logs", "Activity", "Audit Log",
"administrator". Localisation: no idioms; times always carry a zone;
durations as "about 2 hours"; status words are separate strings, never built
by joining.

Strings marked `# drafted` are not in the design text: they fill a gap and go through the wording review.
"""

# --- status words (7.1): one string each, never joined ---------------------
HEALTH_STATES = ("ok", "warning", "critical", "unknown", "off")
STATUS_WORDS = {
    "ok": "OK", "warning": "Warning", "critical": "Critical",
    "unknown": "Unknown", "off": "Off",
}
# Never colour alone: each word comes with an icon.
STATUS_ICONS = {
    "ok": "tick", "warning": "triangle", "critical": "octagon",
    "unknown": "question", "off": "dash",
}
STATUS_MEANINGS = {
    "ok": "Checked and within limits.",
    "warning": "Working, but heading for trouble or partly failing. Act this week (or today, when a projected time says so).",
    "critical": "Failing now, or will within 2 hours. Act now.",
    "unknown": "Could not be checked (the reason is given).",
    "off": "A feature the operator has not turned on.",
}
HEALTH_NEVER_CHECKED = "Not checked yet. The first check runs within a minute of starting."

# --- branded error pages (11.1). Footer: Reference + date, no version -------
ERROR_PAGES = {
    "not_found": {
        "status": 404,
        "heading": "We can't find that page",
        "body": "The address may be mistyped, or the page may have moved. Nothing is wrong with your account or your data.",
        "button": "Go to the Overview",
        "retry_line": None,
        "refresh_s": None,
    },
    "trouble": {
        "status": 503,
        "heading": "OPA Compliance Wizard is having trouble right now",
        "body": "The server can't reach part of its own data. This is usually temporary, and your stored evidence is not affected. This page tries again on its own every 30 seconds.",
        "button": "Try again",
        "retry_line": "If this lasts more than a few minutes, tell your administrator and give them the reference below.",
        "refresh_s": 30,
    },
    "fault": {
        "status": 500,
        "heading": "Something went wrong on our side",
        "body": "This is a fault in OPA Compliance Wizard, not something you did. It has been recorded.",
        "button": "Try again",
        "retry_line": "If this lasts more than a few minutes, tell your administrator and give them the reference below.",
        "refresh_s": None,
    },
    # the other 4xx answers (a request the server refuses); owned here since 5.59.0
    "request": {
        "status": 400,
        "heading": "We couldn't open that",
        "body": "The server did not understand the request. Nothing is wrong with your account or your data.",
        "button": "Go to the Overview",
        "retry_line": None,
        "refresh_s": None,
    },
    # nginx 502/504; ships in 5.60.0, worded now so the copy is reviewed once
    "not_answering": {
        "status": 502,
        "heading": "OPA Compliance Wizard isn't answering right now",
        "body": "It may be restarting, which takes less than a minute. This page tries again on its own every 15 seconds.",
        "button": None,
        "retry_line": "If this lasts more than a few minutes, tell your administrator and give them the reference below.",
        "refresh_s": 15,
    },
}
# The existing maintenance page keeps its words and gains the reference line.
MAINTENANCE_PAGE_REFERENCE_LINE = True
# On the trouble and fault pages an administrator gets a link to the diagnostics file; everyone else is told to ask one.
ERROR_PAGE_DIAGNOSTICS = {
    "button": "Download diagnostics",
    "admin_hint": "Download the diagnostics file and send it with the reference below.",
    "logs_link": "Open Logs at this reference",
    "other": "Ask your administrator to download the diagnostics from this page, and give them the reference below.",
}
ERROR_PAGE_FOOTER = "Reference {reference} · {date}"   # "Reference 3f9a-1c2b-77d0 · 2 Dec 2026, 21:10 UTC"
EVIDENCE_NOT_AFFECTED = "Your stored evidence is not affected."   # only for resource and database-unavailable kinds

# --- in-app error notice (ErrorNotice) --------------------------------------
ERROR_NOTICE = {
    "try_again": "Try again",            # drafted (the spec names the button, not its label)
    "view_in_logs": "View in Logs",
    "open_system_health": "Open System health",
    "copy_reference": "Copy",
    "reference_label": "Reference",
}

# --- degraded bar (11.2), per situation and role -----------------------------
# situation keys: database, disk, vendor, scheduler, recovered
DEGRADED_BAR = {
    "database": {
        "viewer": "Parts of OPA Compliance Wizard aren't working right now. Reports and history may not load. Your stored evidence is not affected.",
        "viewer_alerting_on": "Your administrators have been alerted.",
        "viewer_alerting_off": "If this lasts more than a few minutes, tell your administrator.",
        "admin": "The archive database can't be opened. Reports, history and Settings will not load until it can.",
        "admin_action": "Open System health",
    },
    "disk": {
        "viewer": None,
        "admin": "The server's disk is nearly full ({free} left). New evidence can't be stored when it runs out.",
        "admin_action": "Open System health",
    },
    "vendor": {
        "viewer": "Live data from {vendor} can't be refreshed right now. You are seeing data as of {as_of}.",
        "admin": "Live data from {vendor} can't be refreshed right now. You are seeing data as of {as_of}.",
        "admin_action": "Open System health",
    },
    "scheduler": {
        "viewer": None,
        "admin": "Scheduled refreshes have stopped.",
        "admin_action": "Open System health",
    },
    "errors": {
        "viewer": None,
        "admin": "The server is hitting many unexpected errors. Some pages may fail until the cause is fixed.",
        "admin_action": "Open Logs",
    },
    "recovered": {
        "viewer": "Everything is working again.",   # shown 10 seconds, announced politely
        "admin": "Everything is working again.",
        "seconds": 10,
    },
}
# Pages that need a failing part show this instead of a spinner or a raw error.
PANEL_ARCHIVE_UNAVAILABLE = "This report can't load because the archive is unavailable. It will load by itself when the archive is back."
STATUS_POLL_SECONDS = 30

# --- other wording (11.4) -----------------------------------------------------
COPY = {
    "logs_empty": "No log lines match. Try a wider time range or fewer filters.",
    "logs_empty_button": "Clear filters",
    "logs_ref_not_found": "Nothing in the log has this reference. Logs are kept for {days} days here; it may be older than that, or mistyped.",
    "logs_unreadable": "The log file can't be read right now. The server is still writing to the system journal.",
    "logs_search_stopped": "Search stopped at {when}. Narrow the time range to go further.",
    "logs_live_paused": "Live view paused.",
    "logs_live_resume": "Resume",
    "logs_new_lines": "{n} new lines",
    "activity_empty": "Nothing recorded yet. Activity appears here as the server starts jobs, refreshes and upgrades.",
    "activity_not_evidence": "This is the server's own activity. Who did what is in the Audit Log.",
    "download_title": "Download log lines",
    "download_body": "Passwords, tokens, e-mail addresses, Okta ids and server addresses are removed before the file is made. Read it once before you send it to anyone.",
    "download_keep_env": "Keep environment names",
    "download_button": "Download",
    "download_cancel": "Cancel",
    "debug_on": "Detailed logging is on until {time}. It switches itself off.",
    "alert_saved": "Saved. Send a test to check it arrives.",
    "alert_test_body": "Test alert from OPA Compliance Wizard. If you can read this, alerts to this channel work. Nothing is wrong.",
    "alert_test_delivered": "Delivered.",
    "alert_test_refused": "The server answered {status}. Check the address.",
    "alert_test_timeout": "No answer within 5 seconds.",
    "alert_held_back": "More alerts were held back to avoid flooding this channel. Open System health to see them.",
    "alert_held_back_short": "More alerts were held back. Open System health.",
}
# Alert message templates (11.4 and 9.1). Placeholders: label, what, when_utc, todo, reference, minutes.
ALERT_TEMPLATES = {
    "opened": "[{severity}] OPA Compliance Wizard ({label}): {what} What to do: {todo} Since {since}. Reference {reference}.",
    "resolved": "[Resolved] OPA Compliance Wizard ({label}): {what} It lasted {duration}.",
    "held_back": COPY["alert_held_back"],
    "test": COPY["alert_test_body"],
}
ALERT_EXAMPLE_OPENED = (
    "[Critical] OPA Compliance Wizard (<label>): the server is running out of open files "
    "(812 of 1,024; at this rate the limit is reached in about 2 hours). What to do: restart the "
    "service, then check for an update. Since 21:02 UTC. Reference 3f9a-1c2b-77d0.")
ALERT_EXAMPLE_RESOLVED = (
    "[Resolved] OPA Compliance Wizard (<label>): open files are back to normal (14 of 8,192). "
    "It lasted 11 minutes.")

# --- What changed after an upgrade (8.2), drafted around the spec's example ---
WHATS_NEW = {
    "card_title": "Updated to {version} on {date}.",       # "Updated to 5.59.0 on 3 Dec."
    "card_link": "What changed",
    "read_all": "Read all changes",
    "dismiss": "Dismiss",
    "passed": "The new version passed its checks.",
    "about_line": "Version {version}, installed {date}.",    # viewers, Settings > About
}
SETTLE_WARNING = "The new version is using more open files every minute. Roll back from Updates, or restart and watch."
# The other settle-check reasons (open files has SETTLE_WARNING): the first reason found is the one named.
SETTLE_MORE = "The new version is using more {what} than before. Roll back from Updates, or restart and watch."
SETTLE_WHAT = {"errors": "errors", "connections": "archive connections", "memory": "memory", "job": "failed scheduled work"}
LAST_RESTART = {
    "clean": "Stopped normally ({reason}) at {time}. Started again {gap} later.",
    "upgrade": "Restarted by an upgrade to {version}.",
    "host": "The server restarted (the machine was rebooted or lost power).",
    "unclean": "The last stop was abrupt (killed or crashed), between {t1} and {t2}. Last reading: {reading}.",
    "interrupted": "The {jobs} then running was interrupted.",     # {jobs}: job names joined with " and "
    "likely": "Likely cause: {cause}.",          # the word "likely" is always shown
}
ACTIVITY_LINES = {
    # lifecycle (8.1, 8.4)
    "start_upgrade": "Started ({version}) after an upgrade.",
    "start_clean": "Started ({version}) after a normal stop.",
    "start_host": "Started ({version}) after the machine restarted.",
    "start_after_unclean": "Started after an abrupt stop at {time} (killed or crashed).",
    "start_plain": "Started ({version}).",
    "stop_requested": "Stopped: service restart requested.",
    "stop_upgrade": "Stopped for an upgrade.",
    "stop_interrupt": "Stopped by the person running it.",
    "stop_plain": "Stopped.",
    "crash": "An unhandled fault stopped the server or one of its parts.",
    "bind_failed": "The server could not take its port.",
    "degraded_start": "Started in degraded mode.",
    "scheduler_stalled": "The scheduler stopped ticking.",
    # upgrades (from the updater's history)
    "upgrade_done": "Upgrade {from_v} \u2192 {to_v} completed in {duration}.",
    "upgrade_rolled_back": "Upgrade {from_v} \u2192 {to_v} was rolled back. Updates says why.",   # the cause is not known here (a failed health check, step or backup)
    "upgrade_failed": "Upgrade {from_v} \u2192 {to_v} did not complete. See Updates.",
    "upgrade_restored": "Upgrade {from_v} \u2192 {to_v} was stopped: the archive was damaged, the backup taken for it was put back, and {from_v} is still running. Updates has the report.",
    "rollback_done": "Rolled back from {from_v} to {to_v}.",
    "restore_done": "Restored from a backup.",
    "settle_passed": "Settle check passed.",
    "settle_failed": "Settle check found a problem. See System health.",
    "settle_failed_why": "Settle check found a problem: {why}. See System health.",
    # jobs
    "refresh_done": "Scheduled refresh of {env} finished in {duration}.",
    "sync_done": "System Log sync of {env} finished in {duration}: {rows} events.",
    "scan_done": "{what} finished in {duration}.",
    "import_done": "CSV import into {env}: {rows} rows in {duration}.",
    "rollup_done": "Heat-map history built for {env}.",
    "rollup_failed": "Heat-map history could not be built for {env}.",
    "pruned": "Pruned {rows} events past their retention.",
    "package_built": "Evidence package built ({duration}).",
    "package_failed": "An evidence package could not be built.",
    "integrity_ok": "Integrity check passed ({duration}).",
    "integrity_failed": "Integrity check found a problem ({duration}).",
    "job_failed": "{what} failed after {duration}.",
    "job_partial": "{what} finished in {duration} with some problems.",
    "job_partial_why": "{what} finished in {duration} but is incomplete: {reason}.",
    "job_cancelled": "{what} was stopped after {duration}.",
    "job_skipped": "{what} was skipped.",
    # checks, alerts, configuration, degraded mode, updates
    "health_changed": "System health changed: {item} is now {state}.",
    "health_changed_plain": "System health changed.",
    "alert_opened": "An alert was raised.",
    "alert_resolved": "An alert was resolved.",
    "alert_sent": "Alert sent by {channel}: {what}.",
    "alert_sent_plain": "Alert sent.",
    "alert_failed": "Alert could not be delivered by {channel} ({why}).",
    "alert_failed_plain": "An alert could not be delivered ({why}).",
    "alert_held": "Alerts were held back by a limit.",
    "settings_changed": "Settings changed: {area}. See the Audit Log.",
    "debug_changed": "Detailed logging was switched.",
    "db_down": "The archive database became unavailable.",
    "db_up": "The archive database is available again.",
    "update_available": "Update available: {version}.",
    "job_interrupted": "{what} was running when the server stopped, so it did not finish.",
}

# The System health items by key, in the words the page uses (the timeline and the alert lines name them without asking the monitor).
HEALTH_ITEM_LABELS = {
    "alerting.channels": "Alert channels", "database.integrity": "Integrity check", "database.opens_and_writes": "Opens and writes",
    "database.schema": "Schema version", "database.size": "Size and write-ahead file", "disk.free": "Free space on the data volume",
    "disk.logs_folder": "Logs folder", "jobs.scheduler": "Scheduler", "last_restart.last": "Last restart", "process.cpu": "CPU",
    "process.db_connections": "Archive connections", "process.errors": "Unexpected errors", "process.log_writer": "Log writer",
    "process.memory": "Memory", "process.open_files": "Open files", "process.threads": "Threads", "process.uptime": "Uptime and version",
    "runtime.python": "Python", "runtime.sqlite": "SQLite", "time.clock": "Clock", "time.zone": "Time zone", "updater.state": "Updater",
    "updater.update_check": "Update check", "integrations.okta": "Okta", "integrations.opa": "OPA",
}
CHANNEL_WORDS = {"webhook": "the chat webhook", "email": "e-mail"}

# Fixed vocabulary (the guide and the UI both use these).
TERMS = ("Reference", "archive", "archive database", "open files", "System health",
         "Logs", "Activity", "Audit Log", "administrator")
BANNED_UI_TERMS = ("correlation id", "correlation_id", "SQLite", "fds", "handles", "File not found")


def format_reference(correlation_id):
    """'3f9a1c2b77d0' -> '3f9a-1c2b-77d0'. Ids that are not 12 hex digits are returned unchanged."""
    c = (correlation_id or "").strip().lower()
    if len(c) == 12 and all(ch in "0123456789abcdef" for ch in c):
        return "%s-%s-%s" % (c[0:4], c[4:8], c[8:12])
    return correlation_id


def parse_reference(text):
    """Accepts '3f9a-1c2b-77d0' or '3f9a1c2b77d0' (anywhere in `text`); returns the 12-hex id or None."""
    import re
    m = re.search(r"\b([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})\b", text or "")
    return "".join(m.groups()).lower() if m else None

# "What to do" sentences for the System health items (spec 7.1 table), by short key. Shown for items that are not OK.
HEALTH_TODO = {
    "restart": "Restart the service at a quiet time, check for an update, and send the diagnostics file.",
    "logs": "Open Logs at the time of the stop and download the diagnostics file.",
    "db": "Check the disk, the folder's permissions and the open files.",
    "wal": "A long-running read is holding the write-ahead file. Restart at a quiet time.",
    "schema": "Do not edit the archive. See the upgrade guide to roll back or finish the upgrade.",
    "integrity": "Stop refreshes and restore from the last good copy (see the guide).",
    "integrity_stale": "Run the integrity check at a quiet time (Check now).",
    "disk": "Free space or grow the volume, and lower retention in Settings.",
    "scheduler": "Restart the service and send the diagnostics file.",
    "job": "Open the run in Activity and the matching lines in Logs.",
    "okta": "Check the token in Settings, and Okta's status page.",
    "opa": "Check the service user's key in Settings.",
    "credentials_okta": "The Okta API token was refused: it was revoked, expired or its account was deactivated. Create a new token in Okta and save it in Settings.",
    "credentials_opa": "The OPA service user's key was refused: it was revoked, expired or rotated. Create a new key in OPA and save it in Settings.",
    "updater": "Open the Updates page.",
    "service_settings": "From the unpacked release folder run `sudo ./install.sh --refresh-updater`, then restart the service at a quiet time.",
    "updater_files": "Run `sudo ocw-updater refresh-updater` on the server. If it is refused, run the installer: `sudo bash get-ocw.sh --refresh-updater --version X.Y.Z` "
                     "(installed with get-ocw.sh) or `sudo server/install.sh --refresh-updater` from the unpacked release folder.",
    "updater_files_recover": "Run `sudo ocw-updater refresh-updater --recover` on the server. If it says the record cannot be used, run the installer: "
                             "`sudo bash get-ocw.sh --refresh-updater --version X.Y.Z` (installed with get-ocw.sh) or `sudo server/install.sh --refresh-updater` from the unpacked release folder.",
    "update_check": "Check that the server can reach the release host.",
    "clock": "Turn on time sync on the server. Sign-in and log windows fail with a wrong clock.",
    "python": "Install a supported Python (see the guide).",
    "errors": "View in Logs.",
    "logw": "Check disk space and the logs folder's permissions.",
    "cpu": "Check which job is running (Background jobs).",
}
