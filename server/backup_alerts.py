"""5.72.0: the wording and the alert identity of every backup alert, in one place (observability design, sections 3, 5 and 6).

Rules this module keeps:
- Channel text is FIXED text. It never carries a folder name, a file name, a label, a login, a server address or a sentence read from a file
  (design rule 8). Values that go in are times, numbers, fingerprints, backup names that match their exact pattern, and words picked from the
  tables below.
- Every state text survives `obs_alerts.scrub_text` unchanged (a test builds each one with sample values and compares), so the scrub never
  turns a next step into something else (the live fault of 0803c7a: it turned the staging command into "sudo rm -rf /").
- A state has a reading, a next step (at most 140 characters) and a clear text. An event has one text and no clear.
"""
from datetime import datetime, timezone

# The unit's name is the one the installer gives it. A server whose unit has another name reads "opa-compliance-wizard" in these next steps (a known limitation,
# recorded in the changelog: P4b U3). It is written once, here, so the day the name is known it changes in one place.
SERVICE_UNIT = "opa-compliance-wizard"
_RESTART = "sudo systemctl restart " + SERVICE_UNIT

# ---------------------------------------------------------------------------------------------------------------- identity
# The alert condition (a setting) and the shape of the alert key for each kind of row. `caps` False means the alert skips quiet hours and the
# per-hour and per-day caps (the security pauses and settings), within the bound in obs_alerts.
COND_RESULT = "backup_result"
COND_PAUSED = "backup_paused"
COND_FOLDER = "backup_folder"
COND_SETTING = "backup_setting"
COND_PRUNE = "backup_prune"
COND_STAGING = "backup_staging"
COND_OPS = "backup_ops"
BACKUP_CONDITIONS = (COND_RESULT, COND_PAUSED, COND_FOLDER, COND_SETTING, COND_PRUNE, COND_STAGING, COND_OPS)
ALWAYS_ON = (COND_PAUSED, COND_FOLDER, COND_SETTING)      # the settings page cannot turn these off (D2 as amended)
HOLD_PREFIX = "backup_"                                   # every backup alert key starts with this; held keys are matched by it

_PAUSED = ("file", "state", "pq", "destination.grant", "marker_untrusted", "pause_unknown")
_FOLDER = ("destination.readonly", "destination.unknown", "grant_unchecked")
_OPS = ("tick_failing",)                                    # `records_undelivered.<channel>` is matched by prefix in identity()


def identity(tail, reason_code=None):
    """(condition, alert key, mode, caps) for a `storage.backups.<tail>` row, or None when the row is not an alert of its own (it then takes the
    generic System health path, or none when it is page-only)."""
    if tail == "result":
        return COND_RESULT, "backup_result|storage.backups.result", "now", True
    if tail in _PAUSED:
        return COND_PAUSED, "backup_paused|%s|%s" % (tail, reason_code or "none"), "now", False
    if tail in _FOLDER:
        return COND_FOLDER, "backup_folder|%s" % tail, "now", True
    if tail == "schedule_off" or tail.startswith("no_notice."):
        return COND_SETTING, "backup_setting|%s" % tail, "now", False
    if tail == "prune_failed":
        return COND_PRUNE, "backup_prune", "sustain", True
    if tail == "staging":
        return COND_STAGING, "backup_staging", "sustain", True
    if tail in _OPS or tail.startswith("records_undelivered."):
        return COND_OPS, "backup_ops|%s" % tail, "now", True
    if tail == "health_failed":
        return COND_OPS, "backup_unknown", "sustain", True
    return None


# The alert-key prefix of every condition that is not a pause. When the pause rows cannot be built, these stay held (their open alerts are
# neither closed nor reopened) and the pause alerts too, so no open alert closes with "not seen". Derived from `identity`, never typed twice.
def _key_prefix(key):
    return key.split("|", 1)[0]


NON_PAUSE_KEY_PREFIXES = tuple(sorted({_key_prefix(identity(t)[1]) for t in
                                       ("result", "destination.readonly", "schedule_off", "prune_failed", "staging", "tick_failing", "health_failed")}))
PAUSE_KEY_PREFIX = _key_prefix(identity("file")[1])


PAGE_ONLY_PREFIXES = ("changed.", "keep_lowered.")        # event rows: the page shows them, no alert path (SW-H1)
# Rows with no channel: the page and the Overview only (F-H4).
NO_ALERT_TAILS = ("restored_no_channel",)

# ---------------------------------------------------------------------------------------------------------------- fixed words
GRANT_REASON_WORDS = {
    "dest_owner": "the folder is not owned by an account the service can use",
    "dest_symlink": "the folder is a link",
    "dest_parent_writable": "a folder above it can be changed by the application account",
    "dest_forbidden": "the folder is in a place the service is not allowed to write to",
    "dest_missing": "the folder does not exist",
    "dest_not_dir": "the path is not a folder",
    "dest_relative": "the path is not an absolute path",
    "dest_not_normal": "the path is not written in its plain form",
    "dest_writable": "the folder can be written by its group or by others",
    "dest_not_writable": "the application account cannot write to the folder",
    "dest_chars": "the path has characters a service setting can't carry",
    "dest_broad": "the folder is too broad: it holds more than backups, such as a system or home folder",
    "dest_long": "the path is longer than a service setting can carry",
}
GRANT_UNKNOWN_WORDS = "for a reason this version does not know"

STATE_LOST_WORDS = {
    "unreadable": "could not be read",
    "damaged": "is damaged or not in the form this version writes",
}

FAIL_TODO_SHORT = {
    "no_space": "Free space in the backup folder or lower the number kept, then choose Back up now in Settings > Backups.",
    "destination": "On the server, run sudo ocw-updater backup-key list and check the folder, then choose Back up now.",
    "destination_not_writable": "On the server, run sudo ocw-updater backup-destination set <folder> again, then " + _RESTART,
    "destination_grant_refused": "On the server, choose a folder that passes: sudo ocw-updater backup-destination set <folder>",
    "readback_failed": "Check the disk under the backup folder, then choose Back up now.",
    "member_refused": "Open Settings > Backups to see the file to rename or move, then choose Back up now.",
    "password_unwritable": "Use a keyring password of printable characters without quotes, backslashes or #, then choose Back up now.",
    "no_checked_key": "Check a backup key in Settings > Backups, then choose Back up now.",
    "pq_unavailable": "On the server, run the check shown in System health > Storage.",
    "keys_file_refused": "On the server, run sudo ocw-updater backup-key list and follow System health > Storage.",
    "secret_unreadable": "Check the data folder's permissions on the server, then choose Back up now.",
    "state_unreadable": "Check the kept file, run the check for each key again in Settings > Backups, then turn the schedule on.",
    "heads_unreadable": "Choose Back up now again. If it fails again, send a support bundle: the archive could not be read in full.",
    "settings_newer": "Run the newer version again; it reads the backup settings file.",
}
FAIL_TODO_SHORT_DEFAULT = "Open the failure in Settings > Backups, then choose Back up now."

# A14 (5.72.0 P4): fed by the updater's `backup_grant` word, `not_reconciled` or `reload_failed`.

# ---------------------------------------------------------------------------------------------------------------- texts
# States: reading | todo | clear.  Values in braces are filled by `render`.
STATES = {
    "A2": ("Backup failed at {time}: {reason}. Last good backup: {last}. Next try: {next}.", "{todo}",
           "Backups are working again: the backup at {time} finished."),
    "A3": ("No backup has finished in the last 2 scheduled runs. Last good backup: {last}. Last try: {reason}.",
           "Open the last failure in Settings > Backups, fix it, then choose Back up now.",
           "Backups are working again: the backup at {time} finished."),
    "A3close": ("Scheduled backups were turned off, so the missed-backup alert is closed. No backups are being made.", None, None),
    "A4": ("Scheduled backups have been on since {time}, but no backup has finished yet.",
           "See the last try in Settings > Backups, fix it, then choose Back up now.",
           "Backups are working again: the backup at {time} finished."),
    "A21": ("A backup has been running since {time}, much longer than usual ({minutes} min). Upgrades and evidence builds wait for it.",
            "Check the disk under the backup folder, then run " + _RESTART,
            "Backups are working again: the backup at {time} finished."),
    "A5": ("An administrator turned scheduled backups off. No new backups are made; kept backups stay.",
           "If you didn't expect this, check the Audit Log and turn the schedule on in Settings > Backups.",
           "Scheduled backups are on again."),
    "A20": ("The Backup made notice is off for {channel}, so new backups get no sha256 record there.",
            "If you didn't expect this, turn it on in Settings > Backups.",
            "The Backup made notice is on again for {channel}."),
    "A9": ("Backups are paused: the backup key file {words}.",
           "On the server, run sudo ocw-updater backup-key list and follow System health > Storage.",
           "Backups are no longer paused: the key file is accepted again (key file version {version})."),
    "A9rollback": ("Backups are paused: the backup key file went back to an older version. Don't acknowledge it until you know every key in it.",
                   "On the server, run sudo ocw-updater backup-key list, then follow System health > Storage.",
                   "Backups are no longer paused: the key file is accepted again (key file version {version})."),
    "A9changed": ("Backups are paused: the backup key file changed without a new version number. Don't acknowledge it until you know every key in it.",
                  "On the server, run sudo ocw-updater backup-key list, then follow System health > Storage.",
                  "Backups are no longer paused: the key file is accepted again (key file version {version})."),
    "A19": ("Backups are paused: the backup settings file {words}. It was kept beside the old one.",
            "Check the kept file, run the check for each key again in Settings > Backups, then turn the schedule on.",
            "Backups are no longer paused: the schedule is on again."),
    "A25": ("Backups are paused: this server can't make post-quantum backups. Nothing was written.",
            "On the server, run the check shown in System health > Storage.",
            "Backups are no longer paused: the encryption check passes."),
    "A12": ("The OCW service can't write to the backup folder, so backups fail.",
            "On the server, run sudo ocw-updater backup-destination set <folder>, then " + _RESTART,
            "The OCW service can write to the backup folder again."),
    "A13": ("Backups are paused: the last upgrade refused the backup folder ({words}).",
            "Choose a folder that passes, on the server: sudo ocw-updater backup-destination set <folder>",
            "Backups are no longer paused: the backup folder is accepted."),
    "A14": ("The last upgrade could not check the service's permission to write to the backup folder.",
            "On the server, run sudo ocw-updater backup-destination set <folder>, then " + _RESTART,
            "The backup folder permission is checked."),
    "A18": ("Older backups could not be removed at the last run, so the backup folder keeps growing.",
            "Search Logs for this alert's reference, then check the folder's permissions on the server.",
            "Older backups are being removed again."),
    "A23": ("The backup schedule check has failed 3 times in a row.",
            "Search Logs for this alert's reference and send it with a support bundle.",
            "The backup schedule check runs again."),
    "A22": ("{count} backups have no sha256 record on {channel}: the messages expired before delivery.",
            "Check the channel in Settings > Alerting, then compare the list in Settings > Backups.",
            "Every backup has its sha256 record on {channel}."),
    "staging": ("A restore staging folder is still on this server. It holds a plain copy of the archive, the keyring and the settings.",
                "If no restore is running, open System health > Storage on the server; it shows the command.",
                "The restore staging folder is gone."),
    "rows_raise": ("Backup status could not be read, so the backup rows are hidden.",
                   "Search Logs for this alert's reference and send it with a support bundle.",
                   "Backup status can be read again."),
    "pause_unknown": ("Backup pause state could not be read.",
                      "Search Logs for this alert's reference and send it with a support bundle.",
                      "Backup pause state can be read again."),
    "marker_untrusted": ("Backups are paused: the upgrade's record about the backup folder can be changed by accounts other than root.",
                         "On the server, run sudo ocw-updater status; the next upgrade rewrites the record.",
                         "The upgrade's record about the backup folder is trusted again."),
    "folder_unknown": ("The backup folder could not be checked ({errno_word}).",
                       "On the server, check the folder exists and is mounted, then choose Check now.",
                       "The backup folder can be checked again."),
}

# The close of an alert that did not recover but was set aside (the schedule was turned off): sent as this plain text at Info, no "[Resolved]" prefix
# (design O7: "A3 closes with A3-close, no [Resolved]").
PLAIN_CLOSE_TEXTS = (STATES["A3close"][0],)

# Events: one text, no clear.
EVENTS = {
    "A1": "Backup made: {name} ({size}), encrypted to {n} ({fps}). sha256 {sha}.{removed}",
    "A6": "Back up now was used twice today. If you didn't expect this, check the Audit Log.",
    "A7": "Backup key added on the server: {fp} (key file version {version}). New backups use it after it passes its check in Settings > Backups. "
          "If you didn't expect this, run on the server: sudo ocw-updater backup-key list",
    "A8": "Backup key removed on the server: {fp} (key file version {version}). New backups can't be opened with it; older backups still can. "
          "If you didn't expect this, run on the server: sudo ocw-updater backup-key list",
    "A10": "The check of backup key {fp} is locked after 5 wrong codes. Start a new check in Settings > Backups. If no administrator entered them, check the Audit Log.",
    "A11": "Backup folder changed on the server (key file version {version}). New backups go there after the service restarts. "
           "If you didn't expect this, run on the server: sudo ocw-updater backup-key list",
    "A15": "This server was restored from a backup made on {date} (OCW {ocw_version}). Alert channels and backup keys are not part of a backup: "
           "check the channels in Settings > Alerting, add and check the keys on the server, then turn the schedule on.",
    "A16": "Kept backups lowered on the server from the newest {a} to the newest {b} daily backups. The rest are deleted at the next run. "
           "If you didn't expect this, run on the server: sudo ocw-updater backup-key list",
    "A17a": "{k} backups were deleted on the server with the delete command ({size}){newest}. Copies kept elsewhere are not touched. If you didn't expect this, check the Audit Log.",
    "A17b": "{k} backup files are gone from the backup folder and OCW did not remove them ({size}). Check the folder, the storage under it and your off-server copies.",
    "A24": "Alerts have stopped on this server: the alert sender is not running. Run " + _RESTART + ", then check System health.",
    "bound": "{n} more changes of this kind in the last hour: see the Audit Log.",
}
# Exempt from the 250-character event budget: the full fingerprints and the sha256 are what the off-server record is for.
EVENTS_EXEMPT = ("A1", "A7", "A8")
STATE_TODO_MAX = 140
STATE_READING_MAX = 250
EVENT_MAX = 250

NEWEST_GOOD = ", including the newest good one: choose Back up now"


def alert_time(iso_or_epoch):
    """"Dec 29, 02:00 UTC" (the design's form on channels); "an unknown time" when it can't be read."""
    try:
        if isinstance(iso_or_epoch, (int, float)):
            d = datetime.fromtimestamp(iso_or_epoch, timezone.utc)
        else:
            d = datetime.strptime(str(iso_or_epoch), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return "an unknown time"
    return "%s %d, %02d:%02d UTC" % (d.strftime("%b"), d.day, d.hour, d.minute)


_ONE = (("backups have no sha256 record", "backup has no sha256 record"), ("the messages expired", "the message expired"),
        ("backups were deleted", "backup was deleted"), ("backup files are gone", "backup file is gone"),
        ("more changes of this kind", "more change of this kind"))


def one_form(text, n):
    """The singular reading of a count text: the tables hold the plural form (and the docs show it); a count of 1 reads "1 backup file is gone"."""
    if n == 1:
        for plural, single in _ONE:
            text = text.replace(plural, single)
    return text


def _count_of(vals):
    for key in ("k", "count", "n"):
        if type(vals.get(key)) is int:
            return vals[key]
    return None


def render(aid, **vals):
    """(reading, todo, clear) of a state, values filled in. Raises KeyError for an id that is not a state: a wrong id is a bug, not text."""
    reading, todo, clear = STATES[aid]
    n = _count_of(vals) if aid == "A22" else None
    return (one_form(reading.format(**vals), n), todo.format(**vals) if todo else None, clear.format(**vals) if clear else None)


def render_event(aid, **vals):
    return one_form(EVENTS[aid].format(**vals), _count_of(vals) if aid in ("A17a", "A17b", "bound") else None)


ALERT_FIELDS = ("alert", "alert_what", "alert_todo", "clear_text", "alert_cond", "alert_key", "alert_mode", "caps", "reason_code")


def split_rows(items):
    """(rows the page shows, alert meta). The meta is what the alert manager reads and the public health API never carries: per row key the fields
    in ALERT_FIELDS, the alert-key prefixes that were not evaluated this time (`hold`), and the clear text of a result that is healthy now (`close`)."""
    visible, meta = [], {"items": {}, "hold": [], "close": {}}
    for it in items:
        if it.get("hold"):
            meta["hold"].extend(str(p) for p in it["hold"])
            continue
        if it.get("close_key"):
            meta["close"][str(it["close_key"])] = it.get("close_text")
            continue
        visible.append({k: v for k, v in it.items() if k not in ALERT_FIELDS})
        m = {k: it[k] for k in ALERT_FIELDS if k in it}
        if m:
            meta["items"][it["key"]] = m
    return visible, meta


def row_alert(tail, aid, severity=None, reason_code=None, **vals):
    """The fields a health row carries so the alert path can send it as fixed text: {alert, alert_what, alert_todo, clear_text, alert_cond,
    alert_key, alert_mode, caps, reason_code}. `tail` is the row key after `storage.backups.`."""
    ident = identity(tail, reason_code)
    if ident is None:
        return {}
    cond, key, mode, caps = ident
    reading, todo, clear = STATES[aid]
    reading, todo = one_form(reading.format(**vals), _count_of(vals) if aid == "A22" else None), (todo.format(**vals) if todo else None)
    try:
        clear = clear.format(**vals) if clear else None
    except KeyError:
        clear = None                              # needs a value only known when it clears: the closer row supplies it
    if tail == "result":
        clear = None                              # the result row's clear text always comes from the closer (the time of the next good backup)
    out = {"alert": True, "alert_what": reading, "alert_todo": todo, "clear_text": clear, "alert_cond": cond, "alert_key": key,
           "alert_mode": mode, "caps": caps}
    if reason_code:
        out["reason_code"] = reason_code
    return out


def samples():
    """Every state and event text with sample values: [(id, kind, reading, todo, clear)], for the tests that check the wording."""
    fp = "a" * 64
    out = []
    v = dict(time="Dec 29, 02:00 UTC", last="Dec 28, 02:00 UTC", next="Dec 29, 03:00 UTC", reason="the backup folder can't be used",
             todo=FAIL_TODO_SHORT["destination"], minutes=190, channel="Webhook", words="can be changed by accounts other than root",
             version=7, count=3, errno_word="no such file or directory")
    for aid, spec in STATES.items():
        w = dict(v)
        if aid == "A13":
            w["words"] = GRANT_REASON_WORDS["dest_owner"]
        if aid == "A19":
            w["words"] = STATE_LOST_WORDS["damaged"]
        r, t, c = render(aid, **w)
        out.append((aid, "state", r, t, c))
    ev = dict(name="ocw-backup-20261229T020000Z.tar.gz.age", size="4.8 GB", n="2 keys", fps=fp[:16] + ", " + fp[16:32], sha=fp, removed=" Removed 1 older backup; keeping the newest 14 daily backups.",
              fp=fp, version=7, date="Dec 28", ocw_version="5.72.0", a=14, b=3, k=2, newest=NEWEST_GOOD, n_=5)
    for aid in EVENTS:
        e = dict(ev)
        if aid == "bound":
            e["n"] = 5
        if aid == "A10":
            e["fp"] = "aaaa aaaa aaaa aaaa..."
        out.append((aid, "event", render_event(aid, **e), None, None))
    return out
